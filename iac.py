"""Azure resource catalog and code generators for Terraform, Bicep and ARM.

Each resource in CATALOG has:
- fields: what the GUI asks for
- arm(v): ARM-shaped resource dicts. Bicep is rendered from the same dicts,
  so ARM and Bicep can never drift apart.
- tf(v):  Terraform (azurerm 4.x) blocks.
"""
import ipaddress
import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Callable, Optional

FORMATS = ("Terraform", "Bicep", "ARM")
EXTENSIONS = {"Terraform": ".tf", "Bicep": ".bicep", "ARM": ".json"}


# ---------------------------------------------------------------- building blocks

@dataclass(frozen=True)
class Ref:
    """Another resource. existing=False means it is in this template (adds a dependency)."""
    sym: str
    type: str
    name: str            # child resources: "parent/child"
    existing: bool = False
    rg: Optional[str] = None  # existing resource in another resource group


@dataclass(frozen=True)
class Param:
    """A value given at deploy time. It is never written into the generated code."""
    name: str
    description: str
    secure: bool = False
    default: Optional[str] = None


@dataclass(frozen=True)
class Expr:
    """A raw template expression (same meaning in ARM and Bicep)."""
    arm: str
    bicep: str


class Raw(str):
    """A Terraform expression, written as is (not quoted)."""


class Block(dict):
    """A nested Terraform block (name { ... }), not a map."""


class Multiline(str):
    """Text kept readable on many lines: a Terraform heredoc, a Bicep ''' string. ARM keeps it as JSON."""


@dataclass
class Field:
    key: str
    label: str
    kind: str = "text"            # text | code (multi-line text) | choice | multi (several choices) | bool | int | lines
    default: object = ""
    choices: tuple = ()
    editable: bool = False        # choice: allow values not in the list
    pattern: str = ""             # text: full-match regex
    help: str = ""
    required: bool = True
    rng: Optional[tuple] = None   # int: (min, max)
    check: Optional[Callable] = None  # extra check per value (or per line): returns error or None


@dataclass
class Resource:
    name: str
    category: str
    fields: list
    arm: Callable
    tf: Callable
    scope: str = "resourceGroup"  # or "subscription"
    check: Optional[Callable] = None  # cross-field check: values -> list of errors
    notes: str = ""
    warn: Optional[Callable] = None   # values -> warning text written as a comment into Terraform and Bicep


# ---------------------------------------------------------------- validation

def validate(res, raw):
    """Return (values, errors). raw maps field key -> GUI value."""
    values, errors = {}, []
    for f in res.fields:
        v = raw.get(f.key, f.default)
        if f.kind == "bool":
            values[f.key] = bool(v)
            continue
        if f.kind == "multi":
            items = [x.strip() for x in (v.splitlines() if isinstance(v, str) else v or []) if x.strip()]
            errors += [f"{f.label}: {x!r} is not one of the choices" for x in items if x not in f.choices]
            if f.required and not items:
                errors.append(f"{f.label}: pick at least one")
            values[f.key] = [c for c in f.choices if c in items]  # catalog order, no duplicates
            continue
        v = "" if v is None else str(v).replace("\r\n", "\n").replace("\r", "\n").strip()
        # Control characters and Unicode line breaks: none in one-line fields; only \n and \t in code and lines.
        multi = f.kind in ("code", "lines")
        bad = r"[\x00-\x08\x0b-\x1f\x7f\x85  ]" if multi else r"[\x00-\x1f\x7f\x85  ]"
        if re.search(bad, v):
            errors.append(f"{f.label}: has a control character or line break that is not permitted")
            continue
        if f.kind == "lines":
            items = [line.strip() for line in v.splitlines() if line.strip()]
            if f.required and not items:
                errors.append(f"{f.label}: required")
            for item in items:
                if f.check and (e := f.check(item)):
                    errors.append(f"{f.label}: {e}")
            values[f.key] = items
            continue
        if not v:
            if f.required:
                errors.append(f"{f.label}: required")
            values[f.key] = None
            continue
        if f.kind == "int":
            if not re.fullmatch(r"-?[0-9]{1,9}", v):  # int() alone accepts "9_0" and non-ASCII digits
                errors.append(f"{f.label}: must be a whole number")
                continue
            n = int(v)
            if f.rng and not f.rng[0] <= n <= f.rng[1]:
                errors.append(f"{f.label}: must be {f.rng[0]}-{f.rng[1]}")
            values[f.key] = n
            continue
        if f.kind == "choice" and not f.editable and v not in f.choices:
            errors.append(f"{f.label}: pick one of {', '.join(f.choices)}")
        if f.pattern and not re.fullmatch(f.pattern, v):
            errors.append(f"{f.label}: {f.help or 'invalid value'}")
        elif f.check and (e := f.check(v)):
            errors.append(f"{f.label}: {e}")
        values[f.key] = v
    if not errors and res.check:
        errors += res.check(values)
    return values, errors


def generate(res, raw, formats):
    """Return (dict format -> code, errors)."""
    values, errors = validate(res, raw)
    if errors:
        return {}, errors
    render = {"Terraform": terraform, "Bicep": bicep, "ARM": arm_json}
    return {f: render[f](res, values) for f in formats}, []


# ---------------------------------------------------------------- ARM

def _arm_str(s):
    return "'" + s.replace("'", "''") + "'"


def _arm_id(ref):
    parts = ([ref.rg] if ref.rg else []) + [ref.type, *ref.name.split("/")]
    return "resourceId(" + ", ".join(_arm_str(p) for p in parts) + ")"


def _to_arm(v, deps, params):
    if isinstance(v, Ref):
        if not v.existing:
            deps[f"[{_arm_id(v)}]"] = None
        return f"[{_arm_id(v)}]"
    if isinstance(v, Param):
        params[v.name] = v
        return f"[parameters({_arm_str(v.name)})]"
    if isinstance(v, Expr):
        return f"[{v.arm}]"
    if isinstance(v, str) and v.startswith("["):
        return "[" + v  # ARM reads "[..." as an expression; "[[" keeps it a literal
    if isinstance(v, dict):
        return {k: _to_arm(x, deps, params) for k, x in v.items() if x is not None}
    if isinstance(v, list):
        return [_to_arm(x, deps, params) for x in v]
    return v


def arm_template(res, v):
    params, out = {}, []
    for r in res.arm(v):
        if r.get("existing"):
            continue  # only Bicep declares existing resources; ARM refers to them by ID
        r = {k: x for k, x in r.items() if k != "sym"}
        deps = {}
        parent = r.pop("parent", None)
        if parent:
            r["name"] = f"{parent.name}/{r['name']}"
            deps[f"[{_arm_id(parent)}]"] = None
        scope = r.pop("scope", None)
        body = _to_arm(r, deps, params)
        if scope:
            body = {"scope": f"{scope.type}/{scope.name}", **body}
            if not scope.existing:
                deps[f"[{_arm_id(scope)}]"] = None
        if deps:
            body["dependsOn"] = list(deps)
        out.append(body)
    schema = ("https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#"
              if res.scope == "subscription" else
              "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#")
    tpl = {"$schema": schema, "contentVersion": "1.0.0.0"}
    if params:
        tpl["parameters"] = {
            p.name: {"type": "securestring" if p.secure else "string", "metadata": {"description": p.description},
                     **({"defaultValue": p.default} if p.default is not None else {})}
            for p in params.values()}
    tpl["resources"] = out
    return tpl


def arm_json(res, v):
    return json.dumps(arm_template(res, v), indent=2) + "\n"


# ---------------------------------------------------------------- Bicep

def _bicep_str(s):
    s = s.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n").replace("${", "\\${")
    return f"'{s}'"


def _bicep(v, ind, params, key=None):
    pad = "  " * ind
    if isinstance(v, Ref):
        if key in ("parent", "scope"):
            return v.sym  # an existing one is declared with 'existing' in bicep()
        return _arm_id(v) if v.existing else f"{v.sym}.id"  # resourceId() works the same in Bicep
    if isinstance(v, Multiline) and "'''" not in v:  # bicep build reads 'x'''' as x' (checked with Bicep 0.49.2)
        return "'''\n" + v + "'''"  # no escapes and no ${} interpolation inside ''' strings
    if isinstance(v, Param):
        params[v.name] = v
        return v.name
    if isinstance(v, Expr):
        return v.bicep
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return _bicep_str(v)
    if isinstance(v, dict):
        rows = []
        for k, x in v.items():
            if x is None:
                continue
            name = k if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) else _bicep_str(k)
            rows.append(f"{pad}  {name}: {_bicep(x, ind + 1, params, k)}\n")
        return "{\n" + "".join(rows) + pad + "}"
    if isinstance(v, list):
        return "[\n" + "".join(f"{pad}  {_bicep(x, ind + 1, params)}\n" for x in v) + pad + "]"
    raise TypeError(f"cannot render {type(v).__name__}")


def bicep(res, v):
    params, blocks = {}, []
    for r in res.arm(v):
        r = dict(r)
        sym, typ, api = r.pop("sym"), r.pop("type"), r.pop("apiVersion")
        if r.pop("existing", False):
            blocks.append(f"resource {sym} '{typ}@{api}' existing = {{\n  name: {_bicep_str(r['name'])}\n}}\n")
            continue
        blocks.append(f"resource {sym} '{typ}@{api}' = {_bicep(r, 0, params)}\n")
    head = ([f"// Deploy: az deployment sub create -l {v['location']} -f main.bicep\ntargetScope = 'subscription'\n"]
            if res.scope == "subscription" else [f"// Deploy: az deployment group create -g '{v['rg']}' -f main.bicep\n"])
    if res.warn and (w := res.warn(v)):
        head[0] = f"// WARNING: {w}\n" + head[0]
    for p in params.values():
        head.append(("@secure()\n" if p.secure else "") +
                    f"@description({_bicep_str(p.description)})\nparam {p.name} string" +
                    (f" = {_bicep_str(p.default)}" if p.default is not None else "") + "\n")
    return "\n".join(head + blocks)


# ---------------------------------------------------------------- Terraform

def q(s):
    """HCL string literal. ${ and %{ are escaped so input can never become an expression."""
    s = (s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
         .replace("${", "$${").replace("%{", "%%{"))
    return f'"{s}"'


def _hcl(v, ind):
    pad = "  " * ind
    if isinstance(v, Raw):
        return str(v)
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, Multiline) and not any(line.strip() == "QUERY" for line in v.split("\n")):
        # Heredoc: no backslash escapes, but ${ and %{ are still templates, so escape those.
        return "<<QUERY\n" + v.replace("${", "$${").replace("%{", "%%{") + "\nQUERY"
    if isinstance(v, str):
        return q(v)
    if isinstance(v, list):
        return "[" + ", ".join(_hcl(x, ind) for x in v) + "]"
    if isinstance(v, dict):
        return "{\n" + "".join(f"{pad}  {q(k)} = {_hcl(x, ind + 1)}\n" for k, x in v.items()) + pad + "}"
    raise TypeError(f"cannot render {type(v).__name__}")


def _hcl_body(attrs, ind):
    pad, out = "  " * ind, []
    for k, v in attrs.items():
        if v is None:
            continue
        blocks = [v] if isinstance(v, Block) else v if isinstance(v, list) and v and all(isinstance(b, Block) for b in v) else None
        if blocks is None:
            out.append(f"{pad}{k} = {_hcl(v, ind)}\n")
        else:
            out += [f"{pad}{k} {{\n{_hcl_body(b, ind + 1)}{pad}}}\n" for b in blocks]
    return "".join(out)


TF_HEADER = """terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.81"
    }
  }
}

# azurerm 4.x needs a subscription: set ARM_SUBSCRIPTION_ID or add subscription_id here.
provider "azurerm" {
  features {}
}
"""


def terraform(res, v):
    parts = [TF_HEADER]
    if res.warn and (w := res.warn(v)):
        parts[0] = f"# WARNING: {w}\n" + TF_HEADER
    for kind, typ, label, attrs in res.tf(v):
        head = f'{kind} "{typ}"' + (f' "{label}"' if label else "")
        parts.append(f"{head} {{\n{_hcl_body(attrs, 1)}}}\n")
    return _align("\n".join(parts))


_ATTR = re.compile(r'^( *)("(?:[^"\\]|\\.)*"|[A-Za-z_][\w-]*) = (.*)$')


def _align(text):
    """Line up '=' in runs of attributes, like terraform fmt does."""
    lines, out, group = text.split("\n"), [], []  # group: attribute matches, plus heredoc lines as plain str

    def flush():
        width = max((len(m.group(2)) for m in group if not isinstance(m, str)), default=0)
        out.extend(m if isinstance(m, str) else f"{m.group(1)}{m.group(2).ljust(width)} = {m.group(3)}"
                   for m in group)
        group.clear()

    heredoc = None
    for line in lines:
        if heredoc:  # never touch heredoc content; the run of attributes goes on after it
            group.append(line)
            if line.strip() == heredoc:
                heredoc = None
            continue
        m = _ATTR.match(line)
        if m and group and m.group(1) != group[0].group(1):
            flush()
        if m and m.group(3).startswith("<<"):
            group.append(m)
            heredoc = m.group(3).lstrip("<-")
            continue
        if m and group and m.group(1) != group[0].group(1):
            flush()
        if not m or m.group(3).endswith(("{", "[")):  # a multi-line value stands alone
            flush()
            out.append(line)
            continue
        group.append(m)
    flush()
    return "\n".join(out)


def tf_label(name):
    label = re.sub(r"[^A-Za-z0-9_]", "_", name).lower()
    return label if re.match(r"[a-z_]", label) else "_" + label


# ---------------------------------------------------------------- field helpers

LOCATIONS = ("eastus", "eastus2", "centralus", "westus2", "westus3", "northcentralus", "southcentralus",
             "canadacentral", "northeurope", "westeurope", "uksouth")
NAME_80 = r"[A-Za-z0-9]([A-Za-z0-9_.-]{0,78}[A-Za-z0-9_])?"
NAME_80_HELP = "1-80 letters, numbers, _ . -; start with a letter or number; do not end with . or -"


def _tag(line):
    if line.startswith("[") or not re.fullmatch(r"[^<>%&\\?/=]{1,512}=[^\n]{0,256}", line):
        return f"{line!r} must be key=value (key has no < > % & \\ ? / and does not start with [)"


def _cidr(s):
    if not re.fullmatch(r"[0-9.]+/[0-9]{1,2}", s):  # IPv4Network also takes netmasks and bare IPs
        return f"{s!r} must be a CIDR such as 10.0.0.0/16"
    try:
        ipaddress.IPv4Network(s, strict=True)
    except ValueError as e:
        return f"{s!r} is not a valid IPv4 CIDR ({e})"


def _ip(s):
    try:
        ipaddress.IPv4Address(s)
    except ValueError:
        return f"{s!r} is not an IPv4 address"


def common(name_label, default, pattern, help):
    return [
        Field("name", name_label, default=default, pattern=pattern, help=help),
        Field("rg", "Resource group", default="rg-goose-dev", pattern=r"[A-Za-z0-9_.()-]{0,89}[A-Za-z0-9_()-]",
              help="1-90 letters, numbers, _ . ( ) -; do not end with ."),
        Field("location", "Location", "choice", "eastus", LOCATIONS, editable=True, pattern=r"[a-z0-9]+",
              help="Azure region short name, such as eastus"),
    ]


TAGS = Field("tags", "Tags (key=value, one per line)", "lines", "environment=dev\nowner=security",
             required=False, check=_tag)


def base(v, sym, typ, api, name=None):
    """Common ARM resource fields."""
    tags = dict(t.split("=", 1) for t in v.get("tags") or []) or None
    return {"sym": sym, "type": typ, "apiVersion": api, "name": name or v["name"],
            "location": v["location"], "tags": tags}


def tf_common(v, name=None):
    tags = dict(t.split("=", 1) for t in v.get("tags") or []) or None
    return {"name": name or v["name"], "resource_group_name": v["rg"], "location": v["location"], "tags": tags}


def _tf_tags_last(attrs):
    """Keep tags as the last attribute: easier to read."""
    tags = attrs.pop("tags", None)
    attrs["tags"] = tags
    return attrs


NET_API = "2023-11-01"

# ---------------------------------------------------------------- 1. Resource group

rg_fields = [
    Field("name", "Resource group name", default="rg-goose-dev", pattern=r"[A-Za-z0-9_.()-]{0,89}[A-Za-z0-9_()-]",
          help="1-90 letters, numbers, _ . ( ) -; do not end with ."),
    Field("location", "Location", "choice", "eastus", LOCATIONS, editable=True, pattern=r"[a-z0-9]+",
          help="Azure region short name, such as eastus"),
    TAGS,
]


def rg_arm(v):
    return [base(v, "rg", "Microsoft.Resources/resourceGroups", "2022-09-01")]


def rg_tf(v):
    tags = dict(t.split("=", 1) for t in v["tags"]) or None
    return [("resource", "azurerm_resource_group", "this", {"name": v["name"], "location": v["location"], "tags": tags})]


# ---------------------------------------------------------------- 2. Virtual network

def _subnet(line):
    name, sep, prefix = line.partition("=")
    if not sep or not re.fullmatch(NAME_80, name.strip()):
        return f"{line!r} must be name=prefix, such as snet-app=10.0.1.0/24"
    prefix = prefix.strip()
    if not re.fullmatch(r"[0-9.]+/[0-9]{1,2}", prefix):
        return f"{prefix!r} must be a CIDR with a prefix length, such as 10.0.1.0/24"
    if (e := _cidr(prefix)):
        return e
    if ipaddress.IPv4Network(prefix).prefixlen > 29:
        return f"{prefix!r}: Azure subnets must be /29 or larger"


def _subnets(v):
    return [(n.strip(), p.strip()) for n, p in (s.split("=", 1) for s in v["subnets"])]


def vnet_check(v):
    errors, spaces = [], [ipaddress.IPv4Network(a) for a in v["address_space"]]
    for i, a in enumerate(spaces):
        errors += [f"Address spaces {a} and {b} overlap" for b in spaces[i + 1:] if a.overlaps(b)]
    names = [n.lower() for n, _ in _subnets(v)]
    errors += [f"Subnet name {n} is used more than once" for n in sorted({n for n in names if names.count(n) > 1})]
    seen = []
    for name, prefix in _subnets(v):
        net = ipaddress.IPv4Network(prefix)
        if not any(net.subnet_of(s) for s in spaces):
            errors.append(f"Subnet {name} ({prefix}) is not inside the address space")
        for other_name, other in seen:
            if net.overlaps(other):
                errors.append(f"Subnet {name} overlaps subnet {other_name}")
        seen.append((name, net))
    return errors


vnet_fields = common("VNet name", "vnet-goose-dev", r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}[A-Za-z0-9_]",
                     "2-64 letters, numbers, _ . -; start with a letter or number") + [
    Field("address_space", "Address space (one CIDR per line)", "lines", "10.0.0.0/16", check=_cidr),
    Field("subnets", "Subnets (name=prefix, one per line)", "lines", "snet-app=10.0.1.0/24\nsnet-data=10.0.2.0/24",
          check=_subnet),
    Field("dns", "Custom DNS servers (one per line, blank = Azure DNS)", "lines", "", required=False, check=_ip),
    TAGS,
]


def vnet_arm(v):
    r = base(v, "vnet", "Microsoft.Network/virtualNetworks", NET_API)
    r["properties"] = {
        "addressSpace": {"addressPrefixes": v["address_space"]},
        "dhcpOptions": {"dnsServers": v["dns"]} if v["dns"] else None,
        "subnets": [{"name": n, "properties": {"addressPrefix": p}} for n, p in _subnets(v)],
    }
    return [r]


def vnet_tf(v):
    out = [("resource", "azurerm_virtual_network", "this", _tf_tags_last({
        **tf_common(v), "address_space": v["address_space"], "dns_servers": v["dns"] or None}))]
    labels = set()
    for n, p in _subnets(v):
        label = tf_label(n)
        while label in labels:  # snet-a and snet_a both map to snet_a
            label += "_"
        labels.add(label)
        out.append(("resource", "azurerm_subnet", label, {
            "name": n, "resource_group_name": v["rg"],
            "virtual_network_name": Raw("azurerm_virtual_network.this.name"), "address_prefixes": [p]}))
    return out


# ---------------------------------------------------------------- 3. Network security group

NSG_HELP = "name,priority,direction,access,protocol,source,destination port"


def _rule(line):
    parts = [p.strip() for p in line.split(",")]
    if len(parts) != 7:
        return f"{line!r} needs 7 comma-separated values: {NSG_HELP}"
    name, prio, direction, access, proto, src, port = parts
    if not re.fullmatch(NAME_80, name):
        return f"rule name {name!r}: {NAME_80_HELP}"
    if not re.fullmatch(r"[0-9]{1,5}", prio) or not 100 <= int(prio) <= 4096:
        return f"rule {name}: priority must be 100-4096"
    if direction not in ("Inbound", "Outbound"):
        return f"rule {name}: direction must be Inbound or Outbound"
    if access not in ("Allow", "Deny"):
        return f"rule {name}: access must be Allow or Deny"
    if proto not in ("Tcp", "Udp", "Icmp", "*"):
        return f"rule {name}: protocol must be Tcp, Udp, Icmp or *"
    if not re.fullmatch(r"\*|[A-Za-z][A-Za-z0-9.]*|[0-9./]+", src):
        return f"rule {name}: source must be *, a service tag (such as Internet) or an IP/CIDR"
    if re.fullmatch(r"[0-9./]+", src) and (e := (_cidr if "/" in src else _ip)(src)):
        return f"rule {name}: {e}"
    ports = [int(p) for p in re.findall(r"[0-9]+", port)]
    if (not re.fullmatch(r"\*|[0-9]{1,5}(-[0-9]{1,5})?", port) or any(p > 65535 for p in ports)
            or ports != sorted(ports)):
        return f"rule {name}: port must be *, a port (443) or a low-high range (8000-8080)"


def _rules(v):
    return [[p.strip() for p in r.split(",")] for r in v["rules"]]


def nsg_check(v):
    errors, seen = [], {}
    names = [r[0].lower() for r in _rules(v)]
    errors += [f"Rule name {n} is used more than once" for n in sorted({n for n in names if names.count(n) > 1})]
    for name, prio, direction, *_ in _rules(v):
        key = (int(prio), direction)
        if key in seen:
            errors.append(f"Rules {seen[key]} and {name} share {direction} priority {int(prio)}")
        seen[key] = name
    return errors


nsg_fields = common("NSG name", "nsg-goose-dev", NAME_80, NAME_80_HELP) + [
    Field("rules", f"Security rules ({NSG_HELP})", "lines",
          "AllowHttpsFromVnet,100,Inbound,Allow,Tcp,VirtualNetwork,443\nDenyRdpFromInternet,4000,Inbound,Deny,Tcp,Internet,3389",
          required=False, check=_rule,
          help="Source port and destination address are * (any)."),
    TAGS,
]


def nsg_arm(v):
    r = base(v, "nsg", "Microsoft.Network/networkSecurityGroups", NET_API)
    r["properties"] = {"securityRules": [{"name": n, "properties": {
        "priority": int(p), "direction": d, "access": a, "protocol": pr, "sourcePortRange": "*",
        "destinationPortRange": port, "sourceAddressPrefix": src, "destinationAddressPrefix": "*"}}
        for n, p, d, a, pr, src, port in _rules(v)]}
    return [r]


def nsg_tf(v):
    rules = [Block(name=n, priority=int(p), direction=d, access=a, protocol=pr, source_port_range="*",
                   destination_port_range=port, source_address_prefix=src, destination_address_prefix="*")
             for n, p, d, a, pr, src, port in _rules(v)]
    return [("resource", "azurerm_network_security_group", "this",
             _tf_tags_last({**tf_common(v), "security_rule": rules or None}))]


# ---------------------------------------------------------------- 4. Public IP

pip_fields = common("Public IP name", "pip-goose-dev", NAME_80, NAME_80_HELP) + [
    Field("zones", "Zone-redundant (zones 1, 2, 3)", "bool", True,
          help="Turn off for regions without availability zones."),
    Field("dns_label", "DNS label (optional)", required=False, pattern=r"[a-z][a-z0-9-]{1,61}[a-z0-9]",
          help="3-63 lowercase letters, numbers, -; start with a letter"),
    Field("idle", "Idle timeout (minutes)", "int", 4, rng=(4, 30)),
    TAGS,
]


def pip_arm(v):
    r = base(v, "pip", "Microsoft.Network/publicIPAddresses", NET_API)
    r["sku"] = {"name": "Standard", "tier": "Regional"}
    r["zones"] = ["1", "2", "3"] if v["zones"] else None
    r["properties"] = {"publicIPAllocationMethod": "Static", "publicIPAddressVersion": "IPv4",
                       "idleTimeoutInMinutes": v["idle"],
                       "dnsSettings": {"domainNameLabel": v["dns_label"]} if v["dns_label"] else None}
    return [r]


def pip_tf(v):
    return [("resource", "azurerm_public_ip", "this", _tf_tags_last({
        **tf_common(v), "allocation_method": "Static", "sku": "Standard",
        "zones": ["1", "2", "3"] if v["zones"] else None, "idle_timeout_in_minutes": v["idle"],
        "domain_name_label": v["dns_label"]}))]


# ---------------------------------------------------------------- 5. Storage account

sa_fields = common("Storage account name", "stgoosedev001", r"[a-z0-9]{3,24}",
                   "3-24 lowercase letters and numbers, globally unique") + [
    Field("sku", "Redundancy (SKU)", "choice", "Standard_LRS",
          ("Standard_LRS", "Standard_ZRS", "Standard_GRS", "Standard_RAGRS", "Standard_GZRS")),
    Field("tier", "Access tier", "choice", "Hot", ("Hot", "Cool")),
    Field("public_network", "Allow public network access", "bool", False,
          help="Off = reach it through a private endpoint only."),
    Field("blob_public", "Allow anonymous blob access", "bool", False,
          help="Leave off unless you host public files."),
    Field("shared_key", "Allow account key (shared key) access", "bool", True,
          help="Turn off to force Entra ID auth. Some tools still need keys."),
    TAGS,
]


def sa_arm(v):
    r = base(v, "sa", "Microsoft.Storage/storageAccounts", "2023-01-01")
    r["sku"], r["kind"] = {"name": v["sku"]}, "StorageV2"
    r["properties"] = {"accessTier": v["tier"], "minimumTlsVersion": "TLS1_2", "supportsHttpsTrafficOnly": True,
                       "allowBlobPublicAccess": v["blob_public"], "allowSharedKeyAccess": v["shared_key"],
                       "publicNetworkAccess": "Enabled" if v["public_network"] else "Disabled"}
    return [r]


def sa_tf(v):
    tier, repl = v["sku"].split("_")
    return [("resource", "azurerm_storage_account", "this", _tf_tags_last({
        **tf_common(v), "account_kind": "StorageV2", "account_tier": tier, "account_replication_type": repl,
        "access_tier": v["tier"], "min_tls_version": "TLS1_2", "https_traffic_only_enabled": True,
        "allow_nested_items_to_be_public": v["blob_public"], "shared_access_key_enabled": v["shared_key"],
        "public_network_access_enabled": v["public_network"]}))]


# ---------------------------------------------------------------- 6. Key Vault

kv_fields = common("Key Vault name", "kv-goose-dev", r"[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]",
                   "3-24 letters, numbers, -; start with a letter; globally unique") + [
    Field("tenant", "Tenant ID (blank = current tenant)", required=False,
          pattern=r"[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", help="must be a GUID"),
    Field("sku", "SKU", "choice", "standard", ("standard", "premium"), help="premium = HSM-backed keys"),
    Field("retention", "Soft-delete retention (days)", "int", 90, rng=(7, 90)),
    Field("purge", "Purge protection", "bool", True, help="Cannot be turned off again once on."),
    Field("rbac", "Use Azure RBAC for data access", "bool", True,
          help="Off = access policies (none are created)."),
    Field("public_network", "Allow public network access", "bool", False,
          help="Off = reach it through a private endpoint only."),
    TAGS,
]


def kv_check(v):
    return ["Key Vault name: no consecutive hyphens"] if "--" in v["name"] else []


def kv_arm(v):
    r = base(v, "kv", "Microsoft.KeyVault/vaults", "2023-07-01")
    r["properties"] = {
        "tenantId": v["tenant"] or Expr("subscription().tenantId", "subscription().tenantId"),
        "sku": {"family": "A", "name": v["sku"]},
        "enableRbacAuthorization": v["rbac"], "enableSoftDelete": True,
        "softDeleteRetentionInDays": v["retention"],
        "enablePurgeProtection": True if v["purge"] else None,  # Azure only accepts true or no value
        "publicNetworkAccess": "Enabled" if v["public_network"] else "Disabled",
        "accessPolicies": [],
    }
    return [r]


def kv_tf(v):
    out = [] if v["tenant"] else [("data", "azurerm_client_config", "current", {})]
    out.append(("resource", "azurerm_key_vault", "this", _tf_tags_last({
        **tf_common(v), "tenant_id": v["tenant"] or Raw("data.azurerm_client_config.current.tenant_id"),
        "sku_name": v["sku"], "soft_delete_retention_days": v["retention"],
        "purge_protection_enabled": v["purge"], "rbac_authorization_enabled": v["rbac"],
        "public_network_access_enabled": v["public_network"]})))
    return out


# ---------------------------------------------------------------- 7. Linux VM

IMAGES = {
    "Ubuntu 24.04 LTS": ("Canonical", "ubuntu-24_04-lts", "server"),
    "Ubuntu 22.04 LTS": ("Canonical", "0001-com-ubuntu-server-jammy", "22_04-lts-gen2"),
}
RESERVED_USERS = {"admin", "administrator", "root", "guest", "user", "test", "sys", "support", "owner"}


def _user(s):
    if s.lower() in RESERVED_USERS:
        return f"{s!r} is reserved by Azure"


vm_fields = common("VM name", "vm-goose-dev", r"[A-Za-z0-9]([A-Za-z0-9.-]{0,62}[A-Za-z0-9])?",
                   "1-64 letters, numbers, . -; do not end with . or -") + [
    Field("size", "VM size", "choice", "Standard_B2s",
          ("Standard_B1s", "Standard_B2s", "Standard_B2ms", "Standard_D2s_v5", "Standard_D4s_v5"),
          editable=True, pattern=r"Standard_[A-Za-z0-9_]+", help="such as Standard_B2s"),
    Field("image", "Image", "choice", "Ubuntu 24.04 LTS", tuple(IMAGES)),
    Field("user", "Admin username", default="azureuser", pattern=r"[a-z_][a-z0-9_-]{0,31}",
          help="1-32 lowercase letters, numbers, _ -", check=_user),
    Field("vnet", "Existing VNet name", default="vnet-goose-dev", pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}[A-Za-z0-9_]",
          help="VNet in the same resource group"),
    Field("subnet", "Existing subnet name", default="snet-app", pattern=NAME_80, help=NAME_80_HELP),
    Field("public_ip", "Add a public IP", "bool", False, help="Leave off; use Bastion or a VPN to connect."),
    Field("disk", "OS disk type", "choice", "StandardSSD_LRS", ("StandardSSD_LRS", "Premium_LRS", "Standard_LRS")),
    TAGS,
]
SSH_KEY = Param("adminSshPublicKey", "SSH public key for the admin user")


def vm_arm(v):
    n = v["name"]
    pip = Ref("pip", "Microsoft.Network/publicIPAddresses", f"{n}-pip")
    nic = Ref("nic", "Microsoft.Network/networkInterfaces", f"{n}-nic")
    out = []
    if v["public_ip"]:
        r = base(v, "pip", pip.type, NET_API, pip.name)
        r["sku"] = {"name": "Standard"}
        r["properties"] = {"publicIPAllocationMethod": "Static"}
        out.append(r)
    r = base(v, "nic", nic.type, NET_API, nic.name)
    r["properties"] = {"ipConfigurations": [{"name": "ipconfig1", "properties": {
        "privateIPAllocationMethod": "Dynamic",
        "subnet": {"id": Ref("subnet", "Microsoft.Network/virtualNetworks/subnets", f"{v['vnet']}/{v['subnet']}", True)},
        "publicIPAddress": {"id": pip} if v["public_ip"] else None}}]}
    out.append(r)
    pub, offer, sku = IMAGES[v["image"]]
    user = Param("adminUsername", "Admin username", default=v["user"])
    r = base(v, "vm", "Microsoft.Compute/virtualMachines", "2024-03-01")
    r["properties"] = {
        "hardwareProfile": {"vmSize": v["size"]},
        "osProfile": {"computerName": n[:64], "adminUsername": user, "linuxConfiguration": {
            "disablePasswordAuthentication": True,
            "ssh": {"publicKeys": [{"keyData": SSH_KEY, "path": Expr(
                "format('/home/{0}/.ssh/authorized_keys', parameters('adminUsername'))",
                "'/home/${adminUsername}/.ssh/authorized_keys'")}]}}},
        "storageProfile": {
            "imageReference": {"publisher": pub, "offer": offer, "sku": sku, "version": "latest"},
            "osDisk": {"createOption": "FromImage", "managedDisk": {"storageAccountType": v["disk"]}}},
        "networkProfile": {"networkInterfaces": [{"id": nic}]},
    }
    out.append(r)
    return out


def vm_tf(v):
    n = v["name"]
    pub, offer, sku = IMAGES[v["image"]]
    out = [("variable", "admin_username", None, {"type": Raw("string"), "description": "Admin username",
                                                  "default": v["user"]}),
           ("variable", "admin_ssh_public_key", None, {"type": Raw("string"), "description": SSH_KEY.description}),
           ("data", "azurerm_subnet", "this", {"name": v["subnet"], "virtual_network_name": v["vnet"],
                                               "resource_group_name": v["rg"]})]
    if v["public_ip"]:
        out.append(("resource", "azurerm_public_ip", "this", _tf_tags_last({
            **tf_common(v, f"{n}-pip"), "allocation_method": "Static", "sku": "Standard"})))
    out.append(("resource", "azurerm_network_interface", "this", _tf_tags_last({
        **tf_common(v, f"{n}-nic"), "ip_configuration": Block(
            name="ipconfig1", subnet_id=Raw("data.azurerm_subnet.this.id"), private_ip_address_allocation="Dynamic",
            public_ip_address_id=Raw("azurerm_public_ip.this.id") if v["public_ip"] else None)})))
    out.append(("resource", "azurerm_linux_virtual_machine", "this", _tf_tags_last({
        **tf_common(v), "size": v["size"], "admin_username": Raw("var.admin_username"),
        "network_interface_ids": [Raw("azurerm_network_interface.this.id")],
        "disable_password_authentication": True,
        "admin_ssh_key": Block(username=Raw("var.admin_username"), public_key=Raw("var.admin_ssh_public_key")),
        "os_disk": Block(caching="ReadWrite", storage_account_type=v["disk"]),
        "source_image_reference": Block(publisher=pub, offer=offer, sku=sku, version="latest")})))
    return out


# ---------------------------------------------------------------- 8. App Service (Linux web app)

STACKS = {"PYTHON|3.12": ("python_version", "3.12"), "NODE|20-lts": ("node_version", "20-lts"),
          "DOTNETCORE|8.0": ("dotnet_version", "8.0")}

app_fields = common("Web app name", "app-goose-dev", r"[A-Za-z0-9][A-Za-z0-9-]{0,58}[A-Za-z0-9]",
                    "2-60 letters, numbers, -; globally unique") + [
    Field("plan_sku", "App Service plan SKU", "choice", "B1", ("B1", "B2", "S1", "P0v3", "P1v3")),
    Field("stack", "Runtime stack", "choice", "PYTHON|3.12", tuple(STACKS)),
    Field("always_on", "Always on", "bool", True),
    Field("identity", "System-assigned managed identity", "bool", True),
    TAGS,
]


def app_arm(v):
    plan = Ref("plan", "Microsoft.Web/serverfarms", f"{v['name']}-plan")
    p = base(v, "plan", plan.type, "2022-09-01", plan.name)
    p["sku"], p["kind"], p["properties"] = {"name": v["plan_sku"]}, "linux", {"reserved": True}
    s = base(v, "site", "Microsoft.Web/sites", "2022-09-01")
    s["kind"] = "app,linux"
    s["identity"] = {"type": "SystemAssigned"} if v["identity"] else None
    s["properties"] = {"serverFarmId": plan, "httpsOnly": True, "siteConfig": {
        "linuxFxVersion": v["stack"], "minTlsVersion": "1.2", "ftpsState": "Disabled", "alwaysOn": v["always_on"]}}
    return [p, s]


def app_tf(v):
    key, ver = STACKS[v["stack"]]
    return [
        ("resource", "azurerm_service_plan", "this", _tf_tags_last({
            **tf_common(v, f"{v['name']}-plan"), "os_type": "Linux", "sku_name": v["plan_sku"]})),
        ("resource", "azurerm_linux_web_app", "this", _tf_tags_last({
            **tf_common(v), "service_plan_id": Raw("azurerm_service_plan.this.id"), "https_only": True,
            "identity": Block(type="SystemAssigned") if v["identity"] else None,
            "site_config": Block(always_on=v["always_on"], minimum_tls_version="1.2", ftps_state="Disabled",
                                 application_stack=Block({key: ver}))})),
    ]


# ---------------------------------------------------------------- 9. Log Analytics + Sentinel

law_fields = common("Workspace name", "log-goose-dev", r"[A-Za-z0-9][A-Za-z0-9-]{2,61}[A-Za-z0-9]",
                    "4-63 letters, numbers, -; start and end with a letter or number") + [
    Field("retention", "Retention (days)", "int", 90, rng=(30, 730)),
    Field("cap", "Daily cap in GB (blank = no cap)", "int", "", required=False, rng=(1, 10000)),
    Field("sentinel", "Turn on Microsoft Sentinel", "bool", True),
    TAGS,
]


def law_arm(v):
    w = base(v, "law", "Microsoft.OperationalInsights/workspaces", "2022-10-01")
    w["properties"] = {"sku": {"name": "PerGB2018"}, "retentionInDays": v["retention"],
                       "workspaceCapping": {"dailyQuotaGb": v["cap"]} if v["cap"] else None}
    out = [w]
    if v["sentinel"]:
        out.append({"sym": "sentinel", "type": "Microsoft.SecurityInsights/onboardingStates",
                    "apiVersion": "2024-03-01", "name": "default",
                    "scope": Ref("law", w["type"], v["name"]), "properties": {}})
    return out


def law_tf(v):
    out = [("resource", "azurerm_log_analytics_workspace", "this", _tf_tags_last({
        **tf_common(v), "sku": "PerGB2018", "retention_in_days": v["retention"], "daily_quota_gb": v["cap"]}))]
    if v["sentinel"]:
        out.append(("resource", "azurerm_sentinel_log_analytics_workspace_onboarding", "this",
                    {"workspace_id": Raw("azurerm_log_analytics_workspace.this.id")}))
    return out


# ---------------------------------------------------------------- 10. Azure SQL

DB_SKUS = {"Basic": "Basic", "S0": "Standard", "S1": "Standard", "S2": "Standard", "P1": "Premium"}
RESERVED_SQL = {"admin", "administrator", "sa", "root", "dbmanager", "loginmanager", "dbo", "guest", "public"}

sql_fields = common("SQL server name", "sql-goose-dev", r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]",
                    "3-63 lowercase letters, numbers, -; globally unique") + [
    Field("db", "Database name", default="sqldb-goose", pattern=r"[A-Za-z0-9_-]{1,128}",
          help="1-128 letters, numbers, _ -"),
    Field("login", "Admin login", default="gooseadmin", pattern=r"[A-Za-z][A-Za-z0-9_]{0,127}",
          help="start with a letter; letters, numbers, _",
          check=lambda s: f"{s!r} is reserved" if s.lower() in RESERVED_SQL else None),
    Field("db_sku", "Database SKU", "choice", "S0", tuple(DB_SKUS)),
    Field("public_network", "Allow public network access", "bool", False,
          help="Off = reach it through a private endpoint only."),
    TAGS,
]
SQL_PW = Param("sqlAdminPassword", "SQL admin password", secure=True)


def sql_arm(v):
    srv = Ref("sql", "Microsoft.Sql/servers", v["name"])
    s = base(v, "sql", srv.type, "2021-11-01")
    s["properties"] = {"administratorLogin": v["login"], "administratorLoginPassword": SQL_PW, "version": "12.0",
                       "minimalTlsVersion": "1.2",
                       "publicNetworkAccess": "Enabled" if v["public_network"] else "Disabled"}
    d = base(v, "db", "Microsoft.Sql/servers/databases", "2021-11-01", v["db"])
    d["parent"] = srv
    d["sku"] = {"name": v["db_sku"], "tier": DB_SKUS[v["db_sku"]]}
    return [s, d]


def sql_tf(v):
    return [
        ("variable", "sql_admin_password", None, {"type": Raw("string"), "sensitive": True,
                                                   "description": SQL_PW.description}),
        ("resource", "azurerm_mssql_server", "this", _tf_tags_last({
            **tf_common(v), "version": "12.0", "administrator_login": v["login"],
            "administrator_login_password": Raw("var.sql_admin_password"), "minimum_tls_version": "1.2",
            "public_network_access_enabled": v["public_network"]})),
        ("resource", "azurerm_mssql_database", "this", _tf_tags_last({
            "name": v["db"], "server_id": Raw("azurerm_mssql_server.this.id"), "sku_name": v["db_sku"],
            "tags": dict(t.split("=", 1) for t in v["tags"]) or None})),
    ]


# ---------------------------------------------------------------- catalog

# ---------------------------------------------------------------- 11. Sentinel scheduled analytics rule

TACTICS = ("Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
           "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement",
           "Collection", "Exfiltration", "CommandAndControl", "Impact")
# Entity type -> identifiers that Sentinel accepts for it.
ENTITIES = {
    "Account": ("Name", "FullName", "NTDomain", "DnsDomain", "UPNSuffix", "Sid", "AadTenantId", "AadUserId",
                "PUID", "IsDomainJoined", "DisplayName", "ObjectGuid", "CloudAppAccountId"),
    "Host": ("DnsDomain", "NTDomain", "HostName", "FullName", "NetBiosName", "AzureID", "OMSAgentID",
             "OSFamily", "OSVersion", "IsDomainJoined"),
    "IP": ("Address",), "URL": ("Url",), "DNS": ("DomainName",), "AzureResource": ("ResourceId",),
    "File": ("Directory", "Name"), "FileHash": ("Algorithm", "Value"),
    "Process": ("ProcessId", "CommandLine", "ElevationToken", "CreationTimeUtc"),
    "CloudApplication": ("AppId", "Name", "InstanceName"),
    "RegistryKey": ("Hive", "Key"), "RegistryValue": ("Name", "Value", "ValueType"),
    "SecurityGroup": ("DistinguishedName", "SID", "ObjectGuid"),
    "Mailbox": ("MailboxPrimaryAddress", "DisplayName", "Upn", "ExternalDirectoryObjectId", "RiskLevel"),
}
DURATIONS = ("PT5M", "PT15M", "PT30M", "PT1H", "PT5H", "PT12H", "P1D", "P7D", "P14D")
SAMPLE_KQL = """SigninLogs
| where ResultType != "0"
| summarize FailedAttempts = count() by UserPrincipalName, IPAddress
| where FailedAttempts > 10"""


def _minutes(s):
    m = re.fullmatch(r"PT([0-9]{1,5})([MH])|P([0-9]{1,2})D", s)
    if not m:
        return None
    return int(m[1]) * (60 if m[2] == "H" else 1) if m[1] else int(m[3]) * 1440


def _duration(lo, hi, hi_text):
    def check(s):
        n = _minutes(s)
        if n is None:
            return f"{s!r} must be an ISO 8601 duration such as PT5M, PT1H or P1D"
        if not lo <= n <= hi:
            return f"{s!r} must be 5 minutes to {hi_text}"
    return check


def _entity(line):
    m = re.fullmatch(r"([A-Za-z]+):([A-Za-z]+)=([A-Za-z_][A-Za-z0-9_]{0,127})", line)
    if not m:
        return f"{line!r} must be Type:Identifier=Column, such as Account:FullName=UserPrincipalName"
    if m[1] not in ENTITIES:
        return f"{m[1]!r} is not an entity type ({', '.join(ENTITIES)})"
    if m[2] not in ENTITIES[m[1]]:
        return f"{m[1]} has no identifier {m[2]!r} (use {', '.join(ENTITIES[m[1]])})"


def _entities(v):
    """Group 'Type:Identifier=Column' lines by entity type, keep order."""
    out = {}
    for line in v["entities"]:
        typ, rest = line.split(":", 1)
        ident, col = rest.split("=", 1)
        out.setdefault(typ, []).append((ident, col))
    return out


def rule_check(v):
    errors, ents = [], _entities(v)
    if len(ents) > 10:
        errors.append("Entity mappings: Sentinel allows at most 10 entity types")
    errors += [f"Entity mappings: {t} has more than 3 identifiers" for t, ids in ents.items() if len(ids) > 3]
    errors += [f"Entity mappings: {t}:{i} is used twice" for t, ids in ents.items()
               for i in {i for i, _ in ids if [x for x, _ in ids].count(i) > 1}]
    return errors


rule_fields = [
    Field("workspace", "Existing Log Analytics workspace (with Sentinel on)", default="log-goose-dev",
          pattern=r"[A-Za-z0-9][A-Za-z0-9-]{2,61}[A-Za-z0-9]", help="4-63 letters, numbers, -"),
    Field("rg", "Workspace resource group", default="rg-goose-dev", pattern=r"[A-Za-z0-9_.()-]{0,89}[A-Za-z0-9_()-]",
          help="1-90 letters, numbers, _ . ( ) -; do not end with ."),
    Field("name", "Rule name", default="Many failed sign-ins from one IP",
          pattern=r"[A-Za-z0-9][A-Za-z0-9 _.,()\[\]:'-]{0,255}",
          help="1-256 letters, numbers, spaces and _ . , ( ) [ ] : ' -"),
    Field("description", "Description", default="More than 10 failed Entra ID sign-ins for one user and IP.",
          required=False, check=lambda s: "must be 5000 characters or fewer" if len(s) > 5000 else None),
    Field("severity", "Severity", "choice", "Medium", ("High", "Medium", "Low", "Informational")),
    Field("query", "KQL query", "code", SAMPLE_KQL,
          check=lambda s: "must be 10000 characters or fewer" if len(s) > 10000 else None,
          help="Columns used in entity mappings must be in the query output."),
    Field("frequency", "Run query every", "choice", "PT1H", DURATIONS, editable=True,
          check=_duration(5, 20160, "14 days"), help="ISO 8601: PT5M = 5 minutes, PT1H = 1 hour, P1D = 1 day"),
    Field("period", "Look up data from the last", "choice", "PT1H", DURATIONS, editable=True,
          check=_duration(5, 20160, "14 days")),
    Field("operator", "Alert when result count is", "choice", "GreaterThan",
          ("GreaterThan", "LessThan", "Equal", "NotEqual")),
    Field("threshold", "Threshold", "int", 0, rng=(0, 10000)),
    Field("tactics", "MITRE ATT&CK tactics", "multi", ["CredentialAccess"], TACTICS, required=False),
    Field("techniques", "MITRE techniques (one per line, such as T1110)", "lines", "T1110", required=False,
          check=lambda s: None if re.fullmatch(r"T[0-9]{4}", s) else f"{s!r} must be like T1110"),
    Field("entities", "Entity mappings (Type:Identifier=Column, one per line)", "lines",
          "Account:FullName=UserPrincipalName\nIP:Address=IPAddress", required=False, check=_entity),
    Field("per_row", "One alert per result row", "bool", False, help="Off = one alert for all results of a run."),
    Field("incident", "Create incidents", "bool", True),
    Field("grouping", "Group related alerts into one incident", "bool", False,
          help="Groups alerts with the same entities within the look-up period."),
    Field("suppress", "Stop the query after an alert", "bool", False),
    Field("suppress_for", "Stop for", "choice", "PT5H", DURATIONS[:7], editable=True,
          check=_duration(5, 1440, "24 hours")),
    Field("enabled", "Rule enabled", "bool", True),
]


def rule_id(v):
    """Stable rule ID: the same workspace and rule name always give the same ID, so a redeploy updates the rule."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"goose-iac/{v['rg'].lower()}/{v['workspace'].lower()}/{v['name']}"))  # Azure names ignore case


def rule_arm(v):
    law = Ref("law", "Microsoft.OperationalInsights/workspaces", v["workspace"], existing=True)
    ents = _entities(v)
    return [
        {"sym": "law", "type": law.type, "apiVersion": "2022-10-01", "name": law.name, "existing": True},
        {"sym": "rule", "type": "Microsoft.SecurityInsights/alertRules", "apiVersion": "2024-03-01",
         "name": rule_id(v), "scope": law, "kind": "Scheduled", "properties": {
             "displayName": v["name"], "description": v["description"], "severity": v["severity"],
             "enabled": v["enabled"], "query": Multiline(v["query"]),
             "queryFrequency": v["frequency"], "queryPeriod": v["period"],
             "triggerOperator": v["operator"], "triggerThreshold": v["threshold"],
             "suppressionEnabled": v["suppress"], "suppressionDuration": v["suppress_for"],
             "tactics": v["tactics"] or None, "techniques": v["techniques"] or None,
             "entityMappings": [{"entityType": t, "fieldMappings": [{"identifier": i, "columnName": c} for i, c in ids]}
                                for t, ids in ents.items()] or None,
             "eventGroupingSettings": {"aggregationKind": "AlertPerResult" if v["per_row"] else "SingleAlert"},
             "incidentConfiguration": {"createIncident": v["incident"], "groupingConfiguration": {
                 "enabled": v["grouping"], "reopenClosedIncident": False, "lookbackDuration": v["period"],
                 "matchingMethod": "AllEntities"}},
         }},
    ]


def rule_tf(v):
    ents = _entities(v)
    return [
        ("data", "azurerm_log_analytics_workspace", "this", {"name": v["workspace"], "resource_group_name": v["rg"]}),
        ("resource", "azurerm_sentinel_alert_rule_scheduled", "this", {
            "name": rule_id(v), "log_analytics_workspace_id": Raw("data.azurerm_log_analytics_workspace.this.id"),
            "display_name": v["name"], "description": v["description"], "severity": v["severity"],
            "enabled": v["enabled"], "query": Multiline(v["query"]),
            "query_frequency": v["frequency"], "query_period": v["period"],
            "trigger_operator": v["operator"], "trigger_threshold": v["threshold"],
            "suppression_enabled": v["suppress"], "suppression_duration": v["suppress_for"],
            "tactics": v["tactics"] or None, "techniques": v["techniques"] or None,
            "event_grouping": Block(aggregation_method="AlertPerResult" if v["per_row"] else "SingleAlert"),
            "incident": Block(create_incident_enabled=v["incident"], grouping=Block(
                enabled=v["grouping"], lookback_duration=v["period"], reopen_closed_incidents=False,
                entity_matching_method="AllEntities")),
            "entity_mapping": [Block(entity_type=t, field_mapping=[Block(identifier=i, column_name=c) for i, c in ids])
                               for t, ids in ents.items()] or None,
        }),
    ]


# ---------------------------------------------------------------- 12-15. Azure Monitor: action group and alert rules

RG_PAT, RG_HELP = r"[A-Za-z0-9_.()-]{0,89}[A-Za-z0-9_()-]", "1-90 letters, numbers, _ . ( ) -; do not end with ."
ALERT_NAME = r"[A-Za-z0-9]([A-Za-z0-9 _.()-]{0,258}[A-Za-z0-9_)])?"
ALERT_NAME_HELP = "1-260 letters, numbers, spaces and _ . ( ) -"
AG_TYPE = "Microsoft.Insights/actionGroups"
SEVERITIES = ("0", "1", "2", "3", "4")
SEV_HELP = "0 = Critical, 1 = Error, 2 = Warning, 3 = Informational, 4 = Verbose"
OPERATORS = ("GreaterThan", "GreaterThanOrEqual", "LessThan", "LessThanOrEqual", "Equal")


def tf_id(typ, rg, name):
    """Terraform expression for the ID of an existing resource in this subscription. User values go through q()."""
    return Raw('format("/subscriptions/%s/resourceGroups/%s/providers/%s/%s", '
               f"data.azurerm_client_config.current.subscription_id, {q(rg)}, {q(typ)}, {q(name)})")


TF_CLIENT = ("data", "azurerm_client_config", "current", {})


def _number(s):
    """Threshold: an int, or a decimal that each format writes as a number (Bicep has no decimal literals)."""
    if re.fullmatch(r"-?[0-9]{1,12}", s):
        return int(s)
    return Expr(f"json('{s}')", f"json('{s}')")


def _tf_number(s):
    return Raw(s)  # validated by NUMBER_PAT: digits, one optional '.' and sign only


NUMBER_PAT = r"-?(0|[1-9][0-9]{0,11})(\.[0-9]{1,6})?"  # no leading zeros: strict JSON rejects them


def _no_ag_warning(v):
    return None if v["action_group"] else "no action group, so this alert notifies nobody."
ACTION_GROUP = Field("action_group", "Existing action group name (same resource group, optional)", required=False,
                     pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,259}", help="Blank = the alert fires with no notification.")


def _ag_ref(v):
    return Ref("ag", AG_TYPE, v["action_group"], existing=True) if v["action_group"] else None


def _window_check(v):
    if _minutes(v["window"]) < _minutes(v["frequency"]):
        return ["Look-back window must be the same as or longer than the check frequency"]
    return []


# 12. Action group
ag_fields = [
    Field("name", "Action group name", default="ag-goose-secops", pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,259}",
          help="1-260 letters, numbers, _ . -"),
    Field("rg", "Resource group", default="rg-goose-dev", pattern=RG_PAT, help=RG_HELP),
    Field("short", "Short name (in SMS and email)", default="GooseSecOps", pattern=r"[A-Za-z0-9 _-]{1,12}",
          help="1-12 letters, numbers, spaces, _ -"),
    Field("emails", "Email receivers (one address per line)", "lines", "secops@example.com",
          help="Replace the example address with a team mailbox. Do not use personal addresses in a shared repo.",
          check=lambda s: None if re.fullmatch(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}", s)
          else f"{s!r} is not an email address"),
    TAGS,
]


def _receivers(v):
    return [(f"email{i + 1}", e) for i, e in enumerate(v["emails"])]


def ag_arm(v):
    r = base({**v, "location": "Global"}, "ag", AG_TYPE, "2023-01-01")
    r["properties"] = {"groupShortName": v["short"], "enabled": True, "emailReceivers": [
        {"name": n, "emailAddress": e, "useCommonAlertSchema": True} for n, e in _receivers(v)]}
    return [r]


def ag_tf(v):
    return [("resource", "azurerm_monitor_action_group", "this", _tf_tags_last({
        "name": v["name"], "resource_group_name": v["rg"], "short_name": v["short"],
        "email_receiver": [Block(name=n, email_address=e, use_common_alert_schema=True) for n, e in _receivers(v)],
        "tags": dict(t.split("=", 1) for t in v["tags"]) or None}))]


# 13. Metric alert
METRIC_TARGETS = {  # resource type -> common metrics
    "Microsoft.Compute/virtualMachines": ("Percentage CPU", "Available Memory Bytes", "Network In Total"),
    "Microsoft.Storage/storageAccounts": ("Availability", "Transactions", "UsedCapacity"),
    "Microsoft.KeyVault/vaults": ("Availability", "ServiceApiHit", "ServiceApiLatency"),
    "Microsoft.Web/sites": ("Http5xx", "Http4xx", "HttpResponseTime"),
    "Microsoft.Network/publicIPAddresses": ("IfUnderDDoSAttack", "PacketsInDDoS", "VipAvailability"),
}
METRIC_FREQ = ("PT1M", "PT5M", "PT15M", "PT30M", "PT1H")
METRIC_WINDOW = ("PT1M", "PT5M", "PT15M", "PT30M", "PT1H", "PT6H", "PT12H", "P1D")

metric_fields = [
    Field("name", "Alert rule name", default="High CPU on vm-goose-dev", pattern=ALERT_NAME, help=ALERT_NAME_HELP),
    Field("rg", "Resource group (alert rule and action group)", default="rg-goose-dev", pattern=RG_PAT, help=RG_HELP),
    Field("description", "Description", default="CPU above 90% for 15 minutes.", required=False,
          check=lambda s: "must be 2048 characters or fewer" if len(s) > 2048 else None),
    Field("severity", "Severity", "choice", "2", SEVERITIES, help=SEV_HELP),
    Field("target_type", "Target resource type", "choice", "Microsoft.Compute/virtualMachines", tuple(METRIC_TARGETS)),
    Field("target", "Existing target resource name", default="vm-goose-dev", pattern=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}",
          help="1-80 letters, numbers, _ . -"),
    Field("target_rg", "Target resource group", default="rg-goose-dev", pattern=RG_PAT, help=RG_HELP),
    Field("metric", "Metric name", "choice", "Percentage CPU",
          tuple(dict.fromkeys(m for ms in METRIC_TARGETS.values() for m in ms)), editable=True,
          pattern=r"[A-Za-z0-9][A-Za-z0-9 _./-]{0,99}", help="As Azure Monitor shows it, such as Percentage CPU"),
    Field("aggregation", "Aggregation", "choice", "Average", ("Average", "Minimum", "Maximum", "Total", "Count")),
    Field("operator", "Operator", "choice", "GreaterThan", OPERATORS[:4]),
    Field("threshold", "Threshold", default="90", pattern=NUMBER_PAT, help="a number, such as 90 or 99.9"),
    Field("frequency", "Check every", "choice", "PT5M", METRIC_FREQ),
    Field("window", "Look-back window", "choice", "PT15M", METRIC_WINDOW),
    ACTION_GROUP,
    Field("auto_resolve", "Resolve the alert automatically", "bool", True),
    Field("enabled", "Rule enabled", "bool", True),
    TAGS,
]


def metric_arm(v):
    target = Ref("target", v["target_type"], v["target"], existing=True, rg=v["target_rg"])
    ag = _ag_ref(v)
    r = base({**v, "location": "global"}, "alert", "Microsoft.Insights/metricAlerts", "2018-03-01")
    r["properties"] = {
        "description": v["description"], "severity": int(v["severity"]), "enabled": v["enabled"],
        "scopes": [target], "evaluationFrequency": v["frequency"], "windowSize": v["window"],
        "criteria": {"odata.type": "Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria", "allOf": [{
            "name": "Metric1", "criterionType": "StaticThresholdCriterion", "metricNamespace": v["target_type"],
            "metricName": v["metric"], "operator": v["operator"], "threshold": _number(v["threshold"]),
            "timeAggregation": v["aggregation"]}]},
        "autoMitigate": v["auto_resolve"],
        "actions": [{"actionGroupId": ag}] if ag else None,
    }
    return [r]


def metric_tf(v):
    return [TF_CLIENT, ("resource", "azurerm_monitor_metric_alert", "this", _tf_tags_last({
        "name": v["name"], "resource_group_name": v["rg"],
        "scopes": [tf_id(v["target_type"], v["target_rg"], v["target"])],
        "description": v["description"], "severity": int(v["severity"]), "enabled": v["enabled"],
        "frequency": v["frequency"], "window_size": v["window"], "auto_mitigate": v["auto_resolve"],
        "criteria": Block(metric_namespace=v["target_type"], metric_name=v["metric"], aggregation=v["aggregation"],
                          operator=v["operator"], threshold=_tf_number(v["threshold"])),
        "action": Block(action_group_id=tf_id(AG_TYPE, v["rg"], v["action_group"])) if v["action_group"] else None,
        "tags": dict(t.split("=", 1) for t in v["tags"]) or None}))]


# 14. Log search alert (KQL)
LOG_FREQ = ("PT1M", "PT5M", "PT10M", "PT15M", "PT30M", "PT45M", "PT1H", "PT2H", "PT3H", "PT4H", "PT5H", "PT6H", "P1D")
LOG_WINDOW = ("PT5M", "PT10M", "PT15M", "PT30M", "PT45M", "PT1H", "PT2H", "PT3H", "PT4H", "PT5H", "PT6H", "P1D", "P2D")
LOG_KQL = """AzureActivity
| where OperationNameValue =~ "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"
| where ActivityStatusValue == "Success\""""

log_fields = [
    Field("name", "Alert rule name", default="Role assignment created", pattern=ALERT_NAME, help=ALERT_NAME_HELP),
    Field("rg", "Resource group (alert rule and action group)", default="rg-goose-dev", pattern=RG_PAT, help=RG_HELP),
    Field("location", "Location (same as the workspace)", "choice", "eastus", LOCATIONS, editable=True,
          pattern=r"[a-z0-9]+", help="Azure region short name, such as eastus"),
    Field("description", "Description", default="A new Azure role assignment was created.", required=False,
          check=lambda s: "must be 2048 characters or fewer" if len(s) > 2048 else None),
    Field("severity", "Severity", "choice", "2", SEVERITIES, help=SEV_HELP),
    Field("workspace", "Existing Log Analytics workspace", default="log-goose-dev",
          pattern=r"[A-Za-z0-9][A-Za-z0-9-]{2,61}[A-Za-z0-9]", help="4-63 letters, numbers, -"),
    Field("workspace_rg", "Workspace resource group", default="rg-goose-dev", pattern=RG_PAT, help=RG_HELP),
    Field("query", "KQL query", "code", LOG_KQL,
          check=lambda s: "must be 10000 characters or fewer" if len(s) > 10000 else None,
          help="The alert counts the result rows."),
    Field("operator", "Alert when row count is", "choice", "GreaterThan", OPERATORS),
    Field("threshold", "Threshold", "int", 0, rng=(0, 1000000)),
    Field("frequency", "Check every", "choice", "PT5M", LOG_FREQ),
    Field("window", "Look-back window", "choice", "PT5M", LOG_WINDOW),
    ACTION_GROUP,
    Field("auto_resolve", "Resolve the alert automatically", "bool", False),
    Field("enabled", "Rule enabled", "bool", True),
    TAGS,
]


def log_arm(v):
    ws = Ref("ws", "Microsoft.OperationalInsights/workspaces", v["workspace"], existing=True, rg=v["workspace_rg"])
    ag = _ag_ref(v)
    r = base(v, "alert", "Microsoft.Insights/scheduledQueryRules", "2023-12-01")
    r["kind"] = "LogAlert"
    r["properties"] = {
        "displayName": v["name"], "description": v["description"], "severity": int(v["severity"]),
        "enabled": v["enabled"], "scopes": [ws], "evaluationFrequency": v["frequency"], "windowSize": v["window"],
        "criteria": {"allOf": [{"query": Multiline(v["query"]), "timeAggregation": "Count",
                                "operator": v["operator"], "threshold": v["threshold"],
                                "failingPeriods": {"numberOfEvaluationPeriods": 1, "minFailingPeriodsToAlert": 1}}]},
        "autoMitigate": v["auto_resolve"],
        "actions": {"actionGroups": [ag]} if ag else None,
    }
    return [r]


def log_tf(v):
    return [TF_CLIENT, ("resource", "azurerm_monitor_scheduled_query_rules_alert_v2", "this", _tf_tags_last({
        **tf_common(v), "display_name": v["name"], "description": v["description"],
        "severity": int(v["severity"]), "enabled": v["enabled"],
        "scopes": [tf_id("Microsoft.OperationalInsights/workspaces", v["workspace_rg"], v["workspace"])],
        "evaluation_frequency": v["frequency"], "window_duration": v["window"],
        "auto_mitigation_enabled": v["auto_resolve"],
        "criteria": Block(query=Multiline(v["query"]), time_aggregation_method="Count", operator=v["operator"],
                          threshold=v["threshold"], failing_periods=Block(
                              minimum_failing_periods_to_trigger_alert=1, number_of_evaluation_periods=1)),
        "action": Block(action_groups=[tf_id(AG_TYPE, v["rg"], v["action_group"])]) if v["action_group"] else None,
    }))]


# 15. Activity log alert (security-relevant control-plane operations)
OPERATIONS = (
    "Microsoft.Authorization/roleAssignments/write",
    "Microsoft.Authorization/roleAssignments/delete",
    "Microsoft.Authorization/policyAssignments/delete",
    "Microsoft.Network/networkSecurityGroups/securityRules/write",
    "Microsoft.Network/networkSecurityGroups/securityRules/delete",
    "Microsoft.Network/networkSecurityGroups/write",  # inline rules and whole-NSG changes
    "Microsoft.Network/networkSecurityGroups/delete",
    "Microsoft.KeyVault/vaults/delete",
    "Microsoft.KeyVault/vaults/write",
    "Microsoft.Storage/storageAccounts/listKeys/action",
    "Microsoft.Sql/servers/firewallRules/write",
    "Microsoft.Security/securityContacts/delete",
)

activity_fields = [
    Field("name", "Alert rule name", default="NSG rule changed", pattern=ALERT_NAME, help=ALERT_NAME_HELP),
    Field("rg", "Resource group (alert rule and action group)", default="rg-goose-dev", pattern=RG_PAT, help=RG_HELP),
    Field("description", "Description", default="Someone created or changed an NSG security rule.", required=False,
          check=lambda s: "must be 2048 characters or fewer" if len(s) > 2048 else None),
    Field("operation", "Operation", "choice", OPERATIONS[3], OPERATIONS, editable=True,
          pattern=r"Microsoft\.[A-Za-z]+(/[A-Za-z]+){1,6}", help="Resource provider operation, such as "
          "Microsoft.Network/networkSecurityGroups/securityRules/write"),
    Field("only_rg", "Only in this resource group (blank = whole subscription)", required=False, pattern=RG_PAT,
          help=RG_HELP),
    Field("succeeded", "Only successful operations", "bool", True),
    ACTION_GROUP,
    Field("enabled", "Rule enabled", "bool", True),
    TAGS,
]


def activity_arm(v):
    ag = _ag_ref(v)
    cond = [{"field": "category", "equals": "Administrative"},
            {"field": "operationName", "equals": v["operation"]}]
    if v["only_rg"]:
        cond.append({"field": "resourceGroup", "equals": v["only_rg"]})
    if v["succeeded"]:
        cond.append({"field": "status", "equals": "Succeeded"})
    r = base({**v, "location": "Global"}, "alert", "Microsoft.Insights/activityLogAlerts", "2020-10-01")
    r["properties"] = {"description": v["description"], "enabled": v["enabled"],
                       "scopes": [Expr("subscription().id", "subscription().id")],
                       "condition": {"allOf": cond},
                       "actions": {"actionGroups": [{"actionGroupId": ag}] if ag else []}}
    return [r]


def activity_tf(v):
    return [TF_CLIENT, ("resource", "azurerm_monitor_activity_log_alert", "this", _tf_tags_last({
        "name": v["name"], "resource_group_name": v["rg"], "location": "global",
        "scopes": [Raw('format("/subscriptions/%s", data.azurerm_client_config.current.subscription_id)')],
        "description": v["description"], "enabled": v["enabled"],
        "criteria": Block(category="Administrative", operation_name=v["operation"],
                          resource_group=v["only_rg"], status="Succeeded" if v["succeeded"] else None),
        "action": Block(action_group_id=tf_id(AG_TYPE, v["rg"], v["action_group"])) if v["action_group"] else None,
        "tags": dict(t.split("=", 1) for t in v["tags"]) or None}))]


CATALOG = [
    Resource("Resource Group", "Management", rg_fields, rg_arm, rg_tf, scope="subscription",
             notes="Bicep/ARM deploy at subscription scope (az deployment sub create)."),
    Resource("Virtual Network", "Networking", vnet_fields, vnet_arm, vnet_tf, check=vnet_check),
    Resource("Network Security Group", "Networking", nsg_fields, nsg_arm, nsg_tf, check=nsg_check),
    Resource("Public IP Address", "Networking", pip_fields, pip_arm, pip_tf),
    Resource("Linux Virtual Machine", "Compute", vm_fields, vm_arm, vm_tf,
             notes="Uses an existing VNet/subnet. SSH key is a deploy-time parameter; password login is off."),
    Resource("App Service (Linux Web App)", "Web", app_fields, app_arm, app_tf,
             notes="Creates the plan and the app. HTTPS only, TLS 1.2, FTP off."),
    Resource("Storage Account", "Storage", sa_fields, sa_arm, sa_tf, notes="HTTPS only, TLS 1.2."),
    Resource("Azure SQL Database", "Databases", sql_fields, sql_arm, sql_tf,
             notes="Creates the server and one database. Password is a secure deploy-time parameter."),
    Resource("Key Vault", "Security", kv_fields, kv_arm, kv_tf, check=kv_check),
    Resource("Log Analytics Workspace", "Monitoring", law_fields, law_arm, law_tf,
             notes="Optionally onboards Microsoft Sentinel."),
    Resource("Analytics Rule (Scheduled)", "Microsoft Sentinel", rule_fields, rule_arm, rule_tf, check=rule_check,
             notes="Adds a scheduled analytics rule to a workspace that already has Sentinel on. "
                   "The rule ID comes from the workspace and rule name, so a redeploy updates the same rule."),
    Resource("Action Group (email)", "Azure Monitor Alerts", ag_fields, ag_arm, ag_tf,
             check=lambda v: [f"Email receivers: {e} is in the list more than once"
                              for e in sorted({e.lower() for e in v["emails"]
                                               if [x.lower() for x in v["emails"]].count(e.lower()) > 1})]
             + (["Email receivers: Azure allows at most 1000"] if len(v["emails"]) > 1000 else []),
             notes="Who gets told when an alert fires. Alert rules refer to it by name."),
    Resource("Metric Alert", "Azure Monitor Alerts", metric_fields, metric_arm, metric_tf, check=_window_check,
             warn=_no_ag_warning, notes="Watches one metric of an existing resource."),
    Resource("Log Search Alert (KQL)", "Azure Monitor Alerts", log_fields, log_arm, log_tf, check=_window_check,
             warn=_no_ag_warning, notes="Runs a KQL query on a workspace and alerts on the row count."),
    Resource("Activity Log Alert", "Azure Monitor Alerts", activity_fields, activity_arm, activity_tf,
             warn=_no_ag_warning,
             notes="Alerts on a control-plane operation in the subscription, such as a role assignment."),
]


def defaults(res):
    return {f.key: f.default for f in res.fields}
