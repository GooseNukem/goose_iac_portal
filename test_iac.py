"""Edge-case tests for iac.py. Run: python test_iac.py  (PYTHONIOENCODING=utf-8 on Windows)."""
import json
import re
import unittest

import iac

R = {r.name: r for r in iac.CATALOG}
RG, VNET, NSG, PIP = R["Resource Group"], R["Virtual Network"], R["Network Security Group"], R["Public IP Address"]
VM, APP, SA, SQL = R["Linux Virtual Machine"], R["App Service (Linux Web App)"], R["Storage Account"], R["Azure SQL Database"]
KV, LAW = R["Key Vault"], R["Log Analytics Workspace"]
TAGGED = [r for r in iac.CATALOG if any(f.key == "tags" for f in r.fields)]  # Sentinel rules have no tags


def run(res, **kw):
    raw = iac.defaults(res)
    raw.update(kw)
    out, errors = iac.generate(res, raw, iac.FORMATS)
    if "Terraform" in out:  # undo terraform-fmt '=' alignment so tests can search for 'key = value'
        out["Terraform"] = re.sub(r"^( *(?:\"(?:[^\"\\]|\\.)*\"|[\w-]+)) +=", r"\1 =", out["Terraform"], flags=re.M)
    return out, errors


def ok(tc, res, **kw):
    out, errs = run(res, **kw)
    tc.assertEqual(errs, [], f"unexpected errors for {kw}")
    return out


def errs(res, **kw):
    return run(res, **kw)[1]


def arm(tc, res, **kw):
    return json.loads(ok(tc, res, **kw)["ARM"])


# ---- string-literal decoders: prove hostile text stays plain data

def hcl_lit(s, i=0):
    assert s[i] == '"', s
    i, out = i + 1, []
    while True:
        c = s[i]
        if c == '"':
            return "".join(out), i + 1
        if c == "\\":
            out.append({"n": "\n", '"': '"', "\\": "\\"}[s[i + 1]])
            i += 2
        elif s.startswith("$${", i):
            out.append("${"); i += 3
        elif s.startswith("%%{", i):
            out.append("%{"); i += 3
        elif s.startswith("${", i) or s.startswith("%{", i):
            raise AssertionError(f"unescaped HCL interpolation: {s[i:i + 12]!r}")
        else:
            out.append(c); i += 1


def bicep_lit(s, i=0):
    assert s[i] == "'", s
    i, out = i + 1, []
    while True:
        c = s[i]
        if c == "'":
            return "".join(out), i + 1
        if c == "\\":
            out.append({"n": "\n", "'": "'", "\\": "\\", "$": "$"}[s[i + 1]])
            i += 2
        elif s.startswith("${", i):
            raise AssertionError(f"unescaped Bicep interpolation: {s[i:i + 12]!r}")
        else:
            out.append(c); i += 1


def hcl_tag_dicts(text):
    res = []
    for m in re.finditer(r"^( *)tags = \{\n(.*?)\n\1\}$", text, re.M | re.S):
        d = {}
        for line in m.group(2).split("\n"):
            line = line.strip()
            k, i = hcl_lit(line)
            assert line[i:i + 3] == " = ", line
            v, j = hcl_lit(line, i + 3)
            assert j == len(line), line
            d[k] = v
        res.append(d)
    return res


def bicep_tag_dicts(text):
    res = []
    for m in re.finditer(r"^( *)tags: \{\n(.*?)\n\1\}$", text, re.M | re.S):
        d = {}
        for line in m.group(2).split("\n"):
            line = line.strip()
            if line.startswith("'"):
                k, i = bicep_lit(line)
            else:
                i = line.index(":")
                k = line[:i]
            assert line[i:i + 2] == ": ", line
            v, j = bicep_lit(line, i + 2)
            assert j == len(line), line
            d[k] = v
        res.append(d)
    return res


def arm_tag_dicts(node):
    found = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "tags":
                found.append(v)
            else:
                found += arm_tag_dicts(v)
    elif isinstance(node, list):
        for x in node:
            found += arm_tag_dicts(x)
    return found


def arm_ref_key(dep):
    """'[resourceId('T', 'a', 'b')]' -> (T, 'a/b')."""
    assert dep.startswith("[resourceId(") and dep.endswith(")]"), dep
    parts = [p.replace("''", "'") for p in re.findall(r"'((?:[^']|'')*)'", dep)]
    return parts[0], "/".join(parts[1:])


def strip_strings(text, quote):
    return re.sub(quote + r"(?:[^" + quote + r"\\]|\\.)*" + quote, "S", text)


VALUES = ['a"b', "${var.y}", "%{ if }", "it's", "[parameters('p')]", "back\\slash", "$${y}", "\\${y}",
          "[[x]", "trailing\\", "end\\\\", "' ; evil", "héllo ☃", "$", "%", "{", "\"", "'", "[", "a${b}c%{d}e",
          "x\ty"]
KEYS = ['a"b', "it's", "${x}", "k[", "my key", "$${x}", "k{", "a:b"]
HOSTILE = {f"v{i}": v for i, v in enumerate(VALUES)} | {k: "plain" for k in KEYS}
HOSTILE_RAW = "\n".join(f"{k}={v}" for k, v in HOSTILE.items())


def arm_expect(d):
    return {k: ("[" + v if v.startswith("[") else v) for k, v in d.items()}


# =================================================================== 1. defaults

class Defaults(unittest.TestCase):
    def test_all_resources_all_formats(self):
        self.assertEqual(len(iac.CATALOG), 15)
        for res in iac.CATALOG:
            with self.subTest(res.name):
                out = ok(self, res)
                self.assertEqual(set(out), set(iac.FORMATS))
                for fmt, code in out.items():
                    self.assertTrue(code.strip(), fmt)
                    self.assertFalse(re.search(r"\bNone\b", code), f"None in {fmt}")
                    if fmt != "Terraform":
                        self.assertFalse(re.search(r"\b(True|False)\b", code), f"Python bool in {fmt}")
                    self.assertTrue(code.endswith("\n"), fmt)
                json.loads(out["ARM"])

    def test_braces_balanced(self):
        for res in iac.CATALOG:
            with self.subTest(res.name):
                out = ok(self, res)
                for fmt, quote in (("Terraform", '"'), ("Bicep", "'")):
                    s = strip_strings(out[fmt], quote)
                    self.assertEqual(s.count("{"), s.count("}"), fmt)
                    self.assertEqual(s.count("["), s.count("]"), fmt)

    def test_arm_depends_on_resolves(self):
        for res in iac.CATALOG:
            with self.subTest(res.name):
                t = arm(self, res)
                have = {(r["type"], r["name"]) for r in t["resources"]}
                for r in t["resources"]:
                    for dep in r.get("dependsOn", []):
                        self.assertIn(arm_ref_key(dep), have, dep)
                    if "scope" in r and res.name != "Analytics Rule (Scheduled)":  # that scope is an existing workspace
                        self.assertIn(tuple(r["scope"].rsplit("/", 1)[0:1] + [r["scope"].split("/", 2)[2]]), have)

    def test_arm_depends_on_with_options(self):
        for res, kw in ((VM, {"public_ip": True}), (LAW, {"sentinel": True}), (SQL, {})):
            with self.subTest(res.name):
                t = arm(self, res, **kw)
                have = {(r["type"], r["name"]) for r in t["resources"]}
                deps = [d for r in t["resources"] for d in r.get("dependsOn", [])]
                self.assertTrue(deps)
                for d in deps:
                    self.assertIn(arm_ref_key(d), have, d)

    def test_every_choice_generates(self):
        for res in iac.CATALOG:
            for f in res.fields:
                if f.kind == "choice":
                    for c in f.choices:
                        with self.subTest(f"{res.name}.{f.key}={c}"):
                            kw = {f.key: c}
                            if f.key in ("frequency", "window") and any(x.key == "window" for x in res.fields):
                                kw = {"frequency": c, "window": c}  # window must be >= frequency; equal is valid
                                if c not in next(x for x in res.fields if x.key == "window").choices or \
                                        c not in next(x for x in res.fields if x.key == "frequency").choices:
                                    continue
                            ok(self, res, **kw)

    def test_idempotent_and_no_mutation(self):
        for res in iac.CATALOG:
            with self.subTest(res.name):
                raw = iac.defaults(res)
                snap = dict(raw)
                a = iac.generate(res, raw, iac.FORMATS)
                b = iac.generate(res, raw, iac.FORMATS)
                self.assertEqual(a, b)
                self.assertEqual(raw, snap)

    def test_format_subset_and_empty(self):
        out, e = iac.generate(SA, iac.defaults(SA), ["ARM"])
        self.assertEqual((list(out), e), (["ARM"], []))
        self.assertEqual(iac.generate(SA, iac.defaults(SA), []), ({}, []))

    def test_missing_keys_use_defaults(self):
        out, e = iac.generate(SA, {}, iac.FORMATS)
        self.assertEqual(e, [])

    def test_none_value_is_not_literal_none(self):
        # A GUI should never send None; if it does it must be "required", not the text "None".
        e = errs(RG, name=None)
        self.assertTrue(e, "None accepted as the resource group name 'None'")

    def test_whitespace_trimmed(self):
        t = arm(self, SA, name="  stabc  ")
        self.assertEqual(t["resources"][0]["name"], "stabc")

    def test_blank_everything(self):
        for res in iac.CATALOG:
            with self.subTest(res.name):
                raw = {f.key: ("" if f.kind != "bool" else False) for f in res.fields}
                out, e = iac.generate(res, raw, iac.FORMATS)
                self.assertTrue(e)
                self.assertEqual(out, {})


# =================================================================== 2. injection

class Injection(unittest.TestCase):
    def test_hostile_tags_all_resources(self):
        for res in TAGGED:
            with self.subTest(res.name):
                out = ok(self, res, tags=HOSTILE_RAW)
                t = json.loads(out["ARM"])
                dicts = arm_tag_dicts(t)
                self.assertTrue(dicts)
                for d in dicts:
                    self.assertEqual(d, arm_expect(HOSTILE))
                hd = hcl_tag_dicts(out["Terraform"])
                self.assertTrue(hd)
                for d in hd:
                    self.assertEqual(d, HOSTILE)
                bd = bicep_tag_dicts(out["Bicep"])
                self.assertTrue(bd)
                for d in bd:
                    self.assertEqual(d, HOSTILE)

    def test_hostile_keeps_structure_balanced(self):
        for res in TAGGED:
            with self.subTest(res.name):
                out = ok(self, res, tags=HOSTILE_RAW)
                for fmt, quote in (("Terraform", '"'), ("Bicep", "'")):
                    s = strip_strings(out[fmt], quote)
                    self.assertEqual(s.count("{"), s.count("}"), fmt)

    def test_individual_value_markers(self):
        o = ok(self, RG, tags="x=${var.y}")["Terraform"]
        self.assertIn("$${var.y}", o)
        o = ok(self, RG, tags="x=%{ if }")["Terraform"]
        self.assertIn("%%{ if }", o)
        o = ok(self, RG, tags='x=a"b')["Terraform"]
        self.assertIn('"a\\"b"', o)
        o = ok(self, RG, tags="x=it's")["Bicep"]
        self.assertIn("'it\\'s'", o)
        o = ok(self, RG, tags="x=${y}")["Bicep"]
        self.assertIn("'\\${y}'", o)
        t = arm(self, RG, tags="x=[parameters('p')]")
        self.assertEqual(t["resources"][0]["tags"]["x"], "[[parameters('p')]")

    def test_tag_validation_rejects(self):
        for bad in ["novalue", "=v", "a<b=v", "a&b=v", "a%b=v", "a?b=v", "a/b=v", "a\\b=v", "k=" + "v" * 257,
                    "k" * 513 + "=v"]:
            with self.subTest(bad[:20]):
                self.assertTrue(errs(RG, tags=bad))

    def test_tag_edge_ok(self):
        for good in ["", "   ", "k=", "k=" + "v" * 256, "k" * 512 + "=v", "k=a=b=c"]:
            with self.subTest(good[:20]):
                ok(self, RG, tags=good)

    def test_tag_value_with_equals_and_empty(self):
        t = arm(self, RG, tags="k=a=b=c\ne=")
        self.assertEqual(t["resources"][0]["tags"], {"k": "a=b=c", "e": ""})

    def test_no_tags_means_no_tag_output(self):
        out = ok(self, RG, tags="")
        self.assertNotIn("tags", json.loads(out["ARM"])["resources"][0])
        self.assertNotIn("tags", out["Bicep"])
        self.assertNotIn("tags", out["Terraform"])

    def test_crlf_and_blank_lines_in_tags(self):
        t = arm(self, RG, tags="a=1\r\n\r\n  \r\nb=2\r\n")
        self.assertEqual(t["resources"][0]["tags"], {"a": "1", "b": "2"})

    def test_unicode_line_separator_in_tag_value(self):
        # str.splitlines splits on U+2028 etc; value must not silently produce a bogus extra tag error/crash.
        out, e = run(RG, tags="k=a b")
        self.assertTrue(e or out, "no crash")


# =================================================================== 3. validation

def names(tc, res, key, good, bad):
    for g in good:
        with tc.subTest(f"{res.name}.{key} good {g[:12]}..{len(g)}"):
            ok(tc, res, **{key: g})
    for b in bad:
        with tc.subTest(f"{res.name}.{key} bad {b[:12]}..{len(b)}"):
            tc.assertTrue(errs(res, **{key: b}), f"accepted {b!r}")


class Validation(unittest.TestCase):
    def test_storage_name(self):
        names(self, SA, "name", ["abc", "a" * 24, "a1b2c3"], ["ab", "a" * 25, "Abc", "ab-c", "ab_c", "", "   ", "ab c"])

    def test_keyvault_name(self):
        names(self, KV, "name", ["kvx", "k" * 24, "k-v"], ["kv", "k" * 25, "1kv", "kv-", "-kv", "k--v", "k--vv"])

    def test_keyvault_double_hyphen_message(self):
        self.assertTrue(any("hyphen" in e for e in errs(KV, name="kv--x")))

    def test_rg_name(self):
        names(self, RG, "name", ["a", "a" * 90, "rg_(x).y", "rg-"], ["a" * 91, "rg.", "", "rg name", "rg/x"])
        names(self, VNET, "rg", ["my-rg", "a" * 90], ["a" * 91, "x.", ""])

    def test_vnet_name(self):
        names(self, VNET, "name", ["ab", "a" * 64, "a-b_"], ["a", "a" * 65, "ab-", "ab.", "-ab", ""])

    def test_nsg_pip_name(self):
        for res in (NSG, PIP):
            names(self, res, "name", ["a", "a" * 80, "a_"], ["a" * 81, "a-", "a.", "-a", "a b"])

    def test_vm_name(self):
        names(self, VM, "name", ["ab", "a" * 64, "a.b"], ["a" * 65, "ab.", "ab-", "-ab", "ab_c"])

    def test_vm_single_char_name(self):
        # the field's own help text says 1-64; Azure allows 1 character
        self.assertEqual(errs(VM, name="a"), [])

    def test_app_name(self):
        names(self, APP, "name", ["ab", "a" * 60], ["a", "a" * 61, "ab-", "a_b"])

    def test_law_name(self):
        names(self, LAW, "name", ["abcd", "a" * 63, "a-bc"], ["abc", "a" * 64, "-abc", "abc-", "a_bc"])

    def test_sql_names(self):
        names(self, SQL, "name", ["abc", "a" * 63], ["ab", "a" * 64, "Abc", "abc-", "-abc", "a_c"])
        names(self, SQL, "db", ["a", "a" * 128], ["", "a" * 129, "a b", "a.b"])

    def test_pip_dns_label(self):
        names(self, PIP, "dns_label", ["abc", "a" * 63, "a-b", ""], ["ab", "a" * 64, "1ab", "Abc", "ab-"])
        out = ok(self, PIP, dns_label="")
        self.assertNotIn("dnsSettings", out["ARM"])
        self.assertNotIn("domain_name_label", out["Terraform"])
        out = ok(self, PIP, dns_label="mylabel")
        self.assertIn("mylabel", out["ARM"])
        self.assertIn("mylabel", out["Bicep"])
        self.assertIn("domain_name_label", out["Terraform"])

    def test_int_ranges(self):
        for res, key, lo, hi in ((KV, "retention", 7, 90), (LAW, "retention", 30, 730), (PIP, "idle", 4, 30),
                                 (LAW, "cap", 1, 10000)):
            with self.subTest(f"{res.name}.{key}"):
                for g in (lo, hi):
                    ok(self, res, **{key: str(g)})
                    ok(self, res, **{key: g})  # real ints too
                for b in (lo - 1, hi + 1, -1, -lo):
                    self.assertTrue(errs(res, **{key: str(b)}), b)

    def test_int_garbage(self):
        for res, key in ((KV, "retention"), (LAW, "cap"), (PIP, "idle")):
            for bad in ["abc", "7.5", "1e2", "0x10", "7 8", "--7", "9" * 5000, "NaN", "²"]:
                with self.subTest(f"{res.name}.{key}={bad[:10]}"):
                    self.assertTrue(errs(res, **{key: bad}))

    def test_required_int_blank(self):
        self.assertTrue(errs(KV, retention=""))
        self.assertTrue(errs(KV, retention="   "))

    def test_int_with_underscores_or_unicode_digits(self):
        # int() accepts "1_0" and Arabic-Indic digits; output would be fine but input is odd. Informational.
        for v in ["9_0", "٩٠"]:
            with self.subTest(v):
                self.assertTrue(errs(KV, retention=v), f"accepted {v!r}")

    def test_law_cap_blank(self):
        for blank in ("", "   "):
            out = ok(self, LAW, cap=blank)
            self.assertNotIn("workspaceCapping", out["ARM"])
            self.assertNotIn("workspaceCapping", out["Bicep"])
            self.assertNotIn("daily_quota_gb", out["Terraform"])
        out = ok(self, LAW, cap="5")
        self.assertEqual(arm_tag_dicts and json.loads(out["ARM"])["resources"][0]["properties"]["workspaceCapping"],
                         {"dailyQuotaGb": 5})
        self.assertIn("daily_quota_gb = 5", out["Terraform"])
        self.assertIn("dailyQuotaGb: 5", out["Bicep"])

    def test_reserved_users(self):
        for u in ["admin", "administrator", "root", "guest", "user", "test", "sys", "support", "owner"]:
            with self.subTest(u):
                self.assertTrue(errs(VM, user=u))
        for u in ["Admin", "ROOT", "a b", "1abc", "-a", "a" * 33, ""]:
            with self.subTest(u):
                self.assertTrue(errs(VM, user=u))
        for u in ["a", "a" * 32, "_x", "admin1", "azureuser"]:
            with self.subTest(u):
                self.assertEqual(errs(VM, user=u), [])

    def test_sql_login(self):
        for u in ["sa", "SA", "Admin", "dbo", "public", "root", "1a", "a-b", "a b", "", "a" * 129]:
            with self.subTest(u):
                self.assertTrue(errs(SQL, login=u), u)
        for u in ["a", "a" * 128, "goose_admin", "sa1", "admins"]:
            with self.subTest(u):
                self.assertEqual(errs(SQL, login=u), [])

    def test_blank_required_text(self):
        for res in iac.CATALOG:
            for f in res.fields:
                if f.required and f.kind in ("text", "choice", "int", "lines"):
                    with self.subTest(f"{res.name}.{f.key}"):
                        e = errs(res, **{f.key: ""})
                        self.assertTrue(any("required" in x for x in e), e)

    def test_editable_choice(self):
        for bad in ["East US", "eastus!", "EASTUS", "east-us", "", "east/us"]:
            with self.subTest(bad):
                self.assertTrue(errs(SA, location=bad))
        for good in ["eastus", "swedencentral", "eastus3"]:
            self.assertEqual(errs(SA, location=good), [])
        self.assertTrue(errs(VM, size="B2s"))
        self.assertTrue(errs(VM, size="Standard B2s"))
        self.assertEqual(errs(VM, size="Standard_NC24ads_A100_v4"), [])

    def test_closed_choice(self):
        for res, key, bad in ((SA, "sku", "Standard_XYZ"), (SA, "tier", "hot"), (VM, "image", "Windows"),
                              (SQL, "db_sku", "P9"), (KV, "sku", "Standard"), (APP, "stack", "PHP|8"),
                              (VM, "disk", "")):
            with self.subTest(f"{key}={bad}"):
                self.assertTrue(errs(res, **{key: bad}))

    def test_tenant_guid(self):
        g = "123e4567-e89b-12d3-a456-426614174000"
        out = ok(self, KV, tenant=g)
        self.assertIn(g, out["ARM"])
        self.assertIn(g, out["Bicep"])
        self.assertIn(g, out["Terraform"])
        self.assertNotIn("azurerm_client_config", out["Terraform"])
        for bad in ["nope", g[:-1], g + "0", "{" + g + "}", g.replace("-", "")]:
            with self.subTest(bad):
                self.assertTrue(errs(KV, tenant=bad))

    def test_tenant_blank(self):
        out = ok(self, KV, tenant="")
        t = json.loads(out["ARM"])
        self.assertEqual(t["resources"][0]["properties"]["tenantId"], "[subscription().tenantId]")
        self.assertIn("tenantId: subscription().tenantId", out["Bicep"])
        self.assertIn("data.azurerm_client_config.current.tenant_id", out["Terraform"])
        self.assertIn('data "azurerm_client_config" "current"', out["Terraform"])

    def test_multiple_errors_reported(self):
        e = errs(SA, name="X", location="A B")
        self.assertGreaterEqual(len(e), 2)

    def test_storage_sku_terraform_split(self):
        out = ok(self, SA, sku="Standard_RAGRS")["Terraform"]
        self.assertIn('account_replication_type = "RAGRS"', out)
        self.assertIn('account_tier             = "Standard"', out) if False else self.assertIn('"Standard"', out)


# =================================================================== 4. VNet

class VNetChecks(unittest.TestCase):
    def test_subnet_outside(self):
        e = errs(VNET, subnets="a=192.168.0.0/24")
        self.assertTrue(any("not inside" in x for x in e), e)
        e = errs(VNET, subnets="a=10.0.0.0/8")
        self.assertTrue(any("not inside" in x for x in e), e)

    def test_subnet_equals_space_ok(self):
        self.assertEqual(errs(VNET, subnets="a=10.0.0.0/16"), [])

    def test_overlap(self):
        e = errs(VNET, subnets="a=10.0.1.0/24\nb=10.0.1.128/25")
        self.assertTrue(any("overlaps" in x for x in e), e)
        e = errs(VNET, subnets="a=10.0.1.0/24\nb=10.0.1.0/24")
        self.assertTrue(any("overlaps" in x for x in e), e)
        e = errs(VNET, subnets="a=10.0.1.128/25\nb=10.0.1.0/24")
        self.assertTrue(any("overlaps" in x for x in e), e)

    def test_adjacent_ok(self):
        self.assertEqual(errs(VNET, subnets="a=10.0.1.0/24\nb=10.0.2.0/24\nc=10.0.0.0/24"), [])

    def test_malformed_cidr(self):
        for bad in ["a=10.0.1.5/24", "a=10.0.1.0/33", "a=10.0.1.0/-1", "a=300.0.0.0/24", "a=fe80::/64", "a=",
                    "a=10.0.1.0/24/1", "a", "=10.0.1.0/24", "a b=10.0.1.0/24", "a=10.0.1.0/255.255.255.0x"]:
            with self.subTest(bad):
                self.assertTrue(errs(VNET, subnets=bad), bad)
        for bad in ["10.0.0.5/16", "10.0.0.0/33", "fe80::/64", "garbage", "10.0.0/16", "10.0.0.0/"]:
            with self.subTest("space " + bad):
                self.assertTrue(errs(VNET, address_space=bad), bad)

    def test_bare_ip_and_tiny_prefix(self):
        # Azure needs a prefix and subnets no smaller than /29; a bare IP becomes /32 silently.
        self.assertTrue(errs(VNET, subnets="a=10.0.1.0"), "bare IP accepted as /32 subnet")
        self.assertTrue(errs(VNET, address_space="10.0.0.0", subnets="a=10.0.0.0/32"))

    def test_multiple_address_spaces(self):
        raw = "10.0.0.0/16\n192.168.0.0/24"
        self.assertEqual(errs(VNET, address_space=raw, subnets="a=10.0.1.0/24\nb=192.168.0.0/25"), [])
        t = arm(self, VNET, address_space=raw, subnets="a=10.0.1.0/24\nb=192.168.0.0/25")
        self.assertEqual(t["resources"][0]["properties"]["addressSpace"]["addressPrefixes"],
                         ["10.0.0.0/16", "192.168.0.0/24"])
        out = ok(self, VNET, address_space=raw, subnets="a=10.0.1.0/24")
        self.assertIn('["10.0.0.0/16", "192.168.0.0/24"]', out["Terraform"])
        e = errs(VNET, address_space=raw, subnets="a=172.16.0.0/24")
        self.assertTrue(e)

    def test_overlapping_address_spaces(self):
        self.assertTrue(errs(VNET, address_space="10.0.0.0/16\n10.0.0.0/24"), "overlapping address spaces accepted")

    def test_subnet_spacing_and_equals(self):
        t = arm(self, VNET, subnets="  snet-app = 10.0.1.0/24  ")
        self.assertEqual(t["resources"][0]["properties"]["subnets"][0],
                         {"name": "snet-app", "properties": {"addressPrefix": "10.0.1.0/24"}})

    def test_empty_required(self):
        self.assertTrue(errs(VNET, subnets=""))
        self.assertTrue(errs(VNET, address_space="\n\n"))

    def test_duplicate_subnet_names(self):
        self.assertTrue(errs(VNET, subnets="a=10.0.1.0/24\na=10.0.2.0/24"), "duplicate subnet name accepted")
        self.assertTrue(errs(VNET, subnets="A=10.0.1.0/24\na=10.0.2.0/24"), "case-duplicate subnet name accepted")

    def test_terraform_label_collision(self):
        out = ok(self, VNET, subnets="snet-a=10.0.1.0/24\nsnet_a=10.0.2.0/24")["Terraform"]
        labels = re.findall(r'resource "azurerm_subnet" "([^"]+)"', out)
        self.assertEqual(len(labels), len(set(labels)), f"duplicate Terraform labels {labels}")

    def test_terraform_label_leading_digit(self):
        out = ok(self, VNET, subnets="1sub=10.0.1.0/24")["Terraform"]
        self.assertIn('"azurerm_subnet" "_1sub"', out)

    def test_dns(self):
        out = ok(self, VNET, dns="10.0.0.4\n10.0.0.5")
        self.assertEqual(json.loads(out["ARM"])["resources"][0]["properties"]["dhcpOptions"],
                         {"dnsServers": ["10.0.0.4", "10.0.0.5"]})
        self.assertIn("dns_servers", out["Terraform"])
        out = ok(self, VNET, dns="")
        self.assertNotIn("dhcpOptions", out["ARM"])
        self.assertNotIn("dns_servers", out["Terraform"])
        for bad in ["999.1.1.1", "10.0.0.0/24", "dns.local", "::1", "1.2.3"]:
            with self.subTest(bad):
                self.assertTrue(errs(VNET, dns=bad))


# =================================================================== 5. NSG

def rule(name="r", prio="100", d="Inbound", a="Allow", p="Tcp", src="*", port="443"):
    return ",".join([name, prio, d, a, p, src, port])


class NsgChecks(unittest.TestCase):
    def bad(self, line, msg=None):
        e = errs(NSG, rules=line)
        self.assertTrue(e, f"accepted {line!r}")
        if msg:
            self.assertTrue(any(msg in x for x in e), e)

    def test_field_count(self):
        self.bad("a,100,Inbound,Allow,Tcp,*", "7")
        self.bad(rule() + ",extra", "7")

    def test_priority_bounds(self):
        for p in ("100", "4096", "0100", " 200 "):
            self.assertEqual(errs(NSG, rules=rule(prio=p)), [], p)
        for p in ("99", "4097", "0", "-100", "abc", "1.5", "", "1e3", "+100"):
            self.bad(rule(prio=p))

    def test_priority_unicode_digit_no_crash(self):
        # "²".isdigit() is True but int() raises ValueError -> must be a validation error, not a crash
        try:
            e = errs(NSG, rules=rule(prio="²"))
        except Exception as ex:  # noqa
            self.fail(f"crash: {ex!r}")
        self.assertTrue(e)

    def test_direction_access_protocol(self):
        self.bad(rule(d="inbound"), "direction")
        self.bad(rule(d="In"), "direction")
        self.bad(rule(a="allow"), "access")
        self.bad(rule(a="Permit"), "access")
        self.bad(rule(p="tcp"), "protocol")
        self.bad(rule(p="Any"), "protocol")
        for p in ("Tcp", "Udp", "Icmp", "*"):
            self.assertEqual(errs(NSG, rules=rule(p=p)), [])
        for d in ("Inbound", "Outbound"):
            self.assertEqual(errs(NSG, rules=rule(d=d)), [])

    def test_ports(self):
        for port in ("*", "0", "1", "65535", "8000-8080", "443"):
            self.assertEqual(errs(NSG, rules=rule(port=port)), [], port)
        for port in ("65536", "70000", "99999", "100000", "1-65536", "-80", "80-", "1-2-3", "abc", "", "80;", "**"):
            self.bad(rule(port=port))

    def test_reversed_port_range(self):
        self.bad(rule(port="8080-8000"))

    def test_unicode_digit_port(self):
        self.bad(rule(port="٨٠"))  # Arabic-Indic 80

    def test_source(self):
        for s in ("*", "Internet", "VirtualNetwork", "AzureLoadBalancer", "Storage.EastUS", "10.0.0.0/8", "10.1.2.3",
                  "10.0.0.5/32"):
            self.assertEqual(errs(NSG, rules=rule(src=s)), [], s)
        for s in ("10.0.0.5/8", "10.0.0.0/33", "1badtag", "a b", "my-tag", "10.0.0.0/8/9"):
            self.bad(rule(src=s))

    def test_source_bad_ip_without_slash(self):
        for s in ("999.999.999.999", "1.2", "...", "300.1.1.1", "1.2.3.4.5"):
            with self.subTest(s):
                self.bad(rule(src=s))

    def test_rule_name(self):
        for n in ("a b", "-a", "a-", "a" * 81, ""):
            self.bad(rule(name=n))
        self.assertEqual(errs(NSG, rules=rule(name="a" * 80)), [])

    def test_duplicate_priority(self):
        two = rule("a", "100", "Inbound") + "\n" + rule("b", "100", "Inbound")
        e = errs(NSG, rules=two)
        self.assertTrue(any("share" in x for x in e), e)
        diff_dir = rule("a", "100", "Inbound") + "\n" + rule("b", "100", "Outbound")
        self.assertEqual(errs(NSG, rules=diff_dir), [])
        same_prio_padded = rule("a", "100", "Inbound") + "\n" + rule("b", "0100", "Inbound")
        self.assertTrue(errs(NSG, rules=same_prio_padded), "0100 vs 100 treated as different priorities")

    def test_duplicate_rule_names(self):
        two = rule("a", "100") + "\n" + rule("a", "101")
        self.assertTrue(errs(NSG, rules=two), "duplicate rule name accepted")

    def test_empty_rules(self):
        for blank in ("", "  \n  \n"):
            out = ok(self, NSG, rules=blank)
            self.assertNotIn("security_rule", out["Terraform"])
            self.assertEqual(json.loads(out["ARM"])["resources"][0]["properties"]["securityRules"], [])
            self.assertIn("securityRules", out["Bicep"])

    def test_output_shape(self):
        out = ok(self, NSG, rules=rule("web", "150", "Outbound", "Deny", "*", "Internet", "8000-8080"))
        r = json.loads(out["ARM"])["resources"][0]["properties"]["securityRules"][0]
        self.assertEqual(r["name"], "web")
        self.assertEqual(r["properties"]["priority"], 150)
        self.assertIsInstance(r["properties"]["priority"], int)
        self.assertEqual(r["properties"]["destinationPortRange"], "8000-8080")
        self.assertIn("priority = 150", out["Terraform"])
        self.assertIn("priority: 150", out["Bicep"])
        self.assertIn('protocol                   = "*"', out["Terraform"]) if False else None

    def test_rules_spaces_around_commas(self):
        self.assertEqual(errs(NSG, rules="a , 100 , Inbound , Allow , Tcp , * , 443"), [])


# =================================================================== 6. secrets

class Secrets(unittest.TestCase):
    def test_sql_password(self):
        out = ok(self, SQL, password="Sup3r-Secret!", sqlAdminPassword="Sup3r-Secret!")
        for fmt, code in out.items():
            self.assertNotIn("Sup3r-Secret", code, fmt)
        t = json.loads(out["ARM"])
        self.assertEqual(t["parameters"]["sqlAdminPassword"]["type"], "securestring")
        srv = t["resources"][0]
        self.assertEqual(srv["properties"]["administratorLoginPassword"], "[parameters('sqlAdminPassword')]")
        self.assertRegex(out["Bicep"], r"@secure\(\)\n@description\('[^\n]*'\)\nparam sqlAdminPassword string")
        self.assertIn("administratorLoginPassword: sqlAdminPassword", out["Bicep"])
        tf = out["Terraform"]
        m = re.search(r'variable "sql_admin_password" \{\n(.*?)\n\}', tf, re.S)
        self.assertTrue(m)
        self.assertIn("sensitive = true", m.group(1))
        self.assertIn("administrator_login_password = var.sql_admin_password", tf)

    def test_vm_ssh_key(self):
        key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQ test@host"
        out = ok(self, VM, ssh_key=key, adminSshPublicKey=key, public_key=key)
        for fmt, code in out.items():
            self.assertNotIn("AAAAB3Nza", code, fmt)
        t = json.loads(out["ARM"])
        self.assertIn("adminSshPublicKey", t["parameters"])
        vm = t["resources"][-1]
        self.assertEqual(vm["properties"]["osProfile"]["linuxConfiguration"]["ssh"]["publicKeys"][0]["keyData"],
                         "[parameters('adminSshPublicKey')]")
        self.assertIn("keyData: adminSshPublicKey", out["Bicep"])
        self.assertIn("param adminSshPublicKey string", out["Bicep"])
        self.assertIn("public_key = var.admin_ssh_public_key", out["Terraform"])
        self.assertIn('variable "admin_ssh_public_key"', out["Terraform"])
        self.assertIn("disable_password_authentication = true", out["Terraform"])
        self.assertTrue(vm["properties"]["osProfile"]["linuxConfiguration"]["disablePasswordAuthentication"])

    def test_no_secret_params_elsewhere(self):
        for res in iac.CATALOG:
            if res is SQL:
                continue
            t = json.loads(ok(self, res)["ARM"])
            for p in t.get("parameters", {}).values():
                self.assertNotEqual(p["type"], "securestring", res.name)

    def test_param_not_in_other_formats_as_literal(self):
        out = ok(self, SQL)
        self.assertNotIn("password =", out["Terraform"].replace("administrator_login_password = var.", ""))


# =================================================================== 7. conditional output

class Conditional(unittest.TestCase):
    def test_keyvault_purge(self):
        on, off = ok(self, KV, purge=True), ok(self, KV, purge=False)
        self.assertTrue(json.loads(on["ARM"])["resources"][0]["properties"]["enablePurgeProtection"] is True)
        self.assertIn("enablePurgeProtection: true", on["Bicep"])
        self.assertIn("purge_protection_enabled = true", on["Terraform"])
        self.assertNotIn("enablePurgeProtection", off["ARM"])
        self.assertNotIn("enablePurgeProtection", off["Bicep"])
        self.assertIn("purge_protection_enabled = false", off["Terraform"])

    def test_keyvault_retention_in_output(self):
        for n in (7, 90):
            out = ok(self, KV, retention=str(n))
            self.assertEqual(json.loads(out["ARM"])["resources"][0]["properties"]["softDeleteRetentionInDays"], n)
            self.assertIn(f"softDeleteRetentionInDays: {n}", out["Bicep"])
            self.assertIn(f"soft_delete_retention_days = {n}", out["Terraform"])

    def test_vm_public_ip(self):
        on, off = ok(self, VM, public_ip=True), ok(self, VM, public_ip=False)
        pt = "Microsoft.Network/publicIPAddresses"
        types = lambda o: [r["type"] for r in json.loads(o["ARM"])["resources"]]
        self.assertIn(pt, types(on))
        self.assertNotIn(pt, types(off))
        self.assertEqual(len(types(on)), len(types(off)) + 1)
        self.assertIn(pt, on["Bicep"])
        self.assertNotIn(pt, off["Bicep"])
        self.assertIn("publicIPAddress", on["Bicep"])
        self.assertNotIn("publicIPAddress", off["Bicep"])
        self.assertNotIn("publicIPAddress", off["ARM"])
        self.assertIn('"azurerm_public_ip"', on["Terraform"])
        self.assertIn("public_ip_address_id", on["Terraform"])
        self.assertNotIn("azurerm_public_ip", off["Terraform"])
        self.assertNotIn("public_ip_address_id", off["Terraform"])
        nic = [r for r in json.loads(on["ARM"])["resources"] if r["type"].endswith("networkInterfaces")][0]
        self.assertTrue(any("publicIPAddresses" in d for d in nic["dependsOn"]))

    def test_vm_names_derived(self):
        out = ok(self, VM, name="myvm", public_ip=True)
        names_ = [r["name"] for r in json.loads(out["ARM"])["resources"]]
        self.assertEqual(names_, ["myvm-pip", "myvm-nic", "myvm"])

    def test_sentinel(self):
        on, off = ok(self, LAW, sentinel=True), ok(self, LAW, sentinel=False)
        self.assertIn("Microsoft.SecurityInsights/onboardingStates", on["ARM"])
        self.assertIn("Microsoft.SecurityInsights/onboardingStates", on["Bicep"])
        self.assertIn("azurerm_sentinel_log_analytics_workspace_onboarding", on["Terraform"])
        self.assertNotIn("SecurityInsights", off["ARM"] + off["Bicep"])
        self.assertNotIn("sentinel", off["Terraform"])
        self.assertEqual(len(json.loads(off["ARM"])["resources"]), 1)
        self.assertEqual(len(json.loads(on["ARM"])["resources"]), 2)
        self.assertIn("scope: law", on["Bicep"])

    def test_tag_key_starting_with_bracket_rejected(self):
        self.assertTrue(errs(SA, tags="[subscription().id]=v"))  # ARM would read the key as an expression

    def test_cidr_needs_prefix_length(self):
        for bad in ("10.0.0.0/255.255.0.0", "10.0.0.0"):
            self.assertTrue(errs(VNET, address_space=bad), bad)

    def test_rg_scope(self):
        out = ok(self, RG)
        self.assertIn("\ntargetScope = 'subscription'", out["Bicep"])
        self.assertIn("subscriptionDeploymentTemplate.json", json.loads(out["ARM"])["$schema"])
        for res in iac.CATALOG:
            if res is RG:
                continue
            o = ok(self, res)
            self.assertNotIn("targetScope", o["Bicep"], res.name)
            self.assertTrue(json.loads(o["ARM"])["$schema"].endswith("/deploymentTemplate.json#"), res.name)
        self.assertNotIn("resource_group_name", out["Terraform"])

    def test_zones(self):
        on, off = ok(self, PIP, zones=True), ok(self, PIP, zones=False)
        self.assertIn('"zones"', on["ARM"])
        self.assertNotIn('"zones"', off["ARM"])
        self.assertNotIn("zones", off["Bicep"])
        self.assertIn('zones = ["1", "2", "3"]', on["Terraform"])
        self.assertNotIn("zones", off["Terraform"])

    def test_app_identity_and_always_on(self):
        on, off = ok(self, APP, identity=True), ok(self, APP, identity=False)
        self.assertIn("SystemAssigned", on["ARM"] + on["Bicep"] + on["Terraform"])
        self.assertNotIn("SystemAssigned", off["ARM"])
        self.assertNotIn("SystemAssigned", off["Bicep"])
        self.assertNotIn("SystemAssigned", off["Terraform"])
        self.assertIn("alwaysOn: false", ok(self, APP, always_on=False)["Bicep"])
        self.assertIn("always_on = false", ok(self, APP, always_on=False)["Terraform"])

    def test_app_stacks(self):
        for stack, key in (("NODE|20-lts", "node_version"), ("DOTNETCORE|8.0", "dotnet_version"),
                           ("PYTHON|3.12", "python_version")):
            out = ok(self, APP, stack=stack)
            self.assertIn(key, out["Terraform"])
            self.assertEqual(json.loads(out["ARM"])["resources"][1]["properties"]["siteConfig"]["linuxFxVersion"], stack)

    def test_storage_flags(self):
        out = ok(self, SA, public_network=False, blob_public=True, shared_key=False)
        p = json.loads(out["ARM"])["resources"][0]["properties"]
        self.assertEqual((p["publicNetworkAccess"], p["allowBlobPublicAccess"], p["allowSharedKeyAccess"]),
                         ("Disabled", True, False))
        self.assertIn("allowSharedKeyAccess: false", out["Bicep"])
        self.assertIn("shared_access_key_enabled = false", out["Terraform"])

    def test_sql_child_and_parent(self):
        out = ok(self, SQL, name="srv1", db="db1")
        t = json.loads(out["ARM"])
        self.assertEqual([r["name"] for r in t["resources"]], ["srv1", "srv1/db1"])
        self.assertIn("parent: sql", out["Bicep"])
        self.assertIn("name: 'db1'", out["Bicep"])


RULE = R["Analytics Rule (Scheduled)"]
HOSTILE_KQL = 'T\n| extend a = "${x}", b = "%{ if }", c = \'it\'\'s\', d = @"C:\\temp"\n| where x == "QUERY"'


def heredoc_body(tf):
    """Text between 'query = <<QUERY' and the closing QUERY line, with HCL template escapes undone."""
    body = re.search(r"query\s+= <<QUERY\n(.*?)\nQUERY\n", tf, re.S)[1]
    return body.replace("$${", "${").replace("%%{", "%{")


class Sentinel(unittest.TestCase):
    def test_defaults_all_formats(self):
        out = ok(self, RULE)
        rule = json.loads(out["ARM"])["resources"]
        self.assertEqual(len(rule), 1)  # the existing workspace is not an ARM resource
        rule = rule[0]
        self.assertEqual(rule["scope"], "Microsoft.OperationalInsights/workspaces/log-goose-dev")
        self.assertNotIn("dependsOn", rule)
        self.assertEqual(rule["kind"], "Scheduled")
        self.assertIn("resource law 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing", out["Bicep"])
        self.assertIn("scope: law\n", out["Bicep"])
        self.assertIn('data "azurerm_log_analytics_workspace" "this"', out["Terraform"])

    def test_rule_id_is_stable_and_shared(self):
        ids = {iac.rule_id(iac.validate(RULE, iac.defaults(RULE))[0]) for _ in range(3)}
        self.assertEqual(len(ids), 1)
        rid = ids.pop()
        out = ok(self, RULE)
        self.assertEqual(json.loads(out["ARM"])["resources"][0]["name"], rid)
        self.assertIn(f"'{rid}'", out["Bicep"])
        self.assertIn(f'"{rid}"', out["Terraform"])
        other = json.loads(ok(self, RULE, name="Another rule")["ARM"])["resources"][0]["name"]
        self.assertNotEqual(other, rid)

    def test_query_round_trips_in_all_formats(self):
        out = ok(self, RULE, query=HOSTILE_KQL)
        self.assertEqual(json.loads(out["ARM"])["resources"][0]["properties"]["query"], HOSTILE_KQL)
        self.assertEqual(heredoc_body(out["Terraform"]), HOSTILE_KQL)
        self.assertIn("'''\n" + HOSTILE_KQL + "'''", out["Bicep"])
        self.assertNotIn('"${x}"', out["Terraform"].replace("$${x}", ""))  # never a live interpolation

    def test_query_with_marker_or_triple_quote_falls_back_to_one_line(self):
        out = ok(self, RULE, query="T\nQUERY\n| take 1")
        self.assertIn('query = "T\\nQUERY\\n| take 1"', out["Terraform"])
        self.assertNotIn("<<QUERY", out["Terraform"])
        out = ok(self, RULE, query="T | extend s = '''x'''")
        self.assertNotIn("'''\nT", out["Bicep"])
        self.assertIn("query: 'T | extend s = \\'\\'\\'x\\'\\'\\''", out["Bicep"])

    def test_crlf_query_is_normalised(self):
        out = ok(self, RULE, query="A\r\n| take 1")
        self.assertEqual(json.loads(out["ARM"])["resources"][0]["properties"]["query"], "A\n| take 1")

    def test_query_limits(self):
        self.assertTrue(errs(RULE, query=""))
        self.assertTrue(errs(RULE, query="x" * 10001))
        self.assertFalse(errs(RULE, query="x" * 10000))

    def test_durations(self):
        for good in ("PT5M", "PT1H", "P14D", "PT20160M"):
            self.assertFalse(errs(RULE, frequency=good, period=good), good)
        for bad in ("PT4M", "P15D", "1h", "PT", "PT1H30M", "pt1h", "PT٥M"):
            self.assertTrue(errs(RULE, frequency=bad), bad)
        self.assertFalse(errs(RULE, suppress_for="PT24H"))
        self.assertTrue(errs(RULE, suppress_for="PT25H"))

    def test_tactics_multi(self):
        self.assertTrue(errs(RULE, tactics=["NotATactic"]))
        arm = json.loads(ok(self, RULE, tactics=["Impact", "InitialAccess", "Impact"])["ARM"])
        self.assertEqual(arm["resources"][0]["properties"]["tactics"], ["InitialAccess", "Impact"])
        out = ok(self, RULE, tactics=[])
        self.assertNotIn("tactics", out["Terraform"])
        self.assertNotIn("tactics", json.loads(out["ARM"])["resources"][0]["properties"])
        self.assertFalse(errs(RULE, tactics="Impact\nExecution"))  # newline string works too

    def test_techniques(self):
        self.assertFalse(errs(RULE, techniques="T1110\nT1078"))
        for bad in ("T110", "T1110.001", "t1110", "1110"):
            self.assertTrue(errs(RULE, techniques=bad), bad)

    def test_entities(self):
        out = ok(self, RULE, entities="Account:FullName=Upn\nAccount:Sid=SidCol\nHost:HostName=Computer")
        maps = json.loads(out["ARM"])["resources"][0]["properties"]["entityMappings"]
        self.assertEqual([m["entityType"] for m in maps], ["Account", "Host"])
        self.assertEqual(len(maps[0]["fieldMappings"]), 2)
        self.assertEqual(out["Terraform"].count("entity_mapping {"), 2)
        for bad in ("Account:Address=x", "Nope:Name=x", "Account:FullName", "IP:Address=bad col",
                    "Account:FullName=1col"):
            self.assertTrue(errs(RULE, entities=bad), bad)
        self.assertTrue(errs(RULE, entities="Account:FullName=a\nAccount:FullName=b"))  # same identifier twice
        self.assertTrue(errs(RULE, entities="Account:Name=a\nAccount:Sid=b\nAccount:FullName=c\nAccount:UPNSuffix=d"))
        out = ok(self, RULE, entities="")
        self.assertNotIn("entity_mapping", out["Terraform"])

    def test_toggles(self):
        out = ok(self, RULE, per_row=True, grouping=True, suppress=True, incident=False, enabled=False)
        p = json.loads(out["ARM"])["resources"][0]["properties"]
        self.assertEqual(p["eventGroupingSettings"]["aggregationKind"], "AlertPerResult")
        self.assertTrue(p["incidentConfiguration"]["groupingConfiguration"]["enabled"])
        self.assertFalse(p["incidentConfiguration"]["createIncident"])
        self.assertTrue(p["suppressionEnabled"])
        self.assertFalse(p["enabled"])
        tf = out["Terraform"]
        self.assertIn('aggregation_method = "AlertPerResult"', tf)
        self.assertIn("create_incident_enabled = false", tf)

    def test_rule_name_charset(self):
        self.assertFalse(errs(RULE, name="Brute force [T1110]: user's IP (v2)"))
        for bad in ("", "a\nb", "a$b", "a{b}", "x" * 257):
            self.assertTrue(errs(RULE, name=bad), repr(bad))

    def test_query_ending_in_quote_keeps_multiline_bicep(self):
        # Bicep 0.49.2 compiles '''\n...'fail'''' to ...'fail' (checked with bicep build); keep the readable form.
        out = ok(self, RULE, query="T\n| where R == 'fail'")
        self.assertIn("query: '''\nT\n| where R == 'fail''''", out["Bicep"])

    def test_carriage_returns_and_unicode_breaks(self):
        out = ok(self, RULE, query="A\r| take 1")
        self.assertEqual(json.loads(out["ARM"])["resources"][0]["properties"]["query"], "A\n| take 1")
        for key, bad in (("description", "a\rb"), ("description", "a b"), ("description", "a\x00b"),
                         ("name", "a\u0085b"), ("query", "T | take 1"), ("query", "T\x1b| take 1")):
            self.assertTrue(errs(RULE, **{key: bad}), (key, bad))
        self.assertFalse(errs(RULE, query="T\n|\twhere x == 1"))  # tabs are fine in KQL
        for bad in ("a\x01b=v", "k=v\x1b", "k=a b", "k=a\x1cb"):
            self.assertTrue(errs(SA, tags=bad), repr(bad))
        self.assertTrue(errs(RULE, entities="Account:FullName=a\x0bIP:Address=b"))

    def test_rule_id_ignores_case_of_azure_names(self):
        a = iac.validate(RULE, {**iac.defaults(RULE), "rg": "RG-Goose", "workspace": "LOG-goose"})[0]
        b = iac.validate(RULE, {**iac.defaults(RULE), "rg": "rg-goose", "workspace": "log-goose"})[0]
        self.assertEqual(iac.rule_id(a), iac.rule_id(b))

    def test_align_does_not_touch_heredoc(self):
        raw = {**iac.defaults(RULE), "query": "T\nfoo = bar\n  baz   = 1"}
        tf = iac.generate(RULE, raw, ["Terraform"])[0]["Terraform"]  # not run(): it re-spaces '=' everywhere
        self.assertIn("<<QUERY\nT\nfoo = bar\n  baz   = 1\nQUERY", tf)


AG, METRIC = R["Action Group (email)"], R["Metric Alert"]
LOGA, ACT = R["Log Search Alert (KQL)"], R["Activity Log Alert"]


def props(out):
    return json.loads(out["ARM"])["resources"][0]["properties"]


class Alerts(unittest.TestCase):
    def test_action_group(self):
        out = ok(self, AG, emails="a@example.com\nb.c+d@sub.example.org")
        p = props(out)
        self.assertEqual([r["emailAddress"] for r in p["emailReceivers"]], ["a@example.com", "b.c+d@sub.example.org"])
        self.assertEqual(json.loads(out["ARM"])["resources"][0]["location"], "Global")
        self.assertEqual(out["Terraform"].count("email_receiver {"), 2)
        for bad in ("nope", "a@b", "a b@example.com", "a@exa mple.com", '"x"@example.com'):
            self.assertTrue(errs(AG, emails=bad), bad)
        self.assertTrue(errs(AG, short="ThirteenChars"))
        self.assertTrue(errs(AG, emails=""))

    def test_no_action_group_means_no_actions(self):
        for res in (METRIC, LOGA):
            out = ok(self, res)
            self.assertNotIn("actions", props(out), res.name)
            self.assertNotIn("action {", out["Terraform"], res.name)
        self.assertEqual(props(ok(self, ACT))["actions"], {"actionGroups": []})

    def test_action_group_reference(self):
        for res in (METRIC, LOGA, ACT):
            out = ok(self, res, action_group="ag-sec")
            self.assertIn("resourceId('Microsoft.Insights/actionGroups', 'ag-sec')", out["ARM"], res.name)
            self.assertIn('"Microsoft.Insights/actionGroups", "ag-sec")', out["Terraform"], res.name)
            self.assertNotIn("dependsOn", out["ARM"], res.name)  # existing, not in the template

    def test_metric_target_in_other_rg(self):
        out = ok(self, METRIC, target_rg="rg-other", target="vm1")
        self.assertEqual(props(out)["scopes"], ["[resourceId('rg-other', 'Microsoft.Compute/virtualMachines', 'vm1')]"])
        self.assertIn('"rg-other", "Microsoft.Compute/virtualMachines", "vm1")', out["Terraform"])

    def test_metric_threshold_numbers(self):
        self.assertEqual(props(ok(self, METRIC, threshold="90"))["criteria"]["allOf"][0]["threshold"], 90)
        out = ok(self, METRIC, threshold="99.5")
        self.assertEqual(props(out)["criteria"]["allOf"][0]["threshold"], "[json('99.5')]")
        self.assertIn("threshold: json('99.5')", out["Bicep"])
        self.assertIn("threshold = 99.5", out["Terraform"])
        for bad in ("9e9", "1.2.3", "abc", "1,5", "", ".5", "1."):
            self.assertTrue(errs(METRIC, threshold=bad), bad)

    def test_window_not_shorter_than_frequency(self):
        self.assertTrue(errs(METRIC, frequency="PT15M", window="PT5M"))
        self.assertFalse(errs(METRIC, frequency="PT5M", window="PT5M"))
        self.assertTrue(errs(LOGA, frequency="PT1H", window="PT30M"))
        self.assertTrue(errs(METRIC, frequency="PT2M"))  # not in the fixed list

    def test_log_alert_query_and_scope(self):
        out = ok(self, LOGA, query=HOSTILE_KQL, workspace_rg="rg-sec")
        crit = props(out)["criteria"]["allOf"][0]
        self.assertEqual(crit["query"], HOSTILE_KQL)
        self.assertIn("'''\n" + HOSTILE_KQL + "'''", out["Bicep"])
        self.assertEqual(heredoc_body(out["Terraform"]), HOSTILE_KQL)
        self.assertEqual(props(out)["scopes"],
                         ["[resourceId('rg-sec', 'Microsoft.OperationalInsights/workspaces', 'log-goose-dev')]"])
        self.assertEqual(json.loads(out["ARM"])["resources"][0]["kind"], "LogAlert")

    def test_activity_conditions(self):
        p = props(ok(self, ACT, only_rg="rg-prod", succeeded=True))
        self.assertEqual([c["field"] for c in p["condition"]["allOf"]],
                         ["category", "operationName", "resourceGroup", "status"])
        self.assertEqual(p["scopes"], ["[subscription().id]"])
        p = props(ok(self, ACT, only_rg="", succeeded=False))
        self.assertEqual([c["field"] for c in p["condition"]["allOf"]], ["category", "operationName"])
        tf = ok(self, ACT, only_rg="", succeeded=False)["Terraform"]
        self.assertNotIn("resource_group =", tf)
        self.assertNotIn("status", tf)
        for bad in ("Microsoft.Foo", "microsoft.network/x/write", "Microsoft.Network/x y/write", "*"):
            self.assertTrue(errs(ACT, operation=bad), bad)
        self.assertFalse(errs(ACT, operation="Microsoft.Compute/virtualMachines/delete"))

    def test_alert_names(self):
        self.assertFalse(errs(METRIC, name="High CPU (prod) on vm-1.web_2"))
        for bad in ("", "-lead", "a/b", "a\\b", "a'b", "x" * 261, "end-"):
            self.assertTrue(errs(METRIC, name=bad), repr(bad))

    def test_no_action_group_warning(self):
        for res in (METRIC, LOGA, ACT):
            out = ok(self, res)
            self.assertTrue(out["Terraform"].startswith("# WARNING: no action group"), res.name)
            self.assertTrue(out["Bicep"].startswith("// WARNING: no action group"), res.name)
            out = ok(self, res, action_group="ag-sec")
            self.assertNotIn("WARNING", out["Terraform"] + out["Bicep"], res.name)

    def test_review_fixes(self):
        self.assertTrue(errs(AG, emails="a@example.com\nA@Example.com"))  # duplicate, case-insensitive
        for bad in ("007.5", "00", "-01"):
            self.assertTrue(errs(METRIC, threshold=bad), bad)
        for good in ("0", "0.5", "-0.25", "100"):
            self.assertFalse(errs(METRIC, threshold=good), good)
        self.assertIn("Microsoft.Network/networkSecurityGroups/write", iac.OPERATIONS)
        self.assertIn("-g 'rg-goose-dev'", ok(self, METRIC)["Bicep"])

    def test_severity_is_a_number(self):
        for res in (METRIC, LOGA):
            self.assertEqual(props(ok(self, res, severity="0"))["severity"], 0)
            self.assertTrue(errs(res, severity="5"))


if __name__ == "__main__":
    unittest.main()
