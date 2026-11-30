# Goose IaC Portal: Design decisions

> NOTE: This document uses ASD-STE100 Simplified Technical English. See also [README.md](README.md), [SECURITY-FAQ.md](SECURITY-FAQ.md) and [REBUILD.md](REBUILD.md).

This file tells why each main part of the Goose IaC Portal is as it is. Each decision has the choice, the other options, the reason, and the cost. A reason marked "(inferred)" comes from the code. The author did not make sure of it. When a later change adds or changes a part, add a new decision. Do not rewrite the reasons of old decisions.

```mermaid
flowchart LR
    gui["app.py<br/>tkinter GUI"] --> iac["iac.py<br/>catalog and validation"]
    iac --> arm["One ARM-shaped model"]
    arm --> armout["ARM JSON"]
    arm --> bicepout["Bicep"]
    iac --> tfout["Terraform<br/>own model"]
```

## 1. A desktop app, with no connection to Azure

- **Choice:** The tool is a Python tkinter window. It writes code only. It does not sign in to Azure and does not deploy.
- **Other options:** A web page. A command-line tool. A tool that deploys the resource itself.
- **Reason (inferred):** tkinter is in the Python standard library, so there is nothing to install. A tool that does not connect to Azure needs no credentials and cannot change a subscription by mistake.
- **Cost:** The tool cannot check that a name is free, that a VNet exists, or that the code deploys. You must test the code with your own tools.

## 2. Python standard library only

- **Choice:** No package besides tkinter. `iac.py` uses `ipaddress`, `json`, `re`, `uuid` and `dataclasses`.
- **Other options:** A template engine (Jinja), a GUI toolkit (Qt), a Bicep or Terraform library.
- **Reason (inferred):** No dependency means no supply chain to check and no install step.
- **Cost:** The renderers for Bicep and HCL are hand-written. The tests and the real-tool checks must find format errors.

## 3. One model for ARM and Bicep

- **Choice:** Each resource has one `arm()` function. It gives ARM-shaped dicts. `arm_json()` and `bicep()` both render these dicts.
- **Other options:** Write each resource three times, one for each format. Compile Bicep to ARM with the Azure CLI.
- **Reason:** ARM and Bicep can never describe different resources. A new resource needs two functions, not three. The code does not need the Azure CLI at run time.
- **Cost:** The dict must carry what both formats need (`Ref`, `Param`, `Expr`). Some Bicep features, such as loops, are not possible.

## 4. A separate model for Terraform

- **Choice:** Each resource has its own `tf()` function. It gives a list of blocks.
- **Other options:** Derive Terraform from the ARM dicts.
- **Reason (inferred):** azurerm uses different resource types and attribute names. For example, a subnet is its own resource, and `public_network_access_enabled` is a boolean. A generic mapping would be hard to read.
- **Cost:** Each resource has two code paths that must agree. The tests compare them for secure defaults and conditional output.

## 5. A catalog of data, not a form for each resource

- **Choice:** `CATALOG` is a list of `Resource` rows. Each row has `Field` rules. `app.py` builds the form from the rules, and `validate()` checks the values with the same rules.
- **Other options:** A hand-made form for each resource.
- **Reason:** To add a resource, you write fields and two functions. The GUI does not change. The form and the check cannot disagree.
- **Cost:** A field kind that the GUI does not know needs a change in `app.py`.

## 6. Check values before any code is written

- **Choice:** `validate()` checks every value against the Azure name and range rules. Then a cross-field check runs, for example for subnet overlap. If there is one error, no code is written.
- **Other options:** Write the code and let Azure reject it at deploy time.
- **Reason:** An error at deploy time is slow and not clear. A wrong value also must never become code (see [SECURITY-FAQ.md](SECURITY-FAQ.md)).
- **Cost:** The rules are a copy of Azure limits. If Azure changes a limit, the rule is out of date until someone edits it.

## 7. Secrets are deploy-time parameters

- **Choice:** The SQL password and the SSH public key are `Param` values. The admin user name is a parameter with a default. The code has a parameter, not a value.
- **Other options:** Ask for the password in the form and write it into the code. Make a random password.
- **Reason:** Code goes into git. A password in the code is a leak.
- **Cost:** The user must give the value at deploy time. Terraform still keeps it in the state file.

## 8. Secure defaults in the generated resources

- **Choice:** The defaults are HTTPS only, TLS 1.2, public network access off, purge protection on, and no public IP on the VM. The user can turn most of them off in the form.
- **Other options:** The provider defaults.
- **Reason (inferred):** The tool is for a security team. A safe default is the one that the user does not change by mistake.
- **Cost:** With public network access off, the resource is not reachable until you add a private endpoint. The tool does not make private endpoints yet.

## 9. A stable ID for Sentinel rules

- **Choice:** `rule_id()` makes the rule ID with `uuid5` from the resource group, the workspace and the rule name. The resource group and workspace are in lower case.
- **Other options:** A random ID for each run. Ask the user for an ID.
- **Reason:** The same input gives the same ID. A new deployment updates the rule and does not copy it.
- **Cost:** If you change the rule name, you get a new rule. The old one stays.

## 10. Terraform written to match `terraform fmt`

- **Choice:** `_align()` lines up the `=` signs in the same way as `terraform fmt`. KQL queries are heredocs.
- **Other options:** Do not align. Run `terraform fmt` after the write.
- **Reason (inferred):** The code is ready for a pull request with no tool step. A heredoc keeps a long query easy to read.
- **Cost:** `_align()` is a second parser of the output. A bug there can change code. The tests and `terraform fmt -check` guard it.

## 11. Unit tests plus real-tool checks

- **Choice:** `test_iac.py` has 120 unit tests. The output was also checked with `terraform validate`, `terraform fmt -check` and `az bicep build`.
- **Other options:** String tests only.
- **Reason:** String tests cannot see a wrong attribute name. Only the real tools can.
- **Cost:** The real-tool checks are not in the repo. They were done by hand on 2026-11-25. Do them again after a change to a renderer.
