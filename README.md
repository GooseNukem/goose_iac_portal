# Goose IaC Portal: Overview

> NOTE: This document uses ASD-STE100 Simplified Technical English. See also: [DESIGN.md](DESIGN.md) (why each part was chosen), [SECURITY-FAQ.md](SECURITY-FAQ.md) (the security controls as short answers) and [REBUILD.md](REBUILD.md) (a brief to build the same tool again).

## 1. Purpose

Goose IaC Portal is a desktop app that writes Infrastructure as Code for Azure. You select a resource, fill in a form, and select the output formats. The app then shows Terraform, Bicep or ARM code that you can copy or save.

The app does these jobs:

- It shows 15 common Azure resources, Microsoft Sentinel analytics rules and Azure Monitor alerts in categories.
- It checks each form value against the Azure name and range rules.
- It writes the same resource as Terraform (azurerm 4.x), Bicep and ARM JSON.
- It keeps passwords and SSH keys out of the code. They become deploy-time parameters.

## 2. Contents

| File | Function | External access |
|---|---|---|
| `app.py` | The tkinter GUI: resource tree, form, code tabs, **Copy** and **Save…** buttons, the goose | Write: a file that you select in the dialog that **Save…** opens. Clipboard. |
| `iac.py` | The resource catalog, the validation, and the three code renderers | None |
| `test_iac.py` | 120 unit tests: validation limits, escapes, secrets, conditional output, Sentinel rules, alerts | None |

The 15 resource types:

| Category | Resource | Created items |
|---|---|---|
| Management | Resource Group | Resource group (subscription scope) |
| Networking | Virtual Network | VNet and subnets |
| Networking | Network Security Group | NSG and security rules |
| Networking | Public IP Address | Standard static public IP |
| Compute | Linux Virtual Machine | NIC, VM, optional public IP. The VNet and subnet must be there before. |
| Web | App Service (Linux Web App) | App Service plan and web app |
| Storage | Storage Account | StorageV2 account |
| Databases | Azure SQL Database | SQL server and one database |
| Security | Key Vault | Key Vault |
| Monitoring | Log Analytics Workspace | Workspace and optional Microsoft Sentinel onboarding |
| Microsoft Sentinel | Analytics Rule (Scheduled) | One scheduled analytics rule in a workspace that has Sentinel on |
| Azure Monitor Alerts | Action Group (email) | Action group with email receivers |
| Azure Monitor Alerts | Metric Alert | Alert rule on one metric of a resource that is there before |
| Azure Monitor Alerts | Log Search Alert (KQL) | Alert rule on the row count of a KQL query in a workspace |
| Azure Monitor Alerts | Activity Log Alert | Alert rule on one control-plane operation in the subscription |

## 3. System diagram

```mermaid
flowchart LR
    user["User"] --> gui
    subgraph repo["Goose IaC Portal"]
        gui["app.py<br/>Form and code tabs"]
        cat["iac.py CATALOG<br/>fields, arm(), tf()"]
        val["iac.validate()"]
        rarm["arm_json()"]
        rbicep["bicep()"]
        rtf["terraform()"]
    end
    gui -- "form values" --> val
    cat -. "field rules" .-> val
    val -- "clean values" --> rarm
    val -- "clean values" --> rbicep
    val -- "clean values" --> rtf
    rarm --> gui
    rbicep --> gui
    rtf --> gui
    gui -- "Copy" --> clip["Clipboard"]
    gui -- "Save" --> file["main.tf / main.bicep / main.json"]
```

## 4. Requirements

- Python 3.10 or later, with tkinter. The Windows installer from python.org includes tkinter.
- No other packages.
- To deploy the code: Terraform 1.x with the azurerm provider 4.81 or later, or the Azure CLI with Bicep.

## 5. Procedure: set the credentials

The app does not use credentials. It does not connect to Azure.

The code that it writes needs these values at deploy time:

| Resource | Terraform variable | Bicep or ARM parameter |
|---|---|---|
| Linux Virtual Machine | `admin_ssh_public_key`, `admin_username` | `adminSshPublicKey`, `adminUsername` |
| Azure SQL Database | `sql_admin_password` (sensitive) | `sqlAdminPassword` (secure) |

WARNING: Do not write the SQL password into a `.tfvars` file or a parameter file that you commit. Use a pipeline secret variable or Key Vault.

1. For Terraform, set the variable as an environment variable, for example `TF_VAR_sql_admin_password`.
2. For Terraform, set `ARM_SUBSCRIPTION_ID`. The azurerm 4.x provider must have a subscription.
3. For Bicep or ARM, give the parameter on the deploy command. You can also use a Key Vault reference.

## 6. Procedure: run

1. Open a terminal in this folder.
2. Do this command: `python app.py`.
3. Select a resource in the **Resources** tree.
4. Change the values in the form.
5. Select one or more formats next to **Output as**.
6. Click **Honk! Generate**.
7. If the goose shows errors, correct the fields and click **Honk! Generate** again.
8. Select a code tab. Click **Copy** or **Save…**.

NOTE: When you select a different resource, the app clears the code tabs. This prevents a mix of old code and a new form.

```mermaid
flowchart TD
    a["Select a resource"] --> b["Fill in the form"]
    b --> c["Select formats"]
    c --> d["Click Honk! Generate"]
    d -- "errors" --> b
    d -- "no errors" --> e["Copy or save the code"]
    e --> f["Commit to Azure DevOps"]
    f --> g["Deploy with a pipeline"]
```

## 7. How it works

### 7.1 Main path

1. `App.pick()` builds the form from the `fields` list of the resource.
2. `App.generate()` reads the form values and calls `iac.generate()`.
3. `iac.validate()` checks each field: the pattern, the choice list, the integer range, and the per-line check. Then it does the cross-field check, for example subnet overlap.
4. If there are errors, the goose shows them and the code tabs stay empty.
5. If there are no errors, each selected renderer writes its code.
6. `App.show()` puts the code into the tabs.

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant G as app.py
    participant I as iac.py
    U->>G: Click Honk! Generate
    G->>I: generate(resource, values, formats)
    I->>I: validate() and resource check
    alt errors
        I-->>G: error list
        G-->>U: Goose shows the errors
    else no errors
        I->>I: res.arm(values) gives resource dicts
        I->>I: arm_json() and bicep() render the dicts
        I->>I: res.tf(values) and terraform() render HCL
        I-->>G: code for each format
        G-->>U: Code tabs
    end
```

### 7.2 One model for ARM and Bicep

Each resource has one `arm()` function. It gives a list of ARM-shaped dicts. `arm_json()` turns the dicts into ARM JSON. It calls `arm_template()`. `bicep()` turns the same dicts into Bicep. Thus ARM and Bicep always describe the same resources.

Three small types carry the values that are not plain text:

| Type | ARM output | Bicep output |
|---|---|---|
| `Ref` (resource in the template) | `resourceId(...)` and a `dependsOn` entry | `symbol.id`, or `symbol` for `parent` and `scope` |
| `Ref` with `existing=True` | `resourceId(...)` with no dependency | `resourceId(...)`, or the symbol of an `existing` declaration for `scope` |
| `Multiline` | a JSON string | a `'''` multi-line string |
| `Param` | a `parameters` entry and `parameters('name')` | a `param` declaration |
| `Expr` | the ARM expression | the Bicep expression |

### 7.3 Terraform

Each resource has a `tf()` function. It gives a list of blocks. `Raw` marks a Terraform expression, and `Block` marks a nested block. `Multiline` text becomes a heredoc (`<<QUERY`). If a line of the text is only `QUERY`, it becomes a quoted string. `_align()` lines up the `=` signs in the same way as `terraform fmt`. It does not change heredoc lines.

### 7.4 Add a resource

1. Write a `fields` list. Use `common()` for the name, resource group and location. Add `TAGS`.
2. Write an `arm(v)` function that gives the resource dicts.
3. Write a `tf(v)` function that gives the Terraform blocks.
4. Add a `Resource(...)` row to `CATALOG`.
5. Add tests to `test_iac.py`.

### 7.5 Sentinel analytics rules

1. Select **Microsoft Sentinel > Analytics Rule (Scheduled)**.
2. Type the workspace name, the workspace resource group and the rule name. Sentinel must be on in that workspace.
3. Type the KQL query. Use the query output columns in the entity mappings.
4. Select the tactics and type the techniques.
5. Click **Honk! Generate**.

The app makes the rule ID from the resource group, the workspace and the rule name. Upper case and lower case in the resource group and workspace names give the same ID, because Azure ignores case in these names. Thus a new deployment of the same rule updates it and does not make a copy. If you change the rule name, the app makes a new ID and Sentinel gets a new rule.

The app checks entity types and identifiers against a fixed list. It does not check the KQL query or the column names. Test the query in Log Analytics before you deploy the rule.

NOTE: Terraform keeps the query in a heredoc so that it is easy to read in a pull request. If a line of the query is only `QUERY`, Terraform gets a quoted string. A heredoc adds one newline at the end of the query. KQL ignores it.

### 7.6 Azure Monitor alerts

1. Make the action group first. Select **Azure Monitor Alerts > Action Group (email)** and type the email addresses.
2. Deploy the action group.
3. Select an alert type and fill in the form.
4. In **Existing action group name**, type the name of the action group. The action group must be in the same resource group as the alert rule.
5. Click **Honk! Generate**.

The alert types:

| Alert type | Use it for | Example in the form |
|---|---|---|
| **Metric Alert** | A metric of one resource, such as CPU or availability | CPU above 90 for 15 minutes |
| **Log Search Alert (KQL)** | The row count of a KQL query in a workspace | A role assignment in `AzureActivity` |
| **Activity Log Alert** | One control-plane operation in the subscription | A change to an NSG security rule |

The target resource and the workspace can be in a different resource group from the alert rule. Terraform makes the resource IDs from the subscription of the signed-in account.

NOTE: If you do not type an action group, the alert rule fires but sends no notification. You see the alert only in the Azure portal. The Terraform and Bicep code then starts with a WARNING comment, and the goose shows the same warning.

NOTE: Email addresses go into the generated code. Do not commit personal addresses to a shared repository. Use a team mailbox.

## 8. Test

1. Do this command: `python test_iac.py`.
2. Make sure that the last line is `OK`.

NOTE: On Windows, set `PYTHONIOENCODING=utf-8` before the test. Some tests print non-ASCII text.

The output of all 15 resource types was also checked with real tools on 2026-11-25:

| Tool | Result |
|---|---|
| `terraform validate` (azurerm v4.81.0) | Valid for all resources and option variants |
| `terraform fmt -check` | No changes |
| `az bicep build` (Bicep 0.49.2) | No errors and no linter warnings |
| `az bicep decompile` on the ARM JSON | No errors |
| Bicep compiled to ARM, compared with the app ARM (Sentinel rules) | Same rule properties, same query text |
| `terraform apply` of an output that holds the query heredoc | Same query text, plus one newline at the end |

## 9. Security notes

### Secrets

| Control | Where | Result |
|---|---|---|
| The SQL password is a secure parameter | `iac.py` `SQL_PW`, `sql_arm()`, `sql_tf()` | ARM `securestring`, Bicep `@secure()`, Terraform `sensitive = true`. The password is never in the code. |
| The SSH public key is a parameter | `iac.py` `SSH_KEY`, `vm_arm()`, `vm_tf()` | The key is not in the code. You can change it for each deployment. |
| VM password login is off | `iac.py` `vm_arm()`, `vm_tf()` | `disablePasswordAuthentication` is true. |
| The app has no network access | `app.py`, `iac.py` | The app sends no data to Azure or to other hosts. |

### Injection in the generated code

| Control | Where | Result |
|---|---|---|
| HCL escapes | `iac.py` `q()` | `"`, `\`, `${` and `%{` become plain text. Input cannot become a Terraform expression. |
| Bicep escapes | `iac.py` `_bicep_str()` | `'`, `\` and `${` become plain text. |
| ARM `[` escape | `iac.py` `_to_arm()` | A string that starts with `[` becomes `[[`. ARM does not evaluate it as an expression. |
| ARM quotes in `resourceId()` | `iac.py` `_arm_str()` | `'` becomes `''`. |
| Heredoc escapes | `iac.py` `_hcl()` | In a KQL heredoc, `${` and `%{` become plain text. A query with a line `QUERY` becomes a quoted string. |
| Bicep `'''` strings | `iac.py` `_bicep()` | A `'''` string has no escapes and no interpolation. A query with `'''` becomes an escaped string. |
| No control characters | `iac.py` `validate()` | One-line fields cannot have control characters or Unicode line breaks. Code and line-list fields, such as tags, can have only new lines and tabs. A CR becomes a new line. |
| Strict field patterns | `iac.py` field `pattern` and `check` | Names, CIDRs, ports and priorities have only the permitted characters. |

### Secure defaults in the generated resources

| Resource | Default |
|---|---|
| Storage Account | HTTPS only, TLS 1.2, anonymous blob access off, public network access off |
| Key Vault | RBAC, purge protection on, soft delete 90 days, public network access off |
| Azure SQL Database | TLS 1.2, public network access off |
| App Service | HTTPS only, TLS 1.2, FTP off, managed identity on |
| Linux Virtual Machine | No public IP, SSH key only |
| Log Analytics Workspace | Microsoft Sentinel on |

NOTE: With public network access off, you must add a private endpoint to reach the resource. The app does not make private endpoints yet.

NOTE: Storage Account has shared key access on by default, because some tools still need it. Turn it off to force Entra ID authentication.

CAUTION: Terraform keeps `sql_admin_password` as plain text in the state file. Keep the state in a private backend with access control.

NOTE: Commit the `.terraform.lock.hcl` file that `terraform init` makes. The `~> 4.81` constraint alone lets the provider version change.

NOTE: ARM and Bicep do not have the resource group name in the code. The deploy command selects the group. The first line of each Bicep file shows the deploy command with the resource group from the form.

NOTE: A tag key cannot start with `[`, because ARM can read it as an expression.

NOTE: **Save…** writes the file that you select in the dialog. If the file exists, the dialog asks before it overwrites it.
