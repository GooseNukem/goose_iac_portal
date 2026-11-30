# Goose IaC Portal: Security FAQ

> NOTE: This document uses ASD-STE100 Simplified Technical English. It gives short answers. The [README.md](README.md) security section has the full tables of controls. [DESIGN.md](DESIGN.md) tells why the tool is built as it is. [REBUILD.md](REBUILD.md) is the brief to build the tool again.

## Accounts and network

### Does the tool need an account or a password?

No. The tool has no login. It does not connect to Azure or to any other host. Where: `app.py` and `iac.py` import no network library.

### Where does my data go?

To four places only: the form on the screen, the code tabs, the clipboard (**Copy**), and the file that you select in the **Save…** dialog. The tool writes no log, no cache and no settings file. Where: `App.copy()` and `App.save()` in `app.py`.

## Secrets in the generated code

### How does the generated code handle passwords and keys?

The code never has a password or a key. These values are deploy-time parameters:

| Value | ARM | Bicep | Terraform |
|---|---|---|---|
| SQL admin password | `securestring` | `@secure()` | `sensitive = true` |
| SSH public key | parameter | parameter | variable |
| Admin user name | parameter with a default | parameter with a default | variable with a default |

Where: `SQL_PW` and `SSH_KEY` in `iac.py`, and `sql_arm()`, `sql_tf()`, `vm_arm()`, `vm_tf()`.

WARNING: Terraform keeps `sql_admin_password` as plain text in its state file. Keep the state in a private backend with access control.

### Can a VM use a password to sign in?

No. `disablePasswordAuthentication` and `disable_password_authentication` are always true. Where: `vm_arm()` and `vm_tf()`. The form has no option to change it.

### What does the tool not protect?

- It does not check the strength of the SQL password. The tool never sees it.
- It does not check the SSH public key. The key is public, so it is not secret.
- The email addresses that you type go into the generated code. Use a team mailbox.
- A tenant ID that you type goes into the Key Vault code.

## Input checks

### How does the tool check the form values?

Each field has a rule: a pattern, a list of choices, a number range, or a check for each line. Then the resource checks the fields together. If there is one error, the tool writes no code. Where: `validate()` in `iac.py`, and the `check` functions such as `vnet_check()`, `nsg_check()` and `rule_check()`.

### What happens with a control character in a field?

The tool refuses it. One-line fields cannot have control characters or Unicode line breaks. Code and line-list fields can have only new lines and tabs. A CR becomes a new line. Where: `validate()`.

### Can a form value become code?

No. Each renderer escapes the value for its format:

| Format | Control | Where |
|---|---|---|
| Terraform | `"`, `\`, `${` and `%{` are escaped | `q()` |
| Terraform heredoc | `${` and `%{` are escaped. A query with a line `QUERY` becomes a quoted string. | `_hcl()` |
| Bicep | `'`, `\` and `${` are escaped | `_bicep_str()` |
| Bicep `'''` string | Not used if the text has `'''` | `_bicep()` |
| ARM | A string that starts with `[` becomes `[[` | `_to_arm()` |
| ARM `resourceId()` | `'` becomes `''` | `_arm_str()` |

Field patterns also limit the characters in names, CIDRs, ports and priorities. A tag key cannot start with `[` or have `< > % & \ ? /`. Where: `_tag()` and the `pattern` of each `Field`.

### Does the tool check KQL queries?

No. It checks the entity types and identifiers of a Sentinel rule against a fixed list. It does not check the query or the column names. Test the query in Log Analytics before you deploy the rule.

## Generated resources

### Are the generated resources secure?

The defaults are safe. The user can change most of them in the form.

| Resource | Default |
|---|---|
| Storage Account | HTTPS only, TLS 1.2, anonymous blob access off, public network access off |
| Key Vault | RBAC, purge protection on, soft delete 90 days, public network access off |
| Azure SQL Database | TLS 1.2, public network access off |
| App Service | HTTPS only, TLS 1.2, FTP off, managed identity on |
| Linux Virtual Machine | No public IP, SSH key only |

Where: `sa_arm()`, `kv_arm()`, `sql_arm()`, `app_arm()`, `vm_arm()` and their `_tf()` partners.

NOTE: Storage Account has shared key access on by default. Turn it off to force Entra ID authentication.

NOTE: The tool does not read your Azure subscription. It cannot know if a public IP or a rule that you chose is a risk.

## Files

### What happens when I save a file?

`App.save()` writes the code to the path that you select in the dialog, in UTF-8. The dialog asks before it overwrites an existing file. If the tool cannot write the file, the goose shows the error. The tool does not change the path.

### Does git keep generated code or state out of the repo?

`.gitignore` has `.terraform/`, `*.tfstate`, `*.tfvars` and `.env`. Commit the `.terraform.lock.hcl` file that `terraform init` makes. Do not commit a `.tfvars` file that has the SQL password.

## Other limits

- The tool has no dependency scan, because it has no packages.
- The tool has no authorization. Anyone who can run it on the computer can use it.
