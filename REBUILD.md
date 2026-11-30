# Azure IaC code generator: rebuild brief

> NOTE: This document uses ASD-STE100 Simplified Technical English. It is a brief that you can give to an AI agent. The agent builds the tool from zero, with no source code. See also [README.md](README.md), [DESIGN.md](DESIGN.md) and [SECURITY-FAQ.md](SECURITY-FAQ.md).

## 1. Goal and users

Build a desktop app that writes Infrastructure as Code for Azure resources. The user picks a resource, fills in a form, and gets Terraform, Bicep and ARM JSON code to copy or save. The users are cloud and security engineers who put the code in a pull request. The app does not connect to Azure.

## 2. Requirements

1. The tool must run with Python 3.10 or later and no other package. Use the GUI toolkit that is in the Python standard library.
2. The window must have three areas. The first is a tree of resources by category. The second is a form for the chosen resource. The third has one tab for each output format, with **Copy** and **Save** buttons.
3. The tool must support these 15 resources:
   - Resource Group (subscription scope), Virtual Network with subnets, Network Security Group with rules, Public IP Address.
   - Linux Virtual Machine (uses an existing VNet and subnet), App Service (plan and web app), Storage Account, Azure SQL Database (server and one database), Key Vault.
   - Log Analytics Workspace (with optional Microsoft Sentinel onboarding), a scheduled Sentinel analytics rule.
   - Azure Monitor: email Action Group, Metric Alert, Log Search (KQL) Alert, Activity Log Alert.
4. The user must be able to select one or more formats. The tool must write only the selected formats.
5. The tool must build each form from data, not from code for each resource. One resource description has the fields, the validation rules, and the code writers.
6. The tool must check every value before it writes code. It must show all errors together, and write no code if there is one error.
7. The checks must follow the Azure rules for names (length, characters, start and end), regions, number ranges, ports, priorities, durations and time windows. CIDRs must be strict IPv4. Subnets must be /29 or larger, inside the address space, and must not overlap.
8. When the user selects another resource, the tool must clear the code tabs. Old code must not show with a new form.
9. ARM and Bicep must always describe the same resources. Terraform uses azurerm 4.x (version 4.81 or later) and must be formatted as `terraform fmt` formats it.
10. The Terraform code must start with the provider block and a note about the subscription ID. Bicep must start with a comment that shows the deploy command.
11. A Sentinel rule ID must be stable. The same resource group, workspace and rule name must give the same ID. The group and workspace names are not case-sensitive. A different rule name must give a different ID.
12. An alert with no action group must still be generated. It must have a WARNING comment in Terraform and Bicep, and the app must show the same warning.
13. The app can show its messages in a friendly way, for example with a cartoon character and a speech bubble. This is optional.

## 3. Inputs and outputs

Input: form values, as text, choices, whole numbers, true or false, and lists with one item on each line (for example `name=prefix` for subnets, `key=value` for tags). Each field has the limits that Azure sets for it.

Output: one text for each selected format. File types are `.tf`, `.bicep` and `.json`. The default file name is `main`.

Example input: a Virtual Network named `vnet-demo`, address space `10.0.0.0/16`, subnet `snet-app=10.0.1.0/24`. The output has one VNet with one subnet in each format.

## 4. Design constraints

- The tool does not connect to Azure and does not deploy. Reason: no credentials and no risk to a subscription.
- Use the standard library only. Reason: nothing to install or to audit.
- Use one internal model for ARM and Bicep, and a separate one for Terraform. Reason: ARM and Bicep must not differ, and the Terraform types and names differ.
- Use data to describe resources. Reason: the form and the checks cannot disagree, and a new resource needs no GUI change.
- Generated resources must be secure by default. Reason: the user does not change a safe default by mistake.

## 5. Security requirements

1. Code must never have a password or a key. The SQL admin password must be a secure parameter (ARM `securestring`, Bicep `@secure()`, Terraform `sensitive`). The SSH public key and the admin user name must be parameters.
2. A VM must use SSH key sign-in only.
3. Defaults: HTTPS only, TLS 1.2, public network access off, no anonymous blob access. Key Vault: purge protection on, soft delete 90 days. VM: no public IP. App Service: FTP off, managed identity on.
4. A form value must never become code. Escape each value for its format, including template starts (`${`, `%{`, a leading `[`). Refuse control characters and Unicode line breaks. A tag key must not start with `[`.
5. KQL text must stay readable. In Terraform use a heredoc, and use a quoted string when the text has the heredoc end marker. In Bicep use a triple-quote string, and use an escaped string when the text has a triple quote.
6. The save action must write only to the path that the user selects. It must ask before it overwrites a file.
7. The repo must keep state files, variable files and environment files out of git.

## 6. Edge cases and acceptance checks

Edge cases that the tests found:

- A subnet outside the address space, two subnets that overlap, two address spaces that overlap, and subnet names that repeat with different case.
- A bare IP or a netmask where a CIDR is needed, a number with an underscore or non-ASCII digits, and a leading zero in a JSON number.
- Subnet names that give the same Terraform label.
- A CR or a line break character in a field.
- A query that has `${`, `%{`, `'''` or a line that is only the heredoc end marker.
- Key Vault names with two hyphens in a row, and a Key Vault with purge protection off (leave the value out, do not write false).
- Duplicate email receivers, and more than 1000 receivers.
- An alert window that is shorter than the frequency.

Acceptance checks:

1. A test suite of about 120 tests passes. It covers validation limits, escapes, secrets, conditional output, Sentinel rules and alerts.
2. For all 15 resources and every option, `terraform validate` accepts the output, and `terraform fmt -check` finds no change.
3. For all 15 resources, `az bicep build` has no error and no linter warning. `az bicep decompile` of the ARM JSON has no error.
4. No output has a secret value.

## 7. Out of scope

- Deploy, sign in to Azure, or read an Azure subscription.
- Other clouds.
- Private endpoints, import of existing code, and a state backend.
- Check of KQL text.
