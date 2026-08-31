# DET-05 — Local Group Membership Modification

| Field | Value |
|---|---|
| **Detection ID** | DET-05 |
| **Name** | Local Group Membership Modification |
| **Data source** | Windows Security Event Log on win-endpoint |
| **Wazuh rule ID** | `100018` ([wazuh-config/rules/bluewatch_account_mgmt.xml](../../wazuh-config/rules/bluewatch_account_mgmt.xml)) |
| **Trigger condition** | Windows Security Event ID `4732` ("A member was added to a security-enabled local group") — any group, not only Administrators; see the note below |
| **Severity** | Critical (level 12) |
| **ATT&CK mapping** | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) — Account Manipulation: Additional Local or Domain Groups |

## Why it matters
This is the step that turns "an account exists" into "an account can do real damage" — the highest
severity detection in the lab for exactly that reason. An account with no group membership is mostly
inert; the same account added to Administrators can do anything.

## Scope note
This rule deliberately fires on **any** local group addition, not only Administrators. The blueprint
originally scoped this to Administrators specifically, but the Windows-side field that names *which*
group was added to (Event 4732's target-group field) wasn't independently confirmed against Wazuh's
published ruleset before this rule shipped — see the comment header in `bluewatch_account_mgmt.xml`.
Firing broader and letting the analyst identify the group during triage is both the safer engineering
choice here and, honestly, a defensible real-world one: additions to Remote Desktop Users or Backup
Operators matter too, not only Administrators.

## Expected alert
One alert at level 12, rule ID `100018`, per group-membership-add event.

## Investigation steps
1. Identify which account was added, to which group, by whom.
2. If the group is Administrators (or another sensitive group — Remote Desktop Users, Backup
   Operators), treat as Critical regardless of any other context.
3. Cross-reference against DET-04 — was this account created moments earlier? (See INC-03→04.)
4. Check whether the "who performed the action" account itself shows any other suspicious activity.

## False-positive considerations
Legitimate in a real environment during normal privilege grants. In this lab, same reasoning as
DET-04 — any unexpected occurrence is investigatable by definition.

## Response recommendation
Revert immediately (`net localgroup <group> <account> /remove`), capture evidence of the membership
change before reverting, and treat the account itself per DET-04's response guidance.
