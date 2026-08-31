# DET-04 — New Local User Account Created

| Field | Value |
|---|---|
| **Detection ID** | DET-04 |
| **Name** | New Local User Account Created |
| **Data source** | Windows Security Event Log on win-endpoint |
| **Wazuh rule ID** | `100017` ([wazuh-config/rules/bluewatch_account_mgmt.xml](../../wazuh-config/rules/bluewatch_account_mgmt.xml)) |
| **Trigger condition** | Windows Security Event ID `4720` ("A user account was created") |
| **Severity** | Medium (level 7) |
| **ATT&CK mapping** | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) — Create Account: Local Account |

## Why it matters
Creating a new local account is a classic persistence/foothold step — an attacker with temporary
access wants a durable one. It's also frequently completely legitimate (IT provisioning). Knowing
*who* is authorized to create accounts on this host, and alerting when anyone else does, is a
baseline every analyst has to establish for their own environment; this lab's baseline is "nobody,
it's a single-user lab machine."

## Expected alert
One alert at level 7, rule ID `100017`, per account creation event. Fields to expect:
`agent.name: win-endpoint`, `win.system.eventID: 4720`.

## Investigation steps
1. Identify the new account's name and who created it (the Security event's Subject fields).
2. Check whether this matches known, expected IT activity.
3. Check what happened to the account immediately after — see DET-05; INC-03/04 chains exactly this.
4. Check the new account's naming pattern — plausible-sounding "service account" names
   (`svc_*`, `backup*`, `admin*`) are a common way to hide a rogue account in plain sight.

## False-positive considerations
Legitimate in any environment with actual IT provisioning activity. In this single-user lab, any
4720 that isn't the analyst's own deliberate scenario execution is unexpected by definition — a
useful property for a training lab that a real, busier environment won't have.

## Response recommendation
If unauthorized: disable immediately (`net user <name> /active:no`), preserve evidence of the
account's properties and group memberships before removing, then remove
(`net user <name> /delete`) once evidence is captured. See
[INCIDENT_RESPONSE.md](../../INCIDENT_RESPONSE.md).
