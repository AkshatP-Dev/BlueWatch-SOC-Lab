# DET-01 — Multiple Failed SSH Authentications

| Field | Value |
|---|---|
| **Detection ID** | DET-01 |
| **Name** | Multiple Failed SSH Authentications |
| **Data source** | Linux `auth.log` / journald on socsrv, via Wazuh's built-in sshd decoder |
| **Wazuh rule ID** | `100010` ([wazuh-config/rules/bluewatch_auth.xml](../../wazuh-config/rules/bluewatch_auth.xml)) |
| **Trigger condition** | 5 or more occurrences of Wazuh's default rule `5716` ("sshd: authentication failed") for the same source IP and username within 120 seconds |
| **Severity** | Medium → High (level 8) |
| **ATT&CK mapping** | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) — Brute Force: Password Guessing |

## Why it matters
This is the earliest observable signal of a credential attack. The threshold (5 attempts / 120s) is
a starting point, not a law — too low and every mistyped password becomes a ticket, too high and a
slow, patient attacker never crosses it. Justifying and tuning that number, with evidence, is a core
SOC skill, not a one-time setting.

## Expected alert
A single Wazuh alert at level 8, rule ID `100010`, on the 5th failure within the window — not one
alert per failed attempt. Fields to expect: `agent.name: socsrv`, `data.srcip`, `data.dstuser` (Wazuh stores the SSH username there, not in `srcuser`),
`rule.mitre.id: ["T1110.001"]`.

## Investigation steps
1. Pull the raw `auth.log` lines for the window from the alert's `srcip`/`srcuser` pair.
2. Check whether the source IP has any prior legitimate history against this account.
3. Check the account itself — is it a real, actively-used account, or unused/decommissioned (higher
   suspicion if the latter)?
4. Check whether a DET-02 alert follows for the same pair — see that detection.
5. Check for the same pattern against other accounts from the same source (spraying vs. guessing).

## False-positive considerations
A legitimate user who mistypes their password repeatedly will trip this rule too — see FP-01 in
[scenarios/fp_01_password_retry/](../../scenarios/fp_01_password_retry/) for a worked example and
[INVESTIGATION_PLAYBOOK.md](../../INVESTIGATION_PLAYBOOK.md) for the general true/false-positive
comparison. Source (remote vs. local) and account history are the two fastest discriminators.

## Response recommendation
No automatic response — DET-01 alone is not yet evidence of compromise, only of an attempt. Watch
for DET-02. If the pattern continues or spreads across accounts, consider disabling the source at
the network level (host-only network — see [INCIDENT_RESPONSE.md](../../INCIDENT_RESPONSE.md)) and
document either way.
