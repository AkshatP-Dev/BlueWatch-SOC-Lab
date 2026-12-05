# DET-02 — Successful Authentication Following Repeated Failures

| Field | Value |
|---|---|
| **Detection ID** | DET-02 |
| **Name** | Successful Authentication Following Repeated Failures |
| **Data source** | Linux `auth.log` / journald on socsrv, correlated with DET-01 |
| **Wazuh rule ID** | `100011` ([wazuh-config/rules/bluewatch_auth.xml](../../wazuh-config/rules/bluewatch_auth.xml)) |
| **Trigger condition** | Wazuh's default rule `5715` ("sshd: authentication success") for the same source IP and username that triggered DET-01 (`100010`), within the following 180 seconds |
| **Severity** | High (level 12) |
| **ATT&CK mapping** | [T1110](https://attack.mitre.org/techniques/T1110/) (the attempt) → [T1078.003](https://attack.mitre.org/techniques/T1078/003/) (Valid Accounts: Local Accounts, once the credential works) |

> **Implementation note (verified on Wazuh 4.14.11):** Wazuh's stock rule 40112 ("Multiple
> authentication failures followed by a success", level 12) claims this login first, so the rule is
> declared under both `5715` and `40112` (`<if_sid>5715, 40112</if_sid>`). `frequency` must be at
> least 2 (`frequency="1"` is rejected); `2` means "this login plus one earlier 100010 alert".

## Why it matters
This is a correlation rule on purpose. A single failed login is noise. A single successful login is
completely normal. Failures-then-success, for the *same* account and source, in a short window, is a
story neither event tells alone — the point of writing this as its own rule rather than eyeballing
DET-01 alerts for a nearby success.

## Expected alert
One alert at level 12, rule ID `100011`, fired by the successful-login event itself, carrying the
same `srcip`/`srcuser` as the DET-01 alert it followed.

## Investigation steps
1. Confirm the DET-01 alert that preceded it (same srcip/srcuser, `100010`) — this rule shouldn't
   fire without one.
2. Pull everything the now-authenticated session did afterward — `auth.log` `sudo`/`su` entries at
   minimum; if socsrv had a shell history mechanism enabled, check that too.
3. Check whether the account's owner recognizes this login (in the lab: did *you* just do this?).
4. Escalate immediately if step 3 is "no" or can't be confirmed.

## False-positive considerations
Genuinely rare for this specific pattern to be benign — a real person rarely fails 5 times then
succeeds from the *same* source in under 3 minutes. The closer look is still worth doing (see FP-01),
but this detection should be treated as high-confidence by design.

## Response recommendation
Treat as a confirmed incident by default (see [INC-01](../../scenarios/incident_01_bruteforce/)):
capture evidence first, then disable or password-reset the account, and consider isolating the
source. Document even if investigation later downgrades it — the workflow in
[INVESTIGATION_PLAYBOOK.md](../../INVESTIGATION_PLAYBOOK.md) applies the same way regardless of
outcome.
