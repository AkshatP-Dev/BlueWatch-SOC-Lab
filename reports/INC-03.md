# Incident Report: INC-03 — Unauthorized local account creation (svc_update)

## Incident Summary
**Severity:** Medium · **Classification:** True Positive

Windows Security event 4720 reported a new local account `svc_update`, created by `adminuser`. BlueWatch DET-04 (`100017`, level 7) fired.

**Evidence basis:** this report was generated from an *engine replay* run on 2026-12-05: synthetic events were sent to a real Wazuh 4.14.11 manager (`wazuh-analysisd`) with the repository's rules loaded, and the alerts below are what that manager wrote. The VM scenario was **not executed**, so there are no screenshots, Event Viewer entries or raw VM logs. Raw alert records: `evidence/engine_replay/INC-03_alerts.json`.


## Detection
- **Detection rule(s):** 100017
- **Alert timestamp:** 2026-12-05 08:32:17 UTC (100017)

## Timeline
| Time (UTC, manager clock) | Replayed event | Alert raised |
|---|---|---|
| 08:32:17 | Security 4720 TargetUserName=svc_update | `100017` level 7 — BlueWatch DET-04: new local user account created |


## Affected Host
win-endpoint (Wazuh agent 001, 192.168.56.20)

## Affected User
svc_update (account created by adminuser)

## Evidence
- `evidence/engine_replay/INC-03_alerts.json` — alerts captured from the replay, one object per step
- `evidence/engine_replay/scenario_run_transcript.txt` — console output of the run
- Not available: screenshots, Windows Event Viewer entries and raw VM logs (VM scenario not run)


## Investigation
1. **Validate.** The alert is Security event ID 4720 on `win-endpoint`. The new account is `svc_update`; the creator is `adminuser`.
2. **Contextualize.** The name `svc_update` imitates a service account (see [DET-04](../detections/account_management/DET-04_account_creation.md)). Creating a local account needs elevation, so the creating session was an administrator.
3. **Correlate.** Continues into INC-04 (the same account is then added to Administrators).
4. **Not observable in a replay:** whether the account creation was authorized, and the creator's other activity.


## MITRE ATT&CK Mapping
- `T1136.001` Create Account: Local Account (DET-04, `100017`). Taken from [MITRE_MAPPING.md](../MITRE_MAPPING.md) and the alert's own tag.


## Classification
True Positive

## Impact
A new local account exists in the scenario. No use of the account was generated in the replay. No real system was involved.


## Containment
Not performed (no live host). Planned per [INCIDENT_RESPONSE.md](../INCIDENT_RESPONSE.md): hold, and handle together with INC-04.


## Remediation
Not performed. Remove the account with `net user svc_update /delete` once INC-04's evidence is captured.


## Lessons Learned
- DET-04 fired as designed on the first attempt; no rule change was needed.
- The alert itself carries both the new account and the creating account, which is what a triage needs first.


## Final Disposition
Escalate (true positive, as the scenario is designed), together with INC-04. Response not carried out (no live host).

