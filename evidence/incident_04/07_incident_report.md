# Incident Report: INC-04 — Privilege escalation via local group membership change

## Incident Summary
**Severity:** Critical · **Classification:** True Positive

Windows Security event 4732 reported a member added to the local `Administrators` group by `adminuser`; the member SID is the one of the account created in INC-03. BlueWatch DET-05 (`100018`, level 12) fired.

**VM run (Reported):** the lab owner ran this scenario on the VM lab; DET-05 (`100018`) fired, as in the engine run.

**Evidence basis:** the alerts, timestamps and raw records below were observed in an engine run on 2026-12-05: a real Wazuh 4.14.11 manager (`wazuh-analysisd`) with this repository's rules loaded, fed with events scripted from the scenario steps. The VM run above is Reported by the lab owner; no export, log or screenshot from it is included here. Raw alert records: `evidence/engine_replay/INC-04_alerts.json`.


## Detection
- **Detection rule(s):** 100018
- **Alert timestamp:** 2026-12-05 09:18:11 UTC (100018)

## Timeline
| Time (UTC, manager clock) | Event sent | Alert observed |
|---|---|---|
| 09:18:11 | Security 4732 member svc_update -> Administrators | `100018` level 12 — BlueWatch DET-05: account added to a local security group - identify which group during … |

INC-03's alert was raised 3 s earlier in this run (the scenario suggests about 2 minutes between the two steps on a real endpoint).


## Affected Host
win-endpoint (Wazuh agent 001, 192.168.56.20)

## Affected User
svc_update (member SID S-1-5-21-1111111111-2222222222-3333333333-1001; change made by adminuser)

## Evidence
- `evidence/engine_replay/INC-04_alerts.json` — alerts observed in the run, one object per step
- `evidence/engine_replay/scenario_run_transcript.txt` — console output of the run
- Not included: alert exports and logs from the lab owner's VM run (no screenshots were taken)


## Investigation
1. **Validate.** Security event ID 4732: member SID `S-1-5-21-1111111111-2222222222-3333333333-1001` added to `Administrators` by `adminuser`.
2. **Contextualize.** The SID is the one of `svc_update`, created in INC-03 minutes earlier in the narrative — a new account that is immediately made an administrator.
3. **Correlate.** INC-03 then INC-04 is the "create account, then escalate" chain.
4. **Rule scope.** `100018` fires for any local group, not only Administrators (an earlier run with `Remote Desktop Users` also gave level 12 — see [RESULTS.md](../../RESULTS.md)), so the analyst has to read the group name from the event.


## MITRE ATT&CK Mapping
- `T1098.007` Account Manipulation: Additional Local or Domain Groups (DET-05, `100018`). Taken from [MITRE_MAPPING.md](../../MITRE_MAPPING.md).


## Classification
True Positive

## Impact
In the scenario the new account holds administrator rights. No use of those rights was generated in the run. No real system was involved.


## Containment
Not recorded in this report. Planned per [INCIDENT_RESPONSE.md](../../INCIDENT_RESPONSE.md): collect evidence first, then revert the membership.


## Remediation
Not recorded in this report. `net localgroup administrators svc_update /remove`, then `net user svc_update /delete`, after the evidence is captured.


## Lessons Learned
- DET-05 fired as designed; no rule change was needed.
- Level 12 for every group change makes the alert loud; severity should be settled by the group named in the event, not by the rule level.


## Final Disposition
Escalate (true positive, as the scenario is designed). Response actions are not recorded in this report.

