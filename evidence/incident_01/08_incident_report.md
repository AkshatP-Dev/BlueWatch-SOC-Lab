# Incident Report: INC-01 — Brute-force SSH authentication followed by a successful login

## Incident Summary
**Severity:** High · **Classification:** True Positive

9 failed SSH password attempts for `labuser` from `192.168.56.1`, 3 seconds apart (24 s from the first to the last), were followed 3 seconds later by a successful login from the same address. BlueWatch DET-01 (`100010`, level 8) fired on the 5th failure and DET-02 (`100011`, level 12) fired on the successful login. Wazuh's own rule 5763 (level 10, brute force) fired on the 9th failure.

**VM run (Reported):** the lab owner ran this scenario on the VM lab; DET-01 (`100010`) and DET-02 (`100011`) fired, as in the engine run.

**Evidence basis:** the alerts, timestamps and raw records below were observed in an engine run on 2026-12-05: a real Wazuh 4.14.11 manager (`wazuh-analysisd`) with this repository's rules loaded, fed with events scripted from the scenario steps. The VM run above is Reported by the lab owner; no export, log or screenshot from it is included here. Raw alert records: `evidence/engine_replay/INC-01_alerts.json`.


## Detection
- **Detection rule(s):** 100010, 100011
- **Alert timestamp:** 2026-12-05 09:17:35 UTC (100010); 2026-12-05 09:17:51 UTC (100011)

## Timeline
| Time (UTC, manager clock) | Event sent | Alert observed |
|---|---|---|
| 09:17:23 | sshd Failed password #1 labuser from 192.168.56.1 | `5760` level 5 — sshd: authentication failed. |
| 09:17:26 | sshd Failed password #2 labuser from 192.168.56.1 | `5760` level 5 — sshd: authentication failed. |
| 09:17:29 | sshd Failed password #3 labuser from 192.168.56.1 | `5760` level 5 — sshd: authentication failed. |
| 09:17:32 | sshd Failed password #4 labuser from 192.168.56.1 | `5760` level 5 — sshd: authentication failed. |
| 09:17:35 | sshd Failed password #5 labuser from 192.168.56.1 | `100010` level 8 — BlueWatch DET-01: 5 or more SSH authentication failures for the same account from the … |
| 09:17:38 | sshd Failed password #6 labuser from 192.168.56.1 | `5760` level 5 — sshd: authentication failed. |
| 09:17:41 | sshd Failed password #7 labuser from 192.168.56.1 | `5760` level 5 — sshd: authentication failed. |
| 09:17:44 | sshd Failed password #8 labuser from 192.168.56.1 | `5760` level 5 — sshd: authentication failed. |
| 09:17:48 | sshd Failed password #9 labuser from 192.168.56.1 | `5763` level 10 — sshd: brute force trying to get access to the system. Authentication failed. |
| 09:17:51 | sshd Accepted password labuser from 192.168.56.1 | `100011` level 12 — BlueWatch DET-02: successful SSH login immediately following a DET-01 brute-force alert … |


## Affected Host
socsrv (Wazuh agent 002, 192.168.56.10) - SSH target

## Affected User
labuser

## Evidence
- `evidence/engine_replay/INC-01_alerts.json` — alerts observed in the run, one object per step
- `evidence/engine_replay/scenario_run_transcript.txt` — console output of the run
- Not included: alert exports and logs from the lab owner's VM run (no screenshots were taken)


## Investigation
1. **Validate.** `100010` requires 5 stock-rule-5760 failures within 120 s for the same user and source IP. The data shows exactly that: user `labuser`, source `192.168.56.1`, one failure every 3 s. It fired once, at the 5th failure.
2. **Contextualize.** The source `192.168.56.1` is the host machine on the host-only network (the scenario makes the host the "attacker"); `labuser` is the dedicated lab account. The method is SSH password authentication, i.e. a network logon.
3. **Correlate.** `100011` fired on the `Accepted password` line 3 s after the last failure, for the same account and source, inside DET-02's 180 s window. The full sequence (first failure to success) took 27 s.
4. **Discriminators against FP-01** ([INVESTIGATION_PLAYBOOK.md](../../INVESTIGATION_PLAYBOOK.md)): remote source, network logon, high velocity (9 failures in 24 s). FP-01 is a local console logon with 2 failures.
5. **Not observed in the engine run:** the account's earlier login history and any activity after the login — none was generated.


## MITRE ATT&CK Mapping
- `T1110.001` Brute Force: Password Guessing (DET-01, `100010`)
- `T1110` Brute Force then `T1078.003` Valid Accounts: Local Accounts (DET-02, `100011`)

Taken from [MITRE_MAPPING.md](../../MITRE_MAPPING.md). The manager also tagged stock rule 5760 with `T1021.004` (Remote Services: SSH).


## Classification
True Positive

## Impact
In the scenario the attacker ends up with a valid session as `labuser`. No post-login activity was generated in the run, so no further impact was observed. No real system was involved.


## Containment
Not recorded in this report. Planned per [INCIDENT_RESPONSE.md](../../INCIDENT_RESPONSE.md): collect the alert JSON and raw `auth.log` window first, then disable `labuser` (`passwd -l labuser`) and consider isolating the source.


## Remediation
Not recorded in this report. Recommended: reset the `labuser` password and re-enable the account only after review.


## Lessons Learned
- The rules **as first committed raised no BlueWatch alert** for this scenario — only stock 5760 / 5763 / 40112. DET-01 was a child of stock rule 5716 and was never evaluated, and DET-02 was pre-empted by stock 40112. Both were fixed before this run (see the defects table in [RESULTS.md](../../RESULTS.md)).
- `100010` fired once, on failure 5, and did not fire again on failures 6-8; stock 5763 fired on failure 9.
- Stock and custom rules overlap on SSH brute force, so rule ordering ("first matching sibling wins") mattered as much as each rule's own match logic.


## Final Disposition
Escalate (true positive, as the scenario is designed). Response actions are not recorded in this report.

