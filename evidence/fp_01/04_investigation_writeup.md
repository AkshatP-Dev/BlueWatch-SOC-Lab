# FP-01 investigation write-up

## Summary
**Severity:** Low · **Classification:** False Positive (benign)

Two failed Windows logons (event 4625) for `labuser` 5 s apart were followed by a successful logon (event 4624), all logon type 2 (interactive) from `127.0.0.1`. **No BlueWatch rule fired**: DET-01 and DET-02 only read the Linux `auth.log`. Only Wazuh's own low-level rules alerted (60122 at level 5 twice, 60118 at level 3).

**Evidence basis:** the alerts below were observed on 2026-12-05 on a real Wazuh 4.14.11 manager (`wazuh-analysisd`) with this repository's rules loaded, fed with events scripted from the scenario steps. The lab owner also ran the scenario on the VM lab and reports the same alerts. No export, log or screenshot from that VM run is included here, so the timestamps and raw records below come from the engine run. Raw alert records: `evidence/engine_replay/FP-01_alerts.json`.

## Investigation
Applying the four fastest discriminators from [INVESTIGATION_PLAYBOOK.md](../../INVESTIGATION_PLAYBOOK.md):

| Discriminator | Observed here | Points to |
|---|---|---|
| Source | `127.0.0.1` (the machine itself) | Local, not remote |
| Logon type | `2` (interactive / console) | Someone at the keyboard |
| Velocity | 2 failures, 5 s apart | Retry, not guessing |
| Outcome | Success on the next attempt, same account | Forgotten or mistyped password |

The failure events carry status `0xc000006d` / sub-status `0xc000006a` (wrong password for an existing account) — a typo, not a username sweep. The events were written to match the scenario, so this triage applies the playbook to events scripted to match, and is not a blind assessment. Account history and post-login behaviour were not observed in the engine run.

## Final disposition
Close as benign (false positive). No response action.
