# INC-03 to INC-04 timeline

| Time | Gap | Source | Event |
|---|---|---|---|
| 09:18:08 | — | Wazuh alert | Security 4720 TargetUserName=svc_update -> rule 100017 (level 7): BlueWatch DET-04: new local user account created |
| 09:18:11 | +3s | Wazuh alert | Security 4732 member svc_update -> Administrators -> rule 100018 (level 12): BlueWatch DET-05: account added to a local security group - identify which group during triage; Administrators/Remote Desktop Users/Backup Operators warrant immediate escalation |

_Total span: 3s, 2 events._

_Built with `scripts/timeline.py` from the alerts observed in the engine run on 2026-12-05 (manager clock, UTC). The events were scripted and sent to a real Wazuh manager; no VM was involved._
