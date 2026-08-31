# Evidence — INC-04 (Privilege Escalation via Group Membership Change)

Run [scenarios/incident_04_privilege_change/](../../scenarios/incident_04_privilege_change/) after
INC-03. This is also where the combined INC-03→04 timeline lives.

| # | File | Status |
|---|---|---|
| 1 | `01_wazuh_alert_100018.png` — Wazuh dashboard alert view for DET-05 | REQUIRES LOCAL VERIFICATION |
| 2 | `02_alert_export.json` — raw alert export | REQUIRES LOCAL VERIFICATION |
| 3 | `03_eventviewer_4732.png` — Windows Security Event Viewer entry for Event ID 4732 | REQUIRES LOCAL VERIFICATION |
| 4 | `04_terminal_transcript.png` — screenshot of the `net localgroup ... /add` command, timestamped | REQUIRES LOCAL VERIFICATION |
| 5 | `05_response_verification.png` — evidence the account was removed from the group and deleted | REQUIRES LOCAL VERIFICATION |
| 6 | `06_timeline_inc03_04.md` — combined INC-03→04 timeline, via `scripts/timeline.py` | REQUIRES LOCAL VERIFICATION |
| 7 | `07_incident_report.md` — the completed report | REQUIRES LOCAL VERIFICATION |

Nothing above has been generated yet — this is the scaffold, not the evidence.
