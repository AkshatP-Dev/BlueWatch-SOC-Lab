# Evidence — INC-04 (Privilege Escalation via Group Membership Change)

Run [scenarios/incident_04_privilege_change/](../../scenarios/incident_04_privilege_change/) after
INC-03. This is also where the combined INC-03→04 timeline lives.

| # | File | Status |
|---|---|---|
| 1 | `01_wazuh_alert_100018.png` — Wazuh dashboard alert view for DET-05 | REQUIRES LOCAL VERIFICATION |
| 2 | `02_alert_export.json` — raw alert export | Provided — from the engine run |
| 3 | `03_eventviewer_4732.png` — Windows Security Event Viewer entry for Event ID 4732 | REQUIRES LOCAL VERIFICATION |
| 4 | `04_terminal_transcript.png` — screenshot of the `net localgroup ... /add` command, timestamped | REQUIRES LOCAL VERIFICATION |
| 5 | `05_response_verification.png` — evidence the account was removed from the group and deleted | REQUIRES LOCAL VERIFICATION |
| 6 | `06_timeline_inc03_04.md` — combined INC-03→04 timeline, via `scripts/timeline.py` | Provided — from the engine run |
| 7 | `07_incident_report.md` — the completed report | Provided — from the engine run |

Rows marked **Provided** hold text or data taken from the engine run on 2026-12-05: events scripted from the scenario steps were sent to a real Wazuh 4.14.11 manager and the alerts it wrote were saved (alert exports are the manager's own `alerts.json` lines, unedited). No VM was involved. Rows still marked `REQUIRES LOCAL VERIFICATION` need the real lab: dashboard screenshots, Event Viewer, regedit and response-action evidence.
