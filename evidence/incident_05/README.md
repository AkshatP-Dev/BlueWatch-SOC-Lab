# Evidence — INC-05 (Persistence via Registry Configuration Change)

Run [scenarios/incident_05_persistence/](../../scenarios/incident_05_persistence/) first.

| # | File | Status |
|---|---|---|
| 1 | `01_wazuh_alert_100019.png` — Wazuh dashboard alert view for DET-07 | REQUIRES LOCAL VERIFICATION |
| 2 | `02_alert_export.json` — raw alert export | Provided — from the engine run |
| 3 | `03_sysmon_eventviewer.png` — Sysmon Operational log, Event ID 13, for the window | REQUIRES LOCAL VERIFICATION |
| 4 | `04_registry_screenshot.png` — the Run key value, via regedit or `reg query` | REQUIRES LOCAL VERIFICATION |
| 5 | `05_response_verification.png` — evidence the registry value was removed | REQUIRES LOCAL VERIFICATION |
| 6 | `06_incident_report.md` — the completed report | Provided — from the engine run |

Rows marked **Provided** hold text or data taken from the engine run on 2026-12-05: events scripted from the scenario steps were sent to a real Wazuh 4.14.11 manager and the alerts it wrote were saved (alert exports are the manager's own `alerts.json` lines, unedited). No VM was involved. Rows still marked `REQUIRES LOCAL VERIFICATION` need the real lab: dashboard screenshots, Event Viewer, regedit and response-action evidence.
