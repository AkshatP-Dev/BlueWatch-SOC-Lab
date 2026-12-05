# Evidence — INC-05 (Persistence via Registry Configuration Change)

Run [scenarios/incident_05_persistence/](../../scenarios/incident_05_persistence/) first.

| # | File | Status |
|---|---|---|
| 1 | `02_alert_export.json` — raw alert export | Provided — from the engine run |
| 2 | `06_incident_report.md` — the completed report | Provided — from the engine run |

Rows marked **Provided** hold text or data taken from the engine run on 2026-12-05: events scripted from the scenario steps were sent to a real Wazuh 4.14.11 manager and the alerts it wrote were saved (alert exports are the manager's own `alerts.json` lines, unedited). No VM was involved. Screenshots are deliberately not part of this checklist: the text exports carry the same information and can be checked. Replace the engine-run files with exports from the VM run when they exist.
