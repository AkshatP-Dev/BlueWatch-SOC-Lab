# Evidence — INC-04 (Privilege Escalation via Group Membership Change)

Run [scenarios/incident_04_privilege_change/](../../scenarios/incident_04_privilege_change/) after
INC-03. This is also where the combined INC-03→04 timeline lives.

| # | File | Status |
|---|---|---|
| 1 | `02_alert_export.json` — raw alert export | Provided — from the engine run |
| 2 | `06_timeline_inc03_04.md` — combined INC-03→04 timeline, via `scripts/timeline.py` | Provided — from the engine run |
| 3 | `07_incident_report.md` — the completed report | Provided — from the engine run |

Rows marked **Provided** hold text or data taken from the engine run on 2026-12-05: events scripted from the scenario steps were sent to a real Wazuh 4.14.11 manager and the alerts it wrote were saved (alert exports are the manager's own `alerts.json` lines, unedited). No VM was involved. Screenshots are deliberately not part of this checklist: the text exports carry the same information and can be checked. Replace the engine-run files with exports from the VM run when they exist.
