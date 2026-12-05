# Evidence — INC-02 (Suspicious PowerShell Execution + Recon)

Run [scenarios/incident_02_powershell/](../../scenarios/incident_02_powershell/) first.

| # | File | Status |
|---|---|---|
| 1 | `01_wazuh_alert_100012.png` — Wazuh dashboard alert view for DET-03 | REQUIRES LOCAL VERIFICATION |
| 2 | `02_wazuh_alert_100016.png` — same, for DET-06 | REQUIRES LOCAL VERIFICATION |
| 3 | `03_alerts_export.json` — raw alert export for both | Provided — from the engine run |
| 4 | `04_sysmon_eventviewer.png` — Sysmon Operational log, filtered to Event ID 1, for the window | REQUIRES LOCAL VERIFICATION |
| 5 | `05_powershell_transcript.png` — screenshot of the PowerShell window showing exactly what was typed, timestamped | REQUIRES LOCAL VERIFICATION |
| 6 | `06_decoded_command.txt` — the decoded contents of the `-EncodedCommand` payload | Provided — from the engine run |
| 7 | `07_timeline.md` — output of `scripts/timeline.py` | Provided — from the engine run |
| 8 | `08_incident_report.md` — the completed report | Provided — from the engine run |

Rows marked **Provided** hold text or data taken from the engine run on 2026-12-05: events scripted from the scenario steps were sent to a real Wazuh 4.14.11 manager and the alerts it wrote were saved (alert exports are the manager's own `alerts.json` lines, unedited). No VM was involved. Rows still marked `REQUIRES LOCAL VERIFICATION` need the real lab: dashboard screenshots, Event Viewer, regedit and response-action evidence.
