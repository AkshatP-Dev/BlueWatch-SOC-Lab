# Evidence — INC-02 (Suspicious PowerShell Execution + Recon)

Run [scenarios/incident_02_powershell/](../../scenarios/incident_02_powershell/) first.

| # | File | Status |
|---|---|---|
| 1 | `01_wazuh_alert_100012.png` — Wazuh dashboard alert view for DET-03 | REQUIRES LOCAL VERIFICATION |
| 2 | `02_wazuh_alert_100016.png` — same, for DET-06 | REQUIRES LOCAL VERIFICATION |
| 3 | `03_alerts_export.json` — raw alert export for both | REQUIRES LOCAL VERIFICATION |
| 4 | `04_sysmon_eventviewer.png` — Sysmon Operational log, filtered to Event ID 1, for the window | REQUIRES LOCAL VERIFICATION |
| 5 | `05_powershell_transcript.png` — screenshot of the PowerShell window showing exactly what was typed, timestamped | REQUIRES LOCAL VERIFICATION |
| 6 | `06_decoded_command.txt` — the decoded contents of the `-EncodedCommand` payload | REQUIRES LOCAL VERIFICATION |
| 7 | `07_timeline.md` — output of `scripts/timeline.py` | REQUIRES LOCAL VERIFICATION |
| 8 | `08_incident_report.md` — the completed report | REQUIRES LOCAL VERIFICATION |

Nothing above has been generated yet — this is the scaffold, not the evidence.
