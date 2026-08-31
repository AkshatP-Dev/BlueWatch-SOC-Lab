# Evidence — INC-01 (Brute-Force SSH Authentication)

Run [scenarios/incident_01_bruteforce/](../../scenarios/incident_01_bruteforce/) first. Save every
file below into this folder using the exact names shown, then update
[RESULTS.md](../../RESULTS.md).

| # | File | Status |
|---|---|---|
| 1 | `01_wazuh_alert_100010.png` — Wazuh dashboard alert view for DET-01 (rule ID, level, timestamp, agent) | REQUIRES LOCAL VERIFICATION |
| 2 | `02_wazuh_alert_100011.png` — same, for DET-02 | REQUIRES LOCAL VERIFICATION |
| 3 | `03_alerts_export.json` — raw alert export for both (dashboard Discover export, or `log_parser.py` input) | REQUIRES LOCAL VERIFICATION |
| 4 | `04_auth_log_excerpt.txt` — the raw `auth.log` lines for the window | REQUIRES LOCAL VERIFICATION |
| 5 | `05_attacker_terminal.png` — screenshot/transcript of the host-terminal script, timestamped | REQUIRES LOCAL VERIFICATION |
| 6 | `06_response_verification.png` — evidence of any response action taken (e.g. account disabled), if applicable | REQUIRES LOCAL VERIFICATION |
| 7 | `07_timeline.md` — output of `scripts/timeline.py` for this incident | REQUIRES LOCAL VERIFICATION |
| 8 | `08_incident_report.md` — the completed report, from `scripts/report_generator.py` + `docs/incident_report_template.md` | REQUIRES LOCAL VERIFICATION |

Nothing above has been generated yet — this is the scaffold, not the evidence.
