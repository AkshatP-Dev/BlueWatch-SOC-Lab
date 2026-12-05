# Evidence — INC-01 (Brute-Force SSH Authentication)

Run [scenarios/incident_01_bruteforce/](../../scenarios/incident_01_bruteforce/) first. Save every
file below into this folder using the exact names shown, then update
[RESULTS.md](../../RESULTS.md).

| # | File | Status |
|---|---|---|
| 1 | `01_wazuh_alert_100010.png` — Wazuh dashboard alert view for DET-01 (rule ID, level, timestamp, agent) | REQUIRES LOCAL VERIFICATION |
| 2 | `02_wazuh_alert_100011.png` — same, for DET-02 | REQUIRES LOCAL VERIFICATION |
| 3 | `03_alerts_export.json` — raw alert export for both (dashboard Discover export, or `log_parser.py` input) | Provided — from the engine run |
| 4 | `04_auth_log_excerpt.txt` — the raw `auth.log` lines for the window | Provided — from the engine run |
| 5 | `05_attacker_terminal.png` — screenshot/transcript of the host-terminal script, timestamped | REQUIRES LOCAL VERIFICATION |
| 6 | `06_response_verification.png` — evidence of any response action taken (e.g. account disabled), if applicable | REQUIRES LOCAL VERIFICATION |
| 7 | `07_timeline.md` — output of `scripts/timeline.py` for this incident | Provided — from the engine run |
| 8 | `08_incident_report.md` — the completed report, from `scripts/report_generator.py` + `docs/incident_report_template.md` | Provided — from the engine run |

Rows marked **Provided** hold text or data taken from the engine run on 2026-12-05: events scripted from the scenario steps were sent to a real Wazuh 4.14.11 manager and the alerts it wrote were saved (alert exports are the manager's own `alerts.json` lines, unedited). No VM was involved. Rows still marked `REQUIRES LOCAL VERIFICATION` need the real lab: dashboard screenshots, Event Viewer, regedit and response-action evidence.
