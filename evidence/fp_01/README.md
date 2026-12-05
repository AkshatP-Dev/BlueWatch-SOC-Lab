# Evidence — FP-01 (Legitimate Password Retry, Misclassified as Brute Force)

Run [scenarios/fp_01_password_retry/](../../scenarios/fp_01_password_retry/) first.

| # | File | Status |
|---|---|---|
| 1 | `03_logon_type_note.txt` — the logon type field value from the events above (expected: `2`, interactive) | Provided — from the engine run |
| 2 | `04_investigation_writeup.md` — the false-positive determination itself, following DET-01/DET-02's investigation steps against this data | Provided — from the engine run |

Rows marked **Provided** hold text or data taken from the engine run on 2026-12-05: events scripted from the scenario steps were sent to a real Wazuh 4.14.11 manager and the alerts it wrote were saved (alert exports are the manager's own `alerts.json` lines, unedited). No VM was involved. Screenshots are deliberately not part of this checklist: the text exports carry the same information and can be checked. Replace the engine-run files with exports from the VM run when they exist.

This is the one evidence folder where item 2 (the reasoning, not just an export) is the actual point — see
`scenarios/fp_01_password_retry/README.md`.
