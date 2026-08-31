# Evidence — FP-01 (Legitimate Password Retry, Misclassified as Brute Force)

Run [scenarios/fp_01_password_retry/](../../scenarios/fp_01_password_retry/) first.

| # | File | Status |
|---|---|---|
| 1 | `01_eventviewer_4625.png` — Windows Security Event Viewer, the two failed-logon entries | REQUIRES LOCAL VERIFICATION |
| 2 | `02_eventviewer_4624.png` — the successful-logon entry immediately after | REQUIRES LOCAL VERIFICATION |
| 3 | `03_logon_type_note.txt` — the logon type field value from the events above (expected: `2`, interactive) | REQUIRES LOCAL VERIFICATION |
| 4 | `04_investigation_writeup.md` — the false-positive determination itself, following DET-01/DET-02's investigation steps against this data | REQUIRES LOCAL VERIFICATION |

Nothing above has been generated yet — this is the scaffold, not the evidence. This is the one
evidence folder where item 4 (the reasoning, not just a screenshot) is the actual point — see
`scenarios/fp_01_password_retry/README.md`.
