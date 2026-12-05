# Results

**Status: <e.g. "partially run: INC-01 to INC-03 executed, others pending">.** Rows below are filled in by hand, incident
by incident, after the lab is deployed and each scenario is executed. Rows not yet run read `REQUIRES LOCAL VERIFICATION`.

## How to update this file
(keep the steps from the original template unchanged)

## Detection verification

| ID | Rule fired? | Date verified | Notes |
|---|---|---|---|
| DET-01 | <Yes/No> (rule 100010, level <n>) | <YYYY-MM-DD> | <e.g. fired after the Nth failed login> |
| DET-02 | <Yes/No> (rule 100011, level <n>) | <YYYY-MM-DD> | <e.g. fired at the successful login> |
| DET-03 | <Yes/No> | <YYYY-MM-DD> | <result of the wazuh-logtest check on win.eventdata.commandLine; result of the -NoProfile gap test> |
| DET-04 | <Yes/No> | <YYYY-MM-DD> | <...> |
| DET-05 | <Yes/No> | <YYYY-MM-DD> | <...> |
| DET-06 | <Yes/No> | <YYYY-MM-DD> | <did 100013 to 100015 fire first?> |
| DET-07 | <Yes/No> | <YYYY-MM-DD> | <result of the wazuh-logtest check on targetObject> |
| DET-xx (not run) | REQUIRES LOCAL VERIFICATION | — | — |

## Incident outcomes

| ID | Executed? | Alert fired? | Classification | Severity | Report |
|---|---|---|---|---|---|
| INC-01 | <Yes/No> | <rule IDs that fired> | <your classification> | <your severity> | [INC-01](reports/INC-01.md) |
| INC-02 | <Yes/No> | <rule IDs that fired> | <...> | <...> | [INC-02](reports/INC-02.md) |
| INC-03 | ... | ... | ... | ... | ... |
| INC-04 | ... | ... | ... | ... | ... |
| INC-05 | ... | ... | ... | ... | ... |
| FP-01 | <Yes/No> | <what, if anything, fired> | <your disposition> | — | [FP-01](reports/FP-01.md) |

Evidence for each incident is in `evidence/<incident>/`, using the file names listed in that folder's README.

## Aggregate statistics

<paste the output of: python3 scripts/report_generator.py --stats reports/data/ --out reports/SUMMARY.md>
Never hand-write these numbers.

## Python helper script tests

```
28 passed in <time>
```
(re-run `pytest` and paste your own line; confirms helper-script logic against synthetic fixtures only)

## Defects found and fixed while running this
- <e.g. a field name that differed from the rule, a rule you corrected, the DET-03 hidden-window gap you confirmed>
