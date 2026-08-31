# Results

**Status: not yet run.** Every row below is a placeholder. This file is updated by hand, incident
by incident, after the lab is actually deployed and each scenario is actually executed — not
before. Until then, every cell reads `REQUIRES LOCAL VERIFICATION`.

## How to update this file

1. Deploy the lab per [docs/SETUP.md](docs/SETUP.md).
2. Run one scenario from `scenarios/`.
3. Work it through all seven checkpoints in
   [TESTING.md](TESTING.md#2-detection--incident-verification-methodology).
4. Capture the evidence listed in `evidence/<incident>/README.md`.
5. Copy [docs/incident_report_template.md](docs/incident_report_template.md) to
   `reports/data/<incident_id>.yaml`, fill it in, and generate the report:
   ```bash
   python3 scripts/report_generator.py reports/data/incident_01.yaml --out reports/INC-01.md
   ```
6. Replace that incident's row below with the real outcome and a link to the generated report.
7. Once every incident's data file exists, generate real aggregate counts — never hand-write them:
   ```bash
   python3 scripts/report_generator.py --stats reports/data/ --out reports/SUMMARY.md
   ```

## Detection verification

| ID | Rule fired? | Date verified | Notes |
|---|---|---|---|
| DET-01 | REQUIRES LOCAL VERIFICATION | — | — |
| DET-02 | REQUIRES LOCAL VERIFICATION | — | — |
| DET-03 | REQUIRES LOCAL VERIFICATION | — | Uses the unconfirmed `commandLine` field — verify with `wazuh-logtest` first |
| DET-04 | REQUIRES LOCAL VERIFICATION | — | — |
| DET-05 | REQUIRES LOCAL VERIFICATION | — | — |
| DET-06 | REQUIRES LOCAL VERIFICATION | — | Correlation rule — confirm all three building-block rules fire first |
| DET-07 | REQUIRES LOCAL VERIFICATION | — | Uses the unconfirmed `targetObject` field — verify with `wazuh-logtest` first |

## Incident outcomes

| ID | Executed? | Alert fired? | Classification | Severity | Report |
|---|---|---|---|---|---|
| INC-01 | REQUIRES LOCAL VERIFICATION | — | — | — | — |
| INC-02 | REQUIRES LOCAL VERIFICATION | — | — | — | — |
| INC-03 | REQUIRES LOCAL VERIFICATION | — | — | — | — |
| INC-04 | REQUIRES LOCAL VERIFICATION | — | — | — | — |
| INC-05 | REQUIRES LOCAL VERIFICATION | — | — | — | — |
| FP-01 | REQUIRES LOCAL VERIFICATION | — | — | — | — |

## Aggregate statistics

_Not computed — would require real incident data. Once `reports/data/` has real per-incident YAML
files, generate this with:_

```bash
python3 scripts/report_generator.py --stats reports/data/ --out reports/SUMMARY.md
```

_Do not hand-write numbers here. If it hasn't been run, it isn't a statistic yet — it's a guess._

## Python helper script tests (the one thing already verified)

Unlike everything above, this has actually been run — see
[TESTING.md](TESTING.md#1-python-helper-script-tests):

```
28 passed in 0.08s
```

This confirms the helper scripts' logic against synthetic fixtures only. It says nothing about
whether the Wazuh rules above actually fire — that's the rest of this file.
