# Reports

Generated incident reports, one per scenario, plus real aggregate counts.

> **What these are built from:** alerts observed on a real Wazuh 4.14.11 manager on 2026-12-05, fed
> with events scripted from each scenario's steps — not from executed VM scenarios. Each report says so in
> its summary and names its raw alerts under [../evidence/engine_replay/](../evidence/engine_replay/).
> After the real lab run, replace the files in `data/` with data from what was actually observed
> and regenerate (commands below).

## Layout

```
reports/
├── README.md          # this file
├── data/               # incident YAML files the reports are generated from
│   ├── incident_01.yaml ... incident_05.yaml
│   └── fp_01.yaml
├── INC-01.md ... INC-05.md, FP-01.md   # generated — one Markdown report per incident
└── SUMMARY.md          # generated — aggregate counts across every file in data/
```

| Report | Scenario | Severity | Classification |
|---|---|---|---|
| [INC-01](INC-01.md) | SSH brute force then successful login | High | True Positive |
| [INC-02](INC-02.md) | Encoded PowerShell then recon commands | High | True Positive |
| [INC-03](INC-03.md) | Unauthorized local account creation | Medium | True Positive |
| [INC-04](INC-04.md) | Account added to Administrators | Critical | True Positive |
| [INC-05](INC-05.md) | Registry Run-key persistence | High | True Positive |
| [FP-01](FP-01.md) | Legitimate password retry | Low | False Positive |

The events were scripted to match each scenario, so the classifications reflect the scenario
design as much as an independent verdict. [INC-02](INC-02.md) is the report where the first run
failed (DET-03 pre-empted by a stock rule, DET-06 firing early); it was fixed and this report is
from the run on the fixed rules.

## Generating a report

1. Copy [docs/incident_report_template.md](../docs/incident_report_template.md)'s YAML skeleton
   to `reports/data/<incident_id>.yaml` and fill it in from what you actually observed.
2. Render it:
   ```bash
   python3 scripts/report_generator.py reports/data/incident_01.yaml --out reports/INC-01.md
   ```
3. Repeat per incident, then generate real aggregate statistics:
   ```bash
   python3 scripts/report_generator.py --stats reports/data/ --out reports/SUMMARY.md
   ```

`--stats` counts only what's actually on disk in `reports/data/` — an empty folder produces
`total_incidents: 0`, never a plausible-looking placeholder number.
