# Reports

This folder holds the real, generated incident reports — nothing here is pre-written, because
nothing has been run yet (see [RESULTS.md](../RESULTS.md)).

## Layout

```
reports/
├── README.md          # this file
├── data/               # your filled-in incident YAML files (you create these — see below)
│   ├── incident_01.yaml
│   └── ...
├── INC-01.md            # generated — one Markdown report per incident
├── INC-02.md
├── ...
└── SUMMARY.md           # generated — real aggregate counts across every file in data/
```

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
