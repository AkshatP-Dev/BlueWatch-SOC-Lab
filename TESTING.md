# Testing

## Two different things being tested

This repository has two independent things to verify, and passing one says nothing about the
other:

1. **The Python helper scripts** (`scripts/`) — tested now, automatically, against synthetic
   fixture data. This is standard software testing and doesn't require the lab to exist.
2. **The actual Wazuh detections and incident scenarios** — can only be verified by running them
   on the real two-VM lab. No amount of Python testing substitutes for this. Every claim about an
   alert firing is marked `REQUIRES LOCAL VERIFICATION` until it's actually been produced — see
   [RESULTS.md](RESULTS.md).

## 1. Python helper script tests

`scripts/tests/` is a pytest suite covering `log_parser.py`, `timeline.py`, and
`report_generator.py` against fixture data in `scripts/tests/fixtures/` — synthetic data,
explicitly labeled as fixtures in every file, never presented as real BlueWatch evidence.

**Verified result (this repository, as delivered):**

```
$ cd scripts && python3 -m pytest tests/ -v
...
28 passed in 0.08s
```

All 28 tests passed on the first run — this number is real, not illustrative.

**To re-run:**

```bash
cd scripts
python3 -m venv .venv && source .venv/bin/activate   # optional but recommended
pip install -r requirements.txt
python3 -m pytest tests/ -v
```

## 2. Detection & incident verification methodology

For each of the seven detections and six scenarios, work through these seven checkpoints in
order. A detection isn't "done" until all seven are true — stopping at the first two ("it ran,
and something showed up in Wazuh") is how real SOCs end up with rules nobody trusts.

| # | Checkpoint | How to verify |
|---|---|---|
| 1 | Simulated activity executes cleanly | Run the scenario's commands (`scenarios/<name>/README.md`); confirm no errors |
| 2 | Expected telemetry is generated and received | Confirm the raw event arrived — Wazuh dashboard's *Events* view, or `/var/ossec/logs/archives/archives.json` on socsrv |
| 3 | The expected alert fires | Correct rule ID, correct severity level, visible in the Wazuh dashboard's *Security Events* view |
| 4 | The alert can be investigated | Pivot from the alert to the raw event and related events (same host/user/time window) in the dashboard |
| 5 | The incident is fully documented | Triage template filled in ([docs/alert_triage_template.md](docs/alert_triage_template.md)), incident report generated with `scripts/report_generator.py` |
| 6 | MITRE ATT&CK mapping holds up | The technique in [MITRE_MAPPING.md](MITRE_MAPPING.md) actually matches what the telemetry shows — not just copied from the table |
| 7 | Response procedure is followed and evidence exists | Action taken from [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md), with evidence captured **before** reverting, per [evidence/](evidence/) |

### A middle step worth using: `wazuh-logtest`

Before running a full scenario end to end, test a single custom rule against one sample log line
using Wazuh's built-in tool on socsrv:

```bash
sudo /var/ossec/bin/wazuh-logtest
# paste a single raw log line (or decoded event) at the prompt
# confirm the output shows the expected rule ID and level
```

This confirms a rule's XML logic and field matching *before* you spend time generating real
telemetry — especially useful for the two rules flagged in
[DETECTIONS.md](DETECTIONS.md#a-note-on-field-name-verification) with an unconfirmed field name.

## What this repository does not do

No fabricated screenshots, alerts, logs, or incident results appear anywhere in this repository.
Every place a real result would go instead says `REQUIRES LOCAL VERIFICATION` until the lab owner
actually produces it — see [RESULTS.md](RESULTS.md) for the live tracker.
