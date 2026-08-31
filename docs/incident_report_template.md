# Incident Report Template

This is the data-entry side of [scripts/report_generator.py](../scripts/report_generator.py). Copy
the YAML block below to `reports/data/<incident_id>.yaml`, fill it in with what you actually
observed, and render it:

```bash
python3 scripts/report_generator.py reports/data/incident_01.yaml --out reports/INC-01.md
```

The renderer fills in the 14-section Markdown report below field by field. Any optional field you
leave blank renders as `_TODO — REQUIRES LOCAL VERIFICATION_` in the output — it will not
silently disappear or get replaced with something plausible-looking.

## YAML skeleton

```yaml
# Required — report_generator.py refuses to render without these:
incident_id:            # e.g. INC-01
title:                  # short scenario title
detection_rule_ids:     # list, e.g. [100010, 100011]
  -
severity:               # Low / Medium / High / Critical
affected_host:          # e.g. win-endpoint
affected_user:          # e.g. labuser
classification:         # True Positive / False Positive / Benign

# Optional — left blank, each renders as "_TODO — REQUIRES LOCAL VERIFICATION_":
summary:
alert_timestamp:
timeline:
evidence:
investigation:
attack_mapping:
impact:
containment:
remediation:
lessons_learned:
final_disposition:
```

## Resulting report structure

Once rendered, the Markdown report has these 14 sections, in this order:

1. Incident Summary
2. Detection
3. Timeline
4. Affected Host
5. Affected User
6. Evidence
7. Investigation
8. MITRE ATT&CK Mapping
9. Classification
10. Impact
11. Containment
12. Remediation
13. Lessons Learned
14. Final Disposition

## Where the content for each field comes from

| Field | Source |
|---|---|
| `detection_rule_ids`, `attack_mapping` | [DETECTIONS.md](../DETECTIONS.md), [MITRE_MAPPING.md](../MITRE_MAPPING.md) |
| `timeline` | [scripts/timeline.py](../scripts/timeline.py) output, or written by hand for shorter incidents |
| `evidence` | File names from `evidence/<incident>/` once captured |
| `investigation` | The filled-in [alert triage template](alert_triage_template.md) for this incident |
| `containment`, `remediation` | [INCIDENT_RESPONSE.md](../INCIDENT_RESPONSE.md) — which action was actually taken |
