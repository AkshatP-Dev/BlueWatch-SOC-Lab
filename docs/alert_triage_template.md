# Alert Triage Template

Blank, reusable version of the template referenced in
[INVESTIGATION_PLAYBOOK.md](../INVESTIGATION_PLAYBOOK.md#alert-triage-template). Copy this block
per alert — every alert gets one, whether it ends up a true positive, a false positive, or
anything in between.

```
Alert ID:
Timestamp:
Source:
Host:
User:
Severity:
Detection rule:
Initial hypothesis:
Evidence:
Investigation steps:
Findings:
Classification:
ATT&CK mapping:
Recommended response:
Final disposition:
```

## Field notes

- **Alert ID** — the Wazuh alert's own ID, not the rule ID (the rule ID goes in *Detection rule*).
- **Source / Host / User** — pull these straight from the alert; don't wait until the
  investigation step to record them.
- **Initial hypothesis** — write this *before* investigating. Comparing the hypothesis to the
  eventual *Findings* is what makes triage notes useful to re-read later.
- **ATT&CK mapping** — leave blank if none applies (see FP-01 in
  [MITRE_MAPPING.md](../MITRE_MAPPING.md#why-fp-01-has-no-attck-row)) rather than forcing one.
- **Final disposition** — one of: Escalated / Closed — True Positive / Closed — False Positive /
  Closed — Benign.
