# INC-04 — Privilege Escalation via Group Membership Change

**Run from:** an elevated Command Prompt or PowerShell on win-endpoint. **Detections exercised:**
[DET-05](../../detections/account_management/DET-05_group_membership.md). **Continues from:**
[INC-03](../incident_03_account_creation/) — run that scenario first.

## Prerequisites
- INC-03 has been run and the `svc_update` account exists on win-endpoint.

## Run it

```cmd
net localgroup administrators svc_update /add
```

For the fullest version of the chained narrative, wait a minute or two after INC-03's account
creation before running this — the blueprint's example timeline uses a 2-minute gap, short enough to
suggest one operator working through a checklist, which is itself worth noting in your report.

## What to capture
See [evidence/incident_04/README.md](../../evidence/incident_04/README.md). At minimum: the Wazuh
alert for `100018`, the Windows Security Event Viewer entry for Event ID 4732, and — for the
combined INC-03→04 timeline — the timestamps from both scenarios together (feed them into
`scripts/timeline.py`; see that script's own docstring for the input format).

## Cleanup
```cmd
net localgroup administrators svc_update /remove
net user svc_update /delete
```
Capture your "post-response verification" evidence (see the evidence checklist) *before* running
these two lines.
