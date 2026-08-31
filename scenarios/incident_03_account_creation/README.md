# INC-03 — Unauthorized Local Account Creation

**Run from:** an elevated (Administrator) Command Prompt or PowerShell on win-endpoint — creating a
local account genuinely requires it, which is itself worth noting in your report. **Detections
exercised:** [DET-04](../../detections/account_management/DET-04_account_creation.md). **Continues
into:** [INC-04](../incident_04_privilege_change/).

## Prerequisites
- win-endpoint is up, Wazuh agent enrolled and confirmed sending Security event data.

## Run it

```cmd
net user svc_update P@ssw0rd123! /add
```

`svc_update` is deliberately named to look like a plausible service account — see DET-04's doc for
why that naming pattern matters.

## What to capture
See [evidence/incident_03/README.md](../../evidence/incident_03/README.md). At minimum: the Wazuh
alert for `100017`, and the Windows Security Event Viewer entry for Event ID 4720.

## Cleanup
Hold off — [INC-04](../incident_04_privilege_change/) uses this same account. Clean up both together
once INC-04's evidence is captured:
```cmd
net user svc_update /delete
```
