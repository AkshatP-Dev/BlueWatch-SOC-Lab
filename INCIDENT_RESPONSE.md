# Incident Response

Every response action below is reversible and scoped to the two lab VMs — nothing here is automated
or destructive, per this project's own [SECURITY.md](SECURITY.md) constraints.

## Response actions

| Action | Command / method | Applies to |
|---|---|---|
| Disable a lab account | `net user labuser /active:no` (Windows) or `passwd -l labuser` (Linux) | INC-01 |
| Remove an unauthorized account | `net user svc_update /delete` | INC-03 |
| Revert a group membership change | `net localgroup administrators svc_update /remove` | INC-04 |
| Remove a persistence entry | `reg delete "HKCU\...\Run" /v UpdateCheck /f` | INC-05 |
| Terminate a running process | `Stop-Process` / Task Manager, if still running | INC-02 |
| Isolate a lab endpoint | Detach the VM's virtual NIC, or set its VirtualBox network adapter to "Not attached" | Any |
| Collect evidence | Export the relevant Wazuh alert JSON + raw log window + any command output **before** reverting anything | All — always first |

## Order matters

Evidence collection happens *before* containment/response in every incident. Reverting a change
first and capturing the evidence after is backwards — a real mistake worth deliberately avoiding here so
it's a lesson rather than an accident encountered for the first time on a real incident.

## Per-incident response summary

| Incident | Response | Reversible? |
|---|---|---|
| INC-01 | Disable `labuser`, consider isolating the source | Yes — re-enable the account |
| INC-02 | Terminate the PowerShell process if still running | Yes — nothing persistent was created |
| INC-03 | Hold — evidence captured together with INC-04's response | — |
| INC-04 | Revert group membership, then remove `svc_update` | Yes — recreate the account if ever needed again |
| INC-05 | Remove the registry Run-key value | Yes — nothing was actually persisted beyond the value itself |
| FP-01 | None — confirmed benign | N/A |

## Containment scope

"Isolate a lab endpoint" means detaching a VM's virtual network adapter — never anything that could
reach outside the host-only network, and never anything applied to a machine this lab doesn't own.
See [SECURITY.md](SECURITY.md) for the full scope statement.
