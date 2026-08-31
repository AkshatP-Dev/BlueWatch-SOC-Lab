# INC-05 — Persistence via Registry Configuration Change

**Run from:** a Command Prompt on win-endpoint (no elevation required — `HKCU` is per-user).
**Detections exercised:** [DET-07](../../detections/persistence/DET-07_registry_run_key.md).

## Prerequisites
- win-endpoint is up, Wazuh agent + Sysmon enrolled and confirmed sending data.

## Run it

```cmd
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v UpdateCheck /t REG_SZ /d "C:\Windows\System32\notepad.exe" /f
```

`notepad.exe` is used as a deliberately inert stand-in "payload" — if this entry is ever left in
place and actually fires on next logon, it just opens Notepad. Nothing destructive, nothing that
downloads or executes anything unexpected.

## What to capture
See [evidence/incident_05/README.md](../../evidence/incident_05/README.md). At minimum: the Wazuh
alert for `100019`, and a screenshot of the registry key via `regedit` or
`reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"`.

## Cleanup
```cmd
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v UpdateCheck /f
```
Capture post-response verification evidence (the key is gone) before considering this closed.
