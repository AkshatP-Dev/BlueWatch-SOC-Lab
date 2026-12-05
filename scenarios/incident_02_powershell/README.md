# INC-02 — Suspicious PowerShell Execution + Recon

**Run from:** an interactive PowerShell window on win-endpoint, logged in as the lab's standard
user. **Detections exercised:** [DET-03](../../detections/powershell/DET-03_suspicious_powershell.md), [DET-06](../../detections/process_activity/DET-06_recon_sequence.md).

## Prerequisites
- win-endpoint is up, Wazuh agent + Sysmon enrolled and confirmed sending data (see
  [docs/SETUP.md](../../docs/SETUP.md) §5).

## Run it

Open PowerShell (not as Administrator — this should look like an ordinary user session) and run:

```powershell
# Step 1 — an encoded, functionally harmless command (Get-Process, base64+UTF-16LE encoded,
# exactly the encoding real -EncodedCommand usage requires)
$cmd = "Get-Process | Select-Object -First 3"
$bytes = [System.Text.Encoding]::Unicode.GetBytes($cmd)
$encoded = [Convert]::ToBase64String($bytes)
powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand $encoded

# Step 2 — the recon sequence, run within the next ~20 seconds
whoami
net user
net localgroup administrators
systeminfo | Select-Object -First 5
ipconfig /all | Select-Object -First 5
```

Step 1 alone should trigger DET-03. Running at least 3 of the Step 2 commands within 30 seconds of
each other should trigger DET-06.

> **Observed in engine replay (2026-12-05):** because step 1 is typed in a PowerShell window (parent
> `powershell.exe`), stock rule 92057 (level 12) fires and `100012` does not; `100016` fired after
> only two building-block commands (`whoami` and `systeminfo`). See [RESULTS.md](../../RESULTS.md)
> and [reports/INC-02.md](../../reports/INC-02.md). On the real lab, capture whichever alert
> actually fires.

## What to capture
See [evidence/incident_02/README.md](../../evidence/incident_02/README.md). At minimum: the Wazuh
alerts for `100012` and `100016`, and a screenshot/transcript of the PowerShell window showing
exactly what was typed and when.

## Cleanup
Nothing to revert — `Get-Process`/`whoami`/`net user`/`systeminfo`/`ipconfig` are all read-only.
