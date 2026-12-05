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

> **Observed in the engine run (2026-12-05):** with the events sent under a `powershell.exe` parent
> (step 1 is typed in a PowerShell window), `100012` (level 10) fired on step 1 and `100016` (level 9)
> on the third recon command, `net localgroup administrators`; `100013` (level 3) alerted on the
> other recon commands. Before the fixes, stock rule 92057 claimed step 1 and `100016` fired a
> command early. See [RESULTS.md](../../RESULTS.md) and [reports/INC-02.md](../../reports/INC-02.md).
> On the real lab, capture whichever alerts actually fire.

## What to capture
See [evidence/incident_02/README.md](../../evidence/incident_02/README.md). At minimum: the Wazuh
alerts for `100012` and `100016`, and a text transcript of the PowerShell session (`Start-Transcript`)
showing exactly what was typed and when.

## Cleanup
Nothing to revert — `Get-Process`/`whoami`/`net user`/`systeminfo`/`ipconfig` are all read-only.
