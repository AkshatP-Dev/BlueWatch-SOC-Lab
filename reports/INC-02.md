# Incident Report: INC-02 — Encoded PowerShell followed by a reconnaissance command sequence

## Incident Summary
**Severity:** High · **Classification:** True Positive

`powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand …` was started from an interactive PowerShell window, followed within 12 s by `whoami`, `net user`, `net localgroup administrators`, `systeminfo` and `ipconfig /all`.

- The encoded command raised **stock rule 92057** (level 12). **BlueWatch DET-03 (`100012`) did not fire** — see Lessons Learned.
- **DET-06 (`100016`, level 9)** fired on `systeminfo`, the 4th recon command.

**Evidence basis:** this report was generated from an *engine replay* run on 2026-12-05: synthetic events were sent to a real Wazuh 4.14.11 manager (`wazuh-analysisd`) with the repository's rules loaded, and the alerts below are what that manager wrote. The VM scenario was **not executed**, so there are no screenshots, Event Viewer entries or raw VM logs. Raw alert records: `evidence/engine_replay/INC-02_alerts.json`.


## Detection
- **Detection rule(s):** 92057, 100016
- **Alert timestamp:** 2026-12-05 08:32:03 UTC (92057); 2026-12-05 08:32:13 UTC (100016)

## Timeline
| Time (UTC, manager clock) | Replayed event | Alert raised |
|---|---|---|
| 08:32:03 | powershell -NoProfile -WindowStyle Hidden -EncodedCommand <b64> | `92057` level 12 — Powershell.exe spawned a powershell process which executed a base64 encoded command |
| 08:32:07 | whoami | `100013` level 3 — BlueWatch: whoami executed (building block for DET-06 - not independently actionable) |
| 08:32:09 | net user | `92033` level 3 — Discovery activity spawned via powershell execution |
| 08:32:11 | net localgroup administrators | `92033` level 3 — Discovery activity spawned via powershell execution |
| 08:32:13 | systeminfo | `100016` level 9 — BlueWatch DET-06: rapid sequence of discovery commands - possible post-compromise … |
| 08:32:15 | ipconfig /all | `100015` level 3 — BlueWatch: systeminfo/ipconfig executed (building block for DET-06 - not independently … |


## Affected Host
win-endpoint (Wazuh agent 001, 192.168.56.20)

## Affected User
WIN-ENDPOINT\labuser

## Evidence
- `evidence/engine_replay/INC-02_alerts.json` — alerts captured from the replay, one object per step
- `evidence/engine_replay/scenario_run_transcript.txt` — console output of the run
- `evidence/engine_replay/det03_parent_process_ab.txt` — the same encoded command replayed with three different parent processes
- Not available: screenshots, Windows Event Viewer entries and raw VM logs (VM scenario not run)


## Investigation
1. **Validate.** The command line carries `-NoProfile -WindowStyle Hidden -EncodedCommand`. The payload decodes (UTF-16LE base64) to `Get-Process | Select-Object -First 3`, a read-only command.
2. **Contextualize.** User `WIN-ENDPOINT\labuser`; parent process is `powershell.exe`, which fits a command typed in an open PowerShell window (as the scenario does) rather than one launched by another program.
3. **Correlate.** Five discovery commands ran within 12 s of the encoded command. `whoami` raised `100013`, `systeminfo` and `ipconfig` raised `100015`, and `net user` / `net localgroup administrators` were claimed by stock rule 92033 ("Discovery activity spawned via powershell execution"), not by the DET-06 building block `100014`.
4. **DET-06 behaviour.** `100016` fired on the 4th command, `systeminfo`. That is consistent with the earlier finding in [RESULTS.md](../RESULTS.md) that DET-06 fires after **two** building-block events (here `whoami` and `systeminfo`), not three, and that `net` commands do not count towards it.
5. **Why not DET-03.** Replaying the identical command with parent `cmd.exe` or `explorer.exe` fires `100012`; with parent `powershell.exe` stock rule 92057 (level 12) fires and `100012` does not (2 runs each, `det03_parent_process_ab.txt`).


## MITRE ATT&CK Mapping
- `T1059.001` Command and Scripting Interpreter: PowerShell (stock 92057 carries this tag; DET-03 maps to it as well)
- `T1082` System Information Discovery and `T1087.001` Account Discovery: Local Account (DET-06, `100016`)

Taken from [MITRE_MAPPING.md](../MITRE_MAPPING.md) and the tags on the alerts above.


## Classification
True Positive

## Impact
None observed: the encoded payload and the recon commands are read-only, and nothing persistent was created. No real system was involved.


## Containment
Not performed (no live host). Planned per [INCIDENT_RESPONSE.md](../INCIDENT_RESPONSE.md): terminate the PowerShell process if still running.


## Remediation
None required for read-only commands. Open item: make DET-03 also fire when the parent process is `powershell.exe`.


## Lessons Learned
- **DET-03 does not fire for this scenario's launch context.** The scenario types the command in a PowerShell window, so the parent is `powershell.exe` and stock rule 92057 (level 12) claims the event first. The command is still alerted on, but by Wazuh's rule, not BlueWatch's. This contradicts the scenario README ("Step 1 alone should trigger DET-03"). Not fixed — recorded as an open defect in [RESULTS.md](../RESULTS.md). An untested idea: also list 92057 in `100012`'s `if_sid`, as was done for DET-02.
- DET-06 fires at 2 building-block events instead of 3, and `net` commands do not count because stock 92031 / 92033 claim them. Both are open defects.
- Wazuh's stock Sysmon rules and the custom ones compete for the same events; testing with a realistic parent process mattered — the first test used `cmd.exe` and wrongly showed DET-03 working.


## Final Disposition
Escalate (true positive, as the scenario is designed). Detection coverage: encoded command by stock 92057, recon by DET-06. DET-03 itself did not fire in this launch context. Response not carried out (no live host).

