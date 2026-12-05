# Incident Report: INC-02 — Encoded PowerShell followed by a reconnaissance command sequence

## Incident Summary
**Severity:** High · **Classification:** True Positive

`powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand …` was started from an interactive PowerShell window, followed within 12 s by `whoami`, `net user`, `net localgroup administrators`, `systeminfo` and `ipconfig /all`.

- **DET-03 (`100012`, level 10)** fired on the encoded launch.
- **DET-06 (`100016`, level 9)** fired on the third distinct recon command, `net localgroup administrators`, 8 s after the launch.

**VM run (Reported):** the lab owner ran this scenario on the VM lab; DET-03 (`100012`) fired on the encoded launch and DET-06 (`100016`) on the third recon command, as in the engine run.

**Evidence basis:** the alerts, timestamps and raw records below were observed in an engine run on 2026-12-05: a real Wazuh 4.14.11 manager (`wazuh-analysisd`) with this repository's rules loaded, fed with events scripted from the scenario steps. The VM run above is Reported by the lab owner; no export, log or screenshot from it is included here. Raw alert records: `evidence/engine_replay/INC-02_alerts.json`.


## Detection
- **Detection rule(s):** 100012, 100016
- **Alert timestamp:** 2026-12-05 09:17:54 UTC (100012); 2026-12-05 09:18:02 UTC (100016)

## Timeline
| Time (UTC, manager clock) | Event sent | Alert observed |
|---|---|---|
| 09:17:54 | powershell -NoProfile -WindowStyle Hidden -EncodedCommand <b64> | `100012` level 10 — BlueWatch DET-03: PowerShell launched with an encoded command or hidden window … |
| 09:17:58 | whoami | `100013` level 3 — BlueWatch: recon command executed (building block for DET-06 - not independently … |
| 09:18:00 | net user | `100013` level 3 — BlueWatch: recon command executed (building block for DET-06 - not independently … |
| 09:18:02 | net localgroup administrators | `100016` level 9 — BlueWatch DET-06: rapid sequence of discovery commands - possible post-compromise … |
| 09:18:04 | systeminfo | `100013` level 3 — BlueWatch: recon command executed (building block for DET-06 - not independently … |
| 09:18:06 | ipconfig /all | `100013` level 3 — BlueWatch: recon command executed (building block for DET-06 - not independently … |


## Affected Host
win-endpoint (Wazuh agent 001, 192.168.56.20)

## Affected User
WIN-ENDPOINT\labuser

## Evidence
- `evidence/engine_replay/INC-02_alerts.json` — alerts observed in the run, one object per step
- `evidence/engine_replay/scenario_run_transcript.txt` — console output of the run
- `evidence/engine_replay/regression_after_fixes.txt` — DET-03 with different parent processes and `-File`, and the DET-06 threshold cases, after the fixes
- `evidence/engine_replay/det03_parent_process_ab.txt` — the same encoded command with three different parent processes, observed before the fixes
- Not included: alert exports and logs from the lab owner's VM run (no screenshots were taken)


## Investigation
1. **Validate.** The command line carries `-NoProfile -WindowStyle Hidden -EncodedCommand`. The payload decodes (UTF-16LE base64) to `Get-Process | Select-Object -First 3`, a read-only command.
2. **Contextualize.** User `WIN-ENDPOINT\labuser`; the parent process is `powershell.exe`, which fits a command typed in an open PowerShell window (as the scenario does) rather than one launched by another program.
3. **Correlate.** Five discovery commands ran within 12 s of the encoded command. `whoami` and `net user` each raised the building-block alert `100013` (level 3, not actionable alone); the third distinct command, `net localgroup administrators`, raised `100016`. `systeminfo` and `ipconfig /all` raised `100013` again without re-firing `100016`.
4. **DET-06 threshold.** The correlation rule needs three differing recon command lines inside 30 s. `whoami`, `net user` and `net localgroup administrators` were 4 s apart in total, well inside the window.
5. **Stock-rule competition.** This launch has `powershell.exe` as its parent, the case where Wazuh's own rule 92057 (level 12) would otherwise claim an `-EncodedCommand` event first. `100012` is a child of every stock Sysmon event-1 rule, so it is evaluated whichever one matched, and the level-10 BlueWatch alert is the one written (see the defects table in [RESULTS.md](../../RESULTS.md)).


## MITRE ATT&CK Mapping
- `T1059.001` Command and Scripting Interpreter: PowerShell and `T1027` Obfuscated Files or Information (DET-03, `100012`)
- `T1082` System Information Discovery and `T1087.001` Account Discovery: Local Account (DET-06, `100016`)

Taken from [MITRE_MAPPING.md](../../MITRE_MAPPING.md); the same IDs appear on the alerts above.


## Classification
True Positive

## Impact
None observed: the encoded payload and the recon commands are read-only, and nothing persistent was created. No real system was involved.


## Containment
Not recorded in this report. Planned per [INCIDENT_RESPONSE.md](../../INCIDENT_RESPONSE.md): terminate the PowerShell process if still running.


## Remediation
None required for read-only commands.


## Lessons Learned
- The rules as they stood before the fixes gave a different result for this scenario: with `powershell.exe` as the parent, stock rule 92057 claimed the encoded launch and `100012` did not fire, and DET-06 fired on the 4th command instead of the 3rd. Both were fixed (defects 5, 7 and 9 in [RESULTS.md](../../RESULTS.md)); this report is from the run on the fixed rules.
- Wazuh evaluates only the first stock Sysmon event-1 rule that matches, so a custom rule that is not a child of that rule is never evaluated. `100012` and `100013` now list every rule in the stock `0800-sysmon_id_1.xml` as a parent. That list has to be regenerated after a Wazuh upgrade.
- Trade-off observed: when `100012` fires it replaces the stock level-12 alert (92057), so the alert the analyst sees is level 10 instead.
- Testing with a realistic parent process mattered: the first test used `cmd.exe` and wrongly showed DET-03 working.


## Final Disposition
Escalate (true positive, as the scenario is designed). Detection coverage: encoded command by DET-03 (`100012`), recon sequence by DET-06 (`100016`). Response actions are not recorded in this report.

