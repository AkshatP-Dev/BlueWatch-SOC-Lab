# Incident Report: INC-05 — Persistence via a registry Run key

## Incident Summary
**Severity:** High · **Classification:** True Positive

Sysmon event 13 recorded `reg.exe` writing the value `UpdateCheck` = `notepad.exe` under the current user's `Run` key. BlueWatch DET-07 (`100019`, level 10) fired.

**Evidence basis:** this report was generated from an *engine replay* run on 2026-12-05: synthetic events were sent to a real Wazuh 4.14.11 manager (`wazuh-analysisd`) with the repository's rules loaded, and the alerts below are what that manager wrote. The VM scenario was **not executed**, so there are no screenshots, Event Viewer entries or raw VM logs. Raw alert records: `evidence/engine_replay/INC-05_alerts.json`.


## Detection
- **Detection rule(s):** 100019
- **Alert timestamp:** 2026-12-05 08:32:23 UTC (100019)

## Timeline
| Time (UTC, manager clock) | Replayed event | Alert raised |
|---|---|---|
| 08:32:23 | Sysmon 13 SetValue Run\UpdateCheck -> notepad.exe | `100019` level 10 — BlueWatch DET-07: new value written under a Run/RunOnce autostart registry key … |


## Affected Host
win-endpoint (Wazuh agent 001, 192.168.56.20)

## Affected User
WIN-ENDPOINT\labuser

## Evidence
- `evidence/engine_replay/INC-05_alerts.json` — alerts captured from the replay, one object per step
- `evidence/engine_replay/scenario_run_transcript.txt` — console output of the run
- Not available: screenshots, Windows Event Viewer entries and raw VM logs (VM scenario not run)


## Investigation
1. **Validate.** Sysmon event ID 13 (registry value set). Process `C:\Windows\System32\reg.exe`, user `WIN-ENDPOINT\labuser`.
2. **Contextualize.** The key is under `CurrentVersion\Run`, so the value runs at the user's next logon. The value data is `notepad.exe` — an inert stand-in payload chosen by the scenario.
3. **Not observable in a replay:** whether the entry survives a reboot or what ran from it.


## MITRE ATT&CK Mapping
- `T1547.001` Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder (DET-07, `100019`). Taken from [MITRE_MAPPING.md](../MITRE_MAPPING.md) and the alert's own tag.


## Classification
True Positive

## Impact
In the scenario a Run-key entry exists that would open Notepad at logon. Nothing harmful. No real system was involved.


## Containment
Not performed (no live host). Planned per [INCIDENT_RESPONSE.md](../INCIDENT_RESPONSE.md): collect evidence first, then delete the value.


## Remediation
Not performed. `reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v UpdateCheck /f`, then confirm the key is gone.


## Lessons Learned
- DET-07 fired as designed for both a `Run` value and a `RunOnce` value.
- Writing the bare `Run` key itself (no value under it) did not fire DET-07; it only raised stock rule 92302 at level 6 (earlier replay, see [RESULTS.md](../RESULTS.md)).
- `win.eventdata.targetObject` is the confirmed field name on Wazuh 4.14.11.


## Final Disposition
Escalate (true positive, as the scenario is designed). Response not carried out (no live host).

