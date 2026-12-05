# DET-06 — Suspicious Recon Command Sequence

| Field | Value |
|---|---|
| **Detection ID** | DET-06 |
| **Name** | Suspicious Recon Command Sequence |
| **Data source** | Sysmon Event ID 1 (process creation) on win-endpoint |
| **Wazuh rule ID** | `100016`, correlating building-block rule `100013` ([wazuh-config/rules/bluewatch_process_activity.xml](../../wazuh-config/rules/bluewatch_process_activity.xml)) |
| **Trigger condition** | Three of `whoami`, `net user` / `net localgroup`, `systeminfo` / `ipconfig` executed within 30 seconds, with the command line of the third differing from the earlier ones — three of the same command do not fire |
| **Severity** | Medium (level 9) |
| **ATT&CK mapping** | [T1082](https://attack.mitre.org/techniques/T1082/) — System Information Discovery, [T1087.001](https://attack.mitre.org/techniques/T1087/001/) — Account Discovery: Local Account |

> **Observed on Wazuh 4.14.11 (2026-12-05):** the first version fired at 2 matching commands rather
> than 3 (`if_matched_group` ignores `frequency` in this version), and `net user` / `net localgroup`
> never counted because Wazuh's stock rule 92031 (92033 under a `powershell.exe` parent) claimed them
> first. Now one building-block rule (`100013`) is a child of every stock Sysmon event-1 rule, and
> `100016` correlates it with `if_matched_sid`, `frequency="3"`, `timeframe="30"` and `different_field`
> on the command line. Observed cases: two commands, no alert; `whoami`, `net user`, `systeminfo`
> alerts on the third; `net user`, `net localgroup administrators`, `systeminfo` alerts on the third;
> `whoami` three times, no alert; the same three commands 16 s apart, no alert. **Limitation:** the
> third command has to differ from the earlier ones, so `whoami`, `whoami`, `systeminfo` alerts but
> `whoami`, `systeminfo`, `whoami` does not. IDs `100014` and `100015` are retired. Details:
> [RESULTS.md](../../RESULTS.md) (defect 5) and `evidence/engine_replay/regression_after_fixes.txt`.

## Why it matters
Each command alone is completely ordinary admin activity — that's exactly why this can't be a
single-event rule. It's the *sequence and velocity* that's suspicious: a real admin runs these
commands too, but rarely three different discovery commands back-to-back inside 30 seconds. This is
the one detection in the lab that only exists because it's a correlation rule; written as three
independent single-event alerts it would be almost pure noise.

## Expected alert
The building-block rule (`100013`, level 3 — intentionally too low to page anyone on their own)
fires on each recon command; rule `100016` (level 9) is the one that actually surfaces on the third
matching command inside the window.

## Investigation steps
1. Pull the full list of commands and their exact order from the matching window.
2. Identify the parent process — is this an interactive shell that also ran DET-03's PowerShell
   activity? (INC-02 chains exactly this.)
3. Check the logged-on user and whether the sequence matches something they'd normally do.
4. Check for any activity immediately following that would use the gathered information — new
   accounts, group changes, persistence.

## False-positive considerations
A sysadmin genuinely troubleshooting a machine might run several of these commands in quick
succession. Context is everything here: an interactive, known-user session doing this as part of a
visible troubleshooting session reads very differently from the same sequence appearing inside an
already-suspicious PowerShell session.

## Response recommendation
No automatic response by itself — this detection's value is in what it tells the analyst to look at
next (DET-03, DET-04, DET-05), not in triggering containment on its own. Document the sequence as
supporting evidence for whichever incident it's attached to.
