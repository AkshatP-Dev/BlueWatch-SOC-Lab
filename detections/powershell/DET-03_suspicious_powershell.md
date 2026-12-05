# DET-03 — Suspicious PowerShell Execution

| Field | Value |
|---|---|
| **Detection ID** | DET-03 |
| **Name** | Suspicious PowerShell Execution |
| **Data source** | Sysmon Event ID 1 (process creation) on win-endpoint |
| **Wazuh rule ID** | `100012` ([wazuh-config/rules/bluewatch_powershell.xml](../../wazuh-config/rules/bluewatch_powershell.xml)) |
| **Trigger condition** | `powershell.exe`/`powershell_ise.exe` launched with `-EncodedCommand`/`-enc`, or both `-NoProfile` and `-WindowStyle Hidden` together |
| **Severity** | High (level 10) |
| **ATT&CK mapping** | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) — Command and Scripting Interpreter: PowerShell (secondary: [T1027](https://attack.mitre.org/techniques/T1027/) — Obfuscated Files or Information, when the command is actually base64-encoded) |

## Why it matters
PowerShell is the single most abused living-off-the-land tool in real intrusions — it's already on
every Windows box, trusted, and powerful. Encoded or hidden-window invocation is a strong, learnable
heuristic: legitimate scripts and admin tooling occasionally use `-EncodedCommand` for argument
escaping, but the combination with a hidden window is a much rarer, more deliberate pattern.

## Expected alert
One alert at level 10, rule ID `100012`, per matching process launch. Fields to expect:
`agent.name: win-endpoint`, `win.eventdata.image` ending in `powershell.exe`,
`win.eventdata.commandLine` containing the encoded/hidden flags.

> **Field-name note:** `win.eventdata.commandLine` was confirmed on 2026-12-05 against Wazuh
> 4.14.11 (its decoder produces it and its own Sysmon rules use it). See [RESULTS.md](../../RESULTS.md)
> for the `-NoProfile` fix and the open `-File C:\x.ps1` oddity.

> **Known issue (engine replay, 2026-12-05):** when the parent process is `powershell.exe` — as in
> INC-02, where the command is typed in a PowerShell window — Wazuh's stock rule 92057 (level 12)
> claims an `-EncodedCommand` launch first and `100012` does not fire. With parent `cmd.exe` or
> `explorer.exe` it fires. Not fixed; see defect 9 in [RESULTS.md](../../RESULTS.md).

## Investigation steps
1. Decode the `-EncodedCommand` payload (it's base64 — `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("..."))` in PowerShell, or any base64/UTF-16LE decoder) and read what it actually does.
2. Identify the parent process (`win.eventdata.parentImage`) — a browser or Office app spawning
   encoded PowerShell is far more suspicious than a known admin script doing so.
3. Check what ran immediately after — see DET-06; INC-02 chains exactly this.
4. Check the logged-on user and whether this matches their normal activity.

## False-positive considerations
Some legitimate deployment/config-management tooling does use `-EncodedCommand` for safe
argument-passing. Parent process and surrounding activity (recon commands, network connections) are
what separate that from a real incident — a decoded payload that turns out to be an ordinary,
explainable admin one-liner with no follow-on activity is a reasonable false-positive close.

## Response recommendation
Terminate the process if still running (`Stop-Process`), capture the decoded command line as
evidence, and check for persistence or further activity (DET-06, DET-07) before closing either way.
