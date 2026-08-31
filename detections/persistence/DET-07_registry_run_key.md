# DET-07 — Persistence via Registry Run Key

| Field | Value |
|---|---|
| **Detection ID** | DET-07 |
| **Name** | Persistence via Registry Run Key |
| **Data source** | Sysmon Event ID 13 (RegistryEvent: value set) on win-endpoint |
| **Wazuh rule ID** | `100019` ([wazuh-config/rules/bluewatch_persistence.xml](../../wazuh-config/rules/bluewatch_persistence.xml)) |
| **Trigger condition** | A new value written under a `...\Run\` or `...\RunOnce\` registry key |
| **Severity** | High (level 10) |
| **ATT&CK mapping** | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder |

## Why it matters
The quintessential "survives a reboot" mechanism — still extremely common in real intrusions
precisely because it still works and still gets missed. Run keys are legitimate and common (plenty
of ordinary software registers itself this way), so this is a detection that generates real,
learnable false-positive-triage practice, not just clean-cut incidents.

## Expected alert
One alert at level 10, rule ID `100019`, per matching registry write. Field to expect:
`win.eventdata.targetObject` containing `\Run\` or `\RunOnce\`.

> **Field-name note:** `win.eventdata.targetObject` is inferred by pattern from Sysmon's own schema,
> not independently confirmed against Wazuh's published ruleset — same caveat as
> `win.eventdata.commandLine` in DET-03. Verify against real decoded output. See
> [TESTING.md](../../TESTING.md).

## Investigation steps
1. Identify the exact registry path and the value written (the target binary/script path).
2. Identify the process that made the write (`win.eventdata.image` for the Sysmon event).
3. Check whether the referenced path/binary is legitimate, known software, or something unexpected.
4. Check whether it survives a reboot as expected (confirm before removing, for evidence purposes).

## False-positive considerations
Very common legitimate source — installers, updaters, and plenty of ordinary desktop software
register Run-key entries during normal installation. The referenced binary/path and the process that
wrote it are the fastest discriminators between "an app just installed" and something worth escalating.

## Response recommendation
Remove the value (`reg delete <key> /v <name> /f`) once evidence is captured, and check whether the
referenced binary itself needs removing too.
