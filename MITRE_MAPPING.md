# MITRE ATT&CK Mapping

Every technique ID below was checked directly against
[attack.mitre.org](https://attack.mitre.org) before being written into this repository — not pulled
from memory. Nothing is forced: DET-06's discovery commands don't get a strained tie to something
they aren't, and FP-01 gets no mapping at all, on purpose (see below).

| Detection / Incident | Tactic | Technique ID | Technique name | Telemetry |
|---|---|---|---|---|
| DET-01 / INC-01 | Credential Access | `T1110.001` | Brute Force: Password Guessing | `auth.log` failures |
| DET-02 / INC-01 | Credential Access → Initial Access | `T1110` → `T1078.003` | Brute Force → Valid Accounts: Local Accounts | `auth.log` success-after-failure |
| DET-03 / INC-02 | Execution | `T1059.001` | Command and Scripting Interpreter: PowerShell | Sysmon EID1 |
| DET-06 / INC-02 | Discovery | `T1082`, `T1087.001` | System Information Discovery; Account Discovery: Local Account | Sysmon EID1 (sequence) |
| DET-04 / INC-03 | Persistence | `T1136.001` | Create Account: Local Account | Security EID 4720 |
| DET-05 / INC-04 | Persistence, Privilege Escalation | `T1098.007` | Account Manipulation: Additional Local or Domain Groups | Security EID 4732 |
| DET-07 / INC-05 | Persistence, Privilege Escalation | `T1547.001` | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Sysmon EID13 |
| FP-01 | — | — | No mapping — legitimate activity, deliberately not forced into ATT&CK | Security EID 4625/4624 |

## Why FP-01 has no ATT&CK row

ATT&CK describes adversary behavior. Forcing a technique ID onto a false positive to make the table
look complete would be exactly the "forced mapping" this project set out to avoid. The absence of a
row is the correct answer, not an oversight.

## Sources

Verified against: [T1110](https://attack.mitre.org/techniques/T1110/) ·
[T1059.001](https://attack.mitre.org/techniques/T1059/001/) ·
[T1136](https://attack.mitre.org/techniques/T1136/) ·
[T1098](https://attack.mitre.org/techniques/T1098/) ·
[T1547.001](https://attack.mitre.org/techniques/T1547/001/) ·
[T1078](https://attack.mitre.org/techniques/T1078/) ·
[T1082](https://attack.mitre.org/techniques/T1082/) ·
[T1087](https://attack.mitre.org/techniques/T1087/)

ATT&CK is versioned and technique sets are revised periodically — this mapping was verified on 28–29
Aug 2026. If you're revisiting this repo much later, it's worth a quick re-check that none of these
IDs have been deprecated or renamed.
