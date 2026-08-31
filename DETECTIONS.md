# Detections

Seven custom Wazuh rules, all written specifically for this lab (not the stock ruleset alone). Full
per-detection documentation lives under [detections/](detections/); this file is the index and the
rule-ID reference.

| ID | Name | Data source | Severity | Wazuh rule ID(s) | ATT&CK |
|---|---|---|---|---|---|
| [DET-01](detections/authentication/DET-01_failed_auth.md) | Multiple Failed SSH Authentications | `auth.log` | Medium→High | `100010` | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| [DET-02](detections/authentication/DET-02_success_after_failures.md) | Successful Authentication Following Repeated Failures | `auth.log` | High | `100011` | [T1110](https://attack.mitre.org/techniques/T1110/) → [T1078.003](https://attack.mitre.org/techniques/T1078/003/) |
| [DET-03](detections/powershell/DET-03_suspicious_powershell.md) | Suspicious PowerShell Execution | Sysmon EID1 | High | `100012` | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) |
| [DET-04](detections/account_management/DET-04_account_creation.md) | New Local User Account Created | Security EID 4720 | Medium | `100017` | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) |
| [DET-05](detections/account_management/DET-05_group_membership.md) | Local Group Membership Modification | Security EID 4732 | Critical | `100018` | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) |
| [DET-06](detections/process_activity/DET-06_recon_sequence.md) | Suspicious Recon Command Sequence | Sysmon EID1 (correlated) | Medium | `100013`–`100016` | [T1082](https://attack.mitre.org/techniques/T1082/), [T1087.001](https://attack.mitre.org/techniques/T1087/001/) |
| [DET-07](detections/persistence/DET-07_registry_run_key.md) | Persistence via Registry Run Key | Sysmon EID13 | High | `100019` | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) |

## Rule ID allocation

All custom rule IDs fall in `100010`–`100019`, inside Wazuh's documented `100000`–`120000` range
reserved for local/custom rules — confirmed against
[Wazuh's own custom-rules documentation](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
before writing any of them, not assumed. See [wazuh-config/rules/](wazuh-config/rules/) for the
actual XML.

## Feasibility check

All seven are generated with tools already present on the two VMs — `ssh`/PAM, native Windows
auditing, and Sysmon watching built-in Windows binaries (`powershell.exe`, `net.exe`, `reg.exe`).
Nothing requires installing anything that looks like an attacker tool, downloading anything from the
internet mid-scenario, or touching a machine outside this lab.

## A note on field-name verification

Three rules (`DET-03`, `DET-06`, `DET-07`) reference a Sysmon eventdata field
(`win.eventdata.commandLine`, `win.eventdata.targetObject`) that was inferred by a consistent naming
pattern rather than found verbatim in the portion of Wazuh's published ruleset this lab was built
against — see the comment headers in the corresponding XML files in `wazuh-config/rules/`. This is
flagged rather than hidden on purpose. Verifying (and if necessary correcting) a field name against
your own decoded output before trusting a rule is normal detection-engineering practice, not a sign
something is broken — see [TESTING.md](TESTING.md).
