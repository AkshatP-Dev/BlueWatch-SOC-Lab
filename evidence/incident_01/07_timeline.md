# INC-01 timeline

| Time | Gap | Source | Event |
|---|---|---|---|
| 09:17:23 | — | Wazuh alert | sshd Failed password #1 labuser from 192.168.56.1 -> rule 5760 (level 5): sshd: authentication failed. |
| 09:17:26 | +3s | Wazuh alert | sshd Failed password #2 labuser from 192.168.56.1 -> rule 5760 (level 5): sshd: authentication failed. |
| 09:17:29 | +3s | Wazuh alert | sshd Failed password #3 labuser from 192.168.56.1 -> rule 5760 (level 5): sshd: authentication failed. |
| 09:17:32 | +3s | Wazuh alert | sshd Failed password #4 labuser from 192.168.56.1 -> rule 5760 (level 5): sshd: authentication failed. |
| 09:17:35 | +3s | Wazuh alert | sshd Failed password #5 labuser from 192.168.56.1 -> rule 100010 (level 8): BlueWatch DET-01: 5 or more SSH authentication failures for the same account from the same source within 120 seconds |
| 09:17:38 | +3s | Wazuh alert | sshd Failed password #6 labuser from 192.168.56.1 -> rule 5760 (level 5): sshd: authentication failed. |
| 09:17:41 | +3s | Wazuh alert | sshd Failed password #7 labuser from 192.168.56.1 -> rule 5760 (level 5): sshd: authentication failed. |
| 09:17:44 | +3s | Wazuh alert | sshd Failed password #8 labuser from 192.168.56.1 -> rule 5760 (level 5): sshd: authentication failed. |
| 09:17:48 | +4s | Wazuh alert | sshd Failed password #9 labuser from 192.168.56.1 -> rule 5763 (level 10): sshd: brute force trying to get access to the system. Authentication failed. |
| 09:17:51 | +3s | Wazuh alert | sshd Accepted password labuser from 192.168.56.1 -> rule 100011 (level 12): BlueWatch DET-02: successful SSH login immediately following a DET-01 brute-force alert for the same account and source - possible successful compromise |

_Total span: 28s, 10 events._

_Built with `scripts/timeline.py` from the alerts observed in the engine run on 2026-12-05 (manager clock, UTC). The events were scripted and sent to a real Wazuh manager; no VM was involved._
