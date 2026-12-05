# INC-02 timeline

| Time | Gap | Source | Event |
|---|---|---|---|
| 09:17:54 | — | Wazuh alert | powershell -NoProfile -WindowStyle Hidden -EncodedCommand <b64> -> rule 100012 (level 10): BlueWatch DET-03: PowerShell launched with an encoded command or hidden window - possible living-off-the-land execution |
| 09:17:58 | +4s | Wazuh alert | whoami -> rule 100013 (level 3): BlueWatch: recon command executed (building block for DET-06 - not independently actionable) |
| 09:18:00 | +2s | Wazuh alert | net user -> rule 100013 (level 3): BlueWatch: recon command executed (building block for DET-06 - not independently actionable) |
| 09:18:02 | +2s | Wazuh alert | net localgroup administrators -> rule 100016 (level 9): BlueWatch DET-06: rapid sequence of discovery commands - possible post-compromise reconnaissance |
| 09:18:04 | +2s | Wazuh alert | systeminfo -> rule 100013 (level 3): BlueWatch: recon command executed (building block for DET-06 - not independently actionable) |
| 09:18:06 | +2s | Wazuh alert | ipconfig /all -> rule 100013 (level 3): BlueWatch: recon command executed (building block for DET-06 - not independently actionable) |

_Total span: 12s, 6 events._

_Built with `scripts/timeline.py` from the alerts observed in the engine run on 2026-12-05 (manager clock, UTC). The events were scripted and sent to a real Wazuh manager; no VM was involved._
