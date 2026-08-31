# INC-01 — Brute-Force SSH Authentication

**Run from:** your host machine's terminal (NOT a VM) — the host plays "attacker" for this one
scenario; see [ARCHITECTURE.md](../../ARCHITECTURE.md) for why. **Target:** socsrv, over the
VirtualBox host-only network. **Detections exercised:** [DET-01](../../detections/authentication/DET-01_failed_auth.md), [DET-02](../../detections/authentication/DET-02_success_after_failures.md).

## Prerequisites
- socsrv is up, reachable at its host-only IP (`ip addr show` on socsrv to confirm — replace
  `<SOCSRV_IP>` below with the real value).
- A dedicated lab account exists on socsrv for this scenario — do **not** use your own real login:
  ```bash
  # on socsrv
  sudo useradd -m labuser
  sudo passwd labuser        # set a password you'll type once, correctly, below
  ```
- `sshpass` is installed on the host (`sudo apt install sshpass` / `brew install hudochenkov/sshpass/sshpass`), or substitute your own loop that feeds a wrong password to `ssh` non-interactively.

## Run it

```bash
# from the HOST terminal — replace <SOCSRV_IP> and <REAL_PASSWORD>
for i in $(seq 1 9); do
  sshpass -p "wrong-password-$i" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 labuser@<SOCSRV_IP> exit
  sleep 3
done

# the 10th attempt, with the real password, closes the loop
sshpass -p "<REAL_PASSWORD>" ssh -o StrictHostKeyChecking=no labuser@<SOCSRV_IP> exit
```

Roughly 9 failures over ~30–40 seconds, then one success — inside DET-01's 120-second window and
DET-02's 180-second follow-on window.

## What to capture
See [evidence/incident_01/README.md](../../evidence/incident_01/README.md) for the full checklist.
At minimum: the Wazuh dashboard alert view for both `100010` and `100011`, and the raw
`auth.log` lines from socsrv for the window.

## Cleanup (optional)
```bash
# on socsrv, once evidence is captured
sudo userdel -r labuser
```
Keeping `labuser` around is also fine if you want to re-run this scenario later — just note the
account's continued existence in your incident report so it's clear it's intentional.
