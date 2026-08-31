# Setup

Step-by-step build instructions for both VMs, Wazuh, and the custom detections. This assumes
VirtualBox and basic comfort with a Linux terminal and PowerShell — not prior Wazuh experience.

## 0. Prerequisites

| Item | Where to get it |
|---|---|
| VirtualBox | [virtualbox.org](https://www.virtualbox.org/) |
| Ubuntu Server 24.04 LTS ISO | [ubuntu.com/download/server](https://ubuntu.com/download/server) |
| Windows 11 Enterprise evaluation ISO | [Microsoft Evaluation Center](https://www.microsoft.com/en-us/evalcenter/) — 90-day evaluation, no product key needed |
| Sysmon | [Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) |
| SwiftOnSecurity Sysmon config | [github.com/SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) |

> **A note on drift:** this guide gives the current, documented shape of each install command. Wazuh
> versions its quickstart script by release, and download URLs occasionally move. Before running
> anything below, a quick check against [documentation.wazuh.com](https://documentation.wazuh.com/current/quickstart.html)
> takes thirty seconds and saves you from chasing a stale link — treat the commands here as "this is
> the shape of it," not as a guarantee the exact URL is still live months later.

## 1. Network setup

1. In VirtualBox: **File → Host Network Manager → Create** to add a host-only adapter (defaults to
   `192.168.56.0/24` — fine to keep).
2. Create both VMs with **Network Adapter 1** set to **Host-only Adapter**, pointed at that
   network. Neither VM needs a second (NAT/bridged) adapter for this lab — see
   [SECURITY.md](../SECURITY.md) for why that's deliberate, not a limitation.

## 2. VM-1 — socsrv (Ubuntu Server 24.04)

1. Install Ubuntu Server 24.04 LTS normally (minimal install is fine; OpenSSH server: yes).
2. Note its host-only IP (`ip a`) — you'll need it when installing the Windows agent.
3. Install Wazuh's all-in-one unified installer:
   ```bash
   curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
   sudo bash ./wazuh-install.sh -a
   ```
   This installs the manager, indexer, and dashboard on one host and prints the generated admin
   credentials at the end — **save that output**, it's the only place the password is shown.
4. Confirm the dashboard loads at `https://<socsrv-ip>` and log in with those credentials.
5. Confirm the built-in agent on socsrv itself (installed by the same script) shows **Active**
   under **Agents** in the dashboard.

## 3. VM-2 — win-endpoint (Windows 11 Enterprise evaluation)

1. Install Windows 11 from the evaluation ISO. Create one standard local account for scenario use
   (referred to as `labuser` throughout this repo) in addition to your own admin account.
2. Install Sysmon with the SwiftOnSecurity config:
   ```powershell
   .\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
   ```
3. Enable the specific audit subcategories this lab's detections rely on (Windows 11's default
   auditing doesn't reliably cover all of these) via `secpol.msc` → **Advanced Audit Policy
   Configuration**, or:
   ```powershell
   auditpol /set /subcategory:"Logon" /success:enable /failure:enable
   auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
   auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable
   ```
4. Install the Wazuh agent (MSI from socsrv's own dashboard: **Agents → Add agent** generates the
   exact download link and enrollment command for your Wazuh version — copy them from there rather
   than a hardcoded URL, since the agent version must match the manager). Point it at socsrv's
   host-only IP when prompted for the manager address.
5. Confirm `win-endpoint` shows **Active** in the dashboard's **Agents** list.

## 4. Deploy the custom rules

On socsrv:

1. Copy the rule files:
   ```bash
   sudo cp wazuh-config/rules/*.xml /var/ossec/etc/rules/
   ```
2. Confirm they're loaded — either they're picked up automatically from `etc/rules/`, or add the
   snippet from
   [wazuh-config/ossec.conf.snippets/socsrv.local_rules.conf](../wazuh-config/ossec.conf.snippets/socsrv.local_rules.conf)
   into `/var/ossec/etc/ossec.conf`'s `<ruleset>` block if your installed version needs an explicit
   `<rule_dir>` entry.
3. Restart the manager:
   ```bash
   sudo systemctl restart wazuh-manager
   ```

On win-endpoint, merge the `<localfile>` blocks from
[wazuh-config/ossec.conf.snippets/win-endpoint.agent.conf](../wazuh-config/ossec.conf.snippets/win-endpoint.agent.conf)
into `C:\Program Files (x86)\ossec-agent\ossec.conf`, then restart the **Wazuh** service from
**Services** (`services.msc`).

## 5. Verify before running any scenario

1. `sudo /var/ossec/bin/wazuh-logtest` on socsrv — sanity-check each custom rule against one
   sample log line (see [TESTING.md](../TESTING.md#a-middle-step-worth-using-wazuh-logtest)).
2. Confirm both agents still show **Active**.
3. Generate one trivial event (e.g., an intentional wrong SSH password) and confirm it shows up
   in the dashboard's **Events** view before running a full scenario.

## 6. Next

Pick a scenario from [scenarios/](../scenarios/) and follow its README exactly — each one lists
prerequisites, the exact commands to run, and what to capture as evidence. Track what's actually
been verified in [RESULTS.md](../RESULTS.md).
