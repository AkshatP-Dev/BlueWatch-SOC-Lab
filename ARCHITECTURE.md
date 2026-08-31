# Architecture

## Topology

```
┌───────────────────────────── HOST MACHINE (yours) ──────────────────────────────┐
│  Hypervisor: VirtualBox · host-only network between the two VMs                  │
│                                                                                    │
│  ┌───────────────────────────────┐        ┌────────────────────────────────────┐│
│  │ VM-1  "socsrv"                 │        │ VM-2  "win-endpoint"               ││
│  │ Ubuntu Server 24.04 LTS        │        │ Windows 11 Enterprise (evaluation) ││
│  │                                 │        │                                     ││
│  │ • Wazuh server (manager)       │◄──────►│ • Wazuh agent                      ││
│  │ • Wazuh indexer                │ agent  │ • Sysmon (SwiftOnSecurity config)  ││
│  │ • Wazuh dashboard               │  data  │ • Windows Security auditing        ││
│  │ • Wazuh agent (monitors itself)│        │   (logon, account mgmt, groups)    ││
│  │ • sshd — brute-force target    │        │   — primary endpoint for 5 of 7    ││
│  │                                 │        │     detections                     ││
│  └───────────────────────────────┘        └────────────────────────────────────┘│
│           ▲                                                                       │
│           │ simulated attacker actions run from a terminal on the HOST           │
│           │ (see scenarios/incident_01_bruteforce/) — local, yours, no           │
│           │ external target, ever                                                │
└───────────┴───────────────────────────────────────────────────────────────────────┘
```

## Why two VMs, not three

A literal reading of "Windows endpoint + Linux endpoint + Wazuh manager/indexer/dashboard" is three
machines. Two choices collapse that to two without losing any detection or incident:

1. **The Wazuh server monitors itself.** A Wazuh agent runs locally on socsrv, the same box that
   runs the manager/indexer/dashboard — a normal, supported pattern. That single box supplies both
   "the SIEM" and "the Linux endpoint" log source.
2. **The host plays attacker for the one scenario that needs an external source.** Brute-forcing SSH
   needs attempts from somewhere other than the target — a five-line script from the host terminal,
   rather than a dedicated third VM whose only job is running it.

**Upgrade path:** on a 32GB+ host, a third minimal VM (1 vCPU, 1–2GB RAM, headless) can replace "the
host terminal" as a dedicated attacker box for INC-01, if you'd rather not run anything
attack-flavored from your own daily machine even inside a lab network. Nothing else about the design
changes.

## Component breakdown

| Component | Role | Runs on |
|---|---|---|
| Wazuh server (manager) | Receives agent data, runs the ruleset (including `wazuh-config/rules/`), generates alerts | socsrv |
| Wazuh indexer | Stores and indexes alert/event data (OpenSearch-based) | socsrv |
| Wazuh dashboard | The web UI used to search, filter, and investigate alerts | socsrv |
| Wazuh agent (×2) | Collects and forwards local telemetry to the manager | socsrv, win-endpoint |
| Sysmon | Enhanced Windows process/registry/network telemetry, beyond default Windows auditing | win-endpoint |
| sshd + PAM | Linux authentication telemetry | socsrv |
| Windows Security auditing | Logon, account management, group membership telemetry | win-endpoint |

## Deployment approach

socsrv uses Wazuh's own official **unified installer** — the all-in-one quickstart script Wazuh
documents for a single host monitoring under 25 agents. This is a deliberate level-of-sophistication
choice: a distributed install (separate indexer/server/dashboard nodes) is what a mid-level role
would defend; the all-in-one quickstart, correctly configured and actually used to investigate real
telemetry, is the right depth for an entry-level one. See
[docs/SETUP.md](docs/SETUP.md) for the exact commands.

## Log sources — what each one gives an analyst

| Source | Collected via | What it tells the analyst |
|---|---|---|
| Windows Security Event Log | Wazuh Windows eventchannel monitoring | Who logged in and how (4624/4625), who got created or changed (4720/4738), who got more power (4732/4728) |
| Sysmon | Wazuh Windows eventchannel monitoring (Sysmon operational log) | What actually *ran*, with full command line and parent process (Event ID 1), registry changes (12/13) — detail Windows' own default logging doesn't capture |
| Linux `auth.log` / journald | Wazuh Linux agent, sshd/PAM decoders | Who's trying to get in over SSH, from where, how many times, and who's escalating with `sudo` |
| Wazuh alert stream | Wazuh's own rule engine, all sources above | The normalized, rule-matched view an analyst triages first |

## Hardware requirements

| Component | vCPU | RAM | Disk | Basis |
|---|---|---|---|---|
| VM-1 socsrv (Wazuh all-in-one) | 4 | 8 GB | 50 GB | [Wazuh's own quickstart sizing table](https://documentation.wazuh.com/current/quickstart.html) for 1–25 agents |
| VM-2 win-endpoint | 2 | 4 GB | 64 GB (dynamic) | Practical floor for a responsive Windows 11 VM |
| Host overhead | — | 2–4 GB | — | Host OS, hypervisor, browser |
| **Total, both running** | **6 vCPU** | **~14–16 GB** | **~115 GB free** | |

16GB+ host: run both VMs simultaneously. 8GB host: run one at a time (see
[README.md](README.md#hardware) for the reduced-footprint approach), and reduce socsrv's disk to
25–30GB — Wazuh's 50GB figure assumes 90 days of continuous retention this short-lived lab won't
approach.
