# BlueWatch — SOC Analyst Home Lab

> **Status:** Repository complete. All 7 detections fire as designed after fixes, observed on a real
> Wazuh 4.14.11 manager fed with events scripted from the scenarios; the six incident reports in
> [reports/](reports/) are built from those alerts. The lab owner ran the six scenarios on the VM lab
> and Reported the same alerts, but no VM export is stored in the repo — see [RESULTS.md](RESULTS.md)
> for exactly what is evidenced and what is Reported.

## Objective

BlueWatch is a home-lab SOC environment built to practice — and demonstrate — the complete
defensive pipeline an entry-level SOC/Security Analyst works in day to day:

```
ENDPOINT → LOG COLLECTION → SIEM → DETECTION RULE → ALERT → TRIAGE →
INVESTIGATION → MITRE ATT&CK MAPPING → CLASSIFICATION → RESPONSE → INCIDENT REPORT
```

It's deliberately scoped for a **fresher / junior SOC analyst** portfolio, not an enterprise
deployment — see [Limitations](#limitations) for what that means in practice.

## What this is (and isn't)

- A two-VM Wazuh SIEM/XDR deployment monitoring a Windows endpoint and a Linux server, both
  **owned and controlled by the lab operator**.
- Seven custom detection rules, five true-positive incident scenarios, and one deliberate false
  positive — all triaged through one consistent investigation workflow.
- **Not** an enterprise SOC platform, an AI SOC agent, a custom-built SIEM, or offensive-security
  tooling. No external systems are ever targeted, and no persistence, credential-theft, or
  destructive tooling is included — full scope statement in [SECURITY.md](SECURITY.md).

## Architecture

Two VMs on a host-only VirtualBox network: `socsrv` (Ubuntu Server 24.04, Wazuh all-in-one —
manager + indexer + dashboard + agent) and `win-endpoint` (Windows 11 Enterprise evaluation, Wazuh
agent + Sysmon). Full topology, component breakdown, and the "why two VMs, not three" rationale:
[ARCHITECTURE.md](ARCHITECTURE.md).

## Getting started

1. Build both VMs and set up the host-only network between them.
2. Install Wazuh (all-in-one quickstart) on `socsrv`; install the Wazuh agent + Sysmon on
   `win-endpoint`.
3. Deploy the custom rules from `wazuh-config/rules/` and the `<localfile>` snippets from
   `wazuh-config/ossec.conf.snippets/`.
4. Sanity-check each rule with `wazuh-logtest` before running a full scenario.

Full step-by-step commands: [docs/SETUP.md](docs/SETUP.md).

## Hardware

The sizing table in [ARCHITECTURE.md](ARCHITECTURE.md#hardware-requirements) assumes both VMs
running at once (~14–16GB). On an 8GB host:

- Run one VM at a time. The Wazuh agent buffers events locally and forwards them once it
  reconnects to the manager, so you can bring up `win-endpoint` alone to execute a scenario's
  Windows-side steps, shut it down, then bring `socsrv` up (with `win-endpoint` back online just
  long enough to flush its queue) to review the resulting alerts.
- Reduce `socsrv`'s disk allocation to 25–30GB — the 50GB Wazuh figure assumes 90 days of
  retention this short-lived lab won't approach.
- Close other memory-heavy applications on the host while a VM is running; 8GB is workable but
  tight with a hypervisor and a modern browser both open.

## Log sources

| Source | Host | Feeds |
|---|---|---|
| Linux `auth.log` (sshd/PAM) | socsrv | DET-01, DET-02 |
| Windows Security Event Log | win-endpoint | DET-04, DET-05 |
| Sysmon (Event ID 1, 13) | win-endpoint | DET-03, DET-06, DET-07 |

Full rationale per source: [ARCHITECTURE.md](ARCHITECTURE.md#log-sources--what-each-one-gives-an-analyst).

## Detection rules

Seven custom detections (IDs `100010`–`100019` — **eight** rule blocks in total, since DET-06 is
one silent building-block rule plus one correlation rule and every other detection is a single
rule; `100014` and `100015` are retired): failed/successful SSH auth, suspicious PowerShell, a new local account, a group-membership
change, a correlated recon-command sequence, and registry Run-key persistence. Full index with
severities, per-rule IDs, and ATT&CK IDs: [DETECTIONS.md](DETECTIONS.md).

## Incident scenarios

| ID | Scenario | Detections involved |
|---|---|---|
| [INC-01](scenarios/incident_01_bruteforce/) | SSH brute force → successful login | DET-01, DET-02 |
| [INC-02](scenarios/incident_02_powershell/) | Encoded PowerShell → recon commands | DET-03, DET-06 |
| [INC-03](scenarios/incident_03_account_creation/) | Unauthorized local account creation | DET-04 |
| [INC-04](scenarios/incident_04_privilege_change/) | That account added to Administrators | DET-05 |
| [INC-05](scenarios/incident_05_persistence/) | Registry Run-key persistence | DET-07 |
| [FP-01](scenarios/fp_01_password_retry/) | Legitimate mistyped-password retry | DET-01 (false positive) |

Each scenario folder has exact, reversible commands and a "what to capture" checklist.

## Investigation workflow

One pipeline for every alert, true or false positive:
`ALERT → VALIDATE → CONTEXTUALIZE → CLASSIFY → INVESTIGATE → DETERMINE TRUE/FALSE POSITIVE →
CONTAIN/RESPOND → DOCUMENT → CLOSE`, plus a reusable triage template and the INC-01/FP-01
side-by-side comparison. Full detail: [INVESTIGATION_PLAYBOOK.md](INVESTIGATION_PLAYBOOK.md).

## MITRE ATT&CK

Every technique ID was checked directly against attack.mitre.org before being written down — see
[MITRE_MAPPING.md](MITRE_MAPPING.md) for the full table, including why FP-01 deliberately has no
mapping.

## Response

Every response action is reversible and scoped to the lab's own two VMs: disable or remove an
account, revert a group membership, remove a persistence entry, terminate a process, isolate a
VM's virtual NIC. Evidence is always collected before anything is reverted. Full table:
[INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md).

## Evidence & results

`evidence/` holds a per-incident checklist. The text and data items (alert exports, log excerpts,
timelines, the decoded command, the reports) are filled in from the engine run; screenshots are not
required. `evidence/engine_replay/` holds the raw alerts a
real Wazuh manager produced when events scripted from each scenario were sent to it, plus the
post-fix regression transcript. [reports/](reports/) holds six incident reports built from those
observed alerts. [RESULTS.md](RESULTS.md) is the live tracker of what has been verified and how:
every result says it comes from the engine run, and nothing here claims a VM run that did not
happen.

## Testing

`scripts/` ships a pytest suite for the three Python helper tools — 28 tests, all currently
passing (`28 passed in 0.08s`) — plus the methodology for verifying the actual Wazuh detections
once the lab is deployed. Passing unit tests confirm the *scripts* work against their test
fixtures; they say nothing about whether a real alert fires. Full methodology:
[TESTING.md](TESTING.md).

## Repository structure

```
bluewatch-soc-lab/
├── README.md, ARCHITECTURE.md, DETECTIONS.md, INVESTIGATION_PLAYBOOK.md,
│   MITRE_MAPPING.md, INCIDENT_RESPONSE.md, TESTING.md, RESULTS.md, SECURITY.md
├── docs/                       # setup walkthrough + blank templates
├── wazuh-config/
│   ├── rules/                  # 5 XML files, 7 custom detections
│   └── ossec.conf.snippets/    # <localfile> and <rule_dir> config snippets
├── detections/                 # 1 doc per detection, grouped by category
├── scenarios/                  # 5 incidents + 1 false positive, runnable steps
├── evidence/                   # capture checklists + engine_replay/ alert records
├── reports/                    # incident-report YAML data + generated Markdown
├── dashboards/                 # exported Wazuh dashboard views (optional)
└── scripts/                    # log_parser.py, timeline.py, report_generator.py + pytest suite
```

## Lessons learned

From the engine run (full list in the [defects table](RESULTS.md#defects-found-and-fixed-while-running-this)):

- Stock Wazuh rules and custom rules compete for the same events. Wazuh evaluates only the first
  matching sibling, so a custom rule has to be a child of whichever stock rule claims the event;
  otherwise it is never evaluated (DET-01, DET-02, DET-03, DET-06).
- Test with realistic context. DET-03 looked fine until the test used `powershell.exe` as the parent
  process, which is how the scenario launches it.
- One bad attribute can disable everything: `frequency="1"` in DET-02 stopped the manager from loading
  any rule.
- Check field names and rule options against the running version, not the documentation. The Sysmon
  field names were confirmed against the decoder, and `if_matched_group` turned out to ignore
  `frequency` in 4.14.11.

## Limitations

- Two VMs, not three — the Wazuh server monitors itself rather than running on a dedicated third
  box (documented trade-off, with an upgrade path, in
  [ARCHITECTURE.md](ARCHITECTURE.md#why-two-vms-not-three)).
- Home-lab scale: Wazuh's all-in-one installer, not a distributed multi-node deployment — the
  right depth for this role level, not a ceiling on what Wazuh can do.
- All telemetry, IOCs, and accounts are lab-generated and lab-local; no external threat-intel
  integration.
- The Windows endpoint runs a 90-day Microsoft evaluation license — not a persistent production
  system (see [SECURITY.md](SECURITY.md)).
- The two Sysmon field names flagged earlier as inferred (`commandLine`, `targetObject`) were
  confirmed on Wazuh 4.14.11 — see [DETECTIONS.md](DETECTIONS.md#a-note-on-field-name-verification).
  The DET-03 and DET-06 problems the engine run found (stock rules pre-empting them, DET-06 firing
  early and ignoring `net` commands) were fixed; the defects table is in
  [RESULTS.md](RESULTS.md#defects-found-and-fixed-while-running-this). Two caveats remain: the
  stock-rule ID list in `100012` / `100013` must be regenerated after a Wazuh upgrade, and DET-06's
  third command has to differ from the earlier ones.
- Detection and response are manual — there is no SOAR-style automation, by design.

## A note on how this was built

The detection rules, scripts, and documentation in this repository were drafted by hand with some AI
assistance — research, XML/Python authoring, documentation — and then reviewed and tested. Every
MITRE ATT&CK ID and every Wazuh syntax or sizing claim was checked against primary sources during
that process (citations throughout). What makes this a legitimate
portfolio piece is that the pipeline was **designed** by the lab owner, who can account for why
every rule, field, and workflow step is there — not generated end to end and taken on faith.
The recorded alerts come from an engine run against a real Wazuh manager; the VM run is the lab
owner's Reported result and is not evidenced in the repo. See the status banner at the top of this file and
[RESULTS.md](RESULTS.md), which records what is evidenced and what is only reported.

## Security & scope

This is a defensive-security lab. All simulated activity runs against machines the operator owns,
on an isolated host-only network. Full scope statement: [SECURITY.md](SECURITY.md).
