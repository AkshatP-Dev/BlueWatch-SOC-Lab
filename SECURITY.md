# Security & Scope

## Scope statement

This is a **defensive security lab**. Everything in this repository exists to generate, detect,
and investigate telemetry on machines the lab operator owns and controls.

- All simulated activity runs **only** against the two VMs in this lab (`socsrv`,
  `win-endpoint`), on an isolated **host-only** VirtualBox network with no bridged or NAT path to
  the internet-facing side of the host.
- Nothing in this repository targets, scans, or interacts with any system the operator does not
  own.
- This repository does **not** contain persistence mechanisms, malware, credential-theft tooling,
  destructive payloads, or instructions for compromising third-party systems. Where a scenario
  needs "attacker-shaped" activity (e.g., the brute-force loop in INC-01), it's a few lines of a
  standard tool (`sshpass`) run from a local terminal against the lab's own VM — not a
  redistributable offensive tool.
- Every IOC (IP, username, hash, command line) used anywhere in this repository is synthetic and
  lab-local. None of it is a real indicator, and none of it should be submitted to any external
  threat-intelligence service.

If you fork or adapt this repository, the same constraint applies: point every scenario only at
systems you own.

## Evaluation VM licensing

`win-endpoint` is built on a Microsoft Windows 11 Enterprise **evaluation** image (90-day
evaluation license, via the Microsoft Evaluation Center). It's provisioned for this lab only —
not activated with a production license, not used for anything beyond generating and
investigating security telemetry, and expected to be rebuilt or re-evaluated after the evaluation
period lapses. See [docs/SETUP.md](docs/SETUP.md) for the download source.

## No secrets in this repository

- No real credentials, API keys, license keys, or tokens appear anywhere in this repository. Lab
  account passwords used in scenario walkthroughs are placeholders to set locally, not shared
  secrets.
- `.gitignore` excludes local build artifacts, credential-shaped files, and large binary
  VM/capture exports.
- No personal data beyond the repository owner's own portfolio authorship appears in any file.

## Reporting a problem

This is a personal portfolio project, not a maintained security product — there's no formal
vulnerability-disclosure program. If you spot an error in a detection rule, a MITRE mapping, or a
documented command — including the two flagged-uncertain field names in
[DETECTIONS.md](DETECTIONS.md#a-note-on-field-name-verification) — open an issue or pull request
against the repository, or reach the owner directly.
