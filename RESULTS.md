# Results

**Status: partially verified — detections replayed at engine level, lab scenarios not executed.**
On 2026-12-05 all seven detections were replayed against a real Wazuh 4.14.11 manager, using
synthetic events (details in [Verification environment](#verification-environment)). The six
VM scenarios (INC-01 to INC-05, FP-01) were **not** executed: no VirtualBox, Windows 11, Sysmon or
Wazuh dashboard was available for this run. Those cells stay `REQUIRES LOCAL VERIFICATION`.

Headline numbers from the replay: **as committed, the rule set does not load at all** (DET-02's
`frequency="1"` stops `wazuh-analysisd` from starting), so nothing alerts. With that file held out,
DET-03, DET-04, DET-05 and DET-07 fire as designed, DET-06 fires but with the wrong threshold, and
DET-01 never fires. **After the fixes below, 6 of 7 detections work as designed; DET-06 is still
partial and is left open on purpose.** Everything below says which result is which.

## How to update this file

1. Deploy the lab per [docs/SETUP.md](docs/SETUP.md).
2. Run one scenario from `scenarios/`.
3. Work it through all seven checkpoints in
   [TESTING.md](TESTING.md#2-detection--incident-verification-methodology).
4. Capture the evidence listed in `evidence/<incident>/README.md`.
5. Copy [docs/incident_report_template.md](docs/incident_report_template.md) to
   `reports/data/<incident_id>.yaml`, fill it in, and generate the report:
   ```bash
   python3 scripts/report_generator.py reports/data/incident_01.yaml --out reports/INC-01.md
   ```
6. Replace that incident's row below with the real outcome and a link to the generated report.
7. Once every incident's data file exists, generate real aggregate counts — never hand-write them:
   ```bash
   python3 scripts/report_generator.py --stats reports/data/ --out reports/SUMMARY.md
   ```

## Verification environment

| Item | Value |
|---|---|
| Manager | Wazuh 4.14.11 `wazuh-manager` (apt package), Ubuntu 24.04, one container. No indexer, no dashboard. |
| Rules under test | the five files in `wazuh-config/rules/`, copied unmodified to `/var/ossec/etc/rules/` (first run: the manager refused to start, so `bluewatch_auth.xml` was held out to test the other four files as committed), then the fixed versions |
| Windows events | synthetic, built in the Wazuh agent's wire format (`{"Event":"<Event ...>"}` on the `EventChannel` queue) so the manager's own `windows_eventchannel` decoder produced the `win.system.*` / `win.eventdata.*` fields |
| SSH events | synthetic `sshd` syslog lines (`Failed password …` / `Accepted password …`) injected in real time, 3 s apart for the INC-01 pace |
| Alerts read from | `/var/ossec/logs/alerts/alerts.json` (what the manager actually produced) |
| Date | 2026-12-05 |

**What this proves:** rule XML loads, the field names exist, the rules fire (or don't) on the
exact command lines and event IDs the scenarios use, and correlation windows behave as written.

**What this does not prove:** that a real Windows 11 + Sysmon (SwiftOnSecurity config) host emits
those same events, that the agent enrolls and forwards them, anything about the dashboard, or any
screenshot-style evidence. Those remain `REQUIRES LOCAL VERIFICATION`.

## Detection verification

| ID | Rule fired? | Date verified | Notes |
|---|---|---|---|
| DET-01 | **As committed: No.** Rule 100010 never fired (0 alerts in 9 failed logins). **After fix: Yes** (rule 100010, level 8) | 2026-12-05 | As committed, Wazuh's own rule 5760 claimed every "Failed password" line before 100010 was evaluated; stock 5763 (level 10) fired at failure 8 instead. After the fix it fires once, on the 5th failure, and not again on failures 6–8. `same_user` honoured (3 failures as `labuser` + 3 as `root` from one source: no alert). `same_srcip` was exercised through DET-02's negative cases only. |
| DET-02 | **As committed: No — the rule file does not load** (`frequency="1"` is rejected, `wazuh-analysisd` exits). With only `frequency="2"`: still **No** (stock rule 40112, level 12, claimed the login). **After fix: Yes** (rule 100011, level 12) | 2026-12-05 | After the fix: fires on the success after exactly 5 failures, and on the success after the full 9-failure INC-01 pattern. No alert for: success with no failures; success as a different user (`root`). On the previous variant also confirmed: no alert after only 3 failures, none for a success from a different source IP. |
| DET-03 | **Yes** (rule 100012, level 10) | 2026-12-05 | The INC-02 command line (`-NoProfile -WindowStyle Hidden -EncodedCommand …`) fires, as do `-enc`, `-EncodedCommand` and `-nop -w hidden`. No alert for benign `powershell -Command Get-Date` or for `notepad.exe -enc`. **`win.eventdata.commandLine` is confirmed:** the manager's decoder produces exactly that field name, and it appears 52 times in Wazuh's own `0800-sysmon_id_1.xml`. **`-NoProfile` gap confirmed by regex analysis and fixed:** the committed pattern `-nop\b` cannot match the full word `-NoProfile`; with `-nop(rofile)?\b`, `-NoProfile -WindowStyle Hidden -c Get-Date` fires. **Open oddity:** command lines containing `-File C:\x.ps1` did not match even with `-nop -w hidden`; not investigated (probably my synthetic path — re-test with real Sysmon data). |
| DET-04 | **Yes** (rule 100017, level 7) | 2026-12-05 | Security 4720 for `svc_update`. Wazuh's own 60109 (level 8) did not pre-empt it. |
| DET-05 | **Yes** (rule 100018, level 12) | 2026-12-05 | Security 4732 added to `Administrators` and to `Remote Desktop Users` both alert, as documented (rule alerts on any local group). |
| DET-06 | **Partial.** 100016 (level 9) fires, but **at 2 matching events, not 3**, and building block **100014 never fires** | 2026-12-05 | Did 100013–100015 fire first? 100013 (`whoami`) and 100015 (`systeminfo`, `ipconfig`) did. 100014 (`net user` / `net localgroup`) never did: Wazuh's own rule 92031 ("Discovery activity executed", matches `net.exe`) claims those events first, so `net` commands do not count towards DET-06. Two `whoami` 1.5 s apart fired 100016 on the second one, and so did `whoami` + `systeminfo`; the documented "3 or more, any combination" is therefore not what the rule does. The INC-02 step-2 sequence did alert (on `systeminfo`, the 4th command). **Not fixed — see defects.** |
| DET-07 | **Yes** (rule 100019, level 10) | 2026-12-05 | `HKU\<SID>\SOFTWARE\…\CurrentVersion\Run\UpdateCheck` (what Sysmon logs for the INC-05 `HKCU` command) and `HKLM\…\RunOnce\Evil` both fire. No alert for an unrelated key; the bare `…\Run` key itself only raised stock 92302 (level 6). **`win.eventdata.targetObject` is confirmed** by the same decoder output and Wazuh's own `0860-sysmon_id_13.xml`. |

## Incident outcomes

"Executed?" is **No** for every row: the VM lab was not built. "Alert fired?" lists what the
manager raised when equivalent synthetic events were replayed. Classification and severity are
**expected** values, not triage results: the true/false-positive intent comes from
[INVESTIGATION_PLAYBOOK.md](INVESTIGATION_PLAYBOOK.md) and the severity is that of the detection(s)
involved in [DETECTIONS.md](DETECTIONS.md) (INC-01: DET-02 High; INC-02: DET-03 High; INC-03: DET-04
Medium; INC-04: DET-05 Critical; INC-05: DET-07 High). Confirm or change them after a real triage in
the lab run. Reports are **not generated** because they are produced from an executed incident's
recorded evidence (`scripts/report_generator.py`), and none was executed.

| ID | Executed? | Alert fired? (engine replay) | Classification (expected) | Severity (expected) | Report |
|---|---|---|---|---|---|
| INC-01 | No (VM scenario). Replayed: 9 failed SSH logins 3 s apart, then a success | As committed: stock 5760 ×7, 5763 (L10), 40112 (L12) only — **no BlueWatch rule**. After fix: 100010 (L8) on failure 5, 100011 (L12) on the success | True Positive | High | not generated |
| INC-02 | No (VM scenario). Replayed: the scenario's exact PowerShell and recon command lines | 100012 (L10), 100016 (L9) — see DET-06 caveats | True Positive | High | not generated |
| INC-03 | No (VM scenario). Replayed: Security 4720 | 100017 (L7) | True Positive | Medium | not generated |
| INC-04 | No (VM scenario). Replayed: Security 4732 → Administrators | 100018 (L12) | True Positive | Critical | not generated |
| INC-05 | No (VM scenario). Replayed: Sysmon 13 on the HKCU Run key | 100019 (L10) | True Positive | High | not generated |
| FP-01 | No (VM scenario). Replayed: Security 4625 ×2 then 4624 | Only Wazuh stock rules: 60122 ×2 (L5), 60118 (L3). No BlueWatch rule — DET-01/02 are SSH-only, so the Windows lock-screen pattern does not hit them | False Positive (benign) | — | not generated |

Evidence for each incident is in `evidence/<incident>/`, using the file names listed in that
folder's README. Nothing there has been captured yet (no screenshots exist). The text output of
this replay is in `evidence/engine_replay/replay_transcript.txt`.

## Aggregate statistics

Output of `python3 scripts/report_generator.py --stats reports/data/ --out reports/SUMMARY.md`
(`reports/data/` does not exist yet, so the real answer is zero, not a placeholder):

```
stats for 0 incident(s) written to reports/SUMMARY.md
```

```
# BlueWatch — incident summary statistics

**Total incidents documented:** 0

## By severity
_No data yet._

## By classification
_No data yet._

## By detection rule
_No data yet._
```

## Python helper script tests

```
28 passed in 0.14s
```

Python 3.13.18, pytest 9.1.1, PyYAML 6.0.3. Confirms helper-script logic against synthetic
fixtures only.

Also run by hand on 2026-12-05:

- `log_parser.py` on a **real** `alerts.json` export from the replay (401 lines): parsed 22
  BlueWatch alerts to CSV with correct rule IDs, levels, agent names and MITRE IDs
  (`T1059.001;T1027` etc.). One mismatch: real SSH alerts carry the username in `data.dstuser`
  (`srcuser` is empty), while `tests/fixtures/sample_alerts.jsonl` uses `srcuser`.
- `timeline.py`, `report_generator.py` (single report and `--stats`) ran cleanly on the bundled
  fixtures. The `skipping malformed line` warning from the fixture is intentional.

## Defects found and fixed while running this

| # | Defect | Effect | Status |
|---|---|---|---|
| 1 | `bluewatch_auth.xml`: rule 100011 has `frequency="1"`; Wazuh requires more than 1 | `wazuh-analysisd` refuses to start (`Invalid frequency: 1 … Error loading the rules`). **All** BlueWatch rules are dead, not just DET-02 | **Fixed:** `frequency="2"` |
| 2 | DET-01 (100010) is chained off 5716; Wazuh's rule 5760 (a sibling under 5716) matches every "Failed password" line first | 100010 never fires — 0 alerts across 9 failures | **Fixed and verified:** chain off 5760 (the same parent Wazuh's own 5763 uses). Fires on failure 5 |
| 3 | DET-02 is a sibling of Wazuh's stock rule 40112 under 5715; 40112 claims the login first | Even with defect 1 fixed, 100011 never fires | **Fixed and verified:** `<if_sid>5715, 40112</if_sid>` so it is evaluated under either parent |
| 4 | DET-03 regex `-nop\b` cannot match the full `-NoProfile` | Documented trigger "both `-NoProfile` and `-WindowStyle Hidden`" is not met when written in full | **Fixed and verified:** `-nop(rofile)?\b` |
| 5 | DET-06 fires at 2 matching events instead of 3 (`frequency="3"` with `if_matched_group`), and `net user` / `net localgroup` never reach building block 100014 because stock 92031 claims them | Threshold is looser than documented; `net` commands are invisible to DET-06 | **Open — not fixed.** Untested ideas: `<if_sid>92031, 61603</if_sid>` on 100014, and `frequency="4"` on 100016. Re-test the INC-02 sequence after changing either |
| 6 | DET-01 doc says to expect `data.srcuser`; real alerts use `data.dstuser` | Misleading triage guidance | **Fixed in docs** |
| 7 | Open question: `-File C:\x.ps1` command lines did not match DET-03 even with `-nop -w hidden` | Possible blind spot, or an artifact of my synthetic path | **Open — not investigated** |
| 8 | README/DETECTIONS flagged `commandLine` and `targetObject` as inferred, unconfirmed field names | Uncertainty about DET-03/06/07 | **Closed:** both confirmed (see DET-03 and DET-07 rows) |

Two things deliberately **not** done, learned the hard way during the run:

- Do not add `ignore="60"` to DET-01 to suppress repeats. It is global to the rule: a brute force
  from a second source within 60 s of the first was silently dropped in testing.
- Rule 100010 keeps the `authentication_failures` group on purpose; Wazuh's stock rule 40112 keys on it.

## Still to do on the real lab

Everything marked `REQUIRES LOCAL VERIFICATION` above: build both VMs, run the six scenarios,
capture the evidence checklists, write the incident reports, and re-check DET-03/06/07 against
events from a real Sysmon install (the replay used hand-built events in the agent's format).
