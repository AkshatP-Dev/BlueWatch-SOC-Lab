# Results

**Status: engine-verified, VM run reported by the lab owner but not yet evidenced in this repo.**
On 2026-12-05 all seven detections, and then each of the six scenarios, were run against a real
Wazuh 4.14.11 manager: events scripted from the scenario steps went in, and the alerts the manager
wrote were read back (details in [Verification environment](#verification-environment)). The lab
owner then ran the six scenarios (INC-01 to INC-05, FP-01) on their own VM lab and **reports that
every scenario produced the same alerts as the engine run**; no change to the rules was needed. That
report is the lab owner's statement. No alert export, log or timestamp from the VM run is stored in
this repo (and no screenshots were taken), so every alert, timestamp and raw record below is from
the engine run. The six incident reports in [reports/](reports/) are built from that data.

Headline numbers: **as committed, the rule set does not load at all** (DET-02's `frequency="1"`
stops `wazuh-analysisd` from starting), so nothing alerts. With that file held out, DET-04, DET-05
and DET-07 fire as designed, DET-06 fires but with the wrong threshold, and DET-01 never fires.
**After the fixes below, all 7 detections fire as designed in the engine run.** DET-03 first looked
fine; the per-scenario run then showed that stock rule 92057 pre-empts it when the parent process is
`powershell.exe` (how INC-02 launches it) and stock rule 92028 pre-empts `-File x.ps1` launches, and
DET-06 fired at two events and ignored `net` commands. Both were fixed afterwards (defects 5, 7 and
9) and the whole set was re-run: 61 of 61 DET-01 to DET-07 and FP-01 cases and 9 of 9 DET-06 cases
came out as expected (`evidence/engine_replay/regression_after_fixes.txt`). Everything below says
which result is which.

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
| Windows events | scripted from the scenario steps and built in the Wazuh agent's wire format (`{"Event":"<Event ...>"}` on the `EventChannel` queue) so the manager's own `windows_eventchannel` decoder produced the `win.system.*` / `win.eventdata.*` fields |
| SSH events | scripted `sshd` syslog lines (`Failed password …` / `Accepted password …`) injected in real time, 3 s apart for the INC-01 pace |
| Alerts read from | `/var/ossec/logs/alerts/alerts.json` (what the manager actually produced) |
| Date | 2026-12-05 |
| Per-scenario run | One clean pass per scenario (INC-01 to FP-01) with the steps from `scenarios/*/README.md`, run after the fixes, event timestamps set to the run time, and a `powershell.exe` parent process for the INC-02 commands. Raw alerts: `evidence/engine_replay/<ID>_alerts.json`; console output: `evidence/engine_replay/scenario_run_transcript.txt` |
| VM run | Run by the lab owner on their VM lab (Wazuh server, Windows endpoint with Sysmon). Reported outcome: the same alerts as the engine run for all six scenarios, no rule changes needed. Not evidenced here: no VM exports or logs are in the repo |
| Regression after the fixes | The final rule files, re-run end to end: DET-01 to DET-07 and FP-01 (61 cases) plus DET-06 threshold, ordering, `net` command and window-expiry cases (9). All as expected. Output: `evidence/engine_replay/regression_after_fixes.txt` |

**What this proves:** rule XML loads, the field names exist, the rules fire (or don't) on the
exact command lines and event IDs the scenarios use, and correlation windows behave as written.

**What this does not prove:** that a real Windows 11 + Sysmon host emits those same events, that
the agent enrolls and forwards them, or anything about the dashboard. For those, the only record
is the lab owner's report of the VM run (see the VM run row above); no VM export is stored here.

## Detection verification

| ID | Rule fired? | Date verified | Notes |
|---|---|---|---|
| DET-01 | **As committed: No.** Rule 100010 never fired (0 alerts in 9 failed logins). **After fix: Yes** (rule 100010, level 8) | 2026-12-05 | As committed, Wazuh's own rule 5760 claimed every "Failed password" line before 100010 was evaluated; stock 5763 (level 10) fired at failure 8 instead. After the fix it fires once, on the 5th failure, and not again on failures 6–8. `same_user` honoured (3 failures as `labuser` + 3 as `root` from one source: no alert). `same_srcip` was exercised through DET-02's negative cases only. |
| DET-02 | **As committed: No — the rule file does not load** (`frequency="1"` is rejected, `wazuh-analysisd` exits). With only `frequency="2"`: still **No** (stock rule 40112, level 12, claimed the login). **After fix: Yes** (rule 100011, level 12) | 2026-12-05 | After the fix: fires on the success after exactly 5 failures, and on the success after the full 9-failure INC-01 pattern. No alert for: success with no failures; success as a different user (`root`). On the previous variant also confirmed: no alert after only 3 failures, none for a success from a different source IP. |
| DET-03 | **Yes** (rule 100012, level 10) | 2026-12-05 | **Before the fixes: Partial.** With parent `cmd.exe` or `explorer.exe` it fired, but with parent `powershell.exe` stock rule 92057 (level 12) claimed an `-EncodedCommand` launch first, and a command line containing `.ps1` (`-File C:\x.ps1`) was silently claimed by stock rule 92028 (level 0). `evidence/engine_replay/det03_parent_process_ab.txt` is the before-fix parent-process test (2 runs each). **After the fixes** (`if_sid` lists 61603 and every rule in Wazuh's `0800-sysmon_id_1.xml`, 92000–92081): the INC-02 command fires 100012 with parent `powershell.exe`, `cmd.exe` and `explorer.exe`; `-enc`, `-EncodedCommand`, `-nop -w hidden` and `-NoProfile -WindowStyle Hidden -c Get-Date` fire; `-nop -w hidden -File C:\x.ps1` fires with either parent, as does the reversed `-w hidden -nop -File` and `-enc` plus `-File y.ps1`. No alert for `-File C:\x.ps1` alone, `-NoProfile -File` alone, `-WindowStyle Hidden -File` alone, `notepad.exe -enc`, or `-Command Get-Date` (stock 92027, level 4, when the parent is `powershell.exe`). **Trade-off:** when 100012 fires it replaces the stock alert (for example 92057 at level 12) instead of adding to it. **`win.eventdata.commandLine` is confirmed:** the manager's decoder produces exactly that field name, and it appears 52 times in Wazuh's own `0800-sysmon_id_1.xml`. **`-NoProfile` gap confirmed by regex analysis and fixed:** the committed pattern `-nop\b` cannot match the full word `-NoProfile`; with `-nop(rofile)?\b`, `-NoProfile -WindowStyle Hidden -c Get-Date` fires. |
| DET-04 | **Yes** (rule 100017, level 7) | 2026-12-05 | Security 4720 for `svc_update`. Wazuh's own 60109 (level 8) did not pre-empt it. |
| DET-05 | **Yes** (rule 100018, level 12) | 2026-12-05 | Security 4732 added to `Administrators` and to `Remote Desktop Users` both alert, as documented (rule alerts on any local group). |
| DET-06 | **Yes** (rule 100016, level 9; building block 100013, level 3) | 2026-12-05 | **Before the fixes: Partial.** 100016 fired at 2 matching events, not 3 (`if_matched_group` ignores `frequency` in 4.14.11 and fired on every 2nd event), and `net user` / `net localgroup` never counted because stock 92031 (92033 under a `powershell.exe` parent) claimed them before the old building block 100014 was evaluated. **After the fixes:** one building block, 100013 (child of 61603 and every stock rule 92000–92081, so `net` commands count), and 100016 on `if_matched_sid` 100013 with `frequency="3"`, `timeframe="30"` and `different_field` on the command line. Observed: 2 distinct commands, no alert; `whoami`, `net user`, `systeminfo` fires on the 3rd; `net user`, `net localgroup administrators`, `systeminfo` (no `whoami`) fires on the 3rd; the INC-02 sequence fires on the 3rd (`net localgroup administrators`) and not again on the 4th or 5th; `whoami` three times, no alert; six commands fire on the 3rd and the 6th; the same three commands 16 s apart (32 s) did not fire. **Limitation:** the command line of the third event has to differ from the earlier ones, so it is not a plain count of three distinct commands: `whoami`, `whoami`, `systeminfo` fires but `whoami`, `systeminfo`, `whoami` does not. IDs 100014 and 100015 are retired. |
| DET-07 | **Yes** (rule 100019, level 10) | 2026-12-05 | `HKU\<SID>\SOFTWARE\…\CurrentVersion\Run\UpdateCheck` (what Sysmon logs for the INC-05 `HKCU` command) and `HKLM\…\RunOnce\Evil` both fire. No alert for an unrelated key; the bare `…\Run` key itself only raised stock 92302 (level 6). **`win.eventdata.targetObject` is confirmed** by the same decoder output and Wazuh's own `0860-sysmon_id_13.xml`. |

## Incident outcomes

"VM run" is the lab owner's report that the scenario produced the same alerts on their VM lab. The
"Alerts observed" column is from the engine run: a real Wazuh 4.14.11 manager fed events scripted
from the scenario steps. Classification and severity are the result of triaging those alerts with
the discriminators in [INVESTIGATION_PLAYBOOK.md](INVESTIGATION_PLAYBOOK.md) and the severities in
[DETECTIONS.md](DETECTIONS.md). The events were scripted to match each scenario, so the
classification reflects the scenario design as much as an independent verdict. Every report names
the raw alerts it is built from under `evidence/engine_replay/`.

| ID | VM run (owner-reported) | Alerts observed (engine run) | Classification | Severity | Report |
|---|---|---|---|---|---|
| INC-01 | Same alerts reported. Engine run sent: 9 failed SSH logins 3 s apart, then a success | As committed: stock 5760 ×7, 5763 (L10), 40112 (L12) only — **no BlueWatch rule**. After the fixes: 100010 (L8) on failure 5, 5763 (L10) on failure 9, 100011 (L12) on the success | True Positive | High | [INC-01](reports/INC-01.md) |
| INC-02 | Same alerts reported. Engine run sent: the scenario's PowerShell and recon commands, parent `powershell.exe` | As committed: stock **92057 (L12)** for the encoded command — **100012 did not fire** — and 100016 on the 4th recon command. After the fixes: **100012 (L10)** on the encoded command; 100013 (L3) for `whoami` and `net user`; **100016 (L9) on the 3rd recon command, `net localgroup administrators`**; 100013 (L3) for `systeminfo` and `ipconfig /all` | True Positive | High | [INC-02](reports/INC-02.md) |
| INC-03 | Same alerts reported. Engine run sent: Security 4720 | 100017 (L7) | True Positive | Medium | [INC-03](reports/INC-03.md) |
| INC-04 | Same alerts reported. Engine run sent: Security 4732 → Administrators | 100018 (L12) | True Positive | Critical | [INC-04](reports/INC-04.md) |
| INC-05 | Same alerts reported. Engine run sent: Sysmon 13 on the HKCU Run key | 100019 (L10) | True Positive | High | [INC-05](reports/INC-05.md) |
| FP-01 | Same alerts reported. Engine run sent: Security 4625 ×2 then 4624 | Only Wazuh stock rules: 60122 ×2 (L5), 60118 (L3). No BlueWatch rule — DET-01/02 are SSH-only, so the Windows lock-screen pattern does not hit them | False Positive (benign) | Low | [FP-01](reports/FP-01.md) |

Evidence: the raw alerts for each scenario are in `evidence/engine_replay/<ID>_alerts.json`, with
the console output in `evidence/engine_replay/scenario_run_transcript.txt`, the post-fix regression
in `evidence/engine_replay/regression_after_fixes.txt` and the before-fix DET-03 parent-process test
in `evidence/engine_replay/det03_parent_process_ab.txt`. The earlier exploratory run is in
`evidence/engine_replay/replay_transcript.txt`. The per-incident folders `evidence/<incident>/` hold
the text and data items taken from this run. Screenshots are not part of the checklist.

## Aggregate statistics

Output of `python3 scripts/report_generator.py --stats reports/data/ --out reports/SUMMARY.md`.
These count the six reports above, which are built from alerts observed in the engine run, not from
VM exports:

```
stats for 6 incident(s) written to reports/SUMMARY.md
```

```
# BlueWatch — incident summary statistics

**Total incidents documented:** 6

## By severity
- Critical: 1
- High: 3
- Low: 1
- Medium: 1

## By classification
- False Positive: 1
- True Positive: 5

## By detection rule
- 100010: 1
- 100011: 1
- 100012: 1
- 100016: 1
- 100017: 1
- 100018: 1
- 100019: 1
- 60118: 1
- 60122: 1
```

## Python helper script tests

```
28 passed in 0.14s
```

Python 3.13.18, pytest 9.1.1, PyYAML 6.0.3. Confirms helper-script logic against the bundled
test fixtures only.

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
| 5 | DET-06 fired at 2 matching events instead of 3 (`frequency="3"` with `if_matched_group`), and `net user` / `net localgroup` never reached building block 100014 because stock 92031 (92033 when the parent is `powershell.exe`) claimed them | Threshold looser than documented; `net` commands invisible to DET-06 | **Fixed and verified:** `if_matched_group` ignores `frequency` in 4.14.11, so 100016 now uses `if_matched_sid` (`frequency="3"`, `timeframe="30"`, `different_field` on the command line). `if_matched_sid` takes a single ID (a list makes Wazuh drop the rule), so the old building blocks were merged into one rule, 100013, which is a child of 61603 and every stock rule 92000–92081; 100014 and 100015 are retired. Cases S1–S9 in `regression_after_fixes.txt`. Remaining limitation: see the DET-06 row |
| 6 | DET-01 doc says to expect `data.srcuser`; real alerts use `data.dstuser` | Misleading triage guidance | **Fixed in docs** |
| 7 | `-File C:\x.ps1` command lines did not match DET-03 even with `-nop -w hidden` | A blind spot, not a test artifact | **Fixed and verified:** stock rule 92028 (level 0, any `powershell.exe` command line containing `.ps1`) claimed the event silently, so 100012 was never evaluated. Same `if_sid` list as defect 9. `-nop -w hidden -File C:\x.ps1` now fires; `-File C:\x.ps1` alone does not |
| 8 | README/DETECTIONS flagged `commandLine` and `targetObject` as inferred, unconfirmed field names | Uncertainty about DET-03/06/07 | **Closed:** both confirmed (see DET-03 and DET-07 rows) |
| 9 | DET-03 (100012) is a sibling of stock rule 92057 under the Sysmon process-creation rules; when the parent image is `powershell.exe` and the command uses `-EncodedCommand`, 92057 (level 12) matches first | 100012 never fired for INC-02's launch context (command typed in a PowerShell window); the stock rule alerted instead. The INC-02 README's "step 1 alone should trigger DET-03" did not hold there | **Fixed and verified:** `<if_sid>` lists 61603 and 92000–92081 so 100012 is evaluated under whichever stock rule matched (`if_sid` and `if_group` cannot be combined — only the first is used). Fires with parent `powershell.exe`, `cmd.exe` and `explorer.exe`. Trade-off: 100012 (level 10) replaces the stock alert instead of adding to it |

Things to know, learned the hard way during the run:

- Do not add `ignore="60"` to DET-01 to suppress repeats. It is global to the rule: a brute force
  from a second source within 60 s of the first was silently dropped in testing.
- Rule 100010 keeps the `authentication_failures` group on purpose; Wazuh's stock rule 40112 keys on it.
- `100012` and `100013` depend on a hard-coded list of stock rule IDs. After a Wazuh upgrade, regenerate it with `grep -o 'rule id="[0-9]*"' /var/ossec/ruleset/rules/0800-sysmon_id_1.xml` and compare it with the `<if_sid>` lines (82 IDs, 92000–92081, on 4.14.11).

## Still to do

The VM run is reported but not evidenced. To close that gap, add the alert exports from it (text, no
screenshots) to `evidence/<incident>/`, replacing the engine-run files, regenerate `reports/data/` and
the reports from them, and note any difference in timing or fields. No defect from the engine run is
left open.
