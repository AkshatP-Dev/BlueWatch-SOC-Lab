# Investigation Playbook

## The workflow

```
ALERT → VALIDATE → CONTEXTUALIZE → CLASSIFY → INVESTIGATE →
DETERMINE TRUE/FALSE POSITIVE → CONTAIN/RESPOND → DOCUMENT → CLOSE
```

This exact pipeline runs for all six scenarios (five incidents plus FP-01) — the same steps, in the
same order, regardless of where it ends. A workflow that only gets followed when the analyst already
suspects "this one's real" isn't actually a workflow.

## Alert triage template

One template, instantiated per alert — the blank, reusable version lives at
[docs/alert_triage_template.md](docs/alert_triage_template.md):

```
Alert ID:
Timestamp:
Source:
Host:
User:
Severity:
Detection rule:
Initial hypothesis:
Evidence:
Investigation steps:
Findings:
Classification:
ATT&CK mapping:
Recommended response:
Final disposition:
```

## The false-positive comparison

FP-01 deliberately produces the same alert *shape* as INC-01 — repeated failures then a success —
so the comparison is the actual lesson, not just each scenario in isolation.

| | INC-01 · true positive | FP-01 · false positive |
|---|---|---|
| Source | External (host-only WAN side, remote) | Console (local, physically present) |
| Logon type | 3 (network / SSH) | 2 (interactive) |
| Account | `labuser` — no prior login history | The lab's own daily-driver account |
| Failures | 9 in ~40 seconds | 2 in ~15 seconds |
| Then | 1 success | 1 success |
| Other activity | None on this account, ever, before today | Normal session follows, nothing unusual |
| **Disposition** | **Escalate** | **Close as benign** |

**Why this matters:** alert fatigue is the single biggest quality problem in real SOCs. An analyst
who can't tell these two apart either escalates everything (and gets ignored within a week) or tunes
the rule so aggressively it stops catching INC-01 too. Logon type, source, account history, and
velocity are the four fastest discriminators — no single one is decisive alone.

## Incident timelines

Two incidents get a full reconstructed timeline (see [scripts/timeline.py](scripts/timeline.py) for
the tool that generates these from a curated event CSV):

**INC-01:**
```
10:01:02  Failed password for labuser from host (attempt 1)
10:01:07  Failed password for labuser from host (attempt 2)
   ...
10:01:41  Failed password for labuser from host (attempt 9)
10:01:46  Accepted password for labuser from host
10:01:52  Wazuh alert: DET-02 fires (success after repeated failures)
```

**INC-03 → INC-04:**
```
14:12:03  net user svc_update ... /add executed on win-endpoint
14:12:04  Security EID 4720 logged — account "svc_update" created
14:12:05  Wazuh alert: DET-04 fires
14:14:51  net localgroup administrators svc_update /add executed
14:14:52  Security EID 4732 logged — svc_update added to Administrators
14:14:53  Wazuh alert: DET-05 fires (critical)
```

**How an analyst reconstructs this:** start from the alert timestamp, pull the raw event immediately
before and after it from the same host/user, then walk outward in both directions until the activity
stops looking related. The two-minute gap between 4720 and 4732 above is itself worth noting in a
report — short enough to suggest one operator working through a checklist, not two unrelated events.

## IOC reference

Every IOC in this lab is synthetic and local — no external threat-intel lookups required.

| IOC type | Example | Where it shows up |
|---|---|---|
| IP address | Host-only range, e.g. `192.168.56.0/24` | Source field, every SSH/network log line |
| Username | `labuser`, `svc_update` | INC-01, INC-03/04 |
| Process / command line | The exact `-EncodedCommand`, `net user ... /add`, `reg add ...` strings | INC-02, INC-03, INC-05 |
| File hash (SHA-256) | Hash of a small lab-authored `.ps1` helper used in INC-02 | INC-02 evidence |
