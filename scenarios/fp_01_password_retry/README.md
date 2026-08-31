# FP-01 — Legitimate Password Retry, Misclassified as Brute Force

**Run from:** win-endpoint's own lock screen. **Detections exercised:** the DET-01/DET-02-shaped
pattern, but on Windows logon events (4625/4624) rather than SSH — see the note below.

## Why this scenario exists
Not every alert should be malicious — see
[INVESTIGATION_PLAYBOOK.md](../../INVESTIGATION_PLAYBOOK.md) for the full false-positive discussion.
This scenario deliberately produces the same "failures then success" *shape* as INC-01 so the
comparison — not just the individual scenario — is the lesson.

## Run it

At win-endpoint's lock screen, as the lab's own known primary user:
1. Type the wrong password, twice, deliberately.
2. Type the correct password on the third attempt and log in normally.
3. Continue a normal, unremarkable session afterward (open a file, browse a folder — anything
   ordinary) so the "no other suspicious co-occurring activity" contrast is real, not asserted.

## What to capture
See [evidence/fp_01/README.md](../../evidence/fp_01/README.md). At minimum: the Windows Security
Event Viewer entries for the two 4625s and the 4624, and a note of the logon type (should be `2` —
interactive/console) to contrast against INC-01's remote/network logon type.

## Investigation & disposition
This is the one scenario where the "evidence" step includes writing the **investigation itself** —
walk through DET-01/DET-02's investigation steps against this data, and confirm you reach **False
Positive**, not because the pattern looks different, but because the *context* (source, account
history, velocity) does. That reasoning, written down, is the actual deliverable — see the
`.pair` comparison in [INVESTIGATION_PLAYBOOK.md](../../INVESTIGATION_PLAYBOOK.md).

## Cleanup
None needed — nothing was changed, only a normal login occurred.
