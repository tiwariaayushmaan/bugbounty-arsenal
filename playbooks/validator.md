# Playbook: Validation (before anything is treated as a real finding)

**Goal:** independently re-check a candidate finding from the tester phase
before it's written up — this is the main defense against false positives
and against wasting your time (or a triager's) on something that doesn't
actually hold up.

**Principle:** validation works from the *logged evidence*, re-executed
independently — not from trusting the tester phase's own conclusion.
If the finding can't be reproduced from what's in
`evidence/<program>/<finding-slug>/`, it isn't validated yet.

## Steps

1. **Re-read the hypothesis and evidence cold**, as if seeing it for the
   first time. Does the logged request/response actually demonstrate what
   the tester phase claimed, or is there a more boring explanation
   (caching, a dev/staging quirk, a session artifact, rate-limit
   response, etc.)?
2. **Reproduce it again, independently**, sending a fresh request (through
   the gateway, same as the tester phase) rather than re-reading the old
   one. If it doesn't reproduce, mark `rejected_false_positive` and record
   why — don't discard this, it's useful signal for improving triage later.
3. **Check impact honestly.** What was actually demonstrated versus what's
   merely plausible? Don't let the write-up claim more than the evidence
   supports (e.g. "could lead to full account takeover" when what was
   actually shown is a single low-impact information disclosure).
4. **Duplicate-risk check.** Search the program's public disclosure list /
   hall of fame / changelog if available. Note anything that makes this
   look like a well-known or previously-reported issue class on this
   target. This doesn't guarantee it isn't a duplicate, but it's a cheap
   check worth doing before you spend effort writing it up.
5. **Severity sanity check** against the program's own stated severity
   table/examples if published, not just a generic CVSS guess.
6. **If everything holds up**, mark the finding `validated` in its
   `reports/<program>/<finding-slug>.md` record and move to writing the
   report skeleton (`reports/TEMPLATE.md`).

## The one non-negotiable step after this

Even after this playbook passes, **you personally re-run the PoC yourself
before submitting** (see the checklist at the bottom of
`reports/TEMPLATE.md`). This playbook is a second automated/guided check,
not a replacement for your own final confirmation — that's the actual
human-in-the-loop gate this whole project is built around.
