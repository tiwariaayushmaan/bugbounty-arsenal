# Finding record template

One copy of this per candidate finding, filled in during/after the tester
and validator playbooks, stored as `reports/<program-slug>/<finding-slug>.md`.
This is a **structured evidence record**, not a polished submission — you
write the final report text to the platform yourself, in your own words,
from this record and your own re-verification of the PoC.

Do not mark a finding as validated until the steps in
`playbooks/validator.md` have actually been run and passed.

---

## Finding: \<short title\>

**Program:** \<program name\>
**Target:** \<host/endpoint\>
**Vulnerability class:** \<e.g. IDOR, XSS, SSRF, CORS misconfiguration\>
**Status:** `candidate` | `validated` | `rejected_false_positive` | `rejected_duplicate_suspected`
**Discovered:** \<date\>
**Technique tags used:** \<list, must all be in the program's `allowed_technique_tags`\>

### Summary (one paragraph, factual)

What the issue is and why it matters, in plain language. No severity
adjectives you haven't justified below.

### Affected asset / parameter

- URL / endpoint:
- Parameter(s) / header(s) involved:
- Authentication context required (unauthenticated / low-priv user / specific role):

### Steps to reproduce

Numbered, concrete, minimal — exactly what a triager needs to reproduce it
with nothing assumed. Reference evidence files by path, don't paste huge
raw dumps inline.

1.
2.
3.

### Evidence

- Request/response pair(s): `evidence/<program>/<finding-slug>/req_XX.http`
- Screenshot(s) (if applicable): `evidence/<program>/<finding-slug>/...`
- Any supporting log/output: `evidence/<program>/<finding-slug>/...`

### Impact

What an attacker can actually do with this, concretely — not the
theoretical worst case unless you can back it up. State what you verified
versus what you believe is likely but haven't fully confirmed.

### Suggested severity

\<your assessment, with reasoning\> — this is a starting point for the
triager, not a demand.

### Suggested remediation

Short, specific.

### Methodology note (required, factual, keep short)

A brief, honest note on how this was found — e.g. "Identified via automated
recon and parameter classification, manually tested and reproduced before
reporting." This is not a liability, it is a normal and expected part of
modern bug bounty methodology. Do not write a methodology note implying a
fully manual process if tooling was used anywhere in the chain.

### Duplicate risk check

- Searched program's known-issues / hall of fame if public: yes/no, result
- Any reason to suspect this is already known:

---

## Before this goes to the platform

- [ ] Validator playbook completed (`playbooks/validator.md`) and finding
      marked `validated`.
- [ ] You personally re-ran the PoC yourself, outside of any tool/script,
      and confirmed it still works.
- [ ] Severity and impact statements are things you can personally stand
      behind if a triager asks follow-up questions.
- [ ] Methodology note is accurate.
- [ ] You, not any automation, submit the final report to the platform.
