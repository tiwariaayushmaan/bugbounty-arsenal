# Architecture

## Goal

Assist, not replace, a human bug bounty researcher. The pipeline automates
recon, candidate triage, guided testing, and evidence capture. A human
(you) always reviews before anything is submitted to a platform. Nothing in
this project submits a report automatically.

## Why no autonomous LLM-API agent (for now)

We are starting with Copilot itself as the reasoning engine (no external
API key), per the project decision. That means the "tester", "validator",
and "triage" roles described below are **playbooks** — structured
instructions in `playbooks/` that guide a Copilot conversation through a
phase — rather than a standalone Python process calling an LLM API in a
loop. The deterministic, safety-critical parts (scope enforcement, rate
limiting, logging) are plain Python with no LLM involved at all, so they
behave the same regardless of which reasoning engine drives the playbooks
later (Copilot now, direct API models later if we upgrade).

## Pipeline stages

```
1. Intake            Paste program page + rules  ->  scope/<program>.scope.json
   (docs/intake_questions.md + human confirmation)

2. Gateway check      Every target/action is checked against the scope file
   (gateway/policy_gateway.py)       before any tool runs. Deny-by-default.

3. Recon              reconftw / manual tools, wrapped so they only ever
   (recon/)            touch gateway-approved hosts. Output -> evidence/.

4. Triage             Cheap classification pass over recon output into a
   (playbooks/triage.md)  ranked candidate list. Human picks which candidates
                          proceed (cost control + quality control).

5. Testing            Guided, iterative hypothesis -> request -> evidence
   (playbooks/tester.md)  loop on one candidate at a time. Every request/
                          response is logged to evidence/<target>/<finding>/.

6. Validation         Independent re-check of the finding before it's
   (playbooks/validator.md) treated as real: reproduce from the logged
                          evidence alone, check for duplicate signals,
                          assess actual impact/severity.

7. Report draft        Structured findings -> a plain evidence skeleton
   (reports/)            (NOT a polished narrative). You write the final
                          report text yourself from this, in your own words,
                          and personally re-verify the PoC before submitting.

8. Human submits        Always a manual step. No automatic submission,
                          ever, on any platform.
```

## Policy on honesty in reports

Tooling and AI assistance are allowed and normal. Claiming a fully manual
process when tooling was used is not. If a program asks whether automation
was used, answer honestly. The report template includes a short, factual
methodology note rather than a fabricated manual narrative.

## Directory layout

- `scope/` — per-program scope files (`<program>.scope.json`) and the schema.
- `gateway/` — enforcement code: scope matching, technique allow/deny,
  rate limiting, audit logging. Pure Python stdlib, no external deps.
- `recon/` — wrappers around recon tools that call through the gateway.
- `testing/` — the scope-gated, evidence-logging HTTP client the tester and
  validator playbooks use for manual request-by-request testing (not a
  scanner — one request at a time, driven by an explicit hypothesis).
  Stdlib-only (urllib), same reasoning as `gateway/`.
- `engines/` — vulnerability-class detection logic (IDOR, race conditions,
  JWT/auth, SSRF, blind SQLi, XSS execution confirmation) built on top of
  `testing/http_client.py`. See `engines/README.md`.
- `playbooks/` — markdown instructions for each reasoning phase.
- `evidence/` — per-target, per-finding raw logs (gitignored by default —
  this is scan data, not source code).
- `reports/` — generated finding skeletons.
- `targets/` — working notes per program/lab.
- `docs/` — this file, intake questions, cost/pacing notes, hardening notes.
