# Bug Bounty Pipeline

A human-in-the-loop bug bounty assistance pipeline: automates recon,
candidate triage, and guided testing — including real vulnerability-class
engines (IDOR, race conditions, JWT/auth, SSRF, blind SQLi, XSS
confirmation via headless browser) — with every action checked against an
explicit scope file, and stops before any report reaches a platform —
you always review, re-verify the PoC, write the final report, and submit.

**Nothing in this project submits anything automatically, ever.**

## Read these first

1. [`docs/architecture.md`](docs/architecture.md) — the full pipeline and why it's shaped this way.
2. [`scope/SCHEMA.md`](scope/SCHEMA.md) — the scope file format the gateway enforces.
3. [`docs/intake_questions.md`](docs/intake_questions.md) — how to turn a program's page into a scope file.
4. [`docs/cost_and_pacing.md`](docs/cost_and_pacing.md) — model choice, cost levers, pacing.
5. [`docs/hardening_notes.md`](docs/hardening_notes.md) — real bugs found and fixed across two hardening passes, and an honest list of what's still not done.
6. [`engines/README.md`](engines/README.md) — the vulnerability-class engines: what each does, how it was validated, what it isn't.
7. [`docs/example-run/`](docs/example-run/) — a worked example: a full recon → triage → test → validate → report run against the local Juice Shop lab, with real evidence files.

## Quickstart (practice lab, no real program involved)

```bash
# 1. Validate the included example scope file (Juice Shop, local lab)
python3 scripts/validate_scope.py scope/example.scope.json

# 2. Run the full test suite (set SKIP_OOB_NETWORK_TEST=1 to skip the
#    tests needing live network access to the public interactsh servers)
python3 -m unittest discover -s tests -v

# 3. Recon (requires reconftw installed and Juice Shop running - see
#    docs/example-run/README.md for the exact commands used)
python3 recon/run_recon.py scope/example.scope.json --mode web --target 127.0.0.1 --execute

# 4. Optional: install the one real dependency (needed only for
#    engines/xss_confirm.py's headless-browser execution proof)
pip3 install -r requirements.txt
python3 -m playwright install chromium
```

Full loop:

```
docs/intake_questions.md  ->  scope/<program>.scope.json  (human confirms)
        -> recon/run_recon.py (reconftw, gateway-checked)
        -> playbooks/triage.md  (human picks candidates)
        -> playbooks/tester.md  (testing/http_client.py + engines/*.py:
           per request, gateway-checked, rate-limited, logged, redirect-safe)
        -> playbooks/validator.md  (independent re-check)
        -> reports/TEMPLATE.md  (you write the final text, re-verify, submit)
```

## Project status

Foundation built and exercised end-to-end against a local practice lab
(OWASP Juice Shop): real recon, real manual testing, real validated
findings, a correctly-rejected false positive, and two hardening passes
that found and fixed real bugs (see `docs/hardening_notes.md`, including
an honest list of what's still not done). The second pass added
`engines/` — vulnerability-class detection logic that confirmed several
real bugs on live Juice Shop: an IDOR, a SQL-injection login bypass, and
actual JavaScript execution for a client-side XSS. **Not yet run against
any real program.**

## Non-negotiables (do not change these without deliberately revisiting the reasoning)

- `PolicyGateway` refuses to construct unless the scope file's
  `confirmed_by_user` is `true` — a human must have read and confirmed it.
- Deny-by-default: an action is only allowed if it's explicitly in
  `allowed_technique_tags` *and* not in `banned_technique_tags`.
- `testing/http_client.py` never follows a redirect to a host outside the
  active scope — confirmed by test, not just asserted.
- Scope is always checked before any tool capability check, not after —
  found to matter in practice when `xss_confirm.py`'s original ordering
  let a missing dependency silently skip scope enforcement (see
  `docs/hardening_notes.md`, round 2, item on `xss_confirm.py`).
- `ip_range` scope assets use real CIDR containment, not string matching.
- Real credentials never go in a scope file or get committed — only
  environment variable *names* (see `.env.example`).
- `evidence/` is gitignored — it's scan data, not source, and may contain
  target-specific detail that shouldn't be pushed by default.
- Reports are honest about tooling/automation use. See the "Policy on
  honesty in reports" section in `docs/architecture.md`.
