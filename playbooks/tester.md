# Playbook: Guided testing (one candidate at a time)

**Goal:** take one candidate from triage and either confirm a real,
evidenced finding or rule it out — with every request/response logged,
every action checked against the scope gateway first.

**Hard rule:** every single request sent to the target, and every
technique used, goes through `PolicyGateway.check()` first. If Copilot (or
any script it runs) is about to touch a host or use a technique that
hasn't been scope-checked, stop and check it before proceeding. This is
not optional and does not get skipped for "just one quick test."

## Setup (once per target)

```python
from gateway.policy_gateway import PolicyGateway

gw = PolicyGateway(
    scope_path="scope/<program>.scope.json",
    evidence_dir="evidence/<program>/<finding-slug>",
)
```

Every tool invocation or manual request in this phase should call
`gw.check(host, technique_tags)` before running, and `gw.wait_for_rate_limit()`
before sending.

## Loop, for the one candidate being tested

1. **State the hypothesis explicitly** before sending anything: "I expect
   that changing parameter X to Y will [result], because [reasoning]."
   Write this down — it's what the validator step checks against later,
   and it keeps testing deliberate rather than spray-and-pray.
2. **Check scope** (`gw.check(host, {tags...})`) for the exact technique
   about to be used. If it's denied, stop — do not try to route around
   the gateway with a different wrapper or a "just this once" exception.
3. **Send the minimal request needed** to test the hypothesis. Avoid
   broad/automated fuzzing here — this phase is about one targeted test
   per iteration, not a scan.
4. **Log the raw request and response** to
   `evidence/<program>/<finding-slug>/req_NN.http` (both sent and received,
   verbatim) before doing anything else with the result.
5. **Evaluate against the hypothesis**: confirmed, refuted, or
   inconclusive (needs another iteration)?
6. **Cap iterations.** If a candidate hasn't produced a credible signal
   after a reasonable number of attempts (a good default: 8–10 targeted
   iterations), stop and mark it `rejected_no_signal` rather than grinding
   indefinitely — move to the next candidate from triage instead.
7. **On a credible positive signal**, stop active testing on this
   candidate and hand off to `playbooks/validator.md` before doing
   anything else (more exploitation, data access, etc.) with it.

## What "credible signal" means here

A response that actually demonstrates the hypothesized behavior with
concrete evidence (e.g. actually retrieved another user's data, actually
executed injected script, actually reached an internal resource via SSRF)
— not just an unusual status code or a theoretical possibility. If in
doubt, treat it as inconclusive and continue the loop rather than escalate
it prematurely.

## Data handling while testing

Follow the active scope file's `data_handling_rules` exactly. If real
user/production data is unexpectedly encountered (this can happen even in
scope — e.g. an IDOR that returns another real user's data), stop
immediately, capture the minimum evidence needed to prove the issue (not
bulk data), and do not continue exploring that data further.
