# Playbook: Recon triage

**Goal:** turn raw recon output (subdomains, live hosts, collected URLs, JS
findings, etc.) into a small, ranked candidate list — and have the human
pick which candidates actually get the expensive deep-testing treatment.
This is the main cost-control lever in the whole pipeline (see
`docs/cost_and_pacing.md`): don't let every discovered endpoint proceed
automatically.

**Preconditions:** recon has already run against a confirmed, gateway-
approved scope (see `recon/README.md`), and raw output exists under
`evidence/<program>/recon/`.

## What Copilot does when asked to triage

1. Read the raw recon output (subdomain list, httpx live-host output,
   collected URLs, JS analysis findings, nuclei/template hits if present).
2. Deduplicate and classify URLs/endpoints into buckets by likely
   vulnerability class and apparent interestingness, e.g.:
   - Auth/account endpoints (login, password reset, token refresh, OAuth)
   - Object-access endpoints with ID-like parameters (classic IDOR shape)
   - Admin/internal-looking paths
   - File upload / export / import endpoints
   - API schema endpoints (OpenAPI/Swagger/GraphQL)
   - Anything with a secret, key, or token pattern found in JS
   - Generic parameterized endpoints (candidates for XSS/SQLi/SSTI/SSRF)
3. For each bucket, produce a short ranked list (not every URL — the most
   structurally interesting ones) with a one-line reason each.
4. Present the ranked list to the human and stop. Do not proceed to
   testing automatically.

## What the human does

Pick ~6–10 candidates total across buckets (not 6–10 per bucket) based on:
- Your own judgment of what's actually likely to be exploitable.
- Variety (don't spend the whole batch on one vulnerability class).
- What the program's bounty table actually rewards well.

Hand the picked list back to Copilot to start `playbooks/tester.md` on
each one, one at a time.

## Why this step exists instead of auto-proceeding

Three reasons, all from earlier project decisions:
- **Cost:** the tester loop is the expensive part; filtering here instead
  of there is the single biggest lever to control spend.
- **Signal quality:** you already have security background — your
  judgment on "is this worth testing" is likely better than a cheap
  classifier's, and this keeps a human decision at every stage that
  matters.
- **Platform trust:** submitting a high volume of low-signal, broadly-
  scanned findings is exactly the pattern platforms now penalize. Picking
  fewer, better candidates protects your account standing.
