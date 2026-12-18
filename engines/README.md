# Engines

The decision-making layer this project was missing before: code that
forms a hypothesis, sends real requests through the gateway-checked
`testing/http_client.py`, and judges the result — rather than a human (or
Copilot, on explicit instruction) manually calling `client.request()` for
every single test. See `docs/hardening_notes.md` for the context: this
directory exists specifically to address "essentially no offensive
capability of its own" from an earlier expert review of the pipeline.

Every engine here follows the same shape:

1. **A verdict, not a claim.** Every function returns `"likely_vulnerable"`
   / `"likely_safe"` / `"inconclusive"` (never a bare `True`/`False`), with
   `reasons` explaining why. This is triage, same as a nuclei hit — it
   still goes through `playbooks/validator.md` and your own manual
   re-verification before anything is reported anywhere.
2. **Validated against both a vulnerable AND a secure synthetic target**,
   not just "does it flag the bad case" — false positives are checked as
   deliberately as true positives. Most engines were also run against the
   real, live Juice Shop instance; see each module's docstring and
   `docs/hardening_notes.md` for what was actually confirmed there versus
   what's only synthetic-tested.
3. **The caller controls where the payload goes.** `idor.py`/`race.py`
   take a ready-made URL; `ssrf.py`/`sqli_blind.py` take a
   `build_request(payload) -> (method, url, headers, body)` callable, so
   the same engine works whether the injectable parameter is a URL query
   string, a JSON POST body field, or a header — found to matter in
   practice, not just in theory (see `docs/hardening_notes.md`).
4. **Every request still goes through the gateway.** No engine bypasses
   `PolicyGateway.check()`/rate limiting/evidence logging - they're built
   on top of `testing/http_client.py`, not around it.

## Modules

- **`diffing.py`** — baseline capture + response diffing (status/length/
  timing/error-signature/payload-reflection). The shared judgment layer
  every other engine builds on.
- **`oob.py`** — wraps reconftw's `interactsh-client` for real out-of-band
  interaction detection (blind SSRF/XXE/RCE). Requires both
  `OUT_OF_BAND_TESTING` and `THIRD_PARTY_SERVICE_TESTING` in scope, since
  interaction data transits ProjectDiscovery's public servers.
- **`idor.py`** — horizontal IDOR, unauthenticated access, ID enumeration.
- **`race.py`** — concurrent-burst testing for single-use/transactional
  endpoints (coupon redemption, balance withdrawal, etc.), via
  `testing/http_client.py`'s `request_burst()`. Requires
  `RACE_CONDITION_TESTING`, gated separately from `RATE_LIMIT_TESTING`.
- **`jwt_auth.py`** — alg:none bypass, weak HMAC secret brute force,
  expiry enforcement. Pure-stdlib crypto (hmac/hashlib), no PyJWT needed.
- **`ssrf.py`** — cloud-metadata-fetch detection (non-blind) and
  OOB-confirmed blind SSRF (via `oob.py`).
- **`sqli_blind.py`** — boolean-based and time-based differential
  detection, DB-dialect-agnostic (caller supplies the actual payload
  syntax for whichever database is in play).
- **`xss_confirm.py`** — the one engine needing a real dependency
  (Playwright + Chromium, see `requirements.txt`): loads a URL in headless
  Chromium and checks whether a payload actually executed as JavaScript,
  rather than just appearing in the HTML source. Also the only way this
  project can evaluate JS-heavy SPAs at all, since `testing/http_client.py`
  never executes any JS.

## Setup

Everything except `xss_confirm.py` needs nothing beyond what's already
installed for the rest of the pipeline. For `xss_confirm.py`:

```bash
pip3 install -r requirements.txt
python3 -m playwright install chromium
```

`oob.py` needs reconftw's `interactsh-client` (already installed as part
of the recon toolchain - see `recon/README.md`) and outbound network
access to the public interactsh servers.

## What these engines are not

Not an autonomous agent that decides what to test on its own — something
(a human, or Copilot driving a playbook on explicit instruction) still
picks the target, the parameter, and which engine to run, exactly as
planned from the start of this project (see "Assist, not replace, a human
bug bounty researcher" in `docs/architecture.md`, and "Automate up to a
verified proof of concept, then stop" in `docs/hardening_notes.md`). These
engines make the actual testing step smarter and more mechanical for
specific, well-understood bug classes; they don't replace human judgment
about where to look.
