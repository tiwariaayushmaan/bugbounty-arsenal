# Hardening pass notes

After the first end-to-end run against the Juice Shop lab (see
`docs/example-run/`), this pass went looking specifically for correctness
and safety gaps before considering the pipeline usable on a real program.
Five real issues were found and fixed, listed here with how each was
confirmed (not just asserted) and what test now guards against it
regressing. A sixth section lists what's *still* not done - this file is
meant to stay honest about that, not just list wins.

## 1. Recon output filter read the wrong file (real bug, silent failure)

`recon/run_recon.py`'s `filter_outputs` looked for `webs/webs.txt` as the
list of live web targets to re-filter through the gateway. reconftw's own
canonical combined list is `webs/webs_all.txt` (`webs.txt` is only
populated during subdomain enumeration and stays empty for a plain
web-mode run against a single host). Because the function silently skips
a missing/nonexistent path, this failed with no error and no warning - the
very first real run against Juice Shop produced no scope-filtered web
target list at all.

Confirmed by inspecting the actual `reconftw-output/` tree from that run
(`webs.txt` absent, `webs_all.txt` present) and cross-checking against
`modules/web.sh`'s own fallback logic (`webs_all.txt`, falling back to
`webs.txt` only if empty). Fixed to match that exact fallback. Regression
test: `tests/test_filter_outputs.py`.

## 2. Redirects were followed with zero scope check (safety-critical)

`urllib.request.urlopen` follows HTTP redirects by default with no scope
check at all. Confirmed empirically with two local servers: a request to
an in-scope host that returned a 302 to a second, unrelated host was
silently followed, and the second host received a real request
(`Out of scope reached: True`). On a real program, an in-scope host
redirecting anywhere - a compromised page, an ad network, an SSO
provider - would have been silently followed and tested, which is exactly
the kind of mistake that risks an account ban.

Fixed with a custom `urllib.request.HTTPRedirectHandler` subclass
(`_ScopeCheckedRedirectHandler` in `testing/http_client.py`) that checks
the redirect target against the gateway before following; if it's out of
scope, the redirect is not followed (confirmed empirically: the target
is never contacted), the original 3xx response is returned instead, and
the block is written to both the audit log and the evidence file. Followed
in-scope redirects are unaffected. Regression tests:
`RedirectSafetyTests` in `tests/test_http_client.py`.

## 3. No cookie/session support (real gap for most valuable bug classes)

The original client had no concept of a session - every request was
independent, so testing anything behind a login (IDOR, broken access
control, most of what a real program actually pays for) wasn't possible
without manually re-threading cookies by hand.

Fixed: each `TesterHttpClient` instance now keeps its own
`http.cookiejar.CookieJar` via `urllib.request.HTTPCookieProcessor`, so a
login request followed by further requests on the same instance carries
the session automatically. Confirmed against a real authenticated flow on
Juice Shop (login, then an authenticated request) as well as synthetic
cookie tests. One subtlety found along the way: the cookie processor adds
the `Cookie` header to the request object only *after* it's sent, so the
evidence writer was changed to log the headers actually read back from the
`Request` object post-send, not the headers dict originally passed in -
otherwise the logged evidence would have silently omitted the cookie that
was really sent. Regression tests: `SessionCookieTests` in
`tests/test_http_client.py`.

## 4. Unbounded response body read (defense in depth)

The client read an entire response body into memory with no limit.
Added a configurable cap (`max_body_bytes`, default 10 MB) enforced during
the read loop, not just checked after the fact - the first version of this
fix capped the *loop*, but a single bounded `read()` call can still return
up to its own chunk size regardless of the cap, so without also bounding
the size of each individual read, memory use could still exceed the cap by
up to one chunk. Fixed by also bounding each read to the remaining budget.
Regression test: `test_response_larger_than_cap_is_truncated_in_memory`.

## 5. MODE_TAGS under-tagged two reconftw modes

Re-checked `recon/planner.py`'s `MODE_TAGS` against `modules/modes.sh`'s
actual per-mode function lists (not just assumed from mode names):

- `subdomains` mode (`-s`) runs `s3scanner` against AWS S3 (skipped only
  when the target is a bare IP) and, if GitHub/GitLab tokens are
  configured, queries their search APIs - both reach third-party
  infrastructure. Added `THIRD_PARTY_SERVICE_TESTING` to its tag set.
- `web` mode (`-w`) was re-checked against the same function list and does
  *not* call any third-party-reaching function - left unchanged.

Regression tests added to `tests/test_recon_planner.py`.

## What this pass did NOT fix - still real gaps before relying on this for a real program

Being direct about this rather than implying the pipeline is "done":

- **Triage is still entirely manual.** There is no automated candidate
  scoring; a human reads recon output and picks what to deep-test. This
  was a deliberate project decision (cost control, signal quality - see
  `docs/cost_and_pacing.md`), not an oversight, but it means nothing here
  is "fully automated" in the sense of a system choosing its own targets.
- **Duplicate detection is a manual checklist item** (see
  `reports/TEMPLATE.md`), not a tool. No integration with any program's
  own disclosure history exists.
- **`MODE_TAGS` is still a manual mapping**, reviewed carefully once
  against one version of reconftw's source. It will drift silently if
  reconftw changes its module behavior; re-check it after any reconftw
  upgrade (see the note already in `recon/README.md`).
- **IP/CIDR scope matching is a placeholder** (`_host_matches_asset` in
  `gateway/policy_gateway.py` treats `ip_range` as an exact string match,
  not real CIDR containment). Fine for the single-IP lab case tested here;
  not sufficient for a program whose scope includes an actual IP range.
- **Only tested against one target: a deliberately vulnerable local lab.**
  Real programs will have different noise levels, WAFs, rate limiting
  behavior, and auth flows than anything exercised here. The architecture
  and safety mechanisms are now evidenced, not just asserted - but the
  breadth of real-world testing behind that evidence is still exactly one
  application.
- **No automated candidate-to-tester handoff.** Each tester/validator
  session in this project so far has been driven interactively, one
  `TesterHttpClient` call at a time, with a human (or Copilot acting on
  explicit instruction) choosing each next step. There's no orchestration
  loop that runs unattended.

Recommendation given all of the above: treat this as hardened
*infrastructure*, not a hardened *end-to-end automated hunter*. It is
substantially safer to point at a real, narrow-scope program than it was
before this pass, provided a human still drives triage and testing
decisions and reviews every finding before submission - which was always
the plan (see "Automate up to a verified proof of concept, then stop" in
the project's original scope discussion).
