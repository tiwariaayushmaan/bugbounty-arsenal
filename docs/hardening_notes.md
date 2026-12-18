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
- ~~IP/CIDR scope matching is a placeholder~~ **Fixed in the round 2
  hardening pass below** - real CIDR containment via `ipaddress`.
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

---

## Round 2: building real offensive capability (`engines/`)

Prompted by an explicit expert-perspective review scoring this project
4/10 on "offensive capability of its own" - fair, since up to this point
"testing" meant a human calling `client.request()` one line at a time.
This round built `engines/` - a decision-making layer for specific,
well-understood vulnerability classes - and found five more real bugs
along the way, each confirmed empirically and now regression-tested, not
just asserted.

### 1. `interactsh-client` 1.2.2 silently failed to decrypt real interactions

Building `engines/oob.py`, the first real end-to-end test against
ProjectDiscovery's public infrastructure logged
`[ERR] Could not unmarshal interaction data` for both a real DNS and a
real HTTP interaction that the server had genuinely received - the client
just couldn't decrypt them. Root cause: the version installed by
reconftw's installer (1.2.2) was outdated. Upgrading to 1.4.1 fixed it
immediately, confirmed by re-triggering the same interactions and seeing
them decrypt and display correctly. Lesson generalized into the module's
own docstring: "if this engine ever silently stops seeing interactions, a
stale client version is the first thing to check."

### 2. OOB interactions could be silently lost forever (real logic bug)

`OOBSession.wait_for_interaction(host)` read new interaction data and
discarded anything not matching the host it was currently waiting for.
If host B's interaction arrived while something else was waiting on host
A, it was gone - a later `wait_for_interaction(host_B)` call would never
see it, because the bytes had already been read from the underlying
stream. Found via a real test failure (`test_second_payload_from_same_pool_is_independent`),
not predicted in advance. Fixed by accumulating every interaction ever
seen in a claimable buffer rather than treating a read as a one-shot,
use-it-or-lose-it event. Verified two ways: the original test (real
network timing) now passes reliably, and a new deterministic test
(`test_interaction_is_not_lost_if_seen_during_a_different_hosts_wait`)
reproduces the exact scenario without depending on real network race
timing at all.

### 3. `wait_for_interaction` matched the wrong protocol

An HTTP fetch triggers a DNS lookup first. Without a protocol filter,
waiting for "the interaction for this host" returned the DNS lookup
instead of the HTTP request that followed moments later - technically
correct (it *is* an interaction for that host) but not what an SSRF/XSS
test actually wants to confirm. Added an optional `protocol` filter.

### 4. A non-threaded test server made a real race condition impossible to trigger

Building `engines/race.py`'s first vulnerable-server test fixture using
plain `http.server.HTTPServer` (which handles requests sequentially), the
test failed - because there was no actual concurrency for a race to occur
in. Switched to `ThreadingHTTPServer`. Worth flagging precisely because
it's an easy trap: a test that "looks like" it's testing concurrency can
silently not be, and the failure mode (the engine looks broken) is
indistinguishable from the engine actually being broken unless you notice
the test fixture itself isn't concurrent.

### 5. `sqli_blind.py`'s original API couldn't express a real, common case

Validating `engines/sqli_blind.py` against Juice Shop's actual, live login
SQL injection (confirmed real: an always-true payload logs in as admin,
status 200; an always-false payload returns 401) exposed a design gap -
the engine only supported injecting a payload into a URL query parameter,
but Juice Shop's login SQLi lives in a POST JSON body field. Fixed by
switching to the same `build_request(payload) -> (method, url, headers,
body)` pattern already used in `engines/ssrf.py`, which handles both
shapes. The real Juice Shop login bypass is now correctly detected by the
actual engine function, not just by a synthetic test.

### Other fixes in this round, lower-severity

- **Real CIDR matching.** `ip_range` scope assets now use `ipaddress`
  containment instead of exact string comparison (a known placeholder
  flagged in round 1). Tested at CIDR boundaries and for IPv4/IPv6
  mismatch.
- **Scope-checked redirects, Burp proxy passthrough, adaptive WAF/429
  backoff** added to `testing/http_client.py`, alongside
  `request_burst()` for race-condition testing (synchronized concurrent
  requests, explicitly gated behind a new `RACE_CONDITION_TESTING` tag and
  a bounded `max_count` so it stays a deliberate testing technique, not a
  flood primitive).
- **A scope-check ordering bug in `xss_confirm.py`:** an earlier version
  checked whether Playwright was importable *before* checking scope, so a
  missing/misconfigured Playwright install silently skipped scope
  enforcement entirely instead of still blocking an out-of-scope request.
  Found via a real environment issue during testing (this machine has two
  `python3` interpreters - Homebrew's and the system one - and Playwright
  was only installed for one of them, so which `python3` ran first on
  PATH silently changed test behavior). Fixed the ordering so scope is
  always checked first, and added a deterministic regression test that
  doesn't depend on reproducing that exact environment quirk.
- **Unclosed `HTTPError` objects** in `testing/http_client.py` (a small
  resource leak, surfaced as a `ResourceWarning` once warnings were run
  as errors) - `HTTPError` is itself a file-like object and needs closing
  like any response.

### What each engine was validated against, honestly

| Engine | Synthetic vulnerable/secure pair | Real Juice Shop result |
|---|---|---|
| `idor.py` | yes | **Confirmed a real IDOR** - one user's token reads another user's `/rest/basket/<id>` |
| `race.py` | yes (real concurrency via `ThreadingHTTPServer`) | Not re-tested live - this Juice Shop version has no named race-condition challenge; synthetic validation follows the same methodology PortSwigger's own labs use (isolated, repeatable vulnerable-vs-secure comparison) |
| `jwt_auth.py` | yes | Correctly reports safe/inconclusive against Juice Shop's real RS256 tokens - good calibration evidence, not just "doesn't crash" |
| `ssrf.py` | yes (incl. a real OOB confirmation against live interactsh) | Correctly reported **inconclusive**, not a false positive, when Juice Shop's own anti-SSRF detection blocked the request before any fetch happened |
| `sqli_blind.py` | yes (real sqlite3 injection vs. parameterized query) | **Confirmed the real, live login SQL injection bypass** |
| `xss_confirm.py` | yes | **Confirmed real JS execution** on Juice Shop's actual client-side search (a case plain `urllib` cannot evaluate at all, since it never runs JS) - note: this did not flip Juice Shop's own challenge-tracker to "solved", since the engine deliberately uses a marker-based payload instead of the exact canonical `alert()` payload their detection hooks; the underlying vulnerability and real execution are still genuinely confirmed |

### What's still not done (carried forward, still true)

Everything listed at the end of round 1 is still accurate: triage is
manual, duplicate detection is a checklist, `MODE_TAGS` needs re-checking
after reconftw upgrades, this has only ever been tested against one
(now better-covered, but still singular) target, and there is no
autonomous candidate-to-tester handoff - a human or Copilot-on-explicit-
instruction still decides what to test and when. Building `engines/`
makes each individual test smarter; it does not make the overall pipeline
autonomous.

