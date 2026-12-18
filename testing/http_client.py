"""
Minimal HTTP client for the tester playbook (playbooks/tester.md).

Every call goes through PolicyGateway.check() and wait_for_rate_limit()
first, and writes the exact request and response to a numbered .http file
in the finding's evidence directory - before any judgment is made about
whether the result is interesting. This is deliberately stdlib-only
(urllib), matching the rest of gateway/, so this evidence trail has no
extra dependency to go wrong or drift from what's actually installed.

Each client instance keeps its own cookie jar and follows redirects, so a
login request followed by further requests on the same instance carries
the session automatically - needed for auth-gated bug classes like IDOR
and broken access control. Redirects to a host outside the active scope
are never followed (confirmed empirically: the target is simply never
contacted - see tests/test_http_client.py's redirect tests) - this closes
a real gap found while hardening this client: urllib follows redirects by
default with no scope check at all, so an in-scope host redirecting
anywhere (a compromised page, an ad network, an SSO provider, etc.) would
otherwise be silently followed.

Optionally routes all traffic through a Burp/Caido-style proxy
(`proxy_url`) so a human can watch and replay every automated request in
their normal interception tool, and detects WAF/rate-limit block patterns
(429s, common WAF block-page signatures) to self-throttle with exponential
backoff instead of continuing to hammer a target that has started blocking.
"""
from __future__ import annotations

import concurrent.futures
import http.client
import http.cookiejar
import json
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from gateway.policy_gateway import PolicyGateway

DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_BACKOFF_SECONDS = 60

# Lowercase substrings commonly present in WAF/bot-protection block pages.
# Deliberately conservative (false negatives are fine - it's a heuristic
# that triggers extra caution, not a security boundary): a program's WAF
# vendor isn't always identifiable, and that's fine, 429 alone is enough
# signal to back off.
_WAF_SIGNATURES = (
    "access denied",
    "attention required",  # Cloudflare interstitial
    "blocked by",
    "request blocked",
    "the requested url was rejected",  # common mod_security wording
    "incapsula",
    "sucuri website firewall",
    "akamai",
)


@dataclass
class HttpResult:
    status: int
    headers: dict
    body: bytes
    evidence_path: Path
    elapsed_ms: float
    truncated: bool = False
    body_capped: bool = False
    redirect_blocked_to: str | None = None
    waf_block_suspected: bool = False
    consecutive_blocks: int = 0


class _ScopeCheckedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Blocks following a redirect to a host outside the active scope.

    When a redirect target is out of scope, this returns None from
    redirect_request(), which is urllib's own mechanism for declining to
    follow a redirect - confirmed empirically to never contact the target
    host, surfacing the original 3xx response as an HTTPError instead
    (caught and handled the same as any other non-2xx response).
    """

    def __init__(self, gateway: PolicyGateway):
        super().__init__()
        self.gateway = gateway
        self.last_blocked_url: str | None = None

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = urlparse(newurl).hostname
        if host and not self.gateway.is_host_in_scope(host):
            self.last_blocked_url = newurl
            self.gateway.audit.log(
                event="redirect_blocked",
                from_url=req.full_url,
                to_url=newurl,
                status=code,
            )
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class TesterHttpClient:
    """Logs every request/response pair as evidence/<slug>/req_NN.http.

    One instance = one session: cookies set by the target are automatically
    carried on later requests made with the same instance (e.g. log in once,
    then make further requests as that user).
    """

    def __init__(
        self,
        gateway: PolicyGateway,
        finding_slug: str,
        evidence_root: Path | str,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        proxy_url: str | None = None,
    ):
        self.gw = gateway
        self.finding_dir = Path(evidence_root) / finding_slug
        self.finding_dir.mkdir(parents=True, exist_ok=True)
        self._next_n = self._resume_counter()
        self.max_body_bytes = max_body_bytes
        self.proxy_url = proxy_url
        self._consecutive_blocks = 0

        self.cookie_jar = http.cookiejar.CookieJar()
        self._redirect_handler = _ScopeCheckedRedirectHandler(gateway)
        handlers = [
            self._redirect_handler,
            urllib.request.HTTPCookieProcessor(self.cookie_jar),
        ]
        if proxy_url:
            # Lets every request be watched/replayed in Burp/Caido. If the
            # proxy does HTTPS interception (e.g. Burp), its CA certificate
            # needs to be trusted system-wide the normal way - this client
            # doesn't do anything special for TLS beyond routing through
            # the proxy.
            handlers.insert(0, urllib.request.ProxyHandler(
                {"http": proxy_url, "https": proxy_url}
            ))
        self._opener = urllib.request.build_opener(*handlers)

    def _resume_counter(self) -> int:
        existing = sorted(self.finding_dir.glob("req_*.http"))
        if not existing:
            return 1
        nums = [int(re.search(r"req_(\d+)\.http$", p.name).group(1)) for p in existing]
        return max(nums) + 1

    @staticmethod
    def _looks_like_block(status: int, body: bytes) -> bool:
        if status == 429:
            return True
        if status == 403:
            snippet = body[:4096].decode(errors="replace").lower()
            return any(sig in snippet for sig in _WAF_SIGNATURES)
        return False


    def request(
        self,
        method: str,
        url: str,
        technique_tags: set,
        headers: dict | None = None,
        body: bytes | str | None = None,
        note: str = "",
        timeout: float = 15,
    ) -> HttpResult:
        host = urlparse(url).hostname
        if not host:
            raise ValueError(f"Could not parse host from URL: {url!r}")

        # Self-throttle if recent responses looked like WAF/rate-limit
        # blocks, instead of continuing to hammer a target that's already
        # pushing back - this runs BEFORE the gateway's own fixed-rate
        # limiter, which enforces the scope's baseline pace regardless of
        # blocking; this adds an adaptive layer on top of it.
        if self._consecutive_blocks > 0:
            backoff = min(2 ** self._consecutive_blocks, MAX_BACKOFF_SECONDS)
            self.gw.audit.log(
                event="adaptive_backoff",
                consecutive_blocks=self._consecutive_blocks,
                sleeping_seconds=backoff,
            )
            time.sleep(backoff)

        # Gateway check happens before any network I/O, on every call - no
        # path through this client can skip it.
        self.gw.check(host, technique_tags)
        self.gw.wait_for_rate_limit()

        headers = dict(headers or {})
        if isinstance(body, str):
            body = body.encode()

        req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())

        self._redirect_handler.last_blocked_url = None
        start = time.monotonic()
        truncated = False
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                status = resp.status
                resp_headers = dict(resp.headers.items())
                resp_body, truncated, capped = self._read_tolerant(resp, self.max_body_bytes)
        except urllib.error.HTTPError as e:
            with e:  # HTTPError is itself a file-like object and must be closed
                status = e.code
                resp_headers = dict(e.headers.items()) if e.headers else {}
                resp_body, truncated, capped = self._read_tolerant(e, self.max_body_bytes)
        elapsed_ms = (time.monotonic() - start) * 1000
        redirect_blocked_to = self._redirect_handler.last_blocked_url

        waf_block_suspected = self._looks_like_block(status, resp_body)
        if waf_block_suspected:
            self._consecutive_blocks += 1
        else:
            self._consecutive_blocks = 0

        # Read back the actual headers that went on the wire - the cookie
        # processor adds Cookie/Host/User-Agent to `req` only once it's
        # opened, so logging the original `headers` dict alone would
        # silently omit a cookie that was really sent (confirmed: Set-Cookie
        # from an earlier request on this same client shows up here).
        sent_headers = dict(req.header_items())

        n = self._next_n
        self._next_n += 1
        evidence_path = self.finding_dir / f"req_{n:02d}.http"
        self._write_evidence(
            evidence_path, method, url, sent_headers, body, status, resp_headers,
            resp_body, note, truncated, capped, redirect_blocked_to,
            waf_block_suspected,
        )

        self.gw.audit.log(
            event="tester_request",
            finding=self.finding_dir.name,
            method=method.upper(),
            url=url,
            status=status,
            evidence_file=str(evidence_path),
            technique_tags=sorted(technique_tags),
            truncated=truncated,
            body_capped=capped,
            redirect_blocked_to=redirect_blocked_to,
            waf_block_suspected=waf_block_suspected,
            consecutive_blocks=self._consecutive_blocks,
        )

        return HttpResult(
            status, resp_headers, resp_body, evidence_path, elapsed_ms,
            truncated, capped, redirect_blocked_to,
            waf_block_suspected, self._consecutive_blocks,
        )

    def request_burst(
        self,
        method: str,
        url: str,
        count: int,
        technique_tags: set,
        headers: dict | None = None,
        body: bytes | str | None = None,
        note: str = "",
        timeout: float = 15,
        max_count: int = 50,
    ) -> list[HttpResult]:
        """Fire `count` identical requests as close to simultaneously as
        possible - for race-condition testing (engines/race.py), where the
        whole point is landing requests on the server at (nearly) the same
        instant, which normal sequential pacing defeats by construction.

        Unlike request(), which paces every call individually against the
        scope's rate limit, this performs ONE scope/technique check and ONE
        rate-limit wait for the entire burst, then fires all `count`
        requests concurrently, synchronized with a thread barrier so they
        start together rather than trickling out as threads get scheduled.
        A bounded burst is treated as a single authorized action, not a
        sustained-rate bypass - `count` is capped at `max_count` (default
        50) specifically so this stays a deliberate, scoped testing
        technique rather than becoming a flood/DoS primitive.

        Requires 'RACE_CONDITION_TESTING' in technique_tags - checked here
        explicitly (not just left to the gateway) so misuse fails with an
        immediate, clear error rather than a less obvious PolicyViolation
        three layers down.
        """
        if count < 2:
            raise ValueError("request_burst needs count >= 2 to test a race condition")
        if count > max_count:
            raise ValueError(
                f"count={count} exceeds max_count={max_count} - race-condition "
                f"bursts are a bounded, deliberate testing technique, not "
                f"sustained load. Raise max_count explicitly if a specific "
                f"program's scope genuinely calls for a larger burst."
            )
        if "RACE_CONDITION_TESTING" not in technique_tags:
            raise ValueError(
                "request_burst requires 'RACE_CONDITION_TESTING' in "
                "technique_tags - a program must explicitly allow this "
                "distinct technique (separate from RATE_LIMIT_TESTING), "
                "since bursting a transactional endpoint can create real "
                "duplicate side effects (e.g. a coupon redeemed twice)."
            )

        host = urlparse(url).hostname
        if not host:
            raise ValueError(f"Could not parse host from URL: {url!r}")

        self.gw.check(host, technique_tags)
        self.gw.wait_for_rate_limit()  # one wait for the whole burst, not per-request

        headers = dict(headers or {})
        body_bytes = body.encode() if isinstance(body, str) else body

        # Pre-allocate evidence file numbers single-threaded, before any
        # worker thread starts, so concurrent workers never race on the
        # shared counter.
        start_n = self._next_n
        self._next_n += count

        barrier = threading.Barrier(count)
        results: list = [None] * count

        def _worker(i: int) -> None:
            n = start_n + i
            req = urllib.request.Request(
                url, data=body_bytes, headers=dict(headers), method=method.upper()
            )
            barrier.wait()  # release all workers together
            start = time.monotonic()
            try:
                with self._opener.open(req, timeout=timeout) as resp:
                    status = resp.status
                    resp_headers = dict(resp.headers.items())
                    resp_body, truncated, capped = self._read_tolerant(resp, self.max_body_bytes)
            except urllib.error.HTTPError as e:
                with e:
                    status = e.code
                    resp_headers = dict(e.headers.items()) if e.headers else {}
                    resp_body, truncated, capped = self._read_tolerant(e, self.max_body_bytes)
            elapsed_ms = (time.monotonic() - start) * 1000
            waf_block_suspected = self._looks_like_block(status, resp_body)

            sent_headers = dict(req.header_items())
            evidence_path = self.finding_dir / f"req_{n:02d}.http"
            burst_note = f"{note} (race burst request {i + 1}/{count})".strip()
            self._write_evidence(
                evidence_path, method, url, sent_headers, body_bytes, status,
                resp_headers, resp_body, burst_note, truncated, capped, None,
                waf_block_suspected,
            )
            self.gw.audit.log(
                event="tester_request_burst",
                finding=self.finding_dir.name,
                method=method.upper(),
                url=url,
                status=status,
                evidence_file=str(evidence_path),
                technique_tags=sorted(technique_tags),
                burst_index=i,
                burst_size=count,
            )
            results[i] = HttpResult(
                status, resp_headers, resp_body, evidence_path, elapsed_ms,
                truncated, capped, None, waf_block_suspected, 0,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
            futures = [pool.submit(_worker, i) for i in range(count)]
            for f in futures:
                f.result()  # re-raise any worker exception instead of losing it

        return results

    @staticmethod
    def _read_tolerant(resp_or_error, max_bytes: int) -> tuple[bytes, bool, bool]:
        """Read a response body, tolerating a Content-Length that overstates
        the actual body size (seen against Juice Shop's directory-listing
        middleware), and capping how much is read into memory regardless of
        what the server claims or sends.

        A bounded read(n) (used here to enforce the size cap) never raises
        IncompleteRead even when the server understates its own body -
        confirmed empirically: only an unbounded read() does that. So
        truncation is detected by comparing bytes actually received against
        the declared Content-Length header instead of relying on an
        exception that a bounded read won't raise.

        Returns (body_bytes, was_truncated_by_server, was_capped_by_us).
        """
        declared_length = None
        try:
            cl = resp_or_error.headers.get("Content-Length")
            if cl is not None:
                declared_length = int(cl)
        except (AttributeError, ValueError, TypeError):
            declared_length = None

        chunks = []
        total = 0
        capped = False
        try:
            while True:
                # Bound each read by the remaining budget too - a single
                # read(65536) can return up to 65536 bytes regardless of
                # max_bytes, so without this a response could still end up
                # a full chunk over the cap before the loop notices.
                remaining = max_bytes - total
                if remaining <= 0:
                    capped = True
                    break
                chunk = resp_or_error.read(min(65536, remaining + 1))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > max_bytes:
                    capped = True
                    break
            body = b"".join(chunks)
            if capped:
                body = body[:max_bytes]
        except http.client.IncompleteRead as e:
            # Defensive: in practice a bounded read() doesn't raise this,
            # but handle it in case of an unbounded read elsewhere.
            return b"".join(chunks) + e.partial, True, capped

        truncated = (
            declared_length is not None and not capped and len(body) < declared_length
        )
        return body, truncated, capped

    @staticmethod
    def _write_evidence(
        path, method, url, req_headers, req_body, status, resp_headers,
        resp_body, note, truncated=False, capped=False, redirect_blocked_to=None,
        waf_block_suspected=False,
    ):
        lines = []
        if note:
            lines.append(f"# {note}")
        if truncated:
            lines.append(
                "# NOTE: server's Content-Length exceeded the bytes actually "
                "sent; body below is what was received, possibly incomplete."
            )
        if capped:
            lines.append(
                "# NOTE: response body was larger than the configured cap "
                "and was truncated before being read into memory."
            )
        if waf_block_suspected:
            lines.append(
                "# NOTE: this response looks like a WAF/rate-limit block "
                "(429, or a 403 matching a known block-page signature) - "
                "treat any 'finding' derived from this response with extra "
                "suspicion until it reproduces without a block in the way."
            )
        if redirect_blocked_to:
            lines.append(
                f"# NOTE: this response redirected to '{redirect_blocked_to}', "
                f"which is outside the active scope - the redirect was NOT "
                f"followed. The status/headers/body below are from the "
                f"original (redirecting) response, not the redirect target."
            )
        lines.append(f"{method.upper()} {url}")
        for k, v in req_headers.items():
            lines.append(f"{k}: {v}")
        lines.append("")
        if req_body:
            lines.append(
                req_body.decode(errors="replace") if isinstance(req_body, bytes) else str(req_body)
            )
        lines.append("")
        lines.append(f"---- RESPONSE ({status}) ----")
        for k, v in resp_headers.items():
            lines.append(f"{k}: {v}")
        lines.append("")
        body_text = resp_body.decode(errors="replace")
        try:
            parsed = json.loads(body_text)
            body_text = json.dumps(parsed, indent=2)[:8000]
        except (json.JSONDecodeError, ValueError):
            body_text = body_text[:8000]
        lines.append(body_text)
        path.write_text("\n".join(lines))
