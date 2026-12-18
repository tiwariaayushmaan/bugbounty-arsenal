"""
Minimal HTTP client for the tester playbook (playbooks/tester.md).

Every call goes through PolicyGateway.check() and wait_for_rate_limit()
first, and writes the exact request and response to a numbered .http file
in the finding's evidence directory - before any judgment is made about
whether the result is interesting. This is deliberately stdlib-only
(urllib), matching the rest of gateway/, so this evidence trail has no
extra dependency to go wrong or drift from what's actually installed.
"""
from __future__ import annotations

import http.client
import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from gateway.policy_gateway import PolicyGateway


@dataclass
class HttpResult:
    status: int
    headers: dict
    body: bytes
    evidence_path: Path
    elapsed_ms: float
    truncated: bool = False


class TesterHttpClient:
    """Logs every request/response pair as evidence/<slug>/req_NN.http."""

    def __init__(self, gateway: PolicyGateway, finding_slug: str, evidence_root: Path | str):
        self.gw = gateway
        self.finding_dir = Path(evidence_root) / finding_slug
        self.finding_dir.mkdir(parents=True, exist_ok=True)
        self._next_n = self._resume_counter()

    def _resume_counter(self) -> int:
        existing = sorted(self.finding_dir.glob("req_*.http"))
        if not existing:
            return 1
        nums = [int(re.search(r"req_(\d+)\.http$", p.name).group(1)) for p in existing]
        return max(nums) + 1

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

        # Gateway check happens before any network I/O, on every call - no
        # path through this client can skip it.
        self.gw.check(host, technique_tags)
        self.gw.wait_for_rate_limit()

        headers = dict(headers or {})
        if isinstance(body, str):
            body = body.encode()

        req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())

        start = time.monotonic()
        truncated = False
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = resp.status
                resp_headers = dict(resp.headers.items())
                resp_body, truncated = self._read_tolerant(resp)
        except urllib.error.HTTPError as e:
            status = e.code
            resp_headers = dict(e.headers.items()) if e.headers else {}
            resp_body, truncated = self._read_tolerant(e)
        elapsed_ms = (time.monotonic() - start) * 1000

        n = self._next_n
        self._next_n += 1
        evidence_path = self.finding_dir / f"req_{n:02d}.http"
        self._write_evidence(
            evidence_path, method, url, headers, body, status, resp_headers,
            resp_body, note, truncated,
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
        )

        return HttpResult(status, resp_headers, resp_body, evidence_path, elapsed_ms, truncated)

    @staticmethod
    def _read_tolerant(resp_or_error) -> tuple[bytes, bool]:
        """Read a response body, tolerating a Content-Length that overstates
        the actual body size (seen against Juice Shop's directory-listing
        middleware). Returns (body_bytes, was_truncated)."""
        try:
            return resp_or_error.read(), False
        except http.client.IncompleteRead as e:
            return e.partial, True

    @staticmethod
    def _write_evidence(path, method, url, req_headers, req_body, status, resp_headers, resp_body, note, truncated=False):
        lines = []
        if note:
            lines.append(f"# {note}")
        if truncated:
            lines.append(
                "# NOTE: server's Content-Length exceeded the bytes actually "
                "sent; body below is what was received, possibly incomplete."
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
