"""
Tests for engines/xss_confirm.py - a synthetic vulnerable (reflects query
param unescaped) and secure (HTML-escapes before reflecting) server, to
prove the engine detects real JS execution and does not false-positive
when a payload is present in the HTML source but neutered by encoding.

Requires Playwright + a downloaded Chromium build - skipped automatically
if either is missing.

    python3 -m unittest discover -s tests -v
"""
import html
import json
import secrets
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engines.xss_confirm import PLAYWRIGHT_AVAILABLE, build_xss_probe, confirm_execution
from gateway.policy_gateway import PolicyGateway


def _playwright_browser_installed() -> bool:
    if not PLAYWRIGHT_AVAILABLE:
        return False
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch()
            browser.close()
        return True
    except Exception:
        return False


def make_gateway(tmpdir):
    scope = {
        "program_name": "XSS engine test",
        "platform": "self_hosted_lab",
        "confirmed_by_user": True,
        "in_scope": [{"type": "ip", "value": "127.0.0.1"}],
        "out_of_scope": [],
        "allowed_technique_tags": ["XSS_TESTING"],
        "banned_technique_tags": [],
        "rate_limit": {"requests_per_second": 1000},
        "data_handling_rules": "n/a",
        "raw_program_text": "fixture",
    }
    path = Path(tmpdir) / "scope.json"
    path.write_text(json.dumps(scope))
    return PolicyGateway(path, evidence_dir=Path(tmpdir) / "evidence")


class VulnerableReflectHandler(BaseHTTPRequestHandler):
    """Reflects ?q= directly into the HTML with no escaping - a real,
    exploitable reflected XSS."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        qs = parse_qs(urlparse(self.path).query)
        q = qs.get("q", [""])[0]
        page = f"<html><body><h1>Results for: {q}</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(page.encode())


class SecureReflectHandler(BaseHTTPRequestHandler):
    """Same feature, but HTML-escapes the value before reflecting it -
    the correct fix."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        qs = parse_qs(urlparse(self.path).query)
        q = qs.get("q", [""])[0]
        page = f"<html><body><h1>Results for: {html.escape(q)}</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(page.encode())


@unittest.skipUnless(_playwright_browser_installed(), "Playwright/Chromium not available")
class XssConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(self.tmp)

    def test_vulnerable_reflection_is_confirmed_executing(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableReflectHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            token = secrets.token_hex(8)
            payload = build_xss_probe(token)
            url = f"http://127.0.0.1:{port}/search?q={quote(payload, safe='')}"

            finding = confirm_execution(self.gw, url, token, technique_tags={"XSS_TESTING"})
            self.assertEqual(finding.verdict, "confirmed_executes")
        finally:
            server.shutdown()
            server.server_close()

    def test_secure_reflection_is_not_confirmed(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), SecureReflectHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            token = secrets.token_hex(8)
            payload = build_xss_probe(token)
            url = f"http://127.0.0.1:{port}/search?q={quote(payload, safe='')}"

            finding = confirm_execution(self.gw, url, token, technique_tags={"XSS_TESTING"})
            self.assertEqual(finding.verdict, "does_not_execute")
        finally:
            server.shutdown()
            server.server_close()

    def test_wrong_token_does_not_false_positive_from_a_stale_marker(self):
        """A page that doesn't even contain the probe at all (marker
        unset) must report does_not_execute, not error or a false
        confirmation."""
        server = ThreadingHTTPServer(("127.0.0.1", 0), SecureReflectHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            token = secrets.token_hex(8)
            url = f"http://127.0.0.1:{port}/search?q=harmless"
            finding = confirm_execution(self.gw, url, token, technique_tags={"XSS_TESTING"})
            self.assertEqual(finding.verdict, "does_not_execute")
        finally:
            server.shutdown()
            server.server_close()

    def test_unreachable_host_reports_error_not_false_positive(self):
        finding = confirm_execution(
            self.gw, "http://127.0.0.1:1/nope", "sometoken",
            technique_tags={"XSS_TESTING"}, timeout_ms=3000,
        )
        self.assertEqual(finding.verdict, "error")


class XssPolicyTests(unittest.TestCase):
    """These don't need a real browser - they test the scope-check gate,
    which must run before any browser is ever launched."""

    def test_out_of_scope_host_is_blocked_before_launching_browser(self):
        from gateway.policy_gateway import PolicyViolation
        tmp = tempfile.mkdtemp()
        gw = make_gateway(tmp)
        with self.assertRaises(PolicyViolation):
            confirm_execution(
                gw, "http://evil.example.com/x", "tok", technique_tags={"XSS_TESTING"},
            )

    def test_scope_is_still_enforced_when_playwright_is_unavailable(self):
        """Regression test for a real ordering bug found during
        development: an earlier version checked PLAYWRIGHT_AVAILABLE
        before the scope check, so an out-of-scope host was silently
        allowed through (returning an 'error' finding) instead of raising
        PolicyViolation whenever Playwright happened to be missing or
        unimportable - confirmed to actually happen via a real PATH/
        python3-interpreter mismatch, not just a hypothetical. Simulates
        that exact condition deterministically rather than depending on
        environment setup."""
        import engines.xss_confirm as xss_confirm_module
        from gateway.policy_gateway import PolicyViolation

        original = xss_confirm_module.PLAYWRIGHT_AVAILABLE
        xss_confirm_module.PLAYWRIGHT_AVAILABLE = False
        try:
            tmp = tempfile.mkdtemp()
            gw = make_gateway(tmp)
            with self.assertRaises(PolicyViolation):
                confirm_execution(
                    gw, "http://evil.example.com/x", "tok",
                    technique_tags={"XSS_TESTING"},
                )
        finally:
            xss_confirm_module.PLAYWRIGHT_AVAILABLE = original

    def test_missing_playwright_on_in_scope_host_reports_error_not_silent_pass(self):
        import engines.xss_confirm as xss_confirm_module

        original = xss_confirm_module.PLAYWRIGHT_AVAILABLE
        xss_confirm_module.PLAYWRIGHT_AVAILABLE = False
        try:
            tmp = tempfile.mkdtemp()
            gw = make_gateway(tmp)
            finding = confirm_execution(
                gw, "http://127.0.0.1:1/x", "tok", technique_tags={"XSS_TESTING"},
            )
            self.assertEqual(finding.verdict, "error")
            self.assertIn("not installed", finding.reasons[0])
        finally:
            xss_confirm_module.PLAYWRIGHT_AVAILABLE = original


if __name__ == "__main__":
    unittest.main()
