"""
Tests for testing/http_client.py, using a throwaway local HTTP server so
these tests don't depend on Juice Shop running.

    python3 -m unittest discover -s tests -v
"""
import json
import sys
import tempfile
import threading
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gateway.policy_gateway import PolicyGateway, PolicyViolation
from testing.http_client import TesterHttpClient


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence test output
        pass

    def do_GET(self):
        if self.path == "/secret":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True}).encode())
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        self.send_response(201)
        self.end_headers()
        self.wfile.write(b"got:" + body)


class HttpClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        scope = {
            "program_name": "HTTP client test",
            "platform": "self_hosted_lab",
            "confirmed_by_user": True,
            "in_scope": [{"type": "ip", "value": "127.0.0.1"}],
            "out_of_scope": [],
            "allowed_technique_tags": ["IDOR_TESTING"],
            "banned_technique_tags": ["SQLI_AUTOMATED_TOOL"],
            "rate_limit": {"requests_per_second": 1000},
            "data_handling_rules": "n/a",
            "raw_program_text": "fixture",
        }
        path = Path(self.tmp) / "scope.json"
        path.write_text(json.dumps(scope))
        self.gw = PolicyGateway(path, evidence_dir=Path(self.tmp) / "evidence")
        self.base = f"http://127.0.0.1:{self.port}"

    def test_request_is_logged_as_evidence_file(self):
        client = TesterHttpClient(self.gw, "test-finding", Path(self.tmp) / "evidence")
        result = client.request(
            "GET", f"{self.base}/secret", technique_tags={"IDOR_TESTING"}, note="probe"
        )
        self.assertEqual(result.status, 200)
        self.assertTrue(result.evidence_path.exists())
        text = result.evidence_path.read_text()
        self.assertIn("GET", text)
        self.assertIn("/secret", text)
        self.assertIn("RESPONSE (200)", text)
        self.assertIn('"ok": true', text)

    def test_requests_number_sequentially_and_resume(self):
        client = TesterHttpClient(self.gw, "seq-finding", Path(self.tmp) / "evidence")
        r1 = client.request("GET", f"{self.base}/secret", technique_tags={"IDOR_TESTING"})
        r2 = client.request("GET", f"{self.base}/missing", technique_tags={"IDOR_TESTING"})
        self.assertEqual(r1.evidence_path.name, "req_01.http")
        self.assertEqual(r2.evidence_path.name, "req_02.http")
        self.assertEqual(r2.status, 404)

        # A second client instance for the same finding resumes numbering.
        client2 = TesterHttpClient(self.gw, "seq-finding", Path(self.tmp) / "evidence")
        r3 = client2.request("GET", f"{self.base}/secret", technique_tags={"IDOR_TESTING"})
        self.assertEqual(r3.evidence_path.name, "req_03.http")

    def test_out_of_scope_host_is_blocked_before_any_request(self):
        client = TesterHttpClient(self.gw, "oos-finding", Path(self.tmp) / "evidence")
        with self.assertRaises(PolicyViolation):
            client.request(
                "GET", "http://evil.example.com/secret", technique_tags={"IDOR_TESTING"}
            )
        finding_dir = Path(self.tmp) / "evidence" / "oos-finding"
        self.assertFalse(list(finding_dir.glob("req_*.http")) if finding_dir.exists() else [])

    def test_banned_technique_is_blocked(self):
        client = TesterHttpClient(self.gw, "banned-finding", Path(self.tmp) / "evidence")
        with self.assertRaises(PolicyViolation):
            client.request(
                "GET", f"{self.base}/secret", technique_tags={"SQLI_AUTOMATED_TOOL"}
            )

    def test_post_body_is_captured_in_evidence(self):
        client = TesterHttpClient(self.gw, "post-finding", Path(self.tmp) / "evidence")
        result = client.request(
            "POST",
            f"{self.base}/secret",
            technique_tags={"IDOR_TESTING"},
            body=json.dumps({"id": 42}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(result.status, 201)
        text = result.evidence_path.read_text()
        self.assertIn('"id": 42', text)
        self.assertIn("got:", result.body.decode())

    def test_overstated_content_length_does_not_raise(self):
        """Some servers (seen in practice against Juice Shop) send a
        Content-Length a few bytes larger than the actual body. The client
        must capture what was received instead of raising IncompleteRead."""

        class _OverstatedHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = b"short body"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body) + 12))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(("127.0.0.1", 0), _OverstatedHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = TesterHttpClient(self.gw, "truncated-finding", Path(self.tmp) / "evidence")
            result = client.request(
                "GET", f"http://127.0.0.1:{port}/", technique_tags={"IDOR_TESTING"}
            )
            self.assertEqual(result.body, b"short body")
            self.assertTrue(result.truncated)
            self.assertIn("Content-Length exceeded", result.evidence_path.read_text())
        finally:
            server.shutdown()
            server.server_close()

    def test_response_larger_than_cap_is_truncated_in_memory(self):
        class _BigHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"x" * 2000)

        server = HTTPServer(("127.0.0.1", 0), _BigHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(
                self.gw, "capped-finding", Path(self.tmp) / "evidence", max_body_bytes=500
            )
            result = client.request(
                "GET", f"http://127.0.0.1:{port}/", technique_tags={"IDOR_TESTING"}
            )
            self.assertTrue(result.body_capped)
            self.assertLessEqual(len(result.body), 500)
        finally:
            server.shutdown()
            server.server_close()


class RedirectSafetyTests(unittest.TestCase):
    """The core safety property: a redirect to a host outside the active
    scope must never actually be contacted, confirmed by having the
    out-of-scope target flip a flag if it's ever hit."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        scope = {
            "program_name": "Redirect safety test",
            "platform": "self_hosted_lab",
            "confirmed_by_user": True,
            # Only the literal string "127.0.0.1" is in scope - "localhost"
            # resolves to the same loopback interface but is a different
            # hostname string, so it's out of scope by exact-match rules.
            "in_scope": [{"type": "ip", "value": "127.0.0.1"}],
            "out_of_scope": [],
            "allowed_technique_tags": ["IDOR_TESTING"],
            "banned_technique_tags": [],
            "rate_limit": {"requests_per_second": 1000},
            "data_handling_rules": "n/a",
            "raw_program_text": "fixture",
        }
        path = Path(self.tmp) / "scope.json"
        path.write_text(json.dumps(scope))
        self.gw = PolicyGateway(path, evidence_dir=Path(self.tmp) / "evidence")

        self.out_of_scope_hit = threading.Event()

        class _OutOfScopeHandler(BaseHTTPRequestHandler):
            hit_event = self.out_of_scope_hit

            def log_message(self, *a):
                pass

            def do_GET(self):
                self.hit_event.set()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"OUT OF SCOPE REACHED")

        self.target_server = HTTPServer(("127.0.0.1", 0), _OutOfScopeHandler)
        self.target_port = self.target_server.server_address[1]
        threading.Thread(target=self.target_server.serve_forever, daemon=True).start()

        class _RedirectHandler(BaseHTTPRequestHandler):
            target_port = self.target_port

            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/go-out-of-scope":
                    self.send_response(302)
                    self.send_header(
                        "Location", f"http://localhost:{self.target_port}/"
                    )
                    self.end_headers()
                elif self.path == "/go-in-scope":
                    self.send_response(302)
                    self.send_header("Location", "/landed")
                    self.end_headers()
                elif self.path == "/landed":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"landed in scope")
                else:
                    self.send_response(404)
                    self.end_headers()

        self.source_server = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        self.source_port = self.source_server.server_address[1]
        threading.Thread(target=self.source_server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.source_server.shutdown()
        self.source_server.server_close()
        self.target_server.shutdown()
        self.target_server.server_close()

    def test_redirect_to_out_of_scope_host_is_never_followed(self):
        client = TesterHttpClient(self.gw, "redirect-test", Path(self.tmp) / "evidence")
        result = client.request(
            "GET",
            f"http://127.0.0.1:{self.source_port}/go-out-of-scope",
            technique_tags={"IDOR_TESTING"},
        )
        self.assertFalse(self.out_of_scope_hit.is_set(), "out-of-scope target was contacted")
        self.assertEqual(result.status, 302)
        self.assertIsNotNone(result.redirect_blocked_to)
        self.assertIn("localhost", result.redirect_blocked_to)
        self.assertIn("redirect was NOT followed", result.evidence_path.read_text())

    def test_redirect_to_out_of_scope_host_is_audit_logged(self):
        client = TesterHttpClient(self.gw, "redirect-test", Path(self.tmp) / "evidence")
        client.request(
            "GET",
            f"http://127.0.0.1:{self.source_port}/go-out-of-scope",
            technique_tags={"IDOR_TESTING"},
        )
        log_text = (Path(self.tmp) / "evidence" / "audit.log.jsonl").read_text()
        entries = [json.loads(l) for l in log_text.strip().splitlines()]
        blocked = [e for e in entries if e.get("event") == "redirect_blocked"]
        self.assertEqual(len(blocked), 1)
        self.assertIn("localhost", blocked[0]["to_url"])

    def test_redirect_to_in_scope_host_is_followed_normally(self):
        client = TesterHttpClient(self.gw, "redirect-test", Path(self.tmp) / "evidence")
        result = client.request(
            "GET",
            f"http://127.0.0.1:{self.source_port}/go-in-scope",
            technique_tags={"IDOR_TESTING"},
        )
        self.assertEqual(result.status, 200)
        self.assertEqual(result.body, b"landed in scope")
        self.assertIsNone(result.redirect_blocked_to)


class SessionCookieTests(unittest.TestCase):
    """A client instance should carry cookies across requests, needed for
    authenticated bug classes like IDOR/broken access control."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        scope = {
            "program_name": "Session test",
            "platform": "self_hosted_lab",
            "confirmed_by_user": True,
            "in_scope": [{"type": "ip", "value": "127.0.0.1"}],
            "out_of_scope": [],
            "allowed_technique_tags": ["AUTH_TESTING"],
            "banned_technique_tags": [],
            "rate_limit": {"requests_per_second": 1000},
            "data_handling_rules": "n/a",
            "raw_program_text": "fixture",
        }
        path = Path(self.tmp) / "scope.json"
        path.write_text(json.dumps(scope))
        self.gw = PolicyGateway(path, evidence_dir=Path(self.tmp) / "evidence")

        class _SessionHandler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/login":
                    self.send_response(200)
                    self.send_header("Set-Cookie", "session=authed-123; Path=/")
                    self.end_headers()
                elif self.path == "/whoami":
                    cookie = self.headers.get("Cookie", "NONE")
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(f"cookie-seen:{cookie}".encode())
                else:
                    self.send_response(404)
                    self.end_headers()

        self.server = HTTPServer(("127.0.0.1", 0), _SessionHandler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_cookie_set_by_one_request_is_sent_on_the_next(self):
        client = TesterHttpClient(self.gw, "session-test", Path(self.tmp) / "evidence")
        client.request(
            "GET", f"http://127.0.0.1:{self.port}/login", technique_tags={"AUTH_TESTING"}
        )
        result = client.request(
            "GET", f"http://127.0.0.1:{self.port}/whoami", technique_tags={"AUTH_TESTING"}
        )
        self.assertIn(b"cookie-seen:session=authed-123", result.body)

    def test_cookie_is_visible_in_logged_evidence(self):
        client = TesterHttpClient(self.gw, "session-test", Path(self.tmp) / "evidence")
        client.request(
            "GET", f"http://127.0.0.1:{self.port}/login", technique_tags={"AUTH_TESTING"}
        )
        result = client.request(
            "GET", f"http://127.0.0.1:{self.port}/whoami", technique_tags={"AUTH_TESTING"}
        )
        text = result.evidence_path.read_text()
        self.assertIn("Cookie: session=authed-123", text)

    def test_separate_client_instances_do_not_share_cookies(self):
        client1 = TesterHttpClient(self.gw, "session-a", Path(self.tmp) / "evidence")
        client1.request(
            "GET", f"http://127.0.0.1:{self.port}/login", technique_tags={"AUTH_TESTING"}
        )
        client2 = TesterHttpClient(self.gw, "session-b", Path(self.tmp) / "evidence")
        result = client2.request(
            "GET", f"http://127.0.0.1:{self.port}/whoami", technique_tags={"AUTH_TESTING"}
        )
        self.assertIn(b"cookie-seen:NONE", result.body)


class RateLimitBackoffTests(unittest.TestCase):
    """Adaptive backoff: consecutive 429/WAF-looking responses should make
    the client self-throttle before its next request, on top of (not
    instead of) the gateway's own fixed-rate limiter."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        scope = {
            "program_name": "Backoff test",
            "platform": "self_hosted_lab",
            "confirmed_by_user": True,
            "in_scope": [{"type": "ip", "value": "127.0.0.1"}],
            "out_of_scope": [],
            "allowed_technique_tags": ["IDOR_TESTING"],
            "banned_technique_tags": [],
            "rate_limit": {"requests_per_second": 1000},
            "data_handling_rules": "n/a",
            "raw_program_text": "fixture",
        }
        path = Path(self.tmp) / "scope.json"
        path.write_text(json.dumps(scope))
        self.gw = PolicyGateway(path, evidence_dir=Path(self.tmp) / "evidence")

        class _Server(BaseHTTPRequestHandler):
            hit_count = 0

            def log_message(self, *a):
                pass

            def do_GET(self):
                _Server.hit_count += 1
                if _Server.hit_count <= 2:
                    self.send_response(429)
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")

        self.handler_cls = _Server
        self.server = HTTPServer(("127.0.0.1", 0), _Server)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_429_is_flagged_and_counts_consecutively(self):
        client = TesterHttpClient(self.gw, "backoff-test", Path(self.tmp) / "evidence")
        with unittest.mock.patch("testing.http_client.time.sleep"):
            r1 = client.request(
                "GET", f"http://127.0.0.1:{self.port}/", technique_tags={"IDOR_TESTING"}
            )
            r2 = client.request(
                "GET", f"http://127.0.0.1:{self.port}/", technique_tags={"IDOR_TESTING"}
            )
            r3 = client.request(
                "GET", f"http://127.0.0.1:{self.port}/", technique_tags={"IDOR_TESTING"}
            )
        self.assertTrue(r1.waf_block_suspected)
        self.assertEqual(r1.consecutive_blocks, 1)
        self.assertTrue(r2.waf_block_suspected)
        self.assertEqual(r2.consecutive_blocks, 2)
        self.assertFalse(r3.waf_block_suspected)
        self.assertEqual(r3.consecutive_blocks, 0)  # resets on a non-blocked response
        self.assertEqual(r3.status, 200)

    def test_backoff_sleep_is_called_with_increasing_duration(self):
        client = TesterHttpClient(self.gw, "backoff-test2", Path(self.tmp) / "evidence")
        with unittest.mock.patch("testing.http_client.time.sleep") as mock_sleep:
            client.request(
                "GET", f"http://127.0.0.1:{self.port}/", technique_tags={"IDOR_TESTING"}
            )  # 429 #1 -> consecutive_blocks becomes 1, no backoff slept yet (happens before next call)
            client.request(
                "GET", f"http://127.0.0.1:{self.port}/", technique_tags={"IDOR_TESTING"}
            )  # before this call: consecutive_blocks=1 -> sleeps 2**1=2s; then 429 #2 -> becomes 2
        # Only one sleep call expected so far: before the 2nd request.
        mock_sleep.assert_called_once_with(2)

    def test_waf_block_signature_detected_on_403(self):
        class _WafServer(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"<html>Request blocked by Incapsula</html>")

        server = HTTPServer(("127.0.0.1", 0), _WafServer)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(self.gw, "waf-sig-test", Path(self.tmp) / "evidence")
            result = client.request(
                "GET", f"http://127.0.0.1:{port}/", technique_tags={"IDOR_TESTING"}
            )
            self.assertTrue(result.waf_block_suspected)
            self.assertIn("looks like a WAF/rate-limit block", result.evidence_path.read_text())
        finally:
            server.shutdown()
            server.server_close()

    def test_ordinary_403_without_waf_signature_is_not_flagged(self):
        class _PlainForbidden(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"Forbidden: you do not have access to this resource")

        server = HTTPServer(("127.0.0.1", 0), _PlainForbidden)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(self.gw, "plain-403-test", Path(self.tmp) / "evidence")
            result = client.request(
                "GET", f"http://127.0.0.1:{port}/", technique_tags={"IDOR_TESTING"}
            )
            self.assertFalse(result.waf_block_suspected)
        finally:
            server.shutdown()
            server.server_close()


class ProxyPassthroughTests(unittest.TestCase):
    """Confirms proxy_url actually routes requests through the given proxy,
    the way pointing this client at Burp/Caido would work in practice."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        scope = {
            "program_name": "Proxy test",
            "platform": "self_hosted_lab",
            "confirmed_by_user": True,
            "in_scope": [{"type": "domain", "value": "example-via-proxy.test"}],
            "out_of_scope": [],
            "allowed_technique_tags": ["IDOR_TESTING"],
            "banned_technique_tags": [],
            "rate_limit": {"requests_per_second": 1000},
            "data_handling_rules": "n/a",
            "raw_program_text": "fixture",
        }
        path = Path(self.tmp) / "scope.json"
        path.write_text(json.dumps(scope))
        self.gw = PolicyGateway(path, evidence_dir=Path(self.tmp) / "evidence")

    def test_request_is_routed_through_configured_proxy(self):
        seen_request_lines = []

        class _FakeProxy(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                # A forward HTTP proxy receives the FULL target URL as the
                # request path, not just "/" - confirming this proves the
                # request actually went to the proxy, not direct to the
                # (nonexistent) target host.
                seen_request_lines.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"via-proxy-ok")

        proxy = HTTPServer(("127.0.0.1", 0), _FakeProxy)
        proxy_port = proxy.server_address[1]
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(
                self.gw, "proxy-test", Path(self.tmp) / "evidence",
                proxy_url=f"http://127.0.0.1:{proxy_port}",
            )
            # example-via-proxy.test does not resolve - if this request
            # reaches the real target instead of the proxy, it fails with
            # a DNS/connection error rather than succeeding.
            result = client.request(
                "GET", "http://example-via-proxy.test/some/path",
                technique_tags={"IDOR_TESTING"},
            )
            self.assertEqual(result.status, 200)
            self.assertEqual(result.body, b"via-proxy-ok")
            self.assertEqual(len(seen_request_lines), 1)
            self.assertIn("example-via-proxy.test/some/path", seen_request_lines[0])
        finally:
            proxy.shutdown()
            proxy.server_close()


if __name__ == "__main__":
    unittest.main()
