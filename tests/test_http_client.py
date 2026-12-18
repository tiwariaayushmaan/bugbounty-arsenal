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


if __name__ == "__main__":
    unittest.main()
