"""
Tests for engines/idor.py against a synthetic multi-user app - both a
vulnerable version (no ownership check) and a properly-secured version
(correct ownership check), to prove the engine both detects the real bug
and does not false-positive on a safe implementation.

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

from engines.idor import enumerate_ids, test_horizontal_idor, test_unauthenticated_access
from gateway.policy_gateway import PolicyGateway
from testing.http_client import TesterHttpClient

USERS = {
    "token-alice": {"id": "1", "name": "alice", "secret": "alice's private notes"},
    "token-bob": {"id": "2", "name": "bob", "secret": "bob's private notes"},
}


class _VulnerableHandler(BaseHTTPRequestHandler):
    """No ownership check: returns whatever /profile/<id> is asked for,
    regardless of who's authenticated - a textbook IDOR."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/profile/"):
            requested_id = self.path.split("/")[-1]
            for user in USERS.values():
                if user["id"] == requested_id:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps(user).encode())
                    return
            self.send_response(404)
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


class _SecureHandler(BaseHTTPRequestHandler):
    """Correct ownership check: only returns a profile if the bearer
    token's own ID matches the requested ID."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        if not self.path.startswith("/profile/"):
            self.send_response(404)
            self.end_headers()
            return
        requested_id = self.path.split("/")[-1]
        auth = self.headers.get("Authorization", "")
        token = auth.replace("Bearer ", "")
        caller = USERS.get(token)
        if caller is None:
            self.send_response(401)
            self.end_headers()
            return
        if caller["id"] != requested_id:
            self.send_response(403)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(caller).encode())


def make_gateway(tmpdir, ip="127.0.0.1"):
    scope = {
        "program_name": "IDOR engine test",
        "platform": "self_hosted_lab",
        "confirmed_by_user": True,
        "in_scope": [{"type": "ip", "value": ip}],
        "out_of_scope": [],
        "allowed_technique_tags": ["IDOR_TESTING"],
        "banned_technique_tags": [],
        "rate_limit": {"requests_per_second": 1000},
        "data_handling_rules": "n/a",
        "raw_program_text": "fixture",
    }
    path = Path(tmpdir) / "scope.json"
    path.write_text(json.dumps(scope))
    return PolicyGateway(path, evidence_dir=Path(tmpdir) / "evidence")


class VulnerableAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), _VulnerableHandler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(self.tmp)
        self.base = f"http://127.0.0.1:{self.port}"

    def test_horizontal_idor_is_detected_on_vulnerable_app(self):
        alice_client = TesterHttpClient(self.gw, "idor-vuln-horizontal", Path(self.tmp) / "evidence")
        finding = test_horizontal_idor(
            alice_client,
            url_a=f"{self.base}/profile/1",
            url_b=f"{self.base}/profile/2",
            technique_tags={"IDOR_TESTING"},
        )
        self.assertEqual(finding.verdict, "likely_vulnerable")
        self.assertIn("different, non-empty content", finding.reasons[0])

    def test_unauthenticated_access_detected_on_vulnerable_app(self):
        client = TesterHttpClient(self.gw, "idor-vuln-unauth", Path(self.tmp) / "evidence")
        finding = test_unauthenticated_access(
            client, url=f"{self.base}/profile/1", technique_tags={"IDOR_TESTING"},
        )
        self.assertEqual(finding.verdict, "likely_vulnerable")

    def test_id_enumeration_finds_other_users_on_vulnerable_app(self):
        client = TesterHttpClient(self.gw, "idor-vuln-enum", Path(self.tmp) / "evidence")
        findings = enumerate_ids(
            client,
            url_template=f"{self.base}/profile/{{id}}",
            candidate_ids=["1", "2", "3", "999"],
            own_id="1",
            technique_tags={"IDOR_TESTING"},
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("'2'", findings[0].reasons[0])


class SecureAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), _SecureHandler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(self.tmp)
        self.base = f"http://127.0.0.1:{self.port}"

    def test_horizontal_idor_is_not_flagged_on_secure_app(self):
        alice_client = TesterHttpClient(self.gw, "idor-secure-horizontal", Path(self.tmp) / "evidence")
        finding = test_horizontal_idor(
            alice_client,
            url_a=f"{self.base}/profile/1",
            url_b=f"{self.base}/profile/2",
            technique_tags={"IDOR_TESTING"},
            headers={"Authorization": "Bearer token-alice"},
        )
        self.assertEqual(finding.verdict, "likely_safe")

    def test_unauthenticated_access_not_flagged_on_secure_app(self):
        client = TesterHttpClient(self.gw, "idor-secure-unauth", Path(self.tmp) / "evidence")
        finding = test_unauthenticated_access(
            client, url=f"{self.base}/profile/1", technique_tags={"IDOR_TESTING"},
        )
        self.assertEqual(finding.verdict, "likely_safe")

    def test_id_enumeration_finds_nothing_on_secure_app(self):
        client = TesterHttpClient(self.gw, "idor-secure-enum", Path(self.tmp) / "evidence")
        findings = enumerate_ids(
            client,
            url_template=f"{self.base}/profile/{{id}}",
            candidate_ids=["1", "2", "3", "999"],
            own_id="1",
            technique_tags={"IDOR_TESTING"},
            headers={"Authorization": "Bearer token-alice"},
        )
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
