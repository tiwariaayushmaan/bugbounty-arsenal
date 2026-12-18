"""
Tests for engines/jwt_auth.py against synthetic auth servers - vulnerable
(alg:none accepted, weak HMAC secret, no expiry check) and secure (strict
algorithm pinning, strong secret, enforces expiry) - to prove the engine
detects each real bypass and does not false-positive against a correctly
implemented server.

    python3 -m unittest discover -s tests -v
"""
import base64
import hashlib
import hmac
import json
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engines.jwt_auth import (
    build_hs256_token,
    test_alg_none_bypass,
    test_expiry_enforcement,
    test_weak_secret,
)
from gateway.policy_gateway import PolicyGateway
from testing.http_client import TesterHttpClient

WEAK_SECRET = "secret"
STRONG_SECRET = "a-genuinely-long-random-secret-nobody-would-guess-0x9f3e7c2b"


def _b64url_decode(s):
    padding = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + padding)


def is_authed(result):
    try:
        return result.status == 200 and json.loads(result.body).get("authenticated") is True
    except (json.JSONDecodeError, ValueError):
        return False


def make_gateway(tmpdir):
    scope = {
        "program_name": "JWT engine test",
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
    path = Path(tmpdir) / "scope.json"
    path.write_text(json.dumps(scope))
    return PolicyGateway(path, evidence_dir=Path(tmpdir) / "evidence")


class _BaseJwtHandler(BaseHTTPRequestHandler):
    secret = WEAK_SECRET
    accept_alg_none = False
    check_expiry = False

    def log_message(self, *a):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        token = auth.replace("Bearer ", "")
        parts = token.split(".")
        authed = False
        if len(parts) == 3:
            try:
                header = json.loads(_b64url_decode(parts[0]))
                payload = json.loads(_b64url_decode(parts[1]))
            except Exception:
                header, payload = {}, {}

            if header.get("alg") == "none" and parts[2] == "":
                authed = self.accept_alg_none
            elif header.get("alg") == "HS256":
                signing_input = f"{parts[0]}.{parts[1]}".encode()
                expected = hmac.new(self.secret.encode(), signing_input, hashlib.sha256).digest()
                actual = _b64url_decode(parts[2]) if parts[2] else b""
                authed = hmac.compare_digest(expected, actual) if actual else False

            if authed and self.check_expiry:
                exp = payload.get("exp")
                if exp is not None and exp < time.time():
                    authed = False

        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"authenticated": authed}).encode())


class VulnerableAlgNoneHandler(_BaseJwtHandler):
    accept_alg_none = True
    check_expiry = False


class VulnerableWeakSecretHandler(_BaseJwtHandler):
    accept_alg_none = False
    secret = WEAK_SECRET
    check_expiry = False


class SecureHandler(_BaseJwtHandler):
    accept_alg_none = False
    secret = STRONG_SECRET
    check_expiry = True


def _make_token_for_secret(secret):
    payload = {"user": "victim", "role": "customer", "exp": int(time.time()) + 3600}
    return build_hs256_token(payload, secret)


class AlgNoneBypassTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(self.tmp)

    def _run(self, handler_cls, secret):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(self.gw, f"jwt-algnone-{handler_cls.__name__}", Path(self.tmp) / "evidence")
            token = _make_token_for_secret(secret)
            return test_alg_none_bypass(
                client, f"http://127.0.0.1:{port}/", token, is_authed,
                technique_tags={"AUTH_TESTING"},
            )
        finally:
            server.shutdown()
            server.server_close()

    def test_vulnerable_server_accepts_alg_none(self):
        finding = self._run(VulnerableAlgNoneHandler, WEAK_SECRET)
        self.assertEqual(finding.verdict, "likely_vulnerable")

    def test_secure_server_rejects_alg_none(self):
        finding = self._run(SecureHandler, STRONG_SECRET)
        self.assertEqual(finding.verdict, "likely_safe")

    def test_claim_tampering_via_alg_none(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableAlgNoneHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(self.gw, "jwt-algnone-tamper", Path(self.tmp) / "evidence")
            token = _make_token_for_secret(WEAK_SECRET)
            finding = test_alg_none_bypass(
                client, f"http://127.0.0.1:{port}/", token, is_authed,
                technique_tags={"AUTH_TESTING"},
                tampered_payload={"user": "admin", "role": "administrator"},
            )
            self.assertEqual(finding.verdict, "likely_vulnerable")
            self.assertIn("tampered claims", finding.test_result.evidence_path.read_text())
        finally:
            server.shutdown()
            server.server_close()


class WeakSecretTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(self.tmp)

    def test_weak_secret_is_cracked_and_confirmed(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableWeakSecretHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(self.gw, "jwt-weaksecret", Path(self.tmp) / "evidence")
            token = _make_token_for_secret(WEAK_SECRET)
            finding = test_weak_secret(
                client, f"http://127.0.0.1:{port}/", token, is_authed,
                technique_tags={"AUTH_TESTING"},
            )
            self.assertEqual(finding.verdict, "likely_vulnerable")
            self.assertIn("'secret'", finding.reasons[0])
        finally:
            server.shutdown()
            server.server_close()

    def test_strong_secret_is_not_cracked(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), SecureHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(self.gw, "jwt-strongsecret", Path(self.tmp) / "evidence")
            token = _make_token_for_secret(STRONG_SECRET)
            finding = test_weak_secret(
                client, f"http://127.0.0.1:{port}/", token, is_authed,
                technique_tags={"AUTH_TESTING"},
            )
            self.assertEqual(finding.verdict, "likely_safe")
            # No request should have been sent to the target - nothing to
            # replay since no secret was cracked.
            self.assertIsNone(finding.test_result)
        finally:
            server.shutdown()
            server.server_close()


class ExpiryEnforcementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(self.tmp)

    def test_missing_expiry_enforcement_is_detected(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableAlgNoneHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(self.gw, "jwt-expiry-vuln", Path(self.tmp) / "evidence")
            token = _make_token_for_secret(WEAK_SECRET)
            finding = test_expiry_enforcement(
                client, f"http://127.0.0.1:{port}/", token, is_authed,
                technique_tags={"AUTH_TESTING"},
            )
            self.assertEqual(finding.verdict, "likely_vulnerable")
        finally:
            server.shutdown()
            server.server_close()

    def test_expiry_enforcement_on_secure_server_is_inconclusive(self):
        """SecureHandler rejects alg:none outright (algorithm pinning), so
        this correctly reports inconclusive rather than claiming expiry
        itself was validated - the test literally could not reach the
        expiry check because alg:none was rejected first."""
        server = ThreadingHTTPServer(("127.0.0.1", 0), SecureHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(self.gw, "jwt-expiry-secure", Path(self.tmp) / "evidence")
            token = _make_token_for_secret(STRONG_SECRET)
            finding = test_expiry_enforcement(
                client, f"http://127.0.0.1:{port}/", token, is_authed,
                technique_tags={"AUTH_TESTING"},
            )
            self.assertEqual(finding.verdict, "inconclusive")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
