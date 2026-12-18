"""
Tests for engines/race.py against synthetic single-use endpoints - one with
a genuine check-then-act race window (no locking), one properly guarded
with a lock, proving the engine detects the real race and does not
false-positive on a correctly-synchronized implementation.

    python3 -m unittest discover -s tests -v
"""
import json
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engines.race import test_single_use_race
from gateway.policy_gateway import PolicyGateway
from testing.http_client import TesterHttpClient


def make_gateway(tmpdir, ip="127.0.0.1"):
    scope = {
        "program_name": "Race engine test",
        "platform": "self_hosted_lab",
        "confirmed_by_user": True,
        "in_scope": [{"type": "ip", "value": ip}],
        "out_of_scope": [],
        "allowed_technique_tags": ["RACE_CONDITION_TESTING"],
        "banned_technique_tags": [],
        "rate_limit": {"requests_per_second": 1000},
        "data_handling_rules": "n/a",
        "raw_program_text": "fixture",
    }
    path = Path(tmpdir) / "scope.json"
    path.write_text(json.dumps(scope))
    return PolicyGateway(path, evidence_dir=Path(tmpdir) / "evidence")


def coupon_is_redeemed(result):
    try:
        data = json.loads(result.body)
    except (json.JSONDecodeError, ValueError):
        return False
    return result.status == 200 and data.get("redeemed") is True


class VulnerableCouponHandler(BaseHTTPRequestHandler):
    """A deliberately non-atomic check-then-act: reads 'used' state, sleeps
    briefly (simulating real-world DB/network latency during which a real
    race window exists), THEN writes 'used=True'. Concurrent requests can
    all pass the read-check before any of them commits the write."""

    used = False  # class-level shared state across all requests

    def log_message(self, *a):
        pass

    def do_POST(self):
        currently_used = VulnerableCouponHandler.used  # "check"
        time.sleep(0.05)  # simulated I/O latency - this is the race window
        if currently_used:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"redeemed": False, "reason": "already used"}).encode())
            return
        VulnerableCouponHandler.used = True  # "act" - too late to prevent the race
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"redeemed": True}).encode())


class SecureCouponHandler(BaseHTTPRequestHandler):
    """Correctly synchronized: a lock makes the check-then-act atomic."""

    used = False
    lock = threading.Lock()

    def log_message(self, *a):
        pass

    def do_POST(self):
        with SecureCouponHandler.lock:
            if SecureCouponHandler.used:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"redeemed": False, "reason": "already used"}).encode())
                return
            time.sleep(0.05)  # same simulated latency, but INSIDE the lock
            SecureCouponHandler.used = True
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"redeemed": True}).encode())


class VulnerableRaceTests(unittest.TestCase):
    def setUp(self):
        VulnerableCouponHandler.used = False
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableCouponHandler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(self.tmp)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_race_window_is_detected(self):
        client = TesterHttpClient(self.gw, "race-vuln-test", Path(self.tmp) / "evidence")
        finding = test_single_use_race(
            client,
            url=f"http://127.0.0.1:{self.port}/redeem",
            is_success=coupon_is_redeemed,
            technique_tags={"RACE_CONDITION_TESTING"},
            burst_size=10,
        )
        self.assertEqual(finding.verdict, "likely_vulnerable")
        self.assertGreater(finding.success_count, 1)
        self.assertEqual(len(finding.results), 10)

    def test_rejects_missing_technique_tag(self):
        client = TesterHttpClient(self.gw, "race-vuln-notag", Path(self.tmp) / "evidence")
        with self.assertRaises(ValueError):
            test_single_use_race(
                client,
                url=f"http://127.0.0.1:{self.port}/redeem",
                is_success=coupon_is_redeemed,
                technique_tags={"IDOR_TESTING"},  # wrong tag on purpose
            )

    def test_rejects_burst_over_max_count(self):
        client = TesterHttpClient(self.gw, "race-vuln-toolarge", Path(self.tmp) / "evidence")
        with self.assertRaises(ValueError):
            test_single_use_race(
                client,
                url=f"http://127.0.0.1:{self.port}/redeem",
                is_success=coupon_is_redeemed,
                technique_tags={"RACE_CONDITION_TESTING"},
                burst_size=51,
            )


class SecureRaceTests(unittest.TestCase):
    def setUp(self):
        SecureCouponHandler.used = False
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), SecureCouponHandler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(self.tmp)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_locked_endpoint_is_not_flagged(self):
        client = TesterHttpClient(self.gw, "race-secure-test", Path(self.tmp) / "evidence")
        finding = test_single_use_race(
            client,
            url=f"http://127.0.0.1:{self.port}/redeem",
            is_success=coupon_is_redeemed,
            technique_tags={"RACE_CONDITION_TESTING"},
            burst_size=10,
        )
        self.assertEqual(finding.verdict, "likely_safe")
        self.assertEqual(finding.success_count, 1)


if __name__ == "__main__":
    unittest.main()
