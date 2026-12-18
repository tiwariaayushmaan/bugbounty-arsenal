"""
Tests for engines/ssrf.py - a synthetic "fetch this URL for me" proxy
feature (the classic SSRF shape: webhook preview, image-by-URL, PDF
generator, etc.), both vulnerable (fetches anything) and secure (blocks
internal/metadata-looking targets), plus a real OOB blind-SSRF test
against the live public interactsh infrastructure.

    python3 -m unittest discover -s tests -v
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engines.oob import OOBSession
from engines.ssrf import test_blind_ssrf, test_cloud_metadata_fetch
from gateway.policy_gateway import PolicyGateway
from testing.http_client import TesterHttpClient


def make_gateway(tmpdir, allowed_tags):
    scope = {
        "program_name": "SSRF engine test",
        "platform": "self_hosted_lab",
        "confirmed_by_user": True,
        "in_scope": [{"type": "ip", "value": "127.0.0.1"}],
        "out_of_scope": [],
        "allowed_technique_tags": allowed_tags,
        "banned_technique_tags": [],
        "rate_limit": {"requests_per_second": 1000},
        "data_handling_rules": "n/a",
        "raw_program_text": "fixture",
    }
    path = Path(tmpdir) / "scope.json"
    path.write_text(json.dumps(scope))
    return PolicyGateway(path, evidence_dir=Path(tmpdir) / "evidence")


class FakeMetadataHandler(BaseHTTPRequestHandler):
    """Stands in for a real cloud metadata endpoint - returns AWS
    IMDSv1-shaped content so the engine's signature matching can be
    tested without touching real (and unreachable, from a test box)
    169.254.169.254 infrastructure."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ami-id\ninstance-id\nhostname\niam/\nplacement/\n")


class VulnerableFetchHandler(BaseHTTPRequestHandler):
    """A webhook-preview-style feature: fetches whatever URL is given in
    ?url= and returns the body - the textbook SSRF shape, no validation at
    all on the target."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        qs = parse_qs(urlparse(self.path).query)
        target = qs.get("url", [None])[0]
        if not target:
            self.send_response(400)
            self.end_headers()
            return
        try:
            with urllib.request.urlopen(target, timeout=5) as resp:
                body = resp.read()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)
        except Exception as e:
            self.send_response(502)
            self.end_headers()
            self.wfile.write(str(e).encode())


class SecureFetchHandler(BaseHTTPRequestHandler):
    """Same feature, but blocks anything that isn't an explicitly
    allowlisted external host - the correct fix for this bug class."""

    ALLOWED_HOSTS = {"example.com"}

    def log_message(self, *a):
        pass

    def do_GET(self):
        qs = parse_qs(urlparse(self.path).query)
        target = qs.get("url", [None])[0]
        if not target:
            self.send_response(400)
            self.end_headers()
            return
        host = urlparse(target).hostname
        if host not in self.ALLOWED_HOSTS:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"URL host not allowlisted")
            return
        try:
            with urllib.request.urlopen(target, timeout=5) as resp:
                body = resp.read()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)
        except Exception as e:
            self.send_response(502)
            self.end_headers()
            self.wfile.write(str(e).encode())


class CloudMetadataTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(self.tmp, allowed_tags=["SSRF_TESTING"])

        self.meta_server = ThreadingHTTPServer(("127.0.0.1", 0), FakeMetadataHandler)
        self.meta_port = self.meta_server.server_address[1]
        threading.Thread(target=self.meta_server.serve_forever, daemon=True).start()
        self.fake_payloads = [("aws_imdsv1", f"http://127.0.0.1:{self.meta_port}/")]

    def tearDown(self):
        self.meta_server.shutdown()
        self.meta_server.server_close()

    def _build_request(self, fetch_port):
        def build(payload_url):
            return ("GET", f"http://127.0.0.1:{fetch_port}/?url={payload_url}", {}, None)
        return build

    def test_vulnerable_fetch_leaks_metadata(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableFetchHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(self.gw, "ssrf-vuln-meta", Path(self.tmp) / "evidence")
            findings = test_cloud_metadata_fetch(
                client, self._build_request(port), technique_tags={"SSRF_TESTING"},
                payloads=self.fake_payloads,
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].verdict, "likely_vulnerable")
            self.assertEqual(findings[0].matched_label, "aws_imdsv1")
        finally:
            server.shutdown()
            server.server_close()

    def test_secure_fetch_blocks_metadata(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), SecureFetchHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(self.gw, "ssrf-secure-meta", Path(self.tmp) / "evidence")
            findings = test_cloud_metadata_fetch(
                client, self._build_request(port), technique_tags={"SSRF_TESTING"},
                payloads=self.fake_payloads,
            )
            self.assertEqual(findings[0].verdict, "likely_safe")
        finally:
            server.shutdown()
            server.server_close()


@unittest.skipIf(shutil.which("interactsh-client") is None, "interactsh-client not installed")
@unittest.skipIf(os.environ.get("SKIP_OOB_NETWORK_TEST"), "SKIP_OOB_NETWORK_TEST set")
class BlindSsrfOobTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(
            self.tmp,
            allowed_tags=["SSRF_TESTING", "OUT_OF_BAND_TESTING", "THIRD_PARTY_SERVICE_TESTING"],
        )

    def test_vulnerable_fetch_triggers_real_oob_interaction(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableFetchHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(self.gw, "ssrf-blind-vuln", Path(self.tmp) / "evidence")

            def build(payload_url):
                return ("GET", f"http://127.0.0.1:{port}/?url={payload_url}", {}, None)

            with OOBSession(self.gw, evidence_dir=Path(self.tmp) / "oob", pool_size=2) as oob:
                finding = test_blind_ssrf(
                    client, oob, build, technique_tags={"SSRF_TESTING"}, wait_timeout=25,
                )
            self.assertEqual(finding.verdict, "likely_vulnerable")
        finally:
            server.shutdown()
            server.server_close()

    def test_secure_fetch_produces_no_oob_interaction(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), SecureFetchHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = TesterHttpClient(self.gw, "ssrf-blind-secure", Path(self.tmp) / "evidence")

            def build(payload_url):
                return ("GET", f"http://127.0.0.1:{port}/?url={payload_url}", {}, None)

            with OOBSession(self.gw, evidence_dir=Path(self.tmp) / "oob", pool_size=2) as oob:
                finding = test_blind_ssrf(
                    client, oob, build, technique_tags={"SSRF_TESTING"}, wait_timeout=10,
                )
            self.assertEqual(finding.verdict, "inconclusive")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
