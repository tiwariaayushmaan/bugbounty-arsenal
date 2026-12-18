"""
Tests for engines/sqli_blind.py against a REAL sqlite3 database - one
handler builds its query with naive string concatenation (a genuine,
exploitable SQL injection), the other with parameterized queries (the
correct fix) - proving the engine detects the real injection and does not
false-positive against a safe implementation.

A custom `sleep(n)` SQL function is registered on the connection to make
time-based blind injection testable without needing a real
MySQL/PostgreSQL/MSSQL instance - sqlite has no native sleep function, but
this is a fair stand-in: it genuinely blocks query execution for n
seconds, only if the function call actually appears in the executed SQL
(i.e. only if the injection succeeds).

    python3 -m unittest discover -s tests -v
"""
import json
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engines.sqli_blind import test_boolean_blind, test_time_blind
from gateway.policy_gateway import PolicyGateway
from testing.http_client import TesterHttpClient


def _search_request(port, payload):
    """Builds a (method, url, headers, body) tuple for GET
    /search?name=<payload>, properly URL-encoded - payloads here contain
    quotes and spaces that are valid as SQL injection syntax but not as
    raw, unencoded characters in a URL. Matches the build_request(payload)
    signature engines/sqli_blind.py expects."""
    url = f"http://127.0.0.1:{port}/search?name={quote(payload, safe='')}"
    return ("GET", url, {}, None)


def make_gateway(tmpdir):
    scope = {
        "program_name": "SQLi engine test",
        "platform": "self_hosted_lab",
        "confirmed_by_user": True,
        "in_scope": [{"type": "ip", "value": "127.0.0.1"}],
        "out_of_scope": [],
        "allowed_technique_tags": ["SQLI_MANUAL"],
        "banned_technique_tags": [],
        "rate_limit": {"requests_per_second": 1000},
        "data_handling_rules": "n/a",
        "raw_program_text": "fixture",
    }
    path = Path(tmpdir) / "scope.json"
    path.write_text(json.dumps(scope))
    return PolicyGateway(path, evidence_dir=Path(tmpdir) / "evidence")


def _make_db():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.create_function("sleep", 1, lambda n: (time.sleep(n), 0)[1])
    conn.execute("CREATE TABLE users (id INTEGER, name TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'alice')")
    conn.execute("INSERT INTO users VALUES (2, 'bob')")
    conn.commit()
    return conn


class VulnerableLoginHandler(BaseHTTPRequestHandler):
    """Mirrors the real-world shape found while validating this engine
    against Juice Shop: a login endpoint whose injectable field is a JSON
    POST body field, not a URL query param - naive string-concatenated
    query, a real, exploitable injection."""

    db = None

    def log_message(self, *a):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(length))
        name = data.get("name", "")
        query = f"SELECT id, name FROM users WHERE name = '{name}'"
        try:
            rows = self.__class__.db.execute(query).fetchall()
            if rows:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"authenticated": True, "rows": rows}).encode())
            else:
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b"Invalid credentials")
        except sqlite3.Error as e:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(str(e).encode())


class VulnerableSqlHandler(BaseHTTPRequestHandler):
    """Naive string-concatenated query - a real, exploitable injection."""

    db = None  # set per-test via class attribute

    def log_message(self, *a):
        pass

    def do_GET(self):
        qs = parse_qs(urlparse(self.path).query)
        name = qs.get("name", [""])[0]
        query = f"SELECT id, name FROM users WHERE name = '{name}'"
        try:
            rows = self.__class__.db.execute(query).fetchall()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"rows": rows}).encode())
        except sqlite3.Error as e:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(str(e).encode())


class SecureSqlHandler(BaseHTTPRequestHandler):
    """Parameterized query - the correct fix."""

    db = None

    def log_message(self, *a):
        pass

    def do_GET(self):
        qs = parse_qs(urlparse(self.path).query)
        name = qs.get("name", [""])[0]
        try:
            rows = self.__class__.db.execute(
                "SELECT id, name FROM users WHERE name = ?", (name,)
            ).fetchall()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"rows": rows}).encode())
        except sqlite3.Error as e:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(str(e).encode())


class BooleanBlindTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(self.tmp)

    def _start(self, handler_cls):
        handler_cls.db = _make_db()
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, port

    def test_vulnerable_query_is_detected(self):
        server, port = self._start(VulnerableSqlHandler)
        try:
            client = TesterHttpClient(self.gw, "sqli-vuln-bool", Path(self.tmp) / "evidence")

            def build_request(payload):
                return _search_request(port, payload)

            finding = test_boolean_blind(
                client, build_request,
                true_payload="nonexistent' OR '1'='1",
                false_payload="nonexistent' OR '1'='2",
                technique_tags={"SQLI_MANUAL"},
            )
            self.assertEqual(finding.verdict, "likely_vulnerable")
            # Confirm the underlying reality: true payload returned both
            # rows, false payload returned none - not just "some diff".
            true_data = json.loads(finding.true_result.body)
            false_data = json.loads(finding.false_result.body)
            self.assertEqual(len(true_data["rows"]), 2)
            self.assertEqual(len(false_data["rows"]), 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_secure_query_is_not_flagged(self):
        server, port = self._start(SecureSqlHandler)
        try:
            client = TesterHttpClient(self.gw, "sqli-secure-bool", Path(self.tmp) / "evidence")

            def build_request(payload):
                return _search_request(port, payload)

            finding = test_boolean_blind(
                client, build_request,
                true_payload="nonexistent' OR '1'='1",
                false_payload="nonexistent' OR '1'='2",
                technique_tags={"SQLI_MANUAL"},
            )
            self.assertEqual(finding.verdict, "likely_safe")
            true_data = json.loads(finding.true_result.body)
            false_data = json.loads(finding.false_result.body)
            self.assertEqual(len(true_data["rows"]), 0)
            self.assertEqual(len(false_data["rows"]), 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_post_body_login_injection_is_detected(self):
        """The real-world gap this engine was fixed for: an injectable
        field in a POST JSON body (e.g. a login form), not a URL query
        param - mirrors Juice Shop's actual classic login SQLi shape,
        found while validating this engine against the live instance."""
        server, port = self._start(VulnerableLoginHandler)
        try:
            client = TesterHttpClient(self.gw, "sqli-vuln-postbody", Path(self.tmp) / "evidence")

            def build_request(payload):
                return (
                    "POST", f"http://127.0.0.1:{port}/login", {"Content-Type": "application/json"},
                    json.dumps({"name": payload}),
                )

            finding = test_boolean_blind(
                client, build_request,
                true_payload="nonexistent' OR '1'='1",
                false_payload="nonexistent' OR '1'='2",
                technique_tags={"SQLI_MANUAL"},
            )
            self.assertEqual(finding.verdict, "likely_vulnerable")
            self.assertEqual(finding.true_result.status, 200)
            self.assertEqual(finding.false_result.status, 401)
        finally:
            server.shutdown()
            server.server_close()


class TimeBlindTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(self.tmp)

    def _start(self, handler_cls):
        handler_cls.db = _make_db()
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, port

    def test_vulnerable_query_delay_is_detected(self):
        server, port = self._start(VulnerableSqlHandler)
        try:
            client = TesterHttpClient(self.gw, "sqli-vuln-time", Path(self.tmp) / "evidence")

            def build_request(payload):
                return _search_request(port, payload)

            finding = test_time_blind(
                client, build_request,
                harmless_payload="nonexistent",
                delay_payloads=["nonexistent' OR sleep(3)-- "],
                technique_tags={"SQLI_MANUAL"},
                delay_seconds=3,
            )
            self.assertEqual(finding.verdict, "likely_vulnerable")
        finally:
            server.shutdown()
            server.server_close()

    def test_secure_query_no_delay(self):
        server, port = self._start(SecureSqlHandler)
        try:
            client = TesterHttpClient(self.gw, "sqli-secure-time", Path(self.tmp) / "evidence")

            def build_request(payload):
                return _search_request(port, payload)

            finding = test_time_blind(
                client, build_request,
                harmless_payload="nonexistent",
                delay_payloads=["nonexistent' OR sleep(3)-- "],
                technique_tags={"SQLI_MANUAL"},
                delay_seconds=3,
            )
            self.assertEqual(finding.verdict, "likely_safe")
        finally:
            server.shutdown()
            server.server_close()

    def test_tries_multiple_db_dialects_and_stops_at_first_match(self):
        server, port = self._start(VulnerableSqlHandler)
        try:
            client = TesterHttpClient(self.gw, "sqli-vuln-multi", Path(self.tmp) / "evidence")

            def build_request(payload):
                return _search_request(port, payload)

            # First payload is wrong dialect (postgres pg_sleep doesn't
            # exist in our sqlite function set and will just 500/no-op),
            # second is the correct sqlite-registered sleep() - confirms
            # the engine tries candidates in order and reports the one
            # that actually worked.
            finding = test_time_blind(
                client, build_request,
                harmless_payload="nonexistent",
                delay_payloads=[
                    "nonexistent' OR pg_sleep(3)-- ",
                    "nonexistent' OR sleep(3)-- ",
                ],
                technique_tags={"SQLI_MANUAL"},
                delay_seconds=3,
            )
            self.assertEqual(finding.verdict, "likely_vulnerable")
            self.assertIn("sleep(3)", finding.reasons[0])
            self.assertNotIn("pg_sleep", finding.reasons[0])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
