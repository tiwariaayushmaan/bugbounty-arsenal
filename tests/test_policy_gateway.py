"""
Tests for the policy gateway. Pure stdlib unittest - run with:

    python3 -m unittest discover -s tests -v

These exist because the gateway is the one piece of this project where a
bug has real consequences (testing an out-of-scope host, or using a banned
technique). Keep this suite green before ever pointing the pipeline at a
real program.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gateway.policy_gateway import PolicyGateway, PolicyViolation
from gateway.scope_loader import ScopeValidationError, load_scope


def make_scope_file(tmpdir, **overrides):
    base = {
        "program_name": "Test Program",
        "platform": "self_hosted_lab",
        "confirmed_by_user": True,
        "confirmed_at": "2026-01-01T00:00:00Z",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
        "in_scope": [
            {"type": "domain", "value": "app.example.com"},
            {"type": "wildcard", "value": "*.staging.example.com"},
        ],
        "out_of_scope": [
            {"type": "domain", "value": "payments.app.example.com", "notes": "excluded"},
        ],
        "allowed_technique_tags": ["XSS_TESTING", "IDOR_TESTING"],
        "banned_technique_tags": ["SQLI_AUTOMATED_TOOL", "DOS_LOAD_TESTING"],
        "rate_limit": {"requests_per_second": 1000},
        "data_handling_rules": "none needed for test",
        "raw_program_text": "test fixture",
    }
    base.update(overrides)
    path = Path(tmpdir) / "scope.json"
    path.write_text(json.dumps(base))
    return path


class HostScopeTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.evidence_dir = Path(self.tmpdir) / "evidence"

    def _gateway(self, **overrides):
        scope_path = make_scope_file(self.tmpdir, **overrides)
        return PolicyGateway(scope_path, evidence_dir=self.evidence_dir)

    def test_exact_domain_in_scope_is_allowed(self):
        gw = self._gateway()
        gw.check_host("app.example.com")  # should not raise

    def test_unknown_domain_is_denied(self):
        gw = self._gateway()
        with self.assertRaises(PolicyViolation):
            gw.check_host("evil.com")

    def test_wildcard_matches_subdomain(self):
        gw = self._gateway()
        gw.check_host("api.staging.example.com")  # should not raise

    def test_wildcard_does_not_match_bare_apex(self):
        gw = self._gateway()
        with self.assertRaises(PolicyViolation):
            gw.check_host("staging.example.com")

    def test_out_of_scope_overrides_everything(self):
        gw = self._gateway()
        with self.assertRaises(PolicyViolation):
            gw.check_host("payments.app.example.com")

    def test_case_insensitive_matching(self):
        gw = self._gateway()
        gw.check_host("APP.EXAMPLE.COM")  # should not raise


class CidrScopeTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.evidence_dir = Path(self.tmpdir) / "evidence"

    def _gateway(self, **overrides):
        scope_path = make_scope_file(self.tmpdir, **overrides)
        return PolicyGateway(scope_path, evidence_dir=self.evidence_dir)

    def test_ip_within_cidr_range_is_in_scope(self):
        gw = self._gateway(
            in_scope=[{"type": "ip_range", "value": "10.20.0.0/16"}],
        )
        gw.check_host("10.20.5.200")  # should not raise

    def test_ip_outside_cidr_range_is_denied(self):
        gw = self._gateway(
            in_scope=[{"type": "ip_range", "value": "10.20.0.0/16"}],
        )
        with self.assertRaises(PolicyViolation):
            gw.check_host("10.21.0.1")

    def test_cidr_boundary_addresses(self):
        gw = self._gateway(
            in_scope=[{"type": "ip_range", "value": "192.168.1.0/24"}],
        )
        gw.check_host("192.168.1.0")    # network address - in range
        gw.check_host("192.168.1.255")  # broadcast address - in range
        with self.assertRaises(PolicyViolation):
            gw.check_host("192.168.2.0")

    def test_domain_name_never_matches_an_ip_range(self):
        """A domain is never treated as being 'inside' an IP range, even if
        it currently resolves there - scope checks are string/IP-literal
        based, not DNS-resolution based (see policy_gateway.py docstring on
        why: avoids DNS-rebinding / TOCTOU scope bypass)."""
        gw = self._gateway(
            in_scope=[{"type": "ip_range", "value": "10.0.0.0/8"}],
        )
        with self.assertRaises(PolicyViolation):
            gw.check_host("app.example.com")

    def test_malformed_cidr_in_scope_file_matches_nothing_rather_than_crashing(self):
        gw = self._gateway(
            in_scope=[{"type": "ip_range", "value": "not-a-cidr"}],
        )
        with self.assertRaises(PolicyViolation):
            gw.check_host("10.0.0.1")

    def test_ipv6_host_does_not_match_ipv4_range(self):
        gw = self._gateway(
            in_scope=[{"type": "ip_range", "value": "10.0.0.0/8"}],
        )
        with self.assertRaises(PolicyViolation):
            gw.check_host("::1")


class TechniqueScopeTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.evidence_dir = Path(self.tmpdir) / "evidence"

    def _gateway(self, **overrides):
        scope_path = make_scope_file(self.tmpdir, **overrides)
        return PolicyGateway(scope_path, evidence_dir=self.evidence_dir)

    def test_allowed_technique_passes(self):
        gw = self._gateway()
        gw.check_techniques({"XSS_TESTING"})  # should not raise

    def test_banned_technique_is_denied_even_if_not_listed_as_allowed(self):
        gw = self._gateway()
        with self.assertRaises(PolicyViolation):
            gw.check_techniques({"SQLI_AUTOMATED_TOOL"})

    def test_technique_not_in_allow_list_is_denied_by_default(self):
        gw = self._gateway()
        with self.assertRaises(PolicyViolation):
            gw.check_techniques({"SSRF_TESTING"})  # never mentioned -> deny by default

    def test_overlap_between_allowed_and_banned_fails_to_load(self):
        with self.assertRaises(ScopeValidationError):
            self._gateway(
                allowed_technique_tags=["XSS_TESTING"],
                banned_technique_tags=["XSS_TESTING"],
            )


class ConfirmationGateTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.evidence_dir = Path(self.tmpdir) / "evidence"

    def test_unconfirmed_scope_blocks_gateway_construction(self):
        scope_path = make_scope_file(self.tmpdir, confirmed_by_user=False)
        with self.assertRaises(ScopeValidationError):
            PolicyGateway(scope_path, evidence_dir=self.evidence_dir)


class RateLimitTests(unittest.TestCase):
    def test_rate_limiter_enforces_minimum_interval(self):
        import time

        tmpdir = tempfile.mkdtemp()
        scope_path = make_scope_file(tmpdir, rate_limit={"requests_per_second": 20})
        gw = PolicyGateway(scope_path, evidence_dir=Path(tmpdir) / "evidence")

        start = time.monotonic()
        for _ in range(5):
            gw.wait_for_rate_limit()
        elapsed = time.monotonic() - start
        # 5 calls at 20 req/s -> at least 4 * 0.05s = 0.2s of enforced spacing
        self.assertGreaterEqual(elapsed, 0.19)


class AuditLogTests(unittest.TestCase):
    def test_decisions_are_logged(self):
        tmpdir = tempfile.mkdtemp()
        scope_path = make_scope_file(tmpdir)
        evidence_dir = Path(tmpdir) / "evidence"
        gw = PolicyGateway(scope_path, evidence_dir=evidence_dir)

        gw.check_host("app.example.com")
        try:
            gw.check_host("evil.com")
        except PolicyViolation:
            pass

        log_path = evidence_dir / "audit.log.jsonl"
        self.assertTrue(log_path.exists())
        lines = log_path.read_text().strip().splitlines()
        self.assertEqual(len(lines), 2)
        entries = [json.loads(l) for l in lines]
        self.assertTrue(entries[0]["allowed"])
        self.assertFalse(entries[1]["allowed"])


if __name__ == "__main__":
    unittest.main()
