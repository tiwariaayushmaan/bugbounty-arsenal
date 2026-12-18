"""
Tests for recon planning (recon/planner.py). Pure logic - no tool is run.

    python3 -m unittest discover -s tests -v
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gateway.policy_gateway import PolicyGateway
from recon.planner import (
    ReconPlanError,
    extract_host,
    partition_hosts,
    plan_recon,
)

ALL_RECON_TAGS = [
    "RECON_PASSIVE",
    "RECON_ACTIVE",
    "DIR_FUZZING",
    "PARAM_FUZZING",
    "PORT_SCANNING",
    "AUTOMATED_SCANNER_GENERIC",
    "THIRD_PARTY_SERVICE_TESTING",
]


def make_gateway(tmpdir, **overrides):
    base = {
        "program_name": "Recon Test",
        "platform": "other",
        "confirmed_by_user": True,
        "in_scope": [
            {"type": "wildcard", "value": "*.example.com"},
            {"type": "domain", "value": "example.com"},
            {"type": "domain", "value": "single.other.test"},
        ],
        "out_of_scope": [
            {"type": "domain", "value": "payments.example.com"},
            {"type": "wildcard", "value": "*.internal.example.com"},
        ],
        "allowed_technique_tags": ALL_RECON_TAGS,
        "banned_technique_tags": ["DOS_LOAD_TESTING"],
        "rate_limit": {"requests_per_second": 7.9, "concurrent_connections": 2},
        "data_handling_rules": "n/a",
        "raw_program_text": "fixture",
    }
    base.update(overrides)
    path = Path(tmpdir) / "scope.json"
    path.write_text(json.dumps(base))
    return PolicyGateway(path, evidence_dir=Path(tmpdir) / "evidence")


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def plan(self, gw, mode, target, **kw):
        return plan_recon(
            gw, mode, target, output_dir="/out", oos_file="/oos.txt", list_file="/list.txt"
        )

    def test_wildcard_recon_builds_expected_command(self):
        gw = make_gateway(self.tmp)
        p = self.plan(gw, "recon", "example.com")
        self.assertEqual(p.kind, "wildcard")
        self.assertEqual(
            p.argv,
            ["-d", "example.com", "-r", "-q", "7", "--adaptive-rate",
             "-o", "/out", "-x", "/oos.txt"],
        )
        self.assertEqual(p.oos_lines, ["payments.example.com", "*.internal.example.com"])

    def test_wildcard_without_apex_in_scope_is_blocked(self):
        gw = make_gateway(
            self.tmp,
            in_scope=[{"type": "wildcard", "value": "*.example.com"}],
        )
        with self.assertRaises(ReconPlanError) as cm:
            self.plan(gw, "passive", "example.com")
        self.assertIn("apex", str(cm.exception))

    def test_banned_or_unlisted_technique_blocks_mode(self):
        gw = make_gateway(
            self.tmp,
            allowed_technique_tags=[
                "RECON_PASSIVE", "RECON_ACTIVE", "THIRD_PARTY_SERVICE_TESTING"
            ],
        )
        self.plan(gw, "subdomains", "example.com")  # allowed
        with self.assertRaises(ReconPlanError):
            self.plan(gw, "recon", "example.com")  # needs more tags

    def test_subdomains_mode_requires_third_party_permission(self):
        gw = make_gateway(
            self.tmp, allowed_technique_tags=["RECON_PASSIVE", "RECON_ACTIVE"]
        )
        with self.assertRaises(ReconPlanError):
            # subdomains mode touches third-party S3 infra (s3scanner) and
            # optionally GitHub/GitLab search APIs - must be explicitly
            # permitted, not just RECON_ACTIVE.
            self.plan(gw, "subdomains", "example.com")

    def test_passive_mode_requires_third_party_permission(self):
        gw = make_gateway(
            self.tmp,
            allowed_technique_tags=["RECON_PASSIVE", "RECON_ACTIVE"],
            banned_technique_tags=["THIRD_PARTY_SERVICE_TESTING"],
        )
        with self.assertRaises(ReconPlanError):
            self.plan(gw, "passive", "example.com")

    def test_all_mode_needs_exploit_tags(self):
        gw = make_gateway(self.tmp)
        with self.assertRaises(ReconPlanError):
            self.plan(gw, "all", "example.com")

    def test_exact_domain_only_allows_web_mode(self):
        gw = make_gateway(self.tmp)
        with self.assertRaises(ReconPlanError):
            self.plan(gw, "subdomains", "single.other.test")
        p = self.plan(gw, "web", "single.other.test")
        self.assertEqual(p.list_file_lines, ["single.other.test"])
        self.assertIn("-l", p.argv)
        self.assertIn("-w", p.argv)

    def test_ip_asset_only_allows_web_mode(self):
        gw = make_gateway(
            self.tmp,
            in_scope=[{"type": "ip", "value": "127.0.0.1"}],
        )
        with self.assertRaises(ReconPlanError):
            self.plan(gw, "subdomains", "127.0.0.1")
        p = self.plan(gw, "web", "127.0.0.1")
        self.assertEqual(p.kind, "ip")
        self.assertEqual(p.list_file_lines, ["127.0.0.1"])
        self.assertIn("-l", p.argv)

    def test_unknown_target_and_mode_rejected(self):
        gw = make_gateway(self.tmp)
        with self.assertRaises(ReconPlanError):
            self.plan(gw, "recon", "evil.com")
        with self.assertRaises(ReconPlanError):
            self.plan(gw, "nope", "example.com")

    def test_ambiguous_target_requires_explicit_choice(self):
        gw = make_gateway(self.tmp)
        with self.assertRaises(ReconPlanError):
            self.plan(gw, "passive", None)

    def test_rate_limit_floor_is_at_least_one(self):
        gw = make_gateway(self.tmp, rate_limit={"requests_per_second": 0.2})
        p = self.plan(gw, "passive", "example.com")
        self.assertEqual(p.rate_limit_rps, 1)

    def test_required_headers_produce_warning(self):
        gw = make_gateway(
            self.tmp, required_headers=[{"name": "X-Bug-Bounty", "value": "me"}]
        )
        p = self.plan(gw, "passive", "example.com")
        self.assertTrue(any("X-Bug-Bounty" in w for w in p.warnings))


class HostFilterTests(unittest.TestCase):
    def test_extract_host_handles_urls_ports_and_blanks(self):
        self.assertEqual(extract_host("https://A.Example.com:8443/x"), "a.example.com")
        self.assertEqual(extract_host("b.example.com"), "b.example.com")
        self.assertIsNone(extract_host("   "))

    def test_partition_drops_out_of_scope_and_foreign_hosts(self):
        tmp = tempfile.mkdtemp()
        gw = make_gateway(tmp)
        kept, dropped = partition_hosts(
            gw,
            [
                "https://app.example.com",
                "payments.example.com",
                "x.internal.example.com",
                "evil.com",
                "",
            ],
        )
        self.assertEqual(kept, ["https://app.example.com"])
        self.assertEqual(
            dropped, ["payments.example.com", "x.internal.example.com", "evil.com"]
        )


if __name__ == "__main__":
    unittest.main()
