"""
Tests for recon/run_recon.py's filter_outputs - the function that re-filters
reconftw's raw output through the gateway before triage ever sees it.

Covers the real bug found during the first Juice Shop run: reconftw's
canonical "all live web targets" file is webs/webs_all.txt (webs.txt alone
is only populated during subdomain enumeration and can be empty for a
plain web-mode run against one host), so the filter must prefer
webs_all.txt and only fall back to webs.txt when it's empty - matching
reconftw's own fallback logic in modules/web.sh.

    python3 -m unittest discover -s tests -v
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gateway.policy_gateway import PolicyGateway
from recon.run_recon import filter_outputs


def make_gateway(tmpdir):
    scope = {
        "program_name": "Filter outputs test",
        "platform": "other",
        "confirmed_by_user": True,
        "in_scope": [{"type": "ip", "value": "127.0.0.1"}],
        "out_of_scope": [{"type": "domain", "value": "evil.example.com"}],
        "allowed_technique_tags": ["RECON_PASSIVE"],
        "banned_technique_tags": [],
        "rate_limit": {"requests_per_second": 1000},
        "data_handling_rules": "n/a",
        "raw_program_text": "fixture",
    }
    path = Path(tmpdir) / "scope.json"
    path.write_text(json.dumps(scope))
    return PolicyGateway(path, evidence_dir=Path(tmpdir) / "evidence")


class FilterOutputsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(self.tmp)
        self.recon_root = Path(self.tmp) / "reconftw-output" / "127.0.0.1"
        self.evidence_dir = Path(self.tmp) / "evidence_out"
        self.evidence_dir.mkdir(parents=True)

    def test_prefers_webs_all_txt_over_empty_webs_txt(self):
        """Regression test: a plain web-mode run leaves webs.txt empty but
        populates webs_all.txt - the filter must read the populated file."""
        webs_dir = self.recon_root / "webs"
        webs_dir.mkdir(parents=True)
        (webs_dir / "webs.txt").write_text("")  # empty, as in a real web-mode run
        (webs_dir / "webs_all.txt").write_text("http://127.0.0.1:3000\n")

        filter_outputs(self.gw, self.recon_root, self.evidence_dir)

        out = self.evidence_dir / "in_scope_webs_webs.txt"
        self.assertTrue(out.exists())
        self.assertEqual(out.read_text().strip(), "http://127.0.0.1:3000")

    def test_falls_back_to_webs_txt_when_webs_all_is_empty(self):
        webs_dir = self.recon_root / "webs"
        webs_dir.mkdir(parents=True)
        (webs_dir / "webs.txt").write_text("http://127.0.0.1:8080\n")
        (webs_dir / "webs_all.txt").write_text("")

        filter_outputs(self.gw, self.recon_root, self.evidence_dir)

        out = self.evidence_dir / "in_scope_webs_webs.txt"
        self.assertEqual(out.read_text().strip(), "http://127.0.0.1:8080")

    def test_out_of_scope_hosts_are_dropped_from_webs_all(self):
        webs_dir = self.recon_root / "webs"
        webs_dir.mkdir(parents=True)
        (webs_dir / "webs_all.txt").write_text(
            "http://127.0.0.1:3000\nhttp://evil.example.com\n"
        )

        filter_outputs(self.gw, self.recon_root, self.evidence_dir)

        out = self.evidence_dir / "in_scope_webs_webs.txt"
        self.assertEqual(out.read_text().strip(), "http://127.0.0.1:3000")

    def test_missing_files_are_skipped_without_error(self):
        # Neither subdomains/ nor webs/ exist at all - must not raise.
        filter_outputs(self.gw, self.recon_root, self.evidence_dir)
        self.assertFalse((self.evidence_dir / "in_scope_webs_webs.txt").exists())
        self.assertFalse(
            (self.evidence_dir / "in_scope_subdomains_subdomains.txt").exists()
        )


if __name__ == "__main__":
    unittest.main()
