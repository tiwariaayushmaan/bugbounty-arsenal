"""
Tests for engines/oob.py.

Two kinds of tests:
  - Policy/plumbing tests (always run): scope enforcement, missing-binary
    handling - no network required.
  - A real integration test against the live public interactsh
    infrastructure (network required, marked and skippable) - proves the
    engine actually detects a real DNS/HTTP callback end to end, not just
    that its Python plumbing is self-consistent.

    python3 -m unittest discover -s tests -v
    SKIP_OOB_NETWORK_TEST=1 python3 -m unittest discover -s tests -v   # offline
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engines.oob import OOBSession, OOBSessionError
from gateway.policy_gateway import PolicyGateway, PolicyViolation


def make_gateway(tmpdir, allowed_tags):
    scope = {
        "program_name": "OOB engine test",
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


class OOBPolicyTests(unittest.TestCase):
    def test_construction_blocked_without_required_tags(self):
        tmp = tempfile.mkdtemp()
        gw = make_gateway(tmp, allowed_tags=["OUT_OF_BAND_TESTING"])  # missing third-party tag
        with self.assertRaises(PolicyViolation) as cm:
            OOBSession(gw, evidence_dir=Path(tmp) / "oob")
        self.assertIn("THIRD_PARTY_SERVICE_TESTING", str(cm.exception))

    def test_construction_blocked_with_neither_tag(self):
        tmp = tempfile.mkdtemp()
        gw = make_gateway(tmp, allowed_tags=["IDOR_TESTING"])
        with self.assertRaises(PolicyViolation):
            OOBSession(gw, evidence_dir=Path(tmp) / "oob")

    def test_missing_binary_raises_clear_error(self):
        tmp = tempfile.mkdtemp()
        gw = make_gateway(
            tmp, allowed_tags=["OUT_OF_BAND_TESTING", "THIRD_PARTY_SERVICE_TESTING"]
        )
        with self.assertRaises(OOBSessionError) as cm:
            OOBSession(gw, evidence_dir=Path(tmp) / "oob", binary="definitely-not-a-real-binary")
        self.assertIn("not found on PATH", str(cm.exception))


@unittest.skipIf(
    shutil.which("interactsh-client") is None,
    "interactsh-client not installed",
)
@unittest.skipIf(
    os.environ.get("SKIP_OOB_NETWORK_TEST"),
    "SKIP_OOB_NETWORK_TEST set - skipping live network test",
)
class OOBRealInteractionTests(unittest.TestCase):
    """Uses the real, live public interactsh infrastructure - requires
    outbound network access. This is deliberate: a mocked subprocess test
    would only prove the Python parsing logic is self-consistent, not that
    this actually detects a real callback, which is the entire point of
    an OOB engine."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.gw = make_gateway(
            self.tmp, allowed_tags=["OUT_OF_BAND_TESTING", "THIRD_PARTY_SERVICE_TESTING"]
        )

    def test_real_dns_interaction_is_detected(self):
        with OOBSession(self.gw, evidence_dir=Path(self.tmp) / "oob", pool_size=2) as oob:
            host = oob.get_host()
            self.assertTrue(host.endswith((".oast.pro", ".oast.live", ".oast.site",
                                            ".oast.online", ".oast.fun", ".oast.me")))

            # Trigger a real DNS lookup against our own generated domain -
            # simulates what a vulnerable target would do if it resolved
            # an attacker-controlled hostname embedded in a payload.
            import socket
            try:
                socket.gethostbyname(host)
            except socket.gaierror:
                pass  # resolution failing is fine - the query itself is what interactsh sees

            hit = oob.wait_for_interaction(host, timeout=20)
            self.assertIsNotNone(hit, "no interaction received from the live interactsh server")
            self.assertEqual(hit.protocol, "dns")

    def test_real_http_interaction_is_detected(self):
        with OOBSession(self.gw, evidence_dir=Path(self.tmp) / "oob", pool_size=2) as oob:
            host = oob.get_host()
            try:
                urllib.request.urlopen(f"http://{host}/pipeline-oob-test", timeout=5)
            except Exception:
                pass  # the interactsh server returns something odd/non-standard; fine
            # An HTTP fetch triggers a DNS lookup first - filter specifically
            # for the "http" interaction rather than matching whichever
            # interaction (DNS or HTTP) happens to arrive first.
            hit = oob.wait_for_interaction(host, timeout=20, protocol="http")
            self.assertIsNotNone(hit)
            self.assertEqual(hit.protocol, "http")
            self.assertIn("pipeline-oob-test", hit.raw_request)

    def test_second_payload_from_same_pool_is_independent(self):
        """Real bug found via this exact test during development: waiting
        on host1 (which never arrives) was silently discarding host2's
        interaction if it happened to arrive during that wait, because the
        original implementation read-and-discarded non-matching
        interactions rather than retaining them. Fixed by accumulating
        every interaction ever seen in a claimable buffer (see
        OOBSession._all_interactions) rather than treating a poll() read
        as a one-shot, use-it-or-lose-it event. See
        test_interaction_is_not_lost_if_seen_during_a_different_waits
        below for a faster, more deterministic reproduction of the same bug."""
        with OOBSession(self.gw, evidence_dir=Path(self.tmp) / "oob", pool_size=2) as oob:
            host1 = oob.get_host()
            host2 = oob.get_host()
            self.assertNotEqual(host1, host2)

            import socket
            try:
                socket.gethostbyname(host2)
            except socket.gaierror:
                pass

            # host1 was never touched - waiting for it should time out, not
            # false-positive on host2's interaction.
            hit1 = oob.wait_for_interaction(host1, timeout=8, poll_interval=1)
            self.assertIsNone(hit1)
            hit2 = oob.wait_for_interaction(host2, timeout=40)
            self.assertIsNotNone(hit2)

    def test_interaction_is_not_lost_if_seen_during_a_different_hosts_wait(self):
        """Deterministic regression test for the same bug as above, without
        depending on real network race timing: manually inject an
        interaction for host2 into the accumulated buffer (bypassing the
        subprocess entirely) WHILE simulating what wait_for_interaction(host1)
        does internally, then confirm wait_for_interaction(host2) still
        finds it afterward."""
        with OOBSession(self.gw, evidence_dir=Path(self.tmp) / "oob", pool_size=2) as oob:
            host1 = oob.get_host()
            host2 = oob.get_host()

            # Simulate host2's interaction having already arrived and been
            # read by some earlier poll()/wait call, without touching the
            # real subprocess/network at all.
            from engines.oob import Interaction
            oob._all_interactions.append(
                Interaction(
                    protocol="dns", unique_id=host2.split(".")[0],
                    raw_request="", raw_response="", remote_address="1.2.3.4",
                    timestamp="now", raw={},
                )
            )

            # Waiting for host1 (never arrives) must not consume/discard
            # host2's already-buffered interaction.
            hit1 = oob.wait_for_interaction(host1, timeout=2, poll_interval=0.5)
            self.assertIsNone(hit1)

            hit2 = oob.wait_for_interaction(host2, timeout=2, poll_interval=0.5)
            self.assertIsNotNone(hit2)
            self.assertEqual(hit2.unique_id, host2.split(".")[0])


if __name__ == "__main__":
    unittest.main()
