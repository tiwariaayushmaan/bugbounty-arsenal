"""
Tests for engines/diffing.py - the core judgment layer. Pure data tests,
no network needed.

    python3 -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engines.diffing import capture_baseline, diff
from testing.http_client import HttpResult


def make_result(status=200, body=b"hello world", elapsed_ms=50.0):
    return HttpResult(
        status=status, headers={}, body=body,
        evidence_path=Path("/dev/null"), elapsed_ms=elapsed_ms,
    )


class DiffEngineTests(unittest.TestCase):
    def test_identical_response_is_not_interesting(self):
        baseline = capture_baseline(make_result())
        result = diff(baseline, make_result())
        self.assertFalse(result.interesting)
        self.assertEqual(result.reasons, [])

    def test_status_change_is_flagged(self):
        baseline = capture_baseline(make_result(status=200))
        result = diff(baseline, make_result(status=500))
        self.assertTrue(result.interesting)
        self.assertTrue(result.status_changed)
        self.assertIn("status changed 200 -> 500", result.reasons[0])

    def test_small_length_change_within_threshold_is_not_flagged(self):
        baseline = capture_baseline(make_result(body=b"x" * 1000))
        result = diff(baseline, make_result(body=b"x" * 1010))  # 1% change
        self.assertFalse(result.interesting)

    def test_large_length_change_is_flagged(self):
        baseline = capture_baseline(make_result(body=b"x" * 1000))
        result = diff(baseline, make_result(body=b"x" * 1500))  # 50% change
        self.assertTrue(result.interesting)
        self.assertEqual(result.length_delta, 500)

    def test_timing_anomaly_flagged_for_slow_response(self):
        baseline = capture_baseline(make_result(elapsed_ms=100))
        result = diff(baseline, make_result(elapsed_ms=3000))
        self.assertTrue(result.interesting)
        self.assertTrue(result.timing_anomaly)
        self.assertAlmostEqual(result.timing_delta_ms, 2900, delta=1)

    def test_timing_within_threshold_not_flagged(self):
        baseline = capture_baseline(make_result(elapsed_ms=100))
        result = diff(baseline, make_result(elapsed_ms=900))
        self.assertFalse(result.timing_anomaly)
        self.assertFalse(result.interesting)

    def test_new_sql_error_signature_is_flagged(self):
        baseline = capture_baseline(make_result(body=b"normal page"))
        result = diff(
            baseline,
            make_result(body=b"You have an error in your SQL syntax near line 1"),
        )
        self.assertTrue(result.interesting)
        self.assertTrue(result.new_error_signatures)

    def test_error_signature_present_in_baseline_too_is_not_new(self):
        err_body = b"Traceback (most recent call last): some generic error page"
        baseline = capture_baseline(make_result(body=err_body))
        result = diff(baseline, make_result(body=err_body))
        self.assertEqual(result.new_error_signatures, [])

    def test_payload_reflection_is_flagged(self):
        baseline = capture_baseline(make_result(body=b"<p>Welcome</p>"))
        result = diff(
            baseline,
            make_result(body=b"<p>Welcome <script>alert(1)</script></p>"),
            payload="<script>alert(1)</script>",
        )
        self.assertTrue(result.interesting)
        self.assertTrue(result.payload_reflected)
        self.assertEqual(result.reflected_payload, "<script>alert(1)</script>")

    def test_payload_already_present_in_baseline_is_not_counted_as_reflected(self):
        payload = "normal-word"
        baseline = capture_baseline(make_result(body=b"contains normal-word already"))
        result = diff(baseline, make_result(body=b"contains normal-word already"), payload=payload)
        self.assertFalse(result.payload_reflected)

    def test_multiple_reasons_can_combine(self):
        baseline = capture_baseline(make_result(status=200, body=b"ok", elapsed_ms=50))
        result = diff(
            baseline,
            make_result(status=500, body=b"SQL syntax error occurred here", elapsed_ms=50),
        )
        self.assertTrue(result.status_changed)
        self.assertTrue(result.new_error_signatures)
        self.assertGreaterEqual(len(result.reasons), 2)


if __name__ == "__main__":
    unittest.main()
