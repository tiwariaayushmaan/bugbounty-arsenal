"""
Blind SQL injection engine - boolean-based and time-based differential
detection, using engines/diffing.py as the judgment layer.

Both techniques are deliberately DB-agnostic in how they're invoked (the
caller supplies the actual payload strings, since the right syntax differs
by database engine) - this engine only decides how to interpret the
*comparison*, not which exact SQL dialect to use.

  - test_boolean_blind: sends a payload that makes the underlying query's
    WHERE clause always-true, and a second payload that makes it
    always-false (e.g. "x' OR '1'='1" vs "x' OR '1'='2"), through the SAME
    parameter. On an injectable, string-concatenated query, these produce
    genuinely different result sets (e.g. all rows vs zero rows); a
    properly parameterized query treats both as the same inert literal
    string and returns identical results either way.

  - test_time_blind: sends a payload designed to make the database itself
    pause for a specific duration if (and only if) the payload is actually
    interpreted as SQL rather than as inert data - the delay is measured
    via the response's wall-clock time, independent of the response body
    (so it also catches cases where the application returns no visible
    body difference at all, i.e. genuinely BLIND injection).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from engines.diffing import capture_baseline, diff
from testing.http_client import HttpResult, TesterHttpClient

DEFAULT_TIME_DELAY_SECONDS = 4
# Require the measured delay to be at least this fraction of the requested
# sleep duration before calling it a match - allows for request/response
# overhead without being so loose that ordinary network jitter counts.
TIME_MATCH_RATIO = 0.7


@dataclass
class SqliFinding:
    technique: str  # "boolean_blind" | "time_blind"
    verdict: str  # "likely_vulnerable" | "likely_safe" | "inconclusive"
    reasons: list = field(default_factory=list)
    true_result: HttpResult | None = None
    false_result: HttpResult | None = None
    baseline_result: HttpResult | None = None
    delayed_result: HttpResult | None = None


def test_boolean_blind(
    client: TesterHttpClient,
    build_request,  # Callable[[str], tuple[str, str, dict, bytes|str|None]]
    true_payload: str,
    false_payload: str,
    technique_tags: set,
) -> SqliFinding:
    """`build_request(payload)` returns (method, url, headers, body) with
    `payload` embedded wherever the injectable parameter actually lives -
    a URL query param, a POST JSON/form body field, a header, etc. Same
    pattern as engines/ssrf.py's build_request, and for the same reason:
    a real injectable parameter is just as likely to be in a POST body
    (e.g. a login form's email field) as in a URL query string, and an
    engine that only supports one of those shapes misses real bugs -
    confirmed directly: Juice Shop's own classic login SQLi lives in the
    POST body, not a query param, and an earlier URL-only version of this
    function could not express that test at all.
    """
    true_method, true_url, true_headers, true_body = build_request(true_payload)
    false_method, false_url, false_headers, false_body = build_request(false_payload)

    true_result = client.request(
        true_method, true_url, technique_tags, headers=true_headers, body=true_body,
        note=f"Boolean-blind SQLi test: always-true payload {true_payload!r}",
    )
    false_result = client.request(
        false_method, false_url, technique_tags, headers=false_headers, body=false_body,
        note=f"Boolean-blind SQLi test: always-false payload {false_payload!r}",
    )

    baseline = capture_baseline(false_result)
    comparison = diff(baseline, true_result, length_delta_ratio_threshold=0.05)

    if comparison.status_changed or comparison.length_delta_ratio >= 0.05:
        verdict = "likely_vulnerable"
        reasons = [
            f"always-true and always-false payloads through the same "
            f"parameter produced different responses "
            f"({comparison.reasons}) - consistent with the payload being "
            f"interpreted as SQL logic, not treated as an inert literal "
            f"string value"
        ]
    else:
        verdict = "likely_safe"
        reasons = [
            "always-true and always-false payloads produced identical "
            "responses - consistent with a parameterized query treating "
            "the payload as a literal value"
        ]

    return SqliFinding(
        technique="boolean_blind", verdict=verdict, reasons=reasons,
        true_result=true_result, false_result=false_result,
    )


def test_time_blind(
    client: TesterHttpClient,
    build_request,  # Callable[[str], tuple[str, str, dict, bytes|str|None]]
    harmless_payload: str,
    delay_payloads: list,  # list of candidate DB-specific delay payload strings
    technique_tags: set,
    delay_seconds: int = DEFAULT_TIME_DELAY_SECONDS,
) -> SqliFinding:
    """Tries each payload in `delay_payloads` (different DB engines need
    different syntax - MySQL SLEEP(), PostgreSQL pg_sleep(), MSSQL WAITFOR
    DELAY, etc.) through the same parameter, until one produces a response
    delayed by approximately `delay_seconds`. Stops at the first match
    (no need to try the rest once one DB-specific syntax is confirmed to
    work) and reports that one; if none match, reports on the last one
    tried with a combined summary of all attempts.

    `build_request(payload)` returns (method, url, headers, body) - see
    test_boolean_blind's docstring for why this is a single callable
    rather than separate URL/method/body parameters.
    """
    b_method, b_url, b_headers, b_body = build_request(harmless_payload)
    baseline_result = client.request(
        b_method, b_url, technique_tags, headers=b_headers, body=b_body,
        note=f"Time-blind SQLi baseline: harmless payload {harmless_payload!r}",
    )
    baseline = capture_baseline(baseline_result)
    threshold_ms = delay_seconds * 1000 * TIME_MATCH_RATIO

    attempts = []
    for payload in delay_payloads:
        d_method, d_url, d_headers, d_body = build_request(payload)
        delayed_result = client.request(
            d_method, d_url, technique_tags, headers=d_headers, body=d_body,
            note=f"Time-blind SQLi test: delay payload {payload!r} "
                 f"(expecting ~{delay_seconds}s delay if injectable)",
        )
        comparison = diff(baseline, delayed_result, timing_threshold_ms=threshold_ms)
        attempts.append((payload, comparison.timing_delta_ms))

        if comparison.timing_anomaly:
            return SqliFinding(
                technique="time_blind",
                verdict="likely_vulnerable",
                reasons=[
                    f"payload {payload!r} delayed the response by "
                    f"{comparison.timing_delta_ms:.0f}ms versus baseline, "
                    f"consistent with a {delay_seconds}s SQL-level sleep "
                    f"actually executing server-side - the delay tracks "
                    f"the requested SQL sleep duration, not generic "
                    f"network/server latency"
                ],
                baseline_result=baseline_result,
                delayed_result=delayed_result,
            )

    return SqliFinding(
        technique="time_blind",
        verdict="likely_safe",
        reasons=[
            f"none of {len(delay_payloads)} DB-specific delay payload(s) "
            f"produced a timing delay matching the requested "
            f"{delay_seconds}s (deltas observed: "
            f"{[f'{p!r}:{d:.0f}ms' for p, d in attempts]}) - either not "
            f"injectable, or the database engine in use needs a different "
            f"delay syntax than what was tried"
        ],
        baseline_result=baseline_result,
    )
