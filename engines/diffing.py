"""
Baseline capture + response diffing: the core judgment layer every engine
in this package builds on.

Rationale: without this, "testing" means a human eyeballs every single
response to notice whether something changed. This module makes that
judgment automatic and consistent - capture a clean baseline once, then
score any later response against it (status change, meaningful length
delta, new error strings, reflected payload, timing anomaly), and get back
a structured verdict with the specific reasons it's interesting (or isn't).

This is deliberately a heuristic, not a proof. A DiffResult with
interesting=True means "worth a closer, confirmed look" - it is not
itself evidence of a vulnerability. Treat it as triage, exactly like a
nuclei hit: something downstream (a human, or a confirmation engine like
engines/xss_confirm.py) still has to prove the actual exploit.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from testing.http_client import HttpResult

# Common substrings seen in server error pages / stack traces across
# several languages/frameworks and database engines. Intentionally broad
# and lowercase - a false positive here just means "look closer", not
# "this is definitely a bug".
ERROR_SIGNATURES = (
    "sql syntax",
    "mysql_fetch",
    "you have an error in your sql syntax",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query():",
    "postgresql.*error",
    "ora-01756",
    "ora-00933",
    "sqlite3.operationalerror",
    "sqlstate",
    "warning: mysql_",
    "valid mysql result",
    "microsoft ole db provider",
    "unhandled exception",
    "stack trace:",
    "traceback (most recent call last)",
    "nullpointerexception",
    "undefined method",
    "system.data.sqlclient",
    "at system.",
)

DEFAULT_TIMING_THRESHOLD_MS = 2000.0
DEFAULT_LENGTH_DELTA_RATIO = 0.15


@dataclass
class Baseline:
    status: int
    length: int
    elapsed_ms: float
    body_lower: str  # kept for error-signature/reflection checks, not persisted


@dataclass
class DiffResult:
    interesting: bool
    reasons: list = field(default_factory=list)
    status_changed: bool = False
    baseline_status: int = 0
    new_status: int = 0
    length_delta: int = 0
    length_delta_ratio: float = 0.0
    timing_delta_ms: float = 0.0
    timing_anomaly: bool = False
    new_error_signatures: list = field(default_factory=list)
    payload_reflected: bool = False
    reflected_payload: str | None = None


def capture_baseline(result: HttpResult) -> Baseline:
    """Snapshot a 'clean' response to diff later test responses against."""
    return Baseline(
        status=result.status,
        length=len(result.body),
        elapsed_ms=result.elapsed_ms,
        body_lower=result.body.decode(errors="replace").lower(),
    )


def _error_signatures_in(text_lower: str) -> list:
    return [sig for sig in ERROR_SIGNATURES if re.search(sig, text_lower)]


def diff(
    baseline: Baseline,
    result: HttpResult,
    payload: str | None = None,
    timing_threshold_ms: float = DEFAULT_TIMING_THRESHOLD_MS,
    length_delta_ratio_threshold: float = DEFAULT_LENGTH_DELTA_RATIO,
) -> DiffResult:
    """Score a test response against a previously captured baseline."""
    reasons = []
    body_lower = result.body.decode(errors="replace").lower()

    status_changed = result.status != baseline.status
    if status_changed:
        reasons.append(f"status changed {baseline.status} -> {result.status}")

    length = len(result.body)
    length_delta = length - baseline.length
    length_delta_ratio = (
        abs(length_delta) / baseline.length if baseline.length > 0 else (1.0 if length else 0.0)
    )
    if length_delta_ratio >= length_delta_ratio_threshold:
        reasons.append(
            f"response length changed by {length_delta:+d} bytes "
            f"({length_delta_ratio:.0%} of baseline)"
        )

    timing_delta_ms = result.elapsed_ms - baseline.elapsed_ms
    timing_anomaly = timing_delta_ms >= timing_threshold_ms
    if timing_anomaly:
        reasons.append(
            f"response took {timing_delta_ms:.0f}ms longer than baseline "
            f"(possible time-based blind injection or SSRF-induced delay)"
        )

    baseline_errors = set(_error_signatures_in(baseline.body_lower))
    new_errors = [e for e in _error_signatures_in(body_lower) if e not in baseline_errors]
    if new_errors:
        reasons.append(f"new error signature(s) appeared: {new_errors}")

    payload_reflected = False
    reflected_payload = None
    if payload and payload.lower() in body_lower and payload.lower() not in baseline.body_lower:
        payload_reflected = True
        reflected_payload = payload
        reasons.append(f"payload reflected in response body: {payload!r}")

    interesting = bool(reasons)

    return DiffResult(
        interesting=interesting,
        reasons=reasons,
        status_changed=status_changed,
        baseline_status=baseline.status,
        new_status=result.status,
        length_delta=length_delta,
        length_delta_ratio=length_delta_ratio,
        timing_delta_ms=timing_delta_ms,
        timing_anomaly=timing_anomaly,
        new_error_signatures=new_errors,
        payload_reflected=payload_reflected,
        reflected_payload=reflected_payload,
    )
