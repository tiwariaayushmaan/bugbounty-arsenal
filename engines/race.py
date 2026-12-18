"""
Race condition engine.

Fires a burst of identical, concurrent requests at a transactional,
supposed-to-be-single-use endpoint (redeem a coupon, apply a discount,
withdraw a balance, use a free trial) and checks whether more than one of
them actually succeeded - meaning the server's check-then-act logic has a
window where concurrent requests can all pass the "is this still valid"
check before any of them commits the "mark it used" step.

This is a genuinely automatable, mechanical bug class (unlike most logic
bugs) and a well-paid one, because it directly demonstrates duplicated
financial/state effects - exactly the kind of impact a triager doesn't
need convincing about.

Verdict is derived purely from counting how many burst responses look like
a *success* for the specific action under test, via a caller-supplied
success predicate - this engine doesn't guess what "success" looks like
for an arbitrary endpoint (a 200 doesn't necessarily mean "redeemed"), the
playbook/human calling it has to say what a successful response looks
like, same reasoning as a nuclei template requiring an explicit matcher.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from testing.http_client import HttpResult, TesterHttpClient


@dataclass
class RaceFinding:
    url: str
    verdict: str  # "likely_vulnerable" | "likely_safe" | "inconclusive"
    burst_size: int
    success_count: int
    reasons: list = field(default_factory=list)
    results: list = field(default_factory=list)


def test_single_use_race(
    client: TesterHttpClient,
    url: str,
    is_success: Callable[[HttpResult], bool],
    technique_tags: set,
    method: str = "POST",
    headers: dict | None = None,
    body: bytes | str | None = None,
    burst_size: int = 10,
) -> RaceFinding:
    """Fires `burst_size` concurrent requests at a supposedly single-use
    endpoint. If more than one is judged a success by `is_success`, the
    single-use guarantee has a race window.

    `is_success` receives each HttpResult and returns True if that specific
    response indicates the action actually succeeded (e.g. for a coupon:
    status 200 AND the response body confirms a discount was applied, not
    just "200 means success" - many apps return 200 with an error payload).
    """
    if "RACE_CONDITION_TESTING" not in technique_tags:
        raise ValueError(
            "test_single_use_race requires 'RACE_CONDITION_TESTING' in "
            "technique_tags - see testing/http_client.py's request_burst "
            "for why this is a distinct, explicitly-gated technique."
        )

    results = client.request_burst(
        method, url, burst_size, technique_tags,
        headers=headers, body=body,
        note="Race condition test: single-use endpoint hit concurrently",
    )

    successes = [r for r in results if is_success(r)]
    success_count = len(successes)

    reasons = []
    if success_count > 1:
        verdict = "likely_vulnerable"
        reasons.append(
            f"{success_count} of {burst_size} concurrent requests were each "
            f"judged successful by the supplied success check - a "
            f"supposedly single-use action succeeded more than once, "
            f"indicating a check-then-act race window"
        )
    elif success_count == 1:
        verdict = "likely_safe"
        reasons.append(
            f"exactly 1 of {burst_size} concurrent requests succeeded - "
            f"consistent with correct single-use enforcement under "
            f"concurrency (locking, atomic decrement, unique constraint, etc.)"
        )
    else:
        verdict = "inconclusive"
        reasons.append(
            f"0 of {burst_size} concurrent requests were judged successful - "
            f"either the endpoint always rejects (check the success "
            f"predicate / preconditions, e.g. a fresh coupon/balance might "
            f"be needed per attempt) or genuinely cannot be exploited this way"
        )

    return RaceFinding(
        url=url, verdict=verdict, burst_size=burst_size,
        success_count=success_count, reasons=reasons, results=results,
    )
