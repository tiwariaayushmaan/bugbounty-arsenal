"""
IDOR / Broken Access Control engine.

The single highest-ROI, most mechanical bug class in bug bounty (per
HackerOne's own published data: IDOR averages roughly $1,265/valid report,
one of the best-paying common classes) - and one that's genuinely
automatable, unlike most "logic" bugs, because the test is structural:
does changing an ID in an authenticated request let you see or modify
someone else's data?

Three concrete, composable tests:
  - test_horizontal_idor: can user A access user B's resource?
  - test_unauthenticated_access: can the resource be reached with NO auth?
  - enumerate_ids: sweep a range/list of candidate IDs looking for any
    that unexpectedly succeed (classic sequential-ID IDOR).

Every test sends real requests through a TesterHttpClient (so it's
scope-checked, rate-limited, evidence-logged, redirect-safe) and returns a
verdict with its reasoning - "likely_vulnerable" means "worth a human
confirming right now", never "definitely a bug". A human (or the
validator playbook) still re-checks before anything is reported.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from testing.http_client import HttpResult, TesterHttpClient

DEFAULT_ACCESS_DENIED_STATUSES = (401, 403, 404)


@dataclass
class IdorFinding:
    technique: str  # "horizontal" | "unauthenticated" | "id_enumeration"
    url: str
    verdict: str  # "likely_vulnerable" | "likely_safe" | "inconclusive"
    reasons: list = field(default_factory=list)
    reference_result: HttpResult | None = None
    test_result: HttpResult | None = None


def test_horizontal_idor(
    client_a: TesterHttpClient,
    url_a: str,
    url_b: str,
    technique_tags: set,
    method: str = "GET",
    headers: dict | None = None,
    body: bytes | str | None = None,
) -> IdorFinding:
    """client_a is authenticated as user A. url_a is a resource A legitimately
    owns (used as the 'what does success look like' reference). url_b is
    the same kind of resource but belonging to user B (or just a different/
    sequential ID). Tests whether A can access B's resource using only A's
    own session.
    """
    own = client_a.request(
        method, url_a, technique_tags, headers=headers, body=body,
        note="IDOR reference: requester's own resource",
    )
    cross = client_a.request(
        method, url_b, technique_tags, headers=headers, body=body,
        note="IDOR test: a different user's resource ID, using the first user's session",
    )

    reasons = []
    if cross.status in DEFAULT_ACCESS_DENIED_STATUSES:
        verdict = "likely_safe"
        reasons.append(f"cross-ID request correctly denied with status {cross.status}")
    elif cross.status == 200 and len(cross.body) > 0:
        if cross.body != own.body:
            verdict = "likely_vulnerable"
            reasons.append(
                f"accessing another user's resource ID succeeded (status "
                f"{cross.status}) and returned different, non-empty content "
                f"from the requester's own resource"
            )
        else:
            verdict = "inconclusive"
            reasons.append(
                "cross-ID response body is byte-identical to the requester's "
                "own resource response - could be the same underlying object, "
                "a cache artifact, or a generic placeholder page; needs "
                "manual review before concluding anything"
            )
    else:
        verdict = "inconclusive"
        reasons.append(
            f"unexpected status combination: own={own.status}, cross={cross.status}"
        )

    return IdorFinding(
        technique="horizontal", url=url_b, verdict=verdict, reasons=reasons,
        reference_result=own, test_result=cross,
    )


def test_unauthenticated_access(
    unauth_client: TesterHttpClient,
    url: str,
    technique_tags: set,
    method: str = "GET",
    headers: dict | None = None,
    min_body_length_for_real_content: int = 20,
) -> IdorFinding:
    """Tests whether a resource that should require authentication is
    reachable with no session/credentials at all - the missing-auth
    variant of broken access control, often more severe than horizontal
    IDOR since it needs no victim account at all."""
    result = unauth_client.request(
        method, url, technique_tags, headers=headers,
        note="Unauthenticated access test: no session/credentials sent",
    )

    reasons = []
    if result.status in DEFAULT_ACCESS_DENIED_STATUSES:
        verdict = "likely_safe"
        reasons.append(f"correctly requires authentication (status {result.status})")
    elif result.status == 200 and len(result.body) >= min_body_length_for_real_content:
        verdict = "likely_vulnerable"
        reasons.append(
            f"resource returned real content (status {result.status}, "
            f"{len(result.body)} bytes) with no authentication at all"
        )
    else:
        verdict = "inconclusive"
        reasons.append(
            f"status {result.status} with {len(result.body)} bytes - "
            f"doesn't clearly match either a denial or a real success"
        )

    return IdorFinding(
        technique="unauthenticated", url=url, verdict=verdict, reasons=reasons,
        test_result=result,
    )


def enumerate_ids(
    client: TesterHttpClient,
    url_template: str,
    candidate_ids: list,
    own_id: str,
    technique_tags: set,
    method: str = "GET",
    headers: dict | None = None,
) -> list:
    """Sweep a list of candidate IDs (e.g. sequential integers, or UUIDs
    pulled from recon) against a URL template containing '{id}', using one
    authenticated session. Returns one IdorFinding per candidate that
    looks like it succeeded unexpectedly (i.e. every ID other than the
    caller's own that still returns real, distinct 200 content).

    This is intentionally capped by the length of `candidate_ids` the
    caller passes in - it does not generate its own ID list, to keep rate
    limiting and scope decisions ("how many IDs is reasonable to probe")
    with the human/playbook calling it, not hidden inside the engine.
    """
    own_url = url_template.format(id=own_id)
    own_result = client.request(
        method, own_url, technique_tags, headers=headers,
        note="ID enumeration reference: requester's own ID",
    )

    findings = []
    for candidate in candidate_ids:
        if str(candidate) == str(own_id):
            continue
        url = url_template.format(id=candidate)
        result = client.request(
            method, url, technique_tags, headers=headers,
            note=f"ID enumeration candidate: {candidate}",
        )
        if result.status in DEFAULT_ACCESS_DENIED_STATUSES:
            continue  # correctly denied, not a finding
        if result.status == 200 and len(result.body) > 0 and result.body != own_result.body:
            findings.append(
                IdorFinding(
                    technique="id_enumeration",
                    url=url,
                    verdict="likely_vulnerable",
                    reasons=[
                        f"candidate ID {candidate!r} returned distinct, "
                        f"non-empty content (status {result.status}) using "
                        f"the same session as the requester's own ID {own_id!r}"
                    ],
                    reference_result=own_result,
                    test_result=result,
                )
            )
    return findings
