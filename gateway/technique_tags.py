"""
Shared vocabulary of technique tags used for scope enforcement.

Runtime enforcement in gateway/policy_gateway.py matches against this fixed
set of tags, NOT against fuzzy free-text parsing of a program's rules page.
Free text from the program is normalized into these tags once, during
intake (see docs/intake_questions.md), with a human confirming the mapping
before any testing starts. This keeps enforcement deterministic: the
gateway can't misinterpret ambiguous wording at run time because the
ambiguity was already resolved by a human at intake time.

Add new tags here as needed, but keep them specific enough to be
unambiguous (e.g. "SQLI_AUTOMATED_TOOL" not just "SQLI", since many
programs allow manual SQLi testing but ban automated tools like sqlmap).
"""

TECHNIQUE_TAGS = {
    # Recon
    "RECON_PASSIVE",            # OSINT, cert transparency, passive subdomain enum
    "RECON_ACTIVE",             # active subdomain brute force, DNS probing
    "PORT_SCANNING",
    "DIR_FUZZING",
    "PARAM_FUZZING",

    # Vulnerability classes
    "XSS_TESTING",
    "SQLI_MANUAL",               # manual injection testing, no automated tool
    "SQLI_AUTOMATED_TOOL",       # e.g. sqlmap
    "SSRF_TESTING",
    "IDOR_TESTING",
    "AUTH_TESTING",
    "CSRF_TESTING",
    "CORS_TESTING",
    "SSTI_TESTING",
    "RATE_LIMIT_TESTING",
    "RACE_CONDITION_TESTING",     # concurrent-request exploitation of
                                  # single-use/transactional flows - distinct
                                  # from RATE_LIMIT_TESTING, which is about
                                  # testing/bypassing a rate limiter itself
    "OUT_OF_BAND_TESTING",        # any technique that sends target-derived
                                  # data to an external callback/collaborator
                                  # server to confirm blind SSRF/XXE/RCE -
                                  # requires THIRD_PARTY_SERVICE_TESTING too
                                  # when using a public OOB provider, since
                                  # interaction data transits a third party
    "FILE_UPLOAD_TESTING",
    "API_SCHEMA_DISCOVERY",
    "OPEN_REDIRECT_TESTING",
    "HTTP_SMUGGLING_TESTING",      # request smuggling probes can desync a
                                   # shared connection/cache and affect
                                   # OTHER users' traffic, not just the
                                   # tester's own - kept separate from
                                   # AUTOMATED_SCANNER_GENERIC so a program
                                   # can allow generic scanning without
                                   # implicitly allowing this riskier class

    # Generally high-risk, usually restricted or banned
    "AUTOMATED_SCANNER_GENERIC", # e.g. nuclei/nessus-style broad scanners
    "DOS_LOAD_TESTING",
    "SOCIAL_ENGINEERING",
    "PHYSICAL_TESTING",
    "DATA_EXFILTRATION_BULK",
    "PRODUCTION_DATA_MODIFICATION",
    "PAYMENT_FLOW_REAL_MONEY",
    "THIRD_PARTY_SERVICE_TESTING",
}


def validate_tags(tags):
    """Raise ValueError listing any tags not in the known vocabulary."""
    unknown = sorted(set(tags) - TECHNIQUE_TAGS)
    if unknown:
        raise ValueError(
            f"Unknown technique tag(s): {unknown}. "
            f"Add them to TECHNIQUE_TAGS in gateway/technique_tags.py first, "
            f"deliberately, rather than letting an unrecognized tag silently "
            f"pass or fail enforcement."
        )
