"""
Pure planning logic for running reconftw under a scope file.

Nothing here executes anything or touches the network. It decides, from a
scope file, *whether* a recon mode against a target is allowed and what
exact reconftw command line that implies. recon/run_recon.py is the thin CLI
that executes the plan.

Design rules:
  * Deny by default. A mode needs every technique tag it could involve to be
    allowed by the scope file (the mapping below is deliberately a superset).
  * A wildcard asset (*.example.com) authorizes subdomain enumeration of
    example.com, but - consistent with the gateway - NOT the apex itself.
    reconftw -d example.com touches the apex too, so the apex must be listed
    explicitly in scope before a wildcard recon run is planned.
  * An exact-domain asset is never subdomain-enumerated; only the web mode
    against that single host is allowed.
  * An IP asset is treated the same as an exact domain: web mode only, no
    subdomain enumeration (meaningless for a bare IP).
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Iterable, Optional
from urllib.parse import urlparse

from gateway.policy_gateway import PolicyGateway, PolicyViolation


class ReconPlanError(Exception):
    """Raised when a recon plan cannot be built safely."""


MODE_FLAGS = {
    "passive": "-p",
    "osint": "-n",
    "subdomains": "-s",
    "zen": "-z",
    "web": "-w",
    "recon": "-r",
    "all": "-a",
}

# Conservative superset of the techniques each reconftw mode can involve.
# Review reconftw.cfg module toggles before widening what a mode is assumed
# to do; if reconftw gains a more aggressive default, add tags here.
MODE_TAGS = {
    # reconftw's "passive"/"osint" also scrape the target directly and probe
    # third-party services (misconfig-mapper), so they are not purely passive.
    "passive": {"RECON_PASSIVE", "RECON_ACTIVE", "THIRD_PARTY_SERVICE_TESTING"},
    "osint": {"RECON_PASSIVE", "RECON_ACTIVE", "THIRD_PARTY_SERVICE_TESTING"},
    "subdomains": {
        "RECON_PASSIVE",
        "RECON_ACTIVE",
        "THIRD_PARTY_SERVICE_TESTING",
    },
    "zen": {
        "RECON_PASSIVE",
        "RECON_ACTIVE",
        "AUTOMATED_SCANNER_GENERIC",
        "THIRD_PARTY_SERVICE_TESTING",
    },
    "web": {
        "RECON_ACTIVE",
        "DIR_FUZZING",
        "PARAM_FUZZING",
        "PORT_SCANNING",
        "AUTOMATED_SCANNER_GENERIC",
    },
    "recon": {
        "RECON_PASSIVE",
        "RECON_ACTIVE",
        "DIR_FUZZING",
        "PARAM_FUZZING",
        "PORT_SCANNING",
        "AUTOMATED_SCANNER_GENERIC",
        "THIRD_PARTY_SERVICE_TESTING",
    },
    "all": {
        "RECON_PASSIVE",
        "RECON_ACTIVE",
        "DIR_FUZZING",
        "PARAM_FUZZING",
        "PORT_SCANNING",
        "AUTOMATED_SCANNER_GENERIC",
        "THIRD_PARTY_SERVICE_TESTING",
        "XSS_TESTING",
        "SQLI_AUTOMATED_TOOL",
        "SSRF_TESTING",
        "SSTI_TESTING",
        "CORS_TESTING",
        "API_SCHEMA_DISCOVERY",
    },
}


@dataclass
class ReconPlan:
    mode: str
    target: str
    kind: str  # "wildcard" or "exact_domain"
    technique_tags: set
    argv: list  # arguments after ./reconftw.sh
    oos_lines: list
    list_file_lines: list  # only used for exact_domain targets
    rate_limit_rps: int
    warnings: list = field(default_factory=list)


def candidate_targets(gw: PolicyGateway) -> dict:
    """Map each reconftw-usable target to its kind, derived from in_scope."""
    candidates = {}
    for asset in gw.scope.in_scope:
        value = asset.value.lower().strip()
        if asset.type == "wildcard" and value.startswith("*."):
            candidates[value[2:]] = "wildcard"
        elif asset.type == "domain" and ":" not in value and "/" not in value:
            candidates.setdefault(value, "exact_domain")
        elif asset.type == "ip" and ":" not in value and "/" not in value:
            candidates.setdefault(value, "ip")
    return candidates


def _oos_lines(gw: PolicyGateway) -> list:
    lines = []
    for asset in gw.scope.out_of_scope:
        if asset.type in ("domain", "wildcard"):
            lines.append(asset.value.lower().strip())
    return lines


def plan_recon(
    gw: PolicyGateway,
    mode: str,
    target: Optional[str],
    output_dir: str,
    oos_file: str,
    list_file: str,
) -> ReconPlan:
    if mode not in MODE_FLAGS:
        raise ReconPlanError(
            f"Unknown mode '{mode}'. Choose one of: {sorted(MODE_FLAGS)}"
        )

    candidates = candidate_targets(gw)
    if not candidates:
        raise ReconPlanError(
            "The scope file has no domain, wildcard, or bare-IP assets "
            "reconftw can target (host:port values and mobile apps are not "
            "supported by this wrapper - reconftw only takes a domain or IP, "
            "never a port)."
        )

    if target is None:
        if len(candidates) != 1:
            raise ReconPlanError(
                f"Scope has multiple possible targets {sorted(candidates)}; "
                f"pass --target explicitly."
            )
        target = next(iter(candidates))
    target = target.lower().strip()

    if target not in candidates:
        raise ReconPlanError(
            f"'{target}' is not a recon target derived from this scope. "
            f"Possible targets: {sorted(candidates)}"
        )
    kind = candidates[target]
    tags = set(MODE_TAGS[mode])

    try:
        gw.check_host(target)
        gw.check_techniques(tags)
    except PolicyViolation as e:
        if kind == "wildcard" and not gw.is_host_in_scope(target):
            raise ReconPlanError(
                f"Scope lists '*.{target}' but not the apex '{target}' itself. "
                f"reconftw -d {target} would also test the apex, which the "
                f"gateway does not treat as in scope. If the program's rules "
                f"include the apex, add it to in_scope and re-confirm the "
                f"scope file."
            ) from e
        raise ReconPlanError(str(e)) from e

    if kind in ("exact_domain", "ip") and mode != "web":
        kind_label = "exact-domain" if kind == "exact_domain" else "IP"
        raise ReconPlanError(
            f"'{target}' is an {kind_label} asset, not a wildcard, so "
            f"subdomain enumeration is not authorized. Only --mode web is "
            f"allowed for it."
        )

    rps = max(1, int(math.floor(gw.scope.rate_limit.requests_per_second)))
    argv = ["-d", target]
    list_lines = []
    if kind in ("exact_domain", "ip"):
        list_lines = [target]
        argv += ["-l", list_file]
    argv += [MODE_FLAGS[mode], "-q", str(rps), "--adaptive-rate", "-o", output_dir]

    oos = _oos_lines(gw)
    if oos:
        argv += ["-x", oos_file]

    warnings = []
    if gw.scope.required_headers:
        warnings.append(
            "Scope requires custom headers "
            f"({[h['name'] for h in gw.scope.required_headers]}) but the "
            "reconftw CLI cannot set them; configure them in a reconftw.cfg "
            "copy before running against a real program."
        )
    if gw.scope.rate_limit.concurrent_connections:
        warnings.append(
            f"Scope allows {gw.scope.rate_limit.concurrent_connections} "
            "concurrent connection(s); reconftw thread counts are set in "
            "reconftw.cfg and are not constrained by this wrapper."
        )

    return ReconPlan(
        mode=mode,
        target=target,
        kind=kind,
        technique_tags=tags,
        argv=argv,
        oos_lines=oos,
        list_file_lines=list_lines,
        rate_limit_rps=rps,
        warnings=warnings,
    )


def extract_host(line: str) -> Optional[str]:
    """Best-effort hostname from a subdomain/URL line; None if unusable."""
    line = line.strip()
    if not line:
        return None
    if "://" not in line:
        line = "//" + line
    host = urlparse(line).hostname
    return host.lower() if host else None


def partition_hosts(gw: PolicyGateway, lines: Iterable[str]):
    """Split discovered hosts into (in_scope_lines, dropped_lines)."""
    kept, dropped = [], []
    for line in lines:
        host = extract_host(line)
        if host and gw.is_host_in_scope(host):
            kept.append(line.strip())
        elif line.strip():
            dropped.append(line.strip())
    return kept, dropped
