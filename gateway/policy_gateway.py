"""
The policy gateway: the single choke point every tool/action must pass
through. Deny by default. Nothing here is LLM-driven - it's plain
deterministic Python so its behavior doesn't depend on model judgment.

Usage:

    gw = PolicyGateway("scope/example.scope.json", evidence_dir="evidence/juiceshop")
    gw.check_host("admin.example.com")               # raises PolicyViolation if not in scope
    gw.check_techniques({"SQLI_AUTOMATED_TOOL"})       # raises PolicyViolation if banned
    gw.wait_for_rate_limit()                           # blocks to respect rate_limit
"""
from __future__ import annotations

import fnmatch
import ipaddress
import threading
import time
from pathlib import Path

from gateway.audit_log import AuditLogger
from gateway.scope_loader import Scope, ScopeValidationError, load_scope


class PolicyViolation(Exception):
    """Raised when a host or technique is not permitted by the active scope."""


class PolicyGateway:
    def __init__(self, scope_path: str | Path, evidence_dir: str | Path):
        self.scope: Scope = load_scope(scope_path)

        if not self.scope.confirmed_by_user:
            raise ScopeValidationError(
                f"{scope_path}: confirmed_by_user is false. A human must "
                f"read the full scope file (including raw_program_text) "
                f"and explicitly set confirmed_by_user=true before any "
                f"testing is allowed to start. Refusing to proceed."
            )

        evidence_dir = Path(evidence_dir)
        evidence_dir.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLogger(evidence_dir / "audit.log.jsonl")

        self._rl_lock = threading.Lock()
        self._next_allowed_time = 0.0
        self._min_interval = (
            1.0 / self.scope.rate_limit.requests_per_second
            if self.scope.rate_limit.requests_per_second > 0
            else 0.0
        )

    # -- host / asset matching -------------------------------------------------

    @staticmethod
    def _host_matches_asset(host: str, asset_value: str, asset_type: str) -> bool:
        host = host.lower().strip()
        asset_value = asset_value.lower().strip()

        if asset_type == "wildcard":
            # *.example.com matches sub.example.com, but NOT bare example.com
            pattern = asset_value
            return fnmatch.fnmatch(host, pattern) and host != pattern.lstrip("*.")
        if asset_type in ("domain", "ip", "other", "mobile_app"):
            return host == asset_value
        if asset_type == "ip_range":
            # Real CIDR containment, not a string comparison. Only matches
            # when `host` is itself a literal IP address - deliberately
            # does NOT resolve a domain name to an IP and check that,
            # because the resolved address can change between the scope
            # check and the actual request (DNS rebinding / TOCTOU), and a
            # domain's current IP is not a reliable scope boundary anyway
            # (shared hosting, CDNs, load balancers). If a program's scope
            # is an IP range, target it by IP, not by a domain that
            # happens to resolve there right now.
            try:
                network = ipaddress.ip_network(asset_value, strict=False)
                addr = ipaddress.ip_address(host)
            except ValueError:
                return False
            try:
                return addr in network
            except TypeError:
                return False  # mismatched IP version (v4 host vs v6 range or vice versa)
        return False

    def is_host_in_scope(self, host: str) -> bool:
        for asset in self.scope.out_of_scope:
            if self._host_matches_asset(host, asset.value, asset.type):
                return False
        for asset in self.scope.in_scope:
            if self._host_matches_asset(host, asset.value, asset.type):
                return True
        return False

    def check_host(self, host: str) -> None:
        allowed = self.is_host_in_scope(host)
        self.audit.log(
            event="host_check",
            host=host,
            allowed=allowed,
            program=self.scope.program_name,
        )
        if not allowed:
            raise PolicyViolation(
                f"'{host}' is not an in-scope asset for program "
                f"'{self.scope.program_name}'. Refusing to test it. "
                f"Check scope/<program>.scope.json if you believe this is wrong."
            )

    # -- technique / action matching --------------------------------------------

    def check_techniques(self, technique_tags: set[str]) -> None:
        banned_hit = technique_tags & self.scope.banned_technique_tags
        not_allowed = technique_tags - self.scope.allowed_technique_tags

        allowed = not banned_hit and not not_allowed
        self.audit.log(
            event="technique_check",
            technique_tags=sorted(technique_tags),
            allowed=allowed,
            banned_hit=sorted(banned_hit),
            not_explicitly_allowed=sorted(not_allowed),
            program=self.scope.program_name,
        )

        if banned_hit:
            raise PolicyViolation(
                f"Technique(s) {sorted(banned_hit)} are explicitly banned "
                f"for program '{self.scope.program_name}'. Refusing."
            )
        if not_allowed:
            raise PolicyViolation(
                f"Technique(s) {sorted(not_allowed)} are not in "
                f"allowed_technique_tags for program '{self.scope.program_name}'. "
                f"Deny-by-default: add them explicitly to the scope file only "
                f"if the program's actual rules permit them."
            )

    # -- combined convenience check ----------------------------------------------

    def check(self, host: str, technique_tags: set[str]) -> None:
        self.check_host(host)
        self.check_techniques(technique_tags)

    # -- rate limiting ------------------------------------------------------------

    def wait_for_rate_limit(self) -> None:
        if self._min_interval <= 0:
            return
        with self._rl_lock:
            now = time.monotonic()
            wait = self._next_allowed_time - now
            if wait > 0:
                time.sleep(wait)
                now = time.monotonic()
            self._next_allowed_time = now + self._min_interval
