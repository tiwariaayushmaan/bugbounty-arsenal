"""
Loads and validates a scope.json file. Pure stdlib, no external deps -
this is the safety-critical path, kept deliberately small and auditable.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from gateway.technique_tags import TECHNIQUE_TAGS, validate_tags

REQUIRED_TOP_LEVEL_FIELDS = [
    "program_name",
    "platform",
    "confirmed_by_user",
    "in_scope",
    "out_of_scope",
    "allowed_technique_tags",
    "banned_technique_tags",
    "rate_limit",
    "data_handling_rules",
    "raw_program_text",
]

VALID_ASSET_TYPES = {"domain", "wildcard", "ip", "ip_range", "mobile_app", "other"}


class ScopeValidationError(ValueError):
    """Raised when a scope file is malformed or incomplete."""


@dataclass
class Asset:
    type: str
    value: str
    max_severity: Optional[str] = None
    notes: str = ""

    def __post_init__(self):
        if self.type not in VALID_ASSET_TYPES:
            raise ScopeValidationError(
                f"Asset type '{self.type}' is not one of {sorted(VALID_ASSET_TYPES)} "
                f"(value={self.value!r})"
            )


@dataclass
class RateLimit:
    requests_per_second: float
    concurrent_connections: int = 1
    notes: str = ""


@dataclass
class Scope:
    program_name: str
    platform: str
    confirmed_by_user: bool
    in_scope: list  # list[Asset]
    out_of_scope: list  # list[Asset]
    allowed_technique_tags: set
    banned_technique_tags: set
    rate_limit: RateLimit
    data_handling_rules: str
    raw_program_text: str
    program_url: str = ""
    confirmed_at: Optional[str] = None
    banned_techniques_raw_notes: str = ""
    test_accounts: list = field(default_factory=list)
    required_headers: list = field(default_factory=list)
    safe_harbor: dict = field(default_factory=dict)
    disclosure_notes: str = ""
    special_instructions: str = ""
    source_path: Optional[Path] = None


def _require_fields(raw: dict, path: Path) -> None:
    missing = [f for f in REQUIRED_TOP_LEVEL_FIELDS if f not in raw]
    if missing:
        raise ScopeValidationError(
            f"{path}: missing required field(s): {missing}"
        )


def load_scope(path: str | Path) -> Scope:
    """Load a scope.json file, validate it, and return a Scope object.

    Raises ScopeValidationError on any structural problem. Does NOT check
    confirmed_by_user here - that's enforced at gateway construction time
    (see gateway/policy_gateway.py) so the error message is specific to
    "testing is blocked" rather than "file is invalid".
    """
    path = Path(path)
    if not path.exists():
        raise ScopeValidationError(f"Scope file not found: {path}")

    raw = json.loads(path.read_text())
    _require_fields(raw, path)

    try:
        in_scope = [Asset(**a) for a in raw["in_scope"]]
        out_of_scope = [Asset(**a) for a in raw["out_of_scope"]]
    except TypeError as e:
        raise ScopeValidationError(f"{path}: malformed asset entry: {e}")

    allowed_tags = set(raw["allowed_technique_tags"])
    banned_tags = set(raw["banned_technique_tags"])
    validate_tags(allowed_tags)
    validate_tags(banned_tags)

    overlap = allowed_tags & banned_tags
    if overlap:
        raise ScopeValidationError(
            f"{path}: tag(s) {sorted(overlap)} appear in BOTH "
            f"allowed_technique_tags and banned_technique_tags. "
            f"Fix the scope file - this is ambiguous and must be resolved "
            f"by a human before testing can start."
        )

    rl = raw["rate_limit"]
    rate_limit = RateLimit(
        requests_per_second=float(rl["requests_per_second"]),
        concurrent_connections=int(rl.get("concurrent_connections", 1)),
        notes=rl.get("notes", ""),
    )

    return Scope(
        program_name=raw["program_name"],
        platform=raw["platform"],
        program_url=raw.get("program_url", ""),
        confirmed_by_user=bool(raw["confirmed_by_user"]),
        confirmed_at=raw.get("confirmed_at"),
        in_scope=in_scope,
        out_of_scope=out_of_scope,
        allowed_technique_tags=allowed_tags,
        banned_technique_tags=banned_tags,
        banned_techniques_raw_notes=raw.get("banned_techniques_raw_notes", ""),
        rate_limit=rate_limit,
        test_accounts=raw.get("test_accounts", []),
        required_headers=raw.get("required_headers", []),
        data_handling_rules=raw["data_handling_rules"],
        safe_harbor=raw.get("safe_harbor", {}),
        disclosure_notes=raw.get("disclosure_notes", ""),
        special_instructions=raw.get("special_instructions", ""),
        raw_program_text=raw["raw_program_text"],
        source_path=path,
    )
