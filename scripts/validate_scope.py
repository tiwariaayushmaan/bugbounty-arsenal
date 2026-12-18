#!/usr/bin/env python3
"""
Validate a scope file without starting any testing.

Usage:
    python3 scripts/validate_scope.py scope/<program>.scope.json
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gateway.scope_loader import ScopeValidationError, load_scope


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <scope-file.json>")
        return 2

    path = sys.argv[1]
    try:
        scope = load_scope(path)
    except ScopeValidationError as e:
        print(f"INVALID: {e}")
        return 1

    print(f"OK: {path} is structurally valid.")
    print(f"  Program:            {scope.program_name} ({scope.platform})")
    print(f"  In-scope assets:    {len(scope.in_scope)}")
    print(f"  Out-of-scope assets:{len(scope.out_of_scope)}")
    print(f"  Allowed techniques: {sorted(scope.allowed_technique_tags)}")
    print(f"  Banned techniques:  {sorted(scope.banned_technique_tags)}")
    print(f"  Rate limit:         {scope.rate_limit.requests_per_second} req/s")
    print(f"  confirmed_by_user:  {scope.confirmed_by_user}")

    if not scope.confirmed_by_user:
        print(
            "\n  NOTE: confirmed_by_user is false. PolicyGateway will refuse "
            "to run against this scope until a human sets this to true after "
            "reviewing the file (see docs/intake_questions.md, Step 3)."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
