# Recon

Recon is the one part of this pipeline we are **not** building from
scratch — see the earlier project decision to use
[reconftw](https://github.com/six2dez/reconftw) rather than reinvent an
orchestrator. This directory just holds the thin wrapper that makes sure
recon never touches anything outside the active scope file.

## Status

reconftw is installed at `~/bugbounty-labs/reconftw` (override with
`--reconftw-dir`). The wrapper is `run_recon.py`; the planning logic lives in
`planner.py` and is unit-tested (`tests/test_recon_planner.py`).

## Usage

```bash
# Prints the plan and runs nothing (default)
python3 recon/run_recon.py scope/<program>.scope.json --mode subdomains --target example.com

# reconftw's own --dry-run, or a real run
python3 recon/run_recon.py scope/<program>.scope.json --mode subdomains --target example.com --dry-run
python3 recon/run_recon.py scope/<program>.scope.json --mode subdomains --target example.com --execute
```

## What the wrapper enforces

1. Loads the scope via `PolicyGateway` (refuses if `confirmed_by_user` is false).
2. Each reconftw mode maps to a conservative set of technique tags
   (`MODE_TAGS` in `planner.py`); every tag must be allowed and none banned.
   reconftw's "passive"/"osint"/"zen"/"recon"/"all" modes scrape the target
   directly and probe third-party services (misconfig-mapper, apileaks), so
   they need `RECON_ACTIVE` and `THIRD_PARTY_SERVICE_TESTING` too.
   "subdomains" mode also needs `THIRD_PARTY_SERVICE_TESTING`: it runs
   `s3scanner` against AWS S3 (skipped only when the target is a bare IP)
   and, if GitHub/GitLab tokens are configured, queries their search APIs.
3. A wildcard asset (`*.example.com`) is only run if the apex is also listed
   in scope, because reconftw tests the apex as well. An exact-domain asset
   only allows `--mode web`, never subdomain enumeration.
4. Out-of-scope domains/wildcards are written to a `-x` file; the scope's
   `requests_per_second` becomes reconftw's `-q` rate limit.
5. After a real run, discovered hosts are re-filtered through the gateway
   (`in_scope_*.txt`) so triage never reads out-of-scope hosts.
6. Every launch and filter step is written to `audit.log.jsonl`.

## Known limits

- reconftw works inside its own `Recon/<domain>` folder and copies results to
  `-o` only when a run finishes. An interrupted run leaves its data there.
- Custom headers and thread counts live in `reconftw.cfg`, not the CLI; the
  wrapper prints a warning instead of enforcing them.
- reconftw only accepts a bare domain or IP, never a `host:port` value -
  this wrapper supports `domain`, `wildcard`, and `ip` scope asset types
  (see `candidate_targets` in `planner.py`); if your target is only
  reachable as `host:port` (e.g. a lab app on a non-standard port), add it
  to scope as an `ip` asset instead and rely on reconftw's own port probing
  (it already checks a list of common/uncommon web ports).
- The post-run host filter is defense in depth, not prevention: reconftw may
  already have contacted a discovered out-of-scope host before the filter
  runs. The `-x` file is the primary guard. The filter reads reconftw's
  canonical `webs/webs_all.txt` (falling back to `webs/webs.txt` only if
  that's empty, matching reconftw's own fallback logic) - earlier versions
  of this wrapper incorrectly read `webs/webs.txt` directly, which is only
  populated during subdomain enumeration and can be empty for a plain
  web-mode run against one host, silently producing no filtered output.
- `MODE_TAGS` is a manual approximation of reconftw's behavior, reviewed
  against `modules/modes.sh`'s per-mode function lists as of this writing.
  Re-check it against `reconftw.cfg`/`modules/` after upgrading reconftw.

## Explicitly out of scope for this wrapper

Re-implementing what reconftw/its component tools already do. If a
recon capability is missing, the fix is almost always "configure
reconftw to do it" rather than "write a new script here."
