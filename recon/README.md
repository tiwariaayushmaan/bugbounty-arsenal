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
   reconftw's "passive"/"osint" modes also scrape the target and probe
   third-party services, so they need `RECON_ACTIVE` and
   `THIRD_PARTY_SERVICE_TESTING` too.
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
- reconftw only accepts domains and IPs, so it cannot target `host:port`
  assets such as the local Juice Shop lab.
- The post-run host filter is defense in depth, not prevention: reconftw may
  already have contacted a discovered out-of-scope host before the filter
  runs. The `-x` file is the primary guard.
- `MODE_TAGS` is a manual approximation of reconftw's behavior. Re-check it
  against `reconftw.cfg` after upgrading reconftw.

## Explicitly out of scope for this wrapper

Re-implementing what reconftw/its component tools already do. If a
recon capability is missing, the fix is almost always "configure
reconftw to do it" rather than "write a new script here."
