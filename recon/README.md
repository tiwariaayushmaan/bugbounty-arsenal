# Recon

Recon is the one part of this pipeline we are **not** building from
scratch — see the earlier project decision to use
[reconftw](https://github.com/six2dez/reconftw) rather than reinvent an
orchestrator. This directory just holds the thin wrapper that makes sure
recon never touches anything outside the active scope file.

## Status

Not yet installed. Requires (see `docs/architecture.md` and the
`tooling-install` step): Homebrew, Go, and reconftw's own dependency list
(subfinder, httpx, katana, nuclei, dalfox, etc. — installed via
reconftw's own `install.sh`, not manually one by one).

## How it will be wired in

`run_recon.py` (to be added once tooling is installed) will:

1. Load the active `scope/<program>.scope.json` via `PolicyGateway`.
2. Refuse to run if `confirmed_by_user` is false (the gateway already
   enforces this on construction).
3. Only pass `in_scope` domain/wildcard entries to reconftw as the scan
   target — never a host typed ad hoc at the command line.
4. Store all raw output under `evidence/<program>/recon/` untouched, for
   the triage playbook (`playbooks/triage.md`) to read afterward.
5. Respect the scope file's `rate_limit` where reconftw's own options
   allow throttling; note in the scan log anywhere reconftw's defaults are
   more aggressive than the program's stated limit, so the human can
   decide whether to tune reconftw's config before running against a real
   (non-lab) program.

## Explicitly out of scope for this wrapper

Re-implementing what reconftw/its component tools already do. If a
recon capability is missing, the fix is almost always "configure
reconftw to do it" rather than "write a new script here."
