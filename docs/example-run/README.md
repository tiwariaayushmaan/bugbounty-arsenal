# Example run: Juice Shop, first end-to-end pipeline test

Output from the first real test of the full pipeline, run on 2026-12-18
against a local OWASP Juice Shop instance (`scope/example.scope.json`).
This is a worked example, not a live finding — Juice Shop is an
intentionally vulnerable training application, and the issues below are
among its well-known, intentional challenges. Nothing here is a real,
undisclosed vulnerability or something to submit anywhere.

Purpose: demonstrate what the pipeline actually produces, and give a
concrete reference for evidence-file format and the triage/test/validate
flow, without needing to commit an entire `evidence/` tree (which stays
gitignored for real engagements — see `docs/architecture.md`).

## What happened, in order

1. **Recon:** `python3 recon/run_recon.py scope/example.scope.json --mode web --target 127.0.0.1 --execute`
   ran reconftw against the gateway-approved IP asset. Full recon output is
   not included here (scan data, not demonstration-worthy on its own), but
   it surfaced several candidates, including a `nuclei` `prometheus-metrics`
   hit on `/metrics`, a `swagger-api` hit on `/api-docs/swagger.json`, and
   `/ftp` listed as disallowed in `robots.txt`.

2. **Triage:** of the candidates reconftw surfaced, three were picked for
   deeper manual testing: `/metrics`, `/api-docs/swagger.json`, and `/ftp`
   (the `robots.txt` disallow entry is a classic signal worth checking by
   hand).

3. **Tester + validator playbooks**, using `testing/http_client.py`
   (every request logged, gateway-checked, rate-limited):
   - `/ftp`: **confirmed** — real directory listing exposing internal
     files, with an extension-allowlist filter bypassable via an
     encoded null byte. See `ftp-directory-listing/` and the full writeup
     at [`reports/example/ftp-directory-listing.md`](../../reports/example/ftp-directory-listing.md).
   - `/metrics`: **confirmed**, lower severity — unauthenticated exposure
     of internal operational metrics. See `metrics-exposure/` and
     [`reports/example/metrics-exposure.md`](../../reports/example/metrics-exposure.md).
   - `/api-docs/swagger.json`: **rejected as a false positive** — the
     nuclei template matched the path, but the endpoint actually serves a
     generic Swagger UI HTML shell, not a real API spec. See
     `swagger-exposure/` and
     [`reports/example/swagger-exposure-REJECTED.md`](../../reports/example/swagger-exposure-REJECTED.md).

## Files in this folder

- `audit.log.jsonl` — the gateway's own audit trail for this run: every
  host/technique check, the recon launch, and every tester HTTP request,
  each with an allow/deny decision and timestamp.
- `ftp-directory-listing/req_01.http` — the raw directory listing response.
- `ftp-directory-listing/req_03.http` — a direct `.bak` request correctly
  blocked by the extension filter (`403`).
- `ftp-directory-listing/req_09.http` — the independent validator re-check
  of the filter bypass, returning the real file content (`200`).
- `metrics-exposure/req_01.http` — the raw `/metrics` response.
- `swagger-exposure/req_01.http` — the raw response showing why the
  swagger-api hit was a false positive.

## A real bug this run found in the pipeline itself

Juice Shop's directory-listing middleware sends a `Content-Length` header
a few bytes larger than the actual response body. The first version of
`testing/http_client.py` used Python's `urllib` without handling this, and
raised `http.client.IncompleteRead` on the very first real request against
a live target — a good example of why testing against a real app, not just
synthetic unit tests, matters before trusting a tool's output. Fixed by
treating the bytes actually received as the real body instead of failing
the request (see `testing/http_client.py`'s `_read_tolerant` and the
regression test in `tests/test_http_client.py`).
