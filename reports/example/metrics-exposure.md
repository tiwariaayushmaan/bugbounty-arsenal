## Finding: Unauthenticated Prometheus /metrics endpoint exposes internal operational data

**Program:** OWASP Juice Shop (local lab)
**Target:** http://127.0.0.1:3000/metrics
**Vulnerability class:** Information disclosure (monitoring endpoint exposure)
**Status:** validated
**Discovered:** 2026-12-18
**Technique tags used:** API_SCHEMA_DISCOVERY (listed in scope's `allowed_technique_tags`)

### Summary (one paragraph, factual)

The application exposes a Prometheus-format `/metrics` endpoint without any
authentication. It returns internal operational data, including per-task
server startup timings and LLM token usage counters, that is normally only
intended for internal monitoring systems.

### Affected asset / parameter

- URL / endpoint: `http://127.0.0.1:3000/metrics`
- Parameter(s) / header(s) involved: none
- Authentication context required: unauthenticated

### Steps to reproduce

1. Request `GET /metrics` with no authentication.
2. The server returns `200` with a large Prometheus text-format payload
   (`evidence/example/findings/metrics-exposure/req_01.http`), including
   metric families such as `juiceshop_startup_duration_seconds` (per
   internal task name) and `juiceshop_llm_input_tokens`/`juiceshop_llm_output_tokens`.

### Evidence

- Request/response: `evidence/example/findings/metrics-exposure/req_01.http`

### Impact

Confirmed: reveals internal task names, startup timing, and LLM usage
counters to any unauthenticated visitor. This is operational/internal
metadata, not user data or credentials - useful to an attacker mainly for
fingerprinting internal architecture and gauging usage patterns, not a
direct data breach by itself. No user data, secrets, or credentials were
observed in the output.

### Suggested severity

Low to Medium. Justification: unauthenticated exposure of internal
telemetry is a real information-disclosure weakness and a common accepted
bug class, but the specific data observed here is low-sensitivity
(timings and token counters, not user/business data).

### Suggested remediation

Restrict `/metrics` to internal network access only (e.g. firewall rule or
reverse-proxy allowlist), or require authentication for the endpoint.

### Methodology note (required, factual, keep short)

Identified via automated recon (reconftw's nuclei pass flagged `/metrics`
via its `prometheus-metrics` template), then manually confirmed by
requesting the endpoint directly and reviewing the response content before
drawing a conclusion.

### Duplicate risk check

- Searched program's known-issues / hall of fame if public: N/A - practice
  lab, not a real disclosure target.
- Any reason to suspect this is already known: this is a general Express/
  Prometheus integration exposure, not one of Juice Shop's documented
  training challenges specifically; recorded here only to validate the
  pipeline.

---

## Before this goes to the platform

- [x] Validator playbook completed - the single request/response was
      reviewed directly; no separate re-run was needed since there is no
      multi-step hypothesis to re-verify beyond "is this reachable."
- [x] Personally re-ran the PoC outside the original script, confirmed it
      still works.
- [x] Severity and impact statements reflect only what was actually
      observed in the response body.
- [x] Methodology note is accurate.
- [ ] **N/A - this target is a local practice lab, not a real program.
      Nothing from this report is intended for submission anywhere.**
