## Finding: Swagger API schema exposure (nuclei flag) - REJECTED as false positive

**Program:** OWASP Juice Shop (local lab)
**Target:** http://127.0.0.1:3000/api-docs/swagger.json
**Vulnerability class:** API schema discovery (candidate only)
**Status:** rejected_false_positive
**Discovered:** 2026-12-18
**Technique tags used:** API_SCHEMA_DISCOVERY (listed in scope's `allowed_technique_tags`)

### Summary (one paragraph, factual)

reconftw's nuclei pass flagged `http://127.0.0.1:3000/api-docs/swagger.json`
with its `swagger-api` info-level template, suggesting an exposed OpenAPI/
Swagger specification. On manual follow-up, the endpoint returns the static
Swagger UI HTML page (title "Swagger UI"), not a JSON API specification.
The URL path happens to match the template's detection pattern without the
application actually exposing a real schema at that path.

### Affected asset / parameter

- URL / endpoint: `http://127.0.0.1:3000/api-docs/swagger.json`
- Authentication context required: unauthenticated

### Steps to reproduce (showing why this is NOT a valid finding)

1. Request `GET /api-docs/swagger.json`.
2. The response is `200` with `Content-Type: text/html`, containing
   `<title>Swagger UI</title>` and Swagger UI's static asset references,
   not an OpenAPI JSON document
   (`evidence/example/findings/swagger-exposure/req_01.http`).
3. Attempting to parse the response body as JSON fails immediately - it is
   not a specification file, just a generic UI shell.

### Evidence

- Request/response: `evidence/example/findings/swagger-exposure/req_01.http`

### Why this was rejected

This is exactly the kind of signal the validator playbook
(`playbooks/validator.md`) exists to catch: a scanner's filename/path-based
pattern match firing on a page that happens to share a path convention with
real exposures, without actually containing the sensitive content the
template is meant to detect. No further testing was done on this path.

### Duplicate risk check

- N/A - rejected before reaching a reportable state.

---

## Before this goes to the platform

- [x] Not applicable - this finding was rejected during validation and
      will not be submitted anywhere. Recorded here to document that the
      pipeline's validation step correctly filtered out a scanner false
      positive rather than passing it through to a report.
