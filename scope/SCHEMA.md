# Scope file schema

One JSON file per program/target, stored at `scope/<program-slug>.scope.json`.
This file is produced once during intake (see `intake_questions.md`) and is
the single source of truth the gateway enforces against. If it's not in
this file, the gateway denies it by default.

## Top-level fields

| Field | Type | Required | Notes |
|---|---|---|---|
| `program_name` | string | yes | Human-readable name, e.g. "Acme Corp" |
| `platform` | string | yes | `"hackerone"`, `"bugcrowd"`, `"self_hosted_lab"`, or `"other"` |
| `program_url` | string | no | Link to the program page |
| `confirmed_by_user` | bool | yes | Must be `true` before any testing runs. Starts `false`. |
| `confirmed_at` | string (ISO 8601) or null | yes | Set when `confirmed_by_user` flips to true |
| `created_at` / `updated_at` | string (ISO 8601) | yes | |
| `in_scope` | array of asset objects | yes | See "Asset object" below |
| `out_of_scope` | array of asset objects | yes (can be empty) | Same shape; always wins over `in_scope`/wildcards |
| `allowed_technique_tags` | array of strings | yes | Tags from `gateway/technique_tags.py`. If empty/omitted, nothing is allowed — deny by default. |
| `banned_technique_tags` | array of strings | yes (can be empty) | Tags from the same vocabulary. Explicit deny always wins over `allowed_technique_tags`. |
| `banned_techniques_raw_notes` | string | no | Verbatim free text from the program's rules, for human reference only — not enforced directly |
| `rate_limit` | object | yes | `{"requests_per_second": number, "concurrent_connections": number, "notes": string}` |
| `test_accounts` | array of objects | no | `{"role": string, "username_env_var": string, "password_env_var": string, "notes": string}`. **Never put real credentials in this file** — only the *names* of environment variables that hold them (see `.env.example`). |
| `required_headers` | array of objects | no | `{"name": string, "value": string}` — e.g. a required `X-Bug-Bounty` header some programs mandate so they can identify test traffic |
| `data_handling_rules` | string | yes | Free text, e.g. "stop and report immediately if real user PII is encountered" |
| `safe_harbor` | object | no | `{"provided": bool, "notes": string}` |
| `disclosure_notes` | string | no | Embargo period, disclosure process, etc. |
| `special_instructions` | string | no | Anything unusual that doesn't fit the other fields |
| `raw_program_text` | string | yes | Verbatim paste of the program page + policy/rules page, kept for audit trail |

## Asset object (`in_scope` / `out_of_scope` entries)

```json
{
  "type": "domain | wildcard | ip | ip_range | mobile_app | other",
  "value": "the actual domain/wildcard/ip/app id",
  "max_severity": "critical | high | medium | low | null",
  "notes": "free text"
}
```

Wildcard matching rule the gateway uses: `*.example.com` matches any
hostname ending in `.example.com` (case-insensitive). It does **not**
automatically match the bare apex `example.com` — list the apex separately
if it's actually in scope. `out_of_scope` entries are checked first and
always override a wildcard match in `in_scope`.

## Why technique tags, not free-text rule matching

Program rules pages use inconsistent, ambiguous wording ("no automated
tools" — does that include Nuclei? Burp's active scanner?). Rather than
have code guess at runtime, the intake step (human + Copilot together)
reads the actual rules text and deliberately maps it onto the fixed
vocabulary in `gateway/technique_tags.py`. The gateway then does simple,
deterministic set membership checks — nothing fuzzy happens at the moment
it actually matters.

## Minimal example

See `scope/example.scope.json` for a fully filled-out example (the Juice
Shop lab target).
