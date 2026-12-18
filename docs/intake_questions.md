# Intake: turning a program page into a scope file

This is the playbook for the very first step of working on any program —
whether it's a real HackerOne/Bugcrowd program or a practice lab. Follow it
every time, no exceptions, before any tool runs against a target.

## Step 1 — Paste everything

Paste the full text of:
1. The program's scope page (in-scope / out-of-scope assets, severity caps).
2. The program's policy/rules page (allowed techniques, banned techniques,
   rate limits, safe harbor, disclosure process, required test accounts or
   headers).
3. Anything else the program states that doesn't fit cleanly elsewhere
   (e.g. "we are currently not accepting reports about X", a freeze window,
   special instructions for AI/automation disclosure).

Paste it verbatim, don't summarize it yourself first — the raw text goes
into `raw_program_text` in the scope file as the audit record, and
Copilot should read the original wording when mapping it to technique tags
rather than working from a lossy paraphrase.

## Step 2 — Copilot drafts the scope file

Ask Copilot directly: *"Compile a scope file for \<program name\> from the
text above."* Copilot should:

1. Create `scope/<program-slug>.scope.json` following `scope/SCHEMA.md`.
2. List every in-scope and out-of-scope asset exactly as written (don't
   invent wildcards or narrow things that weren't stated).
3. Map the program's rules text onto `gateway/technique_tags.py` tags:
   - Anything the program explicitly bans → `banned_technique_tags`.
   - Anything the program explicitly allows, or doesn't restrict and is a
     normal part of web testing → `allowed_technique_tags`.
   - **When wording is ambiguous, Copilot must ask rather than guess** —
     list the ambiguous line back to you and ask how to classify it. Silent
     guessing on this step is the single highest-risk mistake in the whole
     pipeline.
4. Fill `rate_limit`, `test_accounts` (env var names only, never real
   secrets), `required_headers`, `data_handling_rules`, `safe_harbor`,
   `disclosure_notes` from the text.
5. Leave `confirmed_by_user: false` — Copilot never sets this to true
   itself.

## Step 3 — You review and confirm

Read the generated scope file in full, including `raw_program_text` next
to the structured fields, and check:
- Every in-scope/out-of-scope entry matches the program page exactly.
- The technique tag mapping matches your own understanding of the rules.
- Rate limits and any required headers/test accounts are right.
- Nothing from the program's text was dropped or silently reinterpreted.

Then set `confirmed_by_user: true` and `confirmed_at` to the current time
yourself (or ask Copilot to set it after you've explicitly said "confirmed").
**`PolicyGateway` refuses to run at all until this is true** — this is
enforced in code (`gateway/policy_gateway.py`), not just a convention.

## Step 4 — Validate

Run:

```
python3 scripts/validate_scope.py scope/<program-slug>.scope.json
```

This checks the file loads, has no contradictions (a tag can't be both
allowed and banned), and reports the current confirmation status.

## When the program updates its scope mid-engagement

Programs sometimes change scope or rules. Re-paste the updated text, diff
it against the existing scope file yourself, update it, and re-confirm
(`confirmed_by_user` should be deliberately re-set, not left stale as
`true` from a previous version). Treat an unconfirmed scope file as
"testing is paused" by default.
