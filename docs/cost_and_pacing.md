# Cost and pacing notes

Captured here so these decisions survive beyond chat history. Revisit the
actual numbers once we have real data from the first few programs —
these are planning estimates, not guarantees.

## Model choice

Starting point: **Copilot itself as the reasoning engine** for all phases
(triage, tester, validator, report drafting) — no external API key, no
extra monthly spend beyond the existing Copilot subscription. This was
chosen specifically to validate the pipeline design (does the gateway
work, does the playbook structure produce real findings, is the workflow
usable) before committing to API spend.

Upgrade path, if/when justified by real results: hybrid multi-model setup
with a frontier model (e.g. GPT-5-class) as the tester/exploit-crafting
agent and Claude Opus-class for validation/report-writing/scope-compiling,
based on real-world evidence (XBOW's reported results switching their
tester role to GPT-5) rather than CTF-benchmark numbers alone, which
measure a different kind of task.

## Where cost concentrates (once on paid APIs)

Roughly: tester loop ~70-80%, validator ~15%, report writer ~10%, recon
triage classification small in comparison. The tester loop is therefore
the main lever.

## The real cost-control lever: batch size, not program size

"One program" is not a fixed unit of cost — a program's listed scope can
be a handful of fixed domains or a wildcard that enumerates to 100+ real
hosts after recon. The actual cost driver is **how many candidates get
deep-tested**, which is a number you choose, not something the program
dictates. Default batch size for this project: **6-10 hand-picked
candidates per run** (see `playbooks/triage.md`) — not everything recon
discovers.

## Manual-work substitutions that cut cost without cutting quality

These assume a human (you) who already has the security background to do
them well — they're not corner-cutting, they're moving work to the place
it was always going to happen anyway:

1. **You pick the candidates after triage**, instead of letting all
   recon-classified candidates proceed automatically. Biggest lever.
2. **You do the final PoC re-verification yourself** (already required by
   `reports/TEMPLATE.md`'s checklist) rather than paying for an extra
   automated re-check pass on top of your own.
3. **You write the final submitted report text yourself** from the
   structured finding record, rather than having a model produce fully
   polished prose that then gets rewritten anyway. This also naturally
   produces a genuinely human-written submission, which is what you
   wanted for a different reason (see the honesty-in-reports note in
   `docs/architecture.md`).

## Pacing

Start with **1-2 programs tested deeply** rather than spreading thin
across many programs. Submitting a high volume of low-signal reports is
the exact pattern HackerOne/Bugcrowd are now penalizing (duplicate/
invalid-report thresholds, "AI slop" policy changes) — fewer, well-
verified findings protect account standing and are also just more likely
to actually pay out.
