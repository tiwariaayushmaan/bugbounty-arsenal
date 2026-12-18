## Finding: Directory listing on /ftp exposes internal backup files, and an extension allowlist filter can be bypassed with an encoded null byte to download them

**Program:** OWASP Juice Shop (local lab)
**Target:** http://127.0.0.1:3000/ftp
**Vulnerability class:** Information disclosure (directory listing) + security control bypass (file extension filter)
**Status:** validated
**Discovered:** 2026-12-18
**Technique tags used:** DIR_FUZZING (listed in scope's `allowed_technique_tags`)

### Summary (one paragraph, factual)

The `/ftp` path serves a live directory listing of files that appear to be
internal company documents and backups, including a password database
(`incident-support.kdbx`), source/config backups (`package.json.bak`,
`package-lock.json.bak`), and other files marked confidential in their own
content. A server-side control limits direct downloads to `.md` and `.pdf`
extensions ("Only .md and .pdf files are allowed!"), but this filter can be
bypassed by appending a URL-encoded null byte and a fake allowed extension
(`%2500.md`), after which the server returns the original file's actual
content regardless of its real extension.

### Affected asset / parameter

- URL / endpoint: `http://127.0.0.1:3000/ftp` (listing), `http://127.0.0.1:3000/ftp/<filename>%2500.md` (bypass)
- Parameter(s) / header(s) involved: the path segment after `/ftp/`
- Authentication context required: unauthenticated

### Steps to reproduce

1. Request `GET /ftp` with no authentication. The response is a full
   directory listing (`evidence/example/findings/ftp-directory-listing/req_01.http`),
   including file names, sizes and modified dates for files such as
   `incident-support.kdbx`, `package.json.bak`, `package-lock.json.bak`,
   `coupons_2013.md.bak`, `acquisitions.md`, `announcement_encrypted.md`,
   and `suspicious_errors.yml`.
2. Request `GET /ftp/package.json.bak` directly. The server returns
   `403 Only .md and .pdf files are allowed!`
   (`evidence/example/findings/ftp-directory-listing/req_03.http`).
3. Request `GET /ftp/package.json.bak%2500.md` instead. The server decodes
   `%2500` to a literal null byte, matches the trailing `.md` for its
   extension check, then truncates the filename at the null byte when
   actually opening the file on disk - returning the full, real content of
   `package.json.bak` with a `200` status
   (`evidence/example/findings/ftp-directory-listing/req_09.http`, which is
   the independent validator re-check of this exact request).

### Evidence

- Directory listing: `evidence/example/findings/ftp-directory-listing/req_01.http`
- Blocked direct `.bak` request (filter working as intended for a raw request): `req_03.http`
- Filter bypass returning real file content: `req_09.http` (independent
  validator re-check of the original bypass seen in `req_05.http`, which
  used a different file name)
- Independent validator re-check (fresh client/session) reproducing both
  the listing and the bypass: `req_07.http`, `req_08.http`, `req_09.http`

### Impact

Confirmed: an unauthenticated user can enumerate and download internal
files that were clearly not meant to be public - at minimum
`package.json.bak` (confirmed to return real, readable JSON content
identifying the application name/version and author) and `acquisitions.md`
(confirmed to return a document whose own text says "This document is
confidential! Do not distribute!", describing planned company
acquisitions). `incident-support.kdbx` is a KeePass password database file;
its presence in a world-readable, unauthenticated listing is itself a
serious exposure regardless of whether its encrypted contents are crackable,
and was not downloaded further in this test (stopping at confirming it's
listed and reachable, consistent with the "avoid bulk data access" testing
principle). `coupons_2013.md.bak` was also retrieved via the bypass but its
content is not human-readable plaintext (likely obfuscated/encoded by the
application itself) - noted as retrieved but not claimed as cleartext
business data.

### Suggested severity

High. Justification: unauthenticated, no user interaction required,
directly exposes real internal files (confirmed confidential business
document + credential vault file + source/config backups), and the
"only .md/.pdf" control that's supposed to limit exposure is itself
bypassable with a single well-known technique (encoded null byte), so it
provides no real protection against arbitrary file download from the
exposed directory.

### Suggested remediation

Disable directory listing on `/ftp` entirely (or any path serving internal
files). If the directory must remain, serve files through an explicit
allowlist of filenames rather than relying on extension matching done
before path/filename sanitization, and reject any filename containing a
null byte or other control characters before it reaches the filesystem
call, not only when visually checking the extension.

### Methodology note (required, factual, keep short)

Identified via automated recon (reconftw's nuclei/robots.txt pass flagged
`/ftp` as disallowed in robots.txt, which prompted a manual look), then
manually tested and independently re-validated through this project's own
scope-gated HTTP test client, with every request/response logged as
evidence before conclusions were drawn.

### Duplicate risk check

- Searched program's known-issues / hall of fame if public: N/A - this is
  OWASP Juice Shop, a deliberately vulnerable practice application. This
  "finding" is in fact one of its well-known, intentional training
  challenges, not a real, undisclosed vulnerability. Recorded here purely
  to validate this project's pipeline end-to-end, not as something to
  submit anywhere.
- Any reason to suspect this is already known: yes, by design (see above).

---

## Before this goes to the platform

- [x] Validator playbook completed (`playbooks/validator.md`) and finding
      marked `validated`.
- [x] Personally re-ran the PoC outside the original script, confirmed it
      still works (see independent validator re-check above).
- [x] Severity and impact statements reflect only what was actually
      confirmed (direct content of two files), not assumed for the others.
- [x] Methodology note is accurate.
- [ ] **N/A - this target is a local practice lab, not a real program.
      Nothing from this report is intended for submission anywhere.**
