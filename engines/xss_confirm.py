"""
XSS confirmation engine - proves a reflected/stored payload actually
EXECUTES as JavaScript in a real browser, rather than just appearing
somewhere in the response body (string reflection alone is the single
biggest source of XSS false positives: a payload can be present in the
HTML but neutered by encoding, a Content-Security-Policy, escaping inside
a JSON string, or landing in a context that never gets parsed as script).

Uses Playwright (a real, heavy dependency - the only non-stdlib one in
this project) to load the page in headless Chromium and check whether a
side effect only JS execution could cause actually happened: a marker
written to `window.__xss_confirmed__` by the payload itself. This also
means it works for genuinely JS-heavy SPAs that the project's plain
urllib-based testing/http_client.py cannot meaningfully render at all
(client-side routing, content injected after page load, etc.) - a real
capability gap closed, not just a nicer XSS checker.

Does NOT replace testing/http_client.py for the actual request that
plants the payload (e.g. submitting a stored-XSS comment) - that part
still goes through the gateway-checked HTTP client, exactly like every
other engine. This module only confirms execution, by loading a URL that
the earlier request caused to reflect/store the payload.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

from gateway.policy_gateway import PolicyGateway

try:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

# A payload that, if it executes as real JavaScript, sets a detectable
# marker rather than doing anything disruptive (no alert()/confirm(),
# which would block headless execution waiting on a dialog). Includes a
# per-call random token so a stale/cached page can't produce a false
# "confirmed" from a leftover marker set by an earlier, unrelated run.
MARKER_ATTR = "__xss_confirmed__"


def build_xss_probe(token: str) -> str:
    """Builds a payload that sets window.__xss_confirmed__ = '<token>' if
    it executes as JavaScript. Several vectors are combined (script tag,
    img onerror, svg onload) so that whichever context the payload lands
    in (a <script> block is cleanest, but many real-world sinks are HTML
    attributes), at least one of them should fire if execution is truly
    possible there - confirm_execution() only cares whether the marker
    ends up set, not which specific vector caused it.
    """
    return (
        f"<script>window.{MARKER_ATTR}='{token}'</script>"
        f"<img src=x onerror=\"window.{MARKER_ATTR}='{token}'\">"
        f"<svg onload=\"window.{MARKER_ATTR}='{token}'\">"
    )


@dataclass
class XssFinding:
    url: str
    verdict: str  # "confirmed_executes" | "does_not_execute" | "error"
    reasons: list = field(default_factory=list)
    token: str | None = None
    page_title: str | None = None
    console_errors: list = field(default_factory=list)


def confirm_execution(
    gateway: PolicyGateway,
    url: str,
    token: str,
    technique_tags: set,
    timeout_ms: int = 10000,
    extra_headers: dict | None = None,
    cookies: list | None = None,
) -> XssFinding:
    """Loads `url` in real headless Chromium and checks whether
    window.__xss_confirmed__ == token after the page settles - i.e.
    whether a payload containing that token (already planted via a prior
    gateway-checked HTTP request - see module docstring) actually executed
    as JavaScript when a real browser rendered the page.

    `cookies` lets an authenticated session (e.g. from a TesterHttpClient
    login) carry over into the browser context, for payloads that only
    reflect/trigger when viewed as a logged-in user - pass a list of dicts
    in Playwright's cookie format: {"name", "value", "domain", "path"}.
    """
    host = urlparse(url).hostname
    if not host:
        raise ValueError(f"Could not parse host from URL: {url!r}")
    # Scope/technique checks run BEFORE the PLAYWRIGHT_AVAILABLE check and
    # before any browser is touched - deliberately: "is this action even
    # allowed" must be answered regardless of whether the tool capable of
    # attempting it happens to be installed/importable right now. An
    # earlier version checked PLAYWRIGHT_AVAILABLE first, which meant a
    # missing/misconfigured Playwright install silently skipped scope
    # enforcement entirely instead of still correctly blocking an
    # out-of-scope request - found via a real environment mismatch during
    # testing (PATH resolving `python3` to a different interpreter than
    # the one Playwright was installed for), not a hypothetical concern.
    gateway.check_host(host)
    gateway.check_techniques(technique_tags)

    if not PLAYWRIGHT_AVAILABLE:
        return XssFinding(
            url=url, verdict="error", token=token,
            reasons=["playwright is not installed - 'pip install playwright && "
                      "playwright install chromium'"],
        )

    gateway.wait_for_rate_limit()

    console_errors = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            context = browser.new_context(extra_http_headers=extra_headers or {})
            if cookies:
                context.add_cookies(cookies)
            page = context.new_page()
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)

            try:
                page.goto(url, timeout=timeout_ms, wait_until="networkidle")
            except PlaywrightError as e:
                browser.close()
                return XssFinding(
                    url=url, verdict="error", token=token,
                    reasons=[f"page failed to load: {e}"],
                    console_errors=console_errors,
                )

            marker = page.evaluate(f"window.{MARKER_ATTR}")
            page_title = page.title()
            browser.close()
    except Exception as e:
        return XssFinding(
            url=url, verdict="error", token=token,
            reasons=[f"unexpected error driving headless browser: {e}"],
        )

    gateway.audit.log(
        event="xss_confirmation_attempt",
        url=url, token=token, marker_value=marker,
    )

    if marker == token:
        return XssFinding(
            url=url, verdict="confirmed_executes", token=token,
            page_title=page_title, console_errors=console_errors,
            reasons=[
                f"window.{MARKER_ATTR} was set to the expected token "
                f"{token!r} by loading the page in a real browser - the "
                f"payload actually executed as JavaScript, not just "
                f"appeared in the HTML source"
            ],
        )
    return XssFinding(
        url=url, verdict="does_not_execute", token=token,
        page_title=page_title, console_errors=console_errors,
        reasons=[
            f"window.{MARKER_ATTR} was {marker!r}, not the expected token "
            f"{token!r} - the payload did not execute (likely encoded/"
            f"escaped, blocked by CSP, or landed in a non-executing "
            f"context); check console_errors for a CSP violation message "
            f"specifically, which would confirm WHY it was blocked"
        ],
    )
