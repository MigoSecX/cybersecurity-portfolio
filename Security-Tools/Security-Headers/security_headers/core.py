"""Assess security-related response headers."""
from __future__ import annotations

import re
from typing import Mapping, Sequence
from urllib.parse import urlsplit

from sectools_common import base_parser, emit, fetch, finding, redact_url, run, setup_logging


def parse_csp(value: str) -> dict[str, list[str]]:
    """Parse one policy. Duplicate directives are ignored after the first, as browsers do."""
    policy: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.split()
        if tokens:
            policy.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return policy


def _check_csp(value: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if "," in value:
        return [finding("CSP-MULTI", "info", "Multiple policies present",
                        "Policies are enforced together; review this case by hand.",
                        "Verify the combined effect in a browser.")]
    policy = parse_csp(value)
    scripts = policy.get("script-src", policy.get("default-src"))
    if scripts is None:
        out.append(finding("CSP-NO-SCRIPT", "medium", "CSP does not restrict scripts",
                           "Neither script-src nor default-src is set.", "Add a restrictive script-src."))
    else:
        hashed = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in scripts)
        if "'unsafe-inline'" in scripts and not hashed:
            out.append(finding("CSP-INLINE", "medium", "Inline script is allowed",
                               "'unsafe-inline' removes most protection against injected script.",
                               "Use nonces or hashes."))
        if "'unsafe-eval'" in scripts:
            out.append(finding("CSP-EVAL", "low", "eval() is allowed", "'unsafe-eval' is present.",
                               "Remove string-to-code APIs and this keyword."))
        if "'strict-dynamic'" not in scripts and {"*", "http:", "https:", "data:"} & set(scripts):
            out.append(finding("CSP-BROAD", "medium", "Broad script sources",
                               "Scripts may load from very broad origins.", "Use nonces or exact sources."))
    if "object-src" not in policy and policy.get("default-src") != ["'none'"]:
        out.append(finding("CSP-OBJECT", "low", "object-src not set explicitly",
                           "Plugin content may not be blocked.", "Set object-src 'none'."))
    if "base-uri" not in policy:
        out.append(finding("CSP-BASE", "low", "base-uri missing",
                           "base-uri does not fall back to default-src.", "Set base-uri 'none' or 'self'."))
    return out


def analyze(headers: Mapping[str, str], url: str) -> list[dict[str, str]]:
    """Return findings for lower-cased header names."""
    out: list[dict[str, str]] = []
    https = urlsplit(url).scheme == "https"
    csp = headers.get("content-security-policy")
    if csp is None:
        out.append(finding("CSP-MISSING", "medium", "No enforced Content-Security-Policy",
                           "No defense in depth against injected script. Not itself an XSS flaw.",
                           "Deploy a nonce- or hash-based policy; test in report-only mode first."))
    else:
        out += _check_csp(csp)

    hsts = headers.get("strict-transport-security")
    if not https:
        out.append(finding("PLAINTEXT", "medium", "Response served over HTTP",
                           "Traffic can be read or changed in transit; HSTS is ignored over HTTP.",
                           "Redirect to HTTPS and set HSTS there."))
    elif hsts is None:
        out.append(finding("HSTS-MISSING", "medium", "No Strict-Transport-Security",
                           "Later visits may still be attempted over HTTP.",
                           "Send max-age=31536000 once every covered host supports HTTPS."))
    else:
        match = re.search(r'(?:^|;)\s*max-age\s*=\s*"?(\d+)"?\s*(?:;|$)', hsts, re.I)
        if not match:
            out.append(finding("HSTS-INVALID", "medium", "HSTS has no valid max-age", hsts,
                               "Send a numeric max-age."))
        elif int(match.group(1)) < 15_552_000:
            out.append(finding("HSTS-SHORT", "low", "HSTS max-age below 180 days", hsts,
                               "Raise max-age after verifying HTTPS coverage."))

    if headers.get("x-content-type-options", "").split(",")[0].strip().lower() != "nosniff":
        out.append(finding("NOSNIFF", "low", "X-Content-Type-Options is not nosniff",
                           "Browsers may MIME-sniff the response.", "Send X-Content-Type-Options: nosniff."))

    xfo = headers.get("x-frame-options", "").strip().upper()
    ancestors = parse_csp(csp).get("frame-ancestors") if csp else None
    if ancestors is None and xfo not in {"DENY", "SAMEORIGIN"}:
        out.append(finding("FRAMING", "medium", "No effective framing restriction",
                           "Clickjacking may be possible if the page has state-changing UI.",
                           "Set CSP frame-ancestors 'none' or 'self'."))
    elif ancestors is not None and {"*", "http:", "https:"} & set(ancestors):
        out.append(finding("FRAMING-BROAD", "medium", "frame-ancestors is very broad",
                           "It overrides X-Frame-Options in supporting browsers.", "List exact origins."))

    referrer = headers.get("referrer-policy")
    if referrer is None:
        out.append(finding("REFERRER-MISSING", "info", "No Referrer-Policy header",
                           "Current browsers default to strict-origin-when-cross-origin.",
                           "Set the policy explicitly."))
    elif referrer.split(",")[-1].strip().lower() in {"unsafe-url", "no-referrer-when-downgrade"}:
        out.append(finding("REFERRER-WEAK", "low", "Full URL may be sent cross-origin", referrer,
                           "Use strict-origin-when-cross-origin or no-referrer."))
    if "permissions-policy" not in headers:
        out.append(finding("PERMISSIONS-MISSING", "info", "No Permissions-Policy",
                           "Browser feature defaults apply.", "Disable features the site does not use."))
    return out


CHECKED = ("content-security-policy", "strict-transport-security", "x-content-type-options",
           "x-frame-options", "referrer-policy", "permissions-policy")


def _main(argv: Sequence[str] | None) -> int:
    parser = base_parser("security-headers", "Analyze security headers of one URL.")
    parser.add_argument("url")
    args = parser.parse_args(argv)
    setup_logging(args.verbose)
    response = fetch(args.url, args.timeout)
    emit({"url": redact_url(response.url), "status": response.status, "redirect_note": response.stopped,
          "headers": {name: response.header(name) for name in CHECKED},
          "findings": analyze(response.headers, response.url)}, args, "Security headers")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    return run(_main, argv)
