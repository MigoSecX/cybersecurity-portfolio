"""Analyze Set-Cookie headers without ever reporting cookie values."""
from __future__ import annotations

import re
from typing import Any, Sequence
from urllib.parse import urlsplit

from sectools_common import base_parser, emit, fetch, finding, redact_url, run, setup_logging

SENSITIVE = re.compile(r"sess|sid$|auth|token|jwt|remember|csrf|xsrf", re.I)


def parse_cookie(header: str) -> dict[str, Any] | None:
    """Parse one Set-Cookie value; the last duplicate attribute wins (RFC 6265)."""
    pair, *attributes = header.split(";")
    name, separator, _value = pair.partition("=")
    if not separator or not name.strip():
        return None
    attrs: dict[str, str] = {}
    for item in attributes:
        key, _, value = item.partition("=")
        attrs[key.strip().lower()] = value.strip()
    return {
        "name": name.strip(), "secure": "secure" in attrs, "httponly": "httponly" in attrs,
        "samesite": attrs.get("samesite"), "domain": attrs.get("domain"), "path": attrs.get("path"),
        "expires": attrs.get("expires"), "max_age": attrs.get("max-age"),
        "persistent": "max-age" in attrs or "expires" in attrs,
    }


def analyze_cookie(cookie: dict[str, Any], https: bool = True) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    name = cookie["name"]
    sensitive = bool(SENSITIVE.search(name))
    samesite = (cookie["samesite"] or "").lower()

    def add(identifier: str, severity: str, detail: str, fix: str) -> None:
        out.append(finding(identifier, severity, f"{name}: {identifier}", detail, fix))

    if not cookie["secure"]:
        add("NO-SECURE", "medium" if sensitive else "low",
            "The cookie may be sent over plaintext HTTP.", "Add Secure.")
    # CSRF double-submit cookies are meant to be script-readable.
    if not cookie["httponly"] and not re.search(r"csrf|xsrf", name, re.I):
        add("NO-HTTPONLY", "medium" if sensitive else "info",
            "Script, including injected script, can read it.", "Add HttpOnly if scripts do not need it.")
    if samesite not in {"strict", "lax", "none"}:
        add("SAMESITE-UNSET", "low", "Missing or invalid; defaults differ between browsers.",
            "Set SameSite=Lax or Strict explicitly.")
    elif samesite == "none":
        if not cookie["secure"]:
            add("NONE-INSECURE", "medium", "Chromium rejects SameSite=None without Secure.", "Add Secure.")
        if sensitive:
            add("SAMESITE-NONE", "info", "Sent cross-site; CSRF defenses must not rely on SameSite.",
                "Confirm cross-site use is required.")
    if cookie["domain"]:
        add("DOMAIN-SCOPE", "low" if sensitive else "info",
            f"Shared with subdomains of {cookie['domain'].lstrip('.')}.", "Omit Domain for a host-only cookie.")
    if sensitive and cookie["persistent"]:
        add("PERSISTENT", "info", "Survives browser restarts (unless already expired).",
            "Confirm the lifetime and enforce expiry server-side.")
    lower = name.lower()
    if lower.startswith("__host-") and not (cookie["secure"] and cookie["path"] == "/"
                                           and cookie["domain"] is None and https):
        add("HOST-PREFIX", "medium", "__Host- requirements not met; browsers reject it.",
            "Use Secure, Path=/, no Domain, over HTTPS.")
    if lower.startswith("__secure-") and not (cookie["secure"] and https):
        add("SECURE-PREFIX", "medium", "__Secure- requirements not met.", "Use Secure over HTTPS.")
    return out


def analyze(headers: Sequence[str], https: bool = True) -> dict[str, Any]:
    cookies = [c for c in map(parse_cookie, headers) if c]
    return {"cookies": cookies, "unparsed": len(headers) - len(cookies),
            "findings": [f for c in cookies for f in analyze_cookie(c, https)]}


def _main(argv: Sequence[str] | None) -> int:
    parser = base_parser("cookie-analyzer", "Analyze cookies set by one URL or given as headers.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("url", nargs="?")
    source.add_argument("--header", action="append", help="a Set-Cookie value (repeatable, offline)")
    args = parser.parse_args(argv)
    setup_logging(args.verbose)
    if args.header:
        result = analyze(args.header)
    else:
        response = fetch(args.url, args.timeout)
        result = {"url": redact_url(response.url),
                  **analyze(response.set_cookies, urlsplit(response.url).scheme == "https")}
    emit(result, args, "Cookie analysis")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    return run(_main, argv)
