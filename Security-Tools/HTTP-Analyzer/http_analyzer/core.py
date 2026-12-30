"""Summarize one HTTP exchange: status, redirects, content type, disclosure."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlsplit

from sectools_common import Response, base_parser, emit, fetch, finding, redact_url, run, setup_logging

SECRET_HEADERS = {"set-cookie", "authorization", "proxy-authorization"}
CLASSES = {1: "informational", 2: "success", 3: "redirection", 4: "client error", 5: "server error"}


def status_class(status: int) -> str:
    return CLASSES.get(status // 100, "non-standard")


def observe(response: Response) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for name in ("server", "x-powered-by", "x-aspnet-version"):
        value = response.header(name)
        if value and (name != "server" or any(c.isdigit() for c in value)):
            out.append(finding("DISCLOSURE", "info", f"{name} discloses software details", value,
                               "Suppress version details; patching matters more."))
    if response.body and not response.header("content-type"):
        out.append(finding("NO-CONTENT-TYPE", "low", "Body without Content-Type",
                           "Clients have to guess the type.", "Set Content-Type."))
    origin = response.header("access-control-allow-origin")
    if origin in {"*", "null"}:
        out.append(finding("CORS", "info" if origin == "*" else "low", f"CORS allows origin {origin}",
                           "Impact depends on what the endpoint returns. Browsers block * with credentials.",
                           "Allow only required origins."))
    for hop in response.redirects:
        if urlsplit(hop["from"]).scheme == "https" and urlsplit(hop["to"]).scheme == "http":
            out.append(finding("DOWNGRADE", "medium", "HTTPS redirects to HTTP", str(hop),
                               "Redirect only to HTTPS."))
    if response.status >= 500:
        out.append(finding("SERVER-ERROR", "info", "Server error", f"Status {response.status}",
                           "Check logs; confirm no stack traces are returned."))
    return out


def analyze(response: Response) -> dict[str, Any]:
    return {
        "url": redact_url(response.url), "status": response.status,
        "status_class": status_class(response.status),
        "content_type": response.header("content-type"), "server": response.header("server"),
        "body_bytes_read": len(response.body), "body_truncated": response.truncated,
        "redirects": response.redirects, "redirect_note": response.stopped,
        "headers": {k: "REDACTED" if k in SECRET_HEADERS
                    else redact_url(v) if k == "location" else v
                    for k, v in response.headers.items()},
        "observations": observe(response),
    }


def _main(argv: Sequence[str] | None) -> int:
    parser = base_parser("http-analyzer", "Analyze the HTTP response of one URL (GET).")
    parser.add_argument("url")
    parser.add_argument("--max-redirects", type=int, default=5, choices=range(0, 21), metavar="0-20")
    parser.add_argument("--html", type=Path, metavar="FILE", help="write an HTML report")
    args = parser.parse_args(argv)
    setup_logging(args.verbose)
    emit(analyze(fetch(args.url, args.timeout, args.max_redirects)), args, "HTTP analysis")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    return run(_main, argv)
