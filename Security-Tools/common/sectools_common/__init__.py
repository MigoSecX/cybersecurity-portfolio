"""Shared plumbing: URL validation, bounded HTTP fetching, reports and CLI options."""
from __future__ import annotations

import argparse
import csv
import html
import json
import logging
import math
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import unquote, urlencode, urljoin, urlsplit, urlunsplit

import requests
import urllib3

log = logging.getLogger("sectools")
USER_AGENT = "sectools/0.1 (authorized security assessment)"
MAX_BODY = 512 * 1024
REDIRECTS = {301, 302, 303, 307, 308}
DEFAULT_PORTS = {"http": 80, "https": 443}


class ToolError(Exception):
    """An expected failure that is shown to the user without a traceback."""


def normalize_url(raw: str) -> str:
    """Validate and canonicalize an http(s) URL; a bare host defaults to https."""
    text = raw.strip()
    if not text or any(c.isspace() or ord(c) < 32 or c == "\\" for c in text):
        raise ToolError(f"invalid URL: {raw!r}")
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise ToolError(f"invalid URL: {raw!r} ({exc})") from exc
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise ToolError(f"unsupported scheme: {scheme!r}")
    if parts.username is not None or parts.password is not None:
        raise ToolError("credentials in URLs are not accepted")
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise ToolError(f"URL has no host: {raw!r}")
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != DEFAULT_PORTS[scheme]:
        netloc += f":{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def redact_url(url: str) -> str:
    """Mask every query value so that tokens do not end up in reports."""
    parts = urlsplit(url)
    if not parts.query and not parts.fragment:
        return url
    # A component without "=" may itself be the secret, so it is masked whole.
    query = "&".join(
        urlencode({unquote(item.split("=", 1)[0]): "REDACTED"}) if "=" in item else "REDACTED"
        for item in parts.query.split("&") if item
    )
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]
    set_cookies: list[str]
    body: bytes
    truncated: bool
    redirects: list[dict[str, Any]] = field(default_factory=list)
    stopped: str | None = None  # why a redirect was not followed

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


def fetch(url: str, timeout: float = 10.0, max_redirects: int = 5, verify: bool = True) -> Response:
    """GET a URL. Redirects are followed by hand and never leave the starting host."""
    current = normalize_url(url)
    host = urlsplit(current).hostname
    chain: list[dict[str, Any]] = []
    session = requests.Session()
    session.trust_env = False  # no implicit proxies or .netrc credentials
    with session:
        while True:
            try:
                with session.get(current, timeout=timeout, allow_redirects=False, stream=True,
                                 verify=verify, headers={"User-Agent": USER_AGENT}) as raw:
                    body = b""
                    deadline = time.monotonic() + timeout
                    # read1 returns what has arrived, so a trickling server cannot stall the deadline.
                    while chunk := raw.raw.read1(8192, decode_content=True):
                        if time.monotonic() > deadline:
                            raise ToolError(f"reading {redact_url(current)} exceeded {timeout}s")
                        body += chunk
                        if len(body) > MAX_BODY:
                            break
                    result = Response(
                        url=current, status=raw.status_code,
                        headers={k.lower(): v for k, v in raw.headers.items()},
                        set_cookies=list(raw.raw.headers.getlist("Set-Cookie")),
                        body=body[:MAX_BODY], truncated=len(body) > MAX_BODY, redirects=chain,
                    )
            except (requests.RequestException, urllib3.exceptions.HTTPError, OSError, UnicodeError, ValueError) as exc:
                raise ToolError(f"request to {redact_url(current)} failed: {type(exc).__name__}") from exc
            location = result.header("location")
            if result.status not in REDIRECTS or not location:
                return result
            try:
                target = normalize_url(urljoin(current, location))
            except (ToolError, ValueError):
                result.stopped = "invalid or non-HTTP redirect target"
                return result
            chain.append({"status": result.status, "from": redact_url(current), "to": redact_url(target)})
            if urlsplit(target).hostname != host:
                result.stopped = "redirect leaves the starting host; not followed"
                return result
            if len(chain) > max_redirects:
                result.stopped = "redirect limit reached"
                return result
            current = target


def finding(identifier: str, severity: str, title: str, detail: str, fix: str) -> dict[str, str]:
    return {"id": identifier, "severity": severity, "title": title, "detail": detail, "remediation": fix}


def _csv_cell(value: Any) -> str:
    if isinstance(value, (dict, list)):
        value = json.dumps(value)
    text = "" if value is None else str(value)
    # Neutralize spreadsheet formula injection from server-controlled strings.
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def write_csv(path: Path, rows: Sequence[dict[str, Any]]) -> None:
    names = list(dict.fromkeys(k for row in rows for k in row))
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=names)
        writer.writeheader()
        writer.writerows({k: _csv_cell(row.get(k)) for k in names} for row in rows)


def to_html(title: str, data: Any) -> str:
    def render(value: Any) -> str:
        if isinstance(value, dict):
            rows = "".join(f"<tr><th>{html.escape(str(k))}</th><td>{render(v)}</td></tr>"
                           for k, v in value.items())
            return f"<table>{rows}</table>"
        if isinstance(value, list):
            return "<ul>" + "".join(f"<li>{render(v)}</li>" for v in value) + "</ul>" if value else "none"
        return html.escape(str(value))

    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
            "style-src 'unsafe-inline'\"><style>body{font-family:sans-serif}td,th{border:1px solid #999;"
            "padding:4px;text-align:left;vertical-align:top;word-break:break-word}"
            "table{border-collapse:collapse}</style>"
            f"<title>{html.escape(title)}</title></head><body><h1>{html.escape(title)}</h1>"
            f"{render(data)}</body></html>")


def _positive(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return number


def base_parser(prog: str, description: str, network: bool = True) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=prog, description=description,
                                     epilog="Use only on systems you are authorized to assess.")
    if network:
        parser.add_argument("--timeout", type=_positive, default=10.0, help="seconds (default: 10)")
    parser.add_argument("--json", type=Path, metavar="FILE", help="write a JSON report")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    return parser


def setup_logging(verbose: bool) -> None:
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")


def printable(text: str) -> str:
    """Strip terminal control characters from untrusted strings."""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "?", text)


def emit(data: dict[str, Any], args: argparse.Namespace, title: str,
         rows: Sequence[dict[str, Any]] | None = None) -> None:
    """Print JSON to stdout and write any requested report files."""
    text = json.dumps(data, indent=2)
    print(printable(text))
    try:
        if args.json:
            args.json.write_text(text + "\n", encoding="utf-8")
        if getattr(args, "html", None):
            args.html.write_text(to_html(title, data), encoding="utf-8")
        if getattr(args, "csv", None):
            write_csv(args.csv, rows or [])
    except OSError as exc:
        raise ToolError(f"cannot write report: {exc}") from exc


def run(func: Any, argv: Sequence[str] | None) -> int:
    """Uniform exit codes: 0 completed, 1 expected error, 130 interrupted."""
    try:
        return int(func(argv))
    except ToolError as exc:
        print(f"error: {printable(str(exc))}", file=__import__("sys").stderr)
        return 1
    except KeyboardInterrupt:
        return 130
