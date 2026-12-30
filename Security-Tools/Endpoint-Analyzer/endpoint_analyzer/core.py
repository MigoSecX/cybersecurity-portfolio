"""Inventory an explicit list of URLs within an explicit host scope."""
from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlsplit

from sectools_common import ToolError, base_parser, emit, fetch, normalize_url, redact_url, run, setup_logging

log = logging.getLogger("sectools.endpoints")


def read_lines(path: Path) -> list[str]:
    """Non-empty, non-comment lines of a UTF-8 file of at most 1 MiB."""
    try:
        if path.stat().st_size > 1_048_576:
            raise ToolError(f"{path}: file larger than 1 MiB")
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ToolError(f"cannot read {path}: {exc}") from exc
    return [s for line in text.splitlines() if (s := line.strip()) and not s.startswith("#")]


def inventory(urls: Sequence[str], scope: set[str], timeout: float, delay: float) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in urls:
        row: dict[str, Any] = {"url": "", "state": "", "status": None, "category": None,
                               "content_type": None, "redirects": [], "note": None}
        try:
            url = normalize_url(raw)
        except ToolError:
            rows.append({**row, "url": "(invalid entry)", "state": "invalid", "note": "invalid URL"})
            continue
        if url in seen:
            continue
        seen.add(url)
        row["url"] = redact_url(url)
        if urlsplit(url).hostname not in scope:
            rows.append({**row, "state": "out-of-scope"})
            continue
        try:
            response = fetch(url, timeout)
            row.update(state="checked", status=response.status, category=f"{response.status // 100}xx",
                       content_type=response.header("content-type"), redirects=response.redirects,
                       note=response.stopped)
        except ToolError as exc:
            log.warning("%s", exc)
            row.update(state="error", note=str(exc))
        rows.append(row)
        time.sleep(delay)
    return rows


def _main(argv: Sequence[str] | None) -> int:
    parser = base_parser("endpoint-analyzer", "Check only the URLs listed in a file.")
    parser.add_argument("urls", type=Path, help="one URL per line")
    parser.add_argument("--scope", action="append", required=True, metavar="HOST",
                        help="exact authorized hostname (repeatable)")
    parser.add_argument("--delay", type=float, default=0.2, help="pause between requests (default: 0.2)")
    parser.add_argument("--csv", type=Path, metavar="FILE")
    args = parser.parse_args(argv)
    setup_logging(args.verbose)
    if not 0 <= args.delay <= 60:
        parser.error("--delay must be between 0 and 60")
    scope = {h.lower().rstrip(".") for h in args.scope}
    rows = inventory(read_lines(args.urls), scope, args.timeout, args.delay)
    emit({"scope": sorted(scope), "endpoints": rows}, args, "Endpoint inventory", rows)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    return run(_main, argv)
