"""Offline access control review of captures made with your own test accounts."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET  # nosec B405
from pathlib import Path
from typing import Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sectools_common import ToolError, base_parser, emit, run, setup_logging

from .engine import analyze
from .ingest import load

MAX_CAPTURE = 100 * 1024 * 1024


def safe_url(url: str) -> str:
    """Mask query values except object IDs, which are needed to reproduce a finding."""
    parts = urlsplit(url)
    query = urlencode([(k, v if re.search(r"_?[Ii]d$", k) else "REDACTED")
                       for k, v in parse_qsl(parts.query, keep_blank_values=True)])
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, query, ""))


def _read_config(path: Path | None) -> dict:
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ToolError(f"cannot read config: {exc}") from exc
    if not isinstance(data, dict):
        raise ToolError("config must be a JSON object")
    return data


def _main(argv: Sequence[str] | None) -> int:
    parser = base_parser("access-analyzer", "Find access control gaps in captured traffic, offline.", network=False)
    parser.add_argument("--account", action="append", required=True, metavar="NAME=FILE",
                        help="HAR or Burp XML capture of one test account; repeat per account")
    parser.add_argument("--config", type=Path, help="JSON: owners, shared, public_types, privileged_accounts")
    parser.add_argument("--html", type=Path, metavar="FILE", help="write an HTML report")
    args = parser.parse_args(argv)
    setup_logging(args.verbose)
    requests = []
    for spec in args.account:
        name, sep, path = spec.partition("=")
        if not (sep and name and path):
            raise ToolError("--account needs NAME=FILE")
        try:
            if Path(path).stat().st_size > MAX_CAPTURE:
                raise ToolError(f"{path} is larger than 100 MiB")
            requests += load(name, path)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, ET.ParseError) as exc:
            raise ToolError(f"cannot read capture {path}: {type(exc).__name__}") from exc
    if len({r.account for r in requests}) < 2:
        raise ToolError("captures from at least two accounts are needed")
    result = analyze(requests, _read_config(args.config))
    for row in result["findings"] + result["untested"]:
        row["url"] = safe_url(row["url"])
    emit(result, args, "Access control review")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    return run(_main, argv)
