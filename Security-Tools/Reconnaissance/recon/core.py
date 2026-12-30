"""Organize user-supplied hostnames; optionally probe in-scope HTTP services."""
from __future__ import annotations

import ipaddress
import re
import time
from pathlib import Path
from typing import Any, Sequence

from endpoint_analyzer.core import read_lines
from sectools_common import ToolError, base_parser, emit, fetch, run, setup_logging
from tech_detect.core import detect

LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)$")


def normalize_host(raw: str) -> str | None:
    """Return a canonical DNS name, or None for URLs, IPs, wildcards and junk."""
    host = raw.strip().lower().rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
        ipaddress.ip_address(host)
        return None
    except UnicodeError:
        return None
    except ValueError:
        pass
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(LABEL.match(x) for x in labels):
        return None
    return host


def in_scope(host: str, roots: Sequence[str]) -> bool:
    return any(host == root or host.endswith("." + root) for root in roots)


def organize(entries: Sequence[str], roots: Sequence[str], excluded: set[str]) -> dict[str, Any]:
    hosts: dict[str, str] = {}
    rejected: list[str] = []
    out_of_scope: set[str] = set()
    for entry in entries:
        host = normalize_host(entry)
        if host is None:
            rejected.append(entry[:100])
        elif host in excluded or not in_scope(host, roots):
            out_of_scope.add(host)
        else:
            root = max((r for r in roots if in_scope(host, [r])), key=len)
            hosts[host] = root
    return {"hosts": [{"host": h, "root": hosts[h]} for h in sorted(hosts)],
            "out_of_scope": sorted(out_of_scope), "rejected": rejected}


def probe(rows: list[dict[str, Any]], timeout: float, delay: float) -> None:
    for row in rows:
        for scheme in ("https", "http"):
            try:
                response = fetch(f"{scheme}://{row['host']}/", timeout, max_redirects=2)
            except ToolError as exc:
                row[f"{scheme}_status"], row[f"{scheme}_note"] = None, str(exc)
            else:
                row[f"{scheme}_status"], row[f"{scheme}_note"] = response.status, response.stopped
                row[f"{scheme}_technology"] = [t["technology"] for t in detect(response)]
            time.sleep(delay)


def _main(argv: Sequence[str] | None) -> int:
    parser = base_parser("recon-inventory", "Build a scoped host inventory from your own datasets.")
    parser.add_argument("datasets", type=Path, nargs="+", help="files with one hostname per line")
    parser.add_argument("--root", action="append", required=True, help="authorized root domain")
    parser.add_argument("--exclude", action="append", default=[], help="exact host to exclude")
    parser.add_argument("--probe", action="store_true", help="send GET / over HTTPS and HTTP")
    parser.add_argument("--delay", type=float, default=0.5)
    parser.add_argument("--csv", type=Path, metavar="FILE")
    args = parser.parse_args(argv)
    setup_logging(args.verbose)
    if not 0 <= args.delay <= 60:
        parser.error("--delay must be between 0 and 60")
    roots = [normalize_host(r) for r in args.root]
    if not all(roots):
        raise ToolError("every --root must be a domain name such as example.com")
    entries = [line for path in args.datasets for line in read_lines(path)]
    result = organize(entries, [r for r in roots if r], {e.lower().rstrip(".") for e in args.exclude})
    if args.probe:
        probe(result["hosts"], args.timeout, args.delay)
    emit(result, args, "Host inventory", result["hosts"])
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    return run(_main, argv)
