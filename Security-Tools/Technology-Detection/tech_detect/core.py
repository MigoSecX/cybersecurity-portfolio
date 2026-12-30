"""Passive technology hints from a single response."""
from __future__ import annotations

import re
from typing import Sequence

from sectools_common import Response, base_parser, emit, fetch, redact_url, run, setup_logging

# (technology, category, where, pattern, confidence)
SIGNATURES = (
    ("nginx", "web server", "header:server", r"\bnginx(?:/([\d.]+))?", "medium"),
    ("Apache HTTP Server", "web server", "header:server", r"\bApache(?:/([\d.]+)|$| )", "medium"),
    ("Microsoft IIS", "web server", "header:server", r"Microsoft-IIS(?:/([\d.]+))?", "medium"),
    ("Cloudflare", "infrastructure", "header:cf-ray", r".+", "medium"),
    ("Amazon CloudFront", "infrastructure", "header:x-amz-cf-id", r".+", "medium"),
    ("Varnish", "infrastructure", "header:via", r"varnish", "medium"),
    ("PHP", "language", "header:x-powered-by", r"\bPHP(?:/([\d.]+))?", "medium"),
    ("Express", "framework", "header:x-powered-by", r"\bExpress\b", "medium"),
    ("ASP.NET", "framework", "header:x-powered-by", r"ASP\.NET", "medium"),
    ("PHP", "language", "cookie", r"^PHPSESSID=", "low"),
    ("Java servlet container", "framework", "cookie", r"^JSESSIONID=", "low"),
    ("Django", "framework", "cookie", r"^csrftoken=", "low"),
    ("Laravel", "framework", "cookie", r"^laravel_session=", "medium"),
    ("WordPress", "CMS", "body", r"<meta[^>]+name=[\"']generator[\"'][^>]+WordPress ?([\d.]+)?", "medium"),
    ("WordPress", "CMS", "body", r"/wp-(?:content|includes)/", "low"),
    ("Drupal", "CMS", "header:x-generator", r"Drupal ?(\d+)?", "medium"),
    ("Next.js", "JS framework", "body", r"id=[\"']__NEXT_DATA__[\"']|/_next/static/", "medium"),
    ("Nuxt", "JS framework", "body", r"window\.__NUXT__|/_nuxt/", "medium"),
    ("Angular", "JS framework", "body", r"\bng-version=[\"']([\d.]+)", "medium"),
    ("jQuery", "JS library", "body", r"<script[^>]+src=[^>]*jquery[-.]?([\d.]*\d)?(?:\.min)?\.js", "low"),
)


def detect(response: Response) -> list[dict[str, object]]:
    text = response.body.decode("utf-8", "replace")
    found: dict[str, dict[str, object]] = {}
    for name, category, where, pattern, confidence in SIGNATURES:
        if where == "body":
            values = [text]
        elif where == "cookie":
            values = response.set_cookies
        else:
            values = [response.header(where.split(":", 1)[1]) or ""]
        for value in values:
            match = re.search(pattern, value, re.I) if value else None
            if not match:
                continue
            entry = found.setdefault(name, {"technology": name, "category": category,
                                            "confidence": confidence, "version_claimed": None,
                                            "evidence": []})
            if confidence == "medium":
                entry["confidence"] = confidence
            if match.lastindex and match.group(1):
                entry["version_claimed"] = match.group(1)
            evidence: list[str] = entry["evidence"]  # type: ignore[assignment]
            if where not in evidence:
                evidence.append(where)
            break
    return list(found.values())


def _main(argv: Sequence[str] | None) -> int:
    parser = base_parser("tech-detect", "Estimate technologies from one response (passive).")
    parser.add_argument("url")
    args = parser.parse_args(argv)
    setup_logging(args.verbose)
    response = fetch(args.url, args.timeout)
    emit({"url": redact_url(response.url), "status": response.status, "body_truncated": response.truncated,
          "technologies": detect(response),
          "note": "Estimates only. Indicators can be absent, stale or spoofed."}, args, "Technology hints")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    return run(_main, argv)
