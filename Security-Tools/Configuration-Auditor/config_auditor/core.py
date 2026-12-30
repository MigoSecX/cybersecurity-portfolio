"""Offline review of a single nginx configuration file for a few well-defined mistakes."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Sequence

from sectools_common import ToolError, base_parser, emit, finding, run, setup_logging

TOKEN = re.compile(r"""\s+|\#[^\n]*|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|([{};])|((?:\$\{\w+\}|[^\s{};"'])+)""")


@dataclass
class Directive:
    name: str
    args: list[str]
    line: int
    children: list["Directive"] = field(default_factory=list)


def parse(text: str) -> list[Directive]:
    root = Directive("", [], 0)
    stack, words, position, start = [root], [], 0, 0
    while position < len(text):
        match = TOKEN.match(text, position)
        if not match:
            raise ToolError(f"cannot parse near line {text.count(chr(10), 0, position) + 1}")
        quoted, punct, word = match.groups()
        line = text.count("\n", 0, position) + 1
        position = match.end()
        if quoted or word:
            start = start if words else line
            words.append(quoted[1:-1] if quoted else word)
        elif punct == "}":
            if words or len(stack) == 1:
                raise ToolError(f"unexpected '}}' at line {line}")
            stack.pop()
        elif punct:
            if not words:
                raise ToolError(f"unexpected {punct!r} at line {line}")
            node = Directive(words[0], words[1:], start)
            stack[-1].children.append(node)
            words = []
            if punct == "{":
                if len(stack) > 50:
                    raise ToolError("configuration nested too deeply")
                stack.append(node)
    if words or len(stack) != 1:
        raise ToolError("unterminated directive or block")
    return root.children


def _walk(nodes: list[Directive], parents: tuple[Directive, ...] = ()
          ) -> Iterator[tuple[Directive, tuple[Directive, ...]]]:
    for node in nodes:
        yield node, parents
        yield from _walk(node.children, (*parents, node))


def audit(text: str) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []

    def add(node: Directive, identifier: str, severity: str, title: str, detail: str, fix: str) -> None:
        out.append({"line": node.line, **finding(identifier, severity, title, detail, fix)})

    for node, parents in _walk(parse(text)):
        name, args = node.name, node.args
        if name == "server_tokens" and args == ["on"]:
            add(node, "TOKENS", "info", "Version disclosure enabled", "server_tokens on", "Set it to off.")
        if name == "autoindex" and args == ["on"]:
            add(node, "AUTOINDEX", "medium", "Directory listing enabled",
                "Files may be enumerated.", "Disable unless intended.")
        if name == "ssl_protocols" and {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"} & set(args):
            add(node, "PROTOCOLS", "medium", "Legacy protocol configured", " ".join(args),
                "Use TLSv1.2 TLSv1.3.")
        if name == "location" and args:
            path = args[-1]
            modifier = args[0] if len(args) > 1 else ""
            aliases = [c for c in node.children if c.name == "alias" and c.args]
            if modifier in {"", "^~"} and not path.endswith("/") and aliases \
                    and aliases[0].args[0].endswith("/"):
                add(aliases[0], "ALIAS-TRAVERSAL", "high", "Possible traversal through alias",
                    f"location {path} has no trailing slash but its alias does.",
                    f"Use location {path}/ and confirm in a lab.")
        if name in {"server", "location", "if"}:
            own = {c.args[0].lower() for c in node.children if c.name == "add_header" and c.args}
            if own:
                for parent in reversed(parents):
                    inherited = {c.args[0].lower() for c in parent.children
                                 if c.name == "add_header" and c.args}
                    if inherited:
                        if lost := inherited - own:
                            add(node, "HEADER-INHERIT", "low", "add_header replaces inherited headers",
                                f"Not inherited here: {', '.join(sorted(lost))}",
                                "Repeat them in this block (or review add_header_inherit, nginx 1.29.3+).")
                        break
    return out


def _main(argv: Sequence[str] | None) -> int:
    parser = base_parser("config-auditor", "Audit one nginx config file offline.", network=False)
    parser.add_argument("config", type=Path)
    args = parser.parse_args(argv)
    setup_logging(args.verbose)
    try:
        if args.config.stat().st_size > 1_048_576:
            raise ToolError("file larger than 1 MiB")
        text = args.config.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ToolError(f"cannot read configuration: {exc}") from exc
    emit({"file": args.config.name, "findings": audit(text),
          "note": "include files are not followed; no findings does not mean secure."},
         args, "Configuration audit")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    return run(_main, argv)
