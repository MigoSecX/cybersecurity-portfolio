"""Load HAR or Burp XML captures. One capture file per test account."""
from __future__ import annotations

import base64
import json
import re
import xml.etree.ElementTree as ET  # nosec B405
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

ID_RE = re.compile(
    r"^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|[0-9a-f]{16,}|[a-z]{2,8}_(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{3,})$", re.I)


@dataclass
class Request:
    account: str
    method: str
    url: str
    status: int
    body: object = None  # parsed JSON response, or None
    template: str = ""
    refs: list = field(default_factory=list)  # [(type, id)] from path and query

    def __post_init__(self):
        parts = urlsplit(self.url)
        out, prev = [], "object"
        for seg in parts.path.split("/"):
            if ID_RE.match(seg):
                self.refs.append((singular(prev), seg))
                out.append("{id}")
            else:
                out.append(seg)
                prev = seg or prev
        for key, value in parse_qsl(parts.query):
            m = re.match(r"(.+?)_?[Ii]d$", key)
            if m and ID_RE.match(value):
                self.refs.append((singular(m.group(1)), value))
        self.template = f"{self.method} {parts.netloc}{'/'.join(out)}"

    @property
    def ok(self):
        return 200 <= self.status < 300

    @property
    def denied(self):
        return self.status in (401, 403, 404)


def singular(word):
    word = word.lower()
    if word.endswith("ies"):
        return word[:-3] + "y"
    return word[:-1] if word.endswith("s") else word


def _json(text):
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def load_har(account, data):
    for e in data["log"]["entries"]:
        req, res = e["request"], e["response"]
        content = res.get("content", {})
        text = content.get("text")
        if text and content.get("encoding") == "base64":
            text = base64.b64decode(text).decode("utf-8", "replace")
        yield Request(account, req["method"].upper(), req["url"], res["status"], _json(text))


def load_burp(account, raw):
    if "<!ENTITY" in raw:
        raise ValueError("refusing XML that declares entities")
    for item in ET.fromstring(raw).iter("item"):  # nosec B314
        node = item.find("response")
        data = (node.text or "") if node is not None else ""
        if node is not None and node.get("base64") == "true":
            data = base64.b64decode(data).decode("utf-8", "replace")
        body = re.split(r"\r?\n\r?\n", data, maxsplit=1)
        yield Request(account, item.findtext("method", "GET").upper(), item.findtext("url", ""),
                      int(item.findtext("status") or 0), _json(body[1]) if len(body) > 1 else None)


def load(account, path):
    with open(path, encoding="utf-8") as fh:
        raw = fh.read()
    if raw.lstrip().startswith("<"):
        return list(load_burp(account, raw))
    return list(load_har(account, json.loads(raw)))
