"""Advanced IDOR and CSRF scenarios as pure functions. INTENTIONALLY VULNERABLE where fixed=False.

Each handler takes (state, request, fixed) and returns (status, body). No network is involved, so the
authorization logic can be read and tested directly.
"""
from __future__ import annotations

import copy
import hmac
import json
from urllib.parse import urlsplit

APP = "https://app.lab.invalid"
STATE = {
    "invoices": {1001: {"owner": "alice", "account": 7, "total": 40},
                 1002: {"owner": "bob", "account": 8, "total": 975}},
    "accounts": {7: "alice", 8: "bob"},
    "files": {"f-91c2": {"owner": "bob", "name": "payroll.pdf"}},
    "comments": [{"author": "bob", "text": "see attached", "file_id": "f-91c2"}],
    "profiles": {"alice": {"name": "Alice", "org": "red"}, "bob": {"name": "Bob", "org": "blue"}},
    "tokens": {"alice": "tok-alice", "bob": "tok-bob"},
    "email": {"alice": "alice@lab.invalid", "bob": "bob@lab.invalid"},
}


def fresh() -> dict:
    return copy.deepcopy(STATE)


# ---------------------------------------------------------------- IDOR
def write_idor(s, r, fixed):
    """GET checks ownership, but the write method on the same object was forgotten."""
    inv = s["invoices"].get(r["id"])
    if not inv or ((fixed or r["method"] == "GET") and inv["owner"] != r["user"]):
        return 404, {}
    if r["method"] == "PATCH":
        inv["total"] = r["body"]["total"]
    return 200, inv


def nested_idor(s, r, fixed):
    """The parent in the path is checked; the child is never tied to that parent."""
    if s["accounts"].get(r["account"]) != r["user"]:
        return 404, {}
    inv = s["invoices"].get(r["id"])
    if not inv or (fixed and inv["account"] != r["account"]):
        return 404, {}
    return 200, inv


def bulk_idor(s, r, fixed):
    """Only the first identifier of a batch is authorized."""
    ids = r["body"]["ids"]
    checked = ids if fixed else ids[:1]
    if any(s["invoices"].get(i, {}).get("owner") != r["user"] for i in checked):
        return 404, {}
    return 200, {"invoices": [s["invoices"][i] for i in ids]}


def leaked_id_chain(s, r, fixed):
    """A random file ID is treated as a secret, but a shared feed discloses it."""
    if r["path"] == "/feed":
        if fixed:
            return 200, [{k: v for k, v in c.items() if k != "file_id"} for c in s["comments"]]
        return 200, s["comments"]
    item = s["files"].get(r["id"])
    if not item or (fixed and item["owner"] != r["user"]):
        return 404, {}
    return 200, item


def mass_assignment(s, r, fixed):
    """The object is the caller's own, but the body may move it into another tenant."""
    profile = s["profiles"][r["user"]]
    allowed = {"name"} if fixed else set(profile)
    profile.update({k: v for k, v in r["body"].items() if k in allowed})
    return 200, profile


# ---------------------------------------------------------------- CSRF
def _change(s, r, value):
    s["email"][r["user"]] = value
    return 200, {"email": value}


def token_optional(s, r, fixed):
    """The token is validated only when the parameter is present."""
    token = r["body"].get("csrf_token")
    if (fixed or token is not None) and token != s["tokens"][r["user"]]:
        return 403, {}
    return _change(s, r, r["body"]["email"])


def token_unbound(s, r, fixed):
    """Any valid token is accepted, including the attacker's own."""
    token = r["body"].get("csrf_token", "")
    valid = (hmac.compare_digest(token, s["tokens"][r["user"]]) if fixed
             else token in s["tokens"].values())
    return _change(s, r, r["body"]["email"]) if valid else (403, {})


def method_confusion(s, r, fixed):
    """CSRF is enforced on POST only, while the handler also accepts GET."""
    if fixed and r["method"] != "POST":
        return 405, {}
    if r["method"] == "POST" and r["body"].get("csrf_token") != s["tokens"][r["user"]]:
        return 403, {}
    return _change(s, r, r["body"]["email"])


def json_as_text(s, r, fixed):
    """A JSON API that ignores Content-Type can be driven by an HTML form (no preflight)."""
    if fixed and r["headers"].get("Content-Type", "").split(";")[0] != "application/json":
        return 415, {}
    return _change(s, r, json.loads(r["raw"])["email"])


def weak_referer(s, r, fixed):
    """Substring matching on Referer instead of comparing the origin."""
    referer = r["headers"].get("Referer", "")
    if fixed:
        parts = urlsplit(referer)
        ok = f"{parts.scheme}://{parts.netloc}" == APP
    else:
        ok = "app.lab.invalid" in referer
    return _change(s, r, r["body"]["email"]) if ok else (403, {})


# ---------------------------------------------------------------- XSS
import html as _html
import json as _json
import re as _re

STATE["search_log"] = []
STATE["bio"] = {"alice": "front-end dev", "bob": "backend dev"}


def reflected_wrong_context(s, r, fixed):
    """Encoded for HTML body text, then placed inside an unquoted attribute."""
    query = r["body"]["q"]
    text = _html.escape(query) if fixed else query
    return 200, f'<input value={text}>' if not fixed else f'<input value="{_html.escape(query, True)}">'


def stored_bio(s, r, fixed):
    """A profile field is stored once, unescaped, and rendered on every later view."""
    if r["method"] == "POST":
        s["bio"][r["user"]] = r["body"]["bio"]
        return 200, {}
    bio = s["bio"][r["user"]]
    return 200, f"<p>{bio}</p>" if not fixed else f"<p>{_html.escape(bio)}</p>"


def json_content_type(s, r, fixed):
    """An API mirrors input in JSON but the response is served as text/html, so the browser renders it."""
    body = _json.dumps({"query": r["body"]["q"]})
    content_type = "application/json" if fixed else "text/html"
    return 200, (content_type, body)


def allowlist_bypass(s, r, fixed):
    """A naive <script> string filter is bypassed with an event handler."""
    value = r["body"]["name"]
    blocked = "<script" in value.lower() if not fixed else _re.search(r"<|>|on\w+\s*=", value, _re.IGNORECASE)
    if blocked:
        return 400, {}
    return 200, f"<span>{value}</span>" if not fixed else f"<span>{_html.escape(value)}</span>"


def dom_sink(s, r, fixed):
    """Client code that writes a URL fragment into innerHTML instead of textContent."""
    fragment = r["body"]["fragment"]
    sink = "innerHTML" if not fixed else "textContent"
    rendered = fragment if sink == "innerHTML" else _html.escape(fragment)
    s["search_log"].append(fragment)
    return 200, {"sink": sink, "rendered": rendered}
