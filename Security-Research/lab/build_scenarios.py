"""Run each advanced scenario both ways and write IDOR/SCENARIOS.md and CSRF/SCENARIOS.md."""
from __future__ import annotations

import inspect
import json
from pathlib import Path

import scenarios as sc

ROOT = Path(__file__).resolve().parent.parent
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
EVIL = "attacker@lab.invalid"


def req(method, path, user="alice", body=None, headers=None, **extra):
    return {"method": method, "path": path, "user": user, "body": body or {},
            "headers": headers or {}, **extra}


# topic, title, handler, requests, check(results, state) -> exploited?, why, how to find, impact, fix
CASES = [
    ("IDOR", "Write method left unprotected", sc.write_idor,
     [req("GET", "/invoices/1002", id=1002), req("PATCH", "/invoices/1002", body={"total": 1}, id=1002)],
     lambda res, s: s["invoices"][1002]["total"] == 1,
     "Authorization was added to the read path only.",
     "When GET is refused, still replay PUT, PATCH and DELETE with your second test account's object.",
     "Another user's data is modified.", "One ownership check shared by every method."),
    ("IDOR", "Parent checked, child not", sc.nested_idor,
     [req("GET", "/accounts/7/invoices/1002", account=7, id=1002)],
     lambda res, s: res[-1][0] == 200,
     "The code proves you own account 7, not that invoice 1002 belongs to it.",
     "Keep your own parent ID and swap only the child ID.",
     "Cross-account read through a path that looks protected.", "Query the child through the parent."),
    ("IDOR", "Batch authorizes the first item only", sc.bulk_idor,
     [req("POST", "/invoices/export", body={"ids": [1001, 1002]})],
     lambda res, s: res[-1][0] == 200,
     "The check was written for one object and reused for a list.",
     "Put your own ID first and the second account's ID after it; also try reversing them.",
     "Other users' records appear in an export.", "Authorize every element before returning any."),
    ("IDOR", "Chain: leaked random ID, then direct access", sc.leaked_id_chain,
     [req("GET", "/feed"), req("GET", "/files/f-91c2", id="f-91c2")],
     lambda res, s: res[-1][0] == 200,
     "Unpredictability was used in place of authorization.",
     "Search every response for identifiers of objects you should not be able to open.",
     "A private file record is read without guessing. Each half looks minor alone.",
     "Authorize the download. Removing the leak is secondary."),
    ("IDOR", "Related: mass assignment across tenants", sc.mass_assignment,
     [req("PATCH", "/me", body={"name": "A", "org": "blue"})],
     lambda res, s: s["profiles"]["alice"]["org"] == "blue",
     "Strictly a property-level authorization flaw, not IDOR: the server binds every submitted field.",
     "Send back fields that responses show but the form does not offer, using your own test tenants.",
     "A user joins another tenant, if later checks trust this field.", "Allow-list writable fields."),
    ("CSRF", "Token checked only when present", sc.token_optional,
     [req("POST", "/email", body={"email": EVIL}, headers=FORM)],
     lambda res, s: s["email"]["alice"] == EVIL,
     "Missing is treated differently from wrong.",
     "Delete the whole parameter, not just its value.", "Forged email change.", "Require the token."),
    ("CSRF", "Token not bound to the session", sc.token_unbound,
     [req("POST", "/email", body={"email": EVIL, "csrf_token": "tok-bob"}, headers=FORM)],
     lambda res, s: s["email"]["alice"] == EVIL,
     "The server checks that a token exists somewhere, not that it is this user's.",
     "Use account B's valid token in account A's request.",
     "An attacker with any account can forge requests.", "Compare with the current session's token."),
    ("CSRF", "GET accepted on a POST-protected action", sc.method_confusion,
     [req("GET", "/email?email=" + EVIL, body={"email": EVIL})],
     lambda res, s: s["email"]["alice"] == EVIL,
     "The filter covers one method and the router accepts more.",
     "Replay the action as GET with the parameters in the query.",
     "A top-level link can trigger it, and SameSite=Lax cookies accompany such navigation.",
     "Allow only the intended method."),
    ("CSRF", "JSON endpoint reachable with text/plain", sc.json_as_text,
     [req("POST", "/api/email", headers={"Content-Type": "text/plain"},
          raw=json.dumps({"email": EVIL}))],
     lambda res, s: s["email"]["alice"] == EVIL,
     "Developers assume JSON implies a preflight; the server never checks the media type.",
     "Change Content-Type to text/plain and see whether the body is still parsed.",
     "Cross-origin forms can drive the API if the browser attaches credentials.",
     "Require application/json and keep a CSRF defense."),
    ("CSRF", "Referer substring check", sc.weak_referer,
     [req("POST", "/email", body={"email": EVIL},
          headers={**FORM, "Referer": "https://app.lab.invalid.attacker.invalid/"})],
     lambda res, s: s["email"]["alice"] == EVIL,
     "The trusted name may appear anywhere in the string.",
     "Put the target hostname in a subdomain, path or query of your test origin.",
     "The only defense is bypassed. Referrer policy affects what a real browser sends.",
     "Compare scheme and host exactly; prefer tokens or Fetch Metadata."),
]


def execute(handler, requests, check, fixed):
    state = sc.fresh()
    results = [handler(state, r, fixed) for r in requests]
    return results, check(results, state)


def show(r):
    lines = [f"{r['method']} {r['path']}   (session: {r['user']})"]
    lines += [f"{k}: {v}" for k, v in r["headers"].items()]
    body = r.get("raw") or (json.dumps(r["body"]) if r["body"] and r["method"] != "GET" else "")
    return "\n".join(lines + ([body] if body else []))


def main():
    for topic in ("IDOR", "CSRF", "XSS"):
        out = [(f"# {topic}: advanced scenarios\n\nGenerated by `lab/build_scenarios.py`. These call the "
               "handlers directly: they demonstrate server logic, **not** HTTP transport or browser "
               "behavior. Request lines are schematic.\n")]
        for number, case in enumerate((c for c in CASES if c[0] == topic), 1):
            _, title, handler, requests, check, why, find, impact, fix = case
            bad, exploited = execute(handler, requests, check, False)
            good, still = execute(handler, requests, check, True)
            assert exploited and not still, title
            pairs = "\n\n".join(
                f"{show(r)}\n  vulnerable -> {b[0]} {json.dumps(b[1])}\n  fixed      -> {g[0]} {json.dumps(g[1])}"
                for r, b, g in zip(requests, bad, good))
            out.append(f"\n## {number}. {title}\n\n**Root cause.** {why}\n\n**How to test.** {find}\n\n"
                       f"**Impact.** {impact}\n\n```text\n{pairs}\n```\n\n**Fix.** {fix}\n\n"
                       f"```python\n{inspect.getsource(handler)}```\n")
            print("ok", topic, number, title)
        (ROOT / topic / "SCENARIOS.md").write_text("".join(out), encoding="utf-8")


if __name__ == "__main__":
    main()

CASES += [
    ("XSS", "Encoded for the wrong HTML context", sc.reflected_wrong_context,
     [req("GET", "/search", body={"q": '" autofocus onfocus=alert(1) x="'})],
     lambda res, s: 'value=" autofocus' in res[-1][1],  # a literal, un-encoded quote breaks the attribute
     "HTML-entity encoding protects text nodes, not an unquoted attribute value.",
     "Try breaking out of every attribute, not only the body: unquoted, single- and double-quoted.",
     "Script runs in the victim's session as soon as the input is reflected.",
     "Quote the attribute and apply attribute encoding, not body encoding."),
    ("XSS", "Stored XSS in a profile field", sc.stored_bio,
     [req("POST", "/bio", body={"bio": "<img src=x onerror=alert(document.cookie)>"}),
      req("GET", "/bio")],
     lambda res, s: "<img src=x onerror=" in res[-1][1],
     "Input is sanitized nowhere on the way in or out.",
     "Store a vector once, then view the page as every user who can see that profile.",
     "Runs for every visitor, not only the one who submitted it; higher impact than reflected.",
     "Escape on output every time stored data is rendered, regardless of input-side checks."),
    ("XSS", "JSON response served with an HTML content type", sc.json_content_type,
     [req("POST", "/api/echo", body={"q": '</script><script>alert(1)</script>'})],
     lambda res, s: res[-1][1][0] == "text/html",
     "Being valid JSON does not matter if the browser is told to render it as HTML.",
     "Check Content-Type on every API response, not only the documented ones.",
     "A JSON body becomes a script-injection point.",
     "Serve application/json, and set X-Content-Type-Options: nosniff everywhere."),
    ("XSS", "Tag filter bypassed with an event handler", sc.allowlist_bypass,
     [req("POST", "/name", body={"name": '<img src=x onerror=alert(1)>'})],
     lambda res, s: res[-1][0] == 200,
     "Blocklists enumerate known bad strings instead of encoding the output.",
     "Try every tag and attribute, not just <script>, including SVG and event handlers.",
     "The filter gives a false sense of safety while remaining exploitable.",
     "Encode on output; use an allowlist sanitizer (e.g. DOMPurify) only if raw HTML is required."),
    ("XSS", "DOM XSS through innerHTML", sc.dom_sink,
     [req("POST", "/render", body={"fragment": '<img src=x onerror=alert(1)>'})],
     lambda res, s: "<img" in res[-1][1]["rendered"],  # unescaped '<' means the browser parses it as a tag
     "innerHTML parses its argument as HTML; textContent never does.",
     "Trace client-side sinks (innerHTML, document.write, eval) back to a URL or storage source.",
     "Can run without the request ever reaching the server, so server-side filters miss it.",
     "Use textContent or a template API that does not parse markup from untrusted input."),
]
