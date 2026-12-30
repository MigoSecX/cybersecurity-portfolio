"""INTENTIONALLY VULNERABLE lab. Binds to 127.0.0.1 only. Never deploy or expose it."""
from __future__ import annotations

import json
import secrets
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

USERS = {"alice": "alice-lab-pw", "bob": "bob-lab-pw"}


def new_state() -> dict:
    return {"sessions": {}, "email": {u: f"{u}@lab.invalid" for u in USERS},
            "invoices": {1001: {"owner": "alice", "total": "40.00"}, 1002: {"owner": "bob", "total": "975.00"}}}


class Lab(BaseHTTPRequestHandler):
    server_version = "Lab/1.0"
    sys_version = ""

    def reply(self, status: int, body: dict, cookie: str | None = None) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def session(self) -> dict | None:
        try:
            jar = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        return self.server.state["sessions"].get(jar["session"].value) if "session" in jar else None

    def form(self) -> dict[str, str]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return {}
        if not 0 <= length <= 4096:
            return {}
        return {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}

    def do_GET(self) -> None:
        session = self.session()
        if not session:
            return self.reply(401, {"error": "login required"})
        if self.path == "/fixed/csrf":
            return self.reply(200, {"csrf_token": session["csrf"]})
        prefix, _, number = self.path.rpartition("/")
        if prefix in {"/vuln/invoices", "/fixed/invoices"} and number.isdecimal():
            invoice = self.server.state["invoices"].get(int(number))
            # VULNERABLE route: authenticated, but ownership is never checked.
            if invoice and (prefix == "/vuln/invoices" or invoice["owner"] == session["user"]):
                return self.reply(200, invoice)
        self.reply(404, {"error": "not found"})

    def do_POST(self) -> None:
        form = self.form()
        if self.path == "/login":
            user = form.get("user", "")
            if user not in USERS or not secrets.compare_digest(form.get("password", "").encode(),
                                                               USERS[user].encode()):
                return self.reply(401, {"error": "bad credentials"})
            token = secrets.token_urlsafe(32)
            self.server.state["sessions"][token] = {"user": user, "csrf": secrets.token_urlsafe(32)}
            # No Secure flag only because the lab is plain HTTP on loopback.
            return self.reply(200, {"user": user}, f"session={token}; HttpOnly; Path=/; SameSite=Lax")
        session = self.session()
        if not session:
            return self.reply(401, {"error": "login required"})
        if self.path == "/fixed/email":
            if self.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}:
                return self.reply(403, {"error": "cross-origin request refused"})
            if not secrets.compare_digest(form.get("csrf_token", "").encode(), session["csrf"].encode()):
                return self.reply(403, {"error": "missing or wrong CSRF token"})
        if self.path in {"/vuln/email", "/fixed/email"} and "@" in form.get("email", ""):
            self.server.state["email"][session["user"]] = form["email"]
            return self.reply(200, {"email": form["email"]})
        self.reply(400, {"error": "bad request"})

    def log_message(self, *args: object) -> None:
        pass


def make_server(port: int = 8000) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), Lab)
    server.state = new_state()
    return server


if __name__ == "__main__":
    print("Vulnerable lab on http://127.0.0.1:8000 (Ctrl+C to stop)")
    make_server().serve_forever()
