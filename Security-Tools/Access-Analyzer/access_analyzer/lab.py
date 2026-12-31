"""Deliberately vulnerable demo API and benchmark. Binds to 127.0.0.1 only. Never deploy it."""
from __future__ import annotations

import json
import pathlib
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .engine import analyze
from .ingest import load

USERS = {"tok-alice": 1, "tok-bob": 2}
DB = {
    "invoices": {101: {"id": 101, "owner_id": 1, "total": 40}, 202: {"id": 202, "owner_id": 2, "total": 75}},
    "orders": {301: {"id": 301, "owner_id": 1, "invoice_id": 101}, 402: {"id": 402, "owner_id": 2, "invoice_id": 202}},
    "notes": {501: {"id": 501, "text": "alice private"}, 602: {"id": 602, "text": "bob private"}},
    "products": {901: {"id": 901, "name": "widget"}},
}
NOTE_OWNER = {501: 1, 602: 2}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        uid = USERS.get(self.headers.get("Authorization", ""))
        if uid is None:
            return self.send(401, {})
        parts = self.path.strip("/").split("/")[1:]
        if parts == ["me"]:
            return self.send(200, {"id": uid})
        table = DB.get(parts[0]) if parts else None
        if table is None:
            return self.send(404, {})

        def owner(o):
            return NOTE_OWNER[o["id"]] if parts[0] == "notes" else o.get("owner_id")

        if len(parts) == 1:
            if parts[0] == "products":
                return self.send(200, list(table.values()))
            return self.send(200, [o for o in table.values() if owner(o) == uid])
        obj = table.get(int(parts[1])) if parts[1].isdigit() else None
        if obj is None:
            return self.send(404, {})
        if parts[0] == "products":
            return self.send(200, obj)
        if len(parts) == 3 and parts[2] == "pdf":
            return self.send(200, obj)  # BUG: invoice export skips the owner check
        if parts[0] == "notes":
            return self.send(200, obj)  # BUG: notes never check ownership
        if owner(obj) != uid:
            return self.send(403, {})
        return self.send(200, obj)


def serve(port=0):
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


OWN = {"alice": ["invoices/101", "invoices/101/pdf", "orders/301", "notes/501"],
       "bob": ["invoices/202", "invoices/202/pdf", "orders/402", "notes/602"]}
PLANTED = {"/api/invoices/{id}/pdf", "/api/notes/{id}"}


def capture(base, name, paths):
    entries = []
    for path in paths:
        url = f"{base}/api/{path}"
        req = urllib.request.Request(url, headers={"Authorization": f"tok-{name}"})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5) as res:  # nosec B310
                status, text = res.status, res.read().decode()
        except urllib.error.HTTPError as err:
            status, text = err.code, err.read().decode()
        entries.append({"request": {"method": "GET", "url": url},
                        "response": {"status": status, "content": {"text": text}}})
    return {"log": {"entries": entries}}


def run(out="samples"):
    server = serve()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % server.server_address[1]
    pathlib.Path(out).mkdir(exist_ok=True)
    requests = []
    for name, other in (("alice", "bob"), ("bob", "alice")):
        paths = ["me", "invoices", "orders", "notes", "products", "products/901"] + OWN[name] + OWN[other]
        path = pathlib.Path(out, f"{name}.har")
        path.write_text(json.dumps(capture(base, name, paths), indent=1))
        requests += load(name, path)
    server.shutdown()
    server.server_close()
    return analyze(requests)


def score(result):
    found = {"/" + f["endpoint"].split("/", 1)[1] for f in result["findings"] if f["kind"] == "access"}
    return {"true_positives": len(found & PLANTED), "false_positives": len(found - PLANTED),
            "missed": len(PLANTED - found)}


if __name__ == "__main__":
    print(score(run()))
