"""Infer who owns what, then find traffic that contradicts it."""
from __future__ import annotations

from collections import defaultdict

from .ingest import singular

OWNER_KEYS = ("owner_id", "user_id", "created_by", "account_id")


def walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v)


def identities(requests):
    """account -> its user id, learned from /me style responses."""
    out = {}
    for r in requests:
        path = r.template.split("?")[0].rstrip("/")
        if r.ok and path.endswith(("/me", "/whoami")) and isinstance(r.body, dict) and "id" in r.body:
            out[r.account] = str(r.body["id"])
    return out


def infer_owners(requests, config):
    """(type, id) -> (account, reason). Merely reading an object is NOT ownership."""
    users = {uid: acct for acct, uid in identities(requests).items()}
    claims = defaultdict(dict)  # obj -> {account: (rank, reason)}

    def claim(obj, account, rank, reason):
        if account not in claims[obj] or rank < claims[obj][account][0]:
            claims[obj][account] = (rank, reason)

    for r in requests:
        if not r.ok or r.body is None:
            continue
        kind = singular(r.template.rstrip("/").split("/")[-1])
        # 1. explicit owner field naming a known test account
        for d in walk(r.body):
            if "id" not in d:
                continue
            for key in OWNER_KEYS:
                if str(d.get(key)) in users:
                    typ = r.refs[-1][0] if r.template.endswith("{id}") and r.refs else kind
                    claim((typ, str(d["id"])), users[str(d[key])], 1, f"`{key}` field")
        # 2. the account created it
        if r.method == "POST" and r.status == 201 and isinstance(r.body, dict) and "id" in r.body:
            claim((kind, str(r.body["id"])), r.account, 2, "created by this account")
        # 3. it appears in the account's own listing
        if r.method == "GET" and isinstance(r.body, list) and not r.refs:
            for d in r.body:
                if isinstance(d, dict) and "id" in d:
                    claim((kind, str(d["id"])), r.account, 3, "listed in this account's collection")

    owners = {}
    for obj, by in claims.items():
        best = min(rank for rank, _ in by.values())
        top = [(a, why) for a, (rank, why) in by.items() if rank == best]
        if len(top) == 1:  # claimed equally by several accounts means shared
            owners[obj] = top[0]
    for key, account in config.get("owners", {}).items():
        owners[tuple(key.split(":", 1))] = (account, "set by you")
    for key in config.get("shared", []):
        owners.pop(tuple(key.split(":", 1)), None)
    for obj in [o for o in owners if o[0] in config.get("public_types", [])]:
        del owners[obj]
    return owners


def analyze(requests, config=None):
    config = config or {}
    owners = infer_owners(requests, config)
    admins = set(config.get("privileged_accounts", []))
    accounts = sorted({r.account for r in requests} - admins)

    denied = defaultdict(int)  # template -> non-owner denials seen
    tried = set()
    for r in requests:
        for obj in r.refs:
            tried.add((r.account, r.template, obj))
            if obj in owners and owners[obj][0] != r.account and r.denied:
                denied[r.template] += 1
    guarded = {obj for r in requests if r.denied for obj in r.refs
               if obj in owners and owners[obj][0] != r.account}

    findings, seen = [], set()
    for r in requests:
        if r.account in admins or not r.ok:
            continue
        # The last reference is the object the endpoint acts on.
        if r.refs:
            obj = r.refs[-1]
            key = (r.account, r.template, obj)
            if obj in owners and owners[obj][0] != r.account and key not in seen:
                seen.add(key)
                owner, why = owners[obj]
                returned = any(str(d.get("id")) == obj[1] for d in walk(r.body))
                reasons = [f"{obj[0]} {obj[1]} belongs to {owner} ({why})",
                           f"{r.account} received HTTP {r.status}"]
                score = 1
                if returned:
                    score += 1
                    reasons.append("the response contains the object")
                if obj in guarded:
                    score += 1
                    reasons.append("another endpoint denies non-owners this object")
                if denied[r.template]:
                    reasons.append("this endpoint denied some non-owner requests, so checks are inconsistent")
                findings.append({
                    "kind": "access", "confidence": ["low", "medium", "high"][score - 1],
                    "account": r.account, "owner": owner, "object": f"{obj[0]}:{obj[1]}",
                    "endpoint": r.template, "url": r.url, "method": r.method, "reasons": reasons})
        # Objects of other accounts that show up in a response
        for d in walk(r.body) if not r.refs else []:
            for name, value in d.items():
                if not name.endswith("_id") or name in OWNER_KEYS:
                    continue
                obj = (name[:-3], str(value))
                key = ("leak", r.account, r.template, obj)
                if obj in owners and owners[obj][0] != r.account and key not in seen:
                    seen.add(key)
                    findings.append({
                        "kind": "id-leak", "confidence": "low", "account": r.account,
                        "owner": owners[obj][0], "object": f"{obj[0]}:{obj[1]}",
                        "endpoint": r.template, "url": r.url, "method": r.method,
                        "reasons": [f"response exposes `{name}` of another account's object"]})

    # What you have not tried yet. Nothing is sent: these are for manual testing.
    shapes = {}
    for r in requests:
        if r.ok and r.refs and r.refs[-1] in owners and owners[r.refs[-1]][0] == r.account:
            shapes.setdefault((r.template, r.account), r)
    todo = []
    for (template, owner), r in shapes.items():
        for other in accounts:
            if other != owner and (other, template, r.refs[-1]) not in tried:
                todo.append({"account": other, "owner": owner, "method": r.method, "url": r.url,
                             "priority": "high" if r.refs[-1] in guarded else "normal"})
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (order[f["confidence"]], f["url"]))
    todo.sort(key=lambda t: (t["priority"] != "high", t["url"], t["account"]))
    return {"owners": {f"{t}:{i}": a for (t, i), (a, _) in owners.items()},
            "findings": findings, "untested": todo}
