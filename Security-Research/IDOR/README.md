# Insecure Direct Object Reference (IDOR)

## Introduction

The application takes an object identifier from the client and acts on that object without checking that
this user may perform this action on it. The violated principles are complete mediation (check every
access) and least privilege. APIs call it Broken Object Level Authorization, the first entry of the
[OWASP API Security Top 10 2023][api1]. The weakness is [CWE-639][cwe].

It exists because authentication is usually solved once, centrally, while ownership depends on the data
model and has to be enforced at every object access. A new route that forgets the check still works
perfectly for honest users, so ordinary testing does not notice.

## Mechanism

The router matches `/invoices/{id}`, the session layer confirms who is calling, and the data layer loads
the row by primary key. Nothing connects the second step to the third:

```python
invoice = db.get(invoice_id)                                   # vulnerable
invoice = db.get_where(id=invoice_id, owner=session.user_id)   # scoped to the caller
```

Identifiers can sit in the path, query, headers or body ([documented][api1]). Also check nested objects
(`/accounts/7/invoices/1002` with a mismatched parent), batch operations, exports, and write methods on
routes whose GET is protected.

## Testing methodology

1. Create two accounts, A and B, that you are authorized to use, each owning distinct data.
2. Map every request that carries an identifier.
3. Replay A's request with B's identifier, changing nothing else.
4. Run controls: no session, and an identifier that does not exist.
5. Confirm that the response holds B's data or that B's object changed. A 200 status alone proves nothing.
6. Stop at your own test objects. Do not enumerate real users' records.

## Demonstrated in the lab

See [transcripts.md](transcripts.md). Alice's session retrieves Bob's invoice from `/vuln/invoices/1002`.
The anonymous control gets 401, so authentication works and authorization is what is missing. The fixed
route returns the same 404 for another user's invoice and for a missing one, which avoids confirming
that the identifier exists.

## Impact

| Claim | Status |
|---|---|
| Another user's invoice total can be read | Demonstrated |
| All invoices can be harvested by counting through identifiers | Theoretical: the lab holds two |
| The same flaw on a write route allows changing another account | Theoretical here |

Preconditions: an account (for this route) and a known or guessable identifier. Severity depends on the
data and the action, not on the technique.

**Possible chains (theoretical).** An endpoint that leaks other users' identifiers removes the protection
that random identifiers appear to give. A write-level flaw on a recovery email could lead to account
takeover through password reset.

**What raises impact:** write or delete access, cross-tenant reach, sensitive data, no user interaction,
and a demonstrated way to obtain victims' identifiers.

## Public disclosure

HackerOne report [415081][h1], indexed as an IDOR for adding secondary users to PayPal business accounts
(reported September 2018). I relied on the [index entry][vulners], not the full report, so no technical
detail beyond its title is claimed. The lesson for testing is to try actions that grant access, not only
reads.

## Remediation

- Enforce authorization on the server for every object and action, from the session identity, never from a
  client-supplied user ID.
- Prefer scoped queries or a central policy layer that denies by default.
- Add negative tests ("B cannot read A's object") for each route; `lab/test_lab.py` shows the idea.
- Random identifiers are defense in depth, not authorization.

## References

- [OWASP API1:2023][api1] (2023)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [CWE-639][cwe], MITRE
- [Vulners index of H1 415081][vulners]

[api1]: https://raw.githubusercontent.com/OWASP/API-Security/master/editions/2023/en/0xa1-broken-object-level-authorization.md
[cwe]: https://cwe.mitre.org/data/definitions/639.html
[h1]: https://hackerone.com/reports/415081
[vulners]: https://vulners.com/hackerone/H1:415081

## Advanced scenarios

See [SCENARIOS.md](SCENARIOS.md): five further cases, each with a fix and a test.
