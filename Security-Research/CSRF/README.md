# Cross-Site Request Forgery (CSRF)

## Introduction

Another site causes the victim's browser to send a state-changing request to an application where the
victim is logged in. The browser attaches the credentials, and the server cannot tell that the user did
not intend the action. The missing property is proof of request origin or intent ([CWE-352][cwe]). It
exists because cookies are ambient: they are attached based on the destination, subject to their rules.

## Mechanism

An HTML form can send a cross-origin POST with `application/x-www-form-urlencoded`, `multipart/form-data`
or `text/plain` without a preflight ([MDN][mdn]). The same-origin policy stops the attacking page from
reading the response, but the state change has already happened. A vulnerable handler checks only the
session.

`SameSite` limits when cookies are sent cross-site, but it is defense in depth ([MDN][mdn]). "Site" is
broader than "origin", so a sibling subdomain is same-site and SameSite does not stop it.

## Testing methodology

1. List state-changing requests that authenticate with cookies or other ambient credentials.
2. Remove the token; change it; use another account's valid token.
3. Try other methods and content types the handler might accept.
4. Check the cookie's `SameSite` value and whether any GET changes state.
5. Confirm with a real cross-site page in a current browser, using your own test account, and verify the
   state change. Without this step, report the result as unconfirmed.

## Demonstrated in the lab

See [transcripts.md](transcripts.md). `/vuln/email` accepts a form-shaped request with only the session
cookie. `/fixed/email` rejects it, and also rejects a request without a token.

**Limit of this evidence.** The requests were sent by a Python client that set the cookie and headers
itself. This shows the server's lack of checks. It does **not** show that a browser would attach the
cookie cross-site. The lab cookie is `SameSite=Lax`, under which a browser should withhold it from a
cross-site POST; a same-site attacker (sibling subdomain) would not be blocked by that. Neither browser
case was tested here.

## Impact

Changing an email address was demonstrated at the server level. Account takeover through a later password
reset is **theoretical** and also needs no re-authentication or confirmation step. Preconditions: a logged
in victim, a visit to attacker-controlled content, predictable parameters, and credentials the browser
will attach.

**Chains (theoretical).** XSS on the target origin defeats CSRF defenses ([OWASP][owasp]). Login CSRF puts
the victim into the attacker's account. In OAuth, a missing or unchecked `state` or PKCE protection can
let a forged callback link accounts ([RFC 9700][rfc]).

## Remediation

- Use the framework's CSRF protection first ([OWASP][owasp]).
- Otherwise use synchronizer tokens: unpredictable, bound to the session, checked server-side, never in
  URLs ([OWASP][owasp]).
- Fetch Metadata (`Sec-Fetch-Site`) is another server-side check ([OWASP][owasp], [MDN][mdn]). A missing
  header needs a fallback; the lab falls back to the token.
- Add `SameSite`, avoid state changes on GET, and require re-authentication for email or password changes.

```python
if request.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}:
    reject()
if not secrets.compare_digest(form.get("csrf_token", "").encode(), session.csrf_token.encode()):
    reject()
```

## References

- [OWASP CSRF Prevention Cheat Sheet][owasp]
- [MDN: Cross-site request forgery][mdn]
- [CWE-352][cwe], MITRE
- [RFC 9700, OAuth 2.0 Security Best Current Practice][rfc] (January 2025)

[owasp]: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
[mdn]: https://developer.mozilla.org/en/docs/Web/Security/Attacks/CSRF
[cwe]: https://cwe.mitre.org/data/definitions/352.html
[rfc]: https://www.rfc-editor.org/rfc/rfc9700.html

## Advanced scenarios

See [SCENARIOS.md](SCENARIOS.md): five further cases, each with a fix and a test.
