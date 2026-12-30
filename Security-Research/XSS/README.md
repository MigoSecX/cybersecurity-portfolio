# Cross-Site Scripting (XSS)

## Introduction

Untrusted data reaches a browser in a way the browser executes as code instead of displaying as text. It
breaks the separation between an application's data and its code, the same principle injection flaws in
general violate ([CWE-79][cwe]). Reflected XSS returns the input in the same response; stored XSS saves
it and serves it to later visitors; DOM XSS never reaches the server, because client-side script reads an
untrusted source (URL, storage) into a sink such as `innerHTML` ([OWASP][owasp]).

## Mechanism

Browsers parse HTML, attribute values, JavaScript, CSS and URLs differently, so the right encoding
depends on where the data lands ([OWASP][owasp]):

```text
<p>VALUE</p>              HTML entity encoding
<input value="VALUE">     HTML attribute encoding (quotes required)
<script>var x="VALUE"</script>   JavaScript string encoding, inside a safe context
```

HTML-entity encoding a value does not make it safe inside `<script>`, an event-handler attribute, CSS, or
a URL ([OWASP][owasp]). An unquoted attribute is a separate context again: entity-encoding `"` does
nothing if the value is never inside quotes to begin with.

## Testing methodology

1. Find every place input is reflected or later displayed: query parameters, form fields, headers,
   uploaded file names, stored profile fields, JSON error messages.
2. For each, send a context-breaking character (`<`, `>`, `"`, `'`) one at a time and see which one closes
   the current context.
3. Build a payload for the specific context found, not a generic `<script>alert(1)</script>`; an unquoted
   attribute may need `onfocus=...` instead.
4. For stored input, submit once and view the page as a different, unprivileged user.
5. For suspected DOM XSS, trace the sink (`innerHTML`, `document.write`, `eval`) back to its source with
   browser developer tools rather than only testing from the server side.
6. Confirm execution in a real browser. A reflected string alone does not prove the browser ran it as
   script.

## Demonstrated in the lab

See [SCENARIOS.md](SCENARIOS.md). All five are server/client logic executed directly in Python; none was
confirmed to execute script in a real browser.

## Impact

| Claim | Status |
|---|---|
| Session cookie accessible to injected script (`document.cookie`) if not HttpOnly | Documented pattern; not run in a browser here |
| Stored payload affects every later visitor to the page | Demonstrated at the storage/render level |
| Full account takeover through a stored admin-panel payload | Theoretical: depends on the target's admin tooling |

**Chains.** XSS defeats CSRF tokens and other request-forgery defenses, because script running on the
page can read the token and submit requests as the user ([OWASP][csrf]). It can also exfiltrate data a
CSP would otherwise block only if the policy permits the script's own origin or inline execution.

## Remediation

- Encode on output for the specific context, not once generically ([OWASP][owasp]).
- Use a framework's auto-escaping templates; avoid `dangerouslySetInnerHTML`, `v-html`, and raw
  `innerHTML` assignments.
- Deploy a nonce- or hash-based CSP as defense in depth (see [Security-Tools/Security-Headers](../../Security-Tools/Security-Headers/)).
- Set `HttpOnly` on session cookies so they cannot be read by injected script, and `Content-Type` plus
  `X-Content-Type-Options: nosniff` on every response, including APIs.
- If users must author HTML, sanitize with an allowlist library such as DOMPurify; do not hand-write a
  blocklist ([OWASP][owasp]).

## References

- [OWASP XSS Prevention Cheat Sheet][owasp]
- [CWE-79][cwe], MITRE
- [OWASP CSRF Prevention Cheat Sheet][csrf]

[owasp]: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
[cwe]: https://cwe.mitre.org/data/definitions/79.html
[csrf]: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html

## Advanced scenarios

See [SCENARIOS.md](SCENARIOS.md): five cases with a fix and a test.
