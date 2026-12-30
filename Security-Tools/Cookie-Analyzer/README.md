# Cookie Analyzer

Reviews Set-Cookie attributes without reporting values.

## Features

- HttpOnly, Secure, SameSite, lifetime, Domain, Path
- __Host- and __Secure- prefix rules

## Requirements and installation

Python 3.10+. From `Security-Tools/`:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
cookie-analyzer --header "session=x; Domain=example.com; Path=/"
cookie-analyzer --help
```

Also runnable as `python -m cookie_analyzer`. Exit code 0 means the run completed (findings or not), 1 an expected
error, 2 bad arguments.

## Sample output

Captured from a local test target:

```json
{
  "cookies": [
    {
      "name": "session",
      "secure": false,
      "httponly": false,
      "samesite": null,
      "domain": "example.com",
      "path": "/",
      "expires": null,
      "max_age": null,
      "persistent": false
    }
  ],
  "unparsed": 0,
  "findings": [
    {
      "id": "NO-SECURE",
      "severity": "medium",
      "title": "session: NO-SECURE",
      "detail": "The cookie may be sent over plaintext HTTP.",
      "remediation": "Add Secure."
    },
    {
      "id": "NO-HTTPONLY",
      "severity": "medium",
      "title": "session: NO-HTTPONLY",
      "detail": "Script, including injected script, can read it.",
      "remediation": "Add HttpOnly if scripts do not need it."
    },
    {
      "id": "SAMESITE-UNSET",
      "severity": "low",
      "title": "session: SAMESITE-UNSET",
      "detail": "Missing or invalid; defaults differ between browsers.",
      "remediation": "Set SameSite=Lax or Strict explicitly."
    },
    {
      "id": "DOMAIN-SCOPE",
      "severity": "low",
      "title": "session: DOMAIN-SCOPE",
      "detail": "Shared with subdomains of example.com.",
      "remediation": "Omit Domain for a host-only cookie."
    }
  ]
}
```

## Limitations

- Sensitivity is guessed from the cookie name
- Only cookies on the final response are seen; redirect hops and JavaScript-set cookies are not
- Partitioned is not evaluated

## Security considerations

Run only against systems you are authorized to assess, and treat reports as sensitive. Target-controlled
text is untrusted. Query values are masked in report URLs, but paths and hostnames are kept.

## Testing

`pytest` from `Security-Tools/`. Results are in [TESTING.md](../TESTING.md).
