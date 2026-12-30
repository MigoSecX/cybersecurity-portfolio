# Security Headers

Checks CSP, HSTS, nosniff, framing, referrer and permissions headers.

## Features

- Header presence and values
- Severity, explanation and remediation per finding

## Requirements and installation

Python 3.10+. From `Security-Tools/`:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
security-headers http://127.0.0.1:8000/
security-headers --help
```

Also runnable as `python -m security_headers`. Exit code 0 means the run completed (findings or not), 1 an expected
error, 2 bad arguments.

## Sample output

Captured from a local test target:

```json
{
  "url": "http://127.0.0.1:8000/",
  "status": 401,
  "redirect_note": null,
  "headers": {
    "content-security-policy": null,
    "strict-transport-security": null,
    "x-content-type-options": null,
    "x-frame-options": null,
    "referrer-policy": null,
    "permissions-policy": null
  },
  "findings": [
    {
      "id": "CSP-MISSING",
      "severity": "medium",
      "title": "No enforced Content-Security-Policy",
      "detail": "No defense in depth against injected script. Not itself an XSS flaw.",
      "remediation": "Deploy a nonce- or hash-based policy; test in report-only mode first."
    },
    {
      "id": "PLAINTEXT",
      "severity": "medium",
      "title": "Response served over HTTP",
      "detail": "Traffic can be read or changed in transit; HSTS is ignored over HTTP.",
      "remediation": "Redirect to HTTPS and set HSTS there."
    },
    {
      "id": "NOSNIFF",
      "severity": "low",
      "title": "X-Content-Type-Options is not nosniff",
      "detail": "Browsers may MIME-sniff the response.",
      "remediation": "Send X-Content-Type-Options: nosniff."
    },
    {
      "id": "FRAMING",
      "severity": "medium",
      "title": "No effective framing restriction",
      "detail": "Clickjacking may be possible if the page has state-changing UI.",
      "remediation": "Set CSP frame-ancestors 'none' or 'self'."
    },
    {
      "id": "REFERRER-MISSING",
      "severity": "info",
      "title": "No Referrer-Policy header",
      "detail": "Current browsers default to strict-origin-when-cross-origin.",
  ... (truncated)
```

## Limitations

- One response only; other routes may differ
- CSP analysis is heuristic and does not review multiple policies
- CSP delivered by a meta tag is not seen
- Severity is a triage hint, not proof of exploitability

## Security considerations

Run only against systems you are authorized to assess, and treat reports as sensitive. Target-controlled
text is untrusted. Query values are masked in report URLs, but paths and hostnames are kept.

## Testing

`pytest` from `Security-Tools/`. Results are in [TESTING.md](../TESTING.md).
