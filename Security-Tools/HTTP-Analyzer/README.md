# HTTP Analyzer

Summarizes one HTTP exchange for triage.

## Features

- Status class, headers, Content-Type and server banner
- Redirects followed only on the starting host
- Disclosure, CORS and HTTPS downgrade observations
- JSON and HTML reports

## Requirements and installation

Python 3.10+. From `Security-Tools/`:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
http-analyzer http://127.0.0.1:8000/ --json r.json --html r.html
http-analyzer --help
```

Also runnable as `python -m http_analyzer`. Exit code 0 means the run completed (findings or not), 1 an expected
error, 2 bad arguments.

## Sample output

Captured from a local test target:

```json
{
  "url": "http://127.0.0.1:8000/",
  "status": 401,
  "status_class": "client error",
  "content_type": "application/json",
  "server": "Lab/1.0",
  "body_bytes_read": 27,
  "body_truncated": false,
  "redirects": [],
  "redirect_note": null,
  "headers": {
    "server": "Lab/1.0",
    "date": "Wed, 30 Dec 2026 22:02:44 GMT",
    "content-type": "application/json",
    "content-length": "27",
    "cache-control": "no-store"
  },
  "observations": [
    {
      "id": "DISCLOSURE",
      "severity": "info",
      "title": "server discloses software details",
      "detail": "Lab/1.0",
      "remediation": "Suppress version details; patching matters more."
    }
  ]
}
```

## Limitations

- One GET, no authentication, no proxy support
- Repeated headers are joined with commas
- Cookie and authorization headers are masked, but other custom headers may hold secrets: review reports before sharing

## Security considerations

Run only against systems you are authorized to assess, and treat reports as sensitive. Target-controlled
text is untrusted. Query values are masked in report URLs, but paths and hostnames are kept.

## Testing

`pytest` from `Security-Tools/`. Results are in [TESTING.md](../TESTING.md).
