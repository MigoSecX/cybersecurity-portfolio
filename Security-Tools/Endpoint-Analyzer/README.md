# Endpoint Analyzer

Inventories URLs that you list, within hosts that you declare.

## Features

- Normalization and de-duplication
- Status class, Content-Type and redirects
- Exact-host scope; nothing is crawled
- JSON and CSV

## Requirements and installation

Python 3.10+. From `Security-Tools/`:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
endpoint-analyzer urls.txt --scope 127.0.0.1 --csv out.csv
endpoint-analyzer --help
```

Also runnable as `python -m endpoint_analyzer`. Exit code 0 means the run completed (findings or not), 1 an expected
error, 2 bad arguments.

## Sample output

Captured from a local test target:

```json
{
  "scope": [
    "127.0.0.1"
  ],
  "endpoints": [
    {
      "url": "http://127.0.0.1:8000/vuln/invoices/1001",
      "state": "checked",
      "status": 401,
      "category": "4xx",
      "content_type": "application/json",
      "redirects": [],
      "note": null
    },
    {
      "url": "http://other.invalid/",
      "state": "out-of-scope",
      "status": null,
      "category": null,
      "content_type": null,
      "redirects": [],
      "note": null
    }
  ]
}
```

## Limitations

- Scope is by hostname, not port: every port on a listed host is allowed
- Sends GET: do not list URLs that change state
- Sequential requests only

## Security considerations

Run only against systems you are authorized to assess, and treat reports as sensitive. Target-controlled
text is untrusted. Query values are masked in report URLs, but paths and hostnames are kept.

## Testing

`pytest` from `Security-Tools/`. Results are in [TESTING.md](../TESTING.md).
