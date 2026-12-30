# Technology Detection

Passive technology estimates from one response.

## Features

- Header, cookie and HTML indicators
- Confidence, evidence source and claimed version

## Requirements and installation

Python 3.10+. From `Security-Tools/`:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
tech-detect http://127.0.0.1:8000/
tech-detect --help
```

Also runnable as `python -m tech_detect`. Exit code 0 means the run completed (findings or not), 1 an expected
error, 2 bad arguments.

## Sample output

Captured from a local test target:

```json
{
  "url": "http://127.0.0.1:8000/",
  "status": 401,
  "body_truncated": false,
  "technologies": [],
  "note": "Estimates only. Indicators can be absent, stale or spoofed."
}
```

## Limitations

- Estimates only: indicators can be removed or faked
- A small signature set; no result does not mean absent
- Reads at most 512 KiB; no JavaScript execution

## Security considerations

Run only against systems you are authorized to assess, and treat reports as sensitive. Target-controlled
text is untrusted. Query values are masked in report URLs, but paths and hostnames are kept.

## Testing

`pytest` from `Security-Tools/`. Results are in [TESTING.md](../TESTING.md).
