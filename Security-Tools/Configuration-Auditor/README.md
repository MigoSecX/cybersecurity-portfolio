# Configuration Auditor

Offline review of one nginx configuration file.

## Features

- server_tokens on, autoindex on, legacy ssl_protocols
- Alias traversal pattern
- add_header inheritance loss

## Requirements and installation

Python 3.10+. From `Security-Tools/`:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
config-auditor nginx.conf
config-auditor --help
```

Also runnable as `python -m config_auditor`. Exit code 0 means the run completed (findings or not), 1 an expected
error, 2 bad arguments.

## Sample output

Captured from a local test target:

```json
{
  "file": "nginx.conf",
  "findings": [
    {
      "line": 3,
      "id": "ALIAS-TRAVERSAL",
      "severity": "high",
      "title": "Possible traversal through alias",
      "detail": "location /static has no trailing slash but its alias does.",
      "remediation": "Use location /static/ and confirm in a lab."
    },
    {
      "line": 4,
      "id": "AUTOINDEX",
      "severity": "medium",
      "title": "Directory listing enabled",
      "detail": "Files may be enumerated.",
      "remediation": "Disable unless intended."
    }
  ],
  "note": "include files are not followed; no findings does not mean secure."
}
```

## Limitations

- include files are not followed; embedded Lua is not supported
- Unset defaults are not reported (server_tokens defaults to on)
- A few checks only; confirm findings in a lab

## Security considerations

Run only against systems you are authorized to assess, and treat reports as sensitive. Target-controlled
text is untrusted. Query values are masked in report URLs, but paths and hostnames are kept.

## Testing

`pytest` from `Security-Tools/`. Results are in [TESTING.md](../TESTING.md).
