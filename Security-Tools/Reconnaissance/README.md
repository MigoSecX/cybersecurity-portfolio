# Reconnaissance

Organizes hostname datasets and optionally records HTTP services.

## Features

- Normalization, de-duplication and scope filtering
- Optional --probe with technology hints
- JSON and CSV

## Requirements and installation

Python 3.10+. From `Security-Tools/`:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
recon-inventory hosts.txt --root example.com
recon-inventory --help
```

Also runnable as `python -m recon`. Exit code 0 means the run completed (findings or not), 1 an expected
error, 2 bad arguments.

## Sample output

Captured from a local test target:

```json
{
  "hosts": [
    {
      "host": "api.example.com",
      "root": "example.com"
    },
    {
      "host": "www.example.com",
      "root": "example.com"
    }
  ],
  "out_of_scope": [
    "evil-example.com"
  ],
  "rejected": [
    "*.example.com"
  ]
}
```

## Limitations

- No subdomain discovery or port scanning
- --probe trusts DNS: confirm that in-scope names do not point to third parties you may not test
- Exclusions match exact hosts only

## Security considerations

Run only against systems you are authorized to assess, and treat reports as sensitive. Target-controlled
text is untrusted. Query values are masked in report URLs, but paths and hostnames are kept.

## Testing

`pytest` from `Security-Tools/`. Results are in [TESTING.md](../TESTING.md).
