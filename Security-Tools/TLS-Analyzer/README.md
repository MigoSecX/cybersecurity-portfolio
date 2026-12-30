# TLS Analyzer

Checks certificate and protocol versions with a few normal handshakes.

## Features

- TLS 1.0 to 1.3 acceptance
- Expiry, names, chain and hostname verification
- --cafile for lab or private CAs

## Requirements and installation

Python 3.10+. From `Security-Tools/`:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
tls-analyzer 127.0.0.1 --port 8443 --cafile ca.pem
tls-analyzer --help
```

Also runnable as `python -m tls_analyzer`. Exit code 0 means the run completed (findings or not), 1 an expected
error, 2 bad arguments.

## Sample output

Captured from a local test target:

```json
{
  "host": "127.0.0.1",
  "port": 8443,
  "negotiated": {
    "version": "TLSv1.3",
    "cipher": "TLS_AES_256_GCM_SHA384"
  },
  "certificate": {
    "subject": "CN=lab.test",
    "issuer": "CN=lab.test",
    "names": [
      "127.0.0.1"
    ],
    "not_before": "2026-11-30T22:02:44+00:00",
    "not_after": "2027-03-30T22:02:44+00:00",
    "days_remaining": 89,
    "expired": false,
    "not_yet_valid": false
  },
  "verification": {
    "trusted_and_hostname_matches": true,
    "error": null
  },
  "versions": {
    "TLSv1": "not negotiated",
    "TLSv1_1": "not negotiated",
    "TLSv1_2": "accepted",
    "TLSv1_3": "accepted"
  },
  "findings": []
}
```

## Limitations

- SSL 2/3 and cipher suite enumeration are not tested
- 'not negotiated' can also mean a network error; 'untestable' means the local OpenSSL cannot offer it
- No revocation checking
- Uses the local trust store unless --cafile is given

## Security considerations

Run only against systems you are authorized to assess, and treat reports as sensitive. Target-controlled
text is untrusted. Query values are masked in report URLs, but paths and hostnames are kept.

## Testing

`pytest` from `Security-Tools/`. Results are in [TESTING.md](../TESTING.md).
