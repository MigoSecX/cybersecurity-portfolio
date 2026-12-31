# Test results

Run on 30 December 2026: Ubuntu 24.04, Python 3.12.3, OpenSSL 3.0.13. All targets were local.

| Check | Result |
|---|---|
| `pytest` (Security-Tools) | 38 passed |
| `pytest test_lab.py` (research lab) | 1 passed |
| `ruff check .` | no findings |
| `bandit -r common */*/core.py` | no issues reported |
| Fresh virtual environment, `pip install .`, `--help` for all 8 commands | passed |

| Area | Covered by tests |
|---|---|
| Invalid input | bad URLs, bad timeout, bad root domain, malformed nginx syntax, non-UTF-8 file, missing file |
| Unexpected responses | 500, dropped connection, oversized body, trickling body, redirect loop, non-HTTP and off-host redirects, non-TLS port |
| Reports | JSON and HTML written and checked, CSV read back, unwritable path |
| Tool security | HTML escaping, CSV formula neutralization, redaction, scope enforcement |
| TLS | trusted, untrusted, hostname mismatch, expiring, expired, TLS 1.0-only server |

## Defects found during review and fixed

1. A trickling response body ran about 30 s despite a 1 s timeout. Fixed with a read deadline.
2. A query string without `=` was written to reports unredacted. It is now masked.

Both have regression tests.

## Not tested

Public internet targets, Windows and macOS, Python other than 3.12, IPv6 connections, and SSL 2/3.
No coverage percentage was measured.

## Access Analyzer added

Run on 1 January 2027: Linux, Python 3.13. All targets were local.

| Check | Result |
|---|---|
| `pytest` (Security-Tools) | 45 passed |
| `ruff check .` | no findings |
| `bandit -r common */*/core.py Access-Analyzer` | no issues reported |

Not tested: real applications, or captures exported from a real browser or Burp.
