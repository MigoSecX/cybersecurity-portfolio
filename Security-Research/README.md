# Security Research

Write-ups backed by a local, reproducible lab.

| Topic | Status | Evidence |
|---|---|---|
| [IDOR](IDOR/README.md) | Written | [Lab transcripts](IDOR/transcripts.md) |
| [XSS](XSS/README.md) | Written | [Scenarios](XSS/SCENARIOS.md) |
| [CSRF](CSRF/README.md) | Written | [Lab transcripts](CSRF/transcripts.md), HTTP level only |

Planned, not yet written: Broken Access Control, Authentication, OAuth, Business Logic,
SQL Injection, SSRF, File Upload, Web Cache, HTTP Security, JWT Security. Folders are added when
there is researched and reproduced content to put in them.

## Reproducing

```bash
cd lab
python reproduce.py   # regenerates the transcripts
python -m pytest test_lab.py
```

`lab/app.py` is deliberately vulnerable. It listens on 127.0.0.1 only. Do not expose it.

## Evidence labels

- **Demonstrated**: observed in this lab.
- **Documented**: stated by a cited source.
- **Theoretical**: plausible, not tested here.

## Disclaimer

Test only systems you own or are explicitly authorized to assess.
