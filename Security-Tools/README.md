# Security Tools

Small command-line tools for authorized web security assessments. They share one core for URL validation,
bounded HTTP fetching and report writing, so safety rules are enforced in one place.

## Projects

| Folder | Command | Purpose |
|---|---|---|
| [HTTP-Analyzer](HTTP-Analyzer/README.md) | `http-analyzer` | Summarizes one HTTP exchange for triage. |
| [Security-Headers](Security-Headers/README.md) | `security-headers` | Checks CSP, HSTS, nosniff, framing, referrer and permissions headers. |
| [Cookie-Analyzer](Cookie-Analyzer/README.md) | `cookie-analyzer` | Reviews Set-Cookie attributes without reporting values. |
| [TLS-Analyzer](TLS-Analyzer/README.md) | `tls-analyzer` | Checks certificate and protocol versions with a few normal handshakes. |
| [Technology-Detection](Technology-Detection/README.md) | `tech-detect` | Passive technology estimates from one response. |
| [Endpoint-Analyzer](Endpoint-Analyzer/README.md) | `endpoint-analyzer` | Inventories URLs that you list, within hosts that you declare. |
| [Reconnaissance](Reconnaissance/README.md) | `recon-inventory` | Organizes hostname datasets and optionally records HTTP services. |
| [Configuration-Auditor](Configuration-Auditor/README.md) | `config-auditor` | Offline review of one nginx configuration file. |
| [Access-Analyzer](Access-Analyzer/README.md) | `access-analyzer` | Offline access control review of captures from your own test accounts. |

## Design decisions

- Redirects are never followed to a different hostname.
- Response bodies are capped at 512 KiB, with a deadline for reading them. Slowly sent headers are bounded only
  by the per-read socket timeout.
- TLS verification stays on for HTTP tools. Environment proxies and `.netrc` are ignored.
- HTML reports are escaped; CSV cells are protected against formula injection; cookie values are not reported.
- There is no private-address blocking, because internal and lab targets are legitimate. Do not wrap these tools
  in a web service without adding SSRF protection.

## Install and test

```bash
pip install -e ".[dev]"
pytest && ruff check . && bandit -r common */*/core.py
```

Technologies: Python, requests, urllib3, cryptography, pytest.

## Disclaimer

For authorized testing only. No warranty.

## References

- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [RFC 6265, cookies](https://www.rfc-editor.org/rfc/rfc6265) (2011)
- [RFC 6797, HSTS](https://www.rfc-editor.org/rfc/rfc6797) (2012)
- [RFC 8996, deprecating TLS 1.0 and 1.1](https://www.rfc-editor.org/rfc/rfc8996) (2021)
- [nginx headers module](https://nginx.org/en/docs/http/ngx_http_headers_module.html)
