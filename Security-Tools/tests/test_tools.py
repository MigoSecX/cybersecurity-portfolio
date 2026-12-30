from __future__ import annotations

import csv
import json
import socket
import ssl
import threading
import time
import warnings

import pytest
from config_auditor import core as config
from conftest import make_cert
from cookie_analyzer import core as cookies
from endpoint_analyzer import core as endpoints
from http_analyzer import core as http
from recon import core as recon
from sectools_common import MAX_BODY, ToolError, fetch, normalize_url, redact_url, to_html, write_csv
from security_headers import core as headers
from tech_detect import core as tech
from tls_analyzer import core as tls


def ids(findings):
    return {f["id"] for f in findings}


# --- shared ---
def test_normalize_url():
    assert normalize_url("Example.COM.:443") == "https://example.com/"
    assert normalize_url("http://[::1]:8080/a#frag") == "http://[::1]:8080/a"


@pytest.mark.parametrize("bad", ["", "ftp://a.com", "http://u:p@a.com", "http://", "http://a.com:99999",
                                 "http://a b.com", "http://[::1", "http://a.com\\@b.com"])
def test_invalid_urls(bad):
    with pytest.raises(ToolError):
        normalize_url(bad)


def test_redaction():
    assert redact_url("https://a.com/?token=abc&x=") == "https://a.com/?token=REDACTED&x=REDACTED"


def test_redirects_stay_on_host(server):
    assert fetch(server + "/redirect").status == 200
    for path, reason in [("/external", "leaves"), ("/badscheme", "invalid"), ("/loop", "limit")]:
        assert reason in fetch(server + path).stopped


def test_body_cap_timeout_and_dropped_connection(server):
    big = fetch(server + "/big")
    assert big.truncated and len(big.body) == MAX_BODY
    with pytest.raises(ToolError):
        fetch(server + "/slow", timeout=0.2)
    with pytest.raises(ToolError):
        fetch(server + "/drop")


def test_report_injection_defenses(tmp_path):
    assert "<script>" not in to_html("t", {"<script>": "<script>"})
    write_csv(tmp_path / "a.csv", [{"a": "=HYPERLINK(1)"}])
    assert list(csv.DictReader((tmp_path / "a.csv").open()))[0]["a"].startswith("'=")


# --- HTTP analyzer ---
def test_http_cli_reports(server, tmp_path, capsys):
    j, h = tmp_path / "r.json", tmp_path / "r.html"
    assert http.main([server + "/redirect", "--json", str(j), "--html", str(h)]) == 0
    data = json.loads(j.read_text())
    assert data["status"] == 200 and data["headers"]["set-cookie"] == "REDACTED"
    for text in (j.read_text(), h.read_text(), capsys.readouterr().out):
        assert "TOPSECRET" not in text and "s3cret" not in text
    assert "<script>alert" not in h.read_text()


def test_http_errors(server, tmp_path, capsys):
    assert http.main(["ftp://x"]) == 1
    assert http.main([server, "--json", str(tmp_path / "no" / "r.json")]) == 1
    assert "SERVER-ERROR" in ids(http.analyze(fetch(server + "/error"))["observations"])
    with pytest.raises(SystemExit):
        http.main([server, "--timeout", "nan"])


# --- headers ---
GOOD = {"content-security-policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        "strict-transport-security": "max-age=31536000", "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer", "permissions-policy": "camera=()"}


def test_headers_good_and_bad():
    assert headers.analyze(GOOD, "https://a.com") == []
    assert {"CSP-MISSING", "HSTS-MISSING", "NOSNIFF", "FRAMING"} <= ids(headers.analyze({}, "https://a.com"))
    weak = {**GOOD, "content-security-policy": "script-src * 'unsafe-inline'",
            "strict-transport-security": "max-age=abc"}
    assert {"CSP-INLINE", "CSP-BROAD", "HSTS-INVALID", "FRAMING"} <= ids(headers.analyze(weak, "https://a.com"))


def test_nonce_neutralizes_unsafe_inline():
    policy = {**GOOD, "content-security-policy": "script-src 'unsafe-inline' 'nonce-abc'"}
    assert "CSP-INLINE" not in ids(headers.analyze(policy, "https://a.com"))


def test_headers_cli(server):
    assert headers.main([server]) == 0


# --- cookies ---
def test_cookie_checks():
    result = cookies.analyze(["sessionid=SECRET; Domain=.a.com; Max-Age=9", "junk",
                              "__Host-id=1; Secure; Path=/x", "x=1; SameSite=None"])
    assert {"NO-SECURE", "NO-HTTPONLY", "DOMAIN-SCOPE", "PERSISTENT", "HOST-PREFIX",
            "NONE-INSECURE"} <= ids(result["findings"])
    assert result["unparsed"] == 1 and "SECRET" not in json.dumps(result)


def test_cookie_cli(server, capsys):
    assert cookies.main([server]) == 0
    out = capsys.readouterr().out
    assert "theme" in out and "TOPSECRET" not in out


# --- technology ---
def test_technology(server):
    found = {t["technology"]: t for t in tech.detect(fetch(server))}
    assert found["PHP"]["version_claimed"] == "8.2.1" and found["WordPress"]["confidence"] == "low"
    assert tech.main([server]) == 0


# --- endpoints ---
def test_endpoint_scope_dedupe_and_errors(server, tmp_path):
    listing, out = tmp_path / "u.txt", tmp_path / "o.csv"
    port = server.rsplit(":", 1)[1]
    listing.write_text(f"# c\n{server}/ok\n{server}/ok\nhttp://localhost:{port}/no\nftp://bad\n"
                       f"{server}/drop\n")
    assert endpoints.main([str(listing), "--scope", "127.0.0.1", "--delay", "0", "--csv", str(out)]) == 0
    assert [r["state"] for r in csv.DictReader(out.open())] == ["checked", "out-of-scope", "invalid", "error"]
    from conftest import Handler
    assert "/no" not in Handler.hits


def test_endpoint_missing_file():
    assert endpoints.main(["/nonexistent", "--scope", "a.com"]) == 1


# --- recon ---
def test_recon_scope():
    result = recon.organize(["A.Example.com.", "a.example.com", "evilexample.com", "*.example.com",
                             "10.0.0.1", "http://x.example.com", "old.example.com"],
                            ["example.com"], {"old.example.com"})
    assert [h["host"] for h in result["hosts"]] == ["a.example.com"]
    assert result["out_of_scope"] == ["evilexample.com", "old.example.com"]
    assert len(result["rejected"]) == 3


def test_recon_cli_offline_and_probe_failure(tmp_path):
    data = tmp_path / "h.txt"
    data.write_text("www.example.invalid\n")
    assert recon.main([str(data), "--root", "example.invalid", "--csv", str(tmp_path / "o.csv")]) == 0
    assert recon.main([str(data), "--root", "example.invalid", "--probe", "--delay", "0",
                       "--timeout", "2"]) == 0
    assert recon.main([str(data), "--root", "com"]) == 1


# --- TLS ---
def test_tls_trusted(tls_server):
    port, ca = tls_server(90)
    result = tls.analyze("127.0.0.1", port, 3, ca)
    assert result["verification"]["trusted_and_hostname_matches"] is True
    assert result["versions"]["TLSv1_2"] == "accepted" and result["versions"]["TLSv1_3"] == "accepted"
    assert result["versions"]["TLSv1"] != "accepted" and result["findings"] == []


def test_tls_untrusted_mismatch_and_expiry(tls_server):
    port, ca = tls_server(5)
    assert {"CERT-VERIFY", "CERT-EXPIRING"} <= ids(tls.analyze("127.0.0.1", port, 3)["findings"])
    assert "CERT-VERIFY" in ids(tls.analyze("localhost", port, 3, ca)["findings"])
    port, ca = tls_server(-1)
    assert "CERT-EXPIRED" in ids(tls.analyze("127.0.0.1", port, 3, ca)["findings"])


def test_tls_errors(server):
    assert tls.main(["127.0.0.1", "--port", server.rsplit(":", 1)[1], "--timeout", "2"]) == 1
    assert tls.main(["https://a.com"]) == 1


# --- configuration ---
def test_config_findings():
    text = """
    http { add_header X-Frame-Options DENY; server_tokens on;
      server { ssl_protocols TLSv1 TLSv1.2; add_header Cache-Control "no-store; x";
        location /static { alias /srv/static/; autoindex on; } } }
    """
    assert ids(config.audit(text)) == {"TOKENS", "PROTOCOLS", "HEADER-INHERIT", "ALIAS-TRAVERSAL", "AUTOINDEX"}
    assert config.audit("server { location /s/ { alias /srv/s/; } } # autoindex on;") == []


@pytest.mark.parametrize("bad", ["server {", "}", "a b", ";", 'a "open;'])
def test_config_invalid(bad):
    with pytest.raises(ToolError):
        config.audit(bad)


def test_config_cli(tmp_path):
    path = tmp_path / "n.conf"
    path.write_bytes(b"\xff\xfe")
    assert config.main([str(path)]) == 1


# --- regressions ---
def test_trickling_body_hits_deadline(server):
    started = time.monotonic()
    with pytest.raises(ToolError):
        fetch(server + "/trickle", timeout=0.5)
    assert time.monotonic() - started < 2


def test_bare_query_is_redacted():
    assert "SECRET" not in redact_url("https://a.com/?SECRET123&a=SECRET")


def test_tls_detects_legacy_version(tmp_path):
    pem, key = make_cert(tmp_path, 90)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem, key)
        context.set_ciphers("ALL:@SECLEVEL=0")
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                with context.wrap_socket(conn, server_side=True) as sock:
                    sock.recv(1)
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    try:
        assert tls.probe_version("127.0.0.1", listener.getsockname()[1], "TLSv1", 3) == "accepted"
    finally:
        listener.close()
