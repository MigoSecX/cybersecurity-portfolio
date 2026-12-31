from __future__ import annotations

import json

import pytest
from access_analyzer import core
from access_analyzer.engine import analyze
from access_analyzer.ingest import Request, load_burp
from access_analyzer.lab import run, score


def req(account, path, body=None, status=200):
    return Request(account, "GET", "https://t.test" + path, status, body)


def test_lab_benchmark(tmp_path):
    assert score(run(tmp_path)) == {"true_positives": 2, "false_positives": 0, "missed": 0}


def test_reading_is_not_owning():
    result = analyze([req("a", "/docs/7", {"id": 7}), req("b", "/docs/7", {"id": 7})])
    assert result["owners"] == {} and result["findings"] == []


def test_shared_listing_and_override():
    rows = [req("a", "/docs", [{"id": 7}]), req("b", "/docs", [{"id": 7}]), req("b", "/docs/7", {"id": 7})]
    assert analyze(rows)["findings"] == []
    assert len(analyze(rows, {"owners": {"doc:7": "a"}})["findings"]) == 1


def test_untested_is_listed():
    rows = [req("a", "/docs", [{"id": 7}]), req("a", "/docs/7", {"id": 7}), req("b", "/docs", [])]
    assert analyze(rows)["untested"][0]["account"] == "b"


def test_burp_and_entities():
    xml = "<items><item><url>https://t.test/docs/7</url><method>GET</method><status>200</status></item></items>"
    assert next(load_burp("a", xml)).refs == [("doc", "7")]
    with pytest.raises(ValueError):
        list(load_burp("a", "<!DOCTYPE x [<!ENTITY y 'z'>]><items/>"))


def test_cli_reports_and_errors(tmp_path, capsys):
    run(tmp_path)
    args = ["--account", f"alice={tmp_path}/alice.har", "--account", f"bob={tmp_path}/bob.har"]
    report = tmp_path / "r.json"
    assert core.main([*args, "--json", str(report)]) == 0
    assert json.loads(report.read_text())["findings"]
    assert core.main(args[:2]) == 1
    (tmp_path / "bad.har").write_text("{}")
    assert core.main([*args, "--account", f"c={tmp_path}/bad.har"]) == 1


def test_query_secrets_are_masked():
    url = core.safe_url("https://u:p@t.test/a?invoice_id=7&token=abc")
    assert url == "https://t.test/a?invoice_id=7&token=REDACTED"
