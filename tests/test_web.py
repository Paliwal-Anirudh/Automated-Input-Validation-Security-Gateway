from __future__ import annotations

import http.client
import json
import threading

import pytest

from input_gateway.config import DEFAULT_CONFIG
from input_gateway.web import create_server


@pytest.fixture()
def gateway(tmp_path):
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    cfg["log_path"] = str(tmp_path / "audit.jsonl")
    cfg["db_path"] = str(tmp_path / "gateway.db")
    cfg["max_input_chars"] = 200
    cfg["ai"]["api_key"] = "secret-key-should-not-leak"

    server = create_server(cfg, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], tmp_path
    finally:
        server.shutdown()
        server.server_close()


def request(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()


def post_scan(port, payload, content_type="application/json"):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    return request(port, "POST", "/api/scan", body, {"Content-Type": content_type})


def test_index_served_with_security_headers(gateway) -> None:
    port, _ = gateway
    status, headers, body = request(port, "GET", "/")
    assert status == 200
    assert headers["Content-Type"].startswith("text/html")
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert b"Input inspection" in body


def test_unknown_and_traversal_paths_return_404(gateway) -> None:
    port, _ = gateway
    for path in ("/nope", "/../input_gateway/config.py", "/web_static/app.js"):
        status, _, body = request(port, "GET", path)
        assert status == 404
        assert json.loads(body)["decision"] == "block"


def test_scan_blocks_sql_injection_and_matches_report_contract(gateway) -> None:
    port, _ = gateway
    status, _, body = post_scan(port, {"text": "admin' OR 1=1; DROP TABLE users; --"})
    assert status == 200
    report = json.loads(body)
    assert report["decision"] == "block"
    assert {"timestamp", "input", "normalized", "hits", "score", "explanation", "ai_assessment"} <= set(report)
    assert any(hit["rule"] == "SQLI_KEYWORD" for hit in report["hits"])


def test_scan_allows_benign_text(gateway) -> None:
    port, _ = gateway
    status, _, body = post_scan(port, {"text": "Please ship order 4821 by Friday."})
    assert status == 200
    assert json.loads(body)["decision"] == "allow"


def test_scan_does_not_persist_raw_input(gateway) -> None:
    port, tmp_path = gateway
    marker = "UNIQUE-RAW-MARKER-<script>"
    post_scan(port, {"text": marker})
    assert marker not in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")

    status, _, body = request(port, "GET", "/api/history?limit=5")
    assert status == 200
    rows = json.loads(body)
    assert rows and marker not in json.dumps(rows)


@pytest.mark.parametrize(
    ("payload", "content_type", "expected_status"),
    [
        ({"text": "hello"}, "text/plain", 415),
        (b"{not json", "application/json", 400),
        (b"\xff\xfe", "application/json", 400),
        ({"text": 123}, "application/json", 400),
        (["hello"], "application/json", 400),
        ({"text": "   "}, "application/json", 400),
        ({"text": "a" * 201}, "application/json", 413),
    ],
)
def test_invalid_scan_requests_fail_safe(gateway, payload, content_type, expected_status) -> None:
    port, _ = gateway
    status, _, body = post_scan(port, payload, content_type)
    assert status == expected_status
    report = json.loads(body)
    assert report["decision"] == "block"
    assert "error" in report


def test_oversized_body_rejected_before_reading(gateway) -> None:
    port, _ = gateway
    body = json.dumps({"text": "a" * 5000}).encode("utf-8")
    status, _, response = post_scan(port, body)
    assert status == 413
    assert json.loads(response)["decision"] == "block"


def test_settings_never_expose_api_key(gateway) -> None:
    port, _ = gateway
    status, _, body = request(port, "GET", "/api/settings")
    assert status == 200
    settings = json.loads(body)
    assert settings["decision_thresholds"] == {"block": 1.75, "warn": 0.55}
    assert settings["max_input_chars"] == 200
    assert b"secret-key-should-not-leak" not in body
    assert "api_key" not in json.dumps(settings)


def test_history_limit_is_capped(gateway) -> None:
    port, _ = gateway
    for _ in range(3):
        post_scan(port, {"text": "hello"})
    status, _, body = request(port, "GET", "/api/history?limit=abc")
    assert status == 200
    assert isinstance(json.loads(body), list)
    status, _, body = request(port, "GET", "/api/history?limit=-5")
    assert status == 200
    assert len(json.loads(body)) == 1


def test_internal_scan_failure_returns_generic_block(gateway, monkeypatch) -> None:
    port, _ = gateway

    def boom(*_args, **_kwargs):
        raise RuntimeError("internal detail /secret/path")

    monkeypatch.setattr("input_gateway.web.scan_text", boom)
    status, _, body = post_scan(port, {"text": "hello"})
    assert status == 500
    report = json.loads(body)
    assert report["decision"] == "block"
    assert "/secret/path" not in body.decode("utf-8")
