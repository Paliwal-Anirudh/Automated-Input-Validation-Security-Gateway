from __future__ import annotations

import json
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Tuple
from urllib.parse import parse_qs, urlsplit

from input_gateway.logger import GatewayLogger
from input_gateway.main import scan_text
from input_gateway.utils import build_error_report

STATIC_DIR = Path(__file__).resolve().parent / "web_static"

# Fixed route table: request paths are never joined onto the filesystem.
STATIC_ROUTES: Dict[str, Tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
}

# JSON escaping can expand one character to a 6-byte \uXXXX sequence.
JSON_BYTES_PER_CHAR = 6
JSON_ENVELOPE_BYTES = 1024
MAX_HISTORY_LIMIT = 50
REQUEST_TIMEOUT_S = 10

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "X-Frame-Options": "SAMEORIGIN",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'"
    ),
    "Cache-Control": "no-store",
}


class RequestError(Exception):
    def __init__(self, status: HTTPStatus, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def max_body_bytes(cfg: Dict[str, Any]) -> int:
    return int(cfg["max_input_chars"]) * JSON_BYTES_PER_CHAR + JSON_ENVELOPE_BYTES


def public_settings(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Expose only non-sensitive values the page needs. Never include AI credentials."""
    ai_cfg = cfg.get("ai", {})
    return {
        "decision_thresholds": dict(cfg["decision_thresholds"]),
        "max_input_chars": int(cfg["max_input_chars"]),
        "ai_enabled": bool(ai_cfg.get("enabled", False)) if isinstance(ai_cfg, dict) else False,
    }


def make_handler(cfg: Dict[str, Any], logger: GatewayLogger, write_lock: threading.Lock):
    class GatewayRequestHandler(BaseHTTPRequestHandler):
        server_version = "InputGateway"
        sys_version = ""
        timeout = REQUEST_TIMEOUT_S

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Log method and path only; never request bodies or query strings.
            sys.stderr.write(f"{self.command} {urlsplit(self.path).path} {args[1] if len(args) > 1 else ''}\n")

        def _send_headers(self, status: HTTPStatus, content_type: str, length: int) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            for name, value in SECURITY_HEADERS.items():
                self.send_header(name, value)
            self.end_headers()

        def _send_json(self, status: HTTPStatus, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self._send_headers(status, "application/json; charset=utf-8", len(body))
            self.wfile.write(body)

        def _send_error_report(self, status: HTTPStatus, message: str) -> None:
            self._send_json(status, build_error_report(message))

        def do_GET(self) -> None:  # noqa: N802
            parts = urlsplit(self.path)
            route = STATIC_ROUTES.get(parts.path)
            if route is not None:
                filename, content_type = route
                body = (STATIC_DIR / filename).read_bytes()
                self._send_headers(HTTPStatus.OK, content_type, len(body))
                self.wfile.write(body)
                return
            if parts.path == "/api/settings":
                self._send_json(HTTPStatus.OK, public_settings(cfg))
                return
            if parts.path == "/api/history":
                self._handle_history(parts.query)
                return
            self._send_error_report(HTTPStatus.NOT_FOUND, "Not found")

        def do_POST(self) -> None:  # noqa: N802
            if urlsplit(self.path).path != "/api/scan":
                self._send_error_report(HTTPStatus.NOT_FOUND, "Not found")
                return
            try:
                raw_text = self._read_scan_text()
            except RequestError as exc:
                self._send_error_report(exc.status, exc.message)
                return

            try:
                with write_lock:
                    report = scan_text(raw_text, cfg, logger)
            except Exception as exc:
                error = build_error_report(str(exc))
                try:
                    with write_lock:
                        logger.write_jsonl(error)
                except Exception:
                    pass
                self._send_error_report(HTTPStatus.INTERNAL_SERVER_ERROR, "Internal scan error")
                return
            self._send_json(HTTPStatus.OK, report)

        def _method_not_allowed(self) -> None:
            self._send_error_report(HTTPStatus.METHOD_NOT_ALLOWED, "Method not allowed")

        do_PUT = do_DELETE = do_PATCH = _method_not_allowed  # noqa: N815

        def _read_scan_text(self) -> str:
            content_type = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
            if content_type != "application/json":
                raise RequestError(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json")

            length_header = self.headers.get("Content-Length")
            try:
                length = int(length_header) if length_header is not None else -1
            except ValueError:
                length = -1
            if length < 0:
                raise RequestError(HTTPStatus.LENGTH_REQUIRED, "Content-Length is required")
            if length > max_body_bytes(cfg):
                raise RequestError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body is too large")

            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise RequestError(HTTPStatus.BAD_REQUEST, "Request body must be valid UTF-8 JSON")

            if not isinstance(payload, dict) or not isinstance(payload.get("text"), str):
                raise RequestError(HTTPStatus.BAD_REQUEST, "Field 'text' must be a string")
            text = payload["text"]
            if not text.strip():
                raise RequestError(HTTPStatus.BAD_REQUEST, "Field 'text' must not be empty")
            if len(text) > int(cfg["max_input_chars"]):
                raise RequestError(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    f"Input exceeds max_input_chars={cfg['max_input_chars']}",
                )
            return text

        def _handle_history(self, query: str) -> None:
            values = parse_qs(query).get("limit", ["10"])
            try:
                limit = int(values[0])
            except ValueError:
                limit = 10
            limit = max(1, min(limit, MAX_HISTORY_LIMIT))
            try:
                rows = logger.fetch_recent(limit)
            except Exception:
                self._send_error_report(HTTPStatus.INTERNAL_SERVER_ERROR, "History unavailable")
                return
            self._send_json(HTTPStatus.OK, rows)

    return GatewayRequestHandler


def create_server(cfg: Dict[str, Any], host: str, port: int) -> ThreadingHTTPServer:
    logger = GatewayLogger(cfg["log_path"], cfg["db_path"])
    logger.init_db()
    handler = make_handler(cfg, logger, threading.Lock())
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server


def serve(cfg: Dict[str, Any], host: str, port: int) -> int:
    server = create_server(cfg, host, port)
    bound_host, bound_port = server.server_address[:2]
    print(f"Input gateway web page listening on http://{bound_host}:{bound_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
