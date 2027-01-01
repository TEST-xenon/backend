"""Disposable local-only JWKS identity provider stand-in for MCP load testing.

Serves public RSA keys generated for test runs only. Never holds private signing
keys and must never be enabled in production.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import os

JWKS_PATH = Path(os.environ.get("JWKS_FILE", "/run/jwks/jwks.json"))


class DisposableIdPHandler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args) -> None:
        pass

    def _send_json(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send_json(200, b'{"status":"ok"}')
            return
        if self.path in ("/.well-known/jwks.json", "/auth/v1/.well-known/jwks.json"):
            try:
                raw = JWKS_PATH.read_bytes()
                json.loads(raw)
            except (OSError, ValueError):
                self._send_json(503, b'{"error":"jwks_unavailable"}')
                return
            self._send_json(200, raw)
            return
        self._send_json(404, b'{"error":"not_found"}')


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", 8080), DisposableIdPHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
