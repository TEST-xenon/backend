"""Credential gate for the temporary public MCP test tunnel only."""

from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from hmac import compare_digest
from pathlib import Path


CLIENT_ID = Path("/run/secrets/pages_client_id").read_text(encoding="ascii").strip()
CLIENT_SECRET = Path("/run/secrets/pages_client_secret").read_text(encoding="ascii").strip()
if len(CLIENT_ID) < 32 or len(CLIENT_SECRET) < 32:
    raise RuntimeError("test edge credentials are missing or too short")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        pass  # Never log credentials, source, or MCP payloads.

    def forward(self):
        supplied_id = self.headers.get("CF-Access-Client-Id", "")
        supplied_secret = self.headers.get("CF-Access-Client-Secret", "")
        if not (compare_digest(supplied_id, CLIENT_ID) and compare_digest(supplied_secret, CLIENT_SECRET)):
            self.send_error(403)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return
        if length < 0 or length > 1_000_000:
            self.send_error(413)
            return
        body = self.rfile.read(length)
        drop = {"connection", "transfer-encoding", "cf-access-client-id", "cf-access-client-secret"}
        headers = {k: v for k, v in self.headers.items() if k.lower() not in drop}
        try:
            connection = HTTPConnection("api", 8080, timeout=40)
            connection.request(self.command, self.path, body=body, headers=headers)
            response = connection.getresponse()
            data = response.read(2_000_001)
            if len(data) > 2_000_000:
                self.send_error(502)
                return
            self.send_response_only(response.status)
            for key, value in response.getheaders():
                if key.lower() not in ("connection", "transfer-encoding", "content-length"):
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            connection.close()
        except OSError:
            self.send_error(502)

    do_GET = forward
    do_POST = forward
    do_DELETE = forward


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
