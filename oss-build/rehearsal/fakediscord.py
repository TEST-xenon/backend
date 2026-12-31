"""Capture rehearsal Discord webhooks in container logs; never forwards them."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if self.path not in ("/releases", "/alerts") or size > 8192:
            self.send_error(404)
            return
        try:
            body = json.loads(self.rfile.read(size))
            content = body["content"]
            assert isinstance(content, str)
        except (ValueError, KeyError, AssertionError):
            self.send_error(400)
            return
        print(json.dumps({"channel": self.path[1:], "content": content,
                          "allowed_mentions": body.get("allowed_mentions")}), flush=True)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_args):
        pass


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
