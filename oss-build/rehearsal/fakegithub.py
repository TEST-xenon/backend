"""A stand-in for the few GitHub API answers the build service asks for. Rehearsal only: it answers about one tag."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

TAG, COMMIT, TAGOBJ, NOTE = (os.environ[k] for k in ("TAG", "COMMIT", "TAGOBJ", "NOTE"))


class H(BaseHTTPRequestHandler):
    def _send(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p.endswith(f"/git/ref/tags/{TAG}"):
            return self._send(200, {"object": {"type": "tag", "sha": TAGOBJ}})
        if p.endswith(f"/git/tags/{TAGOBJ}"):
            return self._send(200, {"message": NOTE + "\n", "object": {"type": "commit", "sha": COMMIT}})
        if p.endswith(f"/compare/{COMMIT}...main"):
            return self._send(200, {"status": "identical"})
        if p.endswith("/tags"):
            return self._send(200, [{"name": TAG}])
        self._send(404, {"message": "not found"})

    def log_message(self, *a):
        pass


HTTPServer(("0.0.0.0", 8080), H).serve_forever()
