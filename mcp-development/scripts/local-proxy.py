"""Localhost-only transport stand-in for the later tunnel container."""
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        pass  # Never log request headers or bodies, including API keys.

    def forward(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 1_000_000:
            self.send_error(413)
            return
        body = self.rfile.read(length)
        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("connection", "transfer-encoding")}
        try:
            connection = HTTPConnection("api", 8080, timeout=30)
            connection.request(self.command, self.path, body=body, headers=headers)
            response = connection.getresponse()
            data = response.read()
            self.send_response_only(response.status)
            for key, value in response.getheaders():
                if key.lower() not in ("connection", "transfer-encoding", "content-length"):
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            connection.close()
        except OSError:
            self.send_error(502)

    do_GET = forward
    do_POST = forward
    do_DELETE = forward


class ProxyServer(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


ProxyServer(("0.0.0.0", 8080), Handler).serve_forever()
