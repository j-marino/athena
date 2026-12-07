"""A small, deliberately leaky web challenge on 127.0.0.1, for testing against."""

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


JWT = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64({'user': 'guest', 'admin': False})}."
INDEX = b"""<!doctype html><html><head><title>Shop</title>
<meta name="generator" content="TinyShop 1.2">
<script src="/static/app.js"></script></head><body>
<!-- TODO: remove /secret-admin before launch -->
<a href="/about">About</a>
<form method="post" action="/login"><input name="user"><input name="pass" type="password">
<input type="hidden" name="role" value="customer"></form></body></html>"""
PAGES = {
    "/": (200, INDEX, "text/html"),
    "/about": (200, b"<html>about us</html>", "text/html"),
    "/robots.txt": (200, b"User-agent: *\nDisallow: /secret-admin\n", "text/plain"),
    "/.git/HEAD": (200, b"ref: refs/heads/main\n", "text/plain"),
    "/static/app.js": (
        200,
        b"fetch('/api/internal/users'); const apiKey = \"abc12345\";\n"
        b"//# sourceMappingURL=app.js.map",
        "application/javascript",
    ),
    "/secret-admin": (200, b"<html>flag{found_by_discovery}</html>", "text/html"),
    "/admin": (403, b"forbidden", "text/plain"),
    "/old": (301, b"", "text/plain"),
}


class Handler(BaseHTTPRequestHandler):
    requests: list[str] = []

    def do_GET(self):  # noqa: N802
        Handler.requests.append(self.path)
        status, body, kind = PAGES.get(
            self.path, (200, f"<html>Not found: {self.path}</html>".encode(), "text/html")
        )
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        if self.path == "/":
            self.send_header("X-Flag", "flag{in_a_header}")
            self.send_header("Set-Cookie", f"session={JWT}; Path=/")
        if self.path == "/old":
            self.send_header("Location", "https://elsewhere.example/")
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return "Werkzeug/2.0.1 Python/3.9"

    def log_message(self, *_args):
        pass


@pytest.fixture
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    Handler.requests = []
    yield f"http://127.0.0.1:{server.server_address[1]}/"
    server.shutdown()
