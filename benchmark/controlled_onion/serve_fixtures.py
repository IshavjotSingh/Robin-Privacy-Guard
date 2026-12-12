"""Serve the five pinned synthetic pages on loopback after approval."""

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import socket
from socketserver import TCPServer


ADDRESS = ("127.0.0.1", 8765)
PAGE_DIRECTORY = Path(__file__).resolve().parent / "pages"
PAGE_FILES = {
    "/credentials/": ("credentials.html", "1ed24f5a2c72a1828ec78f5a5cfe4d700ceff9c6be03425807675c37dc6b7bb8"),
    "/tokens/": ("tokens.html", "71ebcca562e44c17a3703e84d426abe6c6727ff3058c2a8c0fb4f08faa77d2d0"),
    "/personal/": ("personal.html", "f8e25594b33d1aff1ba7a422ef5b11c85646eadc25b8e73d1eadceea19cc7650"),
    "/advisories/": ("advisories.html", "2eb11a879a58eb75fbcd98630b3e6cf57e2cc3a49fa5bc9f10a90a73044285da"),
    "/mixed/": ("mixed.html", "cb9fcf4e15934f2227a2a88077515ec646da561ea12a12df50523c1563b4794f"),
}


def load_pages():
    pages = {}
    for route, (name, expected_hash) in PAGE_FILES.items():
        path = PAGE_DIRECTORY / name
        if path.resolve(strict=True) != path or not path.is_file():
            raise ValueError(f"Unexpected fixture path for {name}")
        body = path.read_bytes().replace(b"\r\n", b"\n")
        if hashlib.sha256(body).hexdigest() != expected_hash:
            raise ValueError(f"Fixture hash mismatch for {name}")
        pages[route] = body
    return pages


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "ResearchFixture"
    sys_version = ""

    def do_GET(self):
        body = self.server.pages.get(self.path)
        if body is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serve", action="store_true", help="Bind the local fixture server")
    args = parser.parse_args()
    pages = load_pages()
    if not args.serve:
        print(f"Verified {len(pages)} fixture files. No listener started.")
        return
    with TCPServer(ADDRESS, FixtureHandler, bind_and_activate=False) as server:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        server.server_bind()
        server.server_activate()
        server.pages = pages
        server.serve_forever()


if __name__ == "__main__":
    main()
