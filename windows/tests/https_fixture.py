"""Run the native HTTP test against a local HTTPS relay fixture."""

# This fixture is executed directly by CTest.
# ruff: noqa: INP001

import json
import ssl
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread


class RelayHandler(BaseHTTPRequestHandler):
    """Serve fixed responses that exercise the WinHTTP client's wire behavior."""

    def respond(self, status: int, body: bytes, *, location: str | None = None) -> None:
        """Send a complete response over the TLS connection."""
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        if location is not None:
            self.send_header('Location', location)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        """Serve a status response, HTTP error, redirect, or oversized body."""
        match self.path:
            case '/api/status':
                self.respond(200, b'{"status":"ready"}')
            case '/api/unavailable':
                self.respond(503, b'{"error":"unavailable"}')
            case '/api/redirect':
                self.respond(302, b'', location='/api/status')
            case '/api/large':
                self.respond(200, b'{"body":"' + 65536 * b'x' + b'"}')
            case _:
                self.respond(404, b'{}')

    def do_POST(self) -> None:
        """Accept enrollment only when the client sends the expected JSON."""
        if self.path != '/api/enroll' or self.headers.get_content_type() != 'application/json':
            self.respond(400, b'{}')
            return
        body = self.rfile.read(int(self.headers['Content-Length']))
        if json.loads(body) != {'pc': 'lab-pc'}:
            self.respond(400, b'{}')
            return
        self.respond(201, b'{"enrolled":true}')


def run(test_binary: Path, certificate: Path, key: Path) -> int:
    """Run the test on an OS-assigned loopback port and forward its result."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    with ThreadingHTTPServer(('127.0.0.1', 0), RelayHandler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            origin = f'https://127.0.0.1:{server.server_port}'
            # CTest supplies the native test binary path.
            return subprocess.run([test_binary.resolve(), origin], check=False, timeout=30).returncode  # noqa: S603
        finally:
            server.shutdown()
            worker.join()


if __name__ == '__main__':
    sys.exit(run(*(Path(arg) for arg in sys.argv[1:])))
