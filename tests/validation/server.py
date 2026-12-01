"""Loopback-only HTTPS fixture for labelled validation runs."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl


def create_validation_server(
    mode: str,
    certificate_path: Path,
    private_key_path: Path,
) -> ThreadingHTTPServer:
    """Create an HTTPS server bound only to IPv4 loopback."""
    normalized_mode = mode.strip().lower()
    if normalized_mode not in {"misconfigured", "clean"}:
        raise ValueError("Validation mode must be 'misconfigured' or 'clean'.")

    class ValidationHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def version_string(self) -> str:
            if normalized_mode == "misconfigured":
                return "Apache/2.4.99-ValidationFixture"
            return ""

        def log_message(self, _format: str, *_args: object) -> None:
            return

        def _base_headers(self) -> None:
            self.send_header("Connection", "close")
            if normalized_mode == "clean":
                self.send_header(
                    "Strict-Transport-Security",
                    "max-age=31536000; includeSubDomains",
                )
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
                )
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
                self.send_header(
                    "Set-Cookie",
                    "validation_session=fixture; Path=/; Secure; HttpOnly; SameSite=Lax",
                )
            else:
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self' 'unsafe-inline'",
                )
                self.send_header("Set-Cookie", "validation_session=fixture; Path=/")

        def do_GET(self) -> None:
            if self.path == "/.well-known/security.txt":
                if normalized_mode == "clean":
                    body = (
                        "Contact: mailto:security@localhost\n"
                        "Expires: 2028-01-01T00:00:00Z\n"
                        "Preferred-Languages: en\n"
                    ).encode("ascii")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return

            if self.path == "/robots.txt":
                body = b"User-agent: *\nDisallow:\n"
                content_type = "text/plain; charset=utf-8"
            elif self.path == "/sitemap.xml":
                body = b"<?xml version='1.0'?><urlset></urlset>"
                content_type = "application/xml"
            else:
                body = b"<!doctype html><html><head><title>Validation fixture</title></head><body>Read-only fixture</body></html>"
                content_type = "text/html; charset=utf-8"

            self.send_response(200)
            self._base_headers()
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_HEAD(self) -> None:
            self.send_response(200)
            self._base_headers()
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self.send_header("Allow", (
                "GET, HEAD, OPTIONS" if normalized_mode == "clean"
                else "GET, HEAD, OPTIONS, PUT, DELETE"
            ))
            self.send_header("Connection", "close")
            self.end_headers()

        def do_TRACE(self) -> None:
            self.send_response(405)
            self.send_header("Allow", "GET, HEAD, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self) -> None:
            self._reject_state_change()

        def do_PUT(self) -> None:
            self._reject_state_change()

        def do_DELETE(self) -> None:
            self._reject_state_change()

        def do_CONNECT(self) -> None:
            self._reject_state_change()

        def _reject_state_change(self) -> None:
            self.send_response(405)
            self.send_header("Allow", "GET, HEAD, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), ValidationHandler)
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(certificate_path), str(private_key_path))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server
