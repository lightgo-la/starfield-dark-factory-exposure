"""The HTTP layer: threads, keep-alive connections and one write per response."""
from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .service import BULK_LIMIT, JSON_LIMIT, Service, error_body


class Server(ThreadingHTTPServer):
    """A threaded server holding the service."""
    daemon_threads = True
    request_queue_size = 512
    allow_reuse_address = True

    def __init__(self, address, service: Service):
        self.service = service
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    """Reads a whole request, hands it to the service and writes the whole answer at once."""
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    timeout = 120
    server: Server

    def log_message(self, format, *args):  # pylint: disable=redefined-builtin
        """No access log: the service's work is in its journal."""

    def _read_body(self, limit: int) -> bytes | None:
        """The request body, or None when it cannot be read (the connection is then closed)."""
        encoding = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in encoding:
            chunks, total = [], 0
            while True:
                size = int(self.rfile.readline(64).split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline(1024) not in (b"\r\n", b"\n", b""):
                        pass
                    return b"".join(chunks)
                total += size
                if total > limit:
                    return None
                chunks.append(self.rfile.read(size))
                self.rfile.readline(8)
        text = self.headers.get("Content-Length")
        if text is None:
            return b""
        length = int(text)
        if length < 0 or length > limit:
            return None
        return self.rfile.read(length) if length else b""

    def _serve(self) -> None:
        limit = BULK_LIMIT if self.path.startswith("/_test/") else JSON_LIMIT
        try:
            raw = self._read_body(limit)
        except (ValueError, OSError):
            raw = None
        if raw is None:
            self.close_connection = True
            self._send(422, error_body("validation_failed", "the request body cannot be read"))
            return
        status, body, kind = self.server.service.handle(self.command, self.path, self.headers, raw)
        self._send(status, body, kind)

    def _send(self, status: int, body: bytes, kind: str = "application/json") -> None:
        head = [f"HTTP/1.1 {status} {HTTPStatus(status).phrase}"]
        if status != 204:
            head.append(f"Content-Type: {kind}")
            head.append(f"Content-Length: {len(body)}")
            if kind.startswith("text/html"):
                head.append("Cache-Control: no-store")
                head.append("X-Content-Type-Options: nosniff")
                head.append("Content-Security-Policy: default-src 'none'; img-src data:; script-src "
                            "'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
        if self.close_connection:
            head.append("Connection: close")
        data = ("\r\n".join(head) + "\r\n\r\n").encode("latin-1")
        if self.command != "HEAD":
            data += body
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _serve
