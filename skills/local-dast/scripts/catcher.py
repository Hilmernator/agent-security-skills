#!/usr/bin/env python3
"""A local stand-in for a host on the internet: it takes what the disposable instance sends out, and shows it.

  catcher.py <port>          listen on 127.0.0.1:<port> until stopped

Every request is recorded and answered 200 with {"ok": true}. Three paths are its own:

  GET  /_seen                the recorded requests as JSON, oldest first: method, path, headers, the first 2 KiB of the body
  ANY  /_redirect?to=<url>   answers 307 with that Location (&status=302 for another), to ask whether the app's client follows
  POST /_reset               forgets what was recorded

It listens on loopback only, keeps the last 200 requests, and never connects anywhere itself. Name it in a plan as a witness
(see references/plan.md) so that a case can assert what arrived. What it records is test data of the disposable instance and
may hold that instance's stored credentials: read it through witness cases, not into the conversation.
"""
import json
import sys
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

SEEN = deque(maxlen=200)
BODY = 2048


class Handler(BaseHTTPRequestHandler):
    def answer(self, status, body=b"", headers=()):
        self.send_response(status)
        for name, value in (*headers, ("Content-Length", str(len(body))), ("Connection", "close")):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self):
        url = urlsplit(self.path)
        try:
            length = max(0, int(self.headers.get("Content-Length") or 0))
        except ValueError:
            length = 0
        body = self.rfile.read(min(length, 1 << 20))[:BODY].decode("utf-8", "replace")
        if url.path == "/_seen" and self.command == "GET":
            return self.answer(200, json.dumps(list(SEEN)).encode(), [("Content-Type", "application/json")])
        if url.path == "/_reset" and self.command == "POST":
            SEEN.clear()
            return self.answer(204)
        SEEN.append({"method": self.command, "path": self.path, "headers": dict(self.headers.items()), "body": body})
        if url.path == "/_redirect":
            query = parse_qs(url.query)
            to, status = query.get("to", [""])[0], query.get("status", ["307"])[0]
            if to.isprintable() and to.startswith(("http://", "https://")) and status in ("301", "302", "303", "307", "308"):
                return self.answer(int(status), headers=[("Location", to)])
        self.answer(200, b'{"ok": true}', [("Content-Type", "application/json")])

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = handle_any

    def log_message(self, *args):
        pass


def serve(port):
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    if len(sys.argv) != 2 or not sys.argv[1].isdigit() or not 1024 <= int(sys.argv[1]) <= 65535:
        sys.exit(__doc__)
    server = serve(int(sys.argv[1]))
    print(f"catcher: listening on http://127.0.0.1:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
