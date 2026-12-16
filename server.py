#!/usr/bin/env python3
"""Run DocVault:  python3 server.py  (no third-party packages needed)."""
import json
import os
import re
import ssl
import sys
import threading
import urllib.parse
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from dv import google
from dv.api import App, HttpError, Redirect, Request

ROOT = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.join(ROOT, "web")
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8"}
MAX_BODY = 23 * 1024 * 1024
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; "
       "connect-src 'self' https://api.pwnedpasswords.com; frame-src blob:; object-src blob:; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def static_files():
    """Only files that exist under web/ at start-up can be served (no path traversal)."""
    found = {}
    for folder, _, names in os.walk(WEB):
        for name in names:
            if os.path.splitext(name)[1] in TYPES:
                full = os.path.join(folder, name)
                found["/" + os.path.relpath(full, WEB).replace(os.sep, "/")] = full
    return found


def make_server(port, data_dir, host="127.0.0.1", tls=None, quiet=False):
    app, lock, files = App(data_dir), threading.Lock(), static_files()
    app.google_exchange = google.exchange
    extra_hosts = [h for h in os.environ.get("DOCVAULT_HOSTS", "").split(",") if h]

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "DocVault", ""
        timeout = 30

        def log_message(self, *args):
            pass  # default logging would record full URLs

        def send(self, status, body, content_type, cookies=(), location=None):
            self.send_response(status)
            headers = {"Content-Type": content_type, "Content-Length": str(len(body)),
                       "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff",
                       "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
                       "Cross-Origin-Opener-Policy": "same-origin",
                       "Permissions-Policy": "camera=(), microphone=(), geolocation=()"}
            if tls:
                headers["Strict-Transport-Security"] = "max-age=31536000"
            if location:
                headers["Location"] = location
            for key, value in headers.items():
                self.send_header(key, value)
            for name, value, age, *same_site in cookies:
                self.send_header("Set-Cookie", "%s=%s; Path=/; HttpOnly; SameSite=%s; Max-Age=%d%s"
                                 % (name, value, same_site[0] if same_site else "Strict", age,
                                    "; Secure" if tls else ""))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            if not quiet:
                safe = re.sub(r"[0-9a-f-]{36}", ":id", self.path.split("?")[0])
                print(self.command, safe, status, flush=True)

        def reply(self, status, data, cookies=()):
            if isinstance(data, Redirect):
                self.send(302, b"", "text/plain", cookies, data.url)
            elif isinstance(data, bytes):
                self.send(status, data, "application/octet-stream", cookies)
            else:
                self.send(status, json.dumps(data).encode(), "application/json", cookies)

        def handle_any(self):
            try:
                # Host allow-list blocks DNS-rebinding against a local server.
                hostname = (self.headers.get("Host") or "").rsplit(":", 1)[0]
                if hostname not in ["localhost", "127.0.0.1"] + extra_hosts:
                    raise HttpError(421, "Unrecognised host")
                path = self.path.split("?")[0]
                if not path.startswith("/api/"):
                    if self.command not in ("GET", "HEAD"):
                        raise HttpError(405, "Method not allowed")
                    target = "/index.html" if path == "/" or path.startswith("/share/") else path
                    if target not in files:
                        raise HttpError(404, "Not found")
                    with open(files[target], "rb") as handle:
                        return self.send(200, handle.read(), TYPES[os.path.splitext(target)[1]])
                if self.command != "GET":
                    origin = self.headers.get("Origin")
                    scheme = "https" if tls else "http"
                    if self.headers.get("X-DocVault") != "1" or (
                            origin and origin != "%s://%s" % (scheme, self.headers.get("Host"))):
                        raise HttpError(403, "Cross-site request blocked")
                declared = self.headers.get("Content-Length") or "0"
                if not declared.isdigit():
                    raise HttpError(400, "Invalid request")
                length = int(declared)
                if length > MAX_BODY:
                    raise HttpError(413, "Request too large")
                jar = SimpleCookie(self.headers.get("Cookie", ""))
                req = Request(self.command, path, self.rfile.read(length),
                              {k: v.value for k, v in jar.items()}, self.client_address[0],
                              self.headers.get("User-Agent", ""))
                req.query = dict(urllib.parse.parse_qsl(self.path.partition("?")[2]))
                req.base = "%s://%s" % ("https" if tls else "http", self.headers.get("Host"))
                with lock:
                    result = app.dispatch(req)
                self.reply(200, result, req.set_cookies)
            except HttpError as error:
                self.reply(error.status, error.body)
            except Exception as error:  # never leak internals or payloads
                print("error:", type(error).__name__, file=sys.stderr, flush=True)
                self.reply(500, {"error": "Something went wrong"})

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    server.app = app
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*tls)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8321"))
    host = os.environ.get("DOCVAULT_BIND", "127.0.0.1")
    cert, key = os.environ.get("DOCVAULT_CERT"), os.environ.get("DOCVAULT_KEY")
    if host != "127.0.0.1" and not (cert and key):
        sys.exit("Refusing to listen on the network without TLS (set DOCVAULT_CERT and DOCVAULT_KEY).")
    data = os.environ.get("DOCVAULT_DATA", os.path.join(ROOT, "data"))
    server = make_server(port, data, host, (cert, key) if cert and key else None)
    print("DocVault running on %s://localhost:%d" % ("https" if cert else "http", port), flush=True)
    server.serve_forever()
