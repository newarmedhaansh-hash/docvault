"""Turns one HTTP request into a response. Shared by server.py (your computer) and wsgi.py (a host)."""
import json
import os
import re
import sys
import threading
from http.cookies import SimpleCookie

from dv.api import App, HttpError, Request

WEB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")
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


class Site:
    def __init__(self, data_dir, https=False, hosts=()):
        self.app, self.lock, self.files = App(data_dir), threading.Lock(), static_files()
        self.https = https
        extra = [h for h in os.environ.get("DOCVAULT_HOSTS", "").split(",") if h]
        # Host allow-list blocks DNS-rebinding against a local server.
        self.hosts = ["localhost", "127.0.0.1"] + extra + list(hosts)

    def handle(self, method, raw_path, headers, stream, ip):
        """Returns (status, [(header, value)], body). `headers` needs a .get() method."""
        try:
            status, content_type, body, cookies = self._route(method, raw_path, headers, stream, ip)
        except HttpError as error:
            status, content_type, body, cookies = error.status, "application/json", json.dumps(error.body).encode(), ()
        except Exception as error:  # never leak internals or payloads
            print("error:", type(error).__name__, file=sys.stderr, flush=True)
            status, content_type, cookies = 500, "application/json", ()
            body = json.dumps({"error": "Something went wrong"}).encode()
        out = [("Content-Type", content_type), ("Content-Length", str(len(body))),
               ("Content-Security-Policy", CSP), ("X-Content-Type-Options", "nosniff"),
               ("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store"),
               ("Cross-Origin-Opener-Policy", "same-origin"),
               ("Permissions-Policy", "camera=(), microphone=(), geolocation=()")]
        if self.https:
            out.append(("Strict-Transport-Security", "max-age=31536000"))
        for name, value, age in cookies:
            out.append(("Set-Cookie", "%s=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d%s"
                        % (name, value, age, "; Secure" if self.https else "")))
        return status, out, body

    def _route(self, method, raw_path, headers, stream, ip):
        if re.sub(r":\d+$", "", headers.get("Host") or "") not in self.hosts:
            raise HttpError(421, "Unrecognised host")
        path = raw_path.split("?")[0]
        if not path.startswith("/api/"):
            if method not in ("GET", "HEAD"):
                raise HttpError(405, "Method not allowed")
            target = "/index.html" if path == "/" or path.startswith("/share/") else path
            if target not in self.files:
                raise HttpError(404, "Not found")
            with open(self.files[target], "rb") as handle:
                return 200, TYPES[os.path.splitext(target)[1]], handle.read(), ()
        if method != "GET":
            origin = headers.get("Origin")
            expected = "%s://%s" % ("https" if self.https else "http", headers.get("Host"))
            if headers.get("X-DocVault") != "1" or (origin and origin != expected):
                raise HttpError(403, "Cross-site request blocked")
        declared = headers.get("Content-Length") or "0"
        if not declared.isdigit():
            raise HttpError(400, "Invalid request")
        length = int(declared)
        if length > MAX_BODY:
            raise HttpError(413, "Request too large")
        jar = SimpleCookie(headers.get("Cookie", ""))
        req = Request(method, path, stream.read(length), {k: v.value for k, v in jar.items()}, ip,
                      headers.get("User-Agent", ""))
        with self.lock:
            result = self.app.dispatch(req)
        if isinstance(result, bytes):
            return 200, "application/octet-stream", result, req.set_cookies
        return 200, "application/json", json.dumps(result).encode(), req.set_cookies
