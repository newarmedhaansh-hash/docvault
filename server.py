#!/usr/bin/env python3
"""Run DocVault:  python3 server.py  (no third-party packages needed)."""
import os
import re
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from dv.web import Site

ROOT = os.path.dirname(os.path.abspath(__file__))


def make_server(port, data_dir, host="127.0.0.1", tls=None, quiet=False):
    site = Site(data_dir, https=bool(tls))

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "DocVault", ""
        timeout = 30

        def log_message(self, *args):
            pass  # default logging would record full URLs

        def handle_any(self):
            status, headers, body = site.handle(self.command, self.path, self.headers, self.rfile,
                                                self.client_address[0])
            self.send_response(status)
            for key, value in headers:
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            if not quiet:
                safe = re.sub(r"[0-9a-f-]{36}", ":id", self.path.split("?")[0])
                print(self.command, safe, status, flush=True)

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    server.app = site.app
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
