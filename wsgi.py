"""Entry point for a Python web host. The host must provide HTTPS. See README, "Putting it online"."""
import os
from http.client import responses

from dv.web import Site

ROOT = os.path.dirname(os.path.abspath(__file__))
site = Site(os.environ.get("DOCVAULT_DATA", os.path.join(ROOT, "data")), https=True)


class Headers:
    def __init__(self, environ):
        self.environ = environ

    def get(self, name, default=None):
        key = name.upper().replace("-", "_")
        if key not in ("CONTENT_LENGTH", "CONTENT_TYPE"):
            key = "HTTP_" + key
        return self.environ.get(key) or default


def application(environ, start_response):
    # The host's proxy passes the visitor's address in X-Real-IP; rate limits depend on it.
    ip = environ.get("HTTP_X_REAL_IP") or environ.get("REMOTE_ADDR", "")
    status, headers, body = site.handle(environ["REQUEST_METHOD"], environ.get("PATH_INFO") or "/",
                                        Headers(environ), environ["wsgi.input"], ip)
    start_response("%d %s" % (status, responses.get(status, "")), headers)
    return [b"" if environ["REQUEST_METHOD"] == "HEAD" else body]
