"""Sign in with Google (OpenID Connect, authorisation code flow with PKCE).

Google only proves which email address is yours. It never creates a session and never unlocks
anything: the master password (and two-factor code, if on) is still required afterwards.
"""
import base64
import hashlib
import json
import os
import time
import urllib.parse
import urllib.request

from dv import security as sec
from dv.api import HttpError, Redirect, route

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
CALLBACK = "/api/auth/google/callback"


def config(app):
    """Client id and secret from the environment, or google.json in the data folder."""
    found = {"client_id": os.environ.get("DOCVAULT_GOOGLE_CLIENT_ID"),
             "client_secret": os.environ.get("DOCVAULT_GOOGLE_CLIENT_SECRET")}
    if not all(found.values()):
        try:
            with open(os.path.join(app.data_dir, "google.json")) as handle:
                data = json.load(handle)
            data = data.get("web", data)
            found = {k: data.get(k) for k in found}
        except (OSError, ValueError, AttributeError):
            return None
    return found if all(found.values()) else None


def exchange(form):
    """Trades the one-time code for tokens, directly with Google over verified TLS."""
    with urllib.request.urlopen(TOKEN_URL, urllib.parse.urlencode(form).encode(), timeout=8) as reply:
        return json.load(reply)


def claims_of(id_token):
    # The token came straight from Google's token endpoint over TLS, which OpenID Connect
    # (core 3.1.3.7) accepts in place of checking its signature. Never use this on a token
    # that passed through the browser.
    payload = id_token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


@route("GET", "/api/auth/google", public=True)
def status(app, req):
    return {"configured": bool(config(app)), "redirectUri": req.base + CALLBACK}


@route("GET", "/api/auth/google/start", public=True)
def start(app, req):
    app.limit("google:" + req.ip, 30, 600)
    settings = config(app)
    if not settings:
        return Redirect("/#google=failed")
    state, nonce, verifier = sec.new_token(), sec.new_token(), sec.new_token()
    now = time.time()
    for key in [k for k, v in app.google_pending.items() if v[2] < now]:
        del app.google_pending[key]
    app.google_pending[sec.sha256(state)] = (nonce, verifier, now + 600)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    # Lax, not Strict: this cookie has to come back when Google sends the browser to us.
    req.set_cookies.append(("dv_oauth", state, 600, "Lax"))
    query = urllib.parse.urlencode({
        "client_id": settings["client_id"], "redirect_uri": req.base + CALLBACK, "response_type": "code",
        "scope": "openid email", "state": state, "nonce": nonce, "prompt": "select_account",
        "code_challenge": challenge, "code_challenge_method": "S256"})
    return Redirect(AUTH_URL + ("&" if "?" in AUTH_URL else "?") + query)


@route("GET", CALLBACK, public=True)
def callback(app, req):
    app.limit("google:" + req.ip, 30, 600)
    req.set_cookies.append(("dv_oauth", "", 0, "Lax"))
    failed = Redirect("/#google=failed")
    settings = config(app)
    state, code = req.query.get("state", ""), req.query.get("code", "")
    if not settings or not state or not code or state != req.cookies.get("dv_oauth"):
        return failed
    nonce, verifier, expires = app.google_pending.pop(sec.sha256(state), (None, None, 0))
    if expires < time.time():
        return failed
    try:
        tokens = app.google_exchange({
            "code": code, "client_id": settings["client_id"], "client_secret": settings["client_secret"],
            "redirect_uri": req.base + CALLBACK, "grant_type": "authorization_code", "code_verifier": verifier})
        claims = claims_of(tokens["id_token"])
        valid = (claims["iss"] in ("accounts.google.com", "https://accounts.google.com")
                 and claims["aud"] == settings["client_id"] and float(claims["exp"]) > time.time()
                 and claims["nonce"] == nonce and claims["email_verified"] is True)
        email = str(claims["email"]).strip().lower()
    except Exception:  # network or malformed reply; details may contain secrets, so none are logged
        return failed
    if not valid or len(email) > 254:
        return failed
    proof = sec.seal(app.key, json.dumps([email, time.time() + 300]).encode(), b"google")
    req.set_cookies.append(("dv_google", base64.urlsafe_b64encode(proof).decode(), 300))
    return Redirect("/#google=ok")


@route("GET", "/api/auth/google/identity", public=True)
def identity(app, req):
    try:
        proof = base64.urlsafe_b64decode(req.cookies.get("dv_google", ""))
        email, expires = json.loads(sec.unseal(app.key, proof, b"google"))
    except ValueError:
        raise HttpError(401, "Google sign-in expired. Please try again.")
    if expires < time.time():
        raise HttpError(401, "Google sign-in expired. Please try again.")
    req.set_cookies.append(("dv_google", "", 0))
    # Telling whether a vault exists is safe here: Google has just proved who is asking.
    return {"email": email, "exists": bool(app.db.one("SELECT 1 FROM users WHERE email=?", email))}
