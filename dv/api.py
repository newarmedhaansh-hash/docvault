"""DocVault API. The server only ever handles ciphertext for vault content.
Every query on user data is scoped by the session's user id."""
import base64
import hashlib
import hmac
import json
import os
import re
import time
import uuid

from . import security as sec
from .db import Database

MIN_ITERATIONS = 600_000
IDLE_TIMEOUT = 60 * 60
SESSION_LIFETIME = 12 * 60 * 60
REAUTH_WINDOW = 5 * 60
MAX_ITEM = 2 * 1024 * 1024
MAX_FILE = 15 * 1024 * 1024 + 64
QUOTA = 500 * 1024 * 1024
RELEASE_WINDOW = 7 * 86400
ID = r"([0-9a-f-]{36})"


class HttpError(Exception):
    def __init__(self, status, message, **extra):
        super().__init__(message)
        self.status, self.body = status, dict(error=message, **extra)


ROUTES = []


class Redirect:
    def __init__(self, url):
        self.url = url


def route(method, pattern, public=False, reauth=False):
    def register(fn):
        ROUTES.append((method, re.compile("^" + pattern + "$"), fn, public, reauth))
        return fn
    return register


class Request:
    def __init__(self, method, path, body, cookies, ip, agent):
        self.method, self.path, self.raw, self.cookies = method, path, body, cookies
        self.ip, self.agent = ip, agent[:300]
        self.user = self.session = None
        self.set_cookies = []  # (name, value, max_age[, same_site])
        self.query, self.base = {}, ""

    def json(self):
        try:
            data = json.loads(self.raw or b"{}")
        except ValueError:
            raise HttpError(400, "Invalid JSON")
        if not isinstance(data, dict):
            raise HttpError(400, "Invalid request")
        return data


def text(data, key, limit=4096, optional=False):
    value = data.get(key)
    if optional and value in (None, ""):
        return ""
    if not isinstance(value, str) or not value or len(value) > limit:
        raise HttpError(400, "Invalid field: " + key)
    return value


def number(data, key, low, high):
    value = data.get(key)
    if type(value) is not int or not low <= value <= high:
        raise HttpError(400, "Invalid field: " + key)
    return value


def email_of(data, key="email"):
    value = text(data, key, 254).strip().lower()
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", value):
        raise HttpError(400, "Enter a valid email address")
    return value


class App:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.db = Database(data_dir)
        self.key = sec.load_server_key(data_dir)
        self.google_pending = {}  # sign-ins waiting for Google to send the browser back
        self.google_exchange = None  # set once dv.google is loaded

    # ---------- helpers ----------
    def event(self, req, user_id, kind, detail, severity="info"):
        self.db.run("INSERT INTO events(user_id,type,severity,detail,ip,agent,created) VALUES(?,?,?,?,?,?,?)",
                    user_id, kind, severity, detail, req.ip, req.agent, time.time())

    def limit(self, key, maximum, window):
        now = time.time()
        row = self.db.one("SELECT * FROM rate WHERE key=?", key)
        if not row or now - row["started"] > window:
            self.db.run("REPLACE INTO rate VALUES(?,?,1)", key, now)
        elif row["count"] >= maximum:
            raise HttpError(429, "Too many attempts. Try again later.")
        else:
            self.db.run("UPDATE rate SET count=count+1 WHERE key=?", key)

    def check_lock(self, user):
        if user["locked_until"] > time.time():
            raise HttpError(429, "Account temporarily locked after failed attempts. Try again in %d seconds."
                            % (user["locked_until"] - time.time() + 1))

    def fail(self, req, user, what):
        count = user["failures"] + 1
        delay = min(30 * 2 ** (count - 5), 900) if count >= 5 else 0
        self.db.run("UPDATE users SET failures=?, locked_until=? WHERE id=?",
                    count, time.time() + delay, user["id"])
        self.event(req, user["id"], "auth_failed", what, "critical" if delay else "warning")
        raise HttpError(401, "Incorrect credentials")

    def check_auth_key(self, req, user, auth_key, what="Failed sign-in attempt"):
        self.check_lock(user)
        if not hmac.compare_digest(sec.slow_hash(auth_key, user["auth_salt"]), user["auth_hash"]):
            self.fail(req, user, what)

    def check_key_version(self, req, data):
        # Stops a tab that still holds a replaced vault key from writing anything made with it.
        if data.get("keyVersion", 1) != req.user["key_version"]:
            raise HttpError(409, "The vault key was replaced in another tab. Unlock again to continue.",
                            keyChanged=True)

    def totp_secret(self, user):
        return sec.unseal(self.key, user["totp_secret"], b"totp|" + user["id"].encode())

    def check_mfa(self, req, user, code):
        if not user["totp_enabled"]:
            return
        if not code:
            raise HttpError(401, "Enter your authenticator code", mfaRequired=True)
        code = str(code).strip().replace(" ", "")[:40]
        step = sec.totp_match(self.totp_secret(user), code, user["totp_step"])
        if step:
            self.db.run("UPDATE users SET totp_step=? WHERE id=?", step, user["id"])
        elif self.db.run("DELETE FROM mfa_recovery WHERE user_id=? AND code_hash=?",
                         user["id"], sec.sha256(code.lower())):
            self.event(req, user["id"], "recovery_code_used", "A sign-in recovery code was used", "warning")
        else:
            self.fail(req, user, "Incorrect authenticator code")

    def start_session(self, req, user):
        now, ua = time.time(), req.agent
        browser = next((n for k, n in (("Edg/", "Edge"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"),
                                       ("Safari/", "Safari")) if k in ua), "Unknown browser")
        system = next((n for k, n in (("iPhone", "iOS"), ("iPad", "iPadOS"), ("Android", "Android"),
                                      ("Mac OS", "macOS"), ("Windows", "Windows"), ("Linux", "Linux"))
                       if k in ua), "Unknown OS")
        token = req.cookies.get("dv_device") or sec.new_token()
        device = self.db.one("SELECT id FROM devices WHERE user_id=? AND token_hash=?",
                             user["id"], sec.sha256(token))
        if device:
            device_id = device["id"]
            self.db.run("UPDATE devices SET last_seen=?, ip=? WHERE id=?", now, req.ip, device_id)
        else:
            device_id = str(uuid.uuid4())
            known = self.db.one("SELECT 1 FROM devices WHERE user_id=?", user["id"])
            self.db.run("INSERT INTO devices VALUES(?,?,?,?,?,?,?,?,?)", device_id, user["id"],
                        sec.sha256(token), "%s on %s" % (browser, system), browser, system, now, now, req.ip)
            if known:
                self.event(req, user["id"], "new_device",
                           "Sign-in from a new browser: %s on %s" % (browser, system), "warning")
        session = sec.new_token()
        self.db.run("INSERT INTO sessions VALUES(?,?,?,?,?,?,?)", str(uuid.uuid4()), sec.sha256(session),
                    user["id"], device_id, now, now, now)
        self.db.run("UPDATE users SET failures=0, locked_until=0 WHERE id=?", user["id"])
        self.event(req, user["id"], "login", "Signed in")
        req.set_cookies += [("dv_session", session, SESSION_LIFETIME), ("dv_device", token, 365 * 86400)]

    def authenticate(self, req):
        token = req.cookies.get("dv_session")
        row = token and self.db.one("SELECT * FROM sessions WHERE token_hash=?", sec.sha256(token))
        now = time.time()
        if not row or now - row["last_seen"] > IDLE_TIMEOUT or now - row["created"] > SESSION_LIFETIME:
            raise HttpError(401, "Please sign in", signedOut=True)
        self.db.run("UPDATE sessions SET last_seen=? WHERE id=?", now, row["id"])
        self.db.run("UPDATE devices SET last_seen=? WHERE id=?", now, row["device_id"])
        req.session = row
        req.user = self.db.one("SELECT * FROM users WHERE id=?", row["user_id"])

    def dispatch(self, req):
        for method, pattern, fn, public, reauth in ROUTES:
            match = method == req.method and pattern.match(req.path)
            if match:
                if not public:
                    self.authenticate(req)
                    if reauth and time.time() - req.session["reauth_at"] > REAUTH_WINDOW:
                        raise HttpError(403, "Confirm your master password to continue", reauthRequired=True)
                return fn(self, req, *match.groups())
        raise HttpError(404, "Not found")

    def file_path(self, file_id):
        return os.path.join(self.data_dir, "files", file_id)

    def read_file(self, user_id, file_id):
        if not self.db.one("SELECT 1 FROM files WHERE id=? AND user_id=?", file_id, user_id):
            raise HttpError(404, "File not found")
        with open(self.file_path(file_id), "rb") as handle:
            return handle.read()


def credentials(data):
    """Validate the client-derived sign-in material."""
    return (number(data, "iterations", MIN_ITERATIONS, 5_000_000), text(data, "salt", 64),
            text(data, "authKey", 128), text(data, "wrappedKey", 512))


# ---------- guests ----------
# A guest vault is an ordinary account under a throwaway address the client invents. Nobody knows its
# password, so it cannot be reopened after the tab closes. It is deleted after a day or on request.
GUEST_SUFFIX = "@guest.docvault.invalid"
GUEST_LIFETIME = 24 * 60 * 60


def remove_user(app, user_id):
    for row in app.db.all("SELECT id FROM files WHERE user_id=?", user_id):
        if os.path.exists(app.file_path(row["id"])):
            os.remove(app.file_path(row["id"]))
    app.db.run("DELETE FROM users WHERE id=?", user_id)


def purge_guests(app):
    for row in app.db.all("SELECT id FROM users WHERE email LIKE ? AND created<?",
                          "%" + GUEST_SUFFIX, time.time() - GUEST_LIFETIME):
        remove_user(app, row["id"])


@route("POST", "/api/guest/end")
def end_guest(app, req):
    if not req.user["email"].endswith(GUEST_SUFFIX):
        raise HttpError(403, "Only guest vaults can be ended this way")
    remove_user(app, req.user["id"])
    req.set_cookies.append(("dv_session", "", 0))
    return {"ok": True}


# ---------- account ----------
@route("POST", "/api/auth/register", public=True)
def register(app, req):
    app.limit("register:" + req.ip, 10, 3600)
    purge_guests(app)
    data = req.json()
    email = email_of(data)
    iterations, salt, auth_key, wrapped = credentials(data)
    values = [text(data, k, 2048) for k in
              ("recoveryVerifier", "recoveryWrapped", "publicKey", "wrappedPrivateKey")]
    if app.db.one("SELECT 1 FROM users WHERE email=?", email):
        raise HttpError(409, "An account with this email already exists")
    user_id, auth_salt = str(uuid.uuid4()), os.urandom(16)
    app.db.run("INSERT INTO users(id,email,iterations,salt,auth_salt,auth_hash,wrapped_key,recovery_hash,"
               "recovery_wrapped,public_key,wrapped_private_key,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
               user_id, email, iterations, salt, auth_salt, sec.slow_hash(auth_key, auth_salt), wrapped,
               sec.sha256(values[0]), values[1], values[2], values[3], time.time())
    app.event(req, user_id, "account_created", "Account and vault created")
    app.start_session(req, app.db.one("SELECT * FROM users WHERE id=?", user_id))
    return {"ok": True}


@route("POST", "/api/auth/prelogin", public=True)
def prelogin(app, req):
    app.limit("prelogin:" + req.ip, 60, 600)
    email = email_of(req.json())
    user = app.db.one("SELECT salt, iterations FROM users WHERE email=?", email)
    if user:
        return dict(user)
    # Stable fake salt, so unknown emails are not revealed here.
    fake = hmac.new(app.key, email.encode(), hashlib.sha256).digest()[:16]
    return {"salt": sec.b64(fake), "iterations": MIN_ITERATIONS}


@route("POST", "/api/auth/login", public=True)
def login(app, req):
    app.limit("login:" + req.ip, 30, 600)
    data = req.json()
    user = app.db.one("SELECT * FROM users WHERE email=?", email_of(data))
    if not user:
        raise HttpError(401, "Incorrect credentials")
    app.check_auth_key(req, user, text(data, "authKey", 128))
    app.check_mfa(req, user, data.get("code"))
    app.start_session(req, user)
    return {"ok": True}


def recovery_user(app, req, data):
    app.limit("recover:" + req.ip, 10, 3600)
    user = app.db.one("SELECT * FROM users WHERE email=?", email_of(data))
    verifier = text(data, "recoveryVerifier", 128)
    if not user:
        raise HttpError(401, "Incorrect credentials")
    app.check_lock(user)
    if not hmac.compare_digest(sec.sha256(verifier), user["recovery_hash"]):
        app.fail(req, user, "Failed account recovery attempt")
    return user


@route("POST", "/api/auth/recover/start", public=True)
def recover_start(app, req):
    user = recovery_user(app, req, req.json())
    app.event(req, user["id"], "recovery_started", "Account recovery started with the recovery key", "critical")
    return {"recoveryWrapped": user["recovery_wrapped"], "mfaRequired": bool(user["totp_enabled"])}


@route("POST", "/api/auth/recover/finish", public=True)
def recover_finish(app, req):
    data = req.json()
    user = recovery_user(app, req, data)
    iterations, salt, auth_key, wrapped = credentials(data)
    app.check_mfa(req, user, data.get("code"))
    auth_salt = os.urandom(16)
    app.db.run("UPDATE users SET iterations=?, salt=?, auth_salt=?, auth_hash=?, wrapped_key=? WHERE id=?",
               iterations, salt, auth_salt, sec.slow_hash(auth_key, auth_salt), wrapped, user["id"])
    app.db.run("DELETE FROM sessions WHERE user_id=?", user["id"])
    app.event(req, user["id"], "password_reset", "Master password reset using the recovery key", "critical")
    app.start_session(req, user)
    return {"ok": True}


@route("GET", "/api/me")
def me(app, req):
    u = req.user
    return {"id": u["id"], "email": u["email"], "iterations": u["iterations"], "salt": u["salt"],
            "wrappedKey": u["wrapped_key"], "publicKey": u["public_key"],
            "wrappedPrivateKey": u["wrapped_private_key"], "autolock": u["autolock"],
            "mfa": bool(u["totp_enabled"]), "keyVersion": u["key_version"]}


@route("POST", "/api/auth/logout")
def logout(app, req):
    app.db.run("DELETE FROM sessions WHERE id=?", req.session["id"])
    req.set_cookies.append(("dv_session", "", 0))
    return {"ok": True}


@route("POST", "/api/auth/panic")
def panic(app, req):
    app.event(req, req.user["id"], "panic_lock", "Panic lock activated", "warning")
    return logout(app, req)


@route("POST", "/api/auth/logout-all")
def logout_all(app, req):
    app.db.run("DELETE FROM sessions WHERE user_id=?", req.user["id"])
    app.event(req, req.user["id"], "logout_all", "Signed out of all devices", "warning")
    req.set_cookies.append(("dv_session", "", 0))
    return {"ok": True}


@route("POST", "/api/auth/reauth")
def reauth(app, req):
    data = req.json()
    app.check_auth_key(req, req.user, text(data, "authKey", 128), "Failed password confirmation")
    app.check_mfa(req, req.user, data.get("code"))
    app.db.run("UPDATE sessions SET reauth_at=? WHERE id=?", time.time(), req.session["id"])
    app.db.run("UPDATE users SET failures=0 WHERE id=?", req.user["id"])
    return {"ok": True}


@route("POST", "/api/auth/password", reauth=True)
def change_password(app, req):
    app.check_key_version(req, req.json())
    iterations, salt, auth_key, wrapped = credentials(req.json())
    auth_salt, uid = os.urandom(16), req.user["id"]
    app.db.run("UPDATE users SET iterations=?, salt=?, auth_salt=?, auth_hash=?, wrapped_key=? WHERE id=?",
               iterations, salt, auth_salt, sec.slow_hash(auth_key, auth_salt), wrapped, uid)
    app.db.run("DELETE FROM sessions WHERE user_id=? AND id<>?", uid, req.session["id"])
    app.event(req, uid, "password_changed", "Master password changed; other sessions ended", "warning")
    return {"ok": True}


@route("POST", "/api/auth/recovery-key", reauth=True)
def new_recovery_key(app, req):
    data = req.json()
    app.check_key_version(req, data)
    app.db.run("UPDATE users SET recovery_hash=?, recovery_wrapped=? WHERE id=?",
               sec.sha256(text(data, "recoveryVerifier", 128)), text(data, "recoveryWrapped", 512),
               req.user["id"])
    app.event(req, req.user["id"], "recovery_key_changed", "Recovery key replaced", "warning")
    return {"ok": True}


@route("DELETE", "/api/account", reauth=True)
def delete_account(app, req):
    remove_user(app, req.user["id"])
    req.set_cookies.append(("dv_session", "", 0))
    return {"ok": True}


def rotation_rows(data, name, key, expected, field, limit):
    """The client must return exactly the rows that exist, each re-encrypted."""
    rows = data.get(name)
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise HttpError(400, "Invalid field: " + name)
    found = {tuple(str(r.get(k)) for k in key): text(r, field, limit) for r in rows}
    if len(found) != len(rows) or set(found) != {tuple(str(row[k]) for k in key) for row in expected}:
        raise HttpError(409, "Your vault changed while the key was being replaced. Nothing was changed; try again.")
    return found


@route("POST", "/api/auth/rotate", reauth=True)
def rotate_vault_key(app, req):
    data, uid = req.json(), req.user["id"]
    app.check_key_version(req, data)
    wrapped = text(data, "wrappedKey", 512)
    private = text(data, "wrappedPrivateKey", 2048)
    verifier = text(data, "recoveryVerifier", 128)
    recovery = text(data, "recoveryWrapped", 512)
    # Everything is checked before the first write.
    items = rotation_rows(data, "items", ("id", "revision"), app.db.all(
        "SELECT id, revision FROM items WHERE user_id=?", uid), "data", MAX_ITEM)
    versions = rotation_rows(data, "versions", ("id", "revision"), app.db.all(
        "SELECT item_id AS id, revision FROM item_versions WHERE user_id=?", uid), "data", MAX_ITEM)
    labels = rotation_rows(data, "shares", ("id",), app.db.all(
        "SELECT id FROM shares WHERE user_id=?", uid), "label", 2048)
    app.db.run("BEGIN")
    try:
        # The new revision number also makes any stale copy of a record fail to save.
        for (item_id, revision), blob in items.items():
            app.db.run("UPDATE items SET data=?, revision=revision+1 WHERE user_id=? AND id=?", blob, uid, item_id)
        for (item_id, revision), blob in versions.items():
            app.db.run("UPDATE item_versions SET data=? WHERE user_id=? AND item_id=? AND revision=?",
                       blob, uid, item_id, int(revision))
        for (share_id,), label in labels.items():
            app.db.run("UPDATE shares SET label=? WHERE id=? AND user_id=?", label, share_id, uid)
        app.db.run("UPDATE users SET wrapped_key=?, wrapped_private_key=?, recovery_hash=?, recovery_wrapped=?, "
                   "key_version=key_version+1 WHERE id=?", wrapped, private, sec.sha256(verifier), recovery, uid)
        # Trusted contacts hold the old key, so their access has to be granted again.
        app.db.run("DELETE FROM emergency WHERE owner_id=?", uid)
        app.db.run("DELETE FROM sessions WHERE user_id=? AND id<>?", uid, req.session["id"])
        app.event(req, uid, "key_rotated", "Vault key replaced; trusted contacts and other sessions removed",
                  "warning")
        app.db.run("COMMIT")
    except BaseException:
        app.db.run("ROLLBACK")
        raise
    return {"ok": True}


# ---------- MFA ----------
@route("POST", "/api/mfa/setup", reauth=True)
def mfa_setup(app, req):
    if req.user["totp_enabled"]:
        raise HttpError(409, "Two-factor authentication is already on")
    secret, uid = os.urandom(20), req.user["id"]
    app.db.run("UPDATE users SET totp_secret=? WHERE id=?",
               sec.seal(app.key, secret, b"totp|" + uid.encode()), uid)
    encoded = base64.b32encode(secret).decode()
    return {"secret": encoded, "uri": "otpauth://totp/DocVault:%s?secret=%s&issuer=DocVault"
            % (req.user["email"], encoded)}


@route("POST", "/api/mfa/enable", reauth=True)
def mfa_enable(app, req):
    uid = req.user["id"]
    if not req.user["totp_secret"] or req.user["totp_enabled"]:
        raise HttpError(409, "Start setup first")
    step = sec.totp_match(app.totp_secret(req.user), str(req.json().get("code", "")).strip(), 0)
    if not step:
        raise HttpError(400, "That code did not match. Check your device clock and try again.")
    codes = [os.urandom(8).hex() for _ in range(10)]
    app.db.run("UPDATE users SET totp_enabled=1, totp_step=? WHERE id=?", step, uid)
    app.db.run("DELETE FROM mfa_recovery WHERE user_id=?", uid)
    for code in codes:
        app.db.run("INSERT INTO mfa_recovery VALUES(?,?)", uid, sec.sha256(code))
    app.event(req, uid, "mfa_enabled", "Two-factor authentication turned on", "warning")
    return {"recoveryCodes": codes}


@route("POST", "/api/mfa/disable", reauth=True)
def mfa_disable(app, req):
    uid = req.user["id"]
    app.db.run("UPDATE users SET totp_enabled=0, totp_secret=NULL, totp_step=0 WHERE id=?", uid)
    app.db.run("DELETE FROM mfa_recovery WHERE user_id=?", uid)
    app.event(req, uid, "mfa_disabled", "Two-factor authentication turned off", "critical")
    return {"ok": True}


# ---------- encrypted items ----------
@route("GET", "/api/items")
def list_items(app, req):
    return {"items": [dict(r) for r in app.db.all(
        "SELECT id,data,revision,created,updated FROM items WHERE user_id=?", req.user["id"])]}


@route("PUT", "/api/items/" + ID)
def save_item(app, req, item_id):
    data = req.json()
    app.check_key_version(req, data)
    blob, uid, now = text(data, "data", MAX_ITEM), req.user["id"], time.time()
    revision = number(data, "revision", 0, 10 ** 9)
    old = app.db.one("SELECT * FROM items WHERE user_id=? AND id=?", uid, item_id)
    if (old["revision"] if old else 0) != revision:
        raise HttpError(409, "This record changed elsewhere. Reload and try again.")
    if old:
        app.db.run("INSERT INTO item_versions VALUES(?,?,?,?,?)", uid, item_id, old["revision"],
                   old["data"], old["updated"])
        app.db.run("DELETE FROM item_versions WHERE user_id=? AND item_id=? AND revision<=?",
                   uid, item_id, revision - 20)
        app.db.run("UPDATE items SET data=?, revision=?, updated=? WHERE user_id=? AND id=?",
                   blob, revision + 1, now, uid, item_id)
    else:
        if app.db.one("SELECT COUNT(*) n FROM items WHERE user_id=?", uid)["n"] >= 5000:
            raise HttpError(413, "Vault item limit reached")
        app.db.run("INSERT INTO items VALUES(?,?,?,?,?,?)", uid, item_id, blob, 1, now, now)
    return {"revision": revision + 1, "updated": now}


@route("DELETE", "/api/items/" + ID)
def delete_item(app, req, item_id):
    if not app.db.run("DELETE FROM items WHERE user_id=? AND id=?", req.user["id"], item_id):
        raise HttpError(404, "Not found")
    return {"ok": True}


@route("GET", "/api/items/" + ID + "/versions")
def versions(app, req, item_id):
    return {"versions": [dict(r) for r in app.db.all(
        "SELECT revision,data,created FROM item_versions WHERE user_id=? AND item_id=? ORDER BY revision DESC",
        req.user["id"], item_id)]}


# ---------- encrypted files ----------
@route("PUT", "/api/files/" + ID)
def upload(app, req, file_id):
    uid, size = req.user["id"], len(req.raw)
    if not 28 <= size <= MAX_FILE:
        raise HttpError(413, "File must be 15 MB or smaller")
    used = app.db.one("SELECT COALESCE(SUM(size),0) n FROM files WHERE user_id=?", uid)["n"]
    if used + size > QUOTA:
        raise HttpError(413, "Storage quota reached")
    if app.db.one("SELECT 1 FROM files WHERE id=?", file_id):
        raise HttpError(409, "File id already in use")
    fd = os.open(app.file_path(file_id), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(req.raw)
    app.db.run("INSERT INTO files VALUES(?,?,?,?)", file_id, uid, size, time.time())
    return {"ok": True}


@route("GET", "/api/files/" + ID)
def download(app, req, file_id):
    return app.read_file(req.user["id"], file_id)


@route("DELETE", "/api/files/" + ID)
def delete_file(app, req, file_id):
    if not app.db.run("DELETE FROM files WHERE id=? AND user_id=?", file_id, req.user["id"]):
        raise HttpError(404, "File not found")
    os.remove(app.file_path(file_id))
    return {"ok": True}


# ---------- security centre ----------
@route("GET", "/api/security")
def security_overview(app, req):
    uid, now = req.user["id"], time.time()
    devices = [dict(r) for r in app.db.all(
        "SELECT d.id,d.name,d.browser,d.os,d.ip,d.first_seen,d.last_seen,"
        "(SELECT COUNT(*) FROM sessions s WHERE s.device_id=d.id AND s.last_seen>? AND s.created>?) sessions "
        "FROM devices d WHERE d.user_id=? ORDER BY d.last_seen DESC",
        now - IDLE_TIMEOUT, now - SESSION_LIFETIME, uid)]
    for device in devices:
        device["current"] = device["id"] == req.session["device_id"]
    used = app.db.one("SELECT COALESCE(SUM(size),0) n FROM files WHERE user_id=?", uid)["n"]
    return {
        "devices": devices,
        "events": [dict(r) for r in app.db.all(
            "SELECT id,type,severity,detail,ip,created,seen FROM events WHERE user_id=? "
            "ORDER BY id DESC LIMIT 100", uid)],
        "mfa": bool(req.user["totp_enabled"]),
        "mfaCodesLeft": app.db.one("SELECT COUNT(*) n FROM mfa_recovery WHERE user_id=?", uid)["n"],
        "lastBackup": req.user["last_backup"], "lastVerify": req.user["last_verify"],
        "storageUsed": used, "storageQuota": QUOTA,
        "trustedContacts": app.db.one("SELECT COUNT(*) n FROM emergency WHERE owner_id=?", uid)["n"],
    }


@route("POST", "/api/events/seen")
def mark_seen(app, req):
    app.db.run("UPDATE events SET seen=1 WHERE user_id=?", req.user["id"])
    return {"ok": True}


@route("PATCH", "/api/devices/" + ID)
def rename_device(app, req, device_id):
    name = text(req.json(), "name", 60)
    if not app.db.run("UPDATE devices SET name=? WHERE id=? AND user_id=?", name, device_id, req.user["id"]):
        raise HttpError(404, "Not found")
    return {"ok": True}


@route("DELETE", "/api/devices/" + ID)
def remove_device(app, req, device_id):
    if not app.db.run("DELETE FROM devices WHERE id=? AND user_id=?", device_id, req.user["id"]):
        raise HttpError(404, "Not found")
    app.event(req, req.user["id"], "device_removed", "A device was removed and its sessions ended", "warning")
    return {"ok": True}


@route("PATCH", "/api/settings")
def settings(app, req):
    minutes = number(req.json(), "autolock", 1, 30)
    app.db.run("UPDATE users SET autolock=? WHERE id=?", minutes, req.user["id"])
    return {"ok": True}


@route("POST", "/api/backup/report")
def backup_report(app, req):
    kind = req.json().get("kind")
    if kind not in ("created", "verified", "restored"):
        raise HttpError(400, "Invalid field: kind")
    column = {"created": "last_backup", "verified": "last_verify"}.get(kind)
    if column:
        app.db.run("UPDATE users SET %s=? WHERE id=?" % column, time.time(), req.user["id"])
    app.event(req, req.user["id"], "backup_" + kind, "Encrypted backup " + kind)
    return {"ok": True}


# ---------- sharing ----------
@route("GET", "/api/shares")
def list_shares(app, req):
    purge_shares(app)
    rows = [dict(r) for r in app.db.all(
        "SELECT id,label,expires,max_views,views,revoked,created FROM shares WHERE user_id=? "
        "ORDER BY created DESC", req.user["id"])]
    for row in rows:
        row["log"] = [dict(r) for r in app.db.all(
            "SELECT created,ip,ok FROM share_log WHERE share_id=? ORDER BY created DESC LIMIT 20", row["id"])]
    return {"shares": rows}


@route("POST", "/api/shares")
def create_share(app, req):
    data = req.json()
    app.check_key_version(req, data)
    share_id = text(data, "id", 36)
    if not re.match("^" + ID + "$", share_id) or app.db.one("SELECT 1 FROM shares WHERE id=?", share_id):
        raise HttpError(400, "Invalid field: id")
    hours = number(data, "hours", 1, 24 * 30)
    app.db.run("INSERT INTO shares(id,user_id,data,verifier_hash,salt,label,expires,max_views,created) "
               "VALUES(?,?,?,?,?,?,?,?,?)", share_id, req.user["id"], text(data, "data", 22 * 1024 * 1024),
               sec.sha256(text(data, "verifier", 128)), text(data, "salt", 64, optional=True),
               text(data, "label", 2048), time.time() + hours * 3600, number(data, "maxViews", 1, 100),
               time.time())
    app.event(req, req.user["id"], "share_created", "A share link was created")
    return {"ok": True}


@route("DELETE", "/api/shares/" + ID)
def revoke_share(app, req, share_id):
    if not app.db.run("UPDATE shares SET revoked=1, data='' WHERE id=? AND user_id=?", share_id, req.user["id"]):
        raise HttpError(404, "Not found")
    app.event(req, req.user["id"], "share_revoked", "A share link was revoked")
    return {"ok": True}


def purge_shares(app):
    """Ciphertext of links that can never be opened again is not kept."""
    app.db.run("UPDATE shares SET data='' WHERE data<>'' AND expires<?", time.time())


def live_share(app, share_id):
    purge_shares(app)
    row = app.db.one("SELECT * FROM shares WHERE id=?", share_id)
    if not row or row["revoked"] or row["expires"] < time.time() or row["views"] >= row["max_views"]:
        raise HttpError(404, "This link is unavailable. It may have expired, been used up or been revoked.")
    return row


@route("GET", "/api/public/share/" + ID, public=True)
def share_meta(app, req, share_id):
    app.limit("share:" + req.ip, 60, 600)
    return {"salt": live_share(app, share_id)["salt"]}


@route("POST", "/api/public/share/" + ID, public=True)
def share_open(app, req, share_id):
    app.limit("share:" + req.ip, 60, 600)
    app.limit("share-id:" + share_id, 20, 600)
    row = live_share(app, share_id)
    ok = hmac.compare_digest(sec.sha256(text(req.json(), "verifier", 128)), row["verifier_hash"])
    app.db.run("INSERT INTO share_log VALUES(?,?,?,?)", share_id, time.time(), req.ip, int(ok))
    if not ok:
        raise HttpError(401, "Incorrect link or passphrase")
    app.db.run("UPDATE shares SET views=views+1 WHERE id=?", share_id)
    app.event(req, row["user_id"], "share_opened", "A share link was opened")
    if row["views"] + 1 >= row["max_views"]:
        app.db.run("UPDATE shares SET data='' WHERE id=?", share_id)
    return {"data": row["data"]}


# ---------- emergency access ----------
@route("POST", "/api/users/key")
def public_key(app, req):
    app.limit("pubkey:" + req.user["id"], 20, 3600)
    row = app.db.one("SELECT public_key FROM users WHERE email=? AND id<>?",
                     email_of(req.json()), req.user["id"])
    if not row:
        raise HttpError(404, "No other DocVault account uses that email")
    return {"publicKey": row["public_key"]}


def emergency_state(row):
    if row["status"] != "requested":
        return {"status": row["status"], "releaseAt": None, "expiresAt": None}
    release = row["requested_at"] + row["wait_days"] * 86400
    now = time.time()
    status = "waiting" if now < release else "released" if now < release + RELEASE_WINDOW else "expired"
    return {"status": status, "releaseAt": release, "expiresAt": release + RELEASE_WINDOW}


@route("GET", "/api/emergency")
def emergency_list(app, req):
    def rows(mine, other):
        found = app.db.all("SELECT e.*, u.email FROM emergency e JOIN users u ON u.id=e.%s "
                           "WHERE e.%s=?" % (other, mine), req.user["id"])
        return [dict(emergency_state(r), id=r["id"], email=r["email"], waitDays=r["wait_days"]) for r in found]
    return {"granted": rows("owner_id", "contact_id"), "incoming": rows("contact_id", "owner_id")}


@route("POST", "/api/emergency", reauth=True)
def emergency_grant(app, req):
    data = req.json()
    app.check_key_version(req, data)
    contact = app.db.one("SELECT id FROM users WHERE email=? AND id<>?", email_of(data), req.user["id"])
    if not contact:
        raise HttpError(404, "No other DocVault account uses that email")
    app.db.run("DELETE FROM emergency WHERE owner_id=? AND contact_id=?", req.user["id"], contact["id"])
    app.db.run("INSERT INTO emergency VALUES(?,?,?,?,?,?,?,?)", str(uuid.uuid4()), req.user["id"], contact["id"],
               number(data, "waitDays", 1, 90), text(data, "payload", 2048), "granted", None, time.time())
    app.event(req, req.user["id"], "emergency_contact_added", "A trusted emergency contact was set up", "warning")
    return {"ok": True}


@route("DELETE", "/api/emergency/" + ID, reauth=True)
def emergency_remove(app, req, grant_id):
    if not app.db.run("DELETE FROM emergency WHERE id=? AND owner_id=?", grant_id, req.user["id"]):
        raise HttpError(404, "Not found")
    app.event(req, req.user["id"], "emergency_contact_removed", "A trusted contact was removed", "warning")
    return {"ok": True}


def grant_for(app, grant_id, column, user_id):
    row = app.db.one("SELECT * FROM emergency WHERE id=? AND %s=?" % column, grant_id, user_id)
    if not row:
        raise HttpError(404, "Not found")
    return row


@route("POST", "/api/emergency/" + ID + "/request")
def emergency_request(app, req, grant_id):
    row = grant_for(app, grant_id, "contact_id", req.user["id"])
    if emergency_state(row)["status"] in ("waiting", "released"):
        raise HttpError(409, "A request is already active")
    app.db.run("UPDATE emergency SET status='requested', requested_at=? WHERE id=?", time.time(), grant_id)
    app.event(req, row["owner_id"], "emergency_requested",
              "A trusted contact requested emergency access. Veto it if you did not expect this.", "critical")
    return {"ok": True}


@route("POST", "/api/emergency/" + ID + "/veto")
def emergency_veto(app, req, grant_id):
    grant_for(app, grant_id, "owner_id", req.user["id"])
    app.db.run("UPDATE emergency SET status='vetoed', requested_at=NULL WHERE id=?", grant_id)
    app.event(req, req.user["id"], "emergency_vetoed", "Emergency access request vetoed", "warning")
    return {"ok": True}


def released(app, req, grant_id):
    row = grant_for(app, grant_id, "contact_id", req.user["id"])
    if emergency_state(row)["status"] != "released":
        raise HttpError(403, "Access has not been released")
    return row


@route("GET", "/api/emergency/" + ID + "/access")
def emergency_read(app, req, grant_id):
    row = released(app, req, grant_id)
    app.event(req, row["owner_id"], "emergency_accessed", "A trusted contact opened your vault", "critical")
    return {"payload": row["payload"], "ownerId": row["owner_id"], "items": [dict(r) for r in app.db.all(
        "SELECT id,data FROM items WHERE user_id=?", row["owner_id"])]}


@route("GET", "/api/emergency/" + ID + "/files/" + ID)
def emergency_file(app, req, grant_id, file_id):
    return app.read_file(released(app, req, grant_id)["owner_id"], file_id)



from dv import google  # noqa: E402  (registers its routes; imports from this module)
