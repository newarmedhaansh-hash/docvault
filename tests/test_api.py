import base64
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from dv import security as sec  # noqa: E402
from server import make_server  # noqa: E402


class Client:
    def __init__(self, port):
        self.port, self.cookies = port, {}

    def call(self, method, path, body=None, raw=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        send = {"X-DocVault": "1", "Cookie": "; ".join("%s=%s" % kv for kv in self.cookies.items())}
        send.update(headers or {})
        conn.request(method, path, raw if raw is not None else json.dumps(body) if body is not None else None, send)
        res = conn.getresponse()
        data = res.read()
        for key, value in res.getheaders():
            if key == "Set-Cookie":
                name, val = value.split(";")[0].split("=", 1)
                self.cookies[name] = val
        conn.close()
        if res.getheader("Content-Type") == "application/json":
            data = json.loads(data)
        return res.status, data


def account(email, auth="auth-key-value"):
    # The server treats these as opaque strings; real values come from the browser.
    return {"email": email, "iterations": 600000, "salt": "c2FsdHNhbHRzYWx0c2FsdA==", "authKey": auth,
            "wrappedKey": "wrapped", "recoveryVerifier": "recovery-verifier", "recoveryWrapped": "rw",
            "publicKey": "pk", "wrappedPrivateKey": "wpk"}


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.server = make_server(0, self.dir.name, quiet=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.dir.cleanup()

    def user(self, email):
        client = Client(self.port)
        self.assertEqual(client.call("POST", "/api/auth/register", account(email))[0], 200)
        return client

    def db(self, sql, *args):
        return self.server.app.db.all(sql, *args)

    def test_vault_key_rotation_is_all_or_nothing(self):
        owner, contact = self.user("o@example.test"), self.user("c@example.test")
        item = str(uuid.uuid4())
        owner.call("PUT", "/api/items/" + item, {"data": "one", "revision": 0})
        owner.call("PUT", "/api/items/" + item, {"data": "two", "revision": 1})
        owner.call("POST", "/api/emergency", {"email": "c@example.test", "waitDays": 1, "payload": "p"})
        body = {"keyVersion": 1, "wrappedKey": "new-wrapped", "wrappedPrivateKey": "new-private",
                "recoveryVerifier": "new-verifier", "recoveryWrapped": "new-rw", "shares": [],
                "items": [{"id": item, "revision": 2, "data": "TWO"}], "versions": []}
        # A missing old version must leave everything untouched.
        self.assertEqual(owner.call("POST", "/api/auth/rotate", body)[0], 409)
        self.assertEqual(owner.call("GET", "/api/items")[1]["items"][0]["data"], "two")
        self.assertEqual(owner.call("GET", "/api/me")[1]["keyVersion"], 1)
        body["versions"] = [{"id": item, "revision": 1, "data": "ONE"}]
        self.assertEqual(owner.call("POST", "/api/auth/rotate", body)[0], 200)
        row = owner.call("GET", "/api/items")[1]["items"][0]
        self.assertEqual((row["data"], row["revision"]), ("TWO", 3))
        self.assertEqual(owner.call("GET", "/api/items/%s/versions" % item)[1]["versions"][0]["data"], "ONE")
        me = owner.call("GET", "/api/me")[1]
        self.assertEqual((me["wrappedKey"], me["keyVersion"]), ("new-wrapped", 2))
        self.assertEqual(contact.call("GET", "/api/emergency")[1]["incoming"], [])
        # A tab still holding the old key cannot write.
        status, reply = owner.call("PUT", "/api/items/" + str(uuid.uuid4()), {"data": "x", "revision": 0})
        self.assertEqual((status, reply["keyChanged"]), (409, True))
        self.assertEqual(owner.call("PUT", "/api/items/" + str(uuid.uuid4()),
                                    {"data": "x", "revision": 0, "keyVersion": 2})[0], 200)

    def test_google_sign_in_only_confirms_the_email(self):
        with open(os.path.join(self.dir.name, "google.json"), "w") as handle:
            json.dump({"web": {"client_id": "cid", "client_secret": "secret"}}, handle)
        self.user("g@example.test")
        claims = {}

        def fake_google(form):
            body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
            return {"id_token": "header.%s.signature" % body}

        self.server.app.google_exchange = fake_google

        def attempt(**overrides):
            visitor = Client(self.port)
            self.assertEqual(visitor.call("GET", "/api/auth/google/start")[0], 302)
            state = visitor.cookies["dv_oauth"]
            nonce = self.server.app.google_pending[sec.sha256(state)][0]
            claims.clear()
            claims.update({"iss": "https://accounts.google.com", "aud": "cid", "exp": time.time() + 60,
                           "nonce": nonce, "email_verified": True, "email": "G@example.test"}, **overrides)
            sent = overrides.get("state", state)
            self.assertEqual(visitor.call("GET", "/api/auth/google/callback?code=c&state=" + sent)[0], 302)
            return visitor

        for bad in ({"aud": "someone-else"}, {"nonce": "x"}, {"exp": 1}, {"email_verified": False},
                    {"iss": "https://evil.example"}, {"state": "forged"}):
            self.assertEqual(attempt(**bad).call("GET", "/api/auth/google/identity")[0], 401, bad)
        good = attempt()
        self.assertEqual(good.call("GET", "/api/auth/google/identity"),
                         (200, {"email": "g@example.test", "exists": True}))
        # Google alone opens nothing.
        self.assertNotIn("dv_session", good.cookies)
        self.assertEqual(good.call("GET", "/api/items")[0], 401)

    def test_encryption_matches_the_aes_gcm_standard(self):
        # NIST AES-256-GCM test case 14, so every system library must agree.
        known = bytes(12) + bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18" "d0d1c8a799996bf0265b98b5d48ab919")
        self.assertEqual(sec.unseal(bytes(32), known, b""), bytes(16))
        for plain, aad in ((b"", b""), (b"x" * 1000, b"context")):
            sealed = sec.seal(bytes(32), plain, aad)
            self.assertEqual(sec.unseal(bytes(32), sealed, aad), plain)
            with self.assertRaises(ValueError):
                sec.unseal(bytes(32), sealed, aad + b"!")

    def test_sealing_and_totp_vectors(self):
        key = os.urandom(32)
        sealed = sec.seal(key, b"secret", b"a")
        self.assertEqual(sec.unseal(key, sealed, b"a"), b"secret")
        self.assertRaises(ValueError, sec.unseal, key, sealed, b"b")
        self.assertRaises(ValueError, sec.unseal, key, sealed[:-1] + bytes([sealed[-1] ^ 1]), b"a")
        self.assertEqual(sec.totp_at(b"12345678901234567890", 1), "287082")  # RFC 6238

    def test_users_cannot_reach_each_others_records_or_files(self):
        alice, bob = self.user("alice@example.test"), self.user("bob@example.test")
        item, blob = str(uuid.uuid4()), str(uuid.uuid4())
        self.assertEqual(alice.call("PUT", "/api/items/" + item, {"data": "AAAA", "revision": 0})[0], 200)
        self.assertEqual(alice.call("PUT", "/api/files/" + blob, raw=b"x" * 64)[0], 200)
        self.assertEqual(bob.call("GET", "/api/items")[1]["items"], [])
        self.assertEqual(bob.call("GET", "/api/items/%s/versions" % item)[1]["versions"], [])
        self.assertEqual(bob.call("DELETE", "/api/items/" + item)[0], 404)
        self.assertEqual(bob.call("GET", "/api/files/" + blob)[0], 404)
        self.assertEqual(bob.call("DELETE", "/api/files/" + blob)[0], 404)
        self.assertEqual(alice.call("GET", "/api/files/" + blob), (200, b"x" * 64))

    def test_revisions_and_history(self):
        a = self.user("a@example.test")
        path = "/api/items/" + str(uuid.uuid4())
        a.call("PUT", path, {"data": "one", "revision": 0})
        self.assertEqual(a.call("PUT", path, {"data": "two", "revision": 0})[0], 409)
        a.call("PUT", path, {"data": "two", "revision": 1})
        self.assertEqual(a.call("GET", path + "/versions")[1]["versions"][0]["data"], "one")
        a.call("DELETE", path)
        self.assertEqual(self.db("SELECT * FROM item_versions"), [])

    def test_request_protections(self):
        a = self.user("a@example.test")
        self.assertEqual(Client(self.port).call("GET", "/api/items")[0], 401)
        self.assertEqual(a.call("POST", "/api/auth/logout", headers={"X-DocVault": ""})[0], 403)
        self.assertEqual(a.call("POST", "/api/auth/logout", headers={"Origin": "http://evil.test"})[0], 403)
        self.assertEqual(a.call("GET", "/api/items", headers={"Host": "evil.test"})[0], 421)
        self.assertEqual(a.call("GET", "/../server.py")[0], 404)
        self.assertEqual(a.call("GET", "/js/../../data/server.key")[0], 404)
        weak = dict(account("w@example.test"), iterations=1000)
        self.assertEqual(Client(self.port).call("POST", "/api/auth/register", weak)[0], 400)

    def test_lockout_and_unknown_accounts(self):
        self.user("a@example.test")
        client = Client(self.port)
        bad = {"email": "a@example.test", "authKey": "wrong"}
        self.assertEqual([client.call("POST", "/api/auth/login", bad)[0] for _ in range(5)], [401] * 5)
        good = {"email": "a@example.test", "authKey": "auth-key-value"}
        self.assertEqual(client.call("POST", "/api/auth/login", good)[0], 429)
        first = client.call("POST", "/api/auth/prelogin", {"email": "nobody@example.test"})
        self.assertEqual(first, client.call("POST", "/api/auth/prelogin", {"email": "nobody@example.test"}))
        self.assertEqual(first[0], 200)

    def test_mfa_is_required_and_codes_are_single_use(self):
        a = self.user("a@example.test")
        secret = base64.b32decode(a.call("POST", "/api/mfa/setup")[1]["secret"])
        self.assertNotIn(secret, bytes(self.db("SELECT totp_secret FROM users")[0][0]))
        step = int(time.time() // 30)
        codes = a.call("POST", "/api/mfa/enable", {"code": sec.totp_at(secret, step)})[1]["recoveryCodes"]
        login = {"email": "a@example.test", "authKey": "auth-key-value"}
        self.assertTrue(Client(self.port).call("POST", "/api/auth/login", login)[1]["mfaRequired"])
        replay = dict(login, code=sec.totp_at(secret, step))
        self.assertEqual(Client(self.port).call("POST", "/api/auth/login", replay)[0], 401)
        backup = dict(login, code=codes[0])
        self.assertEqual(Client(self.port).call("POST", "/api/auth/login", backup)[0], 200)
        self.assertEqual(Client(self.port).call("POST", "/api/auth/login", backup)[0], 401)

    def test_critical_actions_need_recent_reauthentication(self):
        a = self.user("a@example.test")
        self.server.app.db.run("UPDATE sessions SET reauth_at=0")
        self.assertTrue(a.call("DELETE", "/api/account")[1]["reauthRequired"])
        self.assertEqual(a.call("POST", "/api/auth/reauth", {"authKey": "nope"})[0], 401)
        self.assertEqual(a.call("POST", "/api/auth/reauth", {"authKey": "auth-key-value"})[0], 200)
        self.assertEqual(a.call("DELETE", "/api/account")[0], 200)
        self.assertEqual(self.db("SELECT * FROM users"), [])

    def test_recovery_ends_other_sessions(self):
        a = self.user("a@example.test")
        body = dict(account("a@example.test", "new-key"), recoveryVerifier="wrong")
        self.assertEqual(Client(self.port).call("POST", "/api/auth/recover/finish", body)[0], 401)
        body["recoveryVerifier"] = "recovery-verifier"
        self.assertEqual(Client(self.port).call("POST", "/api/auth/recover/finish", body)[0], 200)
        self.assertEqual(a.call("GET", "/api/me")[0], 401)

    def test_panic_and_device_removal_end_sessions(self):
        a = self.user("a@example.test")
        b = Client(self.port)
        b.call("POST", "/api/auth/login", {"email": "a@example.test", "authKey": "auth-key-value"})
        other = [d for d in b.call("GET", "/api/security")[1]["devices"] if not d["current"]][0]
        b.call("DELETE", "/api/devices/" + other["id"])
        self.assertEqual(a.call("GET", "/api/me")[0], 401)
        cookie = dict(b.cookies)
        b.call("POST", "/api/auth/panic")
        b.cookies = cookie
        self.assertEqual(b.call("GET", "/api/me")[0], 401)

    def test_alerts_only_for_additional_browsers(self):
        a = self.user("a@example.test")
        alerts = lambda: [e for e in a.call("GET", "/api/security")[1]["events"] if e["type"] == "new_device"]
        self.assertEqual(alerts(), [])
        Client(self.port).call("POST", "/api/auth/login", {"email": "a@example.test", "authKey": "auth-key-value"})
        self.assertEqual(len(alerts()), 1)

    def test_expired_share_data_is_deleted(self):
        a = self.user("a@example.test")
        self.share(a)
        self.server.app.db.run("UPDATE shares SET expires=0")
        a.call("GET", "/api/shares")
        self.assertEqual(self.db("SELECT data FROM shares")[0][0], "")

    def test_bad_length_header_is_rejected(self):
        a = self.user("a@example.test")
        self.assertEqual(a.call("POST", "/api/events/seen", headers={"Content-Length": "abc"})[0], 400)

    def share(self, owner, **extra):
        share_id = str(uuid.uuid4())
        body = dict({"id": share_id, "data": "cipher", "verifier": "v", "salt": "", "label": "l",
                     "hours": 1, "maxViews": 1}, **extra)
        self.assertEqual(owner.call("POST", "/api/shares", body)[0], 200)
        return "/api/public/share/" + share_id

    def test_share_links(self):
        a, anyone = self.user("a@example.test"), Client(self.port)
        once = self.share(a)
        self.assertEqual(anyone.call("POST", once, {"verifier": "bad"})[0], 401)  # does not consume
        self.assertEqual(anyone.call("POST", once, {"verifier": "v"})[1]["data"], "cipher")
        self.assertEqual(anyone.call("POST", once, {"verifier": "v"})[0], 404)
        revoked = self.share(a)
        a.call("DELETE", "/api/shares/" + revoked.split("/")[-1])
        self.assertEqual(anyone.call("POST", revoked, {"verifier": "v"})[0], 404)
        expired = self.share(a)
        self.server.app.db.run("UPDATE shares SET expires=0")
        self.assertEqual(anyone.call("GET", expired)[0], 404)

    def test_emergency_access(self):
        owner, friend = self.user("o@example.test"), self.user("f@example.test")
        stranger = self.user("s@example.test")
        blob = str(uuid.uuid4())
        owner.call("PUT", "/api/files/" + blob, raw=b"y" * 40)
        grant = {"email": "f@example.test", "waitDays": 3, "payload": "wrapped-key"}
        self.assertEqual(owner.call("POST", "/api/emergency", grant)[0], 200)
        base = "/api/emergency/" + friend.call("GET", "/api/emergency")[1]["incoming"][0]["id"]
        self.assertEqual(friend.call("GET", base + "/access")[0], 403)
        self.assertEqual(stranger.call("POST", base + "/request")[0], 404)
        friend.call("POST", base + "/request")
        self.assertEqual(friend.call("GET", base + "/access")[0], 403)  # still waiting
        self.assertEqual(friend.call("POST", base + "/veto")[0], 404)  # only the owner may veto
        owner.call("POST", base + "/veto")
        friend.call("POST", base + "/request")
        self.server.app.db.run("UPDATE emergency SET requested_at=?", time.time() - 4 * 86400)
        self.assertEqual(friend.call("GET", base + "/access")[1]["payload"], "wrapped-key")
        self.assertEqual(friend.call("GET", base + "/files/" + blob), (200, b"y" * 40))
        self.assertEqual(stranger.call("GET", base + "/files/" + blob)[0], 404)
        self.server.app.db.run("UPDATE emergency SET requested_at=?", time.time() - 20 * 86400)
        self.assertEqual(friend.call("GET", base + "/access")[0], 403)  # window expired


if __name__ == "__main__":
    unittest.main()
