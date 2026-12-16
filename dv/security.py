"""Server-side security primitives. No custom algorithms: PBKDF2, HMAC and
RFC 6238 TOTP from the standard library, AES-GCM from Apple's CommonCrypto."""
import base64
import ctypes
import hashlib
import hmac
import os
import struct
import time

_cc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
_sz, _vp = ctypes.c_size_t, ctypes.c_char_p
for _name in ("CCCryptorGCMOneshotEncrypt", "CCCryptorGCMOneshotDecrypt"):
    _fn = getattr(_cc, _name)
    _fn.restype = ctypes.c_int32
    _fn.argtypes = [ctypes.c_uint32, _vp, _sz, _vp, _sz, _vp, _sz, _vp, _sz,
                    ctypes.c_void_p, ctypes.c_void_p if _name.endswith("Encrypt") else _vp, _sz]

SERVER_HASH_ITERATIONS = 200_000


def seal(key, plaintext, aad):
    """AES-256-GCM with a fresh random nonce. Returns nonce || ciphertext || tag."""
    iv = os.urandom(12)
    out, tag = ctypes.create_string_buffer(len(plaintext) or 1), ctypes.create_string_buffer(16)
    if _cc.CCCryptorGCMOneshotEncrypt(0, key, len(key), iv, 12, aad, len(aad),
                                      plaintext, len(plaintext), out, tag, 16):
        raise RuntimeError("encryption failed")
    return iv + out.raw[:len(plaintext)] + tag.raw


def unseal(key, sealed, aad):
    iv, body, tag = sealed[:12], sealed[12:-16], sealed[-16:]
    out = ctypes.create_string_buffer(len(body) or 1)
    if _cc.CCCryptorGCMOneshotDecrypt(0, key, len(key), iv, 12, aad, len(aad),
                                      body, len(body), out, tag, 16):
        raise ValueError("authentication failed")
    return out.raw[:len(body)]


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text):
    return base64.b64decode(text, validate=True)


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def slow_hash(secret, salt):
    return hashlib.pbkdf2_hmac("sha256", secret.encode(), salt, SERVER_HASH_ITERATIONS)


def new_token():
    return base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")


def totp_at(secret, step):
    digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (code % 1_000_000)


def totp_match(secret, code, last_step, now=None):
    """Return the accepted time step (+-1 window), or None. Steps are single use."""
    current = int((now or time.time()) // 30)
    for step in (current - 1, current, current + 1):
        if step > last_step and hmac.compare_digest(totp_at(secret, step), str(code)):
            return step
    return None


def load_server_key(data_dir):
    path = os.path.join(data_dir, "server.key")
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(os.urandom(32))
    with open(path, "rb") as handle:
        return handle.read()
