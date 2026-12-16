"""Server-side security primitives. No custom algorithms: PBKDF2, HMAC and
RFC 6238 TOTP from the standard library, AES-GCM from the operating system's
library (CommonCrypto on macOS, OpenSSL on Linux)."""
import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import os
import struct
import sys
import time

SERVER_HASH_ITERATIONS = 200_000


def _common_crypto():
    """AES-256-GCM from the library built into macOS."""
    cc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    sz, buf = ctypes.c_size_t, ctypes.c_char_p
    for name in ("CCCryptorGCMOneshotEncrypt", "CCCryptorGCMOneshotDecrypt"):
        fn = getattr(cc, name)
        fn.restype = ctypes.c_int32
        fn.argtypes = [ctypes.c_uint32, buf, sz, buf, sz, buf, sz, buf, sz,
                       ctypes.c_void_p, ctypes.c_void_p if name.endswith("Encrypt") else buf, sz]

    def encrypt(key, iv, plaintext, aad):
        out, tag = ctypes.create_string_buffer(len(plaintext) or 1), ctypes.create_string_buffer(16)
        if cc.CCCryptorGCMOneshotEncrypt(0, key, len(key), iv, len(iv), aad, len(aad),
                                         plaintext, len(plaintext), out, tag, 16):
            raise RuntimeError("encryption failed")
        return out.raw[:len(plaintext)], tag.raw

    def decrypt(key, iv, body, tag, aad):
        out = ctypes.create_string_buffer(len(body) or 1)
        if cc.CCCryptorGCMOneshotDecrypt(0, key, len(key), iv, len(iv), aad, len(aad),
                                         body, len(body), out, tag, 16):
            raise ValueError("authentication failed")
        return out.raw[:len(body)]

    return encrypt, decrypt


def _openssl():
    """AES-256-GCM from the system's OpenSSL 3 or 1.1 (Linux)."""
    name = ctypes.util.find_library("crypto")
    if not name:
        raise RuntimeError("DocVault needs OpenSSL (libcrypto) on this system")
    lib = ctypes.CDLL(name)
    ptr, num, buf = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
    size = ctypes.POINTER(ctypes.c_int)
    lib.EVP_CIPHER_CTX_new.restype = ptr
    lib.EVP_CIPHER_CTX_free.argtypes = [ptr]
    lib.EVP_aes_256_gcm.restype = ptr
    lib.EVP_CipherInit_ex.argtypes = [ptr, ptr, ptr, buf, buf, num]
    lib.EVP_CipherUpdate.argtypes = [ptr, ptr, size, buf, num]
    lib.EVP_CipherFinal_ex.argtypes = [ptr, ptr, size]
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [ptr, num, num, ptr]
    get_tag, set_tag = 0x10, 0x11

    def run(key, iv, data, aad, tag):
        encrypting = tag is None
        if len(key) != 32 or len(iv) != 12 or (not encrypting and len(tag) != 16):
            raise ValueError("bad key, nonce or tag length")
        ctx = lib.EVP_CIPHER_CTX_new()
        if not ctx:
            raise MemoryError("no cipher context")
        try:
            out, done = ctypes.create_string_buffer(len(data) + 16), ctypes.c_int(0)
            ok = lib.EVP_CipherInit_ex(ctx, lib.EVP_aes_256_gcm(), None, key, iv, int(encrypting))
            if ok == 1 and aad:
                ok = lib.EVP_CipherUpdate(ctx, None, ctypes.byref(done), aad, len(aad))
            if ok == 1 and data:
                ok = lib.EVP_CipherUpdate(ctx, out, ctypes.byref(done), data, len(data))
            if ok != 1:
                raise RuntimeError("cipher failed")
            body = out.raw[:len(data)]
            if not encrypting:
                expected = ctypes.create_string_buffer(tag, 16)
                if lib.EVP_CIPHER_CTX_ctrl(ctx, set_tag, 16, expected) != 1:
                    raise RuntimeError("cipher failed")
            final = ctypes.create_string_buffer(16)
            if lib.EVP_CipherFinal_ex(ctx, final, ctypes.byref(done)) != 1:
                raise ValueError("authentication failed")
            if not encrypting:
                return body
            made = ctypes.create_string_buffer(16)
            if lib.EVP_CIPHER_CTX_ctrl(ctx, get_tag, 16, made) != 1:
                raise RuntimeError("cipher failed")
            return body, made.raw
        finally:
            lib.EVP_CIPHER_CTX_free(ctx)

    return (lambda key, iv, plaintext, aad: run(key, iv, plaintext, aad, None),
            lambda key, iv, body, tag, aad: run(key, iv, body, aad, tag))


_encrypt, _decrypt = _common_crypto() if sys.platform == "darwin" else _openssl()


def seal(key, plaintext, aad):
    """AES-256-GCM with a fresh random nonce. Returns nonce || ciphertext || tag."""
    iv = os.urandom(12)
    body, tag = _encrypt(key, iv, plaintext, aad)
    return iv + body + tag


def unseal(key, sealed, aad):
    if len(sealed) < 28:
        raise ValueError("authentication failed")
    return _decrypt(key, sealed[:12], sealed[12:-16], sealed[-16:], aad)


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
