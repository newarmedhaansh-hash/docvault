# Security design and limits

Not independently audited or penetration tested.

## Keys
1. Master password + random salt → PBKDF2-SHA256 (600k) → master secret.
2. HKDF splits it into an **authentication key** (sent to the server, stored only as a salted slow hash)
   and a **key-encryption key** (never leaves the browser).
3. A random 256-bit **vault key** is wrapped by the key-encryption key, and separately by the recovery key.
4. Each record: AES-256-GCM, random 96-bit nonce, bound to its user and record id. Each file has its own key.
5. Emergency access: the vault key is wrapped to the contact's P-256 public key (ECDH + HKDF + AES-GCM).
6. Share links: the key is in the URL fragment, optionally combined with a passphrase.

## What the server can see
Email, record and file counts, sizes, timestamps, IP addresses, browser type, share and emergency settings,
and which accounts are each other's trusted contacts. Not record names, contents or file names.

## Guest mode
A guest vault is a normal account under an invented address, with a random password that is never shown or
stored, so it is as encrypted as any other but cannot be reopened after the tab closes. The server deletes
guest accounts older than 24 hours and on request. Guests should not store anything they cannot lose.

## Touch ID unlock
Opt-in per browser. A copy of the vault key, encrypted with a secret that the device authenticator releases
only after verifying you, is kept in browser storage. The server never sees it. Anyone who can pass the
device's Touch ID or login password in that browser can reopen a locked, still signed-in vault. It is removed
on sign out, panic lock and password change, and stops working when the vault key is replaced. Removing it
does not delete the passkey from your device's password settings.

## Google sign-in
It only confirms an email address. It creates no session and unlocks nothing, so losing control of your
Google account does not expose your vault. Google learns that, and when, you signed in to this app.

## Limits you should know
- **A malicious or compromised server can serve altered JavaScript** and capture your master password.
  This applies to web-delivered encryption in general.
- A stolen database allows offline guessing of weak master passwords.
- The waiting period, veto, share expiry and view limits are enforced by the server, not by cryptography.
- A contact who has had emergency access has had your vault key. Removing them does not change that key;
  use Settings → Replace vault key.
- Changing the master password does not replace the vault key. Old backups keep the old password and key.
- Replacing the vault key re-encrypts records, history and share labels, removes trusted contacts and ends
  other sessions. Attached files keep their own keys, so someone who already copied both the old vault key
  and your encrypted files can still read those files. Delete and upload them again if that matters.
  A very large history may exceed the one-step request limit, in which case nothing changes.
- The server could substitute a contact's public key. Compare fingerprints in person or by phone.
- The authenticator secret is encrypted with `data/server.key`; anyone holding both can read it.
- The server could roll a record back to an older version, or omit records, without detection.
- Registration and contact lookup reveal whether an email has an account (rate limited).
- Failed sign-ins lock an account temporarily, which someone who knows your email could abuse.
- Decrypted data exists in browser memory while unlocked. Malware or extensions on the device can read it.
- Clipboard clearing works only while the tab is focused and does not clear OS clipboard history.
- The server is Python's built-in HTTP server with one database lock: fine for local use, not for the internet.

- Storing a site's authenticator key beside its password means one unlocked vault yields both factors.
  It is optional, and it is never included in a share link (emergency access and backups do include it).
- An imported CSV and a downloaded recovery kit are plain text files. Delete them after use.

## Before any production use
Threat modelling, independent cryptographic and penetration review, Argon2id, a production web server
and database, malware strategy, backups of server data, dependency and OS patching (Python 3.9 is past
end of life), monitoring and an incident response plan.
