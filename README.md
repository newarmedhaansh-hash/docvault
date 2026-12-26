# DocVault

Everything Important. One Secure Vault.

A personal vault for passwords, documents, identity and financial records, notes and recovery codes.
Items and files are encrypted in the browser; the server stores ciphertext.

**This is a development build. It has not been independently audited. Do not rely on it for real secrets yet.**

## Run

Needs macOS or Linux (with OpenSSL), `python3` 3.9 or newer and a current browser. No packages to install.

```bash
python3 server.py
```

Or double-click `start.command` in Finder.

Then open http://localhost:8321. Data is kept in `data/`.

```bash
python3 -m unittest discover -s tests
```

| Variable | Purpose |
|---|---|
| `PORT` | Port, default 8321 |
| `DOCVAULT_DATA` | Data directory |
| `DOCVAULT_BIND`, `DOCVAULT_CERT`, `DOCVAULT_KEY` | Listen on the network. TLS is mandatory when not on 127.0.0.1 |
| `DOCVAULT_HOSTS` | Extra allowed host names, comma separated |

`tests/fixtures.json` holds throwaway credentials for testing only.

## Putting it online (demo)

These steps use a free [PythonAnywhere](https://www.pythonanywhere.com) account. It has not been independently
security reviewed: do not store real passwords or documents in an online copy.

1. Create the account. Your address will be `https://USERNAME.pythonanywhere.com`.
2. Open a **Bash console** and run `git clone https://github.com/newarmedhaansh-hash/docvault.git`
3. On the **Web** tab, add a new web app, choose **Manual configuration** and the newest Python.
4. Open the **WSGI configuration file** linked there, replace everything in it with the lines below
   (put your username in twice), and save:

       import os, sys
       sys.path.insert(0, "/home/USERNAME/docvault")
       os.environ["DOCVAULT_HOSTS"] = "USERNAME.pythonanywhere.com"
       from wsgi import application

5. On the **Web** tab, turn on **Force HTTPS** and press **Reload**.

Free web apps expire unless you renew them from the **Web** tab. Anyone with the address can create a vault,
and they all share the account's disk space. To update later: `git -C docvault pull`, then **Reload**.

## Status against the specification

### Working
- Backup reminder on Overview when there is no backup, or it is over 30 days old
- Guest mode: a temporary encrypted vault with no sign-up; deleted after 24 hours or when you leave
- Touch ID unlock for a locked vault (needs a browser and device that support passkeys with the PRF extension)
- Vault key replacement: re-encrypts records, history and labels in one all-or-nothing step
- Dark stacked-card design with a light option, on desktop and phone
- Records listed beside their details on wide screens; bottom tab bar on phones
- Quick search (⌘K or /) to open records, copy a password (⌘↵) or run actions
- Card visuals for payment cards and identity records, with numbers masked
- QR code for two-factor setup, generated on your device
- Reminders timeline and calendar (.ics) export, with record names left out by default
- Bulk select (favourite, move to folder, delete), grid view, filters kept while you work
- Getting-started checklist, security activity timeline, recovery readiness progress
- Authenticator (TOTP) codes for your other accounts, shown live on the login record
- Password import from browser and password manager CSV exports, with duplicate skipping
- Keyboard search (⌘K or /), one-click copy from lists, sorting, drag-and-drop uploads
- Identity overview of incomplete and expiring records; per-record reminder timing
- Lock warning, unsaved-change protection, downloadable recovery kit
- Passwords, documents, identity, financial, notes and recovery records, with folders, tags, favourites, search
- Encrypted attachments with type checks, image / PDF / text preview, download, replaced-file history
- Item version history (last 20), expiry badges and in-app reminders
- Password and passphrase generator; password health; opt-in breach check
- TOTP two-factor sign-in with recovery codes; recovery key; master password change
- Auto-lock, panic lock, device list and revocation, activity log and alerts
- Expiring, limited-use, revocable share links with optional passphrase and access log
- Emergency access with waiting period, veto, expiry and read-only view
- Encrypted backup, verification, restore; account deletion

### Partial
- **Password hashing:** PBKDF2-SHA256, 600,000 iterations. The specification recommends Argon2id, which browsers do not provide natively.
- **Assistant:** fixed rules running in the browser. It is not an AI model.
- **Editor:** Markdown with a formatting toolbar and preview, not a visual rich-text editor.
- **Download restriction on shares:** hides the button only.

### Planned (not built)
- Passkeys and hardware security keys as sign-in methods, email verification
- OCR and AI document analysis
- Browser autofill
- Scheduled automatic backups, email or push notifications
- Re-encrypting already attached files with new file keys
- Malware scanning (the server cannot scan files it cannot read; it would have to happen on the device)
- React / TypeScript / PostgreSQL / object storage as suggested in the specification
