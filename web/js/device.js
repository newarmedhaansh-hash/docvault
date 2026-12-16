// Unlock with Touch ID (or another built-in screen lock) using a passkey's PRF output.
//
// The vault key is encrypted with a secret that only this device's authenticator can produce,
// after it has verified the user. The encrypted copy stays in this browser; the server is not
// involved and never sees it. It reopens a locked session: it is not a way to sign in.
import * as C from './crypto.js';
import { S, api, confirmIdentity } from './store.js';

const slot = () => 'devicekey:' + S.me.id;
const bound = (version) => `device-unlock|${S.me.id}|${version}`;
const saved = () => {
  try { return JSON.parse(localStorage.getItem(slot())); }
  catch { return null; }
};

export async function deviceSupported() {
  try { return !!await window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable(); }
  catch { return false; }
}
export const deviceEnabled = () => !!S.me && saved()?.keyVersion === S.me.keyVersion;
export function forgetDevice() { if (S.me) localStorage.removeItem(slot()); }

async function secretFrom(credentialId, salt) {
  const assertion = await navigator.credentials.get({ publicKey: {
    challenge: C.random(32), userVerification: 'required',
    allowCredentials: [{ type: 'public-key', id: credentialId }],
    extensions: { prf: { eval: { first: salt } } },
  } });
  return assertion.getClientExtensionResults().prf?.results?.first;
}

const cancelled = (e) => (e.name === 'NotAllowedError' ? new Error('Cancelled') : e);
const unsupported = () => new Error('This browser cannot use Touch ID to protect a key. Nothing was turned on.');

export async function enableDevice() {
  const raw = await confirmIdentity('Turning on Touch ID unlock for this browser.');
  try {
    const salt = C.random(32);
    const credential = await navigator.credentials.create({ publicKey: {
      rp: { name: 'DocVault' },
      user: { id: new TextEncoder().encode(S.me.id), name: S.me.email, displayName: S.me.email },
      challenge: C.random(32),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
      extensions: { prf: { eval: { first: salt } } },
    } });
    const prf = credential.getClientExtensionResults().prf;
    if (!prf?.enabled && !prf?.results) throw unsupported();
    const id = new Uint8Array(credential.rawId);
    const secret = prf.results?.first || await secretFrom(id, salt);
    if (!secret) throw unsupported();
    const wrapped = await C.seal(await C.deviceKey(secret), raw, bound(S.me.keyVersion));
    localStorage.setItem(slot(), JSON.stringify({ id: C.b64(id), salt: C.b64(salt), wrapped: C.b64(wrapped), keyVersion: S.me.keyVersion }));
  } catch (e) { throw cancelled(e); }
  finally { raw.fill(0); }
}

export async function unlockWithDevice() {
  S.me = await api('GET', '/api/me'); // the session must still exist, and the key may have changed
  const entry = saved();
  if (entry?.keyVersion !== S.me.keyVersion) throw new Error('Unlock with your master password, then turn Touch ID on again in Settings.');
  try {
    const secret = await secretFrom(C.unb64(entry.id), C.unb64(entry.salt));
    if (!secret) throw new Error('Touch ID did not return a key. Use your master password.');
    const raw = await C.open(await C.deviceKey(secret), C.unb64(entry.wrapped), bound(entry.keyVersion));
    S.key = await C.aesKey(raw);
    raw.fill(0);
  } catch (e) {
    if (e.name === 'OperationError') throw new Error('Touch ID could not open this vault. Use your master password.');
    throw cancelled(e);
  }
}
