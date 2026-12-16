// Session state. The vault key lives only in this module's memory and is dropped on lock.
import * as C from './crypto.js';
import { h, modal, form, field } from './ui.js';

export const S = { me: null, key: null, items: new Map(), security: null, damaged: 0 };

export async function api(method, path, body, raw) {
  const headers = { 'X-DocVault': '1' };
  if (body !== undefined && !raw) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, {
    method, headers, credentials: 'same-origin',
    body: body === undefined ? undefined : raw ? body : JSON.stringify(body),
  });
  if ((res.headers.get('Content-Type') || '').includes('octet-stream')) return new Uint8Array(await res.arrayBuffer());
  const data = await res.json();
  if (!res.ok) {
    const error = Object.assign(new Error(data.error), data, { status: res.status });
    if (data.signedOut) window.dispatchEvent(new Event('docvault:signedout'));
    if (data.keyChanged) window.dispatchEvent(new Event('docvault:keychanged'));
    throw error;
  }
  return data;
}

const aad = (id, owner) => `item|${owner || S.me.id}|${id}`;

async function unlockRaw(password) {
  const { kek } = await C.derive(password, S.me.salt, S.me.iterations);
  try { return await C.unwrapVaultKey(kek, S.me.wrappedKey, S.me.email); }
  catch { throw new Error('Incorrect master password'); }
}

export async function unlock(password) {
  // The wrapped key may have changed since this tab last looked.
  S.me = await api('GET', '/api/me');
  const raw = await unlockRaw(password);
  S.key = await C.aesKey(raw);
  raw.fill(0);
}

export async function login(email, password, code) {
  const pre = await api('POST', '/api/auth/prelogin', { email });
  const { authKey } = await C.derive(password, pre.salt, pre.iterations);
  await api('POST', '/api/auth/login', { email, authKey, code });
  S.me = await api('GET', '/api/me');
  await unlock(password);
}

export const GUEST_SUFFIX = '@guest.docvault.invalid';
export const isGuest = () => !!S.me?.email.endsWith(GUEST_SUFFIX);
// A vault with an invented address and password that nobody is told: it lasts while this tab is open.
export async function startGuest() {
  const id = C.b64(C.random(9)).replace(/[^a-z0-9]/gi, 'x').toLowerCase();
  await register(`guest-${id}${GUEST_SUFFIX}`, C.b64(C.random(32)));
}

export async function register(email, password) {
  email = email.trim().toLowerCase();
  const raw = C.random(32);
  const vaultKey = await C.aesKey(raw);
  const login_ = await C.newPassword(password, raw, email);
  const recovery = await C.newRecovery(raw, email);
  const pair = await C.newKeyPair(vaultKey, email);
  const { recoveryKey, ...stored } = recovery;
  await api('POST', '/api/auth/register', { email, ...login_, ...stored, ...pair });
  raw.fill(0);
  S.me = await api('GET', '/api/me');
  S.key = vaultKey;
  return recoveryKey;
}

export async function recover(email, recoveryKey, password, code) {
  email = email.trim().toLowerCase();
  const keys = await C.recoveryKeys(recoveryKey);
  const start = await api('POST', '/api/auth/recover/start', { email, recoveryVerifier: keys.verifier });
  if (start.mfaRequired && !code) throw new Error('Enter your authenticator or MFA recovery code too');
  const raw = await C.unwrapVaultKey(keys.kek, start.recoveryWrapped, email);
  const fresh = await C.newPassword(password, raw, email);
  raw.fill(0);
  await api('POST', '/api/auth/recover/finish', { email, recoveryVerifier: keys.verifier, code, ...fresh });
  S.me = await api('GET', '/api/me');
  await unlock(password);
}

// Re-asks for the master password (and MFA) before a critical action. Resolves to the raw vault key.
export function confirmIdentity(reason) {
  return new Promise((resolve, reject) => {
    let done = false;
    const m = modal('Confirm it is you', [h('p', {}, reason), form([
      field('Master password', h('input', { type: 'password', name: 'password', required: true, autofocus: true })),
      S.me.mfa ? field('Authenticator code', h('input', { name: 'code', required: true, autocomplete: 'one-time-code' })) : null,
    ], 'Confirm', async ({ password, code }) => {
      const { authKey } = await C.derive(password, S.me.salt, S.me.iterations);
      await api('POST', '/api/auth/reauth', { authKey, code });
      const raw = await unlockRaw(password);
      done = true; m.close(); resolve(raw);
    })]);
    m.el.addEventListener('close', () => { if (!done) reject(new Error('Cancelled')); });
  });
}

export async function loadItems() {
  const { items } = await api('GET', '/api/items');
  S.items = new Map(); S.damaged = 0;
  await Promise.all(items.map(async (row) => {
    try { S.items.set(row.id, { ...row, data: await C.openJSON(S.key, row.data, aad(row.id)) }); }
    catch { S.damaged++; }
  }));
}

export async function saveItem(data, id = crypto.randomUUID()) {
  const revision = S.items.get(id)?.revision || 0;
  data.updatedAt = Date.now() / 1000;
  data.createdAt ||= data.updatedAt;
  let res;
  try { res = await api('PUT', '/api/items/' + id, { data: await C.sealJSON(S.key, data, aad(id)), revision, keyVersion: S.me.keyVersion }); }
  catch (e) {
    if (e.status !== 409 || e.keyChanged) throw e;
    await loadItems();
    throw new Error('This record was changed in another tab. The latest version is now loaded; please make your change again.');
  }
  S.items.set(id, { id, data, revision: res.revision, updated: res.updated });
  return id;
}

export const filesOf = (data) => [...(data.files || []), ...(data.oldFiles || [])];

export async function deleteItem(id) {
  const files = filesOf(S.items.get(id).data);
  await api('DELETE', '/api/items/' + id);
  S.items.delete(id);
  for (const f of files) await api('DELETE', '/api/files/' + f.id).catch(() => {});
}

export async function history(id) {
  const { versions } = await api('GET', `/api/items/${id}/versions`);
  return Promise.all(versions.map(async (v) => ({ ...v, data: await C.openJSON(S.key, v.data, aad(id)) })));
}

export const decryptItems = (rows, key, owner) =>
  Promise.all(rows.map(async (r) => ({ id: r.id, data: await C.openJSON(key, r.data, aad(r.id, owner)) })));

// ---------- files ----------
const MAX_FILE = 15 * 1024 * 1024;
const starts = (b, ...sig) => sig.every((x, i) => b[i] === x);
const zip = (b) => starts(b, 0x50, 0x4b);
const text = (b) => !b.subarray(0, 4096).includes(0);
const KINDS = {
  pdf: ['application/pdf', (b) => starts(b, 0x25, 0x50, 0x44, 0x46)],
  png: ['image/png', (b) => starts(b, 0x89, 0x50, 0x4e, 0x47)],
  jpg: ['image/jpeg', (b) => starts(b, 0xff, 0xd8, 0xff)],
  jpeg: ['image/jpeg', (b) => starts(b, 0xff, 0xd8, 0xff)],
  gif: ['image/gif', (b) => starts(b, 0x47, 0x49, 0x46)],
  webp: ['image/webp', (b) => starts(b, 0x52, 0x49, 0x46, 0x46)],
  txt: ['text/plain', text], md: ['text/plain', text], csv: ['text/plain', text],
  docx: ['application/vnd.openxmlformats-officedocument.wordprocessingml.document', zip],
  xlsx: ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', zip],
  pptx: ['application/vnd.openxmlformats-officedocument.presentationml.presentation', zip],
  odt: ['application/vnd.oasis.opendocument.text', zip],
};
export const ACCEPT = Object.keys(KINDS).map((e) => '.' + e).join(',');

export async function checkFile(file) {
  if (file.size > MAX_FILE) throw new Error(file.name + ': files must be 15 MB or smaller');
  const bytes = new Uint8Array(await file.arrayBuffer());
  const kind = KINDS[file.name.split('.').pop().toLowerCase()];
  if (!kind || !bytes.length || !kind[1](bytes)) throw new Error(file.name + ': unsupported type, or contents do not match the extension');
  return { bytes, mime: kind[0] };
}

export async function uploadFile(file) {
  const { bytes, mime } = await checkFile(file);
  const id = crypto.randomUUID(), rawKey = C.random(32);
  await api('PUT', '/api/files/' + id, await C.seal(await C.aesKey(rawKey), bytes, 'file|' + id), true);
  return { id, name: file.name, mime, size: file.size, key: C.b64(rawKey), uploaded: Date.now() / 1000 };
}

export async function openFile(meta, url = '/api/files/' + meta.id) {
  const sealed = await api('GET', url);
  return C.open(await C.aesKey(C.unb64(meta.key)), sealed, 'file|' + meta.id);
}

// Replaces the vault key: every record, old version and label is re-encrypted here, then saved in one step.
// Attached files keep their own keys, which live inside the re-encrypted records.
export async function rotateVaultKey(password, code) {
  const { authKey, kek } = await C.derive(password, S.me.salt, S.me.iterations);
  await api('POST', '/api/auth/reauth', { authKey, code });
  S.me = await api('GET', '/api/me');
  const oldRaw = await unlockRaw(password);
  const oldKey = await C.aesKey(oldRaw), newRaw = C.random(32), newKey = await C.aesKey(newRaw);
  oldRaw.fill(0);
  const email = S.me.email;
  const reseal = async (text, bound) => {
    let value;
    try { value = await C.openJSON(oldKey, text, bound); }
    catch { throw new Error('A record failed its integrity check, so the key was not changed.'); }
    return C.sealJSON(newKey, value, bound);
  };
  const items = [], versions = [], shares = [];
  for (const row of (await api('GET', '/api/items')).items) {
    items.push({ id: row.id, revision: row.revision, data: await reseal(row.data, aad(row.id)) });
    for (const v of (await api('GET', `/api/items/${row.id}/versions`)).versions) {
      versions.push({ id: row.id, revision: v.revision, data: await reseal(v.data, aad(row.id)) });
    }
  }
  for (const s of (await api('GET', '/api/shares')).shares) {
    shares.push({ id: s.id, label: await reseal(s.label, 'share-label|' + s.id) });
  }
  const privateKey = await C.open(oldKey, C.unb64(S.me.wrappedPrivateKey), 'private-key|' + email);
  const { recoveryKey, ...recovery } = await C.newRecovery(newRaw, email);
  const body = {
    keyVersion: S.me.keyVersion, wrappedKey: await C.wrapVaultKey(kek, newRaw, email),
    wrappedPrivateKey: C.b64(await C.seal(newKey, privateKey, 'private-key|' + email)), ...recovery, items, versions, shares,
  };
  newRaw.fill(0); privateKey.fill(0);
  if (JSON.stringify(body).length > 22 * 1024 * 1024) throw new Error('This vault has too much history to re-encrypt in one step. Nothing was changed.');
  await api('POST', '/api/auth/rotate', body);
  S.key = newKey;
  S.me = await api('GET', '/api/me');
  await loadItems();
  return recoveryKey;
}
