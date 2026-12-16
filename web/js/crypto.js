// All cryptography is the browser's built-in WebCrypto. Nothing here invents an algorithm.
export const ITERATIONS = 600000;
const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = globalThis.crypto.subtle;

export const random = (n) => crypto.getRandomValues(new Uint8Array(n));

export function b64(bytes) {
  const data = new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < data.length; i += 0x8000) out += String.fromCharCode(...data.subarray(i, i + 0x8000));
  return btoa(out);
}
export const unb64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
export const b64url = (bytes) => b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const unb64url = (text) => unb64(text.replace(/-/g, '+').replace(/_/g, '/'));

const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};

export const aesKey = (raw) => subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);

// AES-256-GCM, fresh 96-bit random nonce per message. `aad` binds a ciphertext to its record.
export async function seal(key, bytes, aad) {
  const iv = random(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, bytes);
  return concat(iv, new Uint8Array(ct));
}
export async function open(key, sealed, aad) {
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv: sealed.subarray(0, 12), additionalData: enc.encode(aad) }, key, sealed.subarray(12));
  return new Uint8Array(pt);
}
export const sealJSON = async (key, value, aad) => b64(await seal(key, enc.encode(JSON.stringify(value)), aad));
export const openJSON = async (key, text, aad) => JSON.parse(dec.decode(await open(key, unb64(text), aad)));

async function pbkdf2(password, salt, iterations) {
  const base = await subtle.importKey('raw', enc.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, 256));
}
async function hkdf(secret, info) {
  const base = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode('docvault/' + info) }, base, 256));
}

// Master password -> (authKey sent to server, key-encryption key that never leaves the browser).
export async function derive(password, salt, iterations) {
  if (!(iterations >= ITERATIONS)) throw new Error('Server offered unsafe key derivation settings');
  const master = await pbkdf2(password, unb64(salt), iterations);
  return { authKey: b64(await hkdf(master, 'auth')), kek: await aesKey(await hkdf(master, 'kek')) };
}

// Key for the copy of the vault key that Touch ID protects on this device.
export const deviceKey = async (prfOutput) => aesKey(await hkdf(new Uint8Array(prfOutput), 'device-unlock'));

export const wrapVaultKey = async (kek, raw, email) => b64(await seal(kek, raw, 'vault-key|' + email));
export const unwrapVaultKey = (kek, wrapped, email) => open(kek, unb64(wrapped), 'vault-key|' + email);

export async function recoveryKeys(recoveryKey) {
  const raw = unb64url(recoveryKey.replace(/\s/g, ''));
  if (raw.length !== 32) throw new Error('That is not a valid recovery key');
  return { verifier: b64(await hkdf(raw, 'recovery-auth')), kek: await aesKey(await hkdf(raw, 'recovery-kek')) };
}

export async function newRecovery(vaultRaw, email) {
  const recoveryKey = b64url(random(32));
  const { verifier, kek } = await recoveryKeys(recoveryKey);
  return { recoveryKey, recoveryVerifier: verifier, recoveryWrapped: await wrapVaultKey(kek, vaultRaw, email) };
}

export async function newPassword(password, vaultRaw, email) {
  const salt = b64(random(16));
  const { authKey, kek } = await derive(password, salt, ITERATIONS);
  return { iterations: ITERATIONS, salt, authKey, wrappedKey: await wrapVaultKey(kek, vaultRaw, email) };
}

// ---------- account key pair (emergency access) ----------
const ECDH = { name: 'ECDH', namedCurve: 'P-256' };

export async function newKeyPair(vaultKey, email) {
  const pair = await subtle.generateKey(ECDH, true, ['deriveBits']);
  const priv = new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey));
  return {
    publicKey: b64(await subtle.exportKey('raw', pair.publicKey)),
    wrappedPrivateKey: b64(await seal(vaultKey, priv, 'private-key|' + email)),
  };
}
export async function fingerprint(publicKey) {
  const hash = new Uint8Array(await subtle.digest('SHA-256', unb64(publicKey)));
  return [...hash.subarray(0, 10)].map((x) => x.toString(16).padStart(2, '0')).join('').match(/.{4}/g).join(' ');
}
async function sharedKey(privateKey, publicBytes) {
  const pub = await subtle.importKey('raw', publicBytes, ECDH, false, []);
  const bits = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: pub }, privateKey, 256));
  return aesKey(await hkdf(bits, 'emergency'));
}
export async function delegate(vaultRaw, contactPublicKey, ownerId) {
  const eph = await subtle.generateKey(ECDH, false, ['deriveBits']);
  const key = await sharedKey(eph.privateKey, unb64(contactPublicKey));
  const ephemeral = b64(await subtle.exportKey('raw', eph.publicKey));
  return JSON.stringify({ ephemeral, wrapped: b64(await seal(key, vaultRaw, 'delegation|' + ownerId)) });
}
export async function acceptDelegation(vaultKey, email, wrappedPrivateKey, payload, ownerId) {
  const pkcs8 = await open(vaultKey, unb64(wrappedPrivateKey), 'private-key|' + email);
  const priv = await subtle.importKey('pkcs8', pkcs8, ECDH, false, ['deriveBits']);
  const { ephemeral, wrapped } = JSON.parse(payload);
  return open(await sharedKey(priv, unb64(ephemeral)), unb64(wrapped), 'delegation|' + ownerId);
}

// ---------- share links ----------
export async function shareKeys(linkKey, passphrase, salt) {
  let secret = linkKey;
  if (salt) secret = concat(linkKey, await pbkdf2(passphrase, unb64(salt), ITERATIONS));
  return { key: await aesKey(await hkdf(secret, 'share')), verifier: b64(await hkdf(secret, 'share-auth')) };
}

// ---------- generator ----------
export function randomInt(max) {
  // Rejection sampling: unbiased, from the OS CSPRNG.
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  do crypto.getRandomValues(buf); while (buf[0] >= limit);
  return buf[0] % max;
}

export const SETS = {
  lower: 'abcdefghijklmnopqrstuvwxyz', upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789', symbols: '!@#$%^&*()-_=+[]{};:,.?',
};

export function generatePassword({ length = 20, sets = Object.keys(SETS), exclude = '' } = {}) {
  const pools = sets.map((s) => [...SETS[s]].filter((c) => !exclude.includes(c)).join('')).filter(Boolean);
  if (!pools.length || length < pools.length) throw new Error('Choose more characters or a longer length');
  const all = pools.join('');
  let out;
  // Redraw until every chosen set appears, which keeps the distribution uniform over valid passwords.
  do out = Array.from({ length }, () => all[randomInt(all.length)]).join('');
  while (!pools.every((p) => [...out].some((c) => p.includes(c))));
  return { value: out, entropy: Math.floor(length * Math.log2(all.length)) };
}

// Pronounceable made-up words (two consonant-vowel syllables): 6400 possibilities, about 12.6 bits each.
const SYLLABLES = [...'bdfghjklmnprstvz'].flatMap((c) => [...'aeiou'].map((v) => c + v));
export function generatePassphrase(count = 6, separator = '-') {
  const word = () => SYLLABLES[randomInt(SYLLABLES.length)] + SYLLABLES[randomInt(SYLLABLES.length)];
  const value = Array.from({ length: count }, word).join(separator);
  return { value, entropy: Math.floor(count * 2 * Math.log2(SYLLABLES.length)) };
}

const COMMON = ['password', 'passw0rd', '123456', '12345678', 'qwerty', 'letmein', 'welcome', 'admin', 'iloveyou',
  'monkey', 'dragon', 'football', 'abc123', '111111', 'sunshine', 'princess', 'docvault'];

// A heuristic estimate, not a guarantee: it penalises common words, repeats and sequences.
export function strength(password) {
  if (!password) return { bits: 0, score: 0, label: 'Empty' };
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/\d/.test(password)) pool += 10;
  if (/[^A-Za-z0-9]/.test(password)) pool += 33;
  let effective = password.replace(/(.)\1{2,}/g, '$1');
  for (const word of COMMON) effective = effective.replace(new RegExp(word, 'ig'), '*');
  effective = effective.replace(/0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf/gi, '*');
  const bits = Math.floor(effective.length * Math.log2(pool || 1));
  const score = bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  return { bits, score, label: ['', 'Weak', 'Fair', 'Good', 'Strong'][score] };
}

// Opt-in breach check: only the first 5 hex characters of the SHA-1 leave the browser.
export async function breachCount(password) {
  const hash = [...new Uint8Array(await subtle.digest('SHA-1', enc.encode(password)))]
    .map((x) => x.toString(16).padStart(2, '0')).join('').toUpperCase();
  const res = await fetch('https://api.pwnedpasswords.com/range/' + hash.slice(0, 5), {
    headers: { 'Add-Padding': 'true' }, referrerPolicy: 'no-referrer',
  });
  if (!res.ok) throw new Error('Breach service unavailable');
  const line = (await res.text()).split('\n').find((l) => l.startsWith(hash.slice(5)));
  return line ? Number(line.split(':')[1]) : 0;
}
