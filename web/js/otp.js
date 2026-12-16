// Authenticator codes (RFC 6238) and password CSV import. Runs only in the browser.
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32(text) {
  const clean = text.toUpperCase().replace(/[\s=-]/g, '');
  if (!clean || [...clean].some((c) => !ALPHABET.includes(c))) throw new Error('Not a valid setup key');
  const out = [];
  let buffer = 0, bits = 0;
  for (const c of clean) {
    buffer = ((buffer << 5) | ALPHABET.indexOf(c)) & 0xffff;
    bits += 5;
    if (bits >= 8) { bits -= 8; out.push((buffer >> bits) & 255); }
  }
  if (out.length < 10) throw new Error('That setup key is too short');
  return new Uint8Array(out);
}

// Accepts a bare base32 key or an otpauth:// link.
export function parseTotp(value) {
  if (!/^otpauth:/i.test(value.trim())) return { secret: base32(value), digits: 6, period: 30, hash: 'SHA-1' };
  const url = new URL(value.trim());
  if (url.host.toLowerCase() !== 'totp') throw new Error('Only time-based codes are supported');
  const digits = Number(url.searchParams.get('digits') || 6), period = Number(url.searchParams.get('period') || 30);
  const hash = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' }[(url.searchParams.get('algorithm') || 'SHA1').toUpperCase()];
  if (!hash || ![6, 7, 8].includes(digits) || !(period >= 10 && period <= 120)) throw new Error('Unsupported authenticator settings');
  return { secret: base32(url.searchParams.get('secret') || ''), digits, period, hash };
}

export async function totpCode(value, now = Date.now()) {
  const { secret, digits, period, hash } = parseTotp(value);
  const key = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash }, false, ['sign']);
  const counter = new DataView(new ArrayBuffer(8));
  counter.setUint32(4, Math.floor(now / 1000 / period));
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, counter.buffer));
  const offset = mac[mac.length - 1] & 15;
  const number = new DataView(mac.buffer).getUint32(offset) & 0x7fffffff;
  return { code: String(number % 10 ** digits).padStart(digits, '0'), left: period - (Math.floor(now / 1000) % period) };
}

export function parseCsv(text) {
  const rows = [];
  let row = [], cell = '', quoted = false;
  const src = text.replace(/^﻿/, '');
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (quoted) {
      if (c !== '"') cell += c;
      else if (src[i + 1] === '"') { cell += '"'; i++; }
      else quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && src[i + 1] === '\n') i++;
      row.push(cell); cell = '';
      if (row.some((x) => x !== '')) rows.push(row);
      row = [];
    } else cell += c;
  }
  row.push(cell);
  if (row.some((x) => x !== '')) rows.push(row);
  return rows;
}

// Column names used by Chrome, Edge, Firefox, Safari, Bitwarden, LastPass and 1Password exports.
const COLUMNS = {
  name: ['name', 'title'], url: ['url', 'login_uri', 'website'], username: ['username', 'login_username', 'email'],
  password: ['password', 'login_password'], notes: ['notes', 'note', 'extra'], totp: ['totp', 'login_totp', 'otpauth'],
};

export function loginsFromCsv(text) {
  const [header, ...rows] = parseCsv(text);
  if (!header) throw new Error('That file is empty');
  const names = header.map((x) => x.trim().toLowerCase());
  const at = Object.fromEntries(Object.entries(COLUMNS).map(([k, options]) => [k, names.findIndex((n) => options.includes(n))]));
  if (at.password < 0) throw new Error('No password column found. Export a CSV from your browser or password manager.');
  if (rows.length > 2000) throw new Error('Import at most 2000 entries at a time');
  return rows.map((r) => {
    const get = (k) => (at[k] >= 0 ? (r[at[k]] || '') : '');
    let host = '';
    try { host = new URL(get('url')).host; } catch { /* not a web address */ }
    return { name: (get('name') || host || get('username') || 'Imported login').slice(0, 120), url: get('url'), username: get('username'),
      password: get('password'), notes: get('notes'), totp: get('totp') };
  }).filter((x) => x.password || x.username);
}
