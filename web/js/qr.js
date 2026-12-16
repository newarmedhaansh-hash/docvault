// QR code encoder (ISO 18004): byte mode, error correction level M, versions 1-10.
// Used to show the two-factor setup link without sending it to any outside service.
import { svg } from './icons.js';

// Per version: error-correction codewords per block, block count, total codewords.
const SPEC = [[10, 1, 26], [16, 1, 44], [26, 1, 70], [18, 2, 100], [24, 2, 134], [16, 4, 172], [18, 4, 196], [22, 4, 242], [22, 5, 292], [26, 5, 346]];
const ALIGN = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];

const EXP = [], LOG = [];
for (let i = 0, x = 1; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 256) x ^= 0x11d; }
const mul = (a, b) => (a && b ? EXP[(LOG[a] + LOG[b]) % 255] : 0);

function errorCorrection(data, count) {
  let gen = [1];
  for (let i = 0; i < count; i++) {
    const next = new Array(gen.length + 1).fill(0);
    gen.forEach((g, j) => { next[j] ^= g; next[j + 1] ^= mul(g, EXP[i]); });
    gen = next;
  }
  const rem = new Array(count).fill(0);
  for (const byte of data) {
    const factor = byte ^ rem.shift();
    rem.push(0);
    for (let j = 0; j < count; j++) rem[j] ^= mul(gen[j + 1], factor);
  }
  return rem;
}

function codewords(bytes, version) {
  const [ecc, blocks, total] = SPEC[version - 1];
  const capacity = total - ecc * blocks;
  const bits = [];
  const put = (value, length) => { for (let i = length - 1; i >= 0; i--) bits.push((value >> i) & 1); };
  put(4, 4);
  put(bytes.length, version < 10 ? 8 : 16);
  bytes.forEach((b) => put(b, 8));
  put(0, Math.min(4, capacity * 8 - bits.length));
  while (bits.length % 8) bits.push(0);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(''), 2));
  for (let pad = 0xec; data.length < capacity; pad ^= 0xec ^ 0x11) data.push(pad);
  const short = Math.floor(capacity / blocks), longFrom = blocks - (capacity % blocks);
  const parts = [];
  for (let i = 0, at = 0; i < blocks; i++) {
    const size = short + (i >= longFrom ? 1 : 0);
    parts.push(data.slice(at, at + size));
    at += size;
  }
  const checks = parts.map((p) => errorCorrection(p, ecc));
  const out = [];
  for (let i = 0; i <= short; i++) for (const p of parts) if (i < p.length) out.push(p[i]);
  for (let i = 0; i < ecc; i++) for (const c of checks) out.push(c[i]);
  return out;
}

const MASKS = [(r, c) => (r + c) % 2, (r) => r % 2, (r, c) => c % 3, (r, c) => (r + c) % 3,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2, (r, c) => ((r * c) % 2) + ((r * c) % 3),
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2, (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2];

function bch(value, poly, length) {
  let rem = value << length;
  const top = 31 - Math.clz32(poly);
  for (let i = 31 - Math.clz32(rem); i >= top; i = 31 - Math.clz32(rem)) rem ^= poly << (i - top);
  return (value << length) | rem;
}

function penalty(m) {
  const n = m.length;
  let score = 0, dark = 0;
  for (let i = 0; i < n; i++) {
    for (const line of [m[i], m.map((row) => row[i])]) {
      for (let j = 1, run = 1; j <= n; j++) {
        if (j < n && line[j] === line[j - 1]) run++;
        else { if (run >= 5) score += run - 2; run = 1; }
      }
    }
    for (let j = 0; j < n; j++) {
      dark += m[i][j];
      if (i < n - 1 && j < n - 1 && m[i][j] === m[i + 1][j] && m[i][j] === m[i][j + 1] && m[i][j] === m[i + 1][j + 1]) score += 3;
    }
  }
  return score + Math.floor(Math.abs((dark * 100) / (n * n) - 50) / 5) * 10;
}

export function qrMatrix(text) {
  const bytes = new TextEncoder().encode(text);
  const version = SPEC.findIndex(([ecc, blocks, total], i) => bytes.length + (i < 9 ? 2 : 3) <= total - ecc * blocks) + 1;
  if (!version) throw new Error('Too long for a QR code');
  const size = 17 + 4 * version;
  const base = Array.from({ length: size }, () => new Array(size).fill(0));
  const reserved = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (r, c, v) => { if (r >= 0 && c >= 0 && r < size && c < size) { base[r][c] = v ? 1 : 0; reserved[r][c] = true; } };

  for (const [r0, c0] of [[0, 0], [0, size - 7], [size - 7, 0]]) {
    for (let r = -1; r <= 7; r++) for (let c = -1; c <= 7; c++) {
      const ring = Math.max(Math.abs(r - 3), Math.abs(c - 3));
      set(r0 + r, c0 + c, ring !== 2 && ring !== 4);
    }
  }
  for (let i = 8; i < size - 8; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  for (const r of ALIGN[version - 1]) for (const c of ALIGN[version - 1]) {
    if (reserved[r][c] && !(r === 6 && c > 8 && c < size - 9) && !(c === 6 && r > 8 && r < size - 9)) continue;
    for (let y = -2; y <= 2; y++) for (let x = -2; x <= 2; x++) set(r + y, c + x, Math.max(Math.abs(x), Math.abs(y)) !== 1);
  }
  // Format information lives in two places; reserve it before placing data.
  const format = (mask) => {
    const bits = bch(mask, 0x537, 10) ^ 0x5412; // level M has indicator 00
    const bit = (i) => (bits >> i) & 1;
    for (let i = 0; i <= 5; i++) set(i, 8, bit(i));
    set(7, 8, bit(6)); set(8, 8, bit(7)); set(8, 7, bit(8));
    for (let i = 9; i < 15; i++) set(8, 14 - i, bit(i));
    for (let i = 0; i < 8; i++) set(8, size - 1 - i, bit(i));
    for (let i = 8; i < 15; i++) set(size - 15 + i, 8, bit(i));
    set(size - 8, 8, 1);
  };
  format(0);
  if (version >= 7) {
    const bits = bch(version, 0x1f25, 12);
    for (let i = 0; i < 18; i++) {
      const a = size - 11 + (i % 3), b = Math.floor(i / 3);
      set(a, b, (bits >> i) & 1); set(b, a, (bits >> i) & 1);
    }
  }

  const stream = codewords(bytes, version);
  let index = 0;
  for (let right = size - 1, up = true; right > 0; right -= 2, up = !up) {
    if (right === 6) right = 5;
    for (let i = 0; i < size; i++) {
      const r = up ? size - 1 - i : i;
      for (const c of [right, right - 1]) {
        if (reserved[r][c]) continue;
        base[r][c] = index < stream.length * 8 ? (stream[index >> 3] >> (7 - (index & 7))) & 1 : 0;
        index++;
      }
    }
  }

  let best = null, bestScore = Infinity;
  MASKS.forEach((mask, id) => {
    format(id);
    const m = base.map((row, r) => row.map((v, c) => (!reserved[r][c] && mask(r, c) === 0 ? v ^ 1 : v)));
    const score = penalty(m);
    if (score < bestScore) { best = m; bestScore = score; }
  });
  return best;
}

export function qrSvg(text, pixels = 220) {
  const m = qrMatrix(text), span = m.length + 8;
  let path = '';
  m.forEach((row, r) => row.forEach((v, c) => { if (v) path += `M${c + 4} ${r + 4}h1v1h-1z`; }));
  return svg('svg', { viewBox: `0 0 ${span} ${span}`, width: pixels, height: pixels, class: 'qr', role: 'img', 'aria-label': 'QR code', 'shape-rendering': 'crispEdges' },
    svg('rect', { width: span, height: span, fill: '#fff' }), svg('path', { d: path, fill: '#000' }));
}
