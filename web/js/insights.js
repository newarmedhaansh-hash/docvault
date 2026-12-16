// Analysis of decrypted items, performed entirely in the browser. Pure functions.
import { strength } from './crypto.js';
import { MODULES } from './schema.js';

export const list = (items, type) => [...items].filter((i) => !type || i.data.type === type);
export const daysUntil = (iso, now = Date.now()) => Math.ceil((new Date(iso + 'T23:59:59') - now) / 86400000);

export function expiring(items, within = 90, now = Date.now()) {
  return list(items).filter((i) => i.data.expiry && daysUntil(i.data.expiry, now) <= within)
    .map((i) => ({ item: i, days: daysUntil(i.data.expiry, now) })).sort((a, b) => a.days - b.days);
}

// Records whose own reminder window has started.
export const due = (items, now = Date.now()) => expiring(items, 3650, now).filter((e) => e.days <= (e.item.data.remindDays || 90));

const NO_PASSWORD = ['Recovery codes', '2FA backup codes'];

export function passwordHealth(items, now = Date.now()) {
  const all = list(items, 'password').filter((i) => !NO_PASSWORD.includes(i.data.category));
  const uses = new Map();
  for (const { data } of all) if (data.fields.password) uses.set(data.fields.password, (uses.get(data.fields.password) || 0) + 1);
  const found = {
    missing: all.filter((i) => !i.data.fields.password),
    weak: all.filter((i) => i.data.fields.password && strength(i.data.fields.password).score < 3),
    reused: all.filter((i) => uses.get(i.data.fields.password) > 1),
    old: all.filter((i) => i.data.fields.password && now / 1000 - i.data.passwordUpdatedAt > 365 * 86400),
    compromised: all.filter((i) => i.data.breach?.count > 0),
    no2fa: all.filter((i) => ['Website', 'Application', 'Email', 'Banking', 'Social media', 'Business']
      .includes(i.data.category) && !i.data.fields.has2fa && !i.data.fields.totp),
  };
  // Score: the average over entries of 100 minus penalties for that entry.
  const penalty = { missing: 100, compromised: 100, reused: 50, weak: 40, old: 15, no2fa: 10 };
  const score = all.length ? Math.round(all.reduce((sum, item) => sum + Math.max(0, 100 - Object.entries(penalty)
    .reduce((p, [k, v]) => p + (found[k].includes(item) ? v : 0), 0)), 0) / all.length) : null;
  return { total: all.length, score, ...found };
}

export function securityScore(items, security) {
  const health = passwordHealth(items);
  const recovery = list(items, 'recovery');
  const recent = (ts) => ts && Date.now() / 1000 - ts < 30 * 86400;
  const parts = [
    { label: 'Two-factor sign-in is on', max: 30, got: security.mfa ? 30 : 0, fix: '#/security' },
    { label: 'Password health', max: 30, got: health.score === null ? 0 : Math.round(health.score * 0.3), fix: '#/passwords' },
    { label: 'Encrypted backup downloaded in the last 30 days', max: 20, got: recent(security.lastBackup) ? 20 : 0, fix: '#/settings' },
    { label: 'A recovery record is saved', max: 10, got: recovery.length ? 10 : 0, fix: '#/recovery' },
    { label: 'A trusted emergency contact is set up', max: 10, got: security.trustedContacts ? 10 : 0, fix: '#/emergency' },
  ];
  return { score: parts.reduce((n, p) => n + p.got, 0), parts };
}

export function recommendations(items, security) {
  const health = passwordHealth(items), out = [];
  const add = (title, why, href) => out.push({ title, why, href });
  if (!security.mfa) add('Turn on two-factor authentication', 'A stolen master password alone would not be enough to sign in.', '#/security');
  if (health.compromised.length) add(`Replace ${health.compromised.length} breached password(s)`, 'Attackers try known leaked passwords first.', '#/passwords');
  if (health.reused.length) add(`Replace ${health.reused.length} reused password(s)`, 'One leaked site would expose every account sharing the password.', '#/passwords');
  if (health.weak.length) add(`Strengthen ${health.weak.length} weak password(s)`, 'Short or predictable passwords can be guessed quickly.', '#/passwords');
  if (health.old.length) add(`Review ${health.old.length} password(s) older than a year`, 'Old credentials may have been exposed without you noticing.', '#/passwords');
  if (!list(items, 'recovery').length) add('Save your recovery codes', 'Without them a lost phone can lock you out of accounts.', '#/recovery');
  if (!security.lastBackup) add('Create an encrypted backup', 'It protects you if this computer or server is lost.', '#/settings');
  else if (!security.lastVerify) add('Verify your backup', 'A backup you have never opened may not restore.', '#/settings');
  if (security.devices.length > 1) add('Review your devices', 'Remove any browser you no longer use so its sessions end.', '#/security');
  return out;
}

export function missingCategories(items) {
  const have = new Set(list(items, 'document').map((i) => i.data.category));
  return ['Passport', 'National identity', 'Driving licence', 'Birth certificate', 'Insurance policy', 'Medical record',
    'Tax document', 'Address verification', 'Will and estate'].filter((c) => !have.has(c));
}

export function travelChecklist(items) {
  const docs = list(items).filter((i) => ['document', 'identity', 'financial'].includes(i.data.type));
  return [['Passport', /passport/i], ['Visa or travel document', /visa|travel/i], ['Travel or health insurance', /insurance/i],
    ['Driving licence', /driving/i], ['Medical records', /medical/i], ['Payment card', /payment card/i]].map(([label, re]) => {
    const match = docs.find((i) => re.test([i.data.name, i.data.category, i.data.fields.kind].join(' ')));
    const days = match?.data.expiry ? daysUntil(match.data.expiry) : null;
    return { label, match, warning: days !== null && days < 180 ? (days < 0 ? 'expired' : `expires in ${days} days`) : '' };
  });
}

// Search deliberately never looks at passwords, numbers, codes or locked notes.
export function search(items, query) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return [];
  return list(items).filter(({ data }) => {
    const safe = [data.name, data.category, data.folder, ...(data.tags || []), data.fields.username, data.fields.url,
      data.fields.holder, data.fields.issuer, data.fields.account, data.fields.kind,
      ...(data.sensitive ? [] : [data.fields.content, data.notes, ...(data.files || []).map((x) => x.name)])]
      .join(' ').toLowerCase();
    return words.every((w) => safe.includes(w));
  });
}

// How complete each identity record is, using the fields its type needs.
export function identityStatus(items) {
  return list(items, 'identity').map((item) => {
    const needs = MODULES.identity.needs(item.data);
    const missing = needs.filter((k) => !item.data.fields[k]).map((k) => MODULES.identity.fields.find((f) => f.k === k).label);
    return { item, missing };
  });
}

export const moduleTitle = (data) => Object.values(MODULES).find((m) => m.type === data.type)?.title;
