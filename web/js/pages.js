// Overview, Security Centre, Recovery checklist, Assistant and Settings.
import * as C from './crypto.js';
import { h, button, modal, confirmDialog, form, field, toast, fail, copy, date, dateTime, badge, card } from './ui.js';
import { S, api, loadItems, confirmIdentity, filesOf, rotateVaultKey, isGuest } from './store.js';
import { MODULES, moduleOf } from './schema.js';
import * as I from './insights.js';
import { editItem, viewItem, expiryBadge, generator, blobUrl, cardFace, GLYPH } from './vault.js';
import { icon, ring } from './icons.js';
import { qrSvg } from './qr.js';
import { deviceSupported, deviceEnabled, enableDevice, forgetDevice } from './device.js';

const all = () => [...S.items.values()];
const link = (text, href) => h('a', { href }, text);
const itemButton = (item, refresh, extra) => h('button', { type: 'button', class: 'link', onclick: () => viewItem(item.id, refresh).catch(fail) }, item.data.name, extra ? h('small', {}, extra) : null);

async function downloadBackup() {
  (await confirmIdentity('Exporting your whole vault.')).fill(0);
  const backup = await buildBackup();
  h('a', { href: blobUrl(JSON.stringify(backup), 'application/octet-stream'), download: `docvault-${backup.created.slice(0, 10)}.docvault` }).click();
  await api('POST', '/api/backup/report', { kind: 'created' });
  toast('Backup downloaded');
}

// Nags until there is a recent backup. "Later" hides it for a week in this browser.
const BACKUP_DAYS = 30, DAY = 86400000;
function backupReminder(sec, records, refresh) {
  const snooze = 'backup-later:' + S.me.id;
  if (!records || isGuest() || Number(localStorage.getItem(snooze)) > Date.now()) return null;
  const age = sec.lastBackup ? Math.floor((Date.now() - sec.lastBackup * 1000) / DAY) : null;
  if (age !== null && age < BACKUP_DAYS) return null;
  return h('div', { class: 'notice backup-due', role: 'status' },
    h('span', { class: 'grow' }, age === null ? 'You have no backup yet. If this computer is lost, so is your vault.' : `Your last backup is ${age} days old.`),
    button('Back up now', async () => { await downloadBackup(); refresh(); }, 'primary'),
    button('Later', async () => { localStorage.setItem(snooze, String(Date.now() + 7 * DAY)); refresh(); }, 'ghost'));
}

export async function overviewPage(refresh) {
  const sec = S.security = await api('GET', '/api/security');
  const items = all(), health = I.passwordHealth(items), total = I.securityScore(items, sec);
  const soon = I.expiring(items, 90);
  const recent = [...items].sort((a, b) => b.data.updatedAt - a.data.updatedAt).slice(0, 5);
  const pinned = items.filter((i) => i.data.favorite).slice(0, 12);
  const recs = I.recommendations(items, sec);
  const count = (t) => I.list(items, t).length;
  const steps = [['Add your first password', count('password') > 0, '#/passwords'], ['Store an important document', count('document') > 0, '#/documents'],
    ['Turn on two-factor sign-in', sec.mfa, '#/security'], ['Save a recovery record', count('recovery') > 0, '#/recovery'],
    ['Download an encrypted backup', !!sec.lastBackup, '#/settings']];
  const done = steps.filter((x) => x[1]).length;
  const modules = Object.entries(MODULES);
  const total_ = modules.reduce((n, [, cfg]) => n + count(cfg.type), 0);
  const open = (item) => () => viewItem(item.id, refresh).catch(fail);

  const quick = (label, glyph, run) => h('button', { type: 'button', onclick: () => Promise.resolve(run()).catch(fail) },
    h('span', { class: 'round' }, icon(glyph, 22)), label);
  // One overlapping card per section; each peeks at what is inside it.
  const peek = (mod, cfg) => {
    const inside = I.list(items, cfg.type).sort((a, b) => b.data.updatedAt - a.data.updatedAt);
    if (!inside.length) return `Add your first ${cfg.noun}`;
    const paid = mod === 'financial' && inside.find((i) => i.data.fields.cardNumber);
    if (paid) return `•••• ${paid.data.fields.cardNumber.replace(/\s/g, '').slice(-4)}`;
    return inside.slice(0, 3).map((i) => i.data.name).join('  ·  ');
  };
  const deck = ([mod, cfg]) => h('a', { class: 'deck k-' + mod, href: '#/' + mod },
    h('span', { class: 'deck-top' }, icon(GLYPH[mod], 24), h('span', { class: 'deck-name' }, cfg.title), h('strong', {}, String(count(cfg.type)))),
    h('span', { class: 'deck-peek' }, peek(mod, cfg)));
  const issue = (label, n, href, tone) => h('a', { class: 'issue ' + (n ? tone : ''), href }, h('div', { class: 'bignum' }, String(n)), h('span', {}, label));
  const pin = (item) => {
    const mod = moduleOf(item.data), face = cardFace(item.data);
    if (face) return h('button', { type: 'button', class: 'pin faced', 'aria-label': item.data.name, onclick: open(item) }, face);
    return h('button', { type: 'button', class: 'pin k-' + mod, onclick: open(item) },
      h('span', { class: 'glyph' }, icon(GLYPH[mod], 19)), h('span', {}, h('strong', {}, item.data.name), h('small', {}, item.data.fields.username || item.data.category)));
  };
  const activity = (item) => {
    const mod = moduleOf(item.data);
    return h('button', { type: 'button', class: 'k-' + mod, onclick: open(item) }, h('span', { class: 'glyph' }, icon(GLYPH[mod], 19)),
      h('span', { class: 'grow' }, h('strong', {}, item.data.name), h('small', {}, item.data.category)), h('span', { class: 'when' }, date(item.data.updatedAt)));
  };

  const fresh = total_ === 0; // a new vault: lead with what to do, not with rows of zeros
  const starter = done < steps.length ? card(null, h('div', { class: 'row' }, h('h3', { class: 'grow' }, 'Getting started'), h('small', {}, `${done} of ${steps.length} done`)),
    h('progress', { max: steps.length, value: done, 'aria-label': 'Setup progress' }),
    h('div', { class: 'steps' }, steps.map(([label, ok, href]) => h('a', { href, class: ok ? 'done' : '' }, h('span', { class: 'tick' }, ok ? icon('check', 13) : null), label)))) : null;

  return h('div', {},
    backupReminder(sec, total_, refresh),
    h('div', { class: 'home' },
      h('div', { class: 'stack' }, modules.map(deck)),
      h('div', { class: 'side-col' },
        h('section', { class: 'card scorecard' },
          h('a', { class: 'scorebox', href: '#/security' }, ring(total.score, 'Vault security score')),
          h('div', {}, h('h3', {}, fresh ? 'Let’s set you up' : total.score >= 80 ? 'Well protected' : total.score >= 50 ? 'Getting stronger' : 'Needs attention'),
            h('small', {}, `${total_} encrypted record${total_ === 1 ? '' : 's'}. The score covers only the checks in the Security Centre.`))),
        h('div', { class: 'quicks' },
          quick('Password', 'plus', () => editItem('passwords', null, refresh)), quick('Document', 'upload', () => editItem('documents', null, refresh)),
          quick('Note', 'note', () => editItem('notes', null, refresh)), quick('Generate', 'key', () => generator())),
        fresh ? starter : card('Security watch', h('div', { class: 'watch' },
          issue('Breached passwords', health.compromised.length, '#/passwords/health', 'bad'),
          issue('Reused passwords', health.reused.length, '#/passwords/health', 'bad'),
          issue('Weak passwords', health.weak.length, '#/passwords/health', 'warn'),
          issue('Old passwords', health.old.length, '#/passwords/health', 'warn'),
          issue('Without 2FA', health.no2fa.length, '#/passwords/health', 'warn'),
          issue('Expiring soon', soon.length, '#/reminders', 'warn'))))),
    fresh ? null : [
      h('div', { class: 'section-title' }, h('h3', {}, 'Favourites'), h('small', {}, pinned.length ? '' : 'Star a record to pin it here')),
      pinned.length ? h('div', { class: 'pins' }, pinned.map(pin)) : null,
      starter,
      h('div', { class: 'grid2' },
        card('Recently changed', h('div', { class: 'feed' }, recent.map(activity))),
        card('Recommendations', recs.length ? recs.slice(0, 5).map((r) => h('div', { class: 'rec' }, link(r.title, r.href), h('small', {}, r.why))) : h('p', {}, 'Nothing to suggest right now.'))),
      h('div', { class: 'grid2' },
        card('Expiring within 90 days', soon.length ? soon.map((e) => h('div', { class: 'row' }, h('span', { class: 'grow' }, itemButton(e.item, refresh)), expiryBadge(e.item.data))) : h('p', { class: 'muted' }, 'Nothing is due.')),
        card('Storage and backup',
          h('progress', { max: sec.storageQuota, value: sec.storageUsed }),
          h('small', {}, `${(sec.storageUsed / 1048576).toFixed(1)} MB of ${sec.storageQuota / 1048576} MB used by encrypted files`),
          h('p', {}, `Last backup: ${date(sec.lastBackup)} · last verified: ${date(sec.lastVerify)}`), link('Manage backups', '#/settings')))]);
}

export async function securityPage(refresh) {
  const sec = S.security = await api('GET', '/api/security');
  const total = I.securityScore(all(), sec);
  await api('POST', '/api/events/seen');

  const setupMfa = async () => {
    (await confirmIdentity('Turning on two-factor authentication.')).fill(0);
    const setup = await api('POST', '/api/mfa/setup');
    const m = modal('Set up authenticator app', [
      h('p', {}, 'Scan this with your authenticator app, then type the 6-digit code it shows.'),
      h('div', { class: 'qrbox' }, qrSvg(setup.uri, 208)),
      h('small', {}, 'Cannot scan? Enter this setup key by hand instead (time-based).'),
      h('input', { readOnly: true, value: setup.secret, id: 'totp-secret', 'aria-label': 'Setup key' }),
      h('div', { class: 'row' }, button('Copy key', () => copy(setup.secret, 'Setup key')), h('a', { href: setup.uri }, 'Open in authenticator')),
      form(field('6-digit code', h('input', { name: 'code', required: true, inputMode: 'numeric', pattern: '\\d{6}' })), 'Turn on', async ({ code }) => {
        const { recoveryCodes } = await api('POST', '/api/mfa/enable', { code });
        S.me.mfa = true; m.close();
        const codes = modal('Save your sign-in recovery codes', [h('p', {}, 'Each works once if you lose your authenticator. They are shown only now.'),
          h('pre', {}, recoveryCodes.join('\n')),
          h('div', { class: 'row end' }, button('Copy', () => copy(recoveryCodes.join('\n'), 'Codes')), button('I saved them', async () => codes.close(), 'primary'))],
          { sticky: true });
        refresh();
      }),
    ]);
  };

  const feed = h('div', { class: 'scroll' });
  const drawFeed = (alertsOnly) => {
    const shown = sec.events.filter((e) => !alertsOnly || e.severity !== 'info');
    feed.replaceChildren(...(shown.length ? shown.map((e) => h('div', { class: 'event ' + e.severity },
      h('span', { class: 'dot' }), h('div', { class: 'grow' }, e.detail, e.seen ? null : h('strong', {}, ' · new'),
        h('small', {}, `${dateTime(e.created)} · ${e.ip}`)),
      e.severity === 'info' ? null : badge(e.severity, e.severity === 'critical' ? 'red' : 'amber')))
      : [h('p', { class: 'muted' }, 'No alerts recorded.')]));
  };
  drawFeed(false);

  return h('div', {},
    h('div', { class: 'grid2' },
      card('Security score', h('div', { class: 'center' }, ring(total.score, 'Security score')),
        total.parts.map((p) => h('div', { class: 'row' }, h('span', { class: 'grow' }, link(p.label, p.fix)), badge(`${p.got}/${p.max}`, p.got === p.max ? 'green' : 'amber'))),
        h('small', {}, 'Computed only from the checks listed. It is not a guarantee of safety.')),
      card('Account protection',
        h('p', {}, 'Two-factor authentication ', sec.mfa ? badge('On', 'green') : badge('Off', 'amber')),
        sec.mfa ? h('p', { class: 'muted' }, `${sec.mfaCodesLeft} sign-in recovery codes left`) : null,
        sec.mfa ? button('Turn off', async () => {
          if (!await confirmDialog('Turn off two-factor authentication?', 'Your account will be protected by the master password alone.', 'Turn off')) return;
          (await confirmIdentity('Turning off two-factor authentication.')).fill(0);
          await api('POST', '/api/mfa/disable'); S.me.mfa = false; refresh();
        }, 'danger') : button('Set up authenticator app', setupMfa, 'primary'),
        h('p', { class: 'muted' }, 'Touch ID unlock for a locked vault is in Settings. Passkeys and hardware keys as sign-in methods: planned, not available.'))),
    card('Devices',
      h('small', {}, 'One entry per browser that has signed in. Locations are not looked up; an IP address alone does not show whether a sign-in was you.'),
      sec.devices.map((d) => h('div', { class: 'row wrap detail-line' },
        h('span', { class: 'grow' }, h('strong', {}, d.name), h('small', {}, `${d.browser} · ${d.os} · ${d.ip} · last active ${dateTime(d.last_seen)}`)),
        d.current ? badge('This device', 'green') : d.sessions ? badge('Signed in', 'amber') : badge('No active session'),
        button('Rename', async () => {
          const m = modal('Rename device', form(field('Name', h('input', { name: 'name', value: d.name, required: true, maxLength: 60 })), 'Save', async (v) => {
            await api('PATCH', '/api/devices/' + d.id, { name: v.name }); m.close(); refresh();
          }));
        }, 'ghost'),
        d.current ? null : button('Revoke and remove', async () => {
          if (!await confirmDialog('Remove device?', 'Its sessions end immediately.', 'Remove')) return;
          await api('DELETE', '/api/devices/' + d.id); refresh();
        }, 'danger'))),
      h('div', { class: 'row end' }, button('Sign out all devices', async () => {
        if (!await confirmDialog('Sign out everywhere?', 'Every session, including this one, will end.', 'Sign out')) return;
        forgetDevice(); await api('POST', '/api/auth/logout-all'); location.reload();
      }, 'danger'))),
    card('Recent activity and alerts',
      h('label', { class: 'inline' }, h('input', { type: 'checkbox', onchange: (e) => drawFeed(e.target.checked) }), 'Alerts only'), feed));
}

export async function recoveryChecklist() {
  const sec = await api('GET', '/api/security');
  const records = I.list(all(), 'recovery');
  const has = (re) => records.some((r) => re.test(r.data.category));
  const checks = [
    ['Multi-factor authentication enabled on DocVault', sec.mfa, 'Verified'],
    ['Recovery codes saved in this vault', has(/codes|key/i), 'Based on your records'],
    ['Emergency recovery plan written', has(/plan/i), 'Based on your records'],
    ['Trusted recovery contact configured', sec.trustedContacts > 0, 'Verified'],
    ['Encrypted vault backup downloaded', !!sec.lastBackup, sec.lastBackup ? date(sec.lastBackup) : 'Verified'],
  ];
  const ready = checks.filter((c) => c[1]).length;
  return card('Recovery checklist', h('progress', { max: checks.length, value: ready, 'aria-label': 'Recovery readiness' }),
    h('small', {}, `${ready} of ${checks.length} in place`),
    checks.map(([label, ok, how]) => h('div', { class: 'row detail-line' }, badge(ok ? '✓' : '—', ok ? 'green' : 'amber'), h('span', { class: 'grow' }, label), h('small', {}, how))));
}

// ---------- assistant: fixed on-device rules ----------
export function assistantPage(refresh) {
  const out = h('div', {});
  const answers = {
    'Which documents expire in the next three months?': () => {
      const soon = I.expiring(all(), 92);
      return soon.length ? soon.map((e) => h('div', { class: 'row' }, itemButton(e.item, refresh), h('span', {}, `${e.item.data.expiry} (${e.days < 0 ? 'expired' : e.days + ' days'})`)))
        : h('p', {}, 'No saved record has an expiry date in the next three months.');
    },
    'How secure is my password collection?': () => {
      const p = I.passwordHealth(all());
      if (!p.total) return h('p', {}, 'You have no passwords saved yet.');
      return [h('p', {}, `Health score ${p.score}/100 across ${p.total} entries.`), h('ul', {}, [
        `${p.weak.length} look weak (estimate)`, `${p.reused.length} are reused`, `${p.old.length} are over a year old`,
        `${p.compromised.length} were found in breaches (only counts entries you have checked)`, `${p.no2fa.length} have no 2FA recorded`,
      ].map((t) => h('li', {}, t))), link('Open password health', '#/passwords')];
    },
    'Help me prepare for international travel': () => I.travelChecklist(all()).map((c) => h('div', { class: 'row' },
      badge(c.match && !c.warning ? '✓' : '!', c.match && !c.warning ? 'green' : 'amber'), h('span', { class: 'grow' }, c.label),
      c.match ? itemButton(c.match, refresh, c.warning ? ' — ' + c.warning : '') : h('small', {}, 'not found in your vault'))),
    'Which important documents am I missing?': () => [h('p', {}, 'Common categories with nothing stored (not all may apply to you):'), h('ul', {}, I.missingCategories(all()).map((c) => h('li', {}, c)))],
    'Build my security checklist': async () => {
      const recs = I.recommendations(all(), await api('GET', '/api/security'));
      return recs.length ? h('ul', {}, recs.map((r) => h('li', {}, link(r.title, r.href), ' — ' + r.why))) : h('p', {}, 'All current checks pass.');
    },
    'Explain the sign-in methods': () => h('ul', {}, [
      'Master password: unlocks your encryption key. Nobody can reset it by email.',
      'Authenticator app (TOTP): a 6-digit code that changes every 30 seconds. It can still be phished.',
      'Passkeys and security keys: resist phishing. DocVault does not support them yet.',
      'Recovery key: a long random key, shown once, that lets you set a new master password.',
    ].map((t) => h('li', {}, t))),
  };
  return h('div', {},
    h('p', { class: 'notice' }, 'This assistant is not an AI model. It answers a fixed set of questions with rules that run in your browser; nothing is sent anywhere. Document OCR, summaries and free-form chat are planned.'),
    h('div', { class: 'row wrap' }, Object.entries(answers).map(([q, fn]) => button(q, async () => out.replaceChildren(card(q, await fn()))))), out);
}

// ---------- settings, backup, account ----------
async function buildBackup() {
  await loadItems();
  if (S.damaged) throw new Error('Some records failed their integrity check, so a complete backup cannot be made.');
  const { items } = await api('GET', '/api/items');
  const files = {};
  for (const item of all()) for (const f of filesOf(item.data)) files[f.id] = C.b64(await api('GET', '/api/files/' + f.id));
  return { format: 'docvault-backup-1', created: new Date().toISOString(), userId: S.me.id, email: S.me.email, iterations: S.me.iterations,
    salt: S.me.salt, wrappedKey: S.me.wrappedKey, items: items.map(({ id, data }) => ({ id, data })), files };
}

// Decrypts every record and file; throws if anything is wrong.
export async function openBackup(backup, password) {
  if (backup.format !== 'docvault-backup-1') throw new Error('Not a DocVault backup file');
  const { kek } = await C.derive(password, backup.salt, backup.iterations);
  const raw = await C.unwrapVaultKey(kek, backup.wrappedKey, backup.email).catch(() => { throw new Error('Wrong password for this backup, or the file is damaged'); });
  const key = await C.aesKey(raw);
  const items = [], files = new Map();
  for (const row of backup.items) {
    const data = await C.openJSON(key, row.data, `item|${backup.userId}|${row.id}`).catch(() => { throw new Error('A record in this backup is damaged'); });
    items.push({ id: row.id, data });
    for (const f of filesOf(data)) {
      if (!backup.files[f.id]) throw new Error('A file is missing from this backup');
      files.set(f.id, await C.open(await C.aesKey(C.unb64(f.key)), C.unb64(backup.files[f.id]), 'file|' + f.id)
        .catch(() => { throw new Error('A file in this backup is damaged'); }));
    }
  }
  return { items, files };
}

async function restoreBackup(backup, password) {
  const { items, files } = await openBackup(backup, password);
  await loadItems();
  let added = 0;
  for (const { id, data } of items) {
    if (S.items.has(id)) continue; // never overwrite current records
    // New file ids and keys, so restored files never collide with existing uploads.
    for (const list_ of [data.files || [], data.oldFiles || []]) {
      for (const f of list_) {
        const fresh = crypto.randomUUID(), rawKey = C.random(32);
        await api('PUT', '/api/files/' + fresh, await C.seal(await C.aesKey(rawKey), files.get(f.id), 'file|' + fresh), true);
        f.id = fresh; f.key = C.b64(rawKey);
      }
    }
    await api('PUT', '/api/items/' + id, { data: await C.sealJSON(S.key, data, `item|${S.me.id}|${id}`), revision: 0, keyVersion: S.me.keyVersion });
    added++;
  }
  await loadItems();
  await api('POST', '/api/backup/report', { kind: 'restored' });
  return { added, skipped: items.length - added };
}

export function settingsPage(refresh, applySettings) {
  const file = h('input', { type: 'file', accept: '.docvault,.json' });
  const backupPassword = h('input', { type: 'password', autocomplete: 'off' });
  const chosen = async () => {
    if (!file.files[0] || !backupPassword.value) throw new Error('Choose a backup file and enter its master password');
    return JSON.parse(await file.files[0].text());
  };

  const changePassword = async () => {
    const m = modal('Change master password', form([
      field('Current master password', h('input', { type: 'password', name: 'current', required: true })),
      field('New master password (at least 12 characters)', h('input', { type: 'password', name: 'next', required: true, minLength: 12 })),
      field('Repeat new password', h('input', { type: 'password', name: 'repeat', required: true })),
      S.me.mfa ? field('Authenticator code', h('input', { name: 'code', required: true })) : null,
    ], 'Change password', async (v) => {
      if (v.next !== v.repeat) throw new Error('The new passwords do not match');
      if (C.strength(v.next).score < 3) throw new Error('Choose a stronger password, for example a passphrase of 5 or more words');
      const { authKey, kek } = await C.derive(v.current, S.me.salt, S.me.iterations);
      await api('POST', '/api/auth/reauth', { authKey, code: v.code });
      const raw = await C.unwrapVaultKey(kek, S.me.wrappedKey, S.me.email);
      await api('POST', '/api/auth/password', { ...await C.newPassword(v.next, raw, S.me.email), keyVersion: S.me.keyVersion });
      raw.fill(0);
      S.me = await api('GET', '/api/me');
      forgetDevice();
      m.close(); toast('Master password changed. Make a new backup: old backups still use the old password.'); refresh();
    }));
  };

  const rotate = () => {
    const m = modal('Replace the vault key', [
      h('p', {}, 'Every record is re-encrypted with a new key. Use this if you think someone may have got hold of the old one.'),
      h('ul', {}, ['Trusted contacts are removed and must be added again', 'Your other devices are signed out',
        'You get a new recovery key; the old one stops working', 'Attached files keep their own file keys',
        'Share links you made keep working. Revoke any you no longer trust'].map((t) => h('li', {}, t))),
      form([field('Master password', h('input', { type: 'password', name: 'password', required: true })),
        S.me.mfa ? field('Authenticator code', h('input', { name: 'code', required: true })) : null],
      'Re-encrypt my vault', async (v) => {
        const key = await rotateVaultKey(v.password, v.code);
        m.close(); toast('Vault key replaced. Make a new backup.'); showRecoveryKey(key); refresh();
      }),
    ]);
  };

  const touch = h('div', {}, h('p', { class: 'muted' }, 'Checking this device…'));
  const drawTouch = async () => {
    if (deviceEnabled()) {
      touch.replaceChildren(h('p', {}, 'On for this browser. After the vault locks, you can reopen it with your fingerprint.'),
        button('Turn off', async () => { forgetDevice(); toast('Touch ID unlock turned off'); await drawTouch(); }));
    } else if (await deviceSupported()) {
      touch.replaceChildren(h('p', {}, 'Reopen a locked vault with your fingerprint instead of typing the master password.'),
        button('Turn on Touch ID unlock', async () => { await enableDevice(); toast('Touch ID unlock is on'); await drawTouch(); }, 'primary'));
    } else touch.replaceChildren(h('p', { class: 'muted' }, 'This browser does not offer Touch ID or another built-in screen lock.'));
  };
  drawTouch().catch(fail);

  return h('div', {},
    card('Touch ID unlock', touch,
      h('small', {}, 'Anyone who can pass your Mac’s Touch ID or login password here can open a locked vault. You still need the master password after signing out, or after about an hour away.')),
    card('Automatic lock', field('Lock after inactivity', h('select', {
      onchange: async (e) => { const v = Number(e.target.value); await api('PATCH', '/api/settings', { autolock: v }); S.me.autolock = v; applySettings(); toast('Saved'); },
    }, [1, 5, 10, 30].map((v) => h('option', { value: v, selected: S.me.autolock === v }, `${v} minute${v > 1 ? 's' : ''}`)))),
    h('small', {}, 'Closing or reloading the tab always locks: the key is held only in memory.')),
    card('Master password and recovery key', h('div', { class: 'row wrap' },
      button('Change master password', changePassword),
      button('Replace recovery key', async () => {
        const raw = await confirmIdentity('A new recovery key will replace the old one.');
        const { recoveryKey, ...stored } = await C.newRecovery(raw, S.me.email);
        raw.fill(0);
        await api('POST', '/api/auth/recovery-key', { ...stored, keyVersion: S.me.keyVersion });
        showRecoveryKey(recoveryKey);
      }),
      button('Replace vault key', async () => rotate()))),
    card('Encrypted backup',
      h('p', {}, 'The backup stays encrypted and opens only with the master password you use today. If you lose both that password and your recovery key, nobody can recover your data.'),
      h('div', { class: 'row wrap' }, button('Download encrypted backup', downloadBackup, 'primary')),
      h('hr'), field('Backup file', file), field('Master password of that backup', backupPassword),
      h('div', { class: 'row wrap' },
        button('Verify backup', async () => {
          const { items, files } = await openBackup(await chosen(), backupPassword.value);
          await api('POST', '/api/backup/report', { kind: 'verified' });
          toast(`Verified: ${items.length} records and ${files.size} files decrypt correctly`);
        }),
        button('Restore missing records', async () => {
          const r = await restoreBackup(await chosen(), backupPassword.value);
          toast(`Restored ${r.added}; ${r.skipped} already present were left unchanged`);
        })),
      h('small', {}, 'Scheduled automatic backups are planned. Backups are only made when you click.')),
    card('Danger zone', button('Delete account and vault', async () => {
      if (!await confirmDialog('Delete everything?', 'Your account, records and files will be permanently erased. This cannot be undone.', 'Delete account')) return;
      (await confirmIdentity('Deleting your account.')).fill(0);
      await api('DELETE', '/api/account'); forgetDevice(); location.reload();
    }, 'danger')));
}

export function showRecoveryKey(key, done) {
  let saved = false;
  const kit = `DocVault recovery kit\nAccount: ${S.me.email}\nRecovery key: ${key}\nCreated: ${new Date().toISOString().slice(0, 10)}\n\nKeep this offline. Anyone holding it may be able to take over your vault.\n`;
  const m = modal('Save your recovery key', [
    h('p', {}, 'This is the only way to reset a forgotten master password. It is shown once. Store it offline; anyone who has it and your email can take over the account unless two-factor is on.'),
    h('pre', { id: 'recovery-key' }, key),
    h('div', { class: 'row wrap end' }, button('Copy', () => copy(key, 'Recovery key')),
      button('Download kit', async () => {
        h('a', { href: blobUrl(kit, 'application/octet-stream'), download: 'docvault-recovery-kit.txt' }).click();
        toast('Print it, then delete the downloaded file.', false, 6000);
      }),
      button('I have saved it', async () => { saved = true; m.close(); }, 'primary')),
  ], { sticky: true, guard: () => (saved ? '' : 'You will not be able to see this recovery key again.') });
  m.el.addEventListener('close', () => { if (!saved) toast('Recovery key dismissed. You can replace it in Settings.', true); done?.(); });
}
