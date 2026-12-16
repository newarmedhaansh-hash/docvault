// Share links and emergency access. Both use keys the server never sees.
import * as C from './crypto.js';
import { h, button, modal, confirmDialog, form, field, toast, copy, dateTime, badge, card, empty } from './ui.js';
import { S, api, openFile, confirmIdentity, decryptItems } from './store.js';
import { fieldsFor, moduleOf } from './schema.js';
import { detailBody, blobUrl } from './vault.js';
import { moduleTitle } from './insights.js';

export function shareDialog(item, refresh) {
  const { data } = item;
  const m = modal('Share securely', [
    h('p', { class: 'notice' }, 'The recipient gets a copy as it is now (authenticator keys are never included). Screenshots and copying by the recipient cannot be prevented, and revoking cannot recall what they already saw.'),
    form([
      field('Passphrase (recommended, send it separately)', h('input', { name: 'passphrase', type: 'password', minLength: 8 })),
      h('div', { class: 'grid2' },
        field('Expires after', h('select', { name: 'hours' }, [[1, '1 hour'], [24, '1 day'], [168, '7 days'], [720, '30 days']]
          .map(([v, l]) => h('option', { value: v, selected: v === 24 }, l)))),
        field('Maximum opens (1 = one-time)', h('input', { name: 'maxViews', type: 'number', min: 1, max: 100, value: 1, required: true }))),
      h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'download' }), 'Offer a download button for attachments (hiding it is a courtesy, not a control)'),
    ], 'Create link', async (v) => {
      (await confirmIdentity(`Confirm sharing “${data.name}” outside your vault.`)).fill(0);
      const id = crypto.randomUUID(), linkKey = C.random(32);
      const salt = v.passphrase ? C.b64(C.random(16)) : '';
      const { key, verifier } = await C.shareKeys(linkKey, v.passphrase, salt);
      const files = [];
      for (const f of data.files || []) files.push({ name: f.name, mime: f.mime, size: f.size, b64: C.b64(await openFile(f)) });
      if (files.reduce((n, f) => n + f.size, 0) > 10 * 1024 * 1024) throw new Error('Attachments over 10 MB in total cannot be shared');
      const { totp, ...fields } = data.fields; // sharing it would hand over the second factor
      const copyOf = { type: data.type, name: data.name, category: data.category, fields, notes: data.notes, expiry: data.expiry };
      await api('POST', '/api/shares', {
        id, salt, verifier, hours: Number(v.hours), maxViews: Number(v.maxViews),
        data: await C.sealJSON(key, { item: copyOf, files, download: v.download === 'on' }, 'share|' + id),
        label: await C.sealJSON(S.key, data.name, 'share-label|' + id), keyVersion: S.me.keyVersion,
      });
      const link = `${location.origin}/share/${id}#${C.b64url(linkKey)}`;
      m.close();
      modal('Link ready', [h('p', {}, 'This is the only time the full link is shown. The part after # is the decryption key and is never sent to the server.'),
        h('input', { readOnly: true, value: link, 'aria-label': 'Share link', id: 'share-link' }),
        h('p', { class: 'muted' }, 'This address only works for people who can reach this DocVault server.'),
        h('div', { class: 'row end' }, button('Copy link', () => copy(link, 'Link'), 'primary'))]);
      refresh();
    }),
  ]);
}

export async function sharingPage(refresh) {
  const { shares } = await api('GET', '/api/shares');
  if (!shares.length) return empty('Nothing is shared', 'Nothing in your vault is public. Open any record and choose Share to create an encrypted, expiring link.');
  return h('div', {}, await Promise.all(shares.map(async (s) => {
    const name = await C.openJSON(S.key, s.label, 'share-label|' + s.id).catch(() => 'Unreadable label');
    const state = s.revoked ? ['Revoked', 'red'] : s.expires * 1000 < Date.now() ? ['Expired', ''] : s.views >= s.max_views ? ['Used up', ''] : ['Active', 'green'];
    return card(null, h('div', { class: 'row wrap' }, h('strong', { class: 'grow' }, name), badge(...state),
      state[0] === 'Active' ? button('Revoke', async () => {
        if (!await confirmDialog('Revoke link?', 'The link will stop working immediately.', 'Revoke')) return;
        await api('DELETE', '/api/shares/' + s.id); refresh();
      }, 'danger') : null),
    h('small', {}, `Created ${dateTime(s.created)} · expires ${dateTime(s.expires)} · opened ${s.views}/${s.max_views}`),
    s.log.map((l) => h('div', { class: 'muted' }, `${l.ok ? 'Opened' : 'Failed attempt'} ${dateTime(l.created)} from ${l.ip}`)));
  })));
}

// Recipient view: no account needed.
export function recipientPage(root) {
  const id = location.pathname.split('/')[2], keyText = location.hash.slice(1);
  const box = h('main', { class: 'auth' });
  root.replaceChildren(box);
  const show = (...children) => box.replaceChildren(h('h1', {}, 'DOCVAULT'), ...children.flat().filter(Boolean));
  (async () => {
    const { salt } = await api('GET', '/api/public/share/' + id);
    show(h('p', {}, 'Someone shared an encrypted record with you. Opening it may use up the link.'), form(
      salt ? field('Passphrase', h('input', { name: 'passphrase', type: 'password', required: true })) : null,
      'Open securely', async (v) => {
        const { key, verifier } = await C.shareKeys(C.unb64url(keyText), v.passphrase, salt);
        const res = await api('POST', '/api/public/share/' + id, { verifier });
        const { item, files, download } = await C.openJSON(key, res.data, 'share|' + id);
        item.fields ||= {};
        show(h('h2', {}, item.name), h('div', { class: 'card' }, detailBody({ ...item, files: [], tags: [] })),
          files.map((f) => {
            const url = blobUrl(C.unb64(f.b64), f.mime);
            return card(f.name, f.mime.startsWith('image/') ? h('img', { src: url, alt: f.name }) : f.mime === 'application/pdf' ? h('iframe', { src: url, title: f.name }) : null,
              download ? h('a', { href: url, download: f.name }, 'Download') : h('small', {}, 'The sender did not offer a download.'));
          }),
          h('p', { class: 'muted' }, 'Read-only. Close this tab when finished.'));
      }));
  })().catch((e) => show(h('p', { class: 'error' }, e.message)));
}

// ---------- emergency access ----------
export async function emergencyPage(refresh) {
  const { granted, incoming } = await api('GET', '/api/emergency');
  const tone = { waiting: 'amber', released: 'red', vetoed: '', expired: '', granted: 'green' };

  const add = () => {
    const m = modal('Add a trusted contact', [
      h('p', {}, 'They need their own DocVault account on this server. If they request access and you do not veto it within the waiting period, they can read your whole vault (not change it).'),
      form([field('Their account email', h('input', { name: 'email', type: 'email', required: true })),
        field('Waiting period (days)', h('input', { name: 'waitDays', type: 'number', min: 1, max: 90, value: 7, required: true }))],
      'Continue', async (v) => {
        const { publicKey } = await api('POST', '/api/users/key', { email: v.email });
        const print = await C.fingerprint(publicKey);
        if (!await confirmDialog('Verify their key', `Ask ${v.email} (by phone or in person) to read the key fingerprint shown on their Emergency Access page. It must be: ${print}`, 'It matches')) return;
        const raw = await confirmIdentity('Granting emergency access delegates your vault key to this contact.');
        const payload = await C.delegate(raw, publicKey, S.me.id);
        raw.fill(0);
        await api('POST', '/api/emergency', { email: v.email, waitDays: Number(v.waitDays), payload, keyVersion: S.me.keyVersion });
        m.close(); toast('Trusted contact added'); refresh();
      })]);
  };

  const open = async (grant) => {
    const res = await api('GET', `/api/emergency/${grant.id}/access`);
    const raw = await C.acceptDelegation(S.key, S.me.email, S.me.wrappedPrivateKey, res.payload, res.ownerId);
    const ownerKey = await C.aesKey(raw);
    raw.fill(0);
    const items = await decryptItems(res.items, ownerKey, res.ownerId);
    modal(`${grant.email} — emergency view (read-only)`, items.map(({ data }) => h('details', {},
      h('summary', {}, `${data.name} — ${moduleTitle(data)}`),
      moduleOf(data) && fieldsFor(moduleOf(data), data.category)
        ? detailBody(data, { fileUrl: (f) => `/api/emergency/${grant.id}/files/${f.id}` }) : null)), { wide: true });
  };

  return h('div', {},
    h('p', { class: 'notice' }, 'The waiting period and veto are enforced by this server. No email is sent: you only see requests when you sign in, so choose a waiting period longer than you are ever away.'),
    card('Your key fingerprint', h('code', {}, await C.fingerprint(S.me.publicKey)), h('small', {}, 'Read this to someone who is adding you as their contact.')),
    card('People who can request access to your vault',
      granted.map((g) => h('div', { class: 'row wrap detail-line' }, h('span', { class: 'grow' }, `${g.email} · ${g.waitDays}-day wait`), badge(g.status, tone[g.status]),
        g.releaseAt ? h('small', {}, `release ${dateTime(g.releaseAt)}`) : null,
        ['waiting', 'released'].includes(g.status) ? button('Veto', async () => { await api('POST', `/api/emergency/${g.id}/veto`); toast('Request vetoed'); refresh(); }, 'danger') : null,
        button('Remove', async () => {
          if (!await confirmDialog('Remove contact?', `${g.email} will no longer be able to request access.`, 'Remove')) return;
          (await confirmIdentity('Confirm removing a trusted contact.')).fill(0);
          await api('DELETE', '/api/emergency/' + g.id); refresh();
        }, 'ghost'))),
      granted.length ? null : h('p', { class: 'muted' }, 'No trusted contacts.'),
      h('div', { class: 'row end' }, button('+ Add trusted contact', async () => add(), 'primary'))),
    card('Vaults where you are a trusted contact',
      incoming.map((g) => h('div', { class: 'row wrap detail-line' }, h('span', { class: 'grow' }, g.email), badge(g.status, tone[g.status]),
        g.releaseAt ? h('small', {}, g.status === 'released' ? `access ends ${dateTime(g.expiresAt)}` : `release ${dateTime(g.releaseAt)}`) : null,
        ['granted', 'vetoed', 'expired'].includes(g.status) ? button('Request access', async () => {
          if (!await confirmDialog('Request emergency access?', `${g.email} will be alerted and can veto during the ${g.waitDays}-day wait.`, 'Request')) return;
          await api('POST', `/api/emergency/${g.id}/request`); refresh();
        }) : null,
        g.status === 'released' ? button('Open vault', () => open(g), 'primary') : null)),
      incoming.length ? null : h('p', { class: 'muted' }, 'Nobody has added you yet.')));
}
