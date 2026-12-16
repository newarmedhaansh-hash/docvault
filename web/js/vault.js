// One list, detail view and editor shared by every vault module.
import * as C from './crypto.js';
import { h, button, modal, confirmDialog, form, field, toast, fail, copy, date, dateTime, badge, empty, meter } from './ui.js';
import { icon } from './icons.js';
import { totpCode, loginsFromCsv } from './otp.js';
import { S, api, saveItem, deleteItem, history, uploadFile, checkFile, openFile, confirmIdentity, ACCEPT } from './store.js';
import { MODULES, fieldsFor, moduleOf, mask } from './schema.js';
import { list, daysUntil, passwordHealth, identityStatus } from './insights.js';
import { markdown } from './markdown.js';

const blobUrls = new Set();
const views = new Map(); // filters per module; cleared on lock
export function revokeBlobs() { views.clear(); for (const u of blobUrls) URL.revokeObjectURL(u); blobUrls.clear(); }
export const blobUrl = (bytes, type) => {
  const url = URL.createObjectURL(new Blob([bytes], { type }));
  blobUrls.add(url);
  return url;
};

export function expiryBadge(data) {
  if (!data.expiry) return null;
  const d = daysUntil(data.expiry);
  return d < 0 ? badge('Expired', 'red') : d <= (data.remindDays || 90) ? badge(`Expires in ${d}d`, 'amber') : null;
}

// ---------- module page ----------
export const GLYPH = { passwords: 'key', documents: 'file', identity: 'id', financial: 'card', notes: 'note', recovery: 'lifebuoy' };
const colour = (name) => 'c' + ([...name].reduce((n, c) => n + c.charCodeAt(0), 0) % 6);
const SORTS = {
  name: (a, b) => (b.data.favorite - a.data.favorite) || a.data.name.localeCompare(b.data.name),
  recent: (a, b) => b.data.updatedAt - a.data.updatedAt,
  expiry: (a, b) => (a.data.expiry || '9999').localeCompare(b.data.expiry || '9999'),
};

const quickCopy = (label, value) => h('button', {
  type: 'button', class: 'ghost', title: 'Copy ' + label, onclick: () => copy(value, label).catch(fail),
}, icon('copy', 14), label);

export function modulePage(mod, refresh, openId) {
  const cfg = MODULES[mod];
  if (!views.has(mod)) views.set(mod, { category: '', folder: '', query: '', favorite: false, sort: 'name' });
  const state = views.get(mod);
  const selected = new Set();
  let selecting = false, visible = [];
  const results = h('div', {});
  const pane = h('aside', { class: 'pane', 'aria-label': 'Selected record' });
  const placeholder = () => pane.replaceChildren(empty('Nothing selected', `Choose a ${cfg.noun} to see it here.`, null, GLYPH[mod]));
  const markOpen = () => results.querySelectorAll('.entry').forEach((el) => el.classList.toggle('open', el.dataset.id === state.open));
  const bulk = h('div', { class: 'bulk', hidden: true });
  const all = () => list(S.items.values(), cfg.type);
  const add = () => button(`Add ${cfg.noun}`, async () => editItem(mod, null, refresh), 'primary');
  const layout = () => (localStorage.getItem('layout') === 'grid' ? 'grid' : 'list');
  const folders = [...new Set(all().map((i) => i.data.folder).filter(Boolean))].sort();
  if (!folders.includes(state.folder)) state.folder = '';

  const toggle = (id) => { if (!selected.delete(id)) selected.add(id); draw(); };
  const drawBulk = () => {
    bulk.hidden = !selecting;
    if (!selecting) return;
    const chosen = () => [...selected].map((id) => S.items.get(id)).filter(Boolean);
    const need = () => { if (!selected.size) throw new Error('Select at least one record first'); };
    bulk.replaceChildren(h('strong', { class: 'grow' }, `${selected.size} selected`),
      button('Select all shown', async () => { visible.forEach((i) => selected.add(i.id)); draw(); }, 'ghost'),
      button('Favourite', async () => {
        need();
        for (const item of chosen()) await saveItem({ ...item.data, favorite: true }, item.id);
        toast('Added to favourites'); refresh();
      }),
      button('Move to folder', async () => { need(); moveDialog(chosen(), refresh); }),
      button('Delete', async () => {
        need();
        if (!await confirmDialog(`Delete ${selected.size} record(s)?`, 'They, their history and attachments will be erased permanently.')) return;
        if (chosen().some((i) => i.data.sensitive)) (await confirmIdentity('Your selection includes a sensitive note.')).fill(0);
        for (const item of chosen()) await deleteItem(item.id);
        toast('Deleted'); refresh();
      }, 'danger'),
      button('Done', async () => { selecting = false; selected.clear(); draw(); }, 'ghost'));
  };

  const openPane = (id) => {
    if (!pane.isConnected || !wideScreen() || S.items.get(id)?.data.type !== cfg.type) return false;
    state.open = id;
    // `keep` remembers the choice so the redrawn page shows it again.
    pane.replaceChildren(recordView(id, refresh, (keep) => { if (!keep) state.open = null; placeholder(); markOpen(); }));
    pane.scrollTop = 0;
    markOpen();
    return true;
  };
  showInPane = openPane;

  const draw = () => {
    visible = all().filter(({ data }) => (!state.category || data.category === state.category)
      && (!state.folder || data.folder === state.folder) && (!state.favorite || data.favorite)
      && [data.name, data.category, data.folder, data.fields.username, ...(data.tags || [])].join(' ').toLowerCase().includes(state.query))
      .sort(SORTS[state.sort]);
    // In name order, favourites come first so each heading appears once.
    if (state.sort === 'name') visible.sort((a, b) => !!b.data.favorite - !!a.data.favorite);
    results.className = visible.length ? 'items ' + layout() : 'items';
    const groupOf = ({ data }) => {
      if (layout() === 'grid' || state.sort === 'expiry') return '';
      if (state.sort === 'recent') {
        const age = Date.now() / 1000 - data.updatedAt;
        return age < 86400 ? 'Last 24 hours' : age < 7 * 86400 ? 'Last 7 days' : 'Earlier';
      }
      return data.favorite ? 'Favourites' : data.name[0].toUpperCase();
    };
    let lastGroup = '';
    const header = (item) => {
      const group = groupOf(item);
      if (!group || group === lastGroup) return null;
      lastGroup = group;
      return h('span', { class: 'group-head' }, group);
    };
    results.replaceChildren(...(visible.length ? visible.flatMap((item) => { const { id, data } = item; return [header(item), h('div', { class: 'entry' + (selected.has(id) ? ' selected' : ''), 'data-id': id },
      selecting ? h('input', { type: 'checkbox', checked: selected.has(id), 'aria-label': 'Select ' + data.name, onchange: () => toggle(id) }) : null,
      h('button', { type: 'button', class: 'item', onclick: () => (selecting ? toggle(id) : viewItem(id, refresh).catch(fail)) },
        layout() === 'grid' && cardFace(data) ? cardFace(data)
          : h('span', { class: 'avatar ' + (mod === 'passwords' ? colour(data.name) : '') }, mod === 'passwords' ? data.name.slice(0, 1).toUpperCase() : icon(GLYPH[mod], 19)),
        h('span', { class: 'grow' }, h('strong', {}, data.name),
          h('small', {}, [data.category, data.folder, data.fields.username].filter(Boolean).join(' · ')))),
      data.sensitive ? badge('Locked') : null, expiryBadge(data),
      data.favorite ? h('span', { class: 'star', title: 'Favourite' }, '★') : null,
      selecting ? null : h('span', { class: 'quick row' }, data.fields.username ? quickCopy('User', data.fields.username) : null,
        data.fields.password ? quickCopy('Password', data.fields.password) : null))].filter(Boolean); })
      : [empty(all().length ? 'No matches' : `No ${cfg.noun}s yet`,
        all().length ? 'Try a different filter.' : 'Everything you add is encrypted in this browser before it is saved.',
        all().length ? null : add(), GLYPH[mod])]));
    markOpen();
    drawBulk();
  };

  const select = (label, key, options) => h('select', { 'aria-label': label, onchange: (e) => { state[key] = e.target.value; draw(); } },
    h('option', { value: '' }, label), options.map((o) => h('option', { value: o, selected: state[key] === o }, o)));
  draw();
  placeholder();
  // Show the last open record again, or the first one. Sensitive notes always wait for a click.
  queueMicrotask(() => {
    const id = state.open && S.items.has(state.open) ? state.open : visible[0]?.id;
    if (id && !openId && !S.items.get(id).data.sensitive) openPane(id);
  });
  if (openId && S.items.has(openId)) {
    window.history.replaceState(null, '', '#/' + mod); // so a refresh does not reopen it
    queueMicrotask(() => viewItem(openId, refresh).catch(fail));
  }

  const layoutButton = button(layout() === 'grid' ? 'List view' : 'Grid view', async () => {
    localStorage.setItem('layout', layout() === 'grid' ? 'list' : 'grid'); // a display preference, not vault data
    layoutButton.textContent = layout() === 'grid' ? 'List view' : 'Grid view';
    draw();
  }, 'ghost');

  return h('div', { class: 'k-' + mod + (all().length ? '' : ' bare') },
    cfg.note ? h('p', { class: 'notice' }, cfg.note) : null,
    mod === 'identity' ? identityOverview(refresh) : null,
    h('div', { class: 'toolbar filters' },
      h('input', { type: 'search', placeholder: `Filter ${cfg.noun}s`, 'aria-label': 'Filter', value: state.query, oninput: (e) => { state.query = e.target.value.toLowerCase(); draw(); } }),
      select('All categories', 'category', cfg.categories),
      folders.length ? select('All folders', 'folder', folders) : null,
      h('select', { 'aria-label': 'Sort by', onchange: (e) => { state.sort = e.target.value; draw(); } },
        [['name', 'Sort: name'], ['recent', 'Sort: recently changed'], cfg.expiry ? ['expiry', 'Sort: expiry date'] : null]
          .filter(Boolean).map(([value, label]) => h('option', { value, selected: state.sort === value }, label))),
      h('label', { class: 'inline' }, h('input', { type: 'checkbox', checked: state.favorite, onchange: (e) => { state.favorite = e.target.checked; draw(); } }), 'Favourites')),
    h('div', { class: 'toolbar' },
      all().length ? [button('Select', async () => { selecting = !selecting; selected.clear(); draw(); }, 'ghost'), layoutButton] : null,
      h('span', { class: 'grow' }),
      mod === 'passwords' ? [button('Import', async () => importDialog(refresh)), button('Generator', async () => generator())] : null,
      add()),
    bulk, h('div', { class: 'master' }, h('div', {}, results), pane));
}

function moveDialog(items, refresh) {
  const folders = [...new Set([...S.items.values()].map((i) => i.data.folder).filter(Boolean))].sort();
  const m = modal('Move to folder', form([
    field('Folder name (leave empty for none)', h('input', { name: 'folder', list: 'move-folders', maxLength: 60, autofocus: true })),
    h('datalist', { id: 'move-folders' }, folders.map((x) => h('option', { value: x }))),
  ], 'Move', async (v) => {
    for (const item of items) await saveItem({ ...item.data, folder: v.folder.trim() }, item.id);
    m.close(); toast(`Moved ${items.length}`); refresh();
  }));
}

function identityOverview(refresh) {
  const records = identityStatus(S.items.values());
  if (!records.length) return null;
  const incomplete = records.filter((r) => r.missing.length);
  const soon = records.filter((r) => r.item.data.expiry && daysUntil(r.item.data.expiry) <= (r.item.data.remindDays || 90));
  const line = (r, text) => h('button', { type: 'button', class: 'link', onclick: () => viewItem(r.item.id, refresh).catch(fail) }, `${r.item.data.name}: ${text}`);
  return h('div', { class: 'card' }, h('div', { class: 'row wrap' }, h('h3', { class: 'grow' }, 'Identity overview'),
    badge(`${records.length} saved`), badge(`${incomplete.length} incomplete`, incomplete.length ? 'amber' : 'green'),
    badge(`${soon.length} expiring`, soon.length ? 'amber' : 'green')),
  incomplete.map((r) => line(r, 'missing ' + r.missing.join(', '))),
  soon.map((r) => line(r, daysUntil(r.item.data.expiry) < 0 ? 'expired' : `expires in ${daysUntil(r.item.data.expiry)} days`)));
}

// ---------- import ----------
function importDialog(refresh) {
  const file = h('input', { type: 'file', accept: '.csv,text/csv', name: 'file', required: true });
  const m = modal('Import passwords', [
    h('p', {}, 'Choose a CSV exported from Chrome, Edge, Firefox, Safari, Bitwarden, LastPass or 1Password. It is read here in your browser and each entry is encrypted before saving.'),
    h('p', { class: 'notice' }, 'The CSV holds your passwords as plain text. Delete it, and empty the Trash, after importing.'),
    form(field('CSV file', file), 'Import', async () => {
      const chosen = file.files[0];
      if (chosen.size > 3 * 1024 * 1024) throw new Error('That file is too large');
      const rows = loginsFromCsv(await chosen.text());
      const key = (url, user, password) => JSON.stringify([url, user, password]);
      const have = new Set(list(S.items.values(), 'password').map(({ data }) => key(data.fields.url || '', data.fields.username || '', data.fields.password || '')));
      let added = 0;
      for (const x of rows) {
        if (have.has(key(x.url, x.username, x.password))) continue;
        have.add(key(x.url, x.username, x.password));
        const fields = Object.fromEntries(Object.entries({ username: x.username, password: x.password, url: x.url, totp: x.totp }).filter(([, val]) => val));
        await saveItem({ type: 'password', name: x.name, category: 'Website', folder: 'Imported', tags: [], fields, notes: x.notes, files: [], passwordUpdatedAt: Date.now() / 1000 });
        added++;
      }
      m.close(); toast(`Imported ${added}; ${rows.length - added} duplicates skipped`); refresh();
    }),
  ]);
}

// ---------- detail ----------
function secretRow(label, value, multiline) {
  const shown = h(multiline ? 'pre' : 'code', {}, multiline ? '••••••' : mask(value));
  let visible = false;
  return row(label, shown,
    button('Show', async () => {
      visible = !visible;
      shown.textContent = visible ? value : multiline ? '••••••' : mask(value);
    }, 'ghost'),
    button('Copy', () => copy(value, label), 'ghost'));
}
function totpRow(secret) {
  const code = h('span', { class: 'totp' }, '······'), left = h('small', {});
  let current = '';
  const tick = async () => {
    try {
      const now = await totpCode(secret);
      current = now.code;
      code.textContent = current.replace(/(\d{3})(?=\d)/, '$1 ');
      left.textContent = `new code in ${now.left}s`;
    } catch { code.textContent = 'Invalid key'; }
  };
  tick();
  const timer = setInterval(() => (code.isConnected ? tick() : clearInterval(timer)), 1000);
  return row('One-time code', h('div', {}, code, left), button('Copy', () => copy(current, 'Code'), 'ghost'));
}

const row = (label, value, ...actions) => h('div', { class: 'detail' }, h('span', {}, label), h('div', {}, value), h('div', { class: 'row' }, actions));

async function preview(file, url) {
  const bytes = await openFile(file, url);
  let body;
  if (file.mime.startsWith('image/')) body = h('img', { src: blobUrl(bytes, file.mime), alt: file.name });
  else if (file.mime === 'application/pdf') body = h('iframe', { src: blobUrl(bytes, file.mime), title: file.name });
  else if (file.mime === 'text/plain') body = h('pre', {}, new TextDecoder().decode(bytes.subarray(0, 200000)));
  else body = h('p', {}, 'No preview for this file type. Download it to open it.');
  modal(file.name, body, { wide: true });
}
export async function download(file, url) {
  const bytes = await openFile(file, url);
  h('a', { href: blobUrl(bytes, 'application/octet-stream'), download: file.name }).click();
}

export function detailBody(data, { fileUrl } = {}) {
  const mod = moduleOf(data);
  const out = [h('div', { class: 'row wrap' }, badge(data.category), data.folder ? badge('📁 ' + data.folder) : null,
    (data.tags || []).map((t) => badge('#' + t)), expiryBadge(data))];
  for (const def of fieldsFor(mod, data.category)) {
    const value = data.fields[def.k];
    if (def.kind === 'check') { out.push(row(def.label, value ? 'Yes (as recorded by you)' : 'No / not recorded')); continue; }
    if (!value) continue;
    if (def.kind === 'totp') out.push(totpRow(value));
    else if (['password', 'secret'].includes(def.kind)) out.push(secretRow(def.label, value));
    else if (def.kind === 'secretarea') out.push(secretRow(def.label, value, true));
    else if (def.kind === 'markdown') out.push(markdown(value));
    else if (def.kind === 'url') out.push(row(def.label, h('a', { href: /^https?:/i.test(value) ? value : null, target: '_blank', rel: 'noopener noreferrer' }, value)));
    else out.push(row(def.label, h('span', { class: 'pre' }, value), button('Copy', () => copy(value, def.label), 'ghost')));
  }
  if (data.expiry) out.push(row('Expiry date', data.expiry));
  if (data.notes) out.push(row('Notes', h('span', { class: 'pre' }, data.notes)));
  for (const file of data.files || []) {
    const url = fileUrl?.(file);
    out.push(row('Attachment', `${file.name} (${Math.ceil(file.size / 1024)} KB)`,
      button('Preview', () => preview(file, url), 'ghost'), button('Download', () => download(file, url), 'ghost')));
  }
  return out;
}

const wideScreen = () => window.matchMedia('(min-width: 780px)').matches;

// Payment cards and identity records get a card face; numbers stay masked.
export function cardFace(data) {
  const f = data.fields, payment = data.type === 'financial' && data.category === 'Payment card';
  if (!payment && data.type !== 'identity') return null;
  const tone = 't' + ([...data.name].reduce((n, c) => n + c.charCodeAt(0), 0) % 4);
  const digits = (payment ? f.cardNumber : f.number) || '';
  const tail = digits.replace(/\s/g, '').slice(-4);
  return h('div', { class: 'face ' + tone },
    h('div', {}, h('small', {}, payment ? f.cardType || 'Card' : data.category), h('strong', {}, payment ? f.issuer || data.name : f.kind || data.name)),
    payment ? h('div', { class: 'chip' }) : null,
    h('div', { class: 'number' }, tail ? `•••• •••• ${tail}` : '••••'),
    h('div', { class: 'foot' }, h('span', {}, h('small', {}, payment ? 'Cardholder' : 'Name'), f.cardholder || f.fullName || '—'),
      h('span', {}, h('small', {}, 'Expires'), (payment ? f.cardExpiry : data.expiry) || '—')));
}

// Everything about one record, with its actions. `close` leaves the view.
function recordView(id, refresh, close) {
  const item = S.items.get(id), { data } = item, mod = moduleOf(data);
  const handle = { close };
  return h('div', { class: 'k-' + mod },
    h('div', { class: 'detail-head' }, h('span', { class: 'avatar big' }, mod === 'passwords' ? data.name.slice(0, 1).toUpperCase() : icon(GLYPH[mod], 26)),
      h('div', { class: 'grow' }, h('h2', {}, data.name), h('small', {}, `${MODULES[mod].title} · ${data.category}`)),
      h('button', { type: 'button', class: 'ghost star', 'aria-label': data.favorite ? 'Unfavourite' : 'Favourite', title: data.favorite ? 'Unfavourite' : 'Favourite',
        onclick: async () => { try { await saveItem({ ...data, favorite: !data.favorite }, id); close(true); refresh(); } catch (e) { fail(e); } } }, data.favorite ? '★' : '☆')),
    h('div', { class: 'actions' },
      button('Edit', async () => { close(true); editItem(mod, id, refresh); }, 'primary'),
      button('Share', async () => { const { shareDialog } = await import('./sharing.js'); close(true); shareDialog(item, refresh); }),
      button('History', () => showHistory(id, handle, refresh))),
    cardFace(data),
    h('div', { class: 'fields' }, detailBody(data)),
    h('p', { class: 'muted' }, `Created ${date(data.createdAt)} · Modified ${dateTime(data.updatedAt)}`,
      data.type === 'password' ? ` · Password changed ${date(data.passwordUpdatedAt)}` : ''),
    button('Delete permanently', async () => {
      if (!await confirmDialog('Delete permanently?', `“${data.name}”, its history and attachments will be erased. This cannot be undone. Backups you downloaded earlier still contain it.`)) return;
      await deleteItem(id); close(); toast('Deleted'); refresh();
    }, 'danger'));
}

let showInPane = null; // set by the module page that is currently on screen

export async function viewItem(id, refresh) {
  const item = S.items.get(id);
  if (!item) return;
  if (item.data.sensitive) (await confirmIdentity(`“${item.data.name}” is a sensitive note. Enter your master password to reveal it.`)).fill(0);
  if (showInPane?.(id)) return;
  let m;
  m = modal(item.data.name, h('div', {}), { wide: true });
  m.el.querySelector('.body').replaceChildren(recordView(id, refresh, () => m.close()));
}

async function showHistory(id, parent, refresh) {
  const versions = await history(id);
  const current = S.items.get(id).data;
  const m = modal('Version history', [
    versions.length ? versions.map((v) => h('div', { class: 'detail' }, h('span', {}, 'Version ' + v.revision),
      h('div', {}, `${v.data.name} · saved ${dateTime(v.created)}`),
      button('Restore', async () => {
        // Keep current attachments: deleted files cannot be brought back by an old version.
        await saveItem({ ...v.data, files: current.files, oldFiles: current.oldFiles }, id);
        m.close(); parent.close(); toast('Version restored'); refresh();
      }, 'ghost'))) : h('p', {}, 'No earlier versions yet. The last 20 are kept.'),
    (current.oldFiles || []).length ? h('h3', {}, 'Replaced files') : null,
    (current.oldFiles || []).map((file) => h('div', { class: 'detail' }, h('span', {}, date(file.uploaded)), h('div', {}, file.name),
      h('div', { class: 'row' }, button('Download', () => download(file), 'ghost'),
        button('Delete', async () => {
          if (!await confirmDialog('Delete this file?', `${file.name} will be erased permanently.`)) return;
          await api('DELETE', '/api/files/' + file.id);
          await saveItem({ ...current, oldFiles: current.oldFiles.filter((x) => x.id !== file.id) }, id);
          m.close(); parent.close(); refresh();
        }, 'ghost')))),
  ], { wide: true });
}

// ---------- editor ----------
export function editItem(mod, id, refresh) {
  const cfg = MODULES[mod];
  const old = id ? S.items.get(id).data : { type: cfg.type, name: '', category: cfg.categories[0], fields: {}, files: [], tags: [] };
  let keep = [...(old.files || [])];
  let dirty = false;
  const values = { ...old.fields };
  const dynamic = h('div', {});

  const input = (def) => {
    const common = { name: 'f_' + def.k, value: values[def.k] || '', oninput: (e) => { values[def.k] = e.target.value; } };
    if (def.kind === 'check') {
      return h('label', { class: 'inline' }, h('input', { type: 'checkbox', checked: !!values[def.k], onchange: (e) => { values[def.k] = e.target.checked; } }), def.label);
    }
    if (def.kind === 'select') {
      values[def.k] ||= def.options[0];
      return field(def.label, h('select', { ...common, value: null, onchange: common.oninput },
        def.options.map((o) => h('option', { value: o, selected: values[def.k] === o }, o))));
    }
    if (['textarea', 'secretarea'].includes(def.kind)) return field(def.label, h('textarea', { ...common, rows: 4, spellcheck: false }));
    if (def.kind === 'markdown') return markdownEditor(def, common);
    const el = h('input', { ...common, type: ['password', 'secret', 'totp'].includes(def.kind) ? 'password' : def.kind === 'date' ? 'date' : 'text', autocomplete: 'off', spellcheck: false });
    if (!['password', 'secret', 'totp'].includes(def.kind)) return field(def.label, el);
    const bar = meter();
    const rate = () => { if (def.kind === 'password') bar.set(el.value); };
    el.addEventListener('input', rate); rate();
    return h('div', { class: 'field' }, h('span', {}, def.label), h('div', { class: 'row' }, el,
      button('Show', async () => { el.type = el.type === 'password' ? 'text' : 'password'; }, 'ghost'),
      def.kind === 'password' ? button('Generate', async () => generator((v) => { el.value = values[def.k] = v; dirty = true; rate(); })) : null),
      bar.el, def.hint ? h('small', {}, def.hint) : null);
  };
  const drawFields = (category) => dynamic.replaceChildren(...fieldsFor(mod, category).map(input));
  drawFields(old.category);

  const attachments = h('div', {});
  let chosen = [];
  const drawFiles = () => attachments.replaceChildren(
    ...keep.map((file) => h('div', { class: 'row' }, h('span', { class: 'grow' }, file.name),
      button('Replace/remove', async () => { keep = keep.filter((x) => x !== file); dirty = true; drawFiles(); }, 'ghost'))),
    ...chosen.map((file) => h('div', { class: 'row' }, badge('new', 'green'), h('span', { class: 'grow' }, file.name),
      button('Remove', async () => { chosen = chosen.filter((x) => x !== file); drawFiles(); }, 'ghost'))));
  drawFiles();
  const addFiles = async (files) => {
    for (const file of files) {
      try { await checkFile(file); chosen.push(file); dirty = true; } catch (e) { fail(e); }
    }
    drawFiles();
    const name = document.querySelector('dialog input[name=name]');
    if (name && !name.value && chosen[0]) name.value = chosen[0].name.replace(/\.[^.]+$/, '').slice(0, 120);
  };
  const picker = h('input', { type: 'file', multiple: true, accept: ACCEPT, onchange: (e) => { addFiles([...e.target.files]); e.target.value = ''; } });
  const drop = h('div', {
    class: 'drop',
    ondragover: (e) => { e.preventDefault(); drop.classList.add('over'); },
    ondragleave: () => drop.classList.remove('over'),
    ondrop: (e) => { e.preventDefault(); drop.classList.remove('over'); addFiles([...e.dataTransfer.files]); },
  }, icon('upload', 22), h('div', {}, 'Drop files here, or choose them'), picker);
  const text = (name, value, extra = {}) => h('input', { name, value: value || '', ...extra });
  const folders = [...new Set([...S.items.values()].map((i) => i.data.folder).filter(Boolean))].sort();

  const m = modal(id ? `Edit ${cfg.noun}` : `Add ${cfg.noun}`, form([
    field(cfg.nameLabel, text('name', old.name, { required: true, maxLength: 120 })),
    h('div', { class: 'grid2' },
      field('Category', h('select', { name: 'category', onchange: (e) => drawFields(e.target.value) },
        cfg.categories.map((c) => h('option', { value: c, selected: c === old.category }, c)))),
      field('Folder', h('div', {}, text('folder', old.folder, { maxLength: 60, list: 'folders' }), h('datalist', { id: 'folders' }, folders.map((x) => h('option', { value: x })))))),
    dynamic,
    cfg.expiry ? h('div', { class: 'grid2' }, field('Expiry date (optional)', text('expiry', old.expiry, { type: 'date' })),
      field('Remind me', h('select', { name: 'remindDays' }, [30, 90, 180, 365].map((d) => h('option', { value: d, selected: d === (old.remindDays || 90) }, `${d} days before`))))) : null,
    cfg.files ? h('div', { class: 'field' }, h('span', {}, 'Attachments (max 15 MB each)'), attachments, drop,
      h('small', {}, 'Encrypted before upload. Files are type-checked but not malware-scanned.')) : null,
    cfg.type !== 'note' ? field('Notes', h('textarea', { name: 'notes', rows: 3, value: old.notes || '' })) : null,
    field('Tags (comma separated)', text('tags', (old.tags || []).join(', '))),
    cfg.sensitive ? h('label', { class: 'inline' }, h('input', { type: 'checkbox', name: 'sensitive', checked: !!old.sensitive }), 'Sensitive: ask for my master password before revealing') : null,
  ], 'Save encrypted', async (v) => {
    if (!v.name.trim()) throw new Error('A name is required');
    const fields = {};
    for (const def of fieldsFor(mod, v.category)) {
      const value = values[def.k];
      if (value && def.check) { const problem = def.check(value); if (problem) throw new Error(`${def.label}: ${problem}`); }
      if (value) fields[def.k] = value;
    }
    const added = [];
    // If anything fails, remove what was already uploaded so nothing is left orphaned.
    const undo = async () => { for (const f of added) await api('DELETE', '/api/files/' + f.id).catch(() => {}); };
    try { for (const file of chosen) added.push(await uploadFile(file)); }
    catch (e) { await undo(); throw e; }
    const removed = (old.files || []).filter((x) => !keep.includes(x));
    const passwordChanged = fields.password !== old.fields.password;
    try { await saveItem({
      ...old, remindDays: Number(v.remindDays) || undefined, name: v.name.trim(), category: v.category, folder: (v.folder || '').trim(), notes: v.notes || '', expiry: v.expiry || '',
      tags: (v.tags || '').split(',').map((t) => t.trim()).filter(Boolean), sensitive: v.sensitive === 'on', fields,
      files: [...keep, ...added], oldFiles: [...removed, ...(old.oldFiles || [])],
      passwordUpdatedAt: cfg.type === 'password' && passwordChanged ? Date.now() / 1000 : old.passwordUpdatedAt,
      breach: passwordChanged ? undefined : old.breach,
    }, id || undefined); } catch (e) { await undo(); throw e; }
    dirty = false; m.close(); toast('Saved'); refresh();
  }), { wide: true, guard: () => (dirty ? 'Your unsaved changes will be lost.' : '') });
  m.el.addEventListener('input', (e) => { if (e.target.type !== 'file') dirty = true; });
  m.el.addEventListener('change', (e) => { if (e.target.type !== 'file') dirty = true; });
}

function markdownEditor(def, common) {
  const area = h('textarea', { ...common, rows: 12 });
  const view = h('div', { class: 'preview', hidden: true });
  const wrap = (before, after = before) => {
    const { selectionStart: a, selectionEnd: b, value } = area;
    area.value = value.slice(0, a) + before + value.slice(a, b) + after + value.slice(b);
    area.focus(); area.setSelectionRange(a + before.length, b + before.length);
    area.dispatchEvent(new Event('input'));
  };
  return h('div', { class: 'field' }, h('span', {}, def.label),
    h('div', { class: 'row wrap' },
      [['B', '**'], ['I', '*'], ['Code', '`']].map(([l, s]) => button(l, async () => wrap(s), 'ghost')),
      button('Heading', async () => wrap('\n## ', ''), 'ghost'), button('List', async () => wrap('\n- ', ''), 'ghost'),
      button('Preview', async () => {
        view.hidden = !view.hidden; area.hidden = !view.hidden;
        view.replaceChildren(markdown(area.value));
      }, 'ghost')),
    area, view);
}

// ---------- generator ----------
export function generator(use) {
  const output = h('input', { readOnly: true, class: 'generated', 'aria-label': 'Generated value' });
  const info = h('small', { 'aria-live': 'polite' });
  const mode = h('select', { 'aria-label': 'Type' }, h('option', { value: 'password' }, 'Random password'), h('option', { value: 'phrase' }, 'Passphrase'));
  const length = h('input', { type: 'number', min: 8, max: 128, value: 20 });
  const count = h('input', { type: 'number', min: 4, max: 12, value: 6 });
  const slider = h('input', { type: 'range', min: 8, max: 64, value: 20, 'aria-label': 'Length slider', oninput: () => { length.value = slider.value; run(); } });
  length.addEventListener('input', () => { slider.value = length.value; });
  const exclude = h('input', { placeholder: 'e.g. O0l1' });
  const checks = Object.entries({ upper: 'Uppercase', lower: 'Lowercase', digits: 'Numbers', symbols: 'Special' })
    .map(([k, label]) => [k, h('input', { type: 'checkbox', checked: true }), label]);
  const passwordOpts = h('div', {}, field('Length', h('div', { class: 'row' }, slider, h('div', { class: 'narrow' }, length))),
    h('div', { class: 'row wrap' }, checks.map(([, box, label]) => h('label', { class: 'inline' }, box, label))), field('Exclude characters', exclude));
  const phraseOpts = h('div', { hidden: true }, field('Number of words', count));

  const run = async () => {
    const phrase = mode.value === 'phrase';
    passwordOpts.hidden = phrase; phraseOpts.hidden = !phrase;
    try {
      const made = phrase ? C.generatePassphrase(Math.min(12, Math.max(4, +count.value || 6)))
        : C.generatePassword({ length: Math.min(128, Math.max(8, +length.value || 20)), sets: checks.filter(([, b]) => b.checked).map(([k]) => k), exclude: exclude.value });
      output.value = made.value;
      info.textContent = `About ${made.entropy} bits of entropy (${C.strength(made.value).label}).`;
    } catch (e) { output.value = ''; info.textContent = e.message; }
  };
  for (const el of [mode, length, count, exclude, ...checks.map((c) => c[1])]) el.addEventListener('change', () => run().catch(fail));

  const m = modal('Password generator', [field('Type', mode), passwordOpts, phraseOpts, output, info,
    h('div', { class: 'row end' }, button('Regenerate', run), button('Copy', () => copy(output.value, 'Password')),
      use ? button('Use this', async () => { if (output.value) { use(output.value); m.close(); } }, 'primary') : null)]);
  run();
}

// ---------- password health ----------
export function healthPanel(refresh) {
  const health = passwordHealth(S.items.values());
  const group = (title, tag, entries) => h('div', { class: 'card' },
    h('h3', {}, `${title} `, badge(String(entries.length), entries.length ? 'amber' : 'green')), h('small', {}, tag),
    entries.map((i) => h('button', { type: 'button', class: 'link', onclick: () => viewItem(i.id, refresh) }, i.data.name)));
  return h('div', {},
    h('div', { class: 'card' }, h('div', { class: 'row wrap' },
      h('div', { class: 'bignum' }, health.score === null ? '—' : String(health.score)),
      h('div', { class: 'grow' }, h('h3', {}, 'Password Health Score'),
        h('small', {}, 'Average per entry of 100, minus: breached or missing 100, reused 50, weak 40, over a year old 15, no 2FA 10.')),
      button('Check for breaches', async () => {
        if (!await confirmDialog('Contact Have I Been Pwned?', 'For each password, only the first 5 characters of its SHA-1 hash are sent to api.pwnedpasswords.com. Passwords never leave this browser. The service will see your IP address.', 'Check')) return;
        for (const item of list(S.items.values(), 'password')) {
          if (!item.data.fields.password) continue;
          const count = await C.breachCount(item.data.fields.password);
          await saveItem({ ...item.data, breach: { count, at: Date.now() / 1000 } }, item.id);
        }
        toast('Breach check complete'); refresh();
      }))),
    h('div', { class: 'grid3' },
      group('Breached', 'Verified: found in a known breach corpus (after you run the check)', health.compromised),
      group('Reused', 'Verified within this vault', health.reused),
      group('Weak', 'Estimate', health.weak),
      group('Missing', 'Verified', health.missing),
      group('Older than 1 year', 'Recommendation', health.old),
      group('No 2FA recorded', 'Based on what you ticked', health.no2fa)));
}
