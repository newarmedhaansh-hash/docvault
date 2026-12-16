// Quick Access: search records and run actions from the keyboard.
import { h, copy, fail } from './ui.js';
import { icon } from './icons.js';
import { S } from './store.js';
import { MODULES, moduleOf } from './schema.js';
import { search, list } from './insights.js';
import { viewItem, editItem, generator, GLYPH } from './vault.js';

export function openPalette({ pages, refresh, lock, toggleTheme }) {
  if (document.querySelector('dialog')) return;
  const go = (id) => () => { location.hash = '#/' + id; };
  const actions = [
    ...Object.keys(MODULES).map((mod) => ({ label: `Add ${MODULES[mod].noun}`, hint: 'Action', glyph: 'plus', run: () => editItem(mod, null, refresh) })),
    { label: 'Generate a password', hint: 'Action', glyph: 'key', run: () => generator() },
    { label: 'Lock vault', hint: 'Action', glyph: 'lock', run: lock },
    { label: 'Switch light or dark', hint: 'Action', glyph: 'moon', run: toggleTheme },
    ...pages.map(([id, title, glyph]) => ({ label: title, hint: 'Go to', glyph, run: go(id) })),
  ];
  const record = (item) => {
    const mod = moduleOf(item.data);
    return { label: item.data.name, hint: `${MODULES[mod].title} · ${item.data.category}`, glyph: GLYPH[mod], kind: 'k-' + mod,
      password: item.data.fields.password, run: () => viewItem(item.id, refresh) };
  };
  const results = h('div', { class: 'list', role: 'listbox' });
  let found = [], at = 0;
  const dialog = h('dialog', { class: 'palette', 'aria-label': 'Quick access' });
  const close = () => { dialog.close(); dialog.remove(); };
  const run = (entry) => { close(); Promise.resolve(entry.run()).catch(fail); };
  const draw = () => {
    results.replaceChildren(...(found.length ? found.map((e, i) => h('button', { type: 'button', class: i === at ? 'selected' : '', onclick: () => run(e) },
      h('span', { class: 'glyph ' + (e.kind || '') }, icon(e.glyph, 16)), h('span', { class: 'grow' }, e.label, h('small', {}, e.hint))))
      : [h('p', { class: 'muted' }, 'No matches')]));
    results.querySelector('.selected')?.scrollIntoView({ block: 'nearest' });
  };
  const update = (query) => {
    const q = query.trim().toLowerCase();
    found = q
      ? [...search(S.items.values(), q).slice(0, 8).map(record), ...actions.filter((a) => a.label.toLowerCase().includes(q))]
      : [...list(S.items.values()).sort((a, b) => (!!b.data.favorite - !!a.data.favorite) || b.data.updatedAt - a.data.updatedAt).slice(0, 4).map(record), ...actions];
    at = 0;
    draw();
  };
  const input = h('input', {
    type: 'search', placeholder: 'Search records or type a command', 'aria-label': 'Search records or type a command', autocomplete: 'off',
    oninput: (e) => update(e.target.value),
    onkeydown: (e) => {
      if (e.key === 'Escape') { e.preventDefault(); close(); }
      else if (e.key === 'Enter' && found[at]) {
        e.preventDefault();
        if ((e.metaKey || e.ctrlKey) && found[at].password) { const { password } = found[at]; close(); copy(password, 'Password').catch(fail); }
        else run(found[at]);
      } else if (['ArrowDown', 'ArrowUp'].includes(e.key) && found.length) {
        e.preventDefault();
        at = (at + (e.key === 'ArrowDown' ? 1 : found.length - 1)) % found.length;
        draw();
      }
    },
  });
  dialog.append(input, results, h('footer', {}, h('span', {}, h('kbd', {}, '↑↓'), ' move'), h('span', {}, h('kbd', {}, '↵'), ' open'),
    h('span', {}, h('kbd', {}, '⌘↵'), ' copy password'), h('span', {}, h('kbd', {}, 'esc'), ' close')));
  dialog.addEventListener('click', (e) => { if (e.target === dialog) close(); });
  dialog.addEventListener('cancel', (e) => { e.preventDefault(); close(); });
  document.body.append(dialog);
  update('');
  dialog.showModal();
  input.focus();
}
