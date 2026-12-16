// Small DOM helpers. Text is always inserted as text nodes: no innerHTML anywhere in the app.
import { strength } from './crypto.js';
import { icon } from './icons.js';
export function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k in el && k !== 'list') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

export const $ = (sel, root = document) => root.querySelector(sel);

export function toast(message, bad, ms) {
  const el = h('div', { class: 'toast' + (bad ? ' bad' : ''), role: bad ? 'alert' : 'status' }, message);
  $('#toasts').append(el);
  setTimeout(() => el.remove(), ms || (bad ? 6000 : 3000));
  return el;
}

export const fail = (error) => {
  if (error.message === 'Cancelled') return; // the user closed a confirmation
  console.warn(error.name);
  toast(error.message || 'Something went wrong', true);
};

// Runs an async action from a button, with a loading state and error reporting.
export function button(label, action, cls = '') {
  return h('button', {
    type: 'button', class: cls,
    onclick: async (e) => {
      const b = e.currentTarget;
      b.disabled = true; b.classList.add('busy');
      try { await action(); } catch (err) { fail(err); }
      b.disabled = false; b.classList.remove('busy');
    },
  }, label);
}

// `guard` returns a question to ask before discarding, or nothing to close straight away.
export function modal(title, body, { wide, sticky, guard } = {}) {
  const dialog = h('dialog', { class: [wide ? 'wide' : '', sticky ? 'sticky' : ''].join(' ').trim() });
  const close = () => { dialog.close(); dialog.remove(); };
  const requestClose = async () => {
    const question = guard?.();
    if (!question || await confirmDialog('Are you sure?', question, 'Close anyway')) close();
  };
  dialog.append(
    h('header', {}, h('h2', {}, title), h('button', { type: 'button', class: 'ghost', 'aria-label': 'Close', onclick: requestClose }, '✕')),
    h('div', { class: 'body' }, body));
  dialog.addEventListener('cancel', (e) => { e.preventDefault(); requestClose(); });
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
  return { close, el: dialog };
}

export function meter() {
  const bars = h('div', { class: 'meter' }, h('i'), h('i'), h('i'), h('i'));
  const text = h('small', { 'aria-live': 'polite' });
  const el = h('div', {}, bars, text);
  el.hidden = true;
  return {
    el,
    set(password) {
      const s = strength(password);
      el.hidden = !password;
      bars.className = 'meter s' + s.score;
      text.textContent = `Estimated strength: ${s.label} (about ${s.bits} bits)`;
    },
  };
}

export function confirmDialog(title, message, action = 'Delete') {
  return new Promise((resolve) => {
    let answer = false;
    const m = modal(title, [
      h('p', {}, message),
      h('div', { class: 'row end' },
        h('button', { type: 'button', onclick: () => m.close() }, 'Cancel'),
        h('button', { type: 'button', class: 'danger', onclick: () => { answer = true; m.close(); } }, action)),
    ]);
    m.el.addEventListener('close', () => resolve(answer));
  });
}

// A form whose submit handler gets the values; errors show inside the form.
export function form(fields, submitLabel, onSubmit) {
  const error = h('p', { class: 'error', role: 'alert' });
  const submit = h('button', { type: 'submit', class: 'primary' }, submitLabel);
  return h('form', {
    autocomplete: 'off',
    onsubmit: async (e) => {
      e.preventDefault();
      error.textContent = ''; submit.disabled = true; submit.classList.add('busy');
      try { await onSubmit(Object.fromEntries(new FormData(e.target)), e.target); }
      catch (err) { error.textContent = err.message || 'Something went wrong'; }
      submit.disabled = false; submit.classList.remove('busy');
    },
  }, fields, error, h('div', { class: 'row end' }, submit));
}

export const field = (label, input, hint) =>
  h('label', { class: 'field' }, h('span', {}, label), input, hint ? h('small', {}, hint) : null);

let copied = null;
export async function copy(value, label = 'Value') {
  await navigator.clipboard.writeText(value);
  copied = value;
  toast(label + ' copied. Clipboard clears in 30 seconds while this tab is focused.');
  setTimeout(() => clearClipboard(value), 30000);
}
export async function clearClipboard(only) {
  if (!copied || (only && copied !== only)) return;
  copied = null;
  try { await navigator.clipboard.writeText(''); } catch { /* browser refused: tab not focused */ }
}

export const date = (ts) => (ts ? new Date(ts * 1000).toLocaleDateString(undefined, { dateStyle: 'medium' }) : 'Never');
export const dateTime = (ts) => (ts ? new Date(ts * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : 'Never');
export const badge = (text, tone = '') => h('span', { class: 'badge ' + tone }, text);
export const card = (title, ...body) => h('section', { class: 'card' }, title ? h('h3', {}, title) : null, body);
export const empty = (title, text, action, glyph = 'shield') => h('div', { class: 'empty' }, h('div', { class: 'tile' }, icon(glyph, 26)), h('h3', {}, title), h('p', {}, text), action);
