// Expiry timeline and calendar export. Calendar files are built in the browser.
import { h, button, card, badge, empty, toast, fail } from './ui.js';
import { S } from './store.js';
import { MODULES, moduleOf } from './schema.js';
import { expiring } from './insights.js';
import { viewItem, editItem, blobUrl } from './vault.js';

const escapeText = (s) => s.replace(/\\/g, '\\\\').replace(/\r?\n/g, '\\n').replace(/([,;])/g, '\\$1');

// Calendar lines may be at most 75 bytes; longer ones continue on the next line after a space.
function fold(line) {
  const size = new TextEncoder();
  let out = '', used = 0;
  for (const ch of line) {
    const n = size.encode(ch).length;
    if (used + n > 73) { out += '\r\n '; used = 1; }
    out += ch;
    used += n;
  }
  return out;
}

export function calendar(entries, includeNames, now = new Date()) {
  const day = (iso) => iso.replace(/-/g, '');
  const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d+/, '');
  const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//DocVault//Reminders//EN'];
  for (const { item } of entries) {
    const { data, id } = item;
    const title = includeNames ? `${data.name} expires` : `A ${MODULES[moduleOf(data)].noun} expires (see DocVault)`;
    lines.push('BEGIN:VEVENT', `UID:${id}@docvault`, `DTSTAMP:${stamp}`, `DTSTART;VALUE=DATE:${day(data.expiry)}`,
      `SUMMARY:${escapeText(title)}`, 'BEGIN:VALARM', 'ACTION:DISPLAY', `DESCRIPTION:${escapeText(title)}`,
      `TRIGGER:-P${data.remindDays || 90}D`, 'END:VALARM', 'END:VEVENT');
  }
  lines.push('END:VCALENDAR');
  return lines.map(fold).join('\r\n') + '\r\n';
}

const GROUPS = [['Expired', (d) => d < 0, 'red'], ['Next 30 days', (d) => d >= 0 && d <= 30, 'red'],
  ['31 to 90 days', (d) => d > 30 && d <= 90, 'amber'], ['Later', (d) => d > 90, '']];

export function remindersPage(refresh) {
  const entries = expiring(S.items.values(), 36500);
  if (!entries.length) {
    return empty('No expiry dates yet', 'Add an expiry date to a passport, policy, card or note and it will appear here.', null, 'calendar');
  }
  const names = h('input', { type: 'checkbox' });
  const when = (iso) => new Date(iso + 'T12:00:00');
  return h('div', {},
    GROUPS.map(([title, match, tone]) => {
      const rows = entries.filter((e) => match(e.days));
      if (!rows.length) return null;
      return card(null, h('div', { class: 'row' }, h('h3', { class: 'grow' }, title), badge(String(rows.length), tone)),
        rows.map(({ item, days }) => h('div', { class: 'timeline' },
          h('div', { class: 'datechip ' + tone }, h('strong', {}, String(when(item.data.expiry).getDate())),
            h('small', {}, when(item.data.expiry).toLocaleDateString(undefined, { month: 'short', year: '2-digit' }))),
          h('button', { type: 'button', class: 'link grow', onclick: () => viewItem(item.id, refresh).catch(fail) },
            h('strong', {}, item.data.name), h('small', {}, ` · ${item.data.category} · ${days < 0 ? `${-days} days ago` : days === 0 ? 'today' : `in ${days} days`}`)),
          button('Update date', async () => editItem(moduleOf(item.data), item.id, refresh), 'ghost'))));
    }),
    card('Add to your calendar',
      h('p', { class: 'muted' }, 'DocVault cannot email you. Download these dates and import them into your calendar to be reminded even when the vault is closed.'),
      h('label', { class: 'inline' }, names, 'Include record names (your calendar provider will be able to read them)'),
      h('div', { class: 'row end' }, button('Download calendar file', async () => {
        const upcoming = entries.filter((e) => e.days >= 0);
        if (!upcoming.length) throw new Error('There are no upcoming dates to export');
        h('a', { href: blobUrl(calendar(upcoming, names.checked), 'application/octet-stream'), download: 'docvault-reminders.ics' }).click();
        toast(`Exported ${upcoming.length} reminder(s)`);
      }, 'primary'))));
}
