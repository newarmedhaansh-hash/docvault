// Minimal Markdown to DOM. Builds elements directly, so note text can never become markup or script.
import { h } from './ui.js';

function inline(text) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`|\[[^\]]+\]\(https?:\/\/[^\s)]+\))/g;
  let last = 0;
  for (const m of text.matchAll(re)) {
    out.push(text.slice(last, m.index));
    const t = m[0];
    if (t.startsWith('**')) out.push(h('strong', {}, t.slice(2, -2)));
    else if (t.startsWith('*')) out.push(h('em', {}, t.slice(1, -1)));
    else if (t.startsWith('`')) out.push(h('code', {}, t.slice(1, -1)));
    else {
      const [, label, url] = t.match(/\[([^\]]+)\]\(([^)]+)\)/);
      out.push(h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', title: url }, `${label} (${new URL(url).host})`));
    }
    last = m.index + t.length;
  }
  out.push(text.slice(last));
  return out;
}

export function markdown(source) {
  const root = h('div', { class: 'markdown' });
  let list = null, code = null;
  for (const line of String(source || '').split('\n')) {
    if (line.startsWith('```')) {
      if (code) { code = null; } else { code = h('code', {}); root.append(h('pre', {}, code)); list = null; }
      continue;
    }
    if (code) { code.append(line + '\n'); continue; }
    const bullet = line.match(/^\s*([-*]|\d+\.)\s+(.*)/);
    if (bullet) {
      const tag = /\d/.test(bullet[1]) ? 'ol' : 'ul';
      if (!list || list.tagName.toLowerCase() !== tag) { list = h(tag, {}); root.append(list); }
      list.append(h('li', {}, inline(bullet[2])));
      continue;
    }
    list = null;
    const head = line.match(/^(#{1,3})\s+(.*)/);
    if (head) root.append(h('h' + (head[1].length + 2), {}, inline(head[2])));
    else if (line.startsWith('> ')) root.append(h('blockquote', {}, inline(line.slice(2))));
    else if (line.trim()) root.append(h('p', {}, inline(line)));
  }
  return root;
}
