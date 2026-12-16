// Line icons drawn as inline SVG elements (works under the strict content security policy).
const P = {
  shield: 'M12 3 4 6v6c0 4.5 3.4 7.8 8 9 4.600-1.200 8-4.500 8-9V6z|M9 12l2 2 4-4',
  home: 'M4 11 12 4l8 7|M6 10v10h12V10|M10 20v-5h4v5',
  key: 'M14.500 4a5.500 5.500 0 1 0 0 11 5.500 5.500 0 0 0 0-11z|M10.500 13.500 4 20|M6.500 17.500l2 2',
  file: 'M6 3h8l5 5v13H6z|M14 3v5h5|M9 13h6|M9 17h6',
  id: 'M3 5h18v14H3z|M8.500 9a2 2 0 1 0 .010 0z|M5.500 16c.500-2 5.500-2 6 0|M14 10h4|M14 14h4',
  card: 'M3 6h18v12H3z|M3 10h18|M6 15h4',
  note: 'M5 3h14v18H5z|M8 8h8|M8 12h8|M8 16h5',
  lifebuoy: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z|M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z|M5.600 5.600l3.600 3.600|M18.400 5.600l-3.600 3.600|M5.600 18.400l3.600-3.600|M18.400 18.400l-3.600-3.600',
  activity: 'M3 12h4l3-7 4 14 3-7h4',
  share: 'M17 3a3 3 0 1 0 0 6 3 3 0 0 0 0-6z|M6 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z|M17 15a3 3 0 1 0 0 6 3 3 0 0 0 0-6z|M8.700 10.700l5.600-3.300|M8.700 13.300l5.600 3.300',
  people: 'M9 5a3.500 3.500 0 1 0 0 7 3.500 3.500 0 0 0 0-7z|M3 20c0-6 12-6 12 0|M16 5.500a3 3 0 0 1 0 6|M17 15c3 .500 4 2.500 4 5',
  spark: 'M12 3l2 7 7 2-7 2-2 7-2-7-7-2 7-2z',
  settings: 'M4 7h9|M17 7h3|M15 5v4|M4 17h3|M11 17h9|M9 15v4',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z|M16 16l4 4',
  bell: 'M6 17v-6a6 6 0 0 1 12 0v6l2 2H4z|M10 21h4',
  moon: 'M20 14A8 8 0 0 1 10 4a8 8 0 1 0 10 10z',
  lock: 'M6 11h12v10H6z|M8.500 11V8a3.500 3.500 0 0 1 7 0v3',
  alert: 'M12 4 2.500 20h19z|M12 10v4|M12 17v.500',
  plus: 'M12 5v14|M5 12h14',
  copy: 'M9 9h11v11H9z|M15 9V4H4v11h5',
  user: 'M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8z|M4 21c0-7 16-7 16 0',
  upload: 'M12 16V4|M7 9l5-5 5 5|M4 16v4h16v-4',
  check: 'M5 12l5 5 9-10',
  calendar: 'M4 5h16v16H4z|M4 10h16|M8 3v4|M16 3v4',
};

const NS = 'http://www.w3.org/2000/svg';
export function svg(tag, attrs, ...children) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  el.append(...children);
  return el;
}

export function icon(name, size = 18) {
  return svg('svg', {
    viewBox: '0 0 24 24', width: size, height: size, fill: 'none', stroke: 'currentColor', 'stroke-width': 1.7,
    'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', class: 'icon',
  }, ...P[name].split('|').map((d) => svg('path', { d })));
}

export function ring(value, label) {
  const r = 52, c = 2 * Math.PI * r;
  const tone = value >= 80 ? 'good' : value >= 50 ? 'fair' : 'poor';
  return svg('svg', { viewBox: '0 0 128 128', width: 128, height: 128, class: 'ring ' + tone, role: 'img', 'aria-label': `${label}: ${value} out of 100` },
    svg('circle', { cx: 64, cy: 64, r, class: 'track' }),
    svg('circle', { cx: 64, cy: 64, r, class: 'value', 'stroke-dasharray': `${(c * value) / 100} ${c}`, transform: 'rotate(-90 64 64)' }),
    svg('text', { x: 64, y: 66, class: 'num' }, String(value)),
    svg('text', { x: 64, y: 86, class: 'sub' }, 'of 100'));
}
