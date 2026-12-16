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

// Sign-in provider marks.
const GOOGLE = [
  ['#4285F4', 'M45.12 24.5c0-1.56-.14-3.06-.4-4.5H24v8.51h11.84c-.51 2.75-2.06 5.08-4.39 6.64v5.52h7.11c4.16-3.83 6.56-9.47 6.56-16.17z'],
  ['#34A853', 'M24 46c5.94 0 10.92-1.97 14.56-5.33l-7.11-5.52c-1.97 1.32-4.49 2.1-7.45 2.1-5.73 0-10.58-3.87-12.31-9.07H4.34v5.7C7.96 41.07 15.4 46 24 46z'],
  ['#FBBC05', 'M11.69 28.18C11.25 26.86 11 25.45 11 24s.25-2.86.69-4.18v-5.7H4.34C2.85 17.09 2 20.45 2 24s.85 6.91 2.34 9.88l7.35-5.7z'],
  ['#EA4335', 'M24 10.75c3.23 0 6.13 1.11 8.41 3.29l6.31-6.31C34.91 4.18 29.93 2 24 2 15.4 2 7.96 6.93 4.34 14.12l7.35 5.7c1.73-5.2 6.58-9.07 12.31-9.07z'],
];
const APPLE = 'M16.37 12.7c.02 2.6 2.28 3.46 2.3 3.47-.02.06-.36 1.24-1.19 2.45-.72 1.05-1.46 2.09-2.63 2.11-1.15.02-1.52-.68-2.84-.68s-1.73.66-2.81.7c-1.13.04-1.99-1.13-2.71-2.17-1.48-2.14-2.61-6.04-1.09-8.68.75-1.31 2.1-2.14 3.56-2.16 1.11-.02 2.16.75 2.84.75s1.96-.92 3.3-.79c.56.02 2.14.23 3.15 1.71-.08.05-1.88 1.1-1.88 3.29zM14.2 6.3c.6-.73 1.01-1.74.9-2.75-.87.04-1.92.58-2.54 1.31-.56.65-1.05 1.68-.92 2.67.97.07 1.96-.49 2.56-1.23z';
export const providerMark = (name) => (name === 'google'
  ? svg('svg', { viewBox: '0 0 48 48', width: 20, height: 20, 'aria-hidden': 'true' }, ...GOOGLE.map(([fill, d]) => svg('path', { fill, d })))
  : svg('svg', { viewBox: '0 0 24 24', width: 21, height: 21, 'aria-hidden': 'true', fill: 'currentColor' }, svg('path', { d: APPLE })));
