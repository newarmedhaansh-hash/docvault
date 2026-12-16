import * as C from './crypto.js';
import { h, $, button, form, field, fail, toast, clearClipboard, badge, dateTime, card, meter, modal, confirmDialog } from './ui.js';
import { icon, providerMark } from './icons.js';
import { S, api, login, register, recover, unlock, loadItems } from './store.js';
import { MODULES, moduleOf } from './schema.js';
import { due, list } from './insights.js';
import { openPalette } from './palette.js';
import { startGuest, isGuest } from './store.js';
import { deviceEnabled, unlockWithDevice, forgetDevice } from './device.js';
import { modulePage, healthPanel, viewItem, revokeBlobs } from './vault.js';
import { remindersPage } from './reminders.js';
import { sharingPage, emergencyPage, recipientPage } from './sharing.js';
import { overviewPage, securityPage, recoveryChecklist, assistantPage, settingsPage, showRecoveryKey } from './pages.js';

const root = $('#app');
const NAV = [
  ['', [['overview', 'Overview', 'home', 'Your vault at a glance'],
    ['reminders', 'Reminders', 'calendar', 'Expiry dates and renewals']]],
  ['Vault', [['passwords', 'Password Manager', 'key', 'Logins, keys and authenticator codes'],
    ['documents', 'Document Vault', 'file', 'Encrypted files with expiry reminders'],
    ['identity', 'Identity Vault', 'id', 'Passports, IDs and addresses'],
    ['financial', 'Financial Vault', 'card', 'Accounts, cards, insurance and tax'],
    ['notes', 'Secure Notes', 'note', 'Private writing and instructions']]],
  ['Protection', [['recovery', 'Recovery Centre', 'lifebuoy', 'What you need if you are locked out'],
    ['security', 'Security Centre', 'activity', 'Sign-in protection, devices and activity'],
    ['sharing', 'Sharing Centre', 'share', 'Links you have created'],
    ['emergency', 'Emergency Access', 'people', 'Trusted contacts']]],
  ['More', [['assistant', 'Assistant', 'spark', 'Quick answers about your vault'],
    ['settings', 'Settings', 'settings', 'Password, backup and import']]],
];
const PAGES = Object.fromEntries(NAV.flatMap(([, list_]) => list_.map(([id, title, , sub]) => [id, { title, sub }])));
PAGES.notifications = { title: 'Notifications', sub: 'Alerts and reminders' };

// ---------- theme (a preference, not a secret) ----------
const theme = localStorage.getItem('theme');
document.documentElement.dataset.theme = theme || 'dark';
function toggleTheme() {
  const dark = document.documentElement.dataset.theme
    ? document.documentElement.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.dataset.theme = dark ? 'light' : 'dark';
  localStorage.setItem('theme', document.documentElement.dataset.theme);
}

// ---------- signed-out screens ----------
const password = (name, label, extra = {}) => field(label, h('input', { type: 'password', name, required: true, ...extra }));
const email = () => field('Email', h('input', { type: 'email', name: 'email', required: true, autocomplete: 'username' }));
const brand = () => h('div', { class: 'brand' }, icon('shield', 24), 'DOCVAULT');
function newPasswordFields(label) {
  const input = h('input', { type: 'password', name: 'password', required: true, minLength: 12, autocomplete: 'new-password' });
  const strength = meter();
  input.addEventListener('input', () => strength.set(input.value));
  return [field(label, h('div', {}, input, strength.el)), password('repeat', 'Repeat it', { autocomplete: 'new-password' })];
}

function frame(...children) {
  root.replaceChildren(h('div', { class: 'split' },
    h('aside', { class: 'pitch' }, brand(), h('h2', {}, 'Your life, locked tight.'),
      h('p', {}, 'Passwords, documents and private records, encrypted on this device before they are saved.'),
      h('ul', {}, ['Your master password is never sent to the server', 'Two-factor sign-in, auto-lock and panic lock',
        'Encrypted sharing, backups and emergency access'].map((t) => h('li', {}, icon('check'), t))),
      h('div', { class: 'stack mini', 'aria-hidden': 'true' }, [['passwords', 'key', 'Passwords'], ['documents', 'file', 'Documents'], ['financial', 'card', 'Cards']]
        .map(([mod, glyph, label]) => h('div', { class: 'deck k-' + mod }, h('span', { class: 'deck-top' }, icon(glyph, 22), h('span', { class: 'deck-name' }, label)))))),
    h('main', { class: 'auth' }, children)));
}

// Google only confirms an email address; the master password still opens the vault.
async function googleButton() {
  const { configured, redirectUri } = await api('GET', '/api/auth/google');
  if (configured) return location.assign('/api/auth/google/start');
  modal('Google sign-in needs a one-time setup', [
    h('p', {}, 'Google has to know about your copy of DocVault first. You only do this once:'),
    h('ol', {}, h('li', {}, 'Open console.cloud.google.com, create a project and set up its consent screen.'),
      h('li', {}, 'Under Credentials, create an OAuth client of type “Web application”.'),
      h('li', {}, 'Add this authorised redirect address:'), h('pre', {}, redirectUri),
      h('li', {}, 'Download the client file and save it as google.json inside DocVault’s data folder.')),
    h('small', {}, 'Then click the button again. No restart is needed.'),
  ]);
}
function appleNotice() {
  modal('Sign in with Apple is not available yet', [
    h('p', {}, 'Apple only allows it for websites that are online at a public https address, with a paid Apple developer account. DocVault currently runs on your computer.'),
    h('p', {}, 'Use Google or your email for now.'),
  ]);
}
function guestOption() {
  return h('button', { type: 'button', class: 'social guest', onclick: async () => { try { await startGuest(); await enter(); toast('Guest vault ready. It is temporary.'); } catch (e) { fail(e); } } },
    icon('user', 18), h('span', {}, 'Continue as guest'));
}
function socialOptions() {
  const option = (name, label, run) => h('button', { type: 'button', class: 'social ' + name, onclick: () => Promise.resolve(run()).catch(fail) },
    providerMark(name), h('span', {}, label));
  return h('div', {}, guestOption(), option('google', 'Continue with Google', googleButton), option('apple', 'Continue with Apple', appleNotice),
    h('div', { class: 'or' }, h('span', {}, 'or use your email')));
}
// Shown after Google sends the browser back with a confirmed email address.
async function googleScreen() {
  const { email: address, exists } = await api('GET', '/api/auth/google/identity');
  const codeInput = h('input', { name: 'code', autocomplete: 'one-time-code' });
  const codeField = field('Authenticator or recovery code', codeInput);
  codeField.hidden = true;
  const unlockForm = () => form([password('password', 'Master password', { autocomplete: 'current-password', autofocus: true }), codeField], 'Unlock vault', async (v) => {
    try { await login(address, v.password, v.code); }
    catch (e) {
      if (e.mfaRequired) { codeField.hidden = false; codeInput.focus(); }
      throw e;
    }
    await enter();
  });
  const createForm = () => form([newPasswordFields('Master password (at least 12 characters)'),
    h('p', { class: 'notice' }, 'Google cannot see or reset this password, and neither can we. You will get a one-time recovery key next.')],
  'Create encrypted vault', async (v) => {
    if (v.password !== v.repeat) throw new Error('The passwords do not match');
    if (C.strength(v.password).score < 3) throw new Error('Choose a stronger master password, for example a passphrase of 5 or more words');
    const key = await register(address, v.password);
    await enter();
    showRecoveryKey(key);
  });
  frame(h('h1', {}, exists ? 'One more step' : 'Create your vault'),
    h('p', { class: 'muted' }, `Google confirmed ${address}. ${exists ? 'Enter your master password to decrypt your vault.' : 'Now choose a master password to encrypt your vault.'}`),
    exists ? unlockForm() : createForm(),
    h('button', { type: 'button', class: 'link', onclick: () => authScreen() }, 'Use a different account'));
}

function authScreen(mode = 'login') {
  const tab = (id, label) => h('button', { type: 'button', class: mode === id ? 'active' : 'ghost', onclick: () => authScreen(id) }, label);
  const checkNew = (v) => {
    if (v.password !== v.repeat) throw new Error('The passwords do not match');
    if (C.strength(v.password).score < 3) throw new Error('Choose a stronger master password, for example a passphrase of 5 or more words');
  };
  const code = () => h('input', { name: 'code', autocomplete: 'one-time-code' });
  const forms = {
    login: () => {
      const codeInput = code(), codeField = field('Authenticator or recovery code', codeInput);
      codeField.hidden = true;
      return form([email(), password('password', 'Master password', { autocomplete: 'current-password' }), codeField], 'Unlock vault', async (v) => {
        try { await login(v.email.trim().toLowerCase(), v.password, v.code); }
        catch (e) {
          if (e.mfaRequired) { codeField.hidden = false; codeInput.focus(); }
          throw e;
        }
        await enter();
      });
    },
    register: () => form([email(), newPasswordFields('Master password (at least 12 characters)'),
      h('p', { class: 'notice' }, 'We never receive this password and cannot reset it. You will get a one-time recovery key next.')],
    'Create encrypted vault', async (v) => {
      checkNew(v);
      const key = await register(v.email, v.password);
      await enter();
      showRecoveryKey(key);
    }),
    recover: () => form([email(), field('Recovery key', h('input', { name: 'key', required: true, autocomplete: 'off' })),
      newPasswordFields('New master password'), field('Authenticator or recovery code (if two-factor is on)', code())],
    'Reset master password', async (v) => { checkNew(v); await recover(v.email, v.key, v.password, v.code); await enter(); }),
  };
  const titles = { login: 'Welcome back', register: 'Create your vault', recover: 'Recover access' };
  frame(h('h1', {}, titles[mode]), h('p', { class: 'muted' }, 'DocVault · development build'),
    h('div', { class: 'tabs' }, tab('login', 'Sign in'), tab('register', 'Create vault'), tab('recover', 'Recover')),
    mode === 'recover' ? null : socialOptions(),
    forms[mode](),
    h('button', { type: 'button', class: 'link', onclick: toggleTheme }, 'Switch light / dark'));
}

let unlockFailures = 0;
function lockScreen() {
  if (isGuest()) { // reloading a guest tab loses the key, and nobody knows the password
    frame(h('div', { class: 'lockmark' }, icon('lock', 30)), h('h1', {}, 'Guest vault closed'),
      h('p', { class: 'muted' }, 'A guest vault cannot be reopened once its tab is reloaded or closed. Delete it to return to the sign-in screen.'),
      button('Delete it and continue', async () => { await api('POST', '/api/guest/end'); signedOut(); }, 'primary'));
    return;
  }
  frame(h('div', { class: 'lockmark' }, icon('lock', 30)), h('h1', {}, 'Vault locked'), h('p', { class: 'muted' }, S.me.email),
    form(password('password', 'Master password', { autofocus: true, autocomplete: 'current-password' }), 'Unlock', async (v) => {
      await api('GET', '/api/me'); // make sure the session still exists
      try { await unlock(v.password); }
      catch (e) {
        if (++unlockFailures >= 5) { await api('POST', '/api/auth/logout').catch(() => {}); signedOut(); toast('Signed out after 5 incorrect attempts.', true); }
        throw e;
      }
      unlockFailures = 0;
      await enter();
    }),
    button('Sign out', async () => { forgetDevice(); await api('POST', '/api/auth/logout').catch(() => {}); signedOut(); }, 'link'));
  if (deviceEnabled()) {
    // Offered above the password field; it only runs when pressed.
    const touch = button('Unlock with Touch ID', async () => { await unlockWithDevice(); unlockFailures = 0; await enter(); }, 'primary touch');
    $('.auth form').before(touch, h('div', { class: 'or' }, h('span', {}, 'or use your password')));
  }
  $('input[type=password]').focus();
}

function wipe() {
  S.key = null; S.items = new Map(); S.security = null;
  document.querySelectorAll('dialog').forEach((d) => d.remove());
  $('#toasts').replaceChildren();
  revokeBlobs(); clearClipboard();
  clearTimeout(timer); clearTimeout(warning);
}
function lock() { if (!S.key || isGuest()) return; // nobody knows a guest vault's password, so it never locks
  wipe(); lockScreen(); }
function signedOut() { wipe(); S.me = null; unlockFailures = 0; authScreen(); }
async function panic() {
  forgetDevice(); wipe(); frame(h('p', {}, 'Locking…'));
  try { await api('POST', '/api/auth/panic'); }
  catch { fail(new Error('Screen locked, but the server could not be told to end the session.')); }
  signedOut();
}
window.addEventListener('docvault:signedout', () => { if (S.me) signedOut(); });
window.addEventListener('docvault:keychanged', () => { lock(); fail(new Error('The vault key was replaced in another tab. Unlock again to continue.')); });

// ---------- auto-lock ----------
let timer, warning, warningToast, lastActive = Date.now();
function arm() {
  lastActive = Date.now();
  clearTimeout(timer); clearTimeout(warning); warningToast?.remove();
  if (!S.key || isGuest()) return;
  const total = S.me.autolock * 60000;
  timer = setTimeout(lock, total);
  warning = setTimeout(() => {
    warningToast = toast('Locking in 30 seconds. Move or press a key to stay unlocked.', false, 30000);
  }, total - 30000);
}
let lastMove = 0;
for (const type of ['pointerdown', 'keydown', 'scroll', 'wheel', 'input']) window.addEventListener(type, arm, { capture: true, passive: true });
// Reading counts as activity too, but re-arm at most every few seconds.
window.addEventListener('pointermove', () => { if (S.key && Date.now() - lastMove > 5000) { lastMove = Date.now(); arm(); } }, { passive: true });
// Background tabs throttle timers, so also check on return.
document.addEventListener('visibilitychange', () => { if (S.key && !isGuest() && Date.now() - lastActive > S.me.autolock * 60000) lock(); });

// ---------- app shell ----------
let main, bell, renderSeq = 0;

const palette = () => openPalette({ pages: NAV.flatMap(([, links]) => links), refresh: route, lock, toggleTheme });
window.addEventListener('keydown', (e) => {
  if (!S.key || !main?.isConnected || document.querySelector('dialog')) return;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName);
  if (((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') || (e.key === '/' && !typing)) { e.preventDefault(); palette(); }
});

function moreSheet() {
  const m = modal('All sections', h('div', { class: 'sheet' }, NAV.flatMap(([, links]) => links).map(([id, label, glyph]) =>
    h('a', { href: '#/' + id, onclick: () => m.close() }, icon(glyph, 22), label))));
}
function tabBar() {
  const tab = (id, label, glyph) => h('a', { href: '#/' + id, 'data-id': id }, icon(glyph, 21), label);
  return h('nav', { class: 'tabbar', 'aria-label': 'Quick navigation' },
    tab('overview', 'Home', 'home'), tab('passwords', 'Passwords', 'key'),
    h('button', { type: 'button', onclick: palette }, icon('search', 21), 'Search'),
    tab('documents', 'Documents', 'file'),
    h('button', { type: 'button', onclick: moreSheet }, icon('settings', 21), 'More'));
}

const iconButton = (name, label, action, cls = 'ghost') => h('button', { type: 'button', class: cls, 'aria-label': label, title: label, onclick: action }, icon(name));

async function enter() {
  await loadItems();
  main = h('main', {});
  bell = iconButton('bell', 'Notifications', () => { location.hash = '#/notifications'; }, 'ghost bell');
  const menu = h('details', { class: 'menu' }, h('summary', { 'aria-label': 'Account' }, S.me.email[0].toUpperCase()),
    h('div', {}, h('small', {}, isGuest() ? 'Guest vault' : S.me.email), h('a', { href: '#/settings', onclick: () => { menu.open = false; } }, 'Settings'),
      isGuest() ? button('Leave guest mode', leaveGuest, 'link') : button('Sign out', async () => { forgetDevice(); await api('POST', '/api/auth/logout'); signedOut(); }, 'link')));
  document.addEventListener('click', (e) => { if (!menu.contains(e.target)) menu.open = false; });
  root.replaceChildren(h('div', { class: 'shell' },
    h('nav', { class: 'side', 'aria-label': 'Main' }, brand(), NAV.map(([group, links]) => [group ? h('span', { class: 'group' }, group) : null,
      links.map(([id, label, glyph]) => h('a', { href: '#/' + id, 'data-id': id, title: label }, icon(glyph), label))])),
    h('div', { class: 'content' },
      h('header', { class: 'top' },
        h('button', { type: 'button', class: 'searchbtn', onclick: palette }, icon('search', 16), 'Search or jump to…', h('kbd', {}, '⌘K')),
        h('span', { class: 'spacer' }), bell,
        iconButton('moon', 'Switch light or dark', toggleTheme),
        isGuest() ? h('button', { type: 'button', class: 'danger', title: 'Delete this guest vault and leave', onclick: leaveGuest }, icon('alert', 16), h('span', { class: 'label' }, 'Leave guest mode'))
          : [h('button', { type: 'button', title: 'Lock the vault', onclick: lock }, icon('lock', 16), h('span', { class: 'label' }, 'Lock')),
            h('button', { type: 'button', class: 'danger', title: 'Lock and end this session now', onclick: panic }, icon('alert', 16), h('span', { class: 'label' }, 'Panic lock'))],
        menu),
      isGuest() ? h('p', { class: 'notice guestbar' }, 'Guest vault: encrypted, but nobody holds its password. It is deleted after 24 hours, or when you leave, and cannot be reopened if you close this tab. Create a vault to keep your data.') : null,
      main), tabBar()));
  arm();
  if (!location.hash) history.replaceState(null, '', '#/overview');
  await route();
}

async function leaveGuest() {
  if (!await confirmDialog('Leave guest mode?', 'Everything in this guest vault is deleted now and cannot be recovered.', 'Delete and leave')) return;
  await api('POST', '/api/guest/end'); signedOut();
}

async function notifications() {
  const [sec, em] = await Promise.all([api('GET', '/api/security'), api('GET', '/api/emergency')]);
  return [
    ...sec.events.filter((e) => !e.seen && e.severity !== 'info').map((e) => ({ tone: e.severity === 'critical' ? 'red' : 'amber', text: e.detail, when: dateTime(e.created), href: '#/security' })),
    ...due(S.items.values()).map((x) => ({ tone: x.days < 0 ? 'red' : 'amber', text: `${x.item.data.name} ${x.days < 0 ? 'has expired' : `expires in ${x.days} days`}`, when: x.item.data.expiry, href: `#/${moduleOf(x.item.data)}/${x.item.id}` })),
    ...em.incoming.filter((g) => g.status === 'released').map((g) => ({ tone: 'amber', text: `Emergency access to ${g.email} is open`, when: '', href: '#/emergency' })),
  ];
}

async function updateBell() {
  const count = (await notifications()).length;
  bell.replaceChildren(icon('bell'), ...(count ? [h('span', { class: 'count' }, String(count))] : []));
}

export async function route() {
  if (!S.key || !main?.isConnected) return;
  const seq = ++renderSeq;
  const [, raw = 'overview', openId] = location.hash.split('/');
  const id = PAGES[raw] ? raw : 'overview';
  document.querySelectorAll('nav a[data-id]').forEach((a) => a.classList.toggle('active', a.dataset.id === id));
  try {
    let body;
    if (id === 'passwords') body = passwordTabs(openId);
    else if (id === 'recovery') body = h('div', {}, await recoveryChecklist(), modulePage('recovery', route, openId));
    else if (MODULES[id]) body = modulePage(id, route, openId);
    else if (id === 'reminders') body = remindersPage(route);
    else if (id === 'security') body = await securityPage(route);
    else if (id === 'sharing') body = await sharingPage(route);
    else if (id === 'emergency') body = await emergencyPage(route);
    else if (id === 'assistant') body = assistantPage(route);
    else if (id === 'settings') body = settingsPage(route, arm);
    else if (id === 'notifications') {
      const notes = await notifications();
      body = card(null, notes.length ? [notes.map((n) => h('div', { class: 'row detail-line' }, badge(n.tone === 'red' ? 'urgent' : 'notice', n.tone), h('a', { href: n.href, class: 'grow' }, n.text), h('small', {}, n.when))),
        h('div', { class: 'row end' }, button('Mark alerts as read', async () => { await api('POST', '/api/events/seen'); await route(); })),
        h('small', {}, 'Expiry reminders stay until the date is updated.')] : h('p', {}, 'Nothing needs your attention.'));
    } else body = await overviewPage(route);
    if (seq !== renderSeq || !S.key) return;
    const { title, sub } = PAGES[id];
    let head;
    if (id === 'overview') {
      const hour = new Date().getHours(), who = (S.me?.email || '').split('@')[0];
      const name = isGuest() ? 'guest' : who ? who[0].toUpperCase() + who.slice(1) : 'there';
      head = h('div', { class: 'page-head hello' },
        h('p', {}, h('span', { class: 'face-dot' }, name[0]), `${hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening'}, ${name}`),
        h('h1', {}, 'Your life, locked tight.'));
    } else if (MODULES[id]) {
      head = h('div', { class: 'page-head banner k-' + id }, h('div', {}, h('h1', {}, title), h('p', {}, sub)),
        h('strong', {}, String(list(S.items.values(), MODULES[id].type).length)));
    } else head = h('div', { class: 'page-head' }, h('h1', {}, title), h('p', {}, sub));
    main.replaceChildren(...[head,
      S.damaged ? h('p', { class: 'notice bad' }, `${S.damaged} record(s) failed their integrity check and are hidden.`) : null, body].filter(Boolean));
    await updateBell();
  } catch (e) {
    if (seq === renderSeq && S.key) main.replaceChildren(h('p', { class: 'error' }, e.message), button('Try again', route));
  }
}

function passwordTabs(openId) {
  const holder = h('div', {});
  const show = (which) => {
    for (const b of tabs.children) b.className = b.dataset.tab === which ? 'active' : 'ghost';
    holder.replaceChildren(which === 'health' ? healthPanel(route) : modulePage('passwords', route, openId));
  };
  const tabs = h('div', { class: 'tabs' }, [['list', 'Passwords'], ['health', 'Health']].map(([t, l]) => h('button', { type: 'button', 'data-tab': t, onclick: () => show(t) }, l)));
  if (openId === 'health') { openId = undefined; show('health'); }
  else show('list');
  return h('div', {}, tabs, holder);
}

window.addEventListener('hashchange', () => {
  if (location.pathname !== '/') return;
  // Leaving a page closes its dialogs, except ones that must not be lost.
  document.querySelectorAll('dialog:not(.sticky)').forEach((d) => d.remove());
  route();
});

// ---------- start ----------
if (!window.isSecureContext || !crypto.subtle) {
  root.replaceChildren(h('main', { class: 'auth' }, h('p', { class: 'error' }, 'DocVault needs HTTPS (or localhost) to encrypt safely.')));
} else if (location.pathname.startsWith('/share/')) {
  recipientPage(root);
} else if (location.hash.startsWith('#google=')) {
  const confirmed = location.hash === '#google=ok';
  history.replaceState(null, '', '/');
  const giveUp = (message) => { authScreen(); fail(new Error(message)); };
  if (confirmed) googleScreen().catch((e) => giveUp(e.message));
  else giveUp('Google sign-in did not complete. You can still sign in with your email.');
} else {
  api('GET', '/api/me').then((me) => { S.me = me; lockScreen(); }).catch(() => authScreen());
}
