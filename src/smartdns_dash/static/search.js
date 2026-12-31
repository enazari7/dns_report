/* One search box at the top of every page, of the dashboard and of the Logs
 * account's: type a user, an address or a domain.
 *
 * What it looks like is said at once, here in the browser. Users are asked
 * for after a short pause in typing, from two characters on, and only by an
 * account that may see names: with the look-up that Logs uses, in the body of
 * the request. Enter opens the user's page, the address or the domain in Logs;
 * for the account without Logs, the address under Investigate and the name
 * under Look up. "/" puts the cursor here.
 */
'use strict';

const FIND_STR = {
  ph: ['Search: user, address or domain', 'جست‌وجو: کاربر، آدرس یا دامنه'],
  phNoUser: ['Search: address or domain', 'جست‌وجو: آدرس یا دامنه'],
  phGroup: ['Search: user, address, domain or group', 'جست‌وجو: کاربر، آدرس، دامنه یا گروه'],
  phNoUserGroup: ['Search: address, domain or group', 'جست‌وجو: آدرس، دامنه یا گروه'],
  group: ['Group', 'گروه'],
  label: ['Search on this server', 'جست‌وجو در این سرور'],
  ip: ['Address, in Logs', 'آدرس، در لاگ‌ها'],
  ipLive: ['Address, live', 'آدرس، زنده'],
  domain: ['Domain, in Logs', 'دامنه، در لاگ‌ها'],
  domainLook: ['Domain, look up', 'دامنه، بررسی نام'],
  user: ['User', 'کاربر'],
  none: ['No user of that name. An address or a domain has to be whole.', 'کاربری با این نام نیست. آدرس و دامنه باید کامل باشند.'],
  noneHere: ['Type a whole address or a whole domain.', 'یک آدرس کامل یا یک دامنهٔ کامل بنویس.'],
  which: ['Several are called so: choose one.', 'چند نفر این نام را دارند: یکی را انتخاب کن.'],
  more: ['There are more: type more of the name.', 'بیشتر هم هست: نام را کامل‌تر بنویس.'],
};
const FIND_PAUSE = 250, FIND_LEAST = 2;

/** What a text is by its looks: { ip } or { domain }, or neither. */
function findKind(text) {
  const s = String(text).trim().replace(/[۰-۹]/g, (c) => '۰۱۲۳۴۵۶۷۸۹'.indexOf(c)).replace(/[٠-٩]/g, (c) => '٠١٢٣٤٥٦٧٨٩'.indexOf(c));
  const four = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (four) return four.slice(1).every((n) => +n < 256) ? { ip: s } : {};
  if (/^[0-9a-f:]*:[0-9a-f:.]*$/i.test(s)) return /^([0-9a-f]{1,4}:){7}[0-9a-f]{1,4}$|::/i.test(s) && s.length > 2 ? { ip: s.toLowerCase() } : {};
  /* As it is copied from a browser's address line. */
  const name = s.toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '').replace(/\.$/, '');
  return /^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(name) ? { domain: name } : {};
}

(function () {
  const input = document.getElementById('findQ'), box = document.getElementById('findList');
  if (!input) return;
  const say = translator(FIND_STR), role = document.body.dataset.role, logs = role !== 'viewer';
  const groups = !!role;                      // the Logs account's page has no place for one
  let turn = 0, at = -1, moved = false, items = [], users = null;      // users: { of, got }: the last answer

  const words = () => {
    input.placeholder = say(groups ? (NAMES ? 'phGroup' : 'phNoUserGroup') : NAMES ? 'ph' : 'phNoUser');
    input.setAttribute('aria-label', say('label'));
  };
  const close = () => {
    at = -1;
    items = [];
    box.classList.add('hidden');
    box.innerHTML = '';
    input.setAttribute('aria-expanded', 'false');
    input.removeAttribute('aria-activedescendant');
  };
  /** The browser's own address line has the place, never a request: what is
   *  behind "#" is not sent. */
  const go = (it) => {
    turn++;
    close();
    input.value = '';
    input.blur();
    if (it.group) document.dispatchEvent(new CustomEvent('sd:group', { detail: it.group }));
    else if (it.user) location.hash = '#logs/user/' + encodeURIComponent(it.user) + '?r=7d';
    else if (logs) location.hash = it.ip ? '#logs/ip/' + encodeURIComponent(it.ip) + '?r=7d' : '#logs/domain/' + encodeURIComponent(it.domain) + '?r=7d';
    else document.dispatchEvent(new CustomEvent('sd:logs-go', { detail: it.ip ? { watch: it.ip } : { lookup: it.domain } }));
    scrollTo(0, 0);
  };
  const mark = (n) => {
    at = n;
    [...box.querySelectorAll('[role="option"]')].forEach((el, i) => el.setAttribute('aria-selected', String(i === at)));
    if (at >= 0) input.setAttribute('aria-activedescendant', 'find' + at); else input.removeAttribute('aria-activedescendant');
  };
  const draw = (note = '') => {
    const text = input.value.trim(), kind = findKind(text);
    const found = users && users.of === text ? users.got : null;
    const fits = groups && !kind.ip && !kind.domain ? (SAID.all || []).filter((g) => groupFits(g, text)).slice(0, 5) : [];
    items = [...(found ? found.users.slice(0, 8).map((user) => ({ user })) : []), ...fits.map((group) => ({ group })), ...(kind.ip || kind.domain ? [kind] : [])];
    if (!items.length && !note) { close(); return; }
    const row = (it) => (it.group ? `<span class="find-what">${groupName(it.group)}</span><span class="meta">${esc(say('group'))}</span>` : it.user ? `<span class="find-what">${whoTitle(it.user)}</span><span class="meta">${esc(say('user'))}</span>`
      : `<span class="find-what mono" dir="ltr">${esc(it.ip || it.domain)}</span><span class="meta">${esc(say(it.ip ? (logs ? 'ip' : 'ipLive') : logs ? 'domain' : 'domainLook'))}</span>`);
    box.innerHTML = items.map((it, i) => `<div role="option" id="find${i}" data-i="${i}" aria-selected="false">${row(it)}</div>`).join('')
      + (found && (found.more || found.users.length > 8) ? `<p class="meta">${esc(say('more'))}</p>` : '') + (note ? `<p class="meta" role="status">${esc(note)}</p>` : '');
    box.classList.remove('hidden');
    input.setAttribute('aria-expanded', 'true');
    /* What Enter takes: a user called just so, else what the text is, else the
       only user there is. Of several, none: a guess would be another person. */
    const exact = items.findIndex((it) => it.user === text || (it.group && [it.group, saidOf(it.group).en, saidOf(it.group).fa].some((n) => n && groupFold(n) === groupFold(text))));
    const other = items.findIndex((it) => it.ip || it.domain);
    mark(exact >= 0 ? exact : other >= 0 ? other : items.length === 1 ? 0 : -1);
  };
  /** The users of that name; not asked for what can only be an address. */
  const ask = async (text) => {
    if (!NAMES || text.length < FIND_LEAST || looksLikeIp(text) || (users && users.of === text)) return true;
    const mine = ++turn;
    /* With "Both": also who only the other server knows. */
    const got = await findUser(text, 366, (more) => {
      if (input.value.trim() !== text || document.activeElement !== input) return;
      users = { of: text, got: more };
      if (!moved) draw();
    }).catch(() => null);
    if (mine !== turn) return false;
    if (got) users = { of: text, got };
    return true;
  };

  input.addEventListener('input', () => {
    const text = input.value.trim(), mine = ++turn;
    moved = false;
    if (text.length < FIND_LEAST) { close(); return; }
    draw();
    setTimeout(async () => { if (mine === turn && await ask(text)) draw(); }, FIND_PAUSE);
  });
  input.addEventListener('keydown', async (e) => {
    if (e.key === 'Escape') {
      e.stopPropagation();
      if (box.classList.contains('hidden')) { input.value = ''; input.blur(); } else { turn++; close(); }
    }
    if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && items.length) {
      e.preventDefault();
      moved = true;
      mark(e.key === 'ArrowDown' ? (at + 1) % items.length : at > 0 ? at - 1 : items.length - 1);
    }
    if (e.key !== 'Enter') return;
    e.preventDefault();
    const text = input.value.trim();
    if (!text) return;
    /* Pressed before the answer: a user called so goes before a domain. */
    if (!moved) {
      if (!await ask(text)) return;
      draw();
    }
    if (items[at]) go(items[at]); else draw(say(items.length ? 'which' : NAMES ? 'none' : 'noneHere'));
  });
  box.addEventListener('mousedown', (e) => e.preventDefault());     // the field keeps the keyboard
  box.addEventListener('click', (e) => {
    const one = e.target.closest('[data-i]');
    if (one) go(items[one.dataset.i]);
  });
  input.addEventListener('blur', () => { turn++; close(); });
  input.addEventListener('focus', () => { if (input.value.trim().length >= FIND_LEAST) draw(); });
  document.addEventListener('keydown', (e) => {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
    const el = document.activeElement;
    if (el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName))) return;
    e.preventDefault();
    input.focus();
    input.select();
  });
  document.addEventListener('sd:lang', words);
  document.addEventListener('sd:names', words);
  words();
}());
