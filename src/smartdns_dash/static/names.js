/* User names next to addresses, for both pages (after common.js): who had an
 * address at the time of a row, not who has it today.
 *
 * who(ip, from, to) is the one way a page shows it. It returns a place that
 * is filled when the server has answered; the server says it from its own
 * copy, and nothing waits for it. The address stays what it is: the name is
 * beside it, in small letters, or there is nothing.
 *
 * `from` and `to` are seconds, both included; NOW is the server's now, and a
 * number below zero is so many seconds before it.
 *
 * While Settings says that users are shown instead of addresses (whoFirst()),
 * it is the other way round, in whoCell(): the user of that time is the text,
 * and the address is in the hover text and in the menu. Where nobody is known,
 * or not for certain, the address stays.
 */
'use strict';

const WHO_STR = {
  sure: ['%u · %t', '%u · %t'],
  since: ['since %a', 'از %a'],
  until: ['until %b', 'تا %b'],
  from: ['%a – %b', '%a تا %b'],
  maybe: ['Not certain: the address changed hands in this time, or more than one user is said to have had it.',
    'قطعی نیست: در این زمان آدرس دست به دست شده، یا بیش از یک کاربر برایش ثبت شده است.'],
  inferred: ['Inferred: this moment lies in a short time without a note, and nobody else is known for the address around it.',
    'استنباطی: این لحظه در زمان کوتاهی است که برایش چیزی ثبت نشده، و حوالی آن هیچ‌کس دیگری برای این آدرس شناخته نیست.'],
  part: ['Known for a part of this time only.', 'فقط برای بخشی از این زمان معلوم است.'],
  old: ['The names are %n old: they were last fetched at %t. The address may have another user by now.',
    'نام‌ها مال %n پیش است: آخرین دریافت در %t. شاید آدرس الان کاربر دیگری دارد.'],
  oldMark: ['%n old', '%n پیش'],
  more: ['+%n', '+%n'],
  nobody: ['No user is known for this address in this time.', 'برای این آدرس در این زمان کاربری معلوم نیست.'],
  title: ['User', 'کاربر'],
  titles: ['Users of this address in this time', 'کاربران این آدرس در این زمان'],
  pick: ['More than one user has this in the name:', 'نام بیش از یک کاربر این را دارد:'],
  pickMore: ['and more: type more of the name', 'و بیشتر: نام را کامل‌تر بنویس'],
  none: ['No such user is known here.', 'چنین کاربری اینجا شناخته نیست.'],
  loading: ['The names are still coming in. Try again in a minute.', 'نام‌ها هنوز در راه‌اند. یک دقیقهٔ دیگر امتحان کن.'],
  unsure: ['Not certain', 'قطعی نیست'],
  unsureWhy: ['From addresses that changed hands about then, or that more than one user is noted for, or after the names were last fetched: it may be somebody else\'s, so it is not counted for one.',
    'از آدرس‌هایی که حوالی همان وقت دست به دست شده‌اند یا برای بیش از یک کاربر ثبت شده‌اند، یا بعد از آخرین دریافت نام‌ها: ممکن است مال کس دیگری باشد، پس به حساب یکی گذاشته نشده.'],
  others: ['%n others', '%n تای دیگر'],
  ips: ['%n IP', '%n آی‌پی'],
  ipsOf: ['The addresses of %u, each in its own time', 'آدرس‌های %u، هر کدام در زمان خودش'],
  share: ['%p of it', '%p از آن'],
  ipProfile: ['Its activity in Logs', 'فعالیتش در لاگ‌ها'],
  ipAddress: ['This address in Logs', 'این آدرس در لاگ‌ها'],
  ipComplaint: ['Check a complaint, around now', 'بررسی شکایت، حوالی الان'],
  ipWatch: ['Watch it live', 'تماشای زنده'],
  ipCopy: ['Copy the address', 'کپی آدرس'],
  ipUser: ['This user in Logs', 'این کاربر در لاگ‌ها'],
  found: ['%n users found', '%n کاربر پیدا شد'],
};
const whoWord = translator(WHO_STR);
const NOW = 'now';
const WHO_ASK = 400, WHO_KEPT = 6000, WHO_WAIT = 300, WHO_GAP = 3000, WHO_LATE = 300, WHO_LIVE = 600;

/* What the server says of its names: { ok, now, old, loading, first, since };
   null: this account sees none, or none are set up. */
let NAMES = null;
/** Are users shown instead of addresses? */
const whoFirst = () => !!(NAMES && NAMES.first);
let CALLED = new Map();         // user -> what else that one is called
let WHO = new Map();            // key -> { had, sure, more, ok, t0, t1 }
let WHO_LAST = new Map();       // address -> the answer that whoStill() goes by
let WHO_TIMER = 0, WHO_BUSY = false, WHO_OFF = 0, WHO_DONE = -WHO_GAP;

let whoNow = () => Date.now() / 1000 + WHO_OFF;
const whoAt = (v) => (v === NOW ? Math.floor(whoNow()) : +v < 0 ? Math.floor(whoNow()) + +v : +v);

/** What came with the status or with an answer. A new fetch, and names that
 *  appear or go, are seen on the page at once. */
let WHO_SEEN = 0;               // when the server said what is known of its names
function setNames(n) {
  /* An answer that was on its way while a newer one came. (A clock that was
     set back by more is no reason to hear nothing any more.) */
  if (n && n.now < WHO_SEEN && n.now > WHO_SEEN - 60) return;
  if (n && n.now) WHO_SEEN = n.now;
  const was = NAMES;
  NAMES = n || null;
  if (NAMES && NAMES.now) WHO_OFF = NAMES.now - Date.now() / 1000;
  if (!NAMES && was) whoClear();
  const how = (x) => JSON.stringify(x ? [x.ok, x.old, x.loading, !!x.first] : null);
  if (how(was) === how(NAMES)) return;
  /* Every list is another one then. */
  if (!!(was && was.first) !== whoFirst()) document.dispatchEvent(new CustomEvent('sd:first'));
  whoFill();
  document.dispatchEvent(new CustomEvent('sd:names'));
}

function whoClear() { WHO = new Map(); WHO_LAST = new Map(); CALLED = new Map(); }
/** The second names that came with an answer; those of `users` that have none
 *  in it have none any more. */
function whoCall(called, users = []) {
  if (!called) return;
  const news = Object.entries(called).filter(([u, name]) => CALLED.get(u) !== name), gone = users.filter((u) => !called[u] && CALLED.delete(u));
  if (!news.length && !gone.length) return;
  news.forEach(([u, name]) => whoStore(CALLED, u, name));
  document.querySelectorAll('[data-called]').forEach((el) => {
    const name = CALLED.get(el.dataset.called) || '';
    if (el.textContent !== name) el.textContent = name;
  });
}

/** Is there an answer that still holds? What reaches to about the last fetch
 *  is asked again after the next one. */
function whoGood(key) {
  const g = WHO.get(key);
  if (g && (g.t1 <= g.ok - WHO_LATE || g.ok >= NAMES.ok)) return g;
  const still = whoStill(key);
  if (still) whoStore(WHO, key, still);     // shown until the next answer is there
  return still;
}
/** The oldest goes when there are too many. */
function whoStore(map, key, g) {
  if (!map.has(key) && map.size >= WHO_KEPT) map.delete(map.keys().next().value);
  map.set(key, g);
}
/** The live lists have a new row every moment. Whoever had the address, alone
 *  and without an end, when that was last asked has it in the row after, as
 *  far as the same fetch knows; so has nobody, if it was nobody. */
function whoStill(key) {
  const [ip, a, b] = key.split(' '), g = WHO_LAST.get(ip);
  if (!g || g.ok !== NAMES.ok) return null;
  const t0 = Math.min(whoAt(a), whoAt(b));
  return t0 >= g.t0 ? { ...g, t0, t1: whoAt(b) } : null;
}
function whoKeep(ip, g) {
  const last = WHO_LAST.get(ip), alone = !g.had.length || (g.sure && !g.inferred && g.had[0].end === null);
  if (alone && g.t1 >= g.ok && (!last || g.ok > last.ok || (g.ok === last.ok && g.t0 < last.t0))) whoStore(WHO_LAST, ip, g);
}
const whoKnown = (key) => whoGood(key) || WHO.get(key);

/** The user beside an address. (A log line may have none: '?'.) */
function who(ip, from, to) {
  if (!ip || !looksLikeIp(ip)) return '';
  const key = `${ip} ${from} ${to === undefined ? from : to}`;
  whoLook();
  return `<span class="who" data-who="${esc(key)}">${NAMES ? whoHtml(whoKnown(key)) : ''}</span>`;
}
/** Beside the address of a user who is named already: only what speaks
 *  against it, that it is not certain or that the names are old. */
function whoDoubt(ip) {
  whoLook();
  return `<span class="who" data-who="${esc(`${ip} ${NOW} ${NOW}`)}" data-who-doubt="1"></span>`;
}
/** Everybody who had it, a line each: for a page that is about one address. */
function whoList(ip, from, to) {
  const key = `${ip} ${from} ${to}`;
  whoLook();
  return `<div class="who-all" data-who="${esc(key)}" data-who-all="1">${NAMES ? whoAll(whoKnown(key)) : ''}</div>`;
}

/** The user of that time in place of the address. */
function whoCell(ip, from, to, own) {
  if (!ip || !looksLikeIp(ip)) return esc(ip || '');
  const key = `${ip} ${from} ${to === undefined ? from : to}`;
  whoLook();
  return `<span class="who-cell" data-who="${esc(key)}" data-who-cell="${own ? 'own' : 'user'}">${whoCellHtml(ip, whoKnown(key), own)}</span>`;
}
const whoIp = (ip) => `<button type="button" class="link mono ipm" dir="ltr" data-ipm="${esc(ip)}" aria-haspopup="menu">${esc(ip)}</button>`;
/** What else a user is called, now or as soon as that is known. */
const whoShown = (u) => (whoFirst() ? ` <bdi class="who-shown" data-called="${esc(u)}">${esc(CALLED.get(u) || '')}</bdi>` : '');
/** A user as a title. */
const whoTitle = (u) => `<span class="who-one">${whoName(u)}${whoShown(u)}</span>`;
/** A user to follow. `ip`: the one address that this is about, if it is one;
 *  `at`: when it was that one's, where the cell does not say it. */
const whoUser = (u, ip, title, at) => `<span class="who-one"><button type="button" class="link ipm who-u" data-ipm-user="${esc(u)}"${ip ? ` data-ipm="${esc(ip)}"` : ''}${at ? ` data-ipm-at="${esc(at)}"` : ''}${
  title ? ` title="${esc(title)}"` : ''} aria-haspopup="menu">${whoName(u)}</button>${whoShown(u)}</span>`;
/** `own`: on the page of one user, where every row would say the same name:
 *  the address, and only a doubt. */
function whoCellHtml(ip, g, own) {
  if (!g || !g.had.length) return whoIp(ip);
  const all = g.had.map((h) => whoWord('sure', { u: ltrName(h.user), t: whoAlways(h) })).join('\n');
  if (g.sure && own) return whoIp(ip) + whoGuess(g) + whoOld(g);
  if (g.sure) return whoUser(g.had[0].user, ip, `${ltrName(ip)}\n${all}`) + whoGuess(g) + whoOld(g);
  const why = whoWord(g.t1 - g.t0 < 60 || new Set(g.had.map((h) => h.user)).size > 1 ? 'maybe' : 'part');
  return `<span title="${esc(`${why}\n${all}`)}">${whoIp(ip)} <b class="who-q">?</b></span>${whoOld(g)}`;
}

/** The mark on a name that follows from what is around it. */
const whoGuess = (g) => (g.inferred ? ` <span class="who-guess" title="${esc(whoWord('inferred'))}">≈</span>` : '');
const whoName = (u) => `<bdi class="who-name">${esc(u)}</bdi>`;
const whoTime = (ts) => shortTime(fullTime(ts, false));
/** Since when, and until when, as far as the asked time does not say it. */
function whoTimes(h, g) {
  const a = h.start > g.t0, b = h.end !== null && h.end < g.t1;
  if (a && b) return whoWord('from', { a: whoTime(h.start), b: whoTime(h.end) });
  return a ? whoWord('since', { a: whoTime(h.start) }) : b ? whoWord('until', { b: whoTime(h.end) }) : '';
}
const whoAlways = (h) => (h.end === null ? whoWord('since', { a: whoTime(h.start) })
  : whoWord('from', { a: whoTime(h.start), b: whoTime(h.end) }));

/** The mark on names that were fetched long ago, where the time asked for is
 *  after that. */
function whoOld(g) {
  if (!NAMES || !NAMES.old || g.t1 <= NAMES.ok) return '';
  const n = span(whoNow() - NAMES.ok);
  return `<span class="who-old" title="${esc(whoWord('old', { n, t: whoTime(NAMES.ok) }))}">${esc(whoWord('oldMark', { n }))}</span>`;
}
function whoHtml(g) {
  if (!g || !g.had.length) return '';
  const all = g.had.map((h) => whoWord('sure', { u: ltrName(h.user), t: whoAlways(h) })).join('\n');
  if (g.sure) return `<span title="${esc(all)}">${whoName(g.had[0].user)}</span>${whoGuess(g)}${whoOld(g)}`;
  const point = g.t1 - g.t0 < 60, turns = new Set(g.had.map((h) => h.user)).size > 1;
  const said = g.had.slice(0, 2).map((h) => {
    const at = point ? '' : whoTimes(h, g);
    return whoName(h.user) + (at ? ` <span class="who-at">${esc(at)}</span>` : '');
  }).join(LANG === 'fa' ? '، ' : ', ');
  const more = g.had.length > 2 || g.more ? ` <span class="who-at">${whoWord('more', { n: g.had.length - 2 })}${g.more ? '…' : ''}</span>` : '';
  const why = whoWord(turns || point ? 'maybe' : 'part');
  /* The mark comes first: a cell may cut off the end. */
  const mark = point || g.had.some((h) => h.shared) ? '<b class="who-q">?</b> ' : '';
  return `<span class="who-some" title="${esc(`${why}\n${all}`)}">${mark}${said}${more}</span>${whoOld(g)}`;
}
/** In a hover text there is no <bdi>. */
const ltrName = (u) => `\u2068${u}\u2069`;
function whoAll(g) {
  if (!g) return '';
  if (!g.had.length) return `<span class="meta">${esc(whoWord('nobody'))}</span>`;
  return `<span class="meta">${esc(whoWord(g.sure ? 'title' : 'titles'))}</span>` + g.had.map((h) =>
    `<span class="who-line">${whoName(h.user)} <span class="who-at">${esc(whoAlways(h))}</span>${h.shared
      ? ` <b class="who-q" title="${esc(whoWord('maybe'))}">?</b>` : ''}</span>`).join('') + (g.more ? '<span class="who-at">…</span>' : '') + whoOld(g);
}

/** An address in a list to choose from: its user now, after its own words. */
function whoOption(ip, words) {
  return `<option value="${esc(ip)}" data-who="${esc(`${ip} ${NOW} ${NOW}`)}" data-who-base="${esc(words)}">${esc(words)}</option>`;
}

/** Fill what is known, and ask for the rest that can be seen. */
function whoLook() {
  if (NAMES && !WHO_TIMER) WHO_TIMER = setTimeout(() => { WHO_TIMER = 0; whoFill(); }, Math.max(WHO_WAIT, WHO_DONE + WHO_GAP - Date.now()));
}
function whoPut(el) {
  const g = NAMES ? whoKnown(el.dataset.who) : null;
  if (el.tagName === 'OPTION') {
    const users = g ? [...new Set(g.had.map((h) => h.user))] : [];
    if (whoFirst() && g && g.sure) { el.textContent = `${ltrName(users[0])} · ${el.dataset.whoBase}`; return; }
    el.textContent = el.dataset.whoBase + (users.length ? ` · ${users.slice(0, 2).map(ltrName).join(', ')}${g.sure ? '' : ' ?'}` : '');
    return;
  }
  const html = el.dataset.whoCell ? whoCellHtml(el.dataset.who.split(' ')[0], g, el.dataset.whoCell === 'own') : el.dataset.whoAll ? whoAll(g) : el.dataset.whoDoubt && g && g.sure && !whoOld(g) ? '' : whoHtml(g);
  const says = `${el.dataset.who} ${html}`;
  /* Or it was drawn again since, without the name. */
  if (el.whoSays === says && !el.firstChild === !html) return;
  const held = el.dataset.whoCell && el.contains(document.activeElement);
  el.innerHTML = html;
  el.whoSays = says;
  if (held) el.querySelector('[data-ipm]').focus({ preventScroll: true });
}
async function whoFill() {
  const all = [...document.querySelectorAll('[data-who]')];
  all.forEach(whoPut);
  if (!NAMES || NAMES.loading || WHO_BUSY || document.hidden) return;
  const want = new Set();
  for (const el of all) {
    const panel = el.closest('.panel');
    if (panel && !panel.classList.contains('active')) continue;
    if (!whoGood(el.dataset.who)) {
      want.add(el.dataset.who);
      /* A row of just now: more of them come, of the last minutes. */
      const [ip, a, b] = el.dataset.who.split(' '), live = `${ip} -${WHO_LIVE} ${NOW}`;
      if (a === b && a !== NOW && whoAt(a) > whoNow() - WHO_LIVE && !whoGood(live)) want.add(live);
    }
    if (want.size >= WHO_ASK) break;
  }
  if (!want.size) return;
  WHO_BUSY = true;
  let done = false;
  try {
    done = await whoAsk([...want]);
  } catch (e) { /* the names are beside the point: the page works without */ }
  WHO_BUSY = false;
  WHO_DONE = Date.now();
  /* What came meanwhile, or did not fit into one question. */
  if (done) whoLook();
}
async function whoAsk(keys) {
  const asks = keys.map((k) => {
    const [ip, a, b] = k.split(' ');
    const t0 = whoAt(a), t1 = whoAt(b);
    return [ip, Math.max(0, Math.min(t0, t1)), Math.max(0, t1)];
  });
  /* With "Both", what both know: where they name different users it is not
     certain. This server's word first; the other's changes it when it comes. */
  const both = bothOn();
  const got = both && asks.length ? await bothOnce('names-at', { asks }, (more) => whoPutAll(keys, asks, more))
    : await api('/api/names/at', { method: 'POST', body: { asks } });
  /* Of the other choice: asked again. */
  return both !== bothOn() || whoPutAll(keys, asks, got);
}
function whoPutAll(keys, asks, got) {
  if (!NAMES) return false;             // taken away while this was on its way
  if (!got.names) { setNames(null); return false; }
  whoCall(got.called, got.who.flatMap((one) => one.had.map((h) => h.user)));
  got.who.forEach((one, i) => {
    const g = { ...one, ok: got.names.ok, t0: asks[i][1], t1: asks[i][2] }, ip = asks[i][0];
    whoStore(WHO, keys[i], g);
    whoKeep(ip, g);
  });
  setNames(got.names);
  document.querySelectorAll('[data-who]').forEach(whoPut);
  document.dispatchEvent(new CustomEvent('sd:who'));
  return true;
}
/* Was there another fetch? Asked with nothing in it, once a minute, and only
   where there are names and somebody looks. */
function whoTick() {
  if (NAMES && !document.hidden && !WHO_BUSY) whoAsk([]).catch(() => {});
}
setInterval(whoTick, 60000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) { whoTick(); whoLook(); } });
document.addEventListener('sd:tab', whoLook);
document.addEventListener('sd:redraw', whoLook);
document.addEventListener('sd:both', (e) => { if (e.detail === 'choice') { WHO = new Map(); WHO_LAST = new Map(); whoLook(); } });

/* ================= an address, or a user? ================= */
/** What was typed into a field for an address: is it one, or a piece of one? */
const looksLikeIp = (text) => /^(\d{1,3}(\.\d{0,3}){1,3}|[0-9a-f]*:[0-9a-f:.]*)$/i.test(String(text).trim());
const isUser = (text) => !!NAMES && !!String(text).trim() && !looksLikeIp(text);
const NAMED = /^(?:user|کاربر)\s*[:=]\s*(\S.*)$/i;
/** The user that is meant, or ''. */
const userOf = (text) => {
  const named = whoFirst() && String(text).trim().match(NAMED);
  return named ? named[1].trim() : isUser(text) ? String(text).trim() : '';
};
/** `later(answer)`: with "Both", if the other server's word changes it. */
async function findUser(user, days, later = null) {
  const known = (got) => { whoCall(got.shown, got.users); return got; };
  return known(await (bothOn() ? bothOnce('names-find', { user, days }, later && ((got) => later(known(got))))
    : api('/api/names/find', { method: 'POST', body: { user, days } })));
}
/** Had that user the address in this second? In the last one of a time it may
 *  be the next one's already. */
const hadIt = (got, ip, ts) => got.spans.some((s) => s.ip === ip && ts >= s.start && (s.end === null || ts < s.end));
/** Why there is not one user of that name: which there are, each a button, or
 *  that there is none. */
function userPicks(got, attr) {
  if (NAMES && NAMES.loading) return `<div class="alert info">${esc(whoWord('loading'))}</div>`;
  if (!got.users.length) return `<div class="alert info">${esc(whoWord('none'))}</div>`;
  return `<div class="alert info">${esc(whoWord('pick'))} ${got.users.map((u) =>
    `<button type="button" class="chip" ${attr}="${esc(u)}">${whoName(u)}${whoShown(u)}</button>`).join(' ')}${got.more ? ` <span class="meta">${esc(whoWord('pickMore'))}</span>` : ''}</div>`;
}

/* ================= lists that count users ================= */
/** What the history has of these hours; while users are shown, with the
 *  busiest users in place of the busiest addresses. `both`: for a page that can
 *  show both servers, { slot, soon, … } (bothRead). */
async function askTraffic(hours, ip = '', both = null) {
  const named = (d) => {
    const users = d.top_users.filter((r) => r.user);
    whoCall(Object.fromEntries(users.filter((r) => r.shown).map((r) => [r.user, r.shown])), users.map((r) => r.user));
    return d;
  };
  if (both && bothOn()) {
    const of = (got) => (got.by_user ? named(got.traffic) : got.traffic);
    const soon = Object.assign((got) => both.soon(of(got)), { keeps: both.soon.keeps });
    return of(await bothRead(both.slot, 'traffic', { hours: Number(hours), client_ip: ip, users: whoFirst() }, { ...both, soon }));
  }
  if (whoFirst()) {
    const got = await api('/api/names/clients', { method: 'POST', body: { hours: Number(hours), client_ip: ip } });
    if (got.traffic) return named(got.traffic);
    if (NAMES) setNames(got.names);     // switched off meanwhile
  }
  return api(`/api/traffic?hours=${encodeURIComponent(hours)}` + (ip ? `&client_ip=${encodeURIComponent(ip)}` : ''));
}

const WHO_OPEN = new Set();     // the rows that are open, also when they are drawn again
/** The rows of such a list: users, and addresses that nobody is known for; then
 *  what is not certain, and the sum of those that are not in it: together what
 *  the same list of addresses comes to. A user's row opens to its addresses.
 *  `cells(r, sub)`: the cells after the first, `sub` in an opened row; `size(r)`: what its share is of. */
function userRows(id, list, { unsure, rest, cells, size, tint = () => '' }) {
  const ipOf = (r) => r.client_ip || r.ip;
  const times = (p) => (p.spans || []).slice(0, 3).map(([start, end]) => whoAlways({ start, end })).join(LANG === 'fa' ? '، ' : ', ')
    + ((p.spans || []).length > 3 ? ' …' : '');
  const row = (r) => {
    const key = `${id} ${r.user ? `u ${r.user}` : r.unsure ? '?' : ipOf(r)}`, open = WHO_OPEN.has(key);
    /* All of it with one address: that is in its menu, and there is nothing to open. */
    const one = r.user && r.ips === 1 && r.of && r.of.length === 1 ? r.of[0] : null, of = one ? [] : r.of || [];
    const name = one ? whoUser(r.user, ipOf(one), `${ltrName(ipOf(one))}\n${times(one)}`, times(one)) : r.user ? whoUser(r.user)
      : r.unsure ? `<span class="who-none" title="${esc(whoWord('unsureWhy'))}">${esc(whoWord('unsure'))}</span> <b class="who-q">?</b>` : whoIp(ipOf(r));
    const fold = of.length ? ` <button type="button" class="who-fold" data-who-open="${esc(key)}" aria-expanded="${open}" title="${
      esc(r.user ? whoWord('ipsOf', { u: ltrName(r.user) }) : whoWord('unsureWhy'))}">${esc(whoWord('ips', { n: r.ips }))}</button>` : '';
    return `<tr data-row-id="${esc(key)}" class="${tint(r)}"><td class="who-td"><div>${name}${fold}${srvFold(r, key)}</div></td>${cells(r)}</tr>` + srvRows(r, key, (x) => cells(x, true)) + of.map((p) =>
      `<tr class="who-sub${open ? '' : ' hidden'}" data-who-of="${esc(key)}" data-row-id="${esc(`${key} ${ipOf(p)}`)}"><td>${whoIp(ipOf(p))}
        <span class="who-at">${size(r) ? esc(whoWord('share', { p: percent(100 * size(p) / size(r)) })) : ''}</span>${
        p.spans ? ` <span class="who-at who-when">${esc(times(p)).replace(/\d{4}-\d\d-\d\d/g, '<span class="who-day">$&</span>')}</span>` : ''}</td>${cells(p, true)}</tr>`).join('')
      + (r.ips > of.length && of.length ? `<tr class="who-sub${open ? '' : ' hidden'}" data-who-of="${esc(key)}" data-row-id="${esc(`${key} +`)}"><td colspan="9">${
        esc(whoWord('more', { n: r.ips - of.length }))}</td></tr>` : '');
  };
  return list.map(row).join('') + (unsure ? row(unsure) : '')
    + (rest && rest.rows ? `<tr class="who-rest" data-row-id="${esc(id)} +"><td>${esc(whoWord('others', { n: rest.rows }))}</td>${cells(rest)}</tr>` : '');
}
/** The sum of the rows after the first `n`, with that of the rest. */
function restOf(list, n, rest, keys) {
  const more = list.slice(n), out = { rows: more.length + rest.rows };
  keys.forEach((k) => { out[k] = more.reduce((sum, r) => sum + r[k], rest[k]); });
  return out;
}
document.addEventListener('click', (e) => {
  const b = e.target.closest && e.target.closest('[data-who-open]');
  if (!b) return;
  const key = b.dataset.whoOpen, open = !WHO_OPEN.has(key);
  if (open) WHO_OPEN.add(key); else WHO_OPEN.delete(key);
  document.querySelectorAll('[data-who-open]').forEach((x) => { if (x.dataset.whoOpen === key) x.setAttribute('aria-expanded', String(open)); });
  document.querySelectorAll('[data-who-of]').forEach((x) => { if (x.dataset.whoOf === key) x.classList.toggle('hidden', !open); });
});

/* ================= the menu of an address, or of a user ================= */
function ipMenuClose() {
  const m = document.getElementById('ipMenu');
  if (m) m.remove();
}

/** Back to what the menu was opened from: its table may have been drawn again
 *  meanwhile, and then the same one in it. */
function ipMenuBack(btn) {
  const same = (b) => b.dataset.ipm === btn.dataset.ipm && b.dataset.ipmUser === btn.dataset.ipmUser;
  const to = btn.isConnected ? btn : [...document.querySelectorAll('.panel.active [data-ipm], .panel.active [data-ipm-user]')].find(same);
  if (to) to.focus({ preventScroll: true });
}

/** The way to the user's own rows, once it is known who has the address now. */
function ipMenuUser() {
  const m = document.getElementById('ipMenu'), b = NAMES && m && !m.dataset.user && !m.dataset.row && m.querySelector('[data-ipgo="user"]');
  if (!b) return;
  const g = whoKnown(`${m.dataset.ip} ${NOW} ${NOW}`);
  b.classList.toggle('hidden', !(g && g.sure));
  if (g && g.sure) b.dataset.user = g.had[0].user;
}
document.addEventListener('sd:who', ipMenuUser);
/** In place of an address a user: the menu is that one's, at the time of the
 *  row, with the address. Who may see names but no Logs has the head of it,
 *  and can copy the address. */
function ipMenuOpen(btn) {
  ipMenuClose();
  const ip = btn.dataset.ipm || '', first = whoFirst(), user = first ? btn.dataset.ipmUser || '' : '';
  const at = first && btn.closest('[data-who-cell]'), g = at && whoKnown(at.dataset.who);
  const reads = document.body.dataset.role !== 'viewer';
  const m = document.createElement('div');
  m.id = 'ipMenu';
  m.className = 'ipmenu';
  m.dataset.ip = ip;
  m.dataset.user = user;
  if (at) m.dataset.row = '1';          // of that row's time: nobody for certain, so nobody's rows
  m.setAttribute('role', 'menu');
  const item = (k, label) => `<button role="menuitem" data-ipgo="${k}">${esc(label)}</button>`;
  const address = `<span class="mono" dir="ltr">${esc(ip)}</span>`;
  m.innerHTML = `<div class="ipmenu-head">${user ? `<b>${whoTitle(user)}</b>${ip ? `<div>${address}${g && g.had.length ? ` <span class="who-at">${esc(whoAlways(g.had[0]))}</span>` : btn.dataset.ipmAt ? ` <span class="who-at">${esc(btn.dataset.ipmAt)}</span>` : ''}</div>` : ''}`
    : address + (g ? `<div class="who-all">${whoAll(g)}</div>` : who(ip, NOW))}</div>`
    + (reads ? `<button role="menuitem"${user ? '' : ' class="hidden"'} data-ipgo="user">${esc(whoWord('ipUser'))}</button>` : '')
    + (!reads ? '' : (user ? '' : item('profile', whoWord('ipProfile'))) + item('complaint', whoWord('ipComplaint'))
      + (typeof showTab === 'function' ? item('watch', whoWord('ipWatch')) : '') + (user && ip ? item('profile', whoWord('ipAddress')) : ''))
    + (ip ? item('copy', whoWord('ipCopy')) : '');
  document.body.appendChild(m);
  if (user && reads) m.querySelector('[data-ipgo="user"]').dataset.user = user;
  ipMenuUser();
  const r = btn.getBoundingClientRect();
  const w = m.offsetWidth;
  const x = Math.max(8, Math.min(window.innerWidth - w - 8, LANG === 'fa' ? r.right - w : r.left));
  m.style.left = x + 'px';
  m.style.top = (r.bottom + window.scrollY + 4) + 'px';
  const items = () => [...m.querySelectorAll('[data-ipgo]')].filter((b) => !b.classList.contains('hidden'));
  (items()[0] || m).focus();
  m.addEventListener('click', (e) => {
    const go = e.target.closest('[data-ipgo]');
    if (!go) return;
    ipMenuClose();
    if (go.dataset.ipgo === 'user') location.hash = '#logs/user/' + encodeURIComponent(go.dataset.user) + '?r=7d';
    if (go.dataset.ipgo === 'profile') location.hash = 'logs/ip/' + encodeURIComponent(ip) + '?r=7d';
    /* Without a time: the Logs fill in the server's own, not this browser's. */
    if (go.dataset.ipgo === 'complaint') location.hash = 'logs/complaint/' + encodeURIComponent(user ? `user:${user}` : ip);
    if (go.dataset.ipgo === 'watch') document.dispatchEvent(new CustomEvent('sd:logs-go', { detail: { watch: user || ip } }));
    if (go.dataset.ipgo === 'copy') copyText(ip).then((done) => { if (!done) btn.title = copyNo(); });
  });
  /* Tab goes on from the button, and the menu does not stay behind. */
  m.addEventListener('focusout', (e) => { if (e.relatedTarget && !m.contains(e.relatedTarget)) ipMenuClose(); });
  m.addEventListener('keydown', (e) => {
    const all = items(), i = all.indexOf(document.activeElement);
    if (e.key === 'Escape') { e.stopPropagation(); ipMenuClose(); ipMenuBack(btn); }
    if (e.key === 'ArrowDown') { e.preventDefault(); all[(i + 1) % all.length].focus(); }
    if (e.key === 'ArrowUp') { e.preventDefault(); all[(i - 1 + all.length) % all.length].focus(); }
  });
}

document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-ipm], [data-ipm-user]');
  if (b) { e.preventDefault(); ipMenuOpen(b); return; }
  if (!e.target.closest('#ipMenu')) ipMenuClose();
});
window.addEventListener('hashchange', ipMenuClose);

/* ================= which user? ================= */
/** Under a field: the users whose name, or what else they are called, has what
 *  is typed. `pick(user)` is told which one was chosen; `of(text)`: the part of
 *  the text that means a user. Not a <datalist>: that one would leave out what
 *  was typed with Persian digits. */
function suggest(input, pick, of = userOf, whole = () => true) {
  let turn = 0, box = null, at = -1;
  const close = () => {
    turn++;
    at = -1;
    if (!box) return;
    box.remove();
    box = null;
    input.setAttribute('aria-expanded', 'false');
    input.removeAttribute('aria-activedescendant');
  };
  const options = () => [...box.querySelectorAll('[role="option"]')];
  const move = (n) => {
    const all = options();
    at = (n + all.length) % all.length;
    all.forEach((el, i) => el.setAttribute('aria-selected', String(i === at)));
    input.setAttribute('aria-activedescendant', all[at].id);
    all[at].scrollIntoView({ block: 'nearest' });
  };
  const choose = (user) => { close(); input.value = user; pick(user); };
  const open = (got) => {
    box = document.createElement('div');
    box.id = `${input.id}Users`;
    box.className = 'who-pick';
    box.setAttribute('role', 'listbox');
    box.setAttribute('aria-label', whoWord('found', { n: got.users.length }));
    box.innerHTML = got.users.map((u, i) => `<div role="option" id="${box.id}${i}" aria-selected="false" data-user="${esc(u)}">${whoTitle(u)}</div>`).join('')
      + (got.more ? `<p class="meta">${esc(whoWord('pickMore'))}</p>` : '');
    document.body.appendChild(box);
    const r = input.getBoundingClientRect();
    box.style.minWidth = r.width + 'px';
    box.style.left = Math.max(8, Math.min(window.innerWidth - box.offsetWidth - 8, LANG === 'fa' ? r.right - box.offsetWidth : r.left)) + 'px';
    box.style.top = (r.bottom + window.scrollY + 2) + 'px';
    Object.entries({ role: 'combobox', 'aria-autocomplete': 'list', 'aria-controls': box.id, 'aria-expanded': 'true' }).forEach(([k, v]) => input.setAttribute(k, v));
    /* The field keeps the keyboard. */
    box.addEventListener('mousedown', (e) => e.preventDefault());
    box.addEventListener('click', (e) => {
      const one = e.target.closest('[data-user]');
      if (one) choose(one.dataset.user);
    });
  };
  input.addEventListener('input', () => {
    close();
    const text = whoFirst() ? of(input.value) : '', mine = turn;
    if (text.length < 2) return;
    setTimeout(async () => {
      if (mine !== turn) return;
      const got = await findUser(text, 366).catch(() => null);
      if (mine !== turn || !got || !got.users.length || document.activeElement !== input) return;
      if (got.users.length > 1 || got.users[0] !== text || !whole(text)) open(got);
    }, 250);
  });
  input.addEventListener('keydown', (e) => {
    if (!box) { if (e.key === 'Enter') close(); return; }
    if (e.key === 'ArrowDown') { e.preventDefault(); move(at + 1); }
    if (e.key === 'ArrowUp') { e.preventDefault(); move(at < 0 ? -1 : at - 1); }
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(); }
    if (e.key !== 'Enter') return;
    if (at < 0) { close(); return; }
    e.preventDefault();
    e.stopImmediatePropagation();
    choose(options()[at].dataset.user);
  }, true);
  input.addEventListener('blur', close);
}
