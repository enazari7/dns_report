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
 */
'use strict';

const WHO_STR = {
  sure: ['%u · %t', '%u · %t'],
  since: ['since %a', 'از %a'],
  until: ['until %b', 'تا %b'],
  from: ['%a – %b', '%a تا %b'],
  maybe: ['Not certain: the address changed hands in this time, or more than one user is said to have had it.',
    'قطعی نیست: در این زمان آدرس دست به دست شده، یا بیش از یک کاربر برایش ثبت شده است.'],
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
};
const whoWord = translator(WHO_STR);
const NOW = 'now';
const WHO_ASK = 400, WHO_KEPT = 6000, WHO_WAIT = 300, WHO_GAP = 3000, WHO_LATE = 300, WHO_LIVE = 600;

/* What the server says of its names: { ok, now, old, loading }; null: this
   account sees none, or none are set up. */
let NAMES = null;
let WHO = new Map();            // key -> { had, sure, more, ok, t0, t1 }
let WHO_LAST = new Map();       // address -> the answer that whoStill() goes by
let WHO_TIMER = 0, WHO_BUSY = false, WHO_OFF = 0, WHO_DONE = -WHO_GAP;

let whoNow = () => Date.now() / 1000 + WHO_OFF;
const whoAt = (v) => (v === NOW ? Math.floor(whoNow()) : +v < 0 ? Math.floor(whoNow()) + +v : +v);

/** What came with the status or with an answer. A new fetch, and names that
 *  appear or go, are seen on the page at once. */
function setNames(n) {
  const was = NAMES;
  NAMES = n || null;
  if (NAMES && NAMES.now) WHO_OFF = NAMES.now - Date.now() / 1000;
  if (!NAMES && was) whoClear();
  const how = (x) => JSON.stringify(x ? [x.ok, x.old, x.loading] : null);
  if (how(was) === how(NAMES)) return;
  whoFill();
  document.dispatchEvent(new CustomEvent('sd:names'));
}

function whoClear() { WHO = new Map(); WHO_LAST = new Map(); }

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
  const last = WHO_LAST.get(ip), alone = !g.had.length || (g.sure && g.had[0].end === null);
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
  if (g.sure) return `<span title="${esc(all)}">${whoName(g.had[0].user)}</span>${whoOld(g)}`;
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
    el.textContent = el.dataset.whoBase + (users.length ? ` · ${users.slice(0, 2).map(ltrName).join(', ')}${g.sure ? '' : ' ?'}` : '');
    return;
  }
  const html = el.dataset.whoAll ? whoAll(g) : el.dataset.whoDoubt && g && g.sure && !whoOld(g) ? '' : whoHtml(g);
  const says = `${el.dataset.who} ${html}`;
  /* Or it was drawn again since, without the name. */
  if (el.whoSays !== says || !el.firstChild !== !html) { el.innerHTML = html; el.whoSays = says; }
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
  const got = await api('/api/names/at', { method: 'POST', body: { asks } });
  if (!got.names) { setNames(null); return false; }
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

/* ================= an address, or a user? ================= */
/** What was typed into a field for an address: is it one, or a piece of one? */
const looksLikeIp = (text) => /^(\d{1,3}(\.\d{0,3}){1,3}|[0-9a-f]*:[0-9a-f:.]*)$/i.test(String(text).trim());
const isUser = (text) => !!NAMES && !!String(text).trim() && !looksLikeIp(text);
const findUser = (user, days) => api('/api/names/find', { method: 'POST', body: { user, days } });
/** Why there is not one user of that name: which there are, each a button, or
 *  that there is none. */
function userPicks(got, attr) {
  if (NAMES && NAMES.loading) return `<div class="alert info">${esc(whoWord('loading'))}</div>`;
  if (!got.users.length) return `<div class="alert info">${esc(whoWord('none'))}</div>`;
  return `<div class="alert info">${esc(whoWord('pick'))} ${got.users.map((u) =>
    `<button type="button" class="chip" ${attr}="${esc(u)}">${whoName(u)}</button>`).join(' ')}${got.more ? ` <span class="meta">${esc(whoWord('pickMore'))}</span>` : ''}</div>`;
}
