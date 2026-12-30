/* What the dashboard and the Logs page share, loaded first by both: the
 * language and t(), the one way numbers, sizes, durations, dates and times
 * are written, esc(), the theme button, and the browser's storage.
 *
 * Plain functions in the pages' common scope; no build step. The dashboard's
 * scripts and logs.js call them, and keep no copies of their own.
 *
 * The rules: dates are Gregorian in both languages; times are the server's
 * own (its offset comes with the page), never this browser's; in Persian a
 * count, a size, a duration or a percentage has Persian digits. Addresses,
 * names, ports, versions and the timestamps of tables and log lines stay as
 * they are: Latin.
 */
'use strict';

/* ================= the browser's storage ================= */
/** A browser that refuses storage (private mode, a policy) throws on every
 *  call: that must not stop a script. */
const prefs = {
  get(key) {
    try { return localStorage.getItem(key); } catch (e) { return null; }
  },
  set(key, value) {
    try { localStorage.setItem(key, value); } catch (e) { /* not kept: fine */ }
  },
};

/* ================= language ================= */
let LANG = prefs.get('sd_lang') || document.body.dataset.lang || 'fa';
if (LANG !== 'fa') LANG = 'en';

/** The t() of a catalog ({ key: ['en', 'fa'] }). Placeholders (%n, %ip) are
 *  put in in one pass: a value that itself holds "%x" (a server's name, a
 *  path) is left as it is. A number becomes a count of the language. */
function translator(STR) {
  return function t(key, vars) {
    const row = STR[key];
    const s = row ? (LANG === 'fa' ? row[1] : row[0]) : key;
    const names = vars ? Object.keys(vars) : [];
    if (!names.length) return s;
    const any = new RegExp('%(' + names.sort((a, b) => b.length - a.length).join('|') + ')', 'g');
    return s.replace(any, (all, k) => {
      const v = vars[k];
      return typeof v === 'number' ? num(v) : String(v);
    });
  };
}

/** A message of the server's, { en, fa }, in the language of the page. */
function msg(m) {
  if (m == null) return '';
  if (typeof m === 'string') return m;
  return m[LANG] || m.en || '';
}

/* ================= markup ================= */
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

/** A path, an address or a number with its unit inside a sentence:
 *  isolated, so that a Persian one does not turn it around. */
function ltr(text) {
  return `\u2066${text}\u2069`;
}

/** The words of the formatter. Its own, so that both pages have them. */
const FMT = {
  s: ['%n s', '%n ثانیه'], min: ['%n min', '%n دقیقه'], h: ['%n h', '%n ساعت'],
  day: ['%n day', '%n روز'], days: ['%n days', '%n روز'],
  pct: ['%n%', '%n٪'], pctLess: ['<%n%', 'کمتر از %n٪'], ms: ['%n ms', '%n ms'],
  rate: ['%n Mb/s', '%n مگابیت بر ثانیه'], rateLess: ['<%n Mb/s', 'کمتر از %n مگابیت بر ثانیه'],
  months: [['Jan', 'ژانویه'], ['Feb', 'فوریه'], ['Mar', 'مارس'], ['Apr', 'آوریل'], ['May', 'مه'],
    ['Jun', 'ژوئن'], ['Jul', 'ژوئیه'], ['Aug', 'اوت'], ['Sep', 'سپتامبر'], ['Oct', 'اکتبر'],
    ['Nov', 'نوامبر'], ['Dec', 'دسامبر']],
  loading: ['Loading…', 'در حال بارگذاری…'],
  help: ['What is this?', 'این چیست؟'],
  retry: ['Try again in a moment, or reload the page.', 'کمی بعد دوباره امتحان کن، یا صفحه را دوباره بارگذاری کن.'],
  motion: ['Reduce motion', 'کم کردن حرکت‌ها'],
  motionSystem: ['Motion is off: this device asks for less of it.', 'حرکت‌ها خاموش است: تنظیم خود این دستگاه حرکت کمتر می‌خواهد.'],
  copyNo: ['This browser lets a page copy only over HTTPS. Select the text and copy it instead.',
    'این مرورگر فقط روی HTTPS اجازهٔ کپی به صفحه می‌دهد. متن را انتخاب و کپی کن.'],
  noAnswer: ['The dashboard did not answer. It may be restarting, or the connection is down.',
    'داشبورد جواب نداد. شاید دارد دوباره راه می‌افتد، یا ارتباط قطع است.'],
  badInput: ['The server did not accept what was sent: %n.', 'سرور آنچه فرستاده شد را نپذیرفت: %n.'],
  group: ['its group in the domain list', 'گروه آن در لیست دامنه‌ها'],
  noGroup: ['without a group', 'بدون گروه'],
  noTraffic: ['no traffic', 'بدون ترافیک'],
  pinned: ['Important: always shown here', 'مهم: همیشه اینجا نشان داده می‌شود'],
  conn1: ['1 connection', '۱ اتصال'], conns: ['%n connections', '%n اتصال'],
  gmFailed: ['%p of %c connections failed', '%p از %c اتصال ناموفق'],
  gmFew: ['too few connections to judge', 'اتصال‌ها کمتر از آن است که بشود قضاوت کرد'],
  badStatus: ['The server could not do this (error %n).', 'سرور نتوانست این کار را انجام دهد (خطای %n).'],
};
const fmtWord = (key, n) => FMT[key][LANG === 'fa' ? 1 : 0].replace('%n', n);

/* What a cell has no room for is in its hover text. */
document.addEventListener('mouseover', (e) => {
  if (!e.target || !e.target.closest) return;
  /* A choice does not tell whether its words fit: it always says them. */
  if (e.target.tagName === 'SELECT') {
    const s = e.target, now = s.selectedOptions[0];
    if (now && (!s.title || s.dataset.cut !== undefined)) { s.title = now.textContent.trim(); s.dataset.cut = ''; }
    return;
  }
  let inner = null, outer = null;
  for (let el = e.target; el && el !== document.body; el = el.parentElement) {
    if (el.dataset && el.dataset.cut !== undefined) {   // it may fit by now
      if (el.dataset.cut) el.title = el.dataset.cut; else el.removeAttribute('title');
      delete el.dataset.cut;
    }
    if (el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).textOverflow === 'ellipsis') { outer = el; inner = inner || el; }
  }
  if (!inner) return;
  /* What the page says there anyway stays, under it. */
  const at = e.target.closest('[title]'), said = at ? at.title : '', el = at && outer.contains(at) ? at : inner;
  const bare = (s) => s.replace(/[\s()·\u2066-\u2069]/g, ''), whole = (outer.innerText || outer.textContent).trim().replace(/\s+/g, ' ');
  if (!whole || bare(said).includes(bare(whole))) return;
  el.dataset.cut = el.title || '';
  el.title = said ? `${whole}\n${said}` : whole;
});

/* ================= numbers ================= */
/** A count, as the language writes it: 12,345 or ۱۲٬۳۴۵. */
function num(n, more) {
  return Number(n).toLocaleString(LANG === 'fa' ? 'fa-IR' : 'en-US', more);
}

/** Digits as the language writes them, in a time or a date in a sentence. */
function digits(v) {
  return LANG === 'fa' ? String(v).replace(/\d/g, (c) => '۰۱۲۳۴۵۶۷۸۹'[c]) : String(v);
}

/** One decimal under 10, none from 10 on: the rule for every size,
 *  duration and percentage. */
function round1(v) {
  return Math.abs(v) < 9.95 ? Math.round(v * 10) / 10 : Math.round(v);
}

/** A size: 512 B, 1.4 MB, 120 KB, 5 GB. Kept together in Persian text,
 *  where the unit would come first. */
function bytes(n) {
  if (n == null || !isFinite(n)) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0, v = Math.abs(n);
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  v = i ? round1(v) : Math.round(v);
  if (v >= 1024 && i < units.length - 1) { v = round1(v / 1024); i++; }
  const s = `${num(Math.sign(n) * v, { useGrouping: false })} ${units[i]}`;
  return LANG === 'fa' ? ltr(s) : s;
}

/* The network is measured in bytes a second and shown in megabits a second,
 * the unit of links and providers: x 8 / 1,000,000. What is an amount and not
 * a rate (a client's traffic, a file, the disk) stays in bytes(). */
const MBIT = 1e6 / 8;
/** The number alone: 0.12, 48.5, 940. Two decimals below one, none from 100. */
function mbits(n) {
  const v = n / MBIT, k = v < 0.995 ? 100 : v < 99.95 ? 10 : 1;
  return num(Math.round(v * k) / k);
}
/** Bytes a second, as megabits: 48.5 Mb/s. A little is not written as nothing. */
function rate(n) {
  if (n == null || !isFinite(n)) return '—';
  return n > 0 && n / MBIT < 0.005 ? fmtWord('rateLess', num(0.01)) : fmtWord('rate', mbits(n));
}

/** A percentage of 0 to 100. A little is not written as nothing. */
function percent(p) {
  if (p > 0 && p < 0.05) return fmtWord('pctLess', num(0.1));
  return fmtWord('pct', num(round1(p)));
}
/** A share of 0 to 1, as a percentage. */
function pct(rate) {
  return percent(rate * 100);
}

/** Milliseconds: 4.2 ms, 87 ms. */
function ms(v) {
  if (v == null) return '—';
  const s = fmtWord('ms', num(round1(v)));
  return LANG === 'fa' ? ltr(s) : s;
}

/** How long, in the largest unit that says it: 45 s, 12 min, 2.5 h, 3 days. */
function span(secs) {
  const d = Math.max(0, secs);
  if (d < 90) return fmtWord('s', num(Math.round(d)));
  if (d < 5400) return fmtWord('min', num(Math.round(d / 60)));
  if (d < 172800) return fmtWord('h', num(round1(d / 3600)));
  const n = round1(d / 86400);
  return fmtWord(n === 1 ? 'day' : 'days', num(n));
}

/** A count where there is little room: 12.3 M, 45 k. In Persian the whole
 *  word: a letter alone says nothing there. */
function compact(n) {
  if (n >= 1e6) return num(Math.round(n / 1e5) / 10) + (LANG === 'fa' ? ' میلیون' : ' M');
  if (n >= 1e4) return num(Math.round(n / 1e3)) + (LANG === 'fa' ? ' هزار' : ' k');
  return num(n);
}

/* ================= the server's time ================= */
/** Seconds east of UTC on the server, as it was when the page was made. */
const SERVER_TZ = Number(document.body.dataset.utcOffset) || 0;
const pad2 = (n) => String(n).padStart(2, '0');

/** A moment on the server's clock: read it with getUTC*(). */
function serverDate(ts) {
  return new Date((ts + SERVER_TZ) * 1000);
}
/** The server's day of a moment: 2026-12-21. */
function serverDay(ts) {
  const d = serverDate(ts);
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;
}
/** The server's time of day: 14:20, or 14:20:05. Latin digits. */
function clock(ts, seconds) {
  const d = serverDate(ts);
  return `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}` + (seconds ? `:${pad2(d.getUTCSeconds())}` : '');
}
const serverToday = () => serverDay(Date.now() / 1000);
/** A moment in full, as the server writes one: 2026-12-21 14:20:05, or
 *  without the seconds. */
function fullTime(ts, seconds = true) {
  return `${serverDay(ts)} ${clock(ts, seconds)}`;
}
/** A time in full (fullTime(), or the server's own text), with its date
 *  unless that is the server's today: the one way a time is shown in a list.
 *  Isolated, so that a Persian sentence does not turn the two around. */
function shortTime(full) {
  const s = String(full || '');
  return s ? ltr(s.startsWith(serverToday() + ' ') ? s.slice(11) : s) : '-';
}
function dateTime(ts) {
  return ts ? shortTime(fullTime(ts)) : '-';
}
/** The attributes of the element that shows shortTime(full), and nothing
 *  else: all of it on hover (and `more`), and what redate() reads. */
function timeAttrs(full, more) {
  return ` title="${esc([full, more].filter(Boolean).join(' · '))}" data-time="${esc(full || '')}"`;
}
/** The same in a sentence, or beside something else. */
function timeSpan(full, more) {
  return `<span${timeAttrs(full, more)}>${esc(shortTime(full))}</span>`;
}
/** At the server's midnight today's times become yesterday's: every one on
 *  the page gets its date, where it stands. Nothing is read or drawn again,
 *  so what is typed, paused or open stays. */
function watchDay() {
  let day = serverToday();
  const look = () => {
    if (day === serverToday()) return;
    day = serverToday();
    document.querySelectorAll('[data-time]').forEach((el) => { el.textContent = shortTime(el.dataset.time); });
  };
  setInterval(look, 30000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) look(); });
}
/** A day in words: 21 Dec 2026, or ۲۱ دسامبر ۲۰۲۶. `iso`: 2026-12-21. */
function dayWords(iso, withYear = true) {
  const [y, m, d] = String(iso || '').split('-').map(Number);
  if (!y || !m || !d) return iso || '';
  return `${digits(d)} ${FMT.months[m - 1][LANG === 'fa' ? 1 : 0]}` + (withYear ? ` ${digits(y)}` : '');
}
/** The server's day of a moment, short: 21 Dec. For a chart. */
function dayMonth(ts) {
  return dayWords(serverDay(ts), false);
}

/* ================= asking the server ================= */
const CSRF = document.body.dataset.csrf;
const BASE = document.body.dataset.base || '';

/** Why a request failed, always in words: `message` in the language of the
 *  page now, `said` for both (or the server's own text). `status`: what the
 *  server answered with; without one nobody knows whether it was done. */
function askError(said, status) {
  return Object.assign(new Error(msg(said)), { said, status });
}
const bothWords = (key, n = '') => ({ en: FMT[key][0].replace('%n', () => n), fa: FMT[key][1].replace('%n', () => ltr(n)) });

/** What a refusal says. `detail` is a text or { en, fa }; a request that does
 *  not fit gets a list of its fields; a proxy in between answers with a page
 *  of its own. */
function refusalOf(status, text) {
  let data = null;
  try { data = JSON.parse(text); } catch (e) { /* not the dashboard's own */ }
  const d = data && data.detail;
  if (d && (typeof d === 'string' || msg(d))) return d;
  if (Array.isArray(d)) {
    const names = d.map((x) => x && Array.isArray(x.loc) && x.loc[x.loc.length - 1]).filter((x) => typeof x === 'string');
    if (names.length) return bothWords('badInput', [...new Set(names)].join(', '));
  }
  const plain = data === null ? String(text || '').trim() : '';
  return plain && plain.length <= 200 && !plain.includes('<') ? plain : bothWords('badStatus', status);
}

/** Ask the dashboard: the one way, for both pages. JSON both ways; `plain`:
 *  the answer is text (a log, a diff); `raw`: the answer itself (a file). */
async function api(path, opts) {
  const { plain, raw, ...rest } = opts || {};
  const o = Object.assign({ headers: {} }, rest);
  if (o.body !== undefined && typeof o.body !== 'string') {
    o.body = JSON.stringify(o.body);
    o.headers['Content-Type'] = 'application/json';
  }
  if (o.method && o.method !== 'GET') o.headers['X-CSRF-Token'] = CSRF;
  let r, text = '';
  try {
    r = await fetch(BASE + path, o);
    if (!raw || !r.ok) text = await r.text();
  } catch (e) {
    throw askError(bothWords('noAnswer'));     // each browser has its own English for it
  }
  /* Only an ended session is a 401, and nothing here works without one. */
  if (r.status === 401) location.assign(BASE + '/login');
  if (!r.ok) throw askError(refusalOf(r.status, text), r.status);
  if (raw) return r;
  if (plain) return text;
  try { return text ? JSON.parse(text) : null; } catch (e) { return text; }
}

/** Save an answer (`raw`) as the file it says it is. Returns its name. */
async function saveFile(r, otherwise = 'file') {
  const blob = await r.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = (/filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '') || [])[1] || otherwise;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  return a.download;
}

/* ================= the keyboard over a redraw ================= */
/** Run `draw`, which writes the HTML of `el` anew: the keyboard stays on the
 *  control it was on. In a table whose rows move, it goes with its row
 *  (`data-row-id`); else it is the control at the same place. */
function keepFocus(el, draw) {
  const CONTROLS = 'a[href], button, input, select, textarea, summary, [tabindex]';
  const at = document.activeElement;
  if (!at || !el || !el.contains || at === el || !el.contains(at)) { draw(); return; }
  const row = at.closest('[data-row-id]'), id = row && row.dataset.rowId;
  const i = [...(row || el).querySelectorAll(CONTROLS)].indexOf(at);
  draw();
  if (document.activeElement === at) return;
  const home = id ? [...el.querySelectorAll('[data-row-id]')].find((r) => r.dataset.rowId === id) : el;
  const to = home && home.querySelectorAll(CONTROLS)[i];
  if (to) to.focus({ preventScroll: true });
}

/** Run `draw`, which writes a form in `el` anew (in another language, or
 *  after a reading): what somebody has typed or chosen in it stays. Only what
 *  differs from how it was drawn; the rest may have a newer value. */
function keepTyped(el, draw) {
  const key = (x) => x.id || `${x.name}=${x.defaultValue}`;
  const fields = () => [...el.querySelectorAll('input, textarea')];
  const box = (x) => x.type === 'checkbox' || x.type === 'radio';
  const was = new Map(fields().filter((x) => (box(x) ? x.checked !== x.defaultChecked : x.value !== x.defaultValue))
    .map((x) => [key(x), box(x) ? x.checked : x.value]));
  draw();
  fields().forEach((x) => {
    if (!was.has(key(x))) return;
    if (box(x)) x.checked = was.get(key(x)); else x.value = was.get(key(x));
  });
}

/* ================= states ================= */
/** Loading, empty or failed: one look for each, everywhere. `text` is
 *  plain text; an error says what to do as well. `lines`: while it loads, a
 *  place as high as what will come, so that nothing below it jumps. */
function stateHtml(kind, text, lines) {
  if (kind === 'error') {
    return `<div class="alert error state-error" role="alert">${esc(text)} <span class="meta">${esc(fmtWord('retry'))}</span></div>`;
  }
  if (kind === 'loading') {
    const said = esc(text || fmtWord('loading'));
    return lines ? `<div class="state-loading waits" role="status"><span class="sr">${said}</span>${'<i class="sk"></i>'.repeat(lines)}</div>`
      : `<p class="state-loading" role="status">${said}</p>`;
  }
  return quietHtml('idle', text);
}

/** Nothing here, and nothing wrong: an icon, a friendly line, and where there
 *  is one the thing to do next. `next` is HTML, a link or a button. */
function quietHtml(name, text, next) {
  return `<div class="empty nice"><svg class="i" aria-hidden="true"><use href="#i-${name}"/></svg><span>${esc(text)}</span>${next || ''}</div>`;
}

/* ================= the games ================= */
/** Names one after the other: each reads left to right by itself, whatever
 *  the page does, and a line ends between two of them and not inside one. */
const nameList = (names) => `<ul class="name-list">${names.map((n) => `<li><bdi class="mono" dir="ltr">${esc(n)}</bdi></li>`).join('')}</ul>`;

/** A name with the group of the domain list that it belongs to: where there is
 *  little room the name is cut, and not its group. */
const inGroup = (html, g) => (g ? `<span class="with-grp"><span>${html}</span>${groupTag(g, fmtWord('group'))}</span>` : html);
/* What the admins say of the groups (GET /api/groups/said, groupinfo.py):
 * { group: { kind, pin, platforms, en, fa } }, and the kinds of their own. The
 * page has it from its start; its version comes with every overview. */
let SAID = { v: null, groups: {}, kinds: [], platforms: [] };
const SAID_NOTHING = { kind: '', pin: false, platforms: [], en: '', fa: '' };
const saidOf = (g) => (g && Object.hasOwn(SAID.groups, g) ? SAID.groups[g] : SAID_NOTHING);
/** Its name for people, or ''. In the other language rather than not at all. */
const groupCalled = (g) => { const it = saidOf(g); return (LANG === 'fa' ? it.fa || it.en : it.en || it.fa) || ''; };
/** A group as HTML: its name for people, and beside it the one of the list. */
const groupName = (g) => (!g ? esc(fmtWord('noGroup')) : groupCalled(g) ? `<bdi>${esc(groupCalled(g))}</bdi> <small class="grp-id"><bdi>${esc(g)}</bdi></small>` : `<bdi>${esc(g)}</bdi>`);
/** The same as text, for an option or a hover. */
const groupText = (g) => (!g ? fmtWord('noGroup') : groupCalled(g) ? `\u2068${groupCalled(g)}\u2069 (${ltr(g)})` : ltr(g));
const groupTag = (g, why = '') => `<span class="tag grp" title="${esc(why ? `${why}: ${groupText(g)}` : groupText(g))}">${groupName(g)}</span>`;
/** For comparing: small letters, "-" as a space, and the two Arabic letters
 *  that a Persian keyboard writes another way. */
const groupFold = (s) => String(s || '').toLowerCase().replace(/ي/g, 'ی').replace(/ك/g, 'ک').replace(/[-\u200c]/g, ' ');
const groupFits = (g, text) => [g, saidOf(g).en, saidOf(g).fa].some((n) => groupFold(n).includes(groupFold(text)));

let SAID_ASKED = false;
/** Not the answer of before: whoever changes something reads it again. */
function takeSaid(got) {
  if (JSON.stringify(got) === JSON.stringify(SAID)) return;
  SAID = got;
  document.dispatchEvent(new CustomEvent('sd:said'));
}
async function loadSaid() {
  if (SAID_ASKED) return;
  SAID_ASKED = true;
  try { takeSaid(await api('/api/groups/said')); } catch (e) { /* the groups keep their own names */ }
  SAID_ASKED = false;
}
/** A connection for which the client sent no name: the proxy has a word for it. */
const isNoName = (name) => !name || name === '(none)' || name === '(null)';
const connsWord = (n) => (n === 1 ? fmtWord('conn1') : fmtWord('conns', num(n)));
/** One group: { group, conns, problems, level }. `more`: what stands after
 *  the connections; `button`: the attributes of one that can be pressed;
 *  `under`: a line of its own, as HTML. */
function gameTile(g, more = '', button = '', why = '', under = '') {
  const said = fmtWord('gmFailed').replace('%p', num(g.problems)).replace('%c', num(g.conns));
  const title = [groupText(g.group), g.conns ? said : fmtWord('noTraffic'), g.conns && g.level === 'few' ? fmtWord('gmFew') : '', why].filter(Boolean).join(' · ');
  const mark = { bad: 'bad', warn: 'warn' }[g.level];
  return `<${button ? `button type="button" ${button}` : 'div'} class="game lv-${esc(g.level)}" title="${esc(title)}" data-row-id="g ${esc(g.group)}">
    <span class="game-name">${mark ? `<svg class="i" aria-hidden="true"><use href="#i-${mark}"/></svg>` : ''}<b>${groupName(g.group)}</b>${saidOf(g.group).pin ? `<svg class="i pinned" role="img" aria-label="${esc(fmtWord('pinned'))}"><use href="#i-pin"/></svg>` : ''}</span>
    <em>${g.conns ? pct(g.problems / g.conns) : '–'}</em>
    <span class="meta">${esc(g.conns ? connsWord(g.conns) : fmtWord('noTraffic'))}${more ? ` · ${esc(more)}` : ''}</span>${under}</${button ? 'button' : 'div'}>`;
}

/* ================= help behind a "?" ================= */
/* One rule for both pages: beside a title or a field one short line at most;
 * the rest is folded behind a "?". What warns, what says the consequence of a
 * button, and an empty state are never folded.
 *
 * A button with data-help="ID" folds the element ID: written so in the
 * templates (_icons.html has the macro), or drawn with these two. What is
 * open is remembered by ID, so that a panel drawn again keeps it. */
const HELP_OPEN = new Set();
function helpButton(id) {
  return `<button type="button" class="help-q" data-help="${id}" aria-controls="${id}" aria-expanded="${HELP_OPEN.has(id)}"
    title="${esc(fmtWord('help'))}" aria-label="${esc(fmtWord('help'))}">?</button>`;
}
function helpText(id, html) {
  return `<div id="${id}" class="hint help-text${HELP_OPEN.has(id) ? '' : ' hidden'}">${html}</div>`;
}
/** The words on the buttons that the templates wrote. */
function helpWords() {
  document.querySelectorAll('.help-q').forEach((b) => {
    b.title = fmtWord('help');
    b.setAttribute('aria-label', fmtWord('help'));
  });
  document.dispatchEvent(new CustomEvent('sd:lang'));
}
document.addEventListener('click', (e) => {
  const b = e.target.closest && e.target.closest('[data-help]');
  const text = b && document.getElementById(b.dataset.help);
  if (!text) return;
  const open = !HELP_OPEN.has(b.dataset.help);
  if (open) HELP_OPEN.add(b.dataset.help); else HELP_OPEN.delete(b.dataset.help);
  unfold(text, open);
  b.setAttribute('aria-expanded', String(open));
});

/* ================= the clipboard ================= */
/** Copy `text`. Over plain HTTP a browser has no clipboard for a page: then
 *  the older way, and if that fails too, false and why (`copyNo()`). */
async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (e) { /* the older way, below */ }
  try {
    const box = document.createElement('textarea');
    box.value = text;
    box.setAttribute('readonly', '');
    box.className = 'offscreen';
    document.body.appendChild(box);
    box.select();
    const done = document.execCommand('copy');
    box.remove();
    return !!done;
  } catch (e) {
    return false;
  }
}
const copyNo = () => fmtWord('copyNo');

/* ================= theme ================= */
/** The light-or-dark button. theme.js set the theme before the page was
 *  painted; this changes it, and remembers it where the browser allows. */
function bindTheme(button) {
  button.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = next;
    prefs.set('sd_theme', next);
  });
}
