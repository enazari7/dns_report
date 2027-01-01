/* "This server | Both servers": the choice at the top of the page, for both
 * pages, after common.js.
 *
 * With "Both" a page asks bothRead() in place of its own route. This server's
 * part is shown at once; the other server's joins when it comes, and until
 * then the line under the choice says that it is missing. A page never waits
 * for the other server, and never shows a half as if it were the whole: what
 * is on the screen is what counts for the line, not what was asked for.
 *
 * With "This server" nothing here asks for anything of the other one: every
 * request is the one of before.
 */
'use strict';

const BOTH_STR = {
  here: ['This server', 'این سرور'],
  both: ['Both servers', 'هر دو سرور'],
  title: ['Which servers this page shows', 'این صفحه کدام سرورها را نشان می‌دهد'],
  hereTip: ['Only %a', 'فقط %a'],
  bothTip: ['%a and %b together', '%a و %b با هم'],
  shown: ['Both servers', 'هر دو سرور'],
  only: ['%p: only this server', '%p: فقط این سرور'],
  coming: ['%b is still coming.', '%b هنوز در راه است.'],
  until: ['Shown so far: only %a.', 'تا آن موقع فقط %a نشان داده می‌شود.'],
  missing: ['%b is missing:', '%b نیست:'],
  since: ['Since %t.', 'از %t.'],
  onlyNow: ['Shown is only %a.', 'فقط %a نشان داده می‌شود.'],
  again: ['Try again', 'دوباره امتحان کن'],
  dear: ['For this %b has to read a lot. It can take a while.', 'برای این %b باید خیلی بخواند. ممکن است کمی طول بکشد.'],
  press: ['Ask %b too', 'از %b هم بپرس'],
  stop: ['Cancel', 'لغو'],
  gaveUp: ['You cancelled it.', 'لغوش کردی.'],
  stopped: ['You cancelled %b.', '%b را لغو کردی.'],
  part: ['%d of %n', '%d از %n'],
  asOf: ['as of %t', 'مربوط به %t'],
  renew: ['Ask again', 'دوباره بپرس'],
  ahead: ['The clock of %b is %s ahead; times are shown by the clock of this server.', 'ساعت %b به اندازهٔ %s جلوست؛ زمان‌ها با ساعت این سرور آمده‌اند.'],
  behind: ['The clock of %b is %s behind; times are shown by the clock of this server.', 'ساعت %b به اندازهٔ %s عقب است؛ زمان‌ها با ساعت این سرور آمده‌اند.'],
  lists: ['The two domain lists or their groups are not the same; the groups are those of this server.', 'فهرست دامنه یا گروه‌های دو سرور یکی نیست؛ گروه‌ها مال این سرورند.'],
  make: ['Make them the same', 'یکی‌شان کن'],
  noNames: ['%b does not say the names of its users: its rows have addresses.', '%b نام کاربرهایش را نمی‌گوید: ردیف‌هایش آدرس دارند.'],
  disputed: ['For %n addresses the two servers name different users: not certain.', 'برای %n آدرس، دو سرور کاربرهای متفاوتی می‌گویند: قطعی نیست.'],
  onlyA: ['only %a', 'فقط %a'],
  two: ['both', 'هر دو'],
  shareOf: ['The share of each server', 'سهم هر سرور'],
  server: ['server', 'سرور'],
  first: ['numbers, states and games', 'عددها، وضعیت‌ها و بازی‌ها'],
  users: ['Together, a user who is on both counted once.', 'روی هم؛ کاربری که روی هر دو هست یک بار شمرده شده.'],
  sum: ['The sum of the two.', 'جمع هر دو.'],
  aboutSum: ['The sum of the two, each by its own last minute: about.', 'جمع هر دو، هر کدام از آخرین دقیقهٔ خودش: حدودی.'],
  apart: ['Of two moments, so they are not added up.', 'مال دو لحظهٔ جدا هستند، پس جمع نمی‌شوند.'],
  netOf: ['The larger of received and sent, over all network cards of each server.', 'بزرگ‌ترِ دریافت و ارسال، روی همهٔ کارت‌های شبکهٔ هر سرور.'],
  nobody: ['They used one of the two servers in the last 24 hours, and the system with the users says nothing of them.',
    'در ۲۴ ساعت اخیر از یکی از دو سرور استفاده کرده‌اند و سیستم کاربران چیزی دربارهٔ آن‌ها نمی‌گوید.'],
  pings: ['ping from each server', 'پینگ از هر سرور'],
  downs: ['Biggest downloads through both servers', 'بزرگ‌ترین دانلودها از هر دو سرور'],
  worse: ['The worse of the two.', 'بدترِ هر دو.'],
  planned: ['Planned work until %t: %r', 'کار برنامه‌ریزی‌شده تا %t: %r'],
  partNames: ['Not all of %b\'s list: %e', 'فهرست %b کامل نیست: %e'],
  upAt: ['answered %s ago', '%s پیش جواب داد'],
  notUp: ['does not answer: %w', 'جواب نمی‌دهد: %w'],
  closed: ['does not let its data be shown here', 'نمی‌گذارد داده‌هایش اینجا دیده شود'],
  gone: ['does not answer', 'جواب نمی‌دهد'],
  asking: ['asked, nothing here yet', 'پرسیده شد، هنوز چیزی نرسیده'],
  noWord: ['not asked yet', 'هنوز پرسیده نشده'],
  updating: ['is being updated', 'در حال به‌روزرسانی است'],
  version: ['version %v', 'نسخهٔ %v'],
  tooOld: ['both in one view needs %v', 'هر دو در یک نما از %v به بعد است'],
  sameAll: ['settings the same', 'تنظیمات یکی'],
  sameNot: ['settings not the same in %n parts', 'تنظیمات در %n بخش یکی نیست'],
  sameOff: ['settings are not kept the same', 'تنظیمات با هم یکی نگه داشته نمی‌شود'],
  listAll: ['domain list the same', 'فهرست دامنه یکی'],
  listNot: ['domain list not the same', 'فهرست دامنه یکی نیست'],
  servers: ['%n servers', '%n سرور'],
};
const bothWord = translator(BOTH_STR);

const bothEl = (id) => document.getElementById(id);
/* GET /api/both; null until it has come. */
let BOTH = null;
let BOTH_WANT = prefs.get('sd_both') === '1';
/* A link that somebody was sent keeps the choice of who sent it. */
if (/[?&]both\b/.test(String(location.search || ''))) BOTH_WANT = true;
/* What is asked together. slot -> { key, tab, word, name, sent, shown, ... };
   `shown`: what the page shows of it, '' | 'both' | 'coming' | 'missing' |
   'press' | 'stopped'. */
const BOTH_SLOTS = new Map();
let BOTH_TAB = '';              // the open panel, as app.js says it
let BOTH_ONLY = '';             // its name, if it cannot show both

/** Are both to be shown? As long as nobody has said that they cannot be, what
 *  was chosen the last time counts. */
const bothOn = () => BOTH_WANT && (!BOTH || BOTH.paired);
const hereName = () => (BOTH && BOTH.here) || document.body.dataset.serverName || '';
const thereName = () => (BOTH && BOTH.there) || document.body.dataset.peerName || '';
const nameHtml = (name) => `<bdi class="srv">${esc(name)}</bdi>`;

/** The server of a row, for a page that shows both. */
const srvTag = (r) => (r && r.server ? `<span class="tag srv${r.server === hereName() ? ' srv-here' : ''}"><bdi>${esc(r.server)}</bdi></span>` : '');
/** The same as a cell, in a table that has a column for it (.srv-col, which a
 *  page of one server does not show). A row without one is this server's. */
const srvCell = (r) => (bothOn() ? `<td class="srv-td">${srvTag(r.server ? r : { server: hereName() })}</td>` : '');
/** That column in a table whose rows say it or do not. */
const srvHead = (rows) => ((rows || []).some((r) => r.server) ? `<th>${bothWord('server')}</th>` : '');
/** The servers of a finding or a problem: one, or all that have it. */
const srvTags = (x) => (x.by && x.by.length ? x.by : [x]).map(srvTag).join(' ');

/* ================= asking ================= */
const BOTH_LONG_MS = 3000;      // from then on it can be cancelled
const bothSeen = (s) => !document.hidden && (!s.tab || s.tab === BOTH_TAB);
/** Until somebody looks at it again. Meanwhile nothing is asked, and what was
 *  asked for is given up on both servers. */
function bothLooked(s) {
  if (bothSeen(s)) return Promise.resolve();
  return new Promise((ok) => {
    const look = () => {
      if (!bothSeen(s)) return;
      document.removeEventListener('visibilitychange', look);
      document.removeEventListener('sd:both-tab', look);
      ok();
    };
    document.addEventListener('visibilitychange', look);
    document.addEventListener('sd:both-tab', look);
  });
}
const bothPause = (ms) => new Promise((ok) => setTimeout(ok, ms));
const bothPost = (name, body, more = '') => api(`/api/both/${name}${more}`, { method: 'POST', body });

/** What a page wants to know of both. `slot`: the place that it is for;
 *  `name` and `q`: the question (both/questions.py). `soon(answer)` is called
 *  for what can be shown before all of it is there. Returns the last answer:
 *  the sum, or this server's part, with `both` that says which. A newer
 *  question for the same slot, or another choice, leaves this one unanswered
 *  for ever: nobody waits for it then.
 *  `tab`: only while that panel is open; `word`: what the slot is called where
 *  a page has several; `press`: a click on the page's own button was the yes
 *  to something that takes a while; `poll`: it is asked again by itself, and
 *  there is nothing to cancel; `ends`: whoever waits is told when it is given
 *  up. An older sum is left on the page while a new one is on its way, but
 *  only where the page still shows it: with `poll`, or if `soon.keeps`. */
async function bothRead(slot, name, q, { soon = () => {}, tick = () => {}, tab = BOTH_TAB, word = '', press = false, poll = false, ends = false } = {}) {
  const key = JSON.stringify([name, q]), was = BOTH_SLOTS.get(slot), same = !!was && was.key === key;
  if (was && was.busy && !same) bothGiveUp(was);
  if (same && was.yes) press = true;
  const keeps = same && (poll || !!soon.keeps);
  const s = { slot, key, tab, word, name, press, poll, busy: true, sent: q, since: same && was.busy ? was.since : Date.now(),
    shown: keeps ? was.shown : '', said: keeps ? was.said : null, sum: keeps && was.shown === 'both' ? was.sum : null, sumAt: keeps ? was.sumAt : 0, stopped: false };
  BOTH_SLOTS.set(slot, s);
  const mine = () => BOTH_SLOTS.get(slot) === s;
  const never = () => (ends ? Promise.reject(askError(bothWord('gaveUp'))) : new Promise(() => {}));
  let wait = false, last = null, tries = 0;
  try {
    for (;;) {
      await bothLooked(s);
      if (!mine()) return never();
      const began = Date.now();
      const got = await bothPost(name, { q: s.sent, wait, press });
      if (!mine()) return never();
      const said = got.both;
      s.said = said;
      s.sent = said.q;
      if (said.own) last = got; else tick(said.progress);
      if (s.stopped) {
        if (!last) throw askError(bothWord('gaveUp'));
        if (s.sum) last = s.sum; else s.shown = 'stopped';
        break;
      }
      if (said.state === 'both') {
        const back = s.shown === 'missing';
        Object.assign(s, { shown: 'both', sum: got, sumAt: Date.now() });
        if (back) bothBack(s);
        break;
      }
      /* An older sum stays until there is a new one: the numbers do not go
         down to a half and up again each time. */
      const sum = s.sum && (said.state === 'coming' || said.state === 'press');
      if (sum) last = s.sum;
      else if (said.own) Object.assign(s, { shown: said.state, sum: null });
      /* It has too much to do: that is over in a moment. */
      const busy = said.code === 'busy' && tries++ < 10;
      if (said.state !== 'coming' && last && !busy) break;
      if (last && !sum) soon(last);
      drawBoth();
      if (!wait) setTimeout(() => { if (mine()) drawBoth(); }, BOTH_LONG_MS);
      wait = true;
      if (busy) await bothPause(3000);
      else if (Date.now() - began < 200) await bothPause(300);
    }
  } catch (e) {
    if (!mine()) return never();
    s.busy = false;
    /* A sum that is there stays one. Otherwise there is a half on the page, or
       this server's rows that came by another way: that is said. */
    if (s.shown !== 'both') {
      const cancelled = s.stopped && last;
      s.shown = cancelled ? 'stopped' : 'missing';
      if (!cancelled) s.said = { ...s.said, state: 'missing', code: 'page', why: { en: e.message, fa: e.message }, since: null, again: 0 };
    }
    drawBoth();
    if (last && last !== s.sum) return last;
    throw e;
  }
  s.busy = false;
  if (s.said && s.said.code === 'older') { if (BOTH && BOTH.can) loadBoth(); }
  /* The line that says how the pair is has not heard of it yet. */
  else if (BOTH && BOTH.how && !BOTH.how.why === (s.shown === 'missing') && ['missing', 'both'].includes(s.shown) && Date.now() - BOTH_AT > 5000) loadBoth();
  drawBoth();
  return last;
}

/** For what stands beside something else and has no place on the page of its
 *  own, such as who had an address: this server's answer, and `later(answer)`
 *  if the other's joins it. */
async function bothOnce(name, q, later) {
  let got = await bothPost(name, { q, wait: false });
  const more = async (n) => {
    for (let i = 0; i < n && got.both.state === 'coming'; i++) got = await bothPost(name, { q: got.both.q, wait: true });
    return got.both.state === 'both';
  };
  while (!got.both.own && got.both.state === 'coming') await more(1);
  if (got.both.state === 'coming' && later) more(3).then((both) => { if (both && bothOn()) later(got); }, () => {});
  return got;
}

/** Nobody waits for it any more: on neither server. */
function bothGiveUp(s) {
  s.busy = false;
  if (s.said) bothPost(s.name, { q: s.sent }, '/stop').catch(() => {});
}
/** Somebody has cancelled it. What there is by then is shown. */
function bothStop(s) {
  if (!s || !s.busy) return;
  s.stopped = true;
  bothPost(s.name, { q: s.sent }, '/stop').catch(() => {});
}
/** A slot is not on the page any more. */
function bothDrop(slot) {
  const s = BOTH_SLOTS.get(slot);
  if (!s) return;
  if (s.busy) bothGiveUp(s);
  BOTH_SLOTS.delete(slot);
  drawBoth();
}
/** The other server has come back in one place: the others ask again. */
function bothBack(s) {
  const left = [...BOTH_SLOTS.values()].some((x) => x !== s && x.shown === 'missing' && x.said && x.said.again !== null && bothSeen(x));
  if (left) setTimeout(() => bothTell('again'), 0);
}
const bothTell = (why) => document.dispatchEvent(new CustomEvent('sd:both', { detail: why }));

let BOTH_AT = 0;
let BOTH_SOON = 0;
async function loadBoth() {
  BOTH_AT = Date.now();
  let got;
  try { got = await api('/api/both'); } catch (e) { return; }
  /* The first answer can be quicker than the scripts that it is told to. */
  if (document.readyState === 'loading') await new Promise((go) => document.addEventListener('DOMContentLoaded', go, { once: true }));
  const was = BOTH, on = bothOn();
  BOTH = got;
  if (got.looking && !BOTH_SOON) BOTH_SOON = setTimeout(() => { BOTH_SOON = 0; if (!document.hidden) loadBoth(); }, 6000);
  if (on !== bothOn()) { bothClear(); bothTell('choice'); }
  else if (!was || JSON.stringify(was) !== JSON.stringify(got)) document.dispatchEvent(new CustomEvent('sd:pair'));
  bothUrl();
  drawBoth();
}
function bothClear() {
  [...BOTH_SLOTS.values()].forEach((s) => { if (s.busy) bothGiveUp(s); });
  BOTH_SLOTS.clear();
}
/** The address line says it, too, so that a link that is copied keeps it. No
 *  name is in it. */
function bothUrl() {
  const now = /[?&]both\b/.test(String(location.search || ''));
  if (now === bothOn() || !location.pathname) return;
  history.replaceState(null, '', location.pathname + (bothOn() ? '?both' : '') + location.hash);
}
function bothChoose(on) {
  if (on === BOTH_WANT) return;
  BOTH_WANT = on;
  prefs.set('sd_both', on ? '1' : '0');
  bothClear();
  bothUrl();
  bothTell('choice');
  drawBoth();
}

/* ================= the choice, and the line under it ================= */
const bothTime = (ts) => {
  const full = fullTime(ts, false);
  return full.slice(0, 10) === fullTime(Date.now() / 1000, false).slice(0, 10) ? clock(ts) : shortTime(full);
};
function drawBothSeg() {
  const seg = bothEl('bothSeg'), there = !!BOTH && BOTH.paired && (BOTH.can || BOTH_WANT);
  if (!seg) return;
  seg.classList.toggle('hidden', !there);
  if (!there) return;
  seg.setAttribute('aria-label', bothWord('title'));
  const button = (on, words, tip) => `<button type="button" data-bo="${on ? 1 : 0}" class="${on === bothOn() ? 'active' : ''}" aria-pressed="${on === bothOn()}" title="${esc(tip)}">${esc(words)}</button>`;
  const names = { a: ltr(hereName()), b: ltr(thereName()) }, html = button(false, bothWord('here'), bothWord('hereTip', names)) + button(true, bothWord('both'), bothWord('bothTip', names));
  if (seg.drawnAs !== html) keepFocus(seg, () => { seg.innerHTML = html; });
  seg.drawnAs = html;
}

/** A text of a system ends without a full stop. */
const bothFull = (s) => s && s.replace(/([^.!?؟…:])$/, '$1.');
/** Is there something to cancel? Not what comes and goes by itself. */
const bothStops = (s) => !s.poll || s.press;
/** What is said of one state of one or more slots. */
function bothSaid(state, all) {
  const n = { a: nameHtml(hereName()), b: nameHtml(thereName()) }, s = all[0], d = s.said || {};
  const words = all.length < bothHere().length ? all.map((x) => x.word).filter(Boolean).map((w) => esc(w())).join(LANG === 'fa' ? '، ' : ', ') : '';
  const of = words ? `<span class="both-of">${words}:</span> ` : '';
  const button = (what, key, cls = '') => ` <button type="button" class="${cls}" data-bo-do="${what}">${bothWord(key, { b: nameHtml(thereName()) })}</button>`;
  if (state === 'coming') {
    const p = (d.progress || {}).there, long = Date.now() - Math.min(...all.map((x) => x.since)) >= BOTH_LONG_MS;
    return { level: 'info', html: `${of}<strong>${bothWord('coming', n)}</strong> ${bothWord('until', n)}${p && p[1] > 1 ? ` <span class="meta">${bothWord('part', { d: p[0], n: p[1] })}</span>` : ''}${
      long && all.some(bothStops) ? button('stop', 'stop', 'link') : ''}` };
  }
  if (state === 'press') return { level: 'info', html: `${of}<strong>${bothWord('onlyNow', n)}</strong> ${bothWord('dear', n)}${button('press', 'press')}` };
  if (state === 'stopped') return { level: 'info', html: `${of}<strong>${bothWord('stopped', n)}</strong> ${bothWord('onlyNow', n)}${button('press', 'press')}` };
  return { level: 'warn', html: `${of}<strong>${bothWord('missing', n)}</strong> ${esc(bothFull(msg(d.why)))} ${d.since ? bothWord('since', { t: esc(bothTime(d.since)) }) : ''} ${bothWord('onlyNow', n)}${button('again', 'again')}` };
}
/** What else is to be known of a sum. */
function bothNotes(all) {
  const n = { a: nameHtml(hereName()), b: nameHtml(thereName()) }, out = [], of = (f) => all.map((s) => f(s.said || {})).find((x) => x);
  const ahead = of((d) => d.ahead);
  if (ahead) out.push(bothWord(ahead > 0 ? 'ahead' : 'behind', { ...n, s: esc(span(Math.abs(ahead))) }));
  if (of((d) => d.lists === false)) out.push(`${bothWord('lists')}${document.body.dataset.role === 'operator' ? ` <a class="link" href="#peer">${bothWord('make')}</a>` : ''}`);
  if (of((d) => d.names === false)) out.push(bothWord('noNames', n));
  const disputed = Math.max(0, ...all.map((s) => (s.said || {}).disputed || 0));
  if (disputed) out.push(bothWord('disputed', { n: disputed }));
  /* What is dear is not asked for again by itself. */
  const old = all.find((s) => (s.said || {}).state === 'press' && s.sum);
  if (old) out.push(`${bothWord('asOf', { t: esc(bothTime(old.sumAt / 1000)) })} <button type="button" class="link" data-bo-do="press">${bothWord('renew')}</button>`);
  return out;
}
/** The slots of the open panel that have something on the page. */
const bothOpen = () => [...BOTH_SLOTS.values()].filter((s) => s.tab === BOTH_TAB || (!s.tab && BOTH_TAB === 'overview'));
const bothHere = () => bothOpen().filter((s) => s.shown);

function bothLineHtml() {
  if (!bothOn()) return ['', ''];
  if (BOTH_ONLY) return ['only', `<strong>${bothWord('only', { p: esc(BOTH_ONLY) })}</strong> <span class="meta">${nameHtml(hereName())}</span>`];
  const all = bothHere(), sums = all.filter((s) => s.shown === 'both');
  const head = `<strong>${bothWord('shown')}</strong> ${nameHtml(hereName())} + ${nameHtml(thereName())}`;
  const parts = ['missing', 'press', 'stopped', 'coming'].map((st) => [st, all.filter((s) => s.shown === st)]).filter(([, of]) => of.length).map(([st, of]) => bothSaid(st, of));
  /* Nothing has come yet: nothing on the page is a sum so far. */
  const first = !all.length && bothOpen().length > 0;
  const level = parts.some((p) => p.level === 'warn') ? 'warn' : parts.length || first ? 'info' : 'ok';
  const rows = [...(first ? [`${head} <span class="meta">${bothWord('asking')}</span>`] : sums.length || !all.length ? [head] : []), ...parts.map((p) => p.html)];
  return [level, rows.map((r) => `<div>${r}</div>`).join('') + bothNotes(sums).map((x) => `<div class="meta">${x}</div>`).join('')];
}
function drawBoth() {
  drawBothSeg();
  const [level, html] = bothLineHtml(), box = bothEl('bothLine');
  if (box) {
    box.className = `both-line${level ? ` both-${level}` : ' hidden'}`;
    if (box.drawnAs !== html) keepFocus(box, () => { box.innerHTML = html; });
    box.drawnAs = html;
  }
  document.body.classList.toggle('shows-both', bothOn());
  /* Beside a part of the page that has a slot of its own. */
  document.querySelectorAll('[data-bo-slot]').forEach((el) => {
    const s = bothOn() && BOTH_SLOTS.get(el.dataset.boSlot), half = s && s.shown && s.shown !== 'both';
    const said = half ? bothWord('onlyA', { a: ltr(hereName()) }) : s && s.shown && el.dataset.boBoth ? bothWord('both') : '';
    if (el.textContent !== said) el.textContent = said;
    el.classList.toggle('warn', !!half);
    el.classList.toggle('hidden', !said);
  });
  /* Words that would speak of this server alone. */
  document.querySelectorAll('[data-bo-word]').forEach((el) => {
    if (bothOn()) el.textContent = bothWord(el.dataset.boWord);
    else if (el.saysBoth) el.textContent = t(el.dataset.i18n);
    el.saysBoth = bothOn();
  });
  document.querySelectorAll('.srv-col').forEach((el) => { el.textContent = bothOn() ? bothWord('server') : ''; });
}

/** "Cancel", "ask it too", "try again": for all that the page shows. */
async function bothDo(what) {
  const all = bothHere();
  if (what === 'stop') {
    all.filter(bothStops).forEach(bothStop);
    return;
  }
  if (what === 'press') {
    /* The yes is for what the page shows now: another time range asks again. */
    all.forEach((s) => { s.yes = s.shown === 'press' || s.shown === 'stopped' || (s.said || {}).state === 'press'; });
    bothTell('press');
    return;
  }
  try { await api('/api/both-again', { method: 'POST' }); } catch (e) { /* the next answer says how it is */ }
  bothTell('again');
}
document.addEventListener('click', (e) => {
  const b = e.target.closest && e.target.closest('[data-bo], [data-bo-do]');
  if (!b) return;
  if (b.dataset.bo) bothChoose(b.dataset.bo === '1');
  else {
    b.disabled = true;
    /* If the line says the same after that, it is drawn anew, with the button. */
    bothDo(b.dataset.boDo).finally(() => { const box = bothEl('bothLine'); if (box) box.drawnAs = null; drawBoth(); });
  }
});
/** The open panel. `only`: its name, if it shows this server alone. */
function bothTab(tab, only = '') {
  BOTH_TAB = tab;
  BOTH_ONLY = only;
  document.dispatchEvent(new CustomEvent('sd:both-tab'));
  drawBoth();
  /* Paired, or updated over there, since this page was opened. */
  if ((!BOTH || !BOTH.can) && Date.now() - BOTH_AT > 15000) loadBoth();
}

/** How the other server is, in one line: for the first page, whatever is chosen
 *  there. `go(place, words)`: a link for whoever may go there. */
function pairLine(go = (place, words) => esc(words)) {
  if (!BOTH || !BOTH.paired || !BOTH.how) return '';
  const h = BOTH.how, out = [], ago = h.ok_at ? whoNow() - h.ok_at : null;
  out.push(h.updating ? esc(bothWord('updating')) : h.why ? `<span class="warn-text">${esc(h.closed ? bothWord('closed') : bothOn() && BOTH.can ? bothWord('gone') : bothWord('notUp', { w: msg(h.why) }))}</span>`
    : ago === null ? esc(bothWord('noWord')) : esc(bothWord('upAt', { s: span(Math.max(0, ago)) })));
  if (BOTH.version) out.push(esc(bothWord('version', { v: ltr(BOTH.version) })) + (BOTH.can ? '' : ` (${esc(bothWord('tooOld', { v: ltr(BOTH.min_version) }))})`));
  if (h.parts !== undefined) out.push(go('pair', !h.parts ? bothWord('sameOff') : h.same === h.parts ? bothWord('sameAll') : bothWord('sameNot', { n: h.parts - h.same })));
  if (h.list_same !== null && h.list_same !== undefined) out.push(go('peer', bothWord(h.list_same ? 'listAll' : 'listNot')));
  return `${srvTag({ server: thereName() })} ${out.join(' · ')}`;
}

/* ================= the share of each server ================= */
/** Behind the name in a row that is a sum: opens the row to the share of each
 *  server, or says which one has all of it. It is opened and closed as a
 *  user's addresses are (names.js). */
const srvFold = (r, key, tight = false) => (!r.by || !r.by.length ? '' : r.by.length === 1 ? ` ${srvTag(r.by[0])}`
  : ` <button type="button" class="who-fold srv-fold" dir="${LANG === 'fa' ? 'rtl' : 'ltr'}" data-who-open="${esc(`${key} srv`)}" aria-expanded="${
    WHO_OPEN.has(`${key} srv`)}" title="${esc(bothWord('shareOf'))}"${tight ? ` aria-label="${esc(bothWord('shareOf'))}"` : ''}>${
    tight ? num(r.by.length) : esc(bothWord('servers', { n: r.by.length }))}</button>`);
/** The first cell of such a row: a long name gives way, the button stays. */
const srvFirst = (r, name, key) => (r.by && r.by.length ? `<td class="who-td"><div>${name}${srvFold(r, key)}</div></td>` : `<td>${name}</td>`);
/** And the lines that it opens. `cells(share)`: those after the first; `cls`:
 *  for the first. */
const srvRows = (r, key, cells, cls = '') => (!r.by || r.by.length < 2 ? '' : r.by.map((x) =>
  `<tr class="who-sub srv-sub${WHO_OPEN.has(`${key} srv`) ? '' : ' hidden'}" data-who-of="${esc(`${key} srv`)}" data-row-id="${esc(`${key} srv ${x.server}`)}"><td class="${cls}">${srvTag(x)}</td>${cells(x)}</tr>`).join(''));
/** The same as a hover text. */
const bySaid = (r, say) => (r && r.by && r.by.length ? `${bothWord('shareOf')}: ${r.by.map((x) => `${ltr(x.server)} ${say(x)}`).join(LANG === 'fa' ? '، ' : ', ')}` : '');

/** A file with what both have. Returns what is to be said about it. */
async function bothFile(slot, name, q, file) {
  let said;
  const reads = bothRead(slot, name, q, { press: true, ends: true }), s = BOTH_SLOTS.get(slot);
  try {
    said = (await reads).both;
    if (s.shown === 'stopped') throw askError(bothWord('gaveUp'));
    await saveFile(await api(`/api/both/${name}/file`, { method: 'POST', raw: true, body: { q: s.sent } }), file);
  } finally { if (BOTH_SLOTS.get(slot) === s) bothDrop(slot); }
  return said.state === 'both' ? '' : `${bothWord('missing', { b: ltr(thereName()) })} ${msg(said.why)} ${bothWord('onlyNow', { a: ltr(hereName()) })}`;
}

document.addEventListener('sd:lang', drawBoth);
document.addEventListener('sd:redraw', drawBoth);
setInterval(() => { if (!document.hidden && (BOTH_WANT || (BOTH && BOTH.paired))) loadBoth(); }, 60000);
drawBoth();
loadBoth();
