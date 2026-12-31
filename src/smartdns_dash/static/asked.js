/* What one user, or one address, asked the DNS for over time, beside the
 * others (POST /api/usage/one): for both pages, after names.js. The queries of
 * each hour are bars; the two marks over them are the others in that hour:
 * half of them asked no more than the first, 19 of 20 no more than the second.
 *
 * A page puts askedBox() somewhere and calls askedFill() when it has drawn.
 */
'use strict';

const ASK_STR = {
  title: ['DNS queries, hour by hour', 'درخواست‌های DNS، ساعت به ساعت'],
  sum: ['%n queries · busiest hour %h (%a) · busiest minute %m (%b)', '%n درخواست · پرترین ساعت %h (%a) · پرترین دقیقه %m (%b)'],
  few: ['%n queries · busiest hour %h (%a)', '%n درخواست · پرترین ساعت %h (%a)'],
  share: ['%f failed, %x for names that do not exist', '%f ناموفق، %x برای نام‌هایی که وجود ندارند'],
  one: ['this one', 'همین یکی'],
  median: ['half of the others ask no more than this', 'نیمی از بقیه بیشتر از این نمی‌پرسند'],
  p95: ['95% of the others ask no more than this', '۹۵٪ بقیه بیشتر از این نمی‌پرسند'],
  tip: ['%w: %n queries. Of %o others: half up to %m, 95% up to %p', '%w: %n درخواست. از %o نفر دیگر: نیمی تا %m، ۹۵٪ تا %p'],
  none: ['No query is counted in this time.', 'در این زمان درخواستی شمرده نشده.'],
  off: ['Queries are counted by the activity log, which is switched off.', 'درخواست‌ها را ثبت فعالیت می‌شمارد که خاموش است.'],
  since: ['Counted since %t.', 'از %t شمرده می‌شود.'],
  whatBoth: ['The answers that each of the two servers sent over UDP, those from its cache too. Not counted: DNS over TCP, and what was not answered.',
    'پاسخ‌هایی که هر کدام از دو سرور با UDP فرستاده، آن‌هایی که از کش بوده هم. شمرده نمی‌شود: DNS روی TCP و آنچه جواب نگرفته.'],
  what: ['The answers this server sent over UDP, those from its cache too. Not counted: DNS over TCP, and what was not answered.',
    'پاسخ‌هایی که این سرور با UDP فرستاده، پاسخ‌های کش هم. شمرده نمی‌شود: DNS روی TCP و آنچه جواب نگرفته.'],
};
const askWord = translator(ASK_STR);
const ASKED_ONE = new Map();        // key -> { at, got, error }
const ASKED_ONE_MS = 120000;

const askedBox = (who, hours) => `<div class="asked" data-keep data-asked="${esc(JSON.stringify({ ...who, hours }))}"></div>`;

/* With "Both" each box has a place of its own: more than one can be there. */
const askedSlot = (key) => `asked ${key}`;
const ASKED_BOXES = new Map();      // slot -> the box, to know when it is gone
/** Fill each askedBox() in `root` that is not filled. With "Both" those of
 *  another panel wait until that one is open. */
function askedFill(root) {
  ASKED_BOXES.forEach((el, slot) => { if (!el.isConnected || askedSlot(el.dataset.asked) !== slot) { ASKED_BOXES.delete(slot); bothDrop(slot); } });
  root.querySelectorAll('[data-asked]').forEach((el) => {
    if (el.askedOf === el.dataset.asked) return;
    el.askedTab ||= BOTH_TAB;
    if (bothOn() && el.askedTab !== BOTH_TAB) return;
    el.askedOf = el.dataset.asked;
    askedLoad(el, el.dataset.asked);
  });
}

async function askedLoad(el, key) {
  const both = bothOn(), kept = `${both ? 'both ' : ''}${key}`;
  let one = ASKED_ONE.get(kept);
  if (!one || Date.now() - one.at > ASKED_ONE_MS) {
    el.innerHTML = stateHtml('loading', '', 4);
    try {
      if (both) ASKED_BOXES.set(askedSlot(key), el);
      const got = both ? await bothRead(askedSlot(key), 'usage-one', JSON.parse(key), { word: () => askWord('title'), soon: (part) => askedShow(el, key, { got: part }) })
        : await api('/api/usage/one', { method: 'POST', body: JSON.parse(key) });
      /* A half is not kept: the other one may be there the next time. */
      one = { at: both && got.both.state !== 'both' ? 0 : Date.now(), got };
    } catch (e) { one = { at: 0, error: e.message }; }
    ASKED_ONE.set(kept, one);
    if (ASKED_ONE.size > 20) ASKED_ONE.delete(ASKED_ONE.keys().next().value);
  }
  if (both === bothOn()) askedShow(el, key, one);
}
document.addEventListener('sd:both', () => {
  document.querySelectorAll('[data-asked]').forEach((el) => { el.askedOf = ''; });
  askedFill(document);
});
document.addEventListener('sd:both-tab', () => { if (bothOn()) askedFill(document); });

function askedShow(el, key, one) {
  if (el.dataset.asked !== key) return;
  const draw = () => { if (el.clientWidth) { el.askedWidth = el.clientWidth; el.innerHTML = one.error ? stateHtml('error', one.error) : askedHtml(one.got, el.clientWidth); } };
  el.askedDraw = draw;
  draw();
  if (el.askedWatch) return;
  el.askedWatch = new ResizeObserver(() => { if (el.isConnected && Math.abs(el.clientWidth - (el.askedWidth || 0)) > 4) el.askedDraw(); });
  el.askedWatch.observe(el);
}

const askedAt = (ts) => esc(shortTime(fullTime(ts, false)));

function askedHtml(d, width) {
  const said = [];
  if (!d.enabled) said.push(askWord('off'));
  if (d.since && d.since > d.t0) said.push(askWord('since', { t: shortTime(fullTime(d.since, false)) }));
  const both = d.both && d.both.state === 'both';
  if (both && d.minute) said.push(t('uq.leastMinute'));
  const note = `<p class="hint">${said.concat(askWord(both ? 'whatBoth' : 'what')).map(esc).join(' ')}</p>`;
  if (!d.n) return stateHtml('empty', askWord('none')) + note;
  const facts = esc(askWord(d.minute ? 'sum' : 'few', { n: d.n, h: d.hour, a: '%A', m: d.minute, b: '%B' }))
    .replace('%A', () => askedAt(d.hour_at)).replace('%B', () => askedAt(d.minute_at));
  return `<p class="asked-sum">${facts}${d.failed || d.nx ? ` · ${esc(askWord('share', { f: pct(d.failed / d.n), x: pct(d.nx / d.n) }))}` : ''}${d.by ? ` · <span class="meta">${esc(bySaid(d, (x) => num(x.n)))}</span>` : ''}</p>
    ${askedChart(d, width)}
    <div class="legend"><span><i class="sw sw-from"></i>${esc(askWord('one'))}</span><span><i class="sw asked-k1"></i>${esc(askWord('median'))}</span>
      <span><i class="sw asked-k2"></i>${esc(askWord('p95'))}</span></div>${note}`;
}

function askedChart(d, width) {
  const left = 44, right = 4, top = 8, height = 170, base = height - 20;
  const first = Math.ceil(d.t0 / 3600) * 3600, n = Math.max(1, Math.ceil((d.t1 - first) / 3600)), at = new Map(d.hours.map((h) => [h.at, h]));
  const slot = (width - left - right) / n, bw = Math.max(1, Math.min(24, slot - (slot > 4 ? 2 : 0.5)));
  const top3 = Math.max(4, ...d.hours.map((h) => Math.max(h.n, h.p95))), mag = Math.pow(10, Math.floor(Math.log10(top3 / 3)));
  const step = [1, 2, 2.5, 5, 10].map((x) => x * mag).find((x) => x >= top3 / 3), max = Math.ceil(top3 / step) * step;
  const y = (v) => base - (v / max) * (base - top), out = [];
  for (let v = 0; v <= max; v += step) {
    out.push(`<line class="${v ? 'grid' : 'axis'}" x1="${left}" x2="${width - right}" y1="${y(v)}" y2="${y(v)}"/><text x="${left - 6}" y="${y(v) + 4}" text-anchor="end">${compact(v)}</text>`);
  }
  const every = [1, 3, 6, 12, 24, 48].find((h) => h * slot >= 62) || 48;
  for (let i = 0; i < n; i++) {
    const ts = first + i * 3600, h = at.get(ts), x = left + i * slot, days = Math.round((ts + SERVER_TZ) / 3600);
    if (days % every === 0 && x < width - 34) out.push(`<text x="${x}" y="${height - 4}">${esc(every >= 24 ? fullTime(ts, false).slice(5, 10) : digits(clock(ts)))}</text>`);
    if (!h) continue;
    const mark = (v, c) => (v ? `<line class="${c}" x1="${x}" x2="${x + slot}" y1="${y(v)}" y2="${y(v)}"/>` : '');
    out.push(`<g class="asked-h"><rect class="asked-hit" x="${x}" y="${top}" width="${slot}" height="${base - top}"/>${
      h.n ? `<rect class="s1" x="${x + (slot - bw) / 2}" y="${y(h.n)}" width="${bw}" height="${Math.max(1, base - y(h.n))}"/>` : ''}${mark(h.median, 'asked-m1')}${mark(h.p95, 'asked-m2')}
      <title>${esc(askWord('tip', { w: shortTime(fullTime(ts, false)), n: h.n, o: h.of, m: h.median, p: h.p95 }))}</title></g>`);
  }
  return `<div class="chart-box" dir="ltr"><svg class="chart" width="${width}" height="${height}" role="img" aria-label="${esc(askWord('title'))}">${out.join('')}</svg></div>`;
}
