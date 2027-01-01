/* Traffic -> DNS queries: how much each user, or address, asks the DNS, how
 * that is spread over all of them, and who would have been over a limit. And
 * Traffic -> Unusual use: what looks like abuse or a broken device.
 *
 * Both only show. Nothing here limits, blocks or slows down anybody.
 */
'use strict';

const UQ = { hours: 24, sort: 'n', down: true, q: '', got: null, open: '', what: null, error: '' };
const UQ_COLS = ['n', 'day', 'hour', 'minute', 'failed', 'nx'];
const UQ_COL = { n: () => t('uq.n'), day: () => t('uq.day'), hour: () => t('uq.hour'), minute: () => t('uq.minute'), failed: () => t('uq.failed'), nx: () => t('uq.nx') };
const UQ_PER = {
  minute: { row: () => t('uq.perMinute'), over: (v) => t('uq.overMinute', v), nobody: (v) => t('uq.nobodyMinute', v), times: () => t('uq.minutes') },
  hour: { row: () => t('uq.perHour'), over: (v) => t('uq.overHour', v), nobody: (v) => t('uq.nobodyHour', v), times: () => t('uq.hours') },
  day: { row: () => t('uq.perDay'), over: (v) => t('uq.overDay', v), nobody: (v) => t('uq.nobodyDay', v), times: () => t('uq.days') },
};

const uqKey = (r) => (r.user ? `u ${r.user}` : r.client_ip);
const uqWho = (r) => (r.user ? { user: r.user } : { client_ip: r.client_ip });
/** Who a row is about: a user, or the address with who had it then. */
function uqCell(r, at) {
  if (r.shown) whoCall({ [r.user]: r.shown });
  return r.user ? whoUser(r.user) : ipCell(r.client_ip, at || UQ.got.t0, at || Math.min(UQ.got.ts, Math.floor(whoNow())));
}
const uqCols = () => UQ_COLS.filter((c) => c !== 'day' || UQ.hours > 24);

async function loadUsage() {
  const ask = { hours: UQ.hours, sort: UQ.sort, down: UQ.down, q: UQ.q };
  await readList('uq', { key: JSON.stringify(ask),
    read: (soon) => (bothOn() ? bothRead('uq', 'usage-table', ask, { tab: 'usage', soon }) : api('/api/usage/table', { method: 'POST', body: ask })),
    state: (kind, text) => {
      UQ.got = null;
      patch($('uqSpread'), stateHtml(kind, text, 4));
      $('uqBody').innerHTML = emptyRow(7, text, kind, 6);
      $('uqCount').textContent = '';
    },
    show: (d) => { UQ.got = d; drawUsage(); } });
}

/** A minute with fewer than 20 queries on one of the two is not in the sum. */
const uqLeast = (d) => (d.both && d.both.state === 'both' ? `<p class="hint">${esc(t('uq.leastMinute'))}</p>` : '');

function drawUsage() {
  const d = UQ.got;
  if (!d) return;
  const said = [];
  if (!d.enabled) said.push(t('uq.off'));
  if (d.since && d.since > d.t0) said.push(t('uq.since', { t: shortTime(fullTime(d.since, false)) }));
  patch($('uqNote'), said.concat((d.notes || []).map(msg)).map((x) => `<p class="hint">${esc(x)}</p>`).join(''));
  const s = d.spread, per = ['minute', 'hour'].concat(UQ.hours > 24 ? ['day'] : []);
  const over = { n: s.of - (s.others || 0), a: s.others };
  patch($('uqSpread'), !s.of ? stateHtml('empty', t('uq.none')) : `<table class="t uq-spread"><thead><tr><th></th>
    <th class="num">${t('uq.median')}</th><th class="num">${percent(95)}</th><th class="num">${percent(99)}</th><th class="num">${t('uq.most')}</th></tr></thead>
    <tbody>${per.map((p) => `<tr><td class="phrase">${UQ_PER[p].row()}</td>${['median', 'p95', 'p99', 'most'].map((k) =>
      `<td class="num">${num(s[p][k])}</td>`).join('')}</tr>`).join('')}</tbody></table>
    <p class="hint">${esc(!d.by_user ? t('uq.spreadIps', { n: s.of }) : s.others ? t('uq.spreadBoth', over) : t('uq.spreadUsers', over))}</p>${uqLeast(d)}`);
  const cols = uqCols();
  $('uqHead').innerHTML = `<tr><th>${t(d.by_user ? 'col.user' : 'col.client')}</th>${cols.map((c) =>
    `<th class="num" aria-sort="${UQ.sort === c ? (UQ.down ? 'descending' : 'ascending') : 'none'}"><button class="link uq-sort" data-uq-sort="${c}">${UQ_COL[c]()}${
      UQ.sort === c ? (UQ.down ? ' ↓' : ' ↑') : ''}</button></th>`).join('')}</tr>`;
  const share = (n, r) => (n ? `${num(n)} <span class="meta">${pct(n / r.n)}</span>` : num(0));
  const cell = (c, r) => (c === 'failed' || c === 'nx' ? share(r[c], r)
      : c === 'n' ? num(r.n) : `<span title="${r[c + '_at'] ? esc(fullTime(r[c + '_at'], false).slice(0, c === 'day' ? 10 : 16)) : ''}">${num(r[c])}</span>`);
  $('uqCount').textContent = t(d.by_user ? 'uq.countUsers' : 'uq.countIps', { n: d.found - (d.found_others || 0) }) + (d.found_others ? ` ${t('mm.others', { n: d.found_others })}` : '') + (d.found > d.rows.length ? ' · ' + t('uq.first', { n: d.rows.length }) : '');
  patch($('uqBody'), d.rows.map((r) => {
    const key = uqKey(r), open = UQ.open === key;
    return `<tr data-row-id="${esc(key)}"><td class="who-td"><div>${uqCell(r)} <button type="button" class="who-fold" data-uq-open="${esc(key)}" aria-expanded="${open}">${t('uq.over')}</button>${srvFold(r, `uq ${key}`, true)}</div></td>
      ${cols.map((c) => `<td class="num">${cell(c, r)}</td>`).join('')}</tr>${srvRows(r, `uq ${key}`, (x) =>
        `<td class="num">${num(x.n)} <span class="meta">${pct(x.n / r.n)}</span></td><td colspan="${cols.length - 1}"></td>`)}${open ? `<tr class="uq-open" data-row-id="${esc(key)} +"><td colspan="${cols.length + 1}">${askedBox(uqWho(r), UQ.hours)}</td></tr>` : ''}`;
  }).join('') + (d.unsure ? `<tr class="who-rest" data-row-id="?"><td class="phrase"><span class="who-none" title="${esc(whoWord('unsureWhy'))}">${esc(whoWord('unsure'))}</span></td><td class="num">${num(d.unsure)}</td><td colspan="${cols.length - 1}"></td></tr>` : '')
    || emptyRow(cols.length + 1, t(UQ.q ? 'uq.notFound' : 'uq.none')));
  askedFill($('uqBody'));
}

async function uqWhatIf() {
  const per = $('uqPer').value, limit = Number($('uqLimit').value), current = asking('what-if');
  patch($('uqWhat'), stateHtml('loading', '', 3));
  try {
    /* For this both have to read a week: the form's button was the yes. */
    const put = (got) => { if (current()) { UQ.what = got; UQ.error = ''; drawWhatIf(); } };
    const got = await (bothOn() ? bothRead('uq-what', 'usage-what-if', { per, limit }, { tab: 'usage', word: () => t('uq.whatIf'), press: true, soon: put })
      : api('/api/usage/what-if', { method: 'POST', body: { per, limit } }));
    if (!current()) return;
    UQ.what = got;
    UQ.error = '';
  } catch (e) {
    if (!current()) return;
    UQ.what = null;
    UQ.error = e.message;
  }
  drawWhatIf();
}

function drawWhatIf() {
  const w = UQ.what;
  if (!w) { patch($('uqWhat'), UQ.error ? `<p class="bad-text" role="alert">${esc(UQ.error)}</p>` : ''); return; }
  const vars = { n: w.over, of: w.of, l: w.limit, k: w.times, q: w.queries };
  const users = !w.who.length || !!w.who[0].user;
  patch($('uqWhat'), `<p class="uq-said"><b>${esc(UQ_PER[w.per][w.over ? 'over' : 'nobody'](vars))}</b> ${w.over ? esc(t('uq.overMore', vars)) : ''}</p>
    ${w.least ? `<p class="hint">${esc(t('uq.least'))}</p>` : ''}
    ${w.since && w.since > w.t0 ? `<p class="hint">${esc(t('uq.since', { t: shortTime(fullTime(w.since, false)) }))}</p>` : ''}
    ${w.who.length ? `<div class="scroll short"><table class="t"><thead><tr><th>${t(users ? 'col.user' : 'col.client')}</th><th class="num">${UQ_PER[w.per].times()}</th><th class="num">${t('uq.mostThen')}</th><th>${t('uq.when')}</th></tr></thead>
      <tbody>${w.who.map((r) => `<tr data-row-id="${esc(uqKey(r))}"><td>${uqCell(r, r.most_at)}</td><td class="num">${num(r.times)}</td><td class="num">${num(r.most)}</td>
        <td>${timeSpan(fullTime(r.most_at, false))}</td></tr>`).join('')}${w.over > w.who.length ? `<tr><td colspan="4" class="meta">${esc(t('gm.andMore', { n: w.over - w.who.length }))}</td></tr>` : ''}</tbody></table></div>` : ''}`);
}

async function uqCsv(b) {
  b.disabled = true;
  $('uqOut').textContent = '';
  try {
    const ask = { hours: UQ.hours, sort: UQ.sort, down: UQ.down, q: UQ.q };
    if (bothOn()) $('uqOut').textContent = await bothFile('uq-csv', 'usage-export', ask, 'dns-queries.csv');
    else await saveFile(await api('/api/usage/export', { method: 'POST', raw: true, body: ask }), 'dns-queries.csv');
  } catch (e) { $('uqOut').textContent = e.message; }
  b.disabled = false;
}

$('uqHours').addEventListener('change', () => { UQ.hours = Number($('uqHours').value); if (UQ.hours <= 24 && UQ.sort === 'day') UQ.sort = 'n'; loadUsage(); });
$('uqFind').addEventListener('keydown', (e) => { if (e.key === 'Enter') { UQ.q = $('uqFind').value.trim(); loadUsage(); } });
$('uqFind').addEventListener('search', () => { if (UQ.q !== $('uqFind').value.trim()) { UQ.q = $('uqFind').value.trim(); loadUsage(); } });
$('uqReload').addEventListener('click', () => { UQ.q = $('uqFind').value.trim(); loadUsage(); });
$('uqHead').addEventListener('click', (e) => {
  const b = e.target.closest('[data-uq-sort]');
  if (!b) return;
  UQ.down = UQ.sort === b.dataset.uqSort ? !UQ.down : true;
  UQ.sort = b.dataset.uqSort;
  loadUsage();
});
$('uqBody').addEventListener('click', (e) => {
  const b = e.target.closest('[data-uq-open]');
  if (b) { UQ.open = UQ.open === b.dataset.uqOpen ? '' : b.dataset.uqOpen; drawUsage(); }
});
$('uqIf').addEventListener('submit', (e) => { e.preventDefault(); uqWhatIf(); });
if ($('uqCsv')) $('uqCsv').addEventListener('click', (e) => uqCsv(e.currentTarget));

/* ================= unusual use ================= */
let UU = null, UU_NONE = null, UU_NONE_ERROR = '';
const UU_KIND = { flood: () => t('uu.flood'), nx: () => t('uu.nx'), tunnel: () => t('uu.tunnel'), large: () => t('uu.large') };
const UU_LIMITS = [(v) => t('uu.lFlood', v), (v) => t('uu.lNx', v), (v) => t('uu.lLong', v), (v) => t('uu.lTxt', v), (v) => t('uu.lAny', v), (v) => t('uu.lBig', v), (v) => t('uu.lEnd', v)];

async function loadUnusual() {
  await readList('uu', { read: (soon) => (bothOn() ? bothRead('uu', 'unusual', {}, { tab: 'unusual', soon }) : api('/api/unusual')),
    state: (kind, text) => { UU = null; patch($('uuNow'), stateHtml(kind, text, 4)); },
    show: (d) => { UU = d; drawUnusual(); } });
  /* Of the names, and it takes longer: after the list. */
  if (!NAMES) { UU_NONE = null; $('uuNoneCard').classList.add('hidden'); return; }
  $('uuNoneCard').classList.remove('hidden');
  const current = asking('uu-none');
  if (!UU_NONE) patch($('uuNone'), stateHtml('loading', '', 4));
  try {
    const put = (got) => { if (current()) { UU_NONE = got; UU_NONE_ERROR = ''; drawNobodys(); } };
    const got = await (bothOn() ? bothRead('uu-none', 'unusual-unknown', {}, { tab: 'unusual', word: () => t('uu.nobody'), soon: put })
      : api('/api/unusual/unknown', { method: 'POST', body: {} }));
    if (!current()) return;
    UU_NONE = got;
    UU_NONE_ERROR = '';
  } catch (e) {
    if (!current()) return;
    UU_NONE_ERROR = e.message;
  }
  drawNobodys();
}

/** What was seen, in numbers. `m`: the worst minute, or the last. */
function uuSays(kind, m) {
  if (!m) return '';
  const v = { r: m.rate, n: m.queries, s: m.share === undefined ? '' : percent(m.share), k: m.asked, l: m.limit, o: m.others };
  const of = m.domain ? ` <bdi class="mono" dir="ltr">${esc(m.domain)}</bdi>` : '';
  const txt = m.what === 'txt', any = m.what === 'any';
  const how = kind === 'flood' ? t(m.others ? 'uu.sFloodOf' : 'uu.sFlood', v)
    : kind === 'nx' ? t('uu.sNx', v) : kind === 'tunnel' ? t(txt ? 'uu.sTxt' : 'uu.sLong', v)
      : t(any ? 'uu.sAny' : 'uu.sBig', v);
  return esc(how) + of;
}

function uuRow(e, ended) {
  const until = ended ? e.ended : Math.max(e.since, e.last);
  return `<div class="uu-row" data-row-id="${esc(`${e.server || ''} ${e.client_ip} ${e.kind} ${e.since}`)}"><div class="uu-head"><b>${UU_KIND[e.kind]()}</b> ${srvTag(e)} ${ipCell(e.client_ip, e.since, until)}
    <span class="meta">${ended ? `${timeSpan(fullTime(e.since, false))} – ${timeSpan(fullTime(e.ended, false))}` : esc(t('uu.sinceT', { t: '%T' })).replace('%T', () => timeSpan(fullTime(e.since, false)))}</span>
    ${!ended && !READONLY && e.here !== false ? `<button class="ghost" data-uu-know="${esc(e.client_ip)}" title="${esc(t('uu.knowHint'))}">${t('uu.know')}</button>` : ''}</div>
    <p>${uuSays(e.kind, e.most)}${!ended && e.now ? ` <span class="meta">${esc(t('uu.nowR', { r: e.now.rate }))}</span>` : ''}</p></div>`;
}

/** Of each server for itself, whether what it says is of now. */
function uuOld(d) {
  const say = (x) => (!x.recording ? t('uu.off') : !x.enabled ? t('uu.disabled') : x.fresh ? '' : x.at ? t('uu.old', { t: shortTime(fullTime(x.at, false)) }) : t('uu.notYet'));
  return (d.by || [{ ...d, server: '' }]).map((x) => [x, say(x)]).filter(([, w]) => w).map(([x, w]) => `<p class="hint warn-text">${srvTag(x)} ${esc(w)}</p>`).join('');
}

function drawUnusual() {
  const d = UU;
  if (!d) return;
  const L = d.limits;
  patch($('uuNow'), !d.recording ? stateHtml('empty', t('uu.off')) : !d.enabled ? stateHtml('empty', t('uu.disabled'))
    : uuOld(d)
      + (d.on.length ? d.on.map((e) => uuRow(e, false)).join('') : d.fresh ? quietHtml('ok', t('uu.none')) : ''));
  $('uuEndedCard').classList.toggle('hidden', !d.ended.length);
  patch($('uuEnded'), d.ended.map((e) => uuRow(e, true)).join(''));
  $('uuKnownCard').classList.toggle('hidden', !d.known.length);
  patch($('uuKnown'), d.known.map((k) => `<div class="uu-row" data-row-id="${esc(k.client_ip)}"><div class="uu-head">${ipCell(k.client_ip, NOW)}
    <span class="meta">${esc(t(k.by ? 'uu.knownBy' : 'uu.knownAt', { u: k.by, t: shortTime(fullTime(k.at, false)) }))}${k.now.length ? ` · ${esc(t('uu.stillOn', { k: k.now.map((x) => UU_KIND[x]()).join(LIST_COMMA()) }))}` : ''}</span>
    ${READONLY ? '' : `<button class="ghost" data-uu-forget="${esc(k.client_ip)}">${t('uu.forget')}</button>`}</div></div>`).join(''));
  patch($('uuLimits'), `<ul class="hint">${UU_LIMITS.map((say) => `<li>${esc(say({
    m: L.minutes, f: L.flood, x: L.flood_times, s: L.nx_share, n: L.nx_names, a: L.long_names, b: L.long_length, c: L.txt, d: L.any, g: L.large_times, z: L.large_bytes, e: L.end_share }))}</li>`).join('')}</ul>`);
}

function drawNobodys() {
  const d = UU_NONE;
  if (!d) { if (UU_NONE_ERROR) patch($('uuNone'), stateHtml('error', UU_NONE_ERROR)); return; }
  patch($('uuNone'), !d.found ? quietHtml('ok', t('uu.allKnown')) : `<p>${esc(t('uu.noneSum', { n: d.found, q: d.n, p: d.all ? pct(d.n / d.all) : pct(0) }))}</p>
    <div class="scroll short"><table class="t"><thead><tr><th>${t('col.client')}</th><th class="num">${t('uq.n')}</th><th class="num">${t('uq.hour')}</th></tr></thead><tbody>
    ${d.rows.map((r) => `<tr data-row-id="${esc(r.client_ip)}">${srvFirst(r, whoIp(r.client_ip), `uu ${r.client_ip}`)}<td class="num">${num(r.n)}</td><td class="num">${num(r.hour)}</td></tr>${
      srvRows(r, `uu ${r.client_ip}`, (x) => `<td class="num">${num(x.n)}</td><td></td>`)}`).join('')}
    ${d.found > d.rows.length ? `<tr><td colspan="3" class="meta">${esc(t('gm.andMore', { n: d.found - d.rows.length }))}</td></tr>` : ''}</tbody></table></div>`);
}

$('tab-unusual').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-uu-know], [data-uu-forget]');
  if (!b) return;
  b.disabled = true;
  $('uuOut').textContent = '';
  const on = b.dataset.uuKnow !== undefined;
  try {
    await api(on ? '/api/unusual/known' : '/api/unusual/not-known', { method: 'POST', body: { client_ip: on ? b.dataset.uuKnow : b.dataset.uuForget } });
    await loadUnusual();
  } catch (err) { $('uuOut').textContent = err.message; }
  b.disabled = false;
});
$('uuReload').addEventListener('click', loadUnusual);

TAB_LOADERS.usage = () => loadUsage();
TAB_LOADERS.unusual = () => loadUnusual();
document.addEventListener('sd:redraw', () => { drawUsage(); drawWhatIf(); drawUnusual(); drawNobodys(); });
document.addEventListener('sd:both', (e) => {
  if (e.detail === 'choice') {
    Object.assign(UQ, { got: null, what: null, error: '' });
    UU_NONE = null;
    drawWhatIf();
  } else if (BOTH_SLOTS.has('uq-what') && TAB === 'usage') uqWhatIf();
});
document.addEventListener('sd:first', () => { if (UQ.got) loadUsage(); UQ.what = null; drawWhatIf(); });
