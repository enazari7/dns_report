/* The tests of the games (gametests.py): on the tiles and the opened group of
 * the Overview, and their card under Settings. Each goes the way of a user:
 * the DNS of this server, its proxy, and through it to the destination.
 */
'use strict';

const GT_STEPS = ['dns', 'proxy', 'far'];
const GT_STEP = { dns: () => t('gt.dns'), proxy: () => t('gt.proxy'), far: () => t('gt.far') };
const GT_PLACE = { dns: () => t('gt.atDns'), proxy: () => t('gt.atProxy'), destination: () => t('gt.atFar'), tunnel: () => t('gt.atTunnel'), unsure: () => t('gt.atUnsure') };
let GT = null, GT_ERROR = '', GT_NAMES = null, GT_TRY = null, GT_ASK = '';

const gtMs = (ms) => t('gt.ms', { n: Math.max(1, Math.round(ms)) });
const gtPlace = (p) => (GT_PLACE[p] ? GT_PLACE[p]() : '');

/** Of a group's tests, for its tile: the one that is down, or the slowest. */
function gtTile(group) {
  const of = ((OV && OV.games && OV.games.tests) || []).filter((x) => x.group === group);
  const down = of.filter((x) => x.state === 'down').sort((a, b) => a.since - b.since)[0];
  if (down) return `<span class="gt-line bad-text">${srvTag(down)} ${esc(t('gt.tileBad', { t: gtSince(down.since) }))}</span>`;
  const ok = of.filter((x) => x.state === 'ok' && x.ms != null).sort((a, b) => b.ms - a.ms)[0];
  return ok ? `<span class="gt-line">${esc(t('gt.tileOk', { ms: gtMs(ok.ms) }))}</span>` : of.length ? `<span class="gt-line">${esc(t('gt.tileWait'))}</span>` : '';
}
/** The clock, and the day too if it was not today. */
const gtSince = (ts) => (fullTime(ts, false).slice(0, 10) === fullTime(whoNow(), false).slice(0, 10) ? clock(ts) : shortTime(fullTime(ts, false)));

/** How it is: a word, and where it fails. */
function gtState(x) {
  if (x.state === 'waiting') return `<span class="tag">${t('gt.waiting')}</span>`;
  if (x.state === 'down') return `<span class="tag bad">${esc(t('gt.fails', { t: gtSince(x.since) }))}</span> <span class="meta">${esc(gtWhy(x))}</span>`;
  return `<span class="tag ok">${t('gt.ok')}</span> <span class="meta">${x.ms != null ? esc(gtMs(x.ms)) : esc(t('gt.once') + ' ' + gtWhy(x))}</span>`;
}
const gtWhy = (x) => [x.place && t('gt.failsAt', { p: gtPlace(x.place) }), x.why && `(${msg(x.why)})`].filter(Boolean).join(' ');

const gtId = (x) => `${x.here === false ? 'b' : ''}${x.id}`;       // of two servers: each its own
/** Under an opened group of the Overview: each of its tests, over time. */
function gtOpened(tests) {
  if (!tests || !tests.length) return '';
  return `<div class="gt-of"><h4>${t('gt.title')}</h4>${tests.map((x) => `<div data-row-id="t ${esc(gtId(x))}">
    <p>${srvTag(x)} <b><bdi>${esc(x.label)}</bdi></b> <bdi class="mono meta" dir="ltr">${esc(x.sni)}:${x.port}</bdi> ${gtState(x)}</p><div class="gt-chart" id="gtChart-${esc(gtId(x))}" data-keep></div></div>`).join('')}</div>`;
}
function gtDrawOpened(data) {
  (data.tests || []).forEach((x) => { const el = $(`gtChart-${gtId(x)}`); if (el) drawFitting(el, (width) => gtChart(el, x, data, width)); });
}

/** How long each step took: one on the other; a run that failed is a mark. */
function gtChart(el, x, data, width) {
  if (!x.series.length) { el.innerHTML = stateHtml('empty', t('gt.noRun')); return; }
  const left = 46, right = 4, top = 8, height = 130, base = height - 20, plotW = width - left - right;
  const bars = chartBars({ hours: data.hours, bucket_seconds: 300, ts: data.ts, series: [] }, Math.floor(plotW / 6));
  const secs = bars[0].end - bars[0].ts, slot = plotW / bars.length, bw = Math.min(24, Math.max(2, slot - 1.5));
  bars.forEach((b) => { b.runs = 0; b.failed = 0; GT_STEPS.forEach((k) => { b[k] = 0; }); });
  x.series.forEach((r) => {
    const b = bars[Math.floor((r.ts - bars[0].ts) / secs)];
    if (!b) return;
    b.runs++;
    if (r.failed) { b.failed++; b.where = r.failed; } else GT_STEPS.forEach((k) => { b[k] += r[k] || 0; });
  });
  bars.forEach((b) => GT_STEPS.forEach((k) => { if (b.runs > b.failed) b[k] /= b.runs - b.failed; }));
  const ticks = niceNumbers(Math.max(10, ...bars.map((b) => GT_STEPS.reduce((n, k) => n + b[k], 0)))), max = ticks[ticks.length - 1];
  const tall = (v) => (v / max) * (base - top);
  const out = ticks.map((v) => `<line class="${v ? 'grid' : 'axis'}" x1="${left}" x2="${width - right}" y1="${base - tall(v)}" y2="${base - tall(v)}"/>
    <text x="${left - 6}" y="${base - tall(v) + 4}" text-anchor="end">${v ? num(v) + ' ms' : num(0)}</text>`);
  const every = LABEL_STEPS.find((s) => s >= secs && (s / secs) * slot >= 62) || 604800;
  bars.forEach((b, i) => {
    const at = left + i * slot + (slot - bw) / 2;
    let y = base;
    out.push(`<g class="bar">${GT_STEPS.map((k, n) => {
      const h = tall(b[k]);
      if (h < 0.4) return '';
      y -= h;
      return `<path class="gu-c${n + 1}" d="${barPath(at, y, bw, h, k === 'far')}"/>`;
    }).join('')}${b.failed ? `<path class="sbad" d="${barPath(at, base - 9, bw, 9, true)}"/>` : ''}</g>`);
    if ((b.ts + SERVER_TZ) % every === 0 && left + i * slot < width - 34) out.push(`<text x="${left + i * slot}" y="${height - 4}">${esc(chartTime(b.ts, data.hours))}</text>`);
  });
  const pauses = pauseBoxes(data.down, (ts) => left + ((ts - bars[0].ts) / secs) * slot, left, width - right);
  chartFrame(el, { width, height, top, h: base - top, cursor: slot, inside: out.join('') + pauseMarks(pauses, top, base - top), label: chartLabel(`${x.label}, ${t('gt.title')}`, pauses),
    under: `<div class="legend">${GT_STEPS.map((k, n) => `<span><i class="sw gu-c${n + 1}"></i>${esc(GT_STEP[k]())}</span>`).join('')}<span><i class="sw sw-bad"></i>${esc(t('gt.failed'))}</span>${pauses.length ? pauseKey() : ''}</div>` });
  chartHover(el, { count: bars.length, width, pauses, down: data.down, span: (i) => [bars[i].ts, bars[i].end],
    pick: (px) => (px < left ? -1 : Math.floor((px - left) / slot)), at: (i) => left + (i + 0.5) * slot, cursor: (i) => left + i * slot,
    tip: (i) => { const b = bars[i]; return [`${chartWhen(b.ts, data.hours)} – ${chartTime(b.end, 1)}`,
      ...(b.runs > b.failed ? GT_STEPS.map((k, n) => [`gu-c${n + 1}`, gtMs(b[k]), GT_STEP[k]()]) : []),
      ...(b.failed ? [['sw-bad', num(b.failed), t('gt.failedAt', { p: GT_STEP[GT_STEPS[b.where - 1]]() })]] : []),
      ...(b.runs ? [] : [['', '-', t('gt.noRun')]])]; } });
}

/* ================= Settings ================= */
async function loadTests() {
  const current = asking('tests');
  try {
    const got = await api('/api/tests');
    if (!current()) return;
    GT = got;
    GT_ERROR = '';
  } catch (e) { if (!current()) return; GT_ERROR = e.message; }
  if (!READONLY && !CHOICE.length) await loadAllow();   // the groups to choose from
  drawTests();
  if (!bothOn()) { GT_BOTH = null; return; }
  /* What the other server finds on its own way stands under each. */
  const put = (got) => { if (current()) { GT_BOTH = got; drawTests(); } };
  try { put(await bothRead('tests', 'tests', {}, { tab: 'settings', poll: true, soon: put })); } catch (e) { /* this server's stay */ }
}
let GT_BOTH = null;
document.addEventListener('sd:both', () => { GT_BOTH = null; if (TAB === 'settings') loadTests(); });
/** How the same test is on the other server, or nothing. */
function gtThere(x) {
  const same = ((GT_BOTH && GT_BOTH.tests) || []).find((y) => (y.by || []).some((z) => z.here && z.id === x.id));
  return (same ? same.by.filter((z) => !z.here) : []).map((z) => `<div>${srvTag(z)} ${gtState(z)}</div>`).join('');
}
/** And those that only the other one has: they are changed there. */
const gtOnlyThere = () => ((GT_BOTH && GT_BOTH.tests) || []).filter((x) => x.here === false).map((x) =>
  `<div class="gt-row" data-row-id="b${esc(x.id)}"><div>${srvTag(x)} <b><bdi>${esc(x.label)}</bdi></b> <bdi class="mono" dir="ltr">${esc(x.sni)}:${x.port}</bdi>
      <span class="meta">${x.kind === 'tcp' ? t('gt.tcp') : t('gt.tls')}</span> ${x.group ? groupTag(x.group) : ''}</div><div>${gtState(x)}</div></div>`).join('');

function drawTests() {
  if (!GT) { patch($('gtList'), stateHtml(GT_ERROR ? 'error' : 'loading', GT_ERROR, 2)); return; }
  $('gtEvery').textContent = t('gt.every', { m: GT.minutes, n: GT.tests.length, k: GT.most });
  patch($('gtList'), GT.tests.map((x) => `<div class="gt-row" data-row-id="${esc(x.id)}"><div><b><bdi>${esc(x.label)}</bdi></b> <bdi class="mono" dir="ltr">${esc(x.sni)}:${x.port}</bdi>
      <span class="meta">${x.kind === 'tcp' ? t('gt.tcp') : t('gt.tls')}</span> ${x.group ? `${groupTag(x.group)}` : ''}${x.listed ? '' : ` <span class="warn-text">${esc(t('gt.notListed'))}</span>`}</div>
      <div>${GT_BOTH && gtThere(x) ? `<div>${srvTag({ server: hereName() })} ${gtState(x)}</div>${gtThere(x)}` : gtState(x)}</div>${READONLY ? '' : GT_ASK === x.id ? `<div class="btn-line end"><button class="ghost" data-gt-yes="${esc(x.id)}">${t('gt.removeYes')}</button><button class="ghost" data-gt-no>${t('gt.keep')}</button></div>`
        : `<button class="ghost" data-gt-gone="${esc(x.id)}">${t('gt.remove')}</button>`}</div>`).join('') + gtOnlyThere() || quietHtml('idle', t('gt.none')));
  if (READONLY) return;
  const box = $('gtGroup'), was = box.value, groups = ((OV && OV.games && OV.games.tiles) || []).map((x) => x.group).concat(CHOICE);
  box.innerHTML = `<option value="">${t('gt.pickGroup')}</option>` + [...new Set(groups.filter(Boolean))].sort().map((g) => `<option value="${esc(g)}">${esc(groupText(g))}</option>`).join('');
  box.value = was;
  drawTestNames();
  $('gtAdd').disabled = GT.tests.length >= GT.most;
}

function drawTestNames() {
  const d = GT_NAMES, group = $('gtGroup').value;
  patch($('gtNames'), !group ? '' : !d || d.group !== group ? stateHtml('loading', '', 1) : d.error ? `<p class="bad-text">${esc(d.error)}</p>`
    : `<p class="hint">${esc(t(d.names.length ? 'gt.busiest' : 'gt.noNames', { n: d.days }))}</p><div class="gt-names">${d.names.map((r) =>
      `<button type="button" class="ghost" data-gt-name="${esc(r.sni)}"><bdi class="mono" dir="ltr">${esc(r.sni)}</bdi> <span class="meta">${compact(r.conns)}</span></button>`).join('')}</div>`);
}

async function gtOffer() {
  const group = $('gtGroup').value;
  GT_NAMES = null;
  drawTestNames();
  if (!group) return;
  let got;
  try { got = await api('/api/tests/names?group=' + encodeURIComponent(group)); }
  catch (e) { got = { group, names: [], error: e.message }; }
  if ($('gtGroup').value !== group) return;
  GT_NAMES = got;
  drawTestNames();
}

const gtBody = () => ({ label: $('gtLabel').value.trim(), name: $('gtName').value.trim(), port: Number($('gtPort').value), kind: $('gtKind').value });

function drawTry() {
  const d = GT_TRY;
  if (!$('gtOut')) return;
  patch($('gtOut'), !d ? '' : d.busy ? stateHtml('loading', t('gt.trying')) : d.said ? alertBox('ok', esc(d.said)) : d.error ? alertBox('error', esc(d.error))
    : alertBox(d.ok ? 'ok' : 'warn', `<b>${esc(d.ok ? t('gt.works') : gtWhy(d))}</b> ${GT_STEPS.filter((k) => d.steps[k] != null).map((k) =>
      `${esc(GT_STEP[k]())}: ${esc(gtMs(d.steps[k]))}`).join(' · ')}`));
}

async function gtDo(path, body, done) {
  GT_TRY = { busy: true };
  ['gtTry', 'gtAdd'].forEach((id) => { $(id).disabled = true; });
  drawTry();
  try { GT_TRY = done(await post(path, body)); } catch (e) { GT_TRY = { error: e.message }; }
  ['gtTry', 'gtAdd'].forEach((id) => { $(id).disabled = false; });
  drawTry();
  drawTests();
}

if ($('gtForm')) {
  $('gtGroup').addEventListener('change', gtOffer);
  $('gtNames').addEventListener('click', (e) => {
    const b = e.target.closest('[data-gt-name]');
    if (!b) return;
    $('gtName').value = b.dataset.gtName;
    if (!$('gtLabel').value.trim()) $('gtLabel').value = $('gtGroup').value;
    $('gtTry').focus();
  });
  $('gtTry').addEventListener('click', () => gtDo('/api/tests/try', gtBody(), (got) => got));
  $('gtForm').addEventListener('submit', (e) => {
    e.preventDefault();
    gtDo('/api/tests/add', gtBody(), (got) => {
      GT = got;
      ['gtLabel', 'gtName'].forEach((id) => { $(id).value = ''; });
      return { said: t('gt.added', { m: got.minutes }) };
    });
  });
  $('gtList').addEventListener('click', async (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    const d = b.dataset;
    if (d.gtGone) GT_ASK = d.gtGone;
    else if (d.gtNo !== undefined) GT_ASK = '';
    else if (d.gtYes) {
      GT_ASK = '';
      await gtDo('/api/tests/remove', { id: d.gtYes }, (got) => { GT = got; return { said: t('gt.removed') }; });
      return;
    }
    drawTests();
  });
}
document.addEventListener('sd:tab', (e) => { if (e.detail === 'settings') loadTests(); });
document.addEventListener('sd:redraw', () => { if (GT) drawTests(); drawTry(); });
poll(30000, ['settings'], loadTests);
document.addEventListener('sd:said', () => { if (GT) drawTests(); });
