/* The Health panel: the checks, and what the server and this dashboard use.
 *
 * Everything here is read. The one button asks the server to look again now,
 * which the read-only account may do as well.
 */
'use strict';

const RES_REFRESH_MS = 60000;

let HC = null;              // GET /api/health
let HC_NOTE = null;         // why the button did nothing: a server message
let HC_TIMER = null;
const HC_OPEN = {};         // what the user opened or closed, by check
let RES = null;             // GET /api/resources
let RES_HOURS = 3;
/* A tile that has a place of its own links to it. */
const MORE_TAB = { logs: 'tab.logs' };

/* ================= checks ================= */
async function loadHealth() {
  const current = asking('health');
  if (!HC) $('hcList').innerHTML = stateHtml('loading', t('hc.loading'));
  let got;
  try {
    got = await api('/api/health');
  } catch (e) {
    /* What was shown stays; beside the button, why it is not new. */
    if (current() && HC) $('hcNote').textContent = e.message;
    else if (current()) $('hcList').innerHTML = stateHtml('error', e.message);
    return;
  }
  if (!current()) return;
  HC = got;
  drawHealth();
  /* The button comes back by itself. */
  clearTimeout(HC_TIMER);
  if (HC.manual_in) HC_TIMER = setTimeout(() => { HC.manual_in = 0; HC_NOTE = null; drawCheckNow(); }, HC.manual_in * 1000);
}

const HC_WORDS = {
  ok: () => t('hc.ok'), warn: () => t('hc.warn'), bad: () => t('hc.bad'),
  idle: () => t('hc.idle'), unknown: () => t('hc.unknown'),
};

function drawCheckNow() {
  $('hcNow').disabled = !HC.enabled || HC.running || HC.manual_in > 0;
  $('hcNote').textContent = HC.running ? t('hc.running')
    : HC_NOTE ? msg(HC_NOTE) : HC.manual_in > 0 ? t('hc.wait') : '';
  /* Not all of them run equally often, so: since when has each one run? */
  const full = Math.min(...HC.checks.map((c) => c.ran_at));
  $('hcLast').textContent = HC.checks.length ? t('hc.last', { w: dateTime(full), a: span(HC.ts - full) }) : '';
  $('hcLast').title = HC.checks.length ? fullTime(full) : '';
}

function drawHealth() {
  if (!HC) return;
  drawCheckNow();
  if (!HC.checks.length) {
    $('hcList').innerHTML = stateHtml('empty', HC.enabled ? t('hc.none') : t('hc.off'));
    return;
  }
  const rank = (c) => ['bad', 'warn'].indexOf(c.level) + 1 || 3;
  const at = document.activeElement && document.activeElement.closest('#hcList details');
  const sorted = [...HC.checks].sort((a, b) => rank(a) - rank(b)), fine = (c) => rank(c) === 3;
  const group = (name, list) => (list.length ? `<div class="checks ${name}">${list.map(checkHtml).join('')}</div>` : '');
  $('hcList').innerHTML = group('failing', sorted.filter((c) => !fine(c))) + group('', sorted.filter(fine));
  $('hcList').querySelectorAll('summary').forEach((s) => s.addEventListener('click', () => {
    HC_OPEN[s.parentElement.dataset.check] = !s.parentElement.open;
  }));
  $('hcList').querySelectorAll('[data-goto]').forEach((b) =>
    b.addEventListener('click', () => showTab(b.dataset.goto)));
  $('hcList').querySelectorAll('[data-laststop]').forEach((b) =>
    b.addEventListener('click', () => showLastStop(b.dataset.laststop)));
  /* Drawn again every minute: the keyboard stays where it was. */
  if (at) $('hcList').querySelector(`[data-check="${at.dataset.check}"] summary`).focus();
}

/** One tile. Open, it takes a whole row: what was found, and what to do. */
function checkHtml(c) {
  /* A check that this page does not know yet: a newer server. */
  const words = CHECKS[c.id] || { name: () => esc(c.id), help: () => '' }, failing = c.level === 'bad' || c.level === 'warn';
  const open = c.id in HC_OPEN ? HC_OPEN[c.id] : failing;
  const all = msg(c.summary);
  const said = c.problems.length ? c.problems.map((p) => msg(p.short)).join(LIST_COMMA()) : all;
  return `<details data-check="${esc(c.id)}" class="lv-${c.level}" ${open ? 'open' : ''}>
    <summary title="${esc(all)}">${icon(c.level)}<span class="name">${words.name()}</span>
      <span class="word">${HC_WORDS[c.level]()}</span>${c.ran_at ? `<span class="meta"${timeAttrs(fullTime(c.ran_at), t('hc.ago', { a: span(HC.ts - c.ran_at) }))}>${dateTime(c.ran_at)}</span>` : '<span class="meta">-</span>'}
      <span class="said">${esc(said)}</span></summary>
    <div class="more"><div>
      ${c.problems.length ? partsHtml(c.problems) : `<p>${esc(all)}</p>`}
      ${c.waiting ? `<p class="hint">${t('hc.waiting')}</p>` : ''}
      ${c.details.length ? '<ul class="found">' + c.details.map((d) => (typeof d === 'string'
        ? `<li><bdi class="mono">${esc(d)}</bdi></li>` : `<li>${esc(msg(d))}</li>`)).join('') + '</ul>' : ''}
      </div><div>
      ${c.fixes.length ? `<h3>${t('hc.fix')}</h3>`
        + c.fixes.map((f) => `<pre class="diff">${esc(f)}</pre>`).join('') : ''}
      ${words.more && !READONLY ? `<button class="link" data-goto="${words.more}">${t('hc.open', { p: t(MORE_TAB[words.more] || 'tab.health') })}</button>` : ''}
      ${READONLY ? '' : c.stopped.map((u) =>
        `<button class="link" data-laststop="${esc(u)}">${t('hc.whyStop', { u: esc(u) })}</button>`).join(' ')}
      <p class="hint">${words.help()} ${t('hc.every', { m: num(c.every_s / 60), w: c.ran_at ? timeSpan(fullTime(c.ran_at)) : '-' })}</p>
    </div></div></details>`;
}

$('hcNow').addEventListener('click', async () => {
  HC_NOTE = null;
  $('hcNow').disabled = true;
  try {
    await api('/api/health/run', { method: 'POST', body: {} });
    HC.running = true;                  // the stream says when it is done
    drawCheckNow();
  } catch (e) {
    HC_NOTE = { en: e.message, fa: e.message };
    loadHealth();
  }
});

/* ================= resources ================= */
async function loadResources() {
  const current = asking('resources');
  if (!RES) $('resCharts').innerHTML = stateHtml('loading', t('res.loading'));
  let got;
  try {
    got = await api('/api/resources?hours=' + RES_HOURS);
  } catch (e) {
    if (current()) $('resCharts').innerHTML = stateHtml('error', e.message);
    return;
  }
  if (!current()) return;
  RES = Object.assign(got, { ts: got.ts || Date.now() / 1000 });   // the server's clock
  drawResources();
}

const asPercent = percent;
const asBytes = bytes;
const asNumber = (v) => num(Math.round(v * 100) / 100);

/** One chart per unit: first the server's, then the dashboard's own. */
function resourceCharts() {
  const has = (field) => RES.series.some((r) => r[field] != null);
  const share = { show: asPercent, ticks: niceNumbers, least: 5 };
  const size = { show: asBytes, ticks: niceBytes, least: 1024 };
  const limits = RES.limits;
  const disks = [{ field: 'disk_root', name: '/' }];
  if (has('disk_log')) disks.push({ field: 'disk_log', name: '/var/log' });
  const memory = [{ field: 'mem', name: '' }];
  if (has('swap')) memory.push({ field: 'swap', name: t('res.swap') });
  return [
    { title: t('res.cpu'), lines: [{ field: 'cpu', name: '' }], ...share },
    { title: t('res.load', { n: num(limits.cores || 1) }), lines: [{ field: 'load1', name: '' }], show: asNumber, ticks: niceNumbers, least: 1 },
    { title: t('res.mem'), lines: memory, ...share },
    { title: t('res.disk'), lines: disks, ...share },
    { title: t('res.conntrack'), lines: [{ field: 'conntrack', name: '' }], ...share },
    { title: t('res.net'), lines: [{ field: 'net_rx', name: t('res.rx') }, { field: 'net_tx', name: t('res.tx') }], wide: true, ...size },
    { title: limits.cpu_quota ? t('res.selfCpu') : t('res.selfCpuFree'), lines: [{ field: 'self_cpu', name: '' }], ...share },
    limits.mem_max ? { title: t('res.selfMem'), lines: [{ field: 'self_mem', name: '' }], ...share }
      : { title: t('res.selfMemFree'), lines: [{ field: 'self_mem_bytes', name: '' }], ...size },
    { title: t('res.db'), lines: [{ field: 'db_bytes', name: '' }], ...size },
  ];
}

function drawResources() {
  if (!RES) return;
  $('resSpan').querySelectorAll('button').forEach((b) => {
    const on = +b.dataset.span === RES_HOURS;
    b.classList.toggle('active', on);
    b.setAttribute('aria-pressed', String(on));
  });
  $('resNote').innerHTML = HISTORY_ENABLED ? (RES.down || []).length ? `<span class="legend">${pauseKey()}</span>` : '' : esc(t('res.short'));
  if (!RES.series.length) {
    $('resCharts').innerHTML = stateHtml('empty', RES.enabled ? t('res.wait') : t('hc.off'));
    return;
  }
  const charts = resourceCharts();
  $('resCharts').innerHTML = charts.map((c) => {
    const values = c.lines.map((l, i) => {
      const v = RES.now && RES.now[l.field];
      const key = c.lines.length > 1 ? `<i class="key ${i ? 'sw-to' : 'sw-from'}"></i>` : '';
      return `<span>${key}<strong><bdi>${v == null ? '—' : esc(c.show(v))}</bdi></strong>
        <span class="meta">${esc(l.name)}</span></span>`;
    });
    const top = c.lines.filter((l) => RES.peaks[l.field]).map((l) => ({ name: l.name, ...RES.peaks[l.field] }));
    const peak = top.map((p) => `<bdi>${esc(c.show(p.value))}</bdi>`).join(' / ');
    const when = top.map((p) => (p.name ? p.name + ': ' : '') + c.show(p.value) + ' (' + chartWhen(p.ts, 99) + ')').join(LIST_COMMA());
    return `<div class="${c.wide ? 'wide' : ''}"><h3>${esc(c.title)}</h3><div class="now">${values.join('')}</div>
      <div class="plot"></div><div class="peak meta" title="${esc(when)}">${peak
        ? t('res.peak', { v: peak }) + (top.length === 1 ? ` <bdi>(${esc(chartWhen(top[0].ts, 99))})</bdi>` : '') : ''}</div></div>`;
  }).join('');
  $('resCharts').querySelectorAll('.plot').forEach((el, i) => {
    if (RES.series.some((r) => charts[i].lines.some((l) => r[l.field] != null))) drawLines(el, RES, charts[i]);
    else el.innerHTML = stateHtml('empty', t('res.none'));
  });
  drawResourceTable();
}

/** The same numbers to read, filled in when somebody opens it. */
function drawResourceTable() {
  if (!RES || !$('resTable').open) return;
  const columns = resourceCharts().flatMap((c) => c.lines.map((l) => ({
    field: l.field, show: c.show, name: c.title + (l.name ? ' ' + l.name : ''),
  })));
  $('resHead').innerHTML = `<th>${t('col.time')}</th>` + columns.map((c) => `<th class="num">${esc(c.name)}</th>`).join('');
  $('resBody').innerHTML = [...RES.series].reverse().map((r) => `<tr>${tableWhen(r.ts)}${columns.map((c) =>
    `<td class="num"><bdi>${r[c.field] == null ? '-' : esc(c.show(r[c.field]))}</bdi></td>`).join('')}</tr>`).join('');
}
$('resTable').addEventListener('toggle', drawResourceTable);

$('resSpan').querySelectorAll('button').forEach((b) => b.addEventListener('click', () => {
  RES_HOURS = +b.dataset.span;
  loadResources();
}));

function loadHealthTab() { loadHealth(); loadResources(); }
/* Every minute while it is open and in view; at once when it is opened. */
const healthNow = poll(RES_REFRESH_MS, ['health'], loadHealthTab);
document.addEventListener('sd:tab', (e) => { if (e.detail === 'health') healthNow(); });
document.addEventListener('sd:health', () => { if (TAB === 'health') loadHealth(); });
document.addEventListener('sd:redraw', () => { drawHealth(); drawResources(); });
