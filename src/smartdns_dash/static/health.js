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

/* ================= checks ================= */
async function loadHealth() {
  const current = asking('health');
  const got = await api('/api/health').catch(() => null);
  if (!got || !current()) return;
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
}

function drawHealth() {
  if (!HC) return;
  drawCheckNow();
  if (!HC.checks.length) {
    $('hcList').innerHTML = `<p class="empty">${HC.enabled ? t('hc.none') : t('hc.off')}</p>`;
    return;
  }
  const rank = (c) => ['bad', 'warn'].indexOf(c.level) + 1 || 3;
  $('hcList').innerHTML = [...HC.checks].sort((a, b) => rank(a) - rank(b)).map(checkHtml).join('');
  $('hcList').querySelectorAll('summary').forEach((s) => s.addEventListener('click', () => {
    HC_OPEN[s.parentElement.dataset.check] = !s.parentElement.open;
  }));
  $('hcList').querySelectorAll('[data-laststop]').forEach((b) =>
    b.addEventListener('click', () => showLastStop(b.dataset.laststop)));
}

function checkHtml(c) {
  const words = CHECKS[c.id], failing = c.level === 'bad' || c.level === 'warn';
  const open = c.id in HC_OPEN ? HC_OPEN[c.id] : failing;
  return `<details data-check="${esc(c.id)}" class="lv-${c.level}" ${open ? 'open' : ''}>
    <summary>${icon(c.level)}<span class="name">${words.name()}</span><span class="word">${HC_WORDS[c.level]()}</span>
      <span class="said">${esc(msg(c.summary))}</span><span class="meta">${ago(c.ran_at)}</span></summary>
    <div class="more">
      <p class="hint">${words.help()}
        ${t('hc.every', { m: num(c.every_s / 60), w: dateTime(c.ran_at), a: span(HC.ts - c.ran_at) })}</p>
      ${c.waiting ? `<p class="hint">${t('hc.waiting')}</p>` : ''}
      ${c.details.length ? '<ul>' + c.details.map((d) => (typeof d === 'string'
        ? `<li><bdi class="mono">${esc(d)}</bdi></li>` : `<li>${esc(msg(d))}</li>`)).join('') + '</ul>' : ''}
      ${c.fixes.length ? `<p class="hint">${t('hc.fix')}</p>`
        + c.fixes.map((f) => `<pre class="diff">${esc(f)}</pre>`).join('') : ''}
      ${READONLY ? '' : c.stopped.map((u) =>
        `<button class="link" data-laststop="${esc(u)}">${t('hc.whyStop', { u: esc(u) })}</button>`).join(' ')}
    </div></details>`;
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
  const got = await api('/api/resources?hours=' + RES_HOURS).catch(() => null);
  if (!got || !current()) return;
  RES = Object.assign(got, { ts: Date.now() / 1000 });
  drawResources();
}

const asPercent = (v) => num(Math.round(v * 10) / 10) + '%';
const asNumber = (v) => num(Math.round(v * 100) / 100);

/** One chart per unit: [where, charts]. */
function resourceCharts() {
  const has = (field) => RES.series.some((r) => r[field] != null);
  const share = { show: asPercent, ticks: niceNumbers, least: 5 };
  const size = { show: bytes, ticks: niceBytes, least: 1024 };
  const limits = RES.limits;
  const disks = [{ field: 'disk_root', name: '/' }];
  if (has('disk_log')) disks.push({ field: 'disk_log', name: '/var/log' });
  const memory = [{ field: 'mem', name: t('res.mem') }];
  if (has('swap')) memory.push({ field: 'swap', name: t('res.swap') });
  return [['resServer', [
    { title: t('res.cpu'), lines: [{ field: 'cpu', name: '' }], ...share },
    { title: t('res.load', { n: num(limits.cores || 1) }), lines: [{ field: 'load1', name: '' }], show: asNumber, ticks: niceNumbers, least: 1 },
    { title: t('res.mem'), lines: memory, ...share },
    { title: t('res.disk'), lines: disks, ...share },
    { title: t('res.conntrack'), lines: [{ field: 'conntrack', name: '' }], ...share },
    { title: t('res.net'), lines: [{ field: 'net_rx', name: t('res.rx') }, { field: 'net_tx', name: t('res.tx') }], ...size },
  ]], ['resSelf', [
    { title: limits.cpu_quota ? t('res.selfCpu') : t('res.selfCpuFree'), lines: [{ field: 'self_cpu', name: '' }], ...share },
    limits.mem_max ? { title: t('res.selfMem'), lines: [{ field: 'self_mem', name: '' }], ...share }
      : { title: t('res.selfMemFree'), lines: [{ field: 'self_mem_bytes', name: '' }], ...size },
    { title: t('res.db'), lines: [{ field: 'db_bytes', name: '' }], ...size },
  ]]];
}

function drawResources() {
  if (!RES) return;
  $('resSpan').querySelectorAll('button').forEach((b) => {
    const on = +b.dataset.span === RES_HOURS;
    b.classList.toggle('active', on);
    b.setAttribute('aria-pressed', String(on));
  });
  $('resNote').textContent = HISTORY_ENABLED ? '' : t('res.short');
  resourceCharts().forEach(([box, charts]) => {
    if (!RES.series.length) {
      $(box).innerHTML = `<p class="empty">${RES.enabled ? t('res.wait') : t('hc.off')}</p>`;
      return;
    }
    $(box).innerHTML = charts.map((c) => {
      const values = c.lines.map((l, i) => {
        const v = RES.now && RES.now[l.field];
        const key = c.lines.length > 1 ? `<i class="key ${i ? 'sw-to' : 'sw-from'}"></i>` : '';
        return `<span>${key}<strong><bdi>${v == null ? '—' : esc(c.show(v))}</bdi></strong>
          <span class="meta">${esc(l.name)}</span></span>`;
      });
      const peaks = c.lines.filter((l) => RES.peaks[l.field]).map((l) => {
        const p = RES.peaks[l.field];
        return (l.name ? esc(l.name) + ': ' : '')
          + t('res.peak', { v: `<bdi>${esc(c.show(p.value))}</bdi>`, w: esc(chartWhen(p.ts, 99)) });
      });
      return `<div><h3>${esc(c.title)}</h3><div class="now">${values.join('')}</div>
        <div class="plot"></div><div class="meta">${peaks.join('<br>')}</div></div>`;
    }).join('');
    $(box).querySelectorAll('.plot').forEach((el, i) => {
      if (RES.series.some((r) => charts[i].lines.some((l) => r[l.field] != null))) drawLines(el, RES, charts[i]);
      else el.innerHTML = `<p class="empty">${t('res.none')}</p>`;
    });
  });
  drawResourceTable();
}

/** The same numbers to read, filled in when somebody opens it. */
function drawResourceTable() {
  if (!RES || !$('resTable').open) return;
  const columns = resourceCharts().flatMap(([box, charts]) => charts.flatMap((c) => c.lines.map((l) => ({
    field: l.field, show: c.show,
    name: (box === 'resSelf' ? t('res.self') + ': ' : '') + c.title + (l.name && l.name !== c.title ? ' ' + l.name : ''),
  }))));
  $('resHead').innerHTML = `<th>${t('col.time')}</th>` + columns.map((c) => `<th class="num">${esc(c.name)}</th>`).join('');
  $('resBody').innerHTML = [...RES.series].reverse().map((r) => `<tr><td>${esc(chartWhen(r.ts, RES.hours))}</td>${columns.map((c) =>
    `<td class="num"><bdi>${r[c.field] == null ? '-' : esc(c.show(r[c.field]))}</bdi></td>`).join('')}</tr>`).join('');
}
$('resTable').addEventListener('toggle', drawResourceTable);

$('resSpan').querySelectorAll('button').forEach((b) => b.addEventListener('click', () => {
  RES_HOURS = +b.dataset.span;
  loadResources();
}));

function loadHealthTab() { loadHealth(); loadResources(); }
document.addEventListener('sd:tab', (e) => { if (e.detail === 'health') loadHealthTab(); });
document.addEventListener('sd:health', () => { if (TAB === 'health') loadHealth(); });
document.addEventListener('sd:redraw', () => { drawHealth(); drawResources(); });
setInterval(() => {
  if (TAB === 'health' && !document.hidden) loadHealthTab();
}, RES_REFRESH_MS);
