/* Ping: how well this server reaches up to three places. The chart on the
 * Overview, above Traffic and on the same time axis, and its Settings card.
 *
 * A lane per target, because each has thresholds of its own. In a lane the
 * line's colour is its height: green in the normal zone, yellow in the
 * warning zone, orange above. Lost packets hang from the top in red, longer
 * the more were lost: a minute without any answer is red from top to bottom.
 */
'use strict';

let PING = null;            // GET /api/ping
let PING_FORM = null;       // the rows being edited in Settings
const PING_TESTS = {};      // slot -> the last "Test now"
let PING_DIRTY = false;     // somebody is changing them

async function loadPing() {
  const current = asking('ping');
  const got = await api('/api/ping?hours=' + OV_HOURS).catch(() => null);
  if (!got || !current()) return;
  PING = got;
  drawPing();
}

const pingMs = (v) => (v == null ? '—' : t('pg.ms', { n: num(v < 10 ? Math.round(v * 10) / 10 : Math.round(v)) }));
const pingPct = (v) => (v == null ? '—' : t('u.pct', { n: num(v ? Math.max(0.1, Math.round(v * 10) / 10) : 0) }));
const PING_LEVEL = { ok: 'ok', warn: 'warn', bad: 'bad', unknown: 'unknown', off: 'idle' };

function pingWord(x) {
  const s = x.state;
  if (s.why === 'down') return t('pg.down');
  if (s.why === 'loss') return t('pg.losing');
  if (s.why === 'slow') return s.level === 'bad' ? t('pg.verySlow') : t('pg.slow');
  return s.level === 'unknown' ? t('pg.waiting') : t('pg.normal');
}

function pingZone(x, v) {
  return v == null ? 'loss' : v <= x.ok_ms ? 'ok' : v <= x.warn_ms ? 'warn' : 'bad';
}

/* ================= the chart ================= */

/** The time axis of the Traffic chart under it, so that the two line up. */
function pingAxis(width) {
  const left = 52, right = 6, plotW = width - left - right;
  const bars = chartBars({ bucket_seconds: (OV_TRAFFIC || {}).bucket_seconds, hours: PING.hours,
    ts: PING.ts, series: [] }, Math.floor(plotW / 8));
  const start = bars[0].ts, end = bars[bars.length - 1].end;
  return { left, right, plotW, width, start, end, x: (ts) => left + ((ts - start) / (end - start)) * plotW };
}

/** High enough for the start of the warning zone: how far away is trouble? */
function pingTop(xs) {
  return Math.max(...xs.map((x) => x.ok_ms * 1.25), ...xs.flatMap((x) => x.series.map((p) => (p.avg || 0) * 1.12)));
}

function pingTimes(ax, y) {
  const every = LABEL_STEPS.find((s) => (s / (ax.end - ax.start)) * ax.plotW >= 62) || 604800;
  const off = new Date().getTimezoneOffset() * 60, out = [];
  for (let ts = Math.ceil((ax.start - off) / every) * every + off; ts < ax.end; ts += every) {
    if (ax.x(ts) < ax.width - 34) out.push(`<text x="${ax.x(ts)}" y="${y}">${esc(chartTime(ts, PING.hours))}</text>`);
  }
  return out.join('');
}

function pingZones(ax, y, x, max) {
  return [['ok', 0, x.ok_ms], ['warn', x.ok_ms, x.warn_ms], ['bad', x.warn_ms, max]]
    .filter((z) => z[1] < max)
    .map(([name, from, to]) => ({ name, box: `x="${ax.left}" width="${ax.plotW}" y="${y(to)}" height="${y(from) - y(to)}"` }));
}

function pingLine(x, ax, y, cls, clip) {
  return linePieces(x.series, 'avg', PING.step).map((piece) => {
    const pts = piece.map((p) => `${ax.x(p.ts + PING.step / 2).toFixed(1)} ${y(p.avg).toFixed(1)}`);
    return `<path class="line ${cls}" ${clip ? `clip-path="url(#${clip})"` : ''} d="M${pts.length > 1 ? pts.join('L') : pts[0] + 'h1'}"/>`;
  }).join('');
}

function pingLoss(x, ax, top, h) {
  const w = Math.max(3, (PING.step / (ax.end - ax.start)) * ax.plotW);
  return x.series.filter((p) => p.lost).map((p) => {
    const tall = Math.max(5, (p.lost / p.sent) * h);
    return `<rect class="pg-loss" x="${(ax.x(p.ts + PING.step / 2) - w / 2).toFixed(1)}" y="${top}" width="${w.toFixed(1)}" height="${tall.toFixed(1)}"/>`;
  }).join('');
}

/** From the fastest to the slowest answer. */
function pingArea(x, ax, y) {
  const at = (p) => ax.x(p.ts + PING.step / 2).toFixed(1);
  return linePieces(x.series, 'avg', PING.step).filter((p) => p.length > 1).map((piece) => {
    const up = piece.map((p) => `${at(p)} ${y(p.max).toFixed(1)}`);
    const down = [...piece].reverse().map((p) => `${at(p)} ${y(p.min).toFixed(1)}`);
    return `<path class="pg-area" d="M${up.join('L')}L${down.join('L')}Z"/>`;
  }).join('');
}

const pingLostOf = (p) => t('pg.lostOf', { l: num(p.lost), s: num(p.sent) });

function pingWhen(ts) {
  return chartWhen(ts, PING.hours) + (PING.step > 60 ? ` – ${chartTime(ts + PING.step, 1)}` : '');
}

function pingHover(el, ax, rows, tip) {
  const mid = PING.step / 2;
  chartHover(el, {
    count: rows.length, width: ax.width,
    pick: (px) => (px < ax.left ? -1
      : nearest(rows, ax.start + ((px - ax.left) / ax.plotW) * (ax.end - ax.start) - mid)),
    at: (i) => ax.x(rows[i].ts + mid), cursor: (i) => ax.x(rows[i].ts + mid), tip: (i) => tip(rows[i]),
    time: (i) => rows[i].ts + mid, find: (ts) => (ts < ax.start || ts > ax.end ? null : ax.x(ts)),
  });
}

function pingSvg(ax, height, top, h, label, inside) {
  return `<div class="chart-box" dir="ltr"><svg class="chart" width="${ax.width}" height="${height}" role="img"
      tabindex="0" aria-label="${esc(label)}">${inside}
      <rect class="cursor line-cursor hidden" y="${top}" height="${h}" width="1"/></svg>
    <div class="tip hidden" role="status"></div></div>`;
}

/** One lane: zones, the spread of the answers, the line, the losses. */
function drawPingLane(el, x, last) {
  drawFitting(el, (width) => {
    const ax = pingAxis(width), top = 4, h = 58, base = top + h, height = base + (last ? 18 : 5);
    const max = pingTop([x]), y = (v) => base - (Math.min(v, max) / max) * h;
    const zones = pingZones(ax, y, x, max), id = (z) => `pg${x.slot}${z.name}`;
    const marks = [0, x.ok_ms, x.warn_ms].filter((v, i) => v < max && (i < 2 || y(x.ok_ms) - y(v) > 11));
    el.innerHTML = pingSvg(ax, height, top, h, x.label, `
      <defs>${zones.map((z) => `<clipPath id="${id(z)}"><rect ${z.box}/></clipPath>`).join('')}</defs>
      ${zones.map((z) => `<rect class="pg-zone pg-z-${z.name}" ${z.box}/>`).join('')}
      ${marks.map((v) => `<line class="${v ? 'pg-limit' : 'axis'}" x1="${ax.left}" x2="${width - ax.right}" y1="${y(v)}" y2="${y(v)}"/>
        <text x="${ax.left - 8}" y="${y(v) + 4}" text-anchor="end">${num(v)}</text>`).join('')}
      ${pingArea(x, ax, y)}${pingLoss(x, ax, top, h)}
      ${zones.map((z) => pingLine(x, ax, y, 'pg-' + z.name, id(z))).join('')}${last ? pingTimes(ax, height - 2) : ''}`);
    if (!x.series.length) return;
    pingHover(el, ax, x.series, (p) => [pingWhen(p.ts),
      ['pg-k-' + pingZone(x, p.avg), pingMs(p.avg), t('pg.avg')],
      ['', `${pingMs(p.min)} – ${pingMs(p.max)}`, t('pg.range')],
      ['', pingMs(p.p95), t('pg.p95')], ['', pingMs(p.jitter), t('pg.jitter')],
      [p.lost ? 'pg-k-loss' : '', pingLostOf(p), t('pg.lost')]]);
  });
}

function pingStats(x) {
  const s = x.stats;
  const cell = (name, value, cls) => `<div class="${cls || ''}"><span>${name}</span><b><bdi>${value}</bdi></b></div>`;
  const loss = !s.lost ? '' : s.loss >= x.loss_bad ? 'pg-c-bad' : s.loss >= x.loss_warn ? 'pg-c-warn' : '';
  return cell(t('pg.now'), pingMs(x.now), 'pg-now pg-c-' + pingZone(x, x.now))
    + cell(t('pg.avg'), pingMs(s.avg)) + cell(t('pg.p95'), pingMs(s.p95))
    + cell(t('pg.jitter'), pingMs(s.jitter)) + cell(t('pg.lost'), pingPct(s.loss), loss);
}

function drawPing() {
  if (!PING) return;
  const xs = PING.targets.filter((x) => x.enabled);
  $('ovPingPane').classList.toggle('hidden', !xs.length);
  /* One range for both charts, on the upper one. */
  $(xs.length ? 'ovHoursHigh' : 'ovHoursLow').append($('ovHours'));
  if (!xs.length) return;
  $('ovPing').innerHTML = xs.map((x) => `<div class="pg-lane"><div class="pg-head lv-${PING_LEVEL[x.state.level]}">
    <strong><bdi>${esc(x.label)}</bdi></strong>
    <span class="meta mono">${esc((x.host || '') + (x.host && x.method === 'tcp' ? ':' + x.port : ''))}</span>
    <span class="pg-word" title="${esc(x.error || '')}">${icon(PING_LEVEL[x.state.level])} ${pingWord(x)}</span></div>
    <div class="pg-plot"></div></div><div class="pg-stats">${pingStats(x)}</div>`).join('');
  $('ovPing').querySelectorAll('.pg-plot').forEach((el, i) => drawPingLane(el, xs[i], i === xs.length - 1));
}

/* ================= Settings ================= */
function pingRows() {
  const got = SET.ping;
  return { interval: got.interval, sources: got.sources, rows: [1, 2, 3].map((slot) => ({
    slot, label: '', host: '', method: 'icmp', port: 443, source: '', enabled: false,
    ok_ms: 80, warn_ms: 150, loss_warn: 2, loss_bad: 10, ...got.targets.find((x) => x.slot === slot) })) };
}

function pingRowHtml(r) {
  const id = (k) => `pg-${r.slot}-${k}`;
  const input = (k, more) => `<input id="${id(k)}" data-k="${k}" value="${esc(String(r[k]))}" data-writes ${more}>`;
  const number = (k, min, max, words) => input(k, `type="number" min="${min}" max="${max}" step="any" dir="ltr" aria-label="${words}"`);
  const field = (k, words, html) => `<div class="pg-f pg-f-${k}"><label for="${id(k)}">${words}</label>${html}</div>`;
  const dot = (level, sign) => `<i class="pg-dot pg-b-${level}"></i>${sign}`;
  return `<fieldset class="pg-row" data-slot="${r.slot}">
    <label class="check pg-on" title="${t('pg.enable')}"><input type="checkbox" data-k="enabled" data-writes
      aria-label="${t('pg.enable')}" ${r.enabled ? 'checked' : ''}></label>
    ${field('label', t('pg.label'), input('label', `type="text" maxlength="40" placeholder="${esc([t('pg.ph1'), t('pg.ph2'), t('pg.ph3')][r.slot - 1])}"`))}
    ${field('host', t('pg.target'), input('host', `type="text" dir="ltr" spellcheck="false" autocomplete="off" placeholder="${esc(t('pg.targetPh'))}"`))}
    ${field('method', t('pg.method'), `<span class="pg-pair"><select id="${id('method')}" data-k="method" data-writes>
      <option value="icmp">${t('pg.icmp')}</option><option value="tcp" ${r.method === 'tcp' ? 'selected' : ''}>${t('pg.tcp')}</option></select>
      ${r.method === 'tcp' ? number('port', 1, 65535, t('pg.port')) : ''}</span>`)}
    ${field('source', t('pg.source'), `<select id="${id('source')}" data-k="source" data-writes><option value="">${t('pg.auto')}</option>${
      PING_FORM.sources.map((s) => `<option ${s === r.source ? 'selected' : ''}>${esc(s)}</option>`).join('')}</select>`)}
    ${field('ok_ms', t('pg.latency'), `<span class="pg-pair">${dot('ok', '≤')}${number('ok_ms', 1, 1900, t('pg.okMs'))}
      ${dot('warn', '≤')}${number('warn_ms', 1, 1900, t('pg.warnMs'))}</span>`)}
    ${field('loss_warn', t('pg.lossPct'), `<span class="pg-pair">${dot('warn', '≥')}${number('loss_warn', 0.1, 100, t('pg.lossWarn'))}
      ${dot('bad', '≥')}${number('loss_bad', 0.1, 100, t('pg.lossBad'))}</span>`)}
    <button type="button" class="pg-test" data-writes ${r.host ? '' : 'disabled'}>${t('pg.test')}</button>
    <div class="pg-result">${pingResultHtml(r)}</div></fieldset>`;
}

/** What "Test now" found, on a ruler with the thresholds of the form. */
function pingResultHtml(r) {
  const got = PING_TESTS[r.slot];
  if (!got) return '';
  if (got.busy) return `<span class="hint">${t('pg.testing')}</span>`;
  if (got.avg == null) return `<span class="bad-text"><bdi>${esc(got.error || t('pg.down'))}</bdi></span>`;
  const ok = +r.ok_ms, warn = +r.warn_ms, W = 300, max = Math.max(warn * 1.35, got.avg * 1.15);
  const at = (v) => (Math.min(v, max) / max) * W;
  const part = (level, from, to) => `<rect class="pg-f-${level}" x="${at(from)}" y="9" width="${Math.max(0, at(to) - at(from) - 2)}" height="6"/>`;
  const said = t('pg.answered', { n: num(got.sent - got.lost), s: num(got.sent), a: pingMs(got.avg), j: pingMs(got.jitter) });
  return `<svg class="pg-ruler" width="${W}" height="27" role="img" aria-label="${esc(pingMs(got.avg))}">
      ${part('ok', 0, ok)}${part('warn', ok, warn)}${part('bad', warn, max)}
      <path class="pg-pin" d="M${at(got.avg)} 8l-5 -8h10z"/>
      <text x="${at(ok)}" y="26" text-anchor="middle">${num(ok)}</text>
      <text x="${at(warn)}" y="26" text-anchor="middle">${num(warn)}</text></svg>
    <span>${esc(said)}</span>${got.address !== r.host ? `<span class="mono meta">${esc(got.address)}</span>` : ''}
    ${got.ok_ms !== ok || got.warn_ms !== warn ? `<button type="button" class="link pg-use" data-writes>${
      t('pg.use', { o: num(got.ok_ms), w: num(got.warn_ms) })}</button>` : ''}`;
}

function drawPingForm() {
  if (!SET) return;
  $('setPingCard').classList.toggle('hidden', !SET.ping);
  if (!SET.ping) return;
  if (!PING_DIRTY) PING_FORM = pingRows();
  $('setPing').innerHTML = PING_FORM.rows.map(pingRowHtml).join('');
  $('pgEvery').value = PING_FORM.interval;
  const n = PING_FORM.rows.filter((r) => r.enabled && r.host).length;
  $('pgCost').textContent = n ? t('pg.cost', { d: num(Math.round((n * 86400) / PING_FORM.interval)) }) : '';
  applyRole();
}

$('setPing').addEventListener('change', (e) => {
  const r = PING_FORM.rows[e.target.closest('.pg-row').dataset.slot - 1], k = e.target.dataset.k;
  PING_DIRTY = true;
  r[k] = e.target.type === 'checkbox' ? e.target.checked : e.target.value.trim();
  if (k === 'host') r.enabled = !!r.host;
  if (['host', 'method', 'port', 'source'].includes(k)) delete PING_TESTS[r.slot];
  drawPingForm();
});
$('pgEvery').addEventListener('change', () => { PING_DIRTY = true; PING_FORM.interval = +$('pgEvery').value; drawPingForm(); });
$('setPing').addEventListener('click', async (e) => {
  const row = e.target.closest('.pg-row');
  if (!row) return;
  const r = PING_FORM.rows[row.dataset.slot - 1], got = PING_TESTS[r.slot];
  if (e.target.closest('.pg-use')) { PING_DIRTY = true; r.ok_ms = got.ok_ms; r.warn_ms = got.warn_ms; drawPingForm(); }
  if (!e.target.closest('.pg-test')) return;
  PING_TESTS[r.slot] = { busy: true };
  PING_DIRTY = true;          // the result belongs to what is in the form
  drawPingForm();
  try {
    PING_TESTS[r.slot] = await post('/api/settings/ping/test', r);
  } catch (err) { PING_TESTS[r.slot] = { error: err.message }; }
  drawPingForm();
});

$('pgSave').addEventListener('click', async () => {
  $('pgSave').disabled = true;
  $('pgOut').innerHTML = '';
  try {
    SET.ping = await post('/api/settings/ping', { interval: PING_FORM.interval, targets: PING_FORM.rows });
    PING_DIRTY = false;
    $('pgOut').innerHTML = alertBox('ok', t('set.saved'));
    PING = null;
    loadPing();
  } catch (e) { $('pgOut').innerHTML = alertBox('error', esc(e.message)); }
  $('pgSave').disabled = false;
  drawPingForm();
});

document.addEventListener('sd:traffic', () => {
  if (!PING || PING.hours !== OV_HOURS) loadPing(); else drawPing();
});
document.addEventListener('sd:tab', drawPing);
document.addEventListener('sd:redraw', () => { drawPing(); drawPingForm(); });
document.addEventListener('sd:settings', drawPingForm);
setInterval(() => { if (TAB === 'overview' && !document.hidden) loadPing(); }, 15000);
loadPing();
