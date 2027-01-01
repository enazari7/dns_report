/* Ping: how well this server reaches up to three places. The card on the
 * Overview, over the same hours as Traffic, and its Settings card.
 *
 * A lane per target, because each has thresholds of its own. In a lane the
 * line is the median of each point, and its colour is its height: green in
 * the normal zone, yellow in the warning zone, orange above. Lost packets hang
 * from the top in red, longer the more were lost: a minute without any answer
 * is red from top to bottom. The grey behind the line goes from the fastest to
 * the slowest answer. The badge, the big number and the Lost cell are
 * the server's judge(), the same verdict as Health and the events.
 */
'use strict';

let PING = null;            // GET /api/ping
let PING_AT = 0;            // when it came
let PING_FORM = null;       // the rows being edited in Settings
const PING_TESTS = {};      // slot -> the last "Test now"
let PING_DIRTY = false;     // somebody is changing them
const PING_STALE_MS = 45000;    // like the states in the menu: older is not "now"
let PING_OLD = false;           // the lanes are drawn as last known

const pingOld = () => PING_AT > 0 && Date.now() - PING_AT >= PING_STALE_MS;

async function loadPing() {
  const current = asking('ping');
  let failed = '';
  const got = await api('/api/ping?hours=' + OV_HOURS).catch((e) => { failed = e.message; });
  if (!current()) return;
  if (!got) {
    if (PING) pingAge(); else patch($('ovPing'), stateHtml('error', failed));
    return;
  }
  PING = got;
  PING_AT = Date.now();
  drawPing();
}

/** Without an answer the lanes stay, but not in the colours of a verdict. */
function pingAge() {
  if (PING && pingOld() !== PING_OLD) drawPing();
}

/* A lane of the other server brings the answer that it came with. */
const pingOf = (x) => x.of || PING;
const pingLast = (x) => (x.of ? Date.now() - x.of.at >= 180000 : PING_OLD);

const pingMs = ms;
/* A loss that is there is never written as 0. */
const pingPct = (v) => (v == null ? '—' : percent(v ? Math.max(0.1, v) : 0));
/* One palette for a state: the badge, the number, the Lost cell, the line and
 * the dots of Settings all take the --q-* colour of their level. */
const PING_LEVEL = { ok: 'ok', warn: 'warn', bad: 'bad', unknown: 'unknown', off: 'idle' };

/** Where it is: the address, with the port of a TCP connect. Not sent to the
 *  read-only account. */
function pingWhere(x) {
  return x.host ? x.host + (x.method === 'tcp' ? ':' + x.port : '') : '';
}

/** What it is called: its label, else its address, else (for the read-only
 *  account) its number, in the page's language. */
function pingTitle(x) {
  return x.label || pingWhere(x) || t('pg.targetN', { n: num(x.slot) });
}

function pingWord(x) {
  const s = x.state;
  if (s.why === 'unreachable') return t('pg.unreachable');
  if (s.why === 'down') return t('pg.down');
  if (s.why === 'loss') return t('pg.losing');
  /* Answered before, and not in the last minutes: too few packets for a verdict. */
  if (s.why === 'silent') return t('pg.silent');
  if (s.why === 'slow') return s.level === 'bad' ? t('pg.verySlow') : t('pg.slow');
  return s.level === 'unknown' ? t('pg.waiting') : t('pg.normal');
}

function pingZone(x, v) {
  return v == null ? 'loss' : v <= x.ok_ms ? 'ok' : v <= x.warn_ms ? 'warn' : 'bad';
}

/** What the loss says of itself. After a pause of the dashboard its level may
 *  only stand because too little is measured yet. */
function pingLossHelp(x) {
  const next = x.state.loss_next;
  return next === 'ok' ? t('pg.lossFew') : next ? t('pg.lossFewBad') : t('pg.lossHelp');
}

/** The big number: what judge() judged, the way the badge did. [label, value, help]. */
function pingNow(x) {
  const s = x.state, PING_OLD = pingLast(x);
  const last = PING_OLD ? '' : x.now_age == null ? t('pg.noLast')
    : x.now == null ? t('pg.lastLost', { a: num(x.now_age) })
    : t('pg.lastAnswer', { v: pingMs(x.now), a: num(x.now_age) });
  if (s.why === 'loss') return [t('pg.lost15'), pingPct(s.value), pingLossHelp(x) + '\n' + last];
  if (s.why === 'down') return [t('pg.lost3'), pingPct(s.value), t('pg.nowHelp') + '\n' + last];
  return [t('pg.now3'), pingMs(s.value), t('pg.nowHelp') + '\n' + last];
}

/* ================= the chart ================= */

/** The hours of the Traffic chart, so that the same time is marked in both. */
function pingAxis(PING, width) {
  const left = 52, right = 6, plotW = width - left - right;
  const bars = chartBars({ bucket_seconds: (OV_TRAFFIC || {}).bucket_seconds, hours: PING.hours,
    ts: PING.ts, series: [] }, Math.floor(plotW / 8));
  const start = bars[0].ts, end = bars[bars.length - 1].end;
  return { left, right, plotW, width, start, end, x: (ts) => left + ((ts - start) / (end - start)) * plotW };
}

/** High enough for the start of the warning zone (how far away is trouble?),
 *  and no higher than a bit over the warning limit: one slow minute must not
 *  make the rest a flat line at the bottom. What is above is marked at the top. */
function pingTop(x) {
  const peak = Math.max(0, ...x.series.map((p) => p.med || 0)) * 1.12;
  return Math.max(x.ok_ms * 1.25, Math.min(x.warn_ms * 1.6, peak));
}

function pingTimes(PING, ax, y) {
  const every = LABEL_STEPS.find((s) => (s / (ax.end - ax.start)) * ax.plotW >= 62) || 604800;
  const off = -SERVER_TZ, out = [];
  for (let ts = Math.ceil((ax.start - off) / every) * every + off; ts < ax.end; ts += every) {
    if (ax.x(ts) < ax.width - 34) out.push(`<text x="${ax.x(ts)}" y="${y}">${esc(chartTime(ts, PING.hours))}</text>`);
  }
  return out.join('');
}

function pingZones(ax, y, x, max) {
  return [['ok', 0, x.ok_ms], ['warn', x.ok_ms, x.warn_ms], ['bad', x.warn_ms, max]]
    .filter((z) => z[1] < max)
    .map(([name, from, to]) => ({ name, top: y(to), ceil: to >= max, box: `x="${ax.left}" width="${ax.plotW}" y="${y(to)}" height="${y(from) - y(to)}"` }));
}

/** The top of each zone, a thin line in its own colour: with the strip along
 *  the axis it carries the colour, so that the fill itself can stay faint. */
function pingBounds(zones, ax) {
  return zones.map((z) => `<line class="pg-limit pg-l-${z.name}${z.ceil ? ' pg-ceil' : ''}" x1="${ax.left}" x2="${ax.left + ax.plotW}" y1="${z.top}" y2="${z.top}"/>`).join('');
}

/** The median of each point: a single slow answer is not a bend. */
function pingLine(x, ax, y, cls, clip) {
  const PING = pingOf(x);
  return linePieces(x.series, 'med', PING.step, PING.down, PING.step / 2).map((piece) => {
    const pts = piece.map((p) => `${ax.x(p.ts + PING.step / 2).toFixed(1)} ${y(p.med).toFixed(1)}`);
    return `<path class="line ${cls}" ${clip ? `clip-path="url(#${clip})"` : ''} d="M${pts.length > 1 ? pts.join('L') : pts[0] + 'h1'}"/>`;
  }).join('');
}

function pingLoss(x, ax, top, h) {
  const PING = pingOf(x);
  const w = Math.max(3, (PING.step / (ax.end - ax.start)) * ax.plotW);
  return x.series.filter((p) => p.lost).map((p) => {
    const tall = Math.max(5, (p.lost / p.sent) * h);
    return `<rect class="pg-loss" x="${(ax.x(p.ts + PING.step / 2) - w / 2).toFixed(1)}" y="${top}" width="${w.toFixed(1)}" height="${tall.toFixed(1)}"/>`;
  }).join('');
}

/** From the fastest to the slowest answer. */
function pingArea(x, ax, y) {
  const PING = pingOf(x);
  const at = (p) => ax.x(p.ts + PING.step / 2).toFixed(1);
  return linePieces(x.series, 'med', PING.step, PING.down, PING.step / 2).filter((p) => p.length > 1).map((piece) => {
    const up = piece.map((p) => `${at(p)} ${y(p.max).toFixed(1)}`);
    const down = [...piece].reverse().map((p) => `${at(p)} ${y(p.min).toFixed(1)}`);
    return `<path class="pg-area" d="M${up.join('L')}L${down.join('L')}Z"/>`;
  }).join('');
}

/** Answers above the top of the chart: a small mark at its edge. */
function pingOver(x, ax, top, max) {
  const PING = pingOf(x);
  return x.series.filter((p) => p.max > max).map((p) => {
    const at = ax.x(p.ts + PING.step / 2);
    return `<path class="pg-over" d="M${(at - 3).toFixed(1)} ${top}h6l-3 4z"/>`;
  }).join('');
}

const pingLostOf = (p) => t('pg.lostOf', { l: num(p.lost), s: num(p.sent) });

function pingWhen(PING, ts) {
  return chartWhen(ts, PING.hours) + (PING.step > 60 ? ` – ${chartTime(ts + PING.step, 1)}` : '');
}

function pingHover(el, ax, rows, pauses, tip, PING) {
  const mid = PING.step / 2;
  chartHover(el, {
    count: rows.length, width: ax.width, pauses, down: PING.down, span: (i) => [rows[i].ts, rows[i].ts + PING.step],
    pick: (px) => (px < ax.left ? -1
      : nearest(rows, ax.start + ((px - ax.left) / ax.plotW) * (ax.end - ax.start) - mid)),
    at: (i) => ax.x(rows[i].ts + mid), cursor: (i) => ax.x(rows[i].ts + mid), tip: (i) => tip(rows[i]),
    time: (i) => rows[i].ts + mid, find: (ts) => (ts < ax.start || ts > ax.end ? null : ax.x(ts)),
  });
}

/* What is under the title is as high however many targets there are, and is
 * there from the start (style.css, --lanes): the legend and the axis, and of
 * each lane its name and numbers; the rest is the plot's. */
const PHONE = matchMedia('(max-width: 640px)');
const PING_BODY_H = 366, PING_BODY_MOST = 640, PING_FOOT_H = 35;
let PING_ROOM = PING_BODY_H;
let PING_NEED = 0;          // with the lanes of two servers: no lane lower than this lets it be
/** The height for the lanes: where the cards beside this one need more, the
 *  charts have it too. In steps, so that a line more or less moves nothing. */
function pingRoom() {
  /* Each within its own card: the cards may still be moving in. */
  const box = (el) => el.getBoundingClientRect(), card = document.querySelector('.p-ping');
  const need = ['ovHidden', 'ovComp'].map((id) => {
    const pane = $(id).closest('.pane');
    return card && pane && pane.offsetTop === card.offsetTop
      ? box($(id)).bottom - box(pane).top - (box($('ovPing')).top - box(card).top) : 0;
  });
  const most = Math.max(0, ...need.filter(Number.isFinite));
  return Math.max(PING_BODY_H, PING_NEED, Math.min(PING_BODY_MOST, Math.floor(most / 30) * 30));
}
/** One target has the height of three, so the card never changes its own. */
const pingPlotH = (n) => Math.max(48, PHONE.matches ? Math.floor((420 - PING_FOOT_H) / n) - 74
  : Math.floor((PING_ROOM - PING_FOOT_H) / n) - 47);

/** One lane: zones, the spread of the answers, the line, the losses. */
function drawPingLane(el, x, last, n = 1) {
  drawFitting(el, (width) => {
    const PING = pingOf(x), ax = pingAxis(PING, width), top = 4, h = pingPlotH(n), base = top + h, height = base + (last ? 18 : 5);
    const max = pingTop(x), y = (v) => base - (Math.min(v, max) / max) * h;
    const zones = pingZones(ax, y, x, max), id = (z) => `pg${x.of ? 'b' : ''}${x.slot}${z.name}`;
    const marks = [0, x.ok_ms, x.warn_ms].filter((v, i) => v < max && (i < 2 || y(x.ok_ms) - y(v) > 11));
    const pauses = pauseBoxes(PING.down, ax.x, ax.left, width - ax.right);
    chartFrame(el, { width, height, label: chartLabel(pingTitle(x), pauses), top, h, cursor: 1, inside: `
      <defs>${zones.map((z) => `<clipPath id="${id(z)}"><rect ${z.box}/></clipPath>`).join('')}</defs>
      ${zones.map((z) => `<rect class="pg-zone pg-z-${z.name}" ${z.box}/>
        <rect class="pg-edge pg-e-${z.name}" x="${ax.left - 3}" width="3" ${z.box.replace(/^x="[^"]*" width="[^"]*" /, '')}/>`).join('')}
      ${pingBounds(zones, ax)}<line class="axis" x1="${ax.left}" x2="${width - ax.right}" y1="${y(0)}" y2="${y(0)}"/>
      ${marks.map((v) => `<text x="${ax.left - 8}" y="${y(v) + 4}" text-anchor="end">${num(v)}</text>`).join('')}
      ${pingArea(x, ax, y)}${pingLoss(x, ax, top, h)}
      ${zones.map((z) => pingLine(x, ax, y, 'pg-' + z.name, id(z))).join('')}${pingOver(x, ax, top, max)}${pauseMarks(pauses, top, h)}
      ${last ? pingTimes(PING, ax, height - 2) : ''}` });
    pingHover(el, ax, x.series, pauses, (p) => [pingWhen(PING, p.ts),
      ['pg-k-' + pingZone(x, p.med), pingMs(p.med), t('pg.median')],
      ['', pingMs(p.avg), t('pg.avg')],
      [p.max > max ? 'pg-k-bad' : 'pg-k-range', `${pingMs(p.min)} – ${pingMs(p.max)}`, p.max > max ? t('pg.over') : t('pg.range')],
      ['', pingMs(p.p95), t('pg.p95')], ['', pingMs(p.jitter), t('pg.jitter')],
      [p.lost ? 'pg-k-loss' : '', pingLostOf(p), t('pg.lost')]], PING);
  });
}

function pingStats(x) {
  const s = x.stats, st = x.state, PING_OLD = pingLast(x), level = PING_OLD ? 'unknown' : PING_LEVEL[st.level] || 'unknown';
  const cell = (name, value, cls, help) => `<div class="${cls || ''}"${help ? ` title="${esc(help)}"` : ''}><span>${name}</span><b><bdi>${value}</bdi></b></div>`;
  const [label, value, help] = pingNow(x);
  /* The loss that is judged, over the same 15 minutes, in the colour of its verdict. */
  const lost = !PING_OLD && st.loss_level && st.loss_level !== 'ok' ? 'pg-c-' + st.loss_level : '';
  return cell(label, value, 'pg-now pg-c-' + level, help)
    + cell(t('pg.avg'), pingMs(s.avg)) + cell(t('pg.p95'), pingMs(s.p95))
    + cell(t('pg.jitter'), pingMs(s.jitter)) + cell(t('pg.lost15'), pingPct(st.loss), lost, pingLossHelp(x));
}

/** Nobody has chosen a target: the card says where, and stays in its place. */
function pingNone() {
  return quietHtml('idle', READONLY ? t('pg.noneSeen') : t('pg.none'),
    READONLY ? '' : `<button class="link" data-go="settings">${t('pg.choose')}</button>`);
}

function drawPing() {
  if (!PING) { if (!$('ovPing').innerHTML) patch($('ovPing'), stateHtml('loading', '', 11)); return; }
  /* With "Both" those of the other server under those of this one. */
  const there = sideOf('ping');
  const xs = PING.targets.filter((x) => x.enabled).map((x) => (there ? { ...x, srv: hereName() } : x))
    .concat(there ? there.data.targets.filter((x) => x.enabled).map((x) => ({ ...x, srv: there.server, of: { ...there.data, at: there.at } })) : []);
  $('pgLegend').classList.toggle('hidden', !xs.length);
  if (!xs.length) { patch($('ovPing'), pingNone()); return; }
  PING_OLD = pingOld();
  PING_NEED = there ? PING_FOOT_H + xs.length * 97 : 0;
  PING_ROOM = pingRoom();
  $('pgPauseKey').classList.toggle('hidden', !(PING.down || []).length);
  $('pgEveryNote').textContent = ' · ' + t('pg.legend', { n: num(PING.interval) });
  patch($('ovPing'), xs.map((x) => {
    const PING = pingOf(x), PING_OLD = pingLast(x), level = PING_OLD ? 'unknown' : PING_LEVEL[x.state.level] || 'unknown', where = pingWhere(x);
    const day = serverDay(PING.ts) === serverDay(Date.now() / 1000) ? 1 : 99;
    const word = PING_OLD ? t('pg.lastKnown', { w: chartWhen(PING.ts, day) }) : pingWord(x);
    const why = PING_OLD ? pingWord(x) : msg(x.error) || (x.state.why === 'loss' && x.state.loss_next ? pingLossHelp(x) : '');
    return `<div class="pg-lane" data-row-id="lane${x.of ? 'b' : ''}${x.slot}"><div class="pg-head"><div class="pg-who${x.srv ? ' of-both' : ''}">
    <strong><bdi${x.srv ? ` title="${esc(pingTitle(x))}"` : ''}>${esc(pingTitle(x))}</bdi></strong>
    <span class="pg-word pg-s-${level}" title="${esc(why)}">${icon(level)} ${word}</span>
    ${x.srv ? `<span class="pg-addr">${srvTag({ server: x.srv })}${x.label && where ? ` <bdi class="mono">${esc(where)}</bdi>` : ''}</span>` : x.label && where ? `<span class="pg-addr mono">${esc(where)}</span>` : ''}</div>
    <div class="pg-stats">${pingStats(x)}</div></div>
    <div class="pg-plot" data-keep></div></div>`;
  }).join(''));
  $('ovPing').querySelectorAll('.pg-plot').forEach((el, i) => drawPingLane(el, xs[i], i === xs.length - 1, xs.length));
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
  const number = (k, min, max, words, cls) => input(k, `type="number" min="${min}" max="${max}" step="any" dir="ltr" aria-label="${words}"${cls ? ` class="${cls}"` : ''}`);
  const field = (k, words, html) => `<div class="pg-f pg-f-${k}"><label for="${id(k)}">${words}</label>${html}</div>`;
  const dot = (level, sign) => `<i class="pg-dot pg-b-${level}"></i>${sign}`;
  return `<fieldset class="pg-row" data-slot="${r.slot}">
    <label class="check pg-on" title="${t('pg.enable')}"><input type="checkbox" data-k="enabled" data-writes
      aria-label="${t('pg.enable')}" ${r.enabled ? 'checked' : ''}></label>
    ${field('label', t('pg.label'), input('label', `type="text" maxlength="40" placeholder="${esc([t('pg.ph1'), t('pg.ph2'), t('pg.ph3')][r.slot - 1])}"`))}
    ${field('host', t('pg.target'), input('host', `type="text" dir="ltr" spellcheck="false" autocomplete="off" placeholder="${esc(t('pg.targetPh'))}"`))}
    ${field('method', t('pg.method'), `<span class="pg-pair"><select id="${id('method')}" data-k="method" data-writes>
      <option value="icmp">${t('pg.icmp')}</option><option value="tcp" ${r.method === 'tcp' ? 'selected' : ''}>${t('pg.tcp')}</option></select>
      ${number('port', 1, 65535, t('pg.port'), r.method === 'tcp' ? '' : 'hidden')}</span>`)}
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
  if (got.avg == null) return `<span class="bad-text"><bdi>${esc(msg(got.error) || t('pg.down'))}</bdi></span>`;
  const ok = +r.ok_ms, warn = +r.warn_ms, W = 300, max = Math.max(warn * 1.35, got.avg * 1.15);
  const at = (v) => (Math.min(v, max) / max) * W;
  const part = (level, from, to) => `<rect class="pg-f-${level}" x="${at(from)}" y="9" width="${Math.max(0, at(to) - at(from) - 2)}" height="6"/>`;
  const said = t('pg.answered', { n: num(got.sent - got.lost), s: num(got.sent), a: pingMs(got.avg), j: pingMs(got.jitter) });
  return `<svg class="pg-ruler" width="${W}" height="27" role="img" aria-label="${esc(pingMs(got.avg))}">
      ${part('ok', 0, ok)}${part('warn', ok, warn)}${part('bad', warn, max)}
      <path class="pg-pin" d="M${at(got.avg)} 8l-5 -8h10z"/>
      <text x="${at(ok)}" y="26" text-anchor="middle">${num(ok)}</text>
      <text x="${at(warn)}" y="26" text-anchor="middle">${num(warn)}</text></svg>
    <span>${esc(said)}</span>${got.error ? `<span class="bad-text"><bdi>${esc(msg(got.error))}</bdi></span>` : ''}${got.address !== r.host ? `<span class="mono meta">${esc(got.address)}</span>` : ''}
    ${got.ok_ms !== ok || got.warn_ms !== warn ? `<button type="button" class="link pg-use" data-writes>${
      t('pg.use', { o: num(got.ok_ms), w: num(got.warn_ms) })}</button>` : ''}`;
}

function pingCost() {
  const n = PING_FORM.rows.filter((r) => r.enabled && r.host).length, every = PING_FORM.interval;
  $('pgCost').textContent = n && every >= 5 ? t('pg.cost', { d: num(Math.round((n * 86400) / every)) }) : '';
}

/** Changed is what differs from what is saved; a test by itself is not. */
function pingChanged() {
  const as = (f) => JSON.stringify([String(f.interval), f.rows.map((r) => ['label', 'host', 'method', 'port', 'source', 'enabled',
    'ok_ms', 'warn_ms', 'loss_warn', 'loss_bad'].map((k) => String(r[k])))]);
  PING_DIRTY = as(PING_FORM) !== as(pingRows());
  $('pgReset').classList.toggle('hidden', !PING_DIRTY);
}

/** The form, drawn whole: when it comes from the server, or in another
 *  language. Not while somebody types in it: that would take the focus away. */
function drawPingForm(again) {
  if (!SET) return;
  $('setPingCard').classList.toggle('hidden', !SET.ping);
  if (!SET.ping) return;
  const drawn = $('setPing').dataset.lang === LANG && $('setPing').innerHTML;
  if (PING_DIRTY && drawn && again !== true) { pingCost(); return; }
  if (!PING_DIRTY) PING_FORM = pingRows();
  $('setPing').innerHTML = PING_FORM.rows.map(pingRowHtml).join('');
  $('setPing').dataset.lang = LANG;
  $('pgEvery').value = PING_FORM.interval;
  pingCost();
  pingChanged();
  applyRole();
}

/** What depends on a row's values, changed where it is: the field being
 *  edited keeps its focus and its caret, and Tab goes on to the next one. */
function pingRowRefresh(el, r) {
  const at = (sel) => el.querySelector(sel) || {};
  at('[data-k="enabled"]').checked = r.enabled;
  if (at('[data-k="port"]').classList) at('[data-k="port"]').classList.toggle('hidden', r.method !== 'tcp');
  at('.pg-test').disabled = !r.host;
  at('.pg-result').innerHTML = pingResultHtml(r);
  pingCost();
}

$('setPing').addEventListener('change', (e) => {
  const el = e.target.closest('.pg-row');
  if (!el) return;
  const r = PING_FORM.rows[el.dataset.slot - 1], k = e.target.dataset.k;
  r[k] = e.target.type === 'checkbox' ? e.target.checked : e.target.value.trim();
  if (k === 'host') r.enabled = !!r.host;
  if (['host', 'method', 'port', 'source'].includes(k)) delete PING_TESTS[r.slot];
  pingChanged();
  pingRowRefresh(el, r);
});
$('pgEvery').addEventListener('change', () => {
  PING_FORM.interval = +$('pgEvery').value;
  pingChanged();
  pingCost();
});
$('setPing').addEventListener('click', async (e) => {
  const el = e.target.closest('.pg-row');
  if (!el) return;
  const r = PING_FORM.rows[el.dataset.slot - 1], got = PING_TESTS[r.slot];
  const whom = (x) => [x.host, x.method, x.port, x.source].join(' '), asked = whom(r);
  if (e.target.closest('.pg-use')) {
    r.ok_ms = got.ok_ms; r.warn_ms = got.warn_ms;
    pingChanged();
    (el.querySelector('[data-k="ok_ms"]') || {}).value = r.ok_ms;
    (el.querySelector('[data-k="warn_ms"]') || {}).value = r.warn_ms;
    pingRowRefresh(el, r);
  }
  if (!e.target.closest('.pg-test')) return;
  PING_TESTS[r.slot] = { busy: true };
  pingRowRefresh(el, r);
  try {
    PING_TESTS[r.slot] = await post('/api/settings/ping/test', r);
  } catch (err) { PING_TESTS[r.slot] = { error: err.message }; }
  /* Meanwhile the form may have been drawn again, or name somebody else. */
  const now = PING_FORM.rows[r.slot - 1];
  if (whom(now) !== asked) delete PING_TESTS[r.slot];
  pingRowRefresh($('setPing').querySelector(`[data-slot="${r.slot}"]`) || el, now);
});
$('pgReset').addEventListener('click', () => {
  PING_DIRTY = false;
  Object.keys(PING_TESTS).forEach((slot) => delete PING_TESTS[slot]);
  $('pgOut').innerHTML = '';
  drawPingForm(true);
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
  drawPingForm(true);
});

document.addEventListener('sd:traffic', () => {
  if (!PING || PING.hours !== OV_HOURS) loadPing(); else drawPing();
});
document.addEventListener('sd:redraw', () => { drawPing(); drawPingForm(true); });
document.addEventListener('sd:settings', () => drawPingForm());
/* Every 15 s while the Overview is open and in view; once on coming back. */
const pingAgain = poll(15000, ['overview'], loadPing);
/* Also when no answer comes at all, not even an error. */
setInterval(() => { if (TAB === 'overview' && !document.hidden) pingAge(); }, 5000);
/* A problem came or went beside it: another height. After overview.js, which draws them. */
document.addEventListener('sd:overview', () => { if (TAB === 'overview' && PING && pingRoom() !== PING_ROOM) drawPing(); });
document.addEventListener('sd:tab', (e) => {
  if (e.detail === 'overview' && Date.now() - PING_AT >= 15000) pingAgain(); else drawPing();
});
