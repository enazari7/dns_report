/* The first screen, and the status strip and sidebar around every panel.
 *
 * The verdicts are the server's (GET /api/overview). This file only fetches
 * them, puts them into words, and refuses to show a green light it can no
 * longer vouch for: if the answer is old or the connection is down, every
 * level becomes "unknown".
 */
'use strict';

const OV_REFRESH_MS = 10000;
const OV_STALE_S = 45;

let OV = null;
let OV_AT = 0;
let OV_ERROR = '';          // why the last answer did not come
let OV_TRAFFIC = null;
let OV_TRAFFIC_ERROR = '';
let OV_HOURS = 6;

async function loadOverview() {
  const current = asking('overview');
  try {
    const got = await api('/api/overview');
    if (!current()) return;
    OV = got;
    OV_AT = Date.now() / 1000;
    OV_ERROR = '';
  } catch (e) {
    if (!current()) return;
    OV_ERROR = e.message;     // and ovFresh() notices that it gets old
  }
  announce('overview');
}

async function loadOverviewTraffic() {
  if (!HISTORY_ENABLED) return;
  const current = asking('overview-traffic');
  try {
    const d = await askTraffic(OV_HOURS);
    if (!current()) return;
    OV_TRAFFIC = d;
    OV_TRAFFIC_ERROR = '';
  } catch (e) {
    if (!current()) return;
    OV_TRAFFIC_ERROR = e.message;   // the next round tries again
  }
  announce('traffic');
}

function ovFresh() {
  return OV !== null && Date.now() / 1000 - OV_AT < OV_STALE_S;
}
function ovLost() {
  return OV !== null && !ovFresh();
}

/** Findings that matter now; `info` ones stay in the Events panel. */
function ovProblems() {
  if (!OV) return [];
  return OV.proxy.findings.concat(OV.server.findings)
    .filter((f) => f.severity !== 'info')
    .sort((a, b) => (a.severity === 'critical' ? 0 : 1) - (b.severity === 'critical' ? 0 : 1));
}

/** Destinations with failures. A connection without a name has always failed,
 *  so "100%" would say nothing: its share is of all connections instead. */
function ovFailing() {
  return OV.failing.map((r) => Object.assign({}, r, {
    of: r.sni === '(none)' ? Math.max(r.conns, OV.proxy.conns) : r.conns,
  })).map((r) => Object.assign(r, { share: r.problems / r.of }));
}

/** When a finding began, if alerting recorded it. */
function ovSince(id) {
  const ev = ((EVENTS && EVENTS.open) || []).find((e) => e.fingerprint === id);
  return ev ? t('events.since', { d: dur(ev.started_at) }) : '';
}

/** Something is there, and nothing of it is failing. */
const ovWarnsOnly = (list) => list.length > 0 && !list.some((f) => f.severity === 'critical');

/** The three answers: {level, icon, label, word, sub}. */
function ovAnswers() {
  const blank = (label) => (OV_ERROR ? { level: 'unknown', label, word: t('ov.unknown'), sub: OV_ERROR }
    : { level: 'unknown', label, word: t('ov.loading'), sub: '' });
  if (!OV) return [blank(t('ov.server')), blank(t('ov.proxy')), blank(t('ov.now'))];

  const s = OV.server, p = OV.proxy;
  const server = { level: s.level, label: t('ov.server') };
  if (s.level === 'bad') server.word = t('ov.serverBad');
  else if (s.level === 'warn') server.word = t('ov.serverWarn');
  else server.word = t('ov.serverOk');
  server.sub = s.level === 'ok' ? t('ov.serverOkSub')
    : s.findings.filter((f) => f.severity !== 'info').map((f) => subjectOf(f.id, f.subject)).join(LIST_COMMA());

  const proxy = { level: p.level, label: t('ov.proxy') };
  if (p.level === 'bad') proxy.word = t('ov.proxyBad');
  /* All there is against it is that nobody could look. */
  else if (p.level === 'warn' && p.findings.every((f) => f.severity === 'info' || f.id.endsWith(':unknown'))) proxy.word = t('ov.proxyUnsure');
  else if (p.level === 'warn') proxy.word = t('ov.proxyWarn');
  else if (p.level === 'idle') proxy.word = t('ov.proxyIdle');
  else proxy.word = t('ov.proxyOk');
  proxy.sub = p.conns
    ? t('ov.rateSub', { p: p.problems, c: p.conns, m: OV.window_minutes })
    : t('ov.idleSub', { m: OV.window_minutes });

  const list = ovProblems(), warns = ovWarnsOnly(list);
  const now = {
    label: t(warns ? 'ov.look' : 'ov.now'),
    level: list.length === 0 ? 'ok' : list.some((f) => f.severity === 'critical') ? 'bad' : 'warn',
    word: list.length === 0 ? t('ov.nothing')
      : list.length === 1 ? t('ov.problem1') : t('ov.problemsN', { n: list.length }),
    sub: list.length === 0 ? t('ov.nothingSub') : headline(list[0]),
  };
  const all = [server, proxy, now];
  if (ovLost()) {
    all.forEach((a) => {
      a.level = 'unknown';
      a.sub = t('ov.lastKnown', { w: a.word });
      a.word = t('ov.unknown');
    });
  }
  return all;
}

/** What sysinfo.unit_state found, as [level, word]. */
const OV_STATES = {
  up: ['ok', () => t('ov.running')],
  post_start: ['idle', () => t('ov.postStart')],
  changing: ['idle', () => t('ov.answering')],
  mute: ['bad', () => t('ov.noAnswer')],
  unmanaged: ['warn', () => t('ov.unmanaged')],
  down: ['bad', () => t('ov.down')],
  unknown: ['unknown', () => t('ov.notChecked')],
};

function ovService(sv) {
  const [known, word] = OV_STATES[sv.state] || OV_STATES.down;
  const level = sv.state === 'unknown' && sv.unsure ? 'warn' : known;
  const note = [];
  if (sv.answering && sv.state === 'unknown') note.push(t('ov.answering'));
  if (sv.known_at && sv.misses) note.push(t('ov.lastAnswer', { w: dateTime(sv.known_at) }));
  if (sv.state !== 'up' && sv.state !== 'unknown') note.push(`${sv.active_state}/${sv.sub_state}`);
  if (sv.last_start) note.push(t('ov.lastStart', { w: dateTime(sv.last_start) }));
  note.push(t('ov.restarts', { h: num(sv.restarts_1h || 0), d: num(sv.restarts_24h || 0) }));
  return {
    level, name: sv.unit, state: word(), note: note.join(' · '), wrap: true,
    // Who asked for a stop is in the journal, if it is recent enough to matter.
    lastStop: sv.restarts_24h && !READONLY ? sv.unit : '',
  };
}

/** The parts of this server, in the order a request meets them. */
function ovComponents(s) {
  if (!s) return [];
  const rows = [];
  const add = (level, name, state, note) => rows.push({ level, name, state, note: note || '' });
  const dns = s.dnsdist || {}, mute = dns.dns_answers === false;
  const why = msg(dns.problem);
  add(mute && dns.problem ? 'bad' : mute || dns.problem ? 'warn' : 'ok', t('ov.dnsdist'),
    mute || (dns.problem && !dns.dns_answers) ? t('ov.noAnswer') : t('ov.answering'),
    why || (mute ? t('ov.noDns', { a: (dns.dns_asked || []).join(', ') }) : dns.console));
  (s.services || []).forEach((sv) => rows.push(ovService(sv)));
  const d = s.domains || {}, st = s.staleness || {}, old = !st.settling && (st.stale || (s.activate || {}).needed);
  add(d.error ? 'bad' : old ? 'warn' : 'ok', t('ov.list'),
    d.error ? t('ov.unreadable') : old ? t('ov.outdated') : t('ov.inEffect'),
    d.error || t('sv.suffixes', { n: d.count || 0 }));
  (s.logs || []).forEach((l) => add(l.error ? 'warn' : 'ok', t('ov.logFile', { n: l.label }),
    l.error ? t('ov.unreadable') : t('ov.reading'), l.error || ''));
  const a = s.activity;
  if (a && !READONLY) {
    /* One line, linked to the Logs place. */
    const state = a.recording ? t('ov.act.recording') : a.enabled ? t('ov.act.stopped') : t('ov.act.off');
    rows.push({ level: a.problem === 'bad' ? 'bad' : a.problem === 'warn' ? 'warn' : a.recording ? 'ok' : 'idle',
      name: t('ov.activity'), state, goto: 'logs',
      /* How long it lasts is not known before the first full day. */
      note: !a.enabled ? '' : a.keeps_days ? t('ov.actNote', { b: bytes(a.bytes || 0), d: num(a.keeps_days) }) : bytes(a.bytes || 0) });
  }
  const h = s.history || {};
  add(h.error ? 'warn' : h.enabled ? 'ok' : 'idle', t('ov.history'),
    h.error ? t('ov.unreadable') : h.enabled ? t('ov.collecting') : t('ov.off'), h.error || '');
  const srv = s.server || {};
  add(srv.spoof_ip && !(s.identity || {}).mismatch ? 'ok' : 'warn', t('ov.spoof'), srv.spoof_ip || t('ov.unknown'),
    srv.spoof_ip ? t('ov.source', { s: srv.spoof_source }) : '');
  if (!srv.single_server) add('idle', t('ov.peer'), srv.peer_name || '', '');
  return rows;
}

/** A destination's name as people should read it. */
function ovName(sni) {
  return sni === '(none)' ? t('ov.noName') : sni;
}

function ovOpenFeed(sni, problems) {
  $('fClient').value = '';
  $('fSni').value = sni === '(none)' ? '' : sni;
  $('fProblems').checked = !!problems;
  redrawFeed();
  showTab('feed');
}
function ovDebugClient(ip) {
  $('dbgClient').value = ip;
  showTab('debug');
  dbgLoad(ip);
}

function showLink(up) {
  const b = $('linkBanner');
  b.classList.toggle('hidden', up);
  b.textContent = up ? '' : t('ov.unreachable');
}

document.addEventListener('sd:link', (e) => {
  showLink(e.detail);
  if (e.detail) loadOverview();
});
/* An alert opened or closed: the answer may have changed too. */
let ovOpenIds = '';
document.addEventListener('sd:events', (e) => {
  const ids = (e.detail.open || []).map((x) => x.fingerprint).sort().join();
  if (ids !== ovOpenIds) { ovOpenIds = ids; loadOverview(); }
});
/* The strip is on every panel: its answers every 10 s while the page is in
   view. The Traffic chart only while the Overview is open. */
const overviewNow = poll(OV_REFRESH_MS, null, loadOverview);
const overviewTrafficNow = poll(60000, ['overview'], loadOverviewTraffic);
let OV_TRAFFIC_AT = 0;
document.addEventListener('sd:traffic', () => { OV_TRAFFIC_AT = Date.now(); });
/* Back on the Overview after a while: read it again once. */
document.addEventListener('sd:tab', (e) => {
  if (e.detail === 'overview' && Date.now() - OV_TRAFFIC_AT >= 60000) overviewTrafficNow();
});

/* ================= drawing ================= */
/* The row of the ping lanes and the network's speed: what is under the two
 * titles is as high in both, however many targets there are, and is there from
 * the start (style.css, --lanes and --speed). Lower on a laptop, where it has
 * to fit; on a phone they stand under each other. */
const LAPTOP = matchMedia('(min-width: 821px) and (max-width: 1400px)');
const PHONE = matchMedia('(max-width: 640px)');
const rowBody = () => (LAPTOP.matches ? 294 : 336);
const NET_TABLE_H = 84;
const STRIP_GOES_TO = ['overview', 'traffic', 'events'];

function drawStrip() {
  patch($('strip'), ovAnswers().map((a, i) => `
    <button class="cell lv-${a.level}" data-go="${STRIP_GOES_TO[i]}">
      <span class="badge">${icon(a.level)}</span>
      <span class="cell-label">${esc(a.label)}</span>
      <strong>${esc(a.word)}</strong>
      <span class="cell-sub" title="${esc(a.sub)}">${esc(a.sub)}</span>
    </button>`).join(''));
}

function drawProblems() {
  const list = ovProblems(), title = OV && ovWarnsOnly(list) ? 'ov.look' : 'ov.now';
  $('ovNowTitle').dataset.i18n = title;       // for a change of the language
  $('ovNowTitle').textContent = t(title);
  patch($('ovProblems'), !OV ? stateHtml(OV_ERROR ? 'error' : 'loading', OV_ERROR || t('ov.loading'), 2)
    : ovLost() ? `<div class="problem-row lv-unknown">${icon('unknown')}<div><strong>${t('ov.unreachable')}</strong></div></div>`
    : list.length ? list.map((f) => problemRow(f, ovSince(f.id))).join('')
    : nothingWrong());
}

/* The worst few, so that the ping lanes below fit on a laptop's screen; the
 * rest one click away. */
const OV_FAIL_FEW = 5;
let OV_FAIL_ALL = false;

function drawFailing() {
  if (!OV) { if (!OV_ERROR) patch($('ovFailing'), emptyRow(4, '', 'loading', 8)); return; }
  $('ovWindow').textContent = t('ov.failingSub', { m: OV.window_minutes });
  const all = ovFailing(), rows = OV_FAIL_ALL ? all : all.slice(0, OV_FAIL_FEW);
  const more = all.length > OV_FAIL_FEW ? `<tr class="more" data-row-id=" more"><td colspan="4"><button class="link" data-more>${
    OV_FAIL_ALL ? t('ov.failFewer', { n: OV_FAIL_FEW }) : t('ov.failAll', { n: all.length })}</button></td></tr>` : '';
  const body = $('ovFailing');
  const html = rows.length ? rows.map((r, i) => `<tr data-row-id="${esc(r.sni)}">
      <td class="name ${r.sni === '(none)' ? 'phrase' : ''}"><button class="link ${r.sni === '(none)' ? '' : 'mono'}"
        data-row="${i}" title="${esc(r.sni === '(none)' ? t('ov.noNameHelp') : t('ov.seeInFeed'))}">${esc(ovName(r.sni))}</button></td>
      <td class="phrase">${esc(t('ov.failedOf', { p: r.problems, c: r.of }))}</td>
      <td class="meter-cell" aria-hidden="true"><meter min="0" max="1" value="${r.share}"></meter></td>
      <td class="num">${pct(r.share)}</td></tr>`).join('') + more
    : emptyRow(4, t('ov.failingNone', { m: OV.window_minutes }));
  /* The buttons of what stands there already ask for the rows of then. */
  patch(body, html);
  body.querySelectorAll('[data-row]').forEach((b) => { b.onclick = () => ovOpenFeed(rows[b.dataset.row].sni, true); });
  body.querySelectorAll('[data-more]').forEach((b) => { b.onclick = () => {
    OV_FAIL_ALL = !OV_FAIL_ALL;
    drawFailing();
  }; });
}

/** A part that is fine is one line, its detail on hover; a problem, or a
 *  stop to explain, says it all. */
function ovBrief(c, level) {
  return !['warn', 'bad'].includes(level) && !c.lastStop;
}

function drawComponents() {
  if (!LAST_STATUS) { patch($('ovComp'), stateHtml('loading', '', 11)); return; }
  const level = (c) => (ovLost() ? 'unknown' : c.level);
  const html = ovComponents(LAST_STATUS).map((c) => ovBrief(c, level(c)) ? `
    <div class="comp brief lv-${level(c)}" data-row-id="${esc(c.name)}"${c.note ? ` title="${esc(c.note)}"` : ''}>${icon(level(c))}
      <span class="comp-name">${c.goto ? `<button class="link" data-goto="${c.goto}" title="${t('ov.open')}">${esc(c.name)}</button>`
        : `<bdi>${esc(c.name)}</bdi>`}</span>
      <span class="comp-state"><bdi>${esc(c.state)}</bdi></span></div>` : `
    <div class="comp lv-${level(c)}" data-row-id="${esc(c.name)}">${icon(level(c))}
      <span class="comp-name"><bdi>${esc(c.name)}</bdi></span>
      <span class="comp-state"><bdi>${esc(c.state)}</bdi></span>
      <span class="comp-note${c.wrap ? ' wrap' : ''}"><bdi>${esc(c.note)}</bdi>${c.lastStop
        ? ` <button class="link" data-laststop="${esc(c.lastStop)}">${t('ov.whyStopped')}</button>` : ''}${c.goto
        ? ` <button class="link" data-goto="${c.goto}">${t('ov.open')}</button>` : ''}</span></div>`).join('');
  if (!patch($('ovComp'), html)) return;
  $('ovComp').querySelectorAll('[data-goto]').forEach((b) => { b.onclick = () => showTab(b.dataset.goto); });
  $('ovComp').querySelectorAll('[data-laststop]').forEach((b) => { b.onclick = () => showLastStop(b.dataset.laststop); });
}

/* ================= the network's speed ================= */
/* What Health > Network speed shows, beside the ping lanes and over their
 * range: the samples that are taken once a minute anyway. */
let NET = null;             // GET /api/resources, its two network fields
let NET_AT = 0;             // when it came
let NET_ERROR = '';
const NET_OLD_S = 180;      // a sample older than this is not "now"
const NET_LINES = () => [{ field: 'net_rx', name: t('res.rx') }, { field: 'net_tx', name: t('res.tx') }];

async function loadNet() {
  const current = asking('net');
  try {
    const got = await api(`/api/resources?hours=${OV_HOURS}&fields=net_rx,net_tx`);
    if (!current()) return;
    NET = got;
    NET_AT = Date.now();
    NET_ERROR = '';
  } catch (e) {
    if (!current()) return;
    NET_ERROR = e.message;    // the next round tries again
  }
  drawNet();
}

/** The mean over the range that is shown; null without a sample. */
function netAverage(rows, field) {
  const known = rows.map((r) => r[field]).filter((v) => v != null);
  return known.length ? known.reduce((a, b) => a + b, 0) / known.length : null;
}

function netTable() {
  const now = NET.now, age = now ? NET.ts - now.ts + (Date.now() - NET_AT) / 1000 : 0, old = age > NET_OLD_S;
  const cell = (v, cls, more) => `<td class="${cls}" title="${esc(rate(v) + (more || ''))}"><b><bdi>${v == null ? '—' : mbits(v)}</bdi></b></td>`;
  return `<table class="nt"><thead><tr><td>${t('net.unit')}</td><th>${t('net.now')}</th><th>${t('pg.avg')}</th><th>${t('net.peak')}</th></tr></thead>
    <tbody>${NET_LINES().map((l, i) => {
    const peak = NET.peaks[l.field];
    return `<tr data-row-id="${l.field}"><th><i class="key ${i ? 'sw-to' : 'sw-from'}"></i>${esc(l.name)}</th>
      ${cell(now && !old ? now[l.field] : null, 'nt-now', old ? '. ' + t('pg.lastKnown', { w: chartWhen(now.ts, 99) }) : '')}
      ${cell(netAverage(NET.series, l.field), '')}
      ${cell(peak && peak.value, '', peak ? ` (${chartWhen(peak.ts, 99)})` : '')}</tr>`;
  }).join('')}</tbody></table><div class="nt-plot" data-keep></div>`;
}

function drawNet() {
  const el = $('ovNet');
  /* Neither data nor an error of another range under the one that is chosen. */
  if (!NET || (NET_ERROR && NET.hours !== OV_HOURS)) {
    patch(el, stateHtml(NET_ERROR ? 'error' : 'loading', NET_ERROR, 9));
    return;
  }
  const known = NET.series.some((r) => r.net_rx != null);
  if (!known) {
    patch(el, stateHtml('empty', !NET.enabled ? t('hc.off') : NET.series.length ? t('res.none') : t('res.wait')));
    return;
  }
  patch(el, netTable());
  /* The averages end with the last five minutes that are saved: up to now. */
  const last = NET.series[NET.series.length - 1];
  const series = NET.now && NET.now.ts > last.ts ? [...NET.series, NET.now] : NET.series;
  drawLines(el.querySelector('.nt-plot'), { ...NET, series }, { title: `${t('net.title')}, ${t('net.unit')}`,
    lines: NET_LINES(), show: rate, ticks: niceRates, tick: mbits, least: 0.1 * MBIT,
    height: (PHONE.matches ? 300 : rowBody()) - NET_TABLE_H, left: 40, right: 6, unit: t('net.unit'), linked: true });
}

const netNow = poll(60000, ['overview'], loadNet);
document.addEventListener('sd:tab', (e) => {
  if (e.detail !== 'overview') return;
  if (Date.now() - NET_AT >= 60000) netNow(); else drawNet();
});

const OV_CHART_H = 222;     // with its legend, what style.css keeps free for it

function showHours() {
  document.querySelectorAll('.hour').forEach((b) => {
    b.classList.toggle('active', +b.dataset.h === OV_HOURS);
    b.setAttribute('aria-pressed', String(+b.dataset.h === OV_HOURS));
  });
}

function drawOvTraffic() {
  showHours();
  if (!HISTORY_ENABLED) {
    $('ovChart').innerHTML = stateHtml('empty', t('traffic.historyOff'));
    patch($('ovClients'), emptyRow(4, t('traffic.historyOff')));
    return;
  }
  /* Nor the data of another range: the one asked for has not come, or failed. */
  if (!OV_TRAFFIC || OV_TRAFFIC.hours !== OV_HOURS) {
    $('ovChart').innerHTML = stateHtml(OV_TRAFFIC_ERROR ? 'error' : 'loading', OV_TRAFFIC_ERROR, 9);
    patch($('ovClients'), emptyRow(4, OV_TRAFFIC_ERROR, OV_TRAFFIC_ERROR ? 'error' : 'loading', 8));
    return;
  }
  drawTraffic($('ovChart'), OV_TRAFFIC, OV_CHART_H);
  const users = OV_TRAFFIC.top_users, keys = ['conns', 'problems', 'from_origin', 'to_origin'];
  const rows = (OV_TRAFFIC.top_clients || []).slice(0, 8);
  const html = users && (users.length || OV_TRAFFIC.unsure) ? userRows('ov', users.slice(0, 8), {
    unsure: OV_TRAFFIC.unsure, rest: restOf(users, 8, OV_TRAFFIC.rest, keys), size: trafficOf,
    cells: (r) => `<td class="num">${num(r.conns)}</td><td class="num">${num(r.problems)}</td><td class="num">${bytes(trafficOf(r))}</td>` })
    : rows.length ? rows.map((r) => `<tr data-row-id="${esc(r.client_ip)}">
      <td><button class="link mono" data-ip="${esc(r.client_ip)}" title="${esc(t('ov.debugClient'))}">${esc(r.client_ip)}</button>${who(r.client_ip, -3600 * OV_TRAFFIC.hours, NOW)}</td>
      <td class="num">${num(r.conns)}</td><td class="num">${num(r.problems)}</td>
      <td class="num">${bytes(r.from_origin + r.to_origin)}</td></tr>`).join('')
    : emptyRow(4, t('traffic.empty'));
  patch($('ovClients'), html);
  $('ovClients').querySelectorAll('[data-ip]').forEach((b) => { b.onclick = () => ovDebugClient(b.dataset.ip); });
}

const ovFeedRow = (r) => `<tr data-row-id="${r.seq}" class="${r.problem ? 'problem' : ''}">
      ${rowTimeCell(r)}<td>${ipCell(r.client_ip, beganAt(r))}</td><td class="name">${sniCell(r)}</td>
      <td>${originCell(r, false)}</td><td class="num">${bytes(r.from_origin)}</td></tr>`;

function drawOvFeed() {
  if (TAB !== 'overview') return;
  const rows = feedRows.slice(-10).reverse();
  const html = rows.length ? rows.map(ovFeedRow).join('') : feedNone(5, 10);
  const body = $('ovFeed'), at = document.activeElement;
  const held = at && at.closest && body.contains && body.contains(at);
  /* The row the keyboard is on goes down with the others, and stays the last
     one rather than leave: nobody loses their place to a new connection. */
  const row = held ? at.closest('[data-row-id]') : null;
  const gone = row && rows.length && !rows.some((r) => String(r.seq) === row.dataset.rowId);
  if (!gone) { patch(body, html); return; }
  patch(body, rows.slice(0, -1).map(ovFeedRow).join('') + row.outerHTML);
}

function drawAll() {
  drawStrip(); drawProblems(); drawFailing(); drawComponents(); drawNet(); drawOvTraffic(); drawOvFeed();
  $('phoneTab').textContent = TAB ? tabTitle() : '';
}

document.addEventListener('sd:overview', () => { drawStrip(); drawProblems(); drawFailing(); drawComponents(); });
document.addEventListener('sd:status', drawComponents);
document.addEventListener('sd:events', drawProblems);
document.addEventListener('sd:traffic', drawOvTraffic);
document.addEventListener('sd:first', () => { if (OV_TRAFFIC || TAB === 'overview') loadOverviewTraffic(); });
document.addEventListener('sd:feed', drawOvFeed);
document.addEventListener('sd:link', drawStrip);
document.addEventListener('sd:redraw', drawAll);
document.addEventListener('sd:tab', () => { menu(false); drawAll(); });
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-go]');
  if (b) showTab(b.dataset.go);
});
/* One range for the ping lanes, the network's speed and the Traffic chart,
   whichever of the two switches is pressed. Without the history there is no
   Traffic chart, and the lanes are drawn again all the same. */
document.querySelectorAll('.hour').forEach((b) => b.addEventListener('click', () => {
  OV_HOURS = +b.dataset.h;
  OV_TRAFFIC_ERROR = '';
  /* Not at once: an answer that comes soon changes the chart in place. */
  if (HISTORY_ENABLED) setTimeout(() => { if (OV_TRAFFIC && OV_TRAFFIC.hours !== OV_HOURS) drawOvTraffic(); }, 300);
  showHours();
  loadNet();
  if (HISTORY_ENABLED) loadOverviewTraffic(); else announce('traffic');
}));

/* The sidebar is a drawer on a phone. */
function menu(open) {
  document.body.classList.toggle('menu-open', open);
  $('menuBtn').setAttribute('aria-expanded', open);
}
$('menuBtn').addEventListener('click', () =>
  menu(!document.body.classList.contains('menu-open')));
$('shade').addEventListener('click', () => menu(false));
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape' || $('menuBtn').getAttribute('aria-expanded') !== 'true') return;
  menu(false);
  $('menuBtn').focus({ preventScroll: true });
});

drawAll();
overviewNow();
