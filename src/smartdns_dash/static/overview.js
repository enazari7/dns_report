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
    const d = await api('/api/traffic?hours=' + OV_HOURS);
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

  const list = ovProblems();
  const now = {
    label: t('ov.now'),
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
  const d = s.domains || {}, st = s.staleness || {};
  add(d.error ? 'bad' : st.stale ? 'warn' : 'ok', t('ov.list'),
    d.error ? t('ov.unreadable') : st.stale ? t('ov.outdated') : t('ov.inEffect'),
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
const STRIP_GOES_TO = ['overview', 'traffic', 'events'];

/** Drawn again every ten seconds or oftener: only if something in it has
 *  changed, and the keyboard stays where it was. */
function drawAgain(el, html) {
  if (el.drawnHtml === html && el.innerHTML) return false;
  keepFocus(el, () => { el.innerHTML = html; });
  el.drawnHtml = html;
  return true;
}

function drawStrip() {
  drawAgain($('strip'), ovAnswers().map((a, i) => `
    <button class="cell lv-${a.level}" data-go="${STRIP_GOES_TO[i]}">
      ${icon(a.level)}
      <span class="cell-label">${esc(a.label)}</span>
      <strong>${esc(a.word)}</strong>
      <span class="cell-sub" title="${esc(a.sub)}">${esc(a.sub)}</span>
    </button>`).join(''));
}

function drawProblems() {
  const list = ovProblems();
  $('ovProblems').innerHTML = !OV ? stateHtml(OV_ERROR ? 'error' : 'loading', OV_ERROR || t('ov.loading'))
    : ovLost() ? `<div class="problem-row lv-unknown">${icon('unknown')}<div><strong>${t('ov.unreachable')}</strong></div></div>`
    : list.length ? list.map((f) => problemRow(f, ovSince(f.id))).join('')
    : nothingWrong();
}

/* The worst few, so that the ping lanes below fit on a laptop's screen; the
 * rest one click away. */
const OV_FAIL_FEW = 5;
let OV_FAIL_ALL = false;

function drawFailing() {
  if (!OV) return;
  $('ovWindow').textContent = t('ov.failingSub', { m: OV.window_minutes });
  const all = ovFailing(), rows = OV_FAIL_ALL ? all : all.slice(0, OV_FAIL_FEW);
  const more = all.length > OV_FAIL_FEW ? `<tr class="more"><td colspan="4"><button class="link" data-more>${
    OV_FAIL_ALL ? t('ov.failFewer', { n: OV_FAIL_FEW }) : t('ov.failAll', { n: all.length })}</button></td></tr>` : '';
  const body = $('ovFailing');
  const html = rows.length ? rows.map((r, i) => `<tr>
      <td class="name ${r.sni === '(none)' ? 'phrase' : ''}"><button class="link ${r.sni === '(none)' ? '' : 'mono'}"
        data-row="${i}" title="${esc(r.sni === '(none)' ? t('ov.noNameHelp') : t('ov.seeInFeed'))}">${esc(ovName(r.sni))}</button></td>
      <td class="phrase">${esc(t('ov.failedOf', { p: r.problems, c: r.of }))}</td>
      <td class="meter-cell"><meter min="0" max="1" value="${r.share}"></meter></td>
      <td class="num">${pct(r.share)}</td></tr>`).join('') + more
    : emptyRow(4, t('ov.failingNone', { m: OV.window_minutes }));
  /* The buttons of what stands there already ask for the rows of then. */
  keepFocus(body, () => { body.innerHTML = html; });
  body.querySelectorAll('[data-row]').forEach((b) => b.addEventListener('click', () =>
    ovOpenFeed(rows[b.dataset.row].sni, true)));
  body.querySelectorAll('[data-more]').forEach((b) => b.addEventListener('click', () => {
    OV_FAIL_ALL = !OV_FAIL_ALL;
    drawFailing();
  }));
}

/** A part that is fine is one line, its detail on hover; a problem, or a
 *  stop to explain, says it all. */
function ovBrief(c, level) {
  return !['warn', 'bad'].includes(level) && !c.lastStop;
}

function drawComponents() {
  if (!LAST_STATUS) { $('ovComp').innerHTML = stateHtml('loading'); return; }
  const level = (c) => (ovLost() ? 'unknown' : c.level);
  const html = ovComponents(LAST_STATUS).map((c) => ovBrief(c, level(c)) ? `
    <div class="comp brief lv-${level(c)}"${c.note ? ` title="${esc(c.note)}"` : ''}>${icon(level(c))}
      <span class="comp-name">${c.goto ? `<button class="link" data-goto="${c.goto}" title="${t('ov.open')}">${esc(c.name)}</button>`
        : `<bdi>${esc(c.name)}</bdi>`}</span>
      <span class="comp-state"><bdi>${esc(c.state)}</bdi></span></div>` : `
    <div class="comp lv-${level(c)}">${icon(level(c))}
      <span class="comp-name"><bdi>${esc(c.name)}</bdi></span>
      <span class="comp-state"><bdi>${esc(c.state)}</bdi></span>
      <span class="comp-note${c.wrap ? ' wrap' : ''}"><bdi>${esc(c.note)}</bdi>${c.lastStop
        ? ` <button class="link" data-laststop="${esc(c.lastStop)}">${t('ov.whyStopped')}</button>` : ''}${c.goto
        ? ` <button class="link" data-goto="${c.goto}">${t('ov.open')}</button>` : ''}</span></div>`).join('');
  if (!drawAgain($('ovComp'), html)) return;
  $('ovComp').querySelectorAll('[data-goto]').forEach((b) =>
    b.addEventListener('click', () => showTab(b.dataset.goto)));
  $('ovComp').querySelectorAll('[data-laststop]').forEach((b) =>
    b.addEventListener('click', () => showLastStop(b.dataset.laststop)));
}

function drawOvTraffic() {
  document.querySelectorAll('.hour').forEach((b) => {
    b.classList.toggle('active', +b.dataset.h === OV_HOURS);
    b.setAttribute('aria-pressed', String(+b.dataset.h === OV_HOURS));
  });
  if (!HISTORY_ENABLED) {
    $('ovChart').innerHTML = stateHtml('empty', t('traffic.historyOff'));
    $('ovClients').innerHTML = emptyRow(4, t('traffic.historyOff'));
    return;
  }
  /* Nor the data of another range: the one asked for has not come, or failed. */
  if (!OV_TRAFFIC || OV_TRAFFIC.hours !== OV_HOURS) {
    $('ovChart').innerHTML = stateHtml(OV_TRAFFIC_ERROR ? 'error' : 'loading', OV_TRAFFIC_ERROR);
    $('ovClients').innerHTML = emptyRow(4, OV_TRAFFIC_ERROR, OV_TRAFFIC_ERROR ? 'error' : 'loading');
    return;
  }
  drawTraffic($('ovChart'), OV_TRAFFIC, 190);
  const rows = OV_TRAFFIC.top_clients.slice(0, 8);
  const html = rows.length ? rows.map((r) => `<tr data-row-id="${esc(r.client_ip)}">
      <td><button class="link mono" data-ip="${esc(r.client_ip)}" title="${esc(t('ov.debugClient'))}">${esc(r.client_ip)}</button></td>
      <td class="num">${num(r.conns)}</td><td class="num">${num(r.problems)}</td>
      <td class="num">${bytes(r.from_origin + r.to_origin)}</td></tr>`).join('')
    : emptyRow(4, t('traffic.empty'));
  keepFocus($('ovClients'), () => { $('ovClients').innerHTML = html; });
  $('ovClients').querySelectorAll('[data-ip]').forEach((b) =>
    b.addEventListener('click', () => ovDebugClient(b.dataset.ip)));
}

function drawOvFeed() {
  if (TAB !== 'overview') return;
  const rows = feedRows.slice(-10).reverse();
  const html = rows.length ? rows.map((r) => `<tr data-row-id="${r.seq}" class="${r.problem ? 'problem' : ''}">
      ${rowTimeCell(r)}<td>${ipCell(r.client_ip)}</td><td class="name">${sniCell(r)}</td>
      <td>${originCell(r, false)}</td><td class="num">${bytes(r.from_origin)}</td></tr>`).join('')
    : feedNone(5);
  const body = $('ovFeed'), at = document.activeElement;
  const held = at && at.closest && body.contains && body.contains(at);
  /* The row the keyboard is on goes down with the others, and stays the last
     one rather than leave: nobody loses their place to a new connection. */
  const row = held ? at.closest('[data-row-id]') : null;
  const gone = row && rows.length && !rows.some((r) => String(r.seq) === row.dataset.rowId);
  keepFocus(body, () => {
    body.innerHTML = html;
    if (gone) { body.deleteRow(body.rows.length - 1); body.append(row); }
  });
}

function drawAll() {
  drawStrip(); drawProblems(); drawFailing(); drawComponents(); drawOvTraffic(); drawOvFeed();
  $('phoneTab').textContent = TAB ? tabTitle() : '';
}

document.addEventListener('sd:overview', () => { drawStrip(); drawProblems(); drawFailing(); drawComponents(); });
document.addEventListener('sd:status', drawComponents);
document.addEventListener('sd:events', drawProblems);
document.addEventListener('sd:traffic', drawOvTraffic);
document.addEventListener('sd:feed', drawOvFeed);
document.addEventListener('sd:link', drawStrip);
document.addEventListener('sd:redraw', drawAll);
document.addEventListener('sd:tab', () => { menu(false); drawAll(); });
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-go]');
  if (b) showTab(b.dataset.go);
});
/* One range for the ping lanes and the Traffic chart: without the history
   there is no Traffic chart, and the lanes are drawn again all the same. */
document.querySelectorAll('.hour').forEach((b) => b.addEventListener('click', () => {
  OV_HOURS = +b.dataset.h;
  OV_TRAFFIC_ERROR = '';
  /* Not at once: an answer that comes soon changes the chart in place. */
  if (HISTORY_ENABLED) setTimeout(() => { if (OV_TRAFFIC && OV_TRAFFIC.hours !== OV_HOURS) drawOvTraffic(); }, 300);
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
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') menu(false); });

drawAll();
overviewNow();
