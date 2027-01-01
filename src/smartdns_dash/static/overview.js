/* The first screen, and what stands in the menu on every panel: four numbers
 * and three states.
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
/* The time window of all charts of the Overview; this browser remembers it. */
const OV_WINDOWS = { 1: 'win.h1', 6: 'win.h6', 24: 'win.h24', 168: 'win.d7' };
let OV_HOURS = Object.keys(OV_WINDOWS).includes(prefs.get('sd_hours')) ? +prefs.get('sd_hours') : 6;

async function loadOverview() {
  const current = asking('overview');
  const put = (got) => {
    OV = got;
    OV_AT = Date.now() / 1000;
    OV_ERROR = '';
  };
  try {
    const got = await (bothOn() ? bothRead('first', 'first', {}, { tab: '', word: () => bothWord('first'), poll: true,
      soon: (part) => { if (current()) { put(part); announce('overview'); } } }) : api('/api/overview'));
    if (!current()) return;
    put(got);
  } catch (e) {
    if (!current()) return;
    OV_ERROR = e.message;     // and ovFresh() notices that it gets old
  }
  announce('overview');
}

async function loadOverviewTraffic() {
  if (!HISTORY_ENABLED) return;
  const current = asking('overview-traffic');
  const soon = (d) => { if (current()) { OV_TRAFFIC = d; OV_TRAFFIC_ERROR = ''; announce('traffic'); } };
  try {
    const d = await askTraffic(OV_HOURS, '', { slot: 'ov-traffic', tab: 'overview', word: () => t('ov.trafficTitle'), poll: true, soon });
    if (!current()) return;
    OV_TRAFFIC = d;
    OV_TRAFFIC_ERROR = '';
  } catch (e) {
    if (!current()) return;
    OV_TRAFFIC_ERROR = e.message;   // the next round tries again
  }
  announce('traffic');
}

/* ---- the other server beside this one, with "Both" ----
 * Ping, the network's speed and the parts are not added up: each server has
 * its own. This one's come as ever; the other's once a minute. */
const SIDE = { ping: null, net: null, status: null };     // { server, ahead, at, hours, data }
const SIDE_WORD = { ping: () => t('pg.title'), net: () => t('net.title'), status: () => t('ov.components') };
const SIDE_DRAW = { ping: () => drawPing(), net: () => drawNet(), status: () => drawComponents() };
/** What it says of the time that is chosen now, or null. */
const sideOf = (what) => (bothOn() && SIDE[what] && (what === 'status' || SIDE[what].hours === OV_HOURS) ? SIDE[what] : null);
/** Its times, by the clock of this server. */
function sideShift(what, data, ahead) {
  if (!ahead) return data;
  const at = (ts) => (ts ? ts - ahead : ts), rows = (list) => (list || []).map((r) => ({ ...r, ts: at(r.ts) }));
  if (what === 'status') {
    const known = (sv) => ({ ...sv, known_at: at(sv.known_at), last_start: at(sv.last_start) });
    return { ...data, services: (data.services || []).map(known), names: data.names && { ...data.names, ok: at(data.names.ok) } };
  }
  const out = { ...data, ts: at(data.ts), down: (data.down || []).map((d) => d.map(at)) };
  if (what === 'ping') return { ...out, targets: (data.targets || []).map((x) => ({ ...x, series: rows(x.series) })) };
  return { ...out, series: rows(data.series), now: data.now && { ...data.now, ts: at(data.now.ts) },
    peaks: Object.fromEntries(Object.entries(data.peaks || {}).map(([k, p]) => [k, p && { ...p, ts: at(p.ts) }])) };
}
async function loadSide(what) {
  if (!bothOn()) { SIDE[what] = null; return; }
  const current = asking(`side ${what}`), hours = what === 'status' ? 0 : OV_HOURS;
  let got = null;
  try { got = await bothRead(`ov-${what}`, 'side', { what, hours }, { tab: 'overview', word: SIDE_WORD[what], poll: true }); } catch (e) { /* this server's stay */ }
  if (!current()) return;
  const it = got && (got.by || []).find((x) => !x.here);
  SIDE[what] = it ? { server: it.server, ahead: it.ahead, at: Date.now(), hours, data: sideShift(what, it.data, Math.round(it.ahead || 0)) } : null;
  SIDE_DRAW[what]();
  if (what === 'net') drawOvTraffic();        // beside it, and as high
}
const loadSides = () => ['status', 'ping', 'net'].forEach(loadSide);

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
    of: isNoName(r.sni) ? Math.max(r.conns, OV.proxy.conns) : r.conns,
  })).map((r) => Object.assign(r, { share: r.problems / r.of }));
}

/** When a finding began, if alerting recorded it: here, this server's. */
function ovSince({ id, server, by }) {
  if (server && !(by || [{ server }]).some((x) => x.server === hereName())) return '';
  const ev = ownEvents(EVENTS && EVENTS.open).find((e) => e.fingerprint === id);
  return ev ? t('events.since', { d: dur(ev.started_at) }) : '';
}

/** Something is there, and nothing of it is failing. */
const ovWarnsOnly = (list) => list.length > 0 && !list.some((f) => f.severity === 'critical');

/** The three answers: {level, icon, label, word, sub}. */
/* Problems, but none of this server: health.py, NOT_OURS. */
const OV_NOT_OURS = new Set(['usage:unusual', 'health:games', 'games:red', 'health:ping', 'health:telegram', 'neighbour:down', 'neighbour:way']);
function ovAnswers() {
  const blank = (label) => (OV_ERROR ? { level: 'unknown', label, word: t('ov.unknown'), sub: OV_ERROR }
    : { level: 'unknown', label, word: t('ov.loading'), sub: '' });
  if (!OV) return [blank(t('ov.server')), blank(t('ov.proxy')), blank(t('ov.now'))];

  const s = OV.server, p = OV.proxy;
  const server = { level: s.level, label: t('ov.server') };
  if (s.level === 'bad') server.word = t('ov.serverBad');
  else if (s.level === 'warn') server.word = t('ov.serverWarn');
  else server.word = t('ov.serverOk');
  if (s.level === 'ok') server.full = t('ov.serverOkFull');
  server.sub = s.level === 'ok' ? t('ov.serverOkSub')
    : s.findings.filter((f) => f.severity !== 'info' && !OV_NOT_OURS.has(f.id)).map((f) => subjectOf(f.id, f.subject)).join(LIST_COMMA());

  const proxy = { level: p.level, label: t('ov.proxy') };
  if (p.level === 'bad') proxy.word = t('ov.proxyBad');
  /* All there is against it is that nobody could look. */
  else if (p.level === 'warn' && p.findings.every((f) => f.severity === 'info' || f.id.endsWith(':unknown'))) proxy.word = t('ov.proxyUnsure');
  else if (p.level === 'warn') proxy.word = t('ov.proxyWarn');
  else if (p.level === 'idle') proxy.word = t('ov.proxyIdle');
  else proxy.word = t('ov.proxyOk');
  const rate = { p: p.problems, c: p.conns, m: OV.window_minutes, s: p.conns ? pct(p.problems / p.conns) : '' };
  proxy.sub = t(p.conns ? 'ov.rateSub' : 'ov.idleSub', rate);
  proxy.full = t(p.conns ? 'ov.rateFull' : 'ov.idleFull', rate);

  const list = ovProblems(), warns = ovWarnsOnly(list);
  const now = {
    label: t(warns ? 'ov.look' : 'ov.now'),
    level: list.length === 0 ? 'ok' : list.some((f) => f.severity === 'critical') ? 'bad' : 'warn',
    word: list.length === 0 ? t('ov.nothing')
      : list.length === 1 ? t('ov.problem1') : t('ov.problemsN', { n: list.length }),
    sub: list.length === 0 ? t('ov.nothingSub') : headline(list[0]),
    full: list.length === 0 ? t('ov.nothingFull') : '',
  };
  const all = [server, proxy, now];
  /* The worse of the two, and whose it is. */
  [[server, s], [proxy, p]].forEach(([a, of]) => {
    if (!of.by) return;
    a.srv = of.level === 'ok' ? '' : of.by.filter((x) => x.level === of.level).map((x) => ltr(x.server)).join(LIST_COMMA());
    a.full = [bothWord('worse'), a.full || a.sub].join(' ');
  });
  if (list.length && list[0].server) now.srv = (list[0].by || []).length > 1 ? bothWord('two') : ltr(list[0].server);
  if (ovLost()) {
    all.forEach((a) => {
      a.level = 'unknown';
      a.sub = t('ov.lastKnown', { w: a.word });
      a.full = '';
      a.word = t('ov.unknown');
    });
  }
  return all;
}

/* ================= the four numbers ================= */
/** Against an hour ago, in per cent, or nothing. No colour: more is neither
 *  good nor bad. */
function ovChange(x) {
  const was = x.n - (x.change || 0), by = was > 0 ? Math.round(100 * x.change / was) : 0;
  if (!by) return '';
  return `<i class="num-change" title="${esc(t('nm.change', { n: was }))}">${by > 0 ? '▲' : '▼'} ${pct(Math.min(999, Math.abs(by)) / 100)}</i>`;
}

/** The numbers: [place it leads to, label, value, change, small line, what is counted]. */
function ovNumbers() {
  const now = OV && !ovLost() ? OV.now : null;
  const u = now && now.users, c = now && now.conns, d = now && now.dns, n = now && now.net;
  const users = u ? u.what === 'users' : whoFirst();
  /* Of both: how the number comes about, and what each has. */
  const both = (x, how, say) => (x && x.by ? ` ${bothWord(how)} ${bySaid(x, say)}` : '');
  const speeds = n && n.by && n.by.some((x) => x.n !== null && x.n !== undefined) ? n.by.map((x) => (x.n == null ? '—' : mbits(x.n))) : null;
  const wait = OV || OV_ERROR ? '—' : '…';
  return [
    ['traffic', t(users ? 'nm.users' : 'nm.addresses'), u ? num(u.n) : wait, u && ovChange(u),
      u && u.of ? t(users ? 'nm.ofUsers' : 'nm.ofAddresses', { n: u.of }) : '',
      [t(users ? 'nm.usersHelp' : 'nm.addressesHelp'), u && !u.dns ? t('nm.noDns') : '', u && u.of ? t('nm.ofHelp') : ''].filter(Boolean).join(' ') + both(u, 'users', (x) => num(x.n)), u],
    ['feed', t('nm.conns'), c ? compact(c.n) : wait, c && ovChange(c),
      c && c.n ? t('nm.failed', { p: pct(c.failed / c.n) }) : '', t('nm.connsHelp') + both(c, 'sum', (x) => num(x.n)), c],
    ['health', t('nm.dns'), d ? (d.about ? '≈ ' : '') + compact(d.n) : wait, d && ovChange(d),
      d && d.missing ? bothWord('onlyA', { a: ltr(d.by.filter((x) => x.n !== null).map((x) => x.server).join(' + ')) })
        : d && d.cached != null ? t('nm.cached', { p: pct(d.cached) }) : '',
      [!now || !d ? t('nm.dnsNone') : d.of === 'unbound' ? t('nm.dnsUnbound') : t('nm.dnsAnswers'), d && d.cached != null ? t('nm.cachedHelp') : ''].filter(Boolean).join(' ')
        + both(d, 'aboutSum', (x) => (x.n == null ? '—' : num(x.n))), d],
    speeds ? ['health', t('nm.net2'), n.by.map((x, i) => `<span class="num-of"><span><bdi>${esc(x.server)}</bdi></span> <em>${speeds[i]}</em></span>`).join(''), null,
      null, bothWord('netOf') + both(n, 'apart', (x) => (x.n == null ? '—' : mbits(x.n)))]
      : ['health', t('nm.net'), n && n.n != null ? `${mbits(n.n)} <span class="num-unit">${esc(t('nm.unit'))}</span>` : wait, '',
      n && n.peak ? t('nm.peak', { v: mbits(n.peak) }) : '', t('nm.netHelp')],
  ];
}

function drawNumbers() {
  /* The change is there whole or, where there is no room for it, not at all:
     then the title says it. */
  patch($('nums'), ovNumbers().map(([to, label, value, change, small, help, x]) => `
    <button class="num-card" data-go="${to}" title="${esc(help + (change ? `\n${t('nm.change', { n: x.n - x.change })}` : ''))}">
      <span class="num-label">${esc(label)}</span>
      ${small === null ? value : `<b><span>${value}</span>${change || ''}</b>
      <small>${esc(small) || '&nbsp;'}</small>`}
    </button>`).join(''));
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
function ovComponents(s, n = OV && OV.names) {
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
  rows.push(ovLogs(s.logs || [], SEES_LOGS && s.activity));
  if (n) {
    add(n.old ? 'warn' : n.ok ? 'ok' : 'idle', t('ov.names'),
      n.ok ? t('hc.ago', { a: span(Date.now() / 1000 - n.ok) }) : t('ov.act.waiting'), t(n.old ? 'ov.namesOld' : 'ov.namesNote'));
    if (!READONLY) rows[rows.length - 1].goto = 'systems';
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

/** The proxy's logs, which this page is made of, and the activity log: one
 *  line, that says the worst of them. */
function ovLogs(logs, a) {
  const broken = logs.filter((l) => l.error);
  const row = { level: 'ok', name: t(a ? 'ov.logsAll' : 'ov.logs'), state: t('ov.reading'), note: logs.map((l) => l.label).join(LIST_COMMA()) };
  if (a) {
    row.goto = 'logs';
    /* How long it lasts is not known before the first full day. */
    if (a.enabled) row.note += ' · ' + (a.keeps_days ? t('ov.actNote', { b: bytes(a.bytes || 0), d: num(a.keeps_days) }) : bytes(a.bytes || 0));
    if (a.recording) row.state = t('ov.act.recording');
    else if (a.enabled) Object.assign(row, { level: 'idle', state: t('ov.act.stopped') });
    else row.note += ' · ' + t('ov.actIsOff');
    if (a.problem === 'bad' || a.problem === 'warn') row.level = a.problem;
  }
  if (broken.length && row.level !== 'bad') {
    Object.assign(row, { level: 'warn', state: t('ov.unreadable'), note: broken.map((l) => `${l.label}: ${l.error}`).join(' · ') });
  }
  return row;
}

/** A destination's name as people should read it. */
function ovName(sni) {
  return isNoName(sni) ? t('ov.noName') : sni;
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
/* The numbers and the states are on every panel: every 10 s while the page is
   in view. The Traffic chart only while the Overview is open. */
const overviewNow = poll(OV_REFRESH_MS, null, loadOverview);
const overviewTrafficNow = poll(60000, ['overview'], loadOverviewTraffic);
let OV_TRAFFIC_AT = 0;
document.addEventListener('sd:traffic', () => { OV_TRAFFIC_AT = Date.now(); });
/* Back on the Overview after a while: read it again once. */
document.addEventListener('sd:tab', (e) => {
  if (e.detail === 'overview' && Date.now() - OV_TRAFFIC_AT >= 60000) overviewTrafficNow();
});

/* ================= drawing ================= */
const OV_CHART_H = 222;     // with its legend, what style.css keeps free for it
const NET_TABLE_H = 84;
/* As high as the Traffic chart beside it. */
const NET_PLOT_H = OV_CHART_H - NET_TABLE_H + 22;
/* With two of them the Traffic chart has their height. */
const NET_BOTH_H = 96, OV_BOTH_H = 352;
const STRIP_GOES_TO = ['overview', 'traffic', 'events'];

function drawStrip() {
  patch($('strip'), ovAnswers().map((a, i) => `
    <button class="cell lv-${a.level}"${a.srv ? ` data-srv="${esc(a.srv)}"` : ''} data-go="${STRIP_GOES_TO[i]}">
      <span class="badge">${icon(a.level)}</span>
      <span class="cell-label">${esc(a.label)}</span>
      <strong>${esc(a.word)}</strong>
      <span class="cell-sub" title="${esc((a.srv ? `${a.srv}: ` : '') + (a.full || a.sub))}">${a.srv ? `<b><bdi>${esc(a.srv)}</bdi></b>: ` : ''}${esc(a.sub)}</span>
    </button>`).join(''));
}

function drawProblems() {
  const list = ovProblems(), title = OV && ovWarnsOnly(list) ? 'ov.look' : 'ov.now';
  $('ovNowTitle').dataset.i18n = title;       // for a change of the language
  $('ovNowTitle').textContent = t(title);
  patch($('ovProblems'), !OV ? stateHtml(OV_ERROR ? 'error' : 'loading', OV_ERROR || t('ov.loading'), 2)
    : ovLost() ? `<div class="problem-row lv-unknown">${icon('unknown')}<div><strong>${t('ov.unreachable')}</strong></div></div>`
    : list.length ? list.map((f) => problemRow(f, ovSince(f), f.id === 'usage:unusual' ? `<button class="link" data-ov-unusual>${t('ov.open')}</button>` : '')).join('')
    : nothingWrong());
}

$('ovProblems').addEventListener('click', (e) => { if (e.target.closest('[data-ov-unusual]')) showTab('unusual'); });

/* The worst few, so that the games below fit on a laptop's screen; the rest
 * one click away. */
const OV_FAIL_FEW = 5;
let OV_FAIL_ALL = false;
let OV_HIDDEN = false;      // those that an admin has hidden are shown
let OV_HIDE_NO = '';        // why the last one could not be hidden, or shown

/** "Known, hide", and back. Only the lists and the rate of this dashboard. */
async function ovHide(name, hide) {
  try {
    await post(`/api/destinations/${hide ? 'hide' : 'show'}`, { name });
    OV_HIDE_NO = '';
  } catch (e) { OV_HIDE_NO = e.message; }
  await loadOverview();
}

/** Under the list: how many are hidden, and on a click which, by whom and
 *  since when. One that works again says so. */
function drawHidden() {
  const list = (OV && OV.hidden) || [], el = $('ovHidden');
  if (!list.length) OV_HIDDEN = false;
  const again = list.filter((h) => h.works).length;
  patch(el, (OV_HIDE_NO ? `<div class="alert error" role="alert">${esc(OV_HIDE_NO)}</div>` : '') + (list.length ? `
    <p class="meta ov-hidden">${esc(list.length === 1 ? t('ov.hidden1') : t('ov.hiddenN', { n: list.length }))}${
      again ? ` · ${esc(t('ov.hiddenWorks', { n: again }))}` : ''} · <button class="link" data-hidden aria-expanded="${OV_HIDDEN}">${t(OV_HIDDEN ? 'ov.hiddenClose' : 'ov.hiddenShow')}</button></p>
    ${OV_HIDDEN ? `<ul class="ov-hidden-list">${list.map((h) => `<li data-row-id="h ${esc(h.sni)}"><span class="mono" dir="ltr">${esc(h.sni)}</span>
      ${h.works ? `<span class="tag ok">${esc(t('ov.worksAgain'))}</span>` : ''}
      <span class="meta">${esc(h.conns ? t('ov.failedOf', { p: h.problems, c: h.conns }) : t('ov.noConns'))} · ${
        h.by ? `${esc(t('ov.hiddenBy'))} <bdi>${esc(h.by)}</bdi>${LIST_COMMA()}` : ''}${dateTime(h.at)}</span>
      ${READONLY ? '' : `<button class="link" data-unhide="${esc(h.sni)}">${t('ov.unhide')}</button>`}</li>`).join('')}</ul>` : ''}` : ''));
}
$('ovHidden').addEventListener('click', (e) => {
  const back = e.target.closest('[data-unhide]');
  if (back) { back.disabled = true; ovHide(back.dataset.unhide, false); }
  if (e.target.closest('[data-hidden]')) { OV_HIDDEN = !OV_HIDDEN; drawHidden(); }
});

function drawFailing() {
  if (!OV) { if (!OV_ERROR) patch($('ovFailing'), emptyRow(4, '', 'loading', 5)); return; }
  $('ovWindow').textContent = t('ov.failingSub', { m: OV.window_minutes, n: OV.failing_least });
  const all = ovFailing(), rows = OV_FAIL_ALL ? all : all.slice(0, OV_FAIL_FEW);
  const more = all.length > OV_FAIL_FEW ? `<tr class="more" data-row-id=" more"><td colspan="4"><button class="link" data-more>${
    OV_FAIL_ALL ? t('ov.failFewer', { n: OV_FAIL_FEW }) : t('ov.failAll', { n: all.length })}</button></td></tr>` : '';
  const body = $('ovFailing');
  const html = rows.length ? rows.map((r, i) => `<tr data-row-id="${esc(r.sni)}">
      <td class="name ${isNoName(r.sni) ? 'phrase' : ''}"><button class="link ${isNoName(r.sni) ? '' : 'mono'}"
        data-row="${i}" title="${esc(isNoName(r.sni) ? t('ov.noNameHelp') : `${r.sni}\n${t('ov.seeInFeed')}`)}">${esc(ovName(r.sni))}</button>
        <small class="meta">${esc(t('ov.failedOf', { p: r.problems, c: r.of }))}${r.clients < OV.failing_clients ? ` · ${esc(t('ov.clientsUnknown'))}` : r.clients ? ` · ${esc(r.clients === 1 ? t('ov.client1') : t('ov.clientsN', { n: r.clients }))}` : ''}${
        r.by ? `<span class="ov-by">${r.by.map((x) => `<span>${srvTag(x)} ${num(x.problems)}</span>`).join(' ')}</span>` : ''}</small></td>
      <td class="num">${pct(r.share)}<meter min="0" max="1" value="${r.share}" aria-hidden="true"></meter></td>
      <td class="acts">${READONLY || isNoName(r.sni) ? '' : `<button class="link quiet" data-hide="${esc(r.sni)}" title="${esc(t('ov.hideHelp'))}">${t('ov.hide')}</button>`}</td></tr>`).join('') + more
    : emptyRow(4, OV.failing_alone ? t('ov.failingAlone', { m: OV.window_minutes, n: OV.failing_clients }) : OV.proxy.problems ? t('ov.failingFew', { m: OV.window_minutes, n: OV.failing_least }) : t('ov.failingNone', { m: OV.window_minutes }));
  /* The buttons of what stands there already ask for the rows of then. */
  patch(body, html);
  $('ovAlone').textContent = !OV.failing_alone ? '' : t(OV.failing_clients === 2 ? 'ov.alone' : 'ov.aloneFew', { n: OV.failing_alone, c: OV.failing_clients });
  body.querySelectorAll('[data-row]').forEach((b) => { b.onclick = () => ovOpenFeed(rows[b.dataset.row].sni, true); });
  body.querySelectorAll('[data-hide]').forEach((b) => { b.onclick = () => { b.disabled = true; ovHide(b.dataset.hide, true); }; });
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
  $('ovPair').innerHTML = pairLine((place, words) => (READONLY ? esc(words) : `<a class="link" href="#${place}">${esc(words)}</a>`));
  if (!LAST_STATUS) { patch($('ovComp'), stateHtml('loading', '', 8)); return; }
  const there = sideOf('status');
  const html = !there ? compRows(ovComponents(LAST_STATUS))
    : `<h3 class="srv-h">${srvTag({ server: hereName() })}</h3>${compRows(ovComponents(LAST_STATUS))}
      <h3 class="srv-h">${srvTag(there)}</h3>${compRows(ovComponents(there.data, there.data.names || null), there.server)}`;
  if (!patch($('ovComp'), html)) return;
  $('ovComp').querySelectorAll('[data-goto]').forEach((b) => { b.onclick = () => showTab(b.dataset.goto); });
  $('ovComp').querySelectorAll('[data-laststop]').forEach((b) => { b.onclick = () => showLastStop(b.dataset.laststop); });
}
/** `srv`: they are the other server's, whose pages this one does not have. */
function compRows(rows, srv = '') {
  const level = (c) => (ovLost() ? 'unknown' : c.level);
  return rows.map((c) => (srv ? { ...c, goto: '', lastStop: '' } : c)).map((c) => ovBrief(c, level(c)) ? `
    <div class="comp brief lv-${level(c)}" data-row-id="${esc(srv + c.name)}"${c.note ? ` title="${esc(c.note)}"` : ''}>${icon(level(c))}
      <span class="comp-name">${c.goto ? `<button class="link" data-goto="${c.goto}" title="${t('ov.open')}">${esc(c.name)}</button>`
        : `<bdi>${esc(c.name)}</bdi>`}</span>
      <span class="comp-state"><bdi>${esc(c.state)}</bdi></span></div>` : `
    <div class="comp lv-${level(c)}" data-row-id="${esc(srv + c.name)}">${icon(level(c))}
      <span class="comp-name"><bdi>${esc(c.name)}</bdi></span>
      <span class="comp-state"><bdi>${esc(c.state)}</bdi></span>
      <span class="comp-note${c.wrap ? ' wrap' : ''}"><bdi>${esc(c.note)}</bdi>${c.lastStop
        ? ` <button class="link" data-laststop="${esc(c.lastStop)}">${t('ov.whyStopped')}</button>` : ''}${c.goto
        ? ` <button class="link" data-goto="${c.goto}">${t('ov.open')}</button>` : ''}</span></div>`).join('');
}
document.addEventListener('sd:pair', drawComponents);

/* ================= the network's speed ================= */
/* What Health > Network speed shows, beside the Traffic chart and over its
 * hours: the samples that are taken once a minute anyway. */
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

function netTable(NET, at) {
  const now = NET.now, age = now ? NET.ts - now.ts + (Date.now() - at) / 1000 : 0, old = age > NET_OLD_S;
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
  const el = $('ovNet'), there = sideOf('net');
  if (!there) { drawNetOne(el, NET, NET_AT); return; }
  /* One below the other: two moments are no sum. */
  patch(el, [{ server: hereName() }, there].map((x) => `<h3 class="srv-h">${srvTag(x)}</h3><div class="nt-one" data-row-id="net ${esc(x.server)}" data-keep></div>`).join(''));
  const [a, b] = el.querySelectorAll('.nt-one');
  drawNetOne(a, NET, NET_AT, NET_BOTH_H);
  drawNetOne(b, there.data, there.at, NET_BOTH_H);
}
function drawNetOne(el, NET, at, plot = NET_PLOT_H) {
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
  patch(el, netTable(NET, at));
  /* The averages end with the last five minutes that are saved: up to now. */
  const last = NET.series[NET.series.length - 1];
  const series = NET.now && NET.now.ts > last.ts ? [...NET.series, NET.now] : NET.series;
  drawLines(el.querySelector('.nt-plot'), { ...NET, series }, { title: `${t('net.title')}, ${t('net.unit')}`,
    lines: NET_LINES(), show: rate, ticks: niceRates, tick: mbits, least: 0.1 * MBIT,
    height: plot, left: 40, right: 6, unit: t('net.unit'), linked: true });
}

const netNow = poll(60000, ['overview'], loadNet);
document.addEventListener('sd:tab', (e) => {
  if (e.detail !== 'overview') return;
  if (Date.now() - NET_AT >= 60000) netNow(); else drawNet();
});

/** The chosen window, in the control and in the title of each chart. */
function showHours() {
  document.querySelectorAll('.win-now').forEach((el) => { el.textContent = t(OV_WINDOWS[OV_HOURS]); });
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
  drawTraffic($('ovChart'), OV_TRAFFIC, sideOf('net') ? OV_BOTH_H : OV_CHART_H);
  const users = OV_TRAFFIC.top_users, keys = ['conns', 'problems', 'from_origin', 'to_origin'];
  const rows = (OV_TRAFFIC.top_clients || []).slice(0, 8);
  /* Under the size: how it compares with the largest. */
  const most = Math.max(1, ...(users || []).concat(rows).map(trafficOf));
  const size = (r, sub) => `<td class="num">${bytes(trafficOf(r))}${sub || r.rows ? '' : `<meter min="0" max="1" value="${(trafficOf(r) / most).toFixed(3)}" aria-hidden="true"></meter>`}</td>`;
  const html = users && (users.length || OV_TRAFFIC.unsure) ? userRows('ov', users.slice(0, 8), {
    unsure: OV_TRAFFIC.unsure, rest: restOf(users, 8, OV_TRAFFIC.rest, keys), size: trafficOf,
    cells: (r, sub) => `<td class="num">${num(r.conns)}</td><td class="num">${num(r.problems)}</td>${size(r, sub)}` })
    : rows.length ? rows.map((r) => `<tr data-row-id="${esc(r.client_ip)}">
      <td${r.by ? ' class="who-td"' : ''}>${r.by ? '<div>' : ''}<button class="link mono" data-ip="${esc(r.client_ip)}" title="${esc(t('ov.debugClient'))}">${esc(r.client_ip)}</button>${who(r.client_ip, -3600 * OV_TRAFFIC.hours, NOW)}${r.by ? `${srvFold(r, `ov ${r.client_ip}`, true)}</div>` : ''}</td>
      <td class="num">${num(r.conns)}</td><td class="num">${num(r.problems)}</td>${size(r)}</tr>${srvRows(r, `ov ${r.client_ip}`, (x) =>
        `<td class="num">${num(x.conns)}</td><td class="num">${num(x.problems)}</td>${size(x, true)}`)}`).join('')
    : emptyRow(4, t('traffic.empty'));
  patch($('ovClients'), html);
  $('ovClients').querySelectorAll('[data-ip]').forEach((b) => { b.onclick = () => ovDebugClient(b.dataset.ip); });
}

const ovFeedRow = (r) => `<tr data-row-id="${rowKey(r)}" class="${r.problem ? 'problem' : ''}">
      ${rowTimeCell(r)}${srvCell(r)}<td>${ipCell(r.client_ip, beganAt(r))}</td><td class="name">${inGroup(sniCell(r), r.group)}</td>
      <td>${originCell(r, false)}</td><td class="num">${bytes(r.from_origin)}</td></tr>`;

function drawOvFeed() {
  if (TAB !== 'overview') return;
  /* Of both, the ten newest are those of the moment the other one was asked:
     of the seconds since then it would be this server's alone. */
  const all = feedAll(), rows = (bothOn() && THERE_AT ? all.filter((r) => r.ts <= THERE_AT) : all).slice(-10).reverse();
  const html = rows.length ? rows.map(ovFeedRow).join('') : feedNone(5, 10);
  const body = $('ovFeed'), at = document.activeElement;
  const held = at && at.closest && body.contains && body.contains(at);
  /* The row the keyboard is on goes down with the others, and stays the last
     one rather than leave: nobody loses their place to a new connection. */
  const row = held ? at.closest('[data-row-id]') : null;
  const gone = row && rows.length && !rows.some((r) => rowKey(r) === row.dataset.rowId);
  if (!gone) { patch(body, html); return; }
  patch(body, rows.slice(0, -1).map(ovFeedRow).join('') + row.outerHTML);
}

function drawAll() {
  drawNumbers(); drawStrip(); drawProblems(); drawFailing(); drawHidden(); drawComponents(); drawNet(); drawOvTraffic(); drawOvFeed();
  $('phoneTab').textContent = TAB ? tabTitle() : '';
}

document.addEventListener('sd:overview', () => { drawNumbers(); drawStrip(); drawProblems(); drawFailing(); drawHidden(); drawComponents(); });
document.addEventListener('sd:status', drawComponents);
document.addEventListener('sd:events', drawProblems);
document.addEventListener('sd:traffic', drawOvTraffic);
document.addEventListener('sd:first', () => { if (OV_TRAFFIC || TAB === 'overview') loadOverviewTraffic(); });
document.addEventListener('sd:feed', drawOvFeed);
document.addEventListener('sd:link', () => { drawNumbers(); drawStrip(); });
document.addEventListener('sd:redraw', drawAll);
document.addEventListener('sd:tab', () => { menu(false); drawAll(); });
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-go]');
  if (b) showTab(b.dataset.go);
});
/* One range for the ping lanes, the network's speed and the Traffic chart, set
   beside the search box. Without the history there is no Traffic chart, and
   the lanes are drawn again all the same. */
document.querySelectorAll('.hour').forEach((b) => b.addEventListener('click', () => {
  OV_HOURS = +b.dataset.h;
  prefs.set('sd_hours', String(OV_HOURS));
  OV_TRAFFIC_ERROR = '';
  /* Not at once: an answer that comes soon changes the chart in place. */
  if (HISTORY_ENABLED) setTimeout(() => { if (OV_TRAFFIC && OV_TRAFFIC.hours !== OV_HOURS) drawOvTraffic(); }, 300);
  showHours();
  loadNet();
  ['ping', 'net'].forEach(loadSide);
  if (HISTORY_ENABLED) loadOverviewTraffic(); else announce('traffic');
}));

const sidesNow = poll(60000, ['overview'], loadSides);
document.addEventListener('sd:tab', (e) => { if (e.detail === 'overview' && bothOn()) sidesNow(); });
document.addEventListener('sd:both', (e) => {
  if (e.detail === 'choice') {
    /* Not one number of the other choice under this one. */
    OV = OV_TRAFFIC = null;
    asking('overview-traffic');
    Object.keys(SIDE).forEach((k) => { SIDE[k] = null; });
    drawAll();
    drawPing();
  }
  loadOverview();
  if (TAB !== 'overview') return;
  loadOverviewTraffic();
  loadSides();
});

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
