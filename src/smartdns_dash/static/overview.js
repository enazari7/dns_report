/* What the first screen knows, independent of how a design lays it out.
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
let OV_TRAFFIC = null;
let OV_HOURS = 6;

async function loadOverview() {
  try {
    OV = await api('/api/overview');
    OV_AT = Date.now() / 1000;
  } catch (e) { /* ovFresh() notices */ }
  announce('overview');
}

async function loadOverviewTraffic() {
  if (!HISTORY_ENABLED) return;
  try {
    OV_TRAFFIC = await api('/api/traffic?hours=' + OV_HOURS);
    announce('traffic');
  } catch (e) { /* the next round tries again */ }
}

function ovFresh() {
  return OV !== null && Date.now() / 1000 - OV_AT < OV_STALE_S;
}
function ovLost() {
  return OV !== null && !ovFresh();
}

const icon = (name) => `<svg class="i" aria-hidden="true"><use href="#i-${name}"/></svg>`;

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
  const blank = (label) => ({ level: 'unknown', label, word: t('ov.loading'), sub: '' });
  if (!OV) return [blank(t('ov.server')), blank(t('ov.proxy')), blank(t('ov.now'))];

  const s = OV.server, p = OV.proxy;
  const server = { level: s.level, label: t('ov.server') };
  if (s.level === 'bad') server.word = t('ov.serverBad');
  else if (s.level === 'warn') server.word = t('ov.serverWarn');
  else server.word = t('ov.serverOk');
  server.sub = s.level === 'ok' ? t('ov.serverOkSub')
    : s.findings.filter((f) => f.severity !== 'info').map((f) => subjectOf(f.id, f.subject)).join(LANG === 'fa' ? '، ' : ', ');

  const proxy = { level: p.level, label: t('ov.proxy') };
  if (p.level === 'bad') proxy.word = t('ov.proxyBad');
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
    sub: list.length === 0 ? t('ov.nothingSub') : msg(list[0].detail),
  };
  const all = [server, proxy, now];
  if (ovLost()) all.forEach((a) => { a.level = 'unknown'; });
  return all;
}

/** One sentence for the whole screen. */
function ovHeadline() {
  const [server, proxy] = ovAnswers();
  if (!OV) return { level: 'unknown', text: t('ov.loading') };
  if (ovLost()) return { level: 'unknown', text: t('ov.unreachable') };
  const rank = { bad: 3, warn: 2, idle: 1, ok: 0 };
  if (rank[proxy.level] < 2 && rank[server.level] < 2) {
    return { level: 'ok', text: proxy.level === 'idle' ? t('ov.allIdle') : t('ov.allGood') };
  }
  const worst = rank[server.level] > rank[proxy.level] ? server : proxy;
  return { level: worst.level, text: worst.label + (LANG === 'fa' ? ' ' : ': ') + worst.word };
}

/** The parts of this server, in the order a request meets them. */
function ovComponents(s) {
  if (!s) return [];
  const rows = [];
  const add = (level, name, state, note) => rows.push({ level, name, state, note: note || '' });
  const dns = s.dnsdist || {};
  add(dns.problem ? 'warn' : 'ok', t('ov.dnsdist'), dns.problem ? t('ov.noAnswer') : t('ov.answering'),
    dns.problem || dns.console);
  (s.services || []).forEach((sv) => add(sv.healthy ? 'ok' : 'bad', sv.unit,
    sv.healthy ? t('ov.running') : t('ov.down'),
    sv.healthy && sv.uptime_s ? t('ov.uptime', { t: span(sv.uptime_s) })
      : sv.healthy ? '' : `${sv.active_state}/${sv.sub_state}`));
  const d = s.domains || {}, st = s.staleness || {};
  add(d.error ? 'bad' : st.stale ? 'warn' : 'ok', t('ov.list'),
    d.error ? t('ov.unreadable') : st.stale ? t('ov.outdated') : t('ov.inEffect'),
    d.error || t('sv.suffixes', { n: d.count || 0 }));
  (s.logs || []).forEach((l) => add(l.error ? 'warn' : 'ok', t('ov.logFile', { n: l.label }),
    l.error ? t('ov.unreadable') : t('ov.reading'), l.error || ''));
  const h = s.history || {};
  add(h.error ? 'warn' : h.enabled ? 'ok' : 'idle', t('ov.history'),
    h.error ? t('ov.unreadable') : h.enabled ? t('ov.collecting') : t('ov.off'), h.error || '');
  const srv = s.server || {};
  add(srv.spoof_ip ? 'ok' : 'warn', t('ov.spoof'), srv.spoof_ip || t('ov.unknown'),
    srv.spoof_ip ? srv.spoof_source : '');
  if (!srv.single_server) add('idle', t('ov.peer'), srv.peer_name || '', '');
  return rows;
}

/** A destination's name as people should read it. */
function ovName(sni) {
  return sni === '(none)' ? t('ov.noName') : sni;
}
function ovRecentFor(match) {
  return feedRows.filter(match).slice(-40).reverse();
}

function ovOpenFeed(sni, problems) {
  $('fClient').value = '';
  $('fSni').value = sni === '(none)' ? '' : sni;
  $('fProblems').checked = !!problems;
  redrawFeed();
  showTab('feed');
}
function ovCheckName(sni) {
  $('lkName').value = sni;
  showTab('lookup');
  doLookup();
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
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) { loadOverview(); loadOverviewTraffic(); }
});
setInterval(() => { if (!document.hidden) loadOverview(); }, OV_REFRESH_MS);
setInterval(() => { if (!document.hidden) loadOverviewTraffic(); }, 60000);
loadOverview();
loadOverviewTraffic();
