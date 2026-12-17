/* The Settings panel: who may open the dashboard, who this server is, the
 * other server, and updating to a newer release.
 *
 * Every rule here is the server's. The page only shows what it answers, and
 * which address or version has to be typed.
 */
'use strict';

let SET = null;             // GET /api/settings
let ALLOW_DRAFT = null;     // the edited access list, until it is applied
let ACCESS_PLAN = null;     // { body, plan }: previewed, not applied yet
let ACCESS_NOTE = null;     // what came of the last one: () => html
let TRIAL_ENDS = 0;         // when an unconfirmed change goes back, in ms
let MOVED = false;          // ...and it can only be confirmed at a new address
let IDENTITY_OPEN = false;  // the preview of the detected values
let PEER_DIRTY = false;     // somebody is typing there
let UPD = null;             // GET /api/update
let UPD_WATCHING = false;

function alertBox(kind, html) { return `<div class="alert ${kind}">${html}</div>`; }
function post(path, body) { return api(path, { method: 'POST', body: body || {} }); }

async function loadSettings() {
  const current = asking('settings');
  const got = await api('/api/settings').catch(() => null);
  if (!got || !current()) return;
  SET = got;
  MOVED = false;
  TRIAL_ENDS = got.access.trial ? Date.now() + got.access.trial.seconds_left * 1000 : 0;
  drawSettings();
}

function drawSettings() {
  if (!SET) return;
  drawTrial(); drawAccess(); drawIdentity(); drawPeerForm(); drawRole(); drawUpdate();
  applyRole();
}

/* ================= keep these settings? ================= */
/* On every panel, because it runs out. */
function drawTrial() {
  const box = $('trialBanner'), trial = SET.access.trial;
  box.className = trial ? 'banner note' : 'banner hidden';
  box.innerHTML = !trial ? '' : `<strong>${t('set.keepAsk')}</strong>
    <span>${t('set.keepWhy', { s: '<b id="trialLeft" class="mono"></b>', u: esc(trial.by) })}</span>
    ${MOVED ? '' : `<span class="banner-buttons">
      <button id="trialKeep" ${WRITES} class="primary">${t('set.keep')}</button>
      <button id="trialUndo" ${WRITES}>${t('set.undo')}</button></span>`}`;
  if (!trial) return;
  if (!MOVED) {
    $('trialKeep').addEventListener('click', () => endTrial('keep'));
    $('trialUndo').addEventListener('click', () => endTrial('undo'));
  }
  tickTrial();
}

function tickTrial() {
  if (!TRIAL_ENDS) return;
  const left = Math.ceil((TRIAL_ENDS - Date.now()) / 1000);
  const s = Math.max(0, left);
  $('trialLeft').textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
  if (left < -2) {
    TRIAL_ENDS = 0;
    ACCESS_NOTE = () => alertBox('warn', t('set.wentBack'));
    loadSettings();
  }
}
setInterval(tickTrial, 500);

async function endTrial(how) {
  $('trialKeep').disabled = $('trialUndo').disabled = true;
  try {
    await post(`/api/settings/access/${how}`, { id: SET.access.trial.id });
    ACCESS_NOTE = () => alertBox('ok', how === 'keep' ? t('set.kept') : t('set.undone'));
  } catch (e) {
    ACCESS_NOTE = () => alertBox('error', esc(e.message));
  }
  TRIAL_ENDS = 0;
  ALLOW_DRAFT = null;
  loadSettings();
}

/* ================= who may open it ================= */
function accessList() { return ALLOW_DRAFT || SET.access.allow_ips; }

function drawAccess() {
  const a = SET.access, busy = !!a.trial, list = accessList();
  $('setYou').innerHTML = t('set.you', { ip: `<bdi class="mono">${esc(SET.you)}</bdi>` });
  $('setAllow').innerHTML = list.length ? list.map((ip, i) => `
    <span class="ip"><bdi class="mono">${esc(ip)}</bdi>${ip === '127.0.0.1'
      ? `<span class="meta">${t('set.tunnel')}</span>`
      : `<button class="link" ${WRITES} data-drop="${i}"
          aria-label="${esc(t('set.remove') + ' ' + ip)}">✕</button>`}</span>`).join('')
    : alertBox('info', t('set.everyone'));
  $('setAllow').querySelectorAll('[data-drop]').forEach((b) => b.addEventListener('click', () =>
    changeDraft(list.filter((_, i) => i !== +b.dataset.drop))));
  $('setAllowGo').disabled = busy;
  $('setAllowReset').classList.toggle('hidden', !ALLOW_DRAFT);

  const p = { p: String(a.port) };
  $('setOutside').textContent = !a.outside ? t('set.outsideOff', p)
    : a.behind_proxy ? t('set.outsideProxy', p)
      : a.https ? t('set.outsideOn', p) : t('set.outsideHttp', p);
  $('setOpenRow').classList.toggle('hidden', a.outside || a.behind_proxy);
  $('setCloseRow').classList.toggle('hidden', !a.outside || a.behind_proxy);
  $('setOpen').disabled = $('setClose').disabled = busy || !a.can_restart;
  $('setRouter').innerHTML = a.reminder ? routerHelp(a.reminder) : '';
  drawAccessPlan();
}

function routerHelp(text) {
  return `<details><summary>${t('set.router')}</summary><pre class="diff">${esc(text)}</pre></details>`;
}

function changeDraft(list) {
  ALLOW_DRAFT = list;
  ACCESS_PLAN = ACCESS_NOTE = null;
  drawSettings();
}

function addAddress() {
  const more = $('setAllowAdd').value.split(/[\s,]+/).filter(Boolean);
  if (!more.length) return;
  $('setAllowAdd').value = '';
  changeDraft([...new Set([...accessList(), ...more])]);
}
$('setAllowPlus').addEventListener('click', addAddress);
$('setAllowAdd').addEventListener('keydown', (e) => { if (e.key === 'Enter') addAddress(); });
$('setAllowReset').addEventListener('click', () => changeDraft(null));
$('setAllowGo').addEventListener('click', () => {
  addAddress();
  previewAccess({ what: 'allow', allow_ips: accessList() });
});
$('setOpen').addEventListener('click', () =>
  previewAccess({ what: 'open', port: Number($('setPort').value) }));
$('setClose').addEventListener('click', () => previewAccess({ what: 'close' }));

async function previewAccess(body) {
  const current = asking('access');
  ACCESS_PLAN = ACCESS_NOTE = null;
  try {
    const plan = await post('/api/settings/access/preview', body);
    if (!current()) return;
    ACCESS_PLAN = { body, plan };
  } catch (e) {
    if (!current()) return;
    ACCESS_NOTE = () => alertBox('error', esc(e.message));
  }
  drawAccessPlan();
}

function drawAccessPlan() {
  const box = $('setAccessPlan');
  if (!ACCESS_PLAN) {
    box.innerHTML = ACCESS_NOTE ? ACCESS_NOTE() : '';
    return;
  }
  const { plan } = ACCESS_PLAN;
  const typed = $('setConfirm') ? $('setConfirm').value : '';
  const parts = [`<pre class="diff">${diffHtml(plan.diff)}</pre>`];
  if (plan.notes.length) {
    parts.push(alertBox('info', '<ul>' + plan.notes.map((n) => `<li>${esc(msg(n))}</li>`).join('') + '</ul>'));
  }
  if (plan.reminder && plan.what === 'open') parts.push(routerHelp(plan.reminder));
  parts.push(alertBox('info', t('set.willTry')));
  if (plan.what !== 'allow') parts.push(alertBox('warn', t('set.moves', { p: String(plan.port) })));
  if (plan.locks_out) {
    parts.push(alertBox('error', `<strong>${t('set.lockTitle')}</strong> `
      + t('set.lockOut', { ip: `<bdi class="mono">${esc(plan.locks_out)}</bdi>` })));
  }
  parts.push(`<div class="confirm-row">${plan.locks_out ? `
      <span class="lbl">${t('allow.typeToConfirm', { t: esc(plan.locks_out) })}</span>
      <input id="setConfirm" size="20" autocomplete="off" dir="ltr">` : ''}
    <button id="setApply" ${WRITES} class="danger">${t('set.apply')}</button>
    <button id="setCancel" class="ghost">${t('set.cancel')}</button></div>`);
  box.innerHTML = parts.join('');
  if (plan.locks_out) $('setConfirm').value = typed;
  $('setCancel').addEventListener('click', () => { ACCESS_PLAN = null; drawAccessPlan(); });
  $('setApply').addEventListener('click', applyAccess);
}

async function applyAccess() {
  const { body, plan } = ACCESS_PLAN;
  const confirm = plan.locks_out ? $('setConfirm').value.trim() : undefined;
  $('setApply').disabled = true;
  try {
    const done = await post('/api/settings/access/apply', { ...body, confirm });
    ACCESS_PLAN = ALLOW_DRAFT = null;
    ACCESS_NOTE = () => alertBox('warn', done.what === 'allow' ? t('set.onTrial') : whereNow(done));
    SET.access.trial = done.trial;
    MOVED = done.what !== 'allow';
    TRIAL_ENDS = Date.now() + done.trial.seconds_left * 1000;
    drawSettings();
    if (done.what === 'allow') loadSettings();
  } catch (e) {
    $('setApply').disabled = false;
    box400($('setAccessPlan'), e.message);
  }
}

/** A refusal on top of what is already there. */
function box400(box, text) {
  const old = box.querySelector('.refusal');
  if (old) old.remove();
  box.insertAdjacentHTML('afterbegin', `<div class="alert error refusal">${esc(text)}</div>`);
}

/** The dashboard starts again at another address, which this page cannot
 *  follow by itself. */
function whereNow(done) {
  const hosts = [location.hostname];
  if (done.what === 'open' && SET.identity.now.public_ip) hosts.push(SET.identity.now.public_ip);
  const links = [...new Set(hosts)].map((host) => {
    const url = esc(`${done.https ? 'https' : 'http'}://${host}:${done.port}${BASE}/#settings`);
    return `<a class="mono" dir="ltr" href="${url}">${url}</a>`;
  });
  return `${t('set.movedTo', { p: String(done.port) })}<br>${links.join('<br>')}
    <br>${t('set.movedTunnel')} <code dir="ltr">ssh -L ${done.port}:127.0.0.1:${done.port} …</code>`;
}

/* ================= who this server is ================= */
function drawIdentity() {
  const id = SET.identity, fields = ['name', 'public_ip', 'local_ip'];
  const label = { name: t('set.name'), public_ip: t('set.publicIp'), local_ip: t('set.localIp') };
  const warn = [];
  if (id.clone) {
    warn.push(alertBox('error', `<strong>${t('events.clone')}</strong> ${esc(msg(id.clone))}
      <div class="btn-line"><button id="setAccept" ${WRITES}>${t('set.accept')}</button></div>
      <p>${t('set.newIdentity')}</p>
      <pre class="diff">smartdns-dashboard reconfigure --new-identity</pre>`));
  }
  if (id.mismatch) warn.push(alertBox('warn', esc(msg(id.mismatch))));
  id.copied.forEach((c) => warn.push(alertBox('warn', esc(msg(c)))));
  $('setIdWarn').innerHTML = warn.join('');

  const changed = fields.filter((f) => id.now[f] !== id.auto[f]);
  const cell = (from, f, differs) => `<td class="name ${differs ? 'differs' : ''}"><bdi>${esc(from[f] || '—')}</bdi>
    <div class="meta"><bdi>${esc(from[f + '_source'])}</bdi></div></td>`;
  $('setIdHead').innerHTML = `<th></th><th>${t('set.nowUsed')}</th>`
    + (IDENTITY_OPEN ? `<th>${t('set.detected')}</th>` : '');
  $('setIdNow').innerHTML = fields.map((f) => `<tr><td class="phrase">${label[f]}</td>${cell(id.now, f)}
    ${IDENTITY_OPEN ? cell(id.auto, f, changed.includes(f)) : ''}</tr>`).join('');
  $('setIdGo').innerHTML = !IDENTITY_OPEN
    ? `<button id="setAuto" ${WRITES}>${t('set.auto')}</button>`
    : id.is_auto ? `<p class="hint">${t('set.autoAlready')}</p>`
      : `<p class="hint">${changed.length ? t('set.autoChanges', { n: num(changed.length) }) : t('set.autoSame')}</p>
        <button id="setAutoGo" ${WRITES} class="danger">${t('set.autoGo')}</button>
        <button id="setAutoNo" class="ghost">${t('set.cancel')}</button>`;
  const open = (on) => { IDENTITY_OPEN = on; $('setIdOut').innerHTML = ''; drawIdentity(); applyRole(); };
  if (!IDENTITY_OPEN) {
    $('setAuto').addEventListener('click', () => open(true));
  } else if (!id.is_auto) {
    $('setAutoNo').addEventListener('click', () => open(false));
    $('setAutoGo').addEventListener('click', () => saveIdentity('auto', {
      expected: { name: id.auto.name, public_ip: id.auto.public_ip, local_ip: id.auto.local_ip },
    }));
  }
  if (id.clone) $('setAccept').addEventListener('click', () => saveIdentity('accept'));
}

async function saveIdentity(what, body) {
  let out;
  try {
    await post('/api/settings/identity/' + what, body);
    out = alertBox('ok', t('set.saved'));
  } catch (e) {
    out = alertBox('error', esc(e.message));
  }
  IDENTITY_OPEN = false;
  await loadSettings();
  $('setIdOut').innerHTML = out;
  api('/api/status').then(renderStatus).catch(() => {});
}

/* ================= the other server ================= */
function drawPeerForm() {
  const p = SET.peer, r = p.test;
  if (!PEER_DIRTY) {
    $('setPeerOn').checked = p.enabled;
    $('setPeerHost').value = p.host;
    $('setPeerName').value = p.name;
  }
  $('setPeerTest').disabled = PEER_DIRTY || !p.enabled || !p.host;
  $('setPeerSsh').innerHTML = t('set.peerSsh', {
    u: `<bdi class="mono">${esc(p.ssh_user)}</bdi>`, p: String(p.ssh_port),
    k: p.has_key ? t('set.peerKey') : t('set.peerNoKey') });
  $('setPeerResult').innerHTML = !r ? `<p class="hint">${t('set.peerUntested', { v: esc(p.min_version) })}</p>`
    : alertBox(r.ok ? 'ok' : 'warn', (r.ok ? t('set.peerOk', { v: esc(r.version) }) : esc(msg(r.reason)))
        + (r.ts ? ` <span class="meta">${dateTime(r.ts)}</span>` : ''));
}
function peerEdited() { PEER_DIRTY = true; $('setPeerTest').disabled = true; }
['setPeerHost', 'setPeerName'].forEach((id) => $(id).addEventListener('input', peerEdited));
$('setPeerOn').addEventListener('change', peerEdited);

$('setPeerSave').addEventListener('click', async () => {
  try {
    await post('/api/settings/peer', {
      enabled: $('setPeerOn').checked, host: $('setPeerHost').value, name: $('setPeerName').value });
    /* The other panels know the peer from the page itself. */
    location.reload();
  } catch (e) { $('setPeerResult').innerHTML = alertBox('error', esc(e.message)); }
});
$('setPeerTest').addEventListener('click', async () => {
  $('setPeerTest').disabled = true;
  $('setPeerResult').innerHTML = alertBox('info', t('set.peerTesting'));
  try {
    SET.peer.test = await post('/api/settings/peer/test');
    drawPeerForm();
  } catch (e) {
    $('setPeerTest').disabled = false;
    $('setPeerResult').innerHTML = alertBox('error', esc(e.message));
  }
});

/* ================= what this server is for ================= */
function drawRole() {
  const h = SET.health;
  $('setRole').innerHTML = [['dns', t('set.roleDns')], ['dns-psn-direct', t('set.rolePsn')],
    ['heavy-only', t('set.roleHeavy')]].map(([role, words]) => `<label class="check">
      <input type="radio" name="role" value="${role}" ${WRITES} ${role === h.role ? 'checked' : ''}>
      <span>${words}</span></label>`).join('') + (h.enabled ? '' : alertBox('warn', t('set.roleOff')));
  $('setRole').querySelectorAll('input').forEach((i) => i.addEventListener('change', () => saveRole(i.value)));
}

async function saveRole(role) {
  let out;
  try {
    await post('/api/settings/health', { role });
    out = alertBox('ok', t('set.saved'));
  } catch (e) {
    out = alertBox('error', esc(e.message));
  }
  await loadSettings();
  $('setRoleOut').innerHTML = out;
}

/* ================= a newer version ================= */
async function loadUpdate(force) {
  const current = asking('update');
  let problem = '';
  try {
    const got = force ? await post('/api/update/check') : await api('/api/update');
    if (!current()) return;
    /* While it runs, the answer is about the run only. */
    UPD = { ...UPD, ...got };
  } catch (e) {
    if (!current()) return;
    /* It restarts on the way, so it may well be silent for a while. */
    if (!UPD_WATCHING) problem = e.message;
  }
  const running = !!(UPD && UPD.run && UPD.run.running);
  if (UPD_WATCHING && !running && UPD.run.result === 'ok') {
    location.reload();          // the page is still the old version's
    return;
  }
  UPD_WATCHING = running;
  if (running) setTimeout(loadUpdate, 1500);
  drawUpdate();
  if (problem) box400($('updOut'), problem);
  applyRole();
}

function updStage(stage) {
  return { start: t('upd.start'), download: t('upd.download'), backup: t('upd.backup'),
    install: t('upd.install'), check: t('upd.check'), rollback: t('upd.rollback') }[stage] || esc(stage);
}

function updResult(run) {
  const v = { v: esc(run.version), o: esc(run.from) };
  const text = { ok: t('upd.ok', v), failed: t('upd.failed', v), 'rolled-back': t('upd.rolledBack', v),
    broken: t('upd.broken', v), interrupted: t('upd.interrupted', v) }[run.result] || esc(run.result);
  return alertBox(run.result === 'ok' ? 'ok' : 'error',
    `<strong>${text}</strong> <span class="meta">${dateTime(run.updated)}</span>`
    + (run.error ? `<br><bdi dir="ltr">${esc(run.error)}</bdi>` : ''));
}

function updLog(run) {
  return run.log && run.log.length ? `<details ${run.running ? 'open' : ''}><summary>${t('upd.log')}</summary>
    <pre class="diff">${esc(run.log.join('\n'))}</pre></details>` : '';
}

/** The changelog is wrapped for an editor. The page wraps it itself. */
function unwrap(text) { return text.replace(/\n +(?=[^\s-])/g, ' '); }

function drawUpdate() {
  if (!UPD) return;
  const box = $('updOut'), run = UPD.run;
  $('updCheck').disabled = !!(run && run.running);
  if (run && run.running) {
    box.innerHTML = alertBox('info', `<strong>${t('upd.running', { v: esc(run.version) })}</strong>
      ${updStage(run.stage)}<br>${t('upd.goesOn')}`) + updLog(run);
    return;
  }
  const typed = $('updConfirm') ? $('updConfirm').value : '';
  const canGo = UPD.newer && !UPD.unavailable && !READONLY;
  const parts = [];
  if (run) parts.push(updResult(run) + (run.result === 'ok' ? '' : updLog(run)));
  parts.push(`<dl class="kv"><dt>${t('upd.current')}</dt><dd class="mono">${esc(UPD.current)}</dd>
    <dt>${t('upd.latest')}</dt><dd class="mono">${esc(UPD.latest || '—')}</dd></dl>`);
  if (UPD.error) {
    parts.push(alertBox('warn', `${t('upd.noAnswer')}<br><bdi dir="ltr">${esc(UPD.error)}</bdi>`));
  } else if (!UPD.newer) {
    parts.push(alertBox('ok', t('upd.none')));
  }
  (UPD.changes || []).forEach((c) => parts.push(`<details open><summary><bdi>${esc(c.version)}</bdi></summary>
    <div class="changes" dir="ltr">${esc(unwrap(c.text))}</div></details>`));
  if (UPD.newer && UPD.unavailable) parts.push(alertBox('warn', esc(msg(UPD.unavailable))));
  if (canGo) {
    parts.push(`<p class="hint">${t('upd.how')}</p><div class="confirm-row">
      <span class="lbl">${t('allow.typeToConfirm', { t: esc(UPD.latest) })}</span>
      <input id="updConfirm" size="10" autocomplete="off" dir="ltr">
      <button id="updGo" class="danger">${t('upd.go', { v: esc(UPD.latest) })}</button></div>`);
  }
  if (UPD.checked_at) parts.push(`<p class="meta">${t('upd.checked', { w: dateTime(UPD.checked_at) })}</p>`);
  box.innerHTML = parts.join('');
  if (canGo) {
    $('updConfirm').value = typed;
    $('updGo').addEventListener('click', startUpdate);
  }
}

$('updCheck').addEventListener('click', () => {
  $('updCheck').disabled = true;
  $('updOut').innerHTML = alertBox('info', t('upd.looking'));
  loadUpdate(true);
});

async function startUpdate() {
  $('updGo').disabled = true;
  try {
    const got = await post('/api/update/start',
      { version: UPD.latest, confirm: $('updConfirm').value.trim() });
    UPD = { ...UPD, ...got };
    UPD_WATCHING = true;
    drawUpdate();
    setTimeout(loadUpdate, 1500);
  } catch (e) {
    $('updGo').disabled = false;
    box400($('updOut'), e.message);
  }
}

/* A change ends every stream, so each open page comes by here and asks. */
document.addEventListener('sd:hello', loadSettings);
document.addEventListener('sd:redraw', drawSettings);
document.addEventListener('sd:tab', (e) => {
  if (e.detail === 'settings') { loadSettings(); loadUpdate(); }
});
loadSettings();
