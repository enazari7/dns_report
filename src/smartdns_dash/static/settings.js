/* The Settings panel: who may open the dashboard, who this server is, the
 * other server, and updating to a newer release.
 *
 * Every rule here is the server's. The page only shows what it answers, and
 * which address or version has to be typed.
 */
'use strict';

let SET = null;             // GET /api/settings
let ACCESS_DIRTY = false;   // somebody is changing the access form
let LOCKS_OUT = null;       // the address it would shut out: to be typed
let PEER_OUT = null;        // that the paired server would be: said once, before it is saved
let ACCESS_NOTE = null;     // what came of the last one: () => html
let TRIAL_ENDS = 0;         // when an unconfirmed change goes back, in ms
let MOVED = false;          // ...and it can only be confirmed at a new address
let TRIAL_SAID = null;      // the change on trial that the banner has announced
let TRIAL_SEEN = null;      // the one this page showed: how did it end?
let IDENTITY_OPEN = false;  // the preview of the detected values
let PEER_DIRTY = false;     // somebody is typing there
let UPD = null;             // GET /api/update
let UPD_WATCHING = false;
let ROLE_PICK = null;       // the role chosen in its card, not saved yet

function alertBox(kind, html) { return `<div class="alert ${kind}">${html}</div>`; }
/** It is saved, or undone, or paired: with the tick. */
const savedBox = (html) => doneHtml(html);
function post(path, body) { return api(path, { method: 'POST', body: body || {} }); }

async function loadSettings() {
  const current = asking('settings');
  if (!SET) $('setState').innerHTML = `<div class="card">${stateHtml('loading', '', 14)}</div>`;
  $('tab-settings').classList.toggle('unread', !SET);
  let got;
  try {
    got = await api('/api/settings');
  } catch (e) {
    if (current()) $('setState').innerHTML = stateHtml('error', t('set.loadFailed', { e: e.message }));
    return;
  }
  if (!current()) return;
  $('setState').innerHTML = '';
  $('tab-settings').classList.remove('unread');
  SET = got;
  if (MOVED) ACCESS_NOTE = () => savedBox(t('set.saved'));
  MOVED = false;
  /* The server says how it ended, whichever tab or timer ended it. */
  const last = got.last_trial;
  if (!got.access.trial && TRIAL_SEEN && last && last.id === TRIAL_SEEN) {
    const u = { u: esc(last.by) };
    const how = { kept: () => savedBox(t('set.keptBy', u)),
                  undone: () => savedBox(t('set.undoneBy', u)),
                  reverted: () => alertBox('warn', t('set.wentBack')) }[last.outcome];
    if (how) ACCESS_NOTE = how;
  }
  TRIAL_SEEN = got.access.trial ? got.access.trial.id : null;
  TRIAL_ENDS = got.access.trial ? Date.now() + got.access.trial.seconds_left * 1000 : 0;
  drawSettings();
}

function drawSettings() {
  if (!SET) return;
  drawTrial(); drawAccess(); drawIdentity(); drawPeerForm(); drawRole(); drawUpdate();
  announce('settings');
  applyRole();
}

/* ================= keep these settings? ================= */
/* On every panel, because it runs out. */
function drawTrial() {
  const box = $('trialBanner'), trial = SET.access.trial;
  /* Said aloud once, when it appears; not at every redraw, nor every second. */
  const news = trial && trial.id !== TRIAL_SAID;
  TRIAL_SAID = trial ? trial.id : null;
  box.className = trial ? 'banner note' : 'banner hidden';
  box.innerHTML = !trial ? '' : `<strong ${news ? 'role="alert"' : ''}>${t('set.keepAsk')}</strong>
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
    loadSettings();             /* which says how it ended */
  }
}
setInterval(tickTrial, 500);

async function endTrial(how) {
  $('trialKeep').disabled = $('trialUndo').disabled = true;
  try {
    await post(`/api/settings/access/${how}`, { id: SET.access.trial.id });
    TRIAL_SEEN = null;
    ACCESS_NOTE = () => savedBox(how === 'keep' ? t('set.kept') : t('set.undone'));
  } catch (e) {
    ACCESS_NOTE = () => alertBox('error', esc(e.message));
  }
  TRIAL_ENDS = 0;
  loadSettings();
}

/* ================= where it listens, and who may open it ================= */
const isLoopback = (host) => /^(127\.|localhost$|::1$|\[::1\]$)/.test(host);

function drawAccess() {
  const a = SET.access, listen = $('setListen');
  if (!ACCESS_DIRTY) {
    const own = [...new Set([...a.addresses, a.listen])].filter((x) => x && !isLoopback(x) && x !== '0.0.0.0');
    listen.innerHTML = [[isLoopback(a.listen) ? a.listen : '127.0.0.1', t('set.listenLocal')],
      ['0.0.0.0', t('set.listenAll')], ...own.map((x) => [x, t('set.listenOne')])]
      .map(([x, words]) => `<option value="${esc(x)}">${words} (${ltr(esc(x))})</option>`).join('');
    listen.value = a.listen;
    $('setPort').value = a.port;
    $('setAllow').value = a.allow_ips.join(', ');
    $('setProxy').value = a.trusted_proxy;
    if (a.withheld) withheldAccess(a.withheld);
  }
  $('setYou').innerHTML = t('set.you', { ip: `<bdi class="mono">${esc(SET.you)}</bdi>` });
  $('setPlain').classList.toggle('hidden', isLoopback(listen.value)
    || a.scheme === 'https' || !!$('setProxy').value.trim());
  $('setAccessGo').disabled = !ACCESS_DIRTY || !!a.trial;
  $('setAccessReset').classList.toggle('hidden', !ACCESS_DIRTY);
  drawAccessOut();
  drawFirewall();
}

/* The read-only account is told whether these are set, not what they are. */
function withheldAccess(w) {
  if (w.listen) {
    $('setListen').insertAdjacentHTML('beforeend', `<option value="">${t('set.listenOne')} (${t('set.hidden')})</option>`);
    $('setListen').value = '';
  }
  $('setAllow').placeholder = w.allow_ips ? t('set.hiddenN', { n: num(w.allow_ips) }) : t('set.notSet');
  $('setProxy').placeholder = w.trusted_proxy ? t('set.hiddenSet') : t('set.notSet');
}

/* The dashboard's own ufw rules, and where it should open. */
function drawFirewall() {
  const fw = SET.firewall;
  if (!fw) { $('setFirewall').innerHTML = ''; return; }
  const said = { inactive: t('set.fwOff'), missing: t('set.fwMissing') };
  const rules = fw.rules.map((r) => t('set.fwRule', { p: ltr(esc(r.port)), s: ltr(esc(r.source)) }));
  if (fw.rules_withheld) rules.push(t('set.hiddenN', { n: num(fw.rules_withheld) }));
  const head = fw.state === 'active'
    ? `${t('set.fwActive')} ${rules.length ? rules.join(LANG === 'fa' ? '، ' : ', ') : t('set.fwNone')}`
    : said[fw.state] || t('set.fwUnknown');
  const warn = (fw.warnings || []).map((w) => alertBox('warn', esc(LANG === 'fa' ? w.fa : w.en)));
  const failed = (fw.failed || []).map((e) => alertBox('error', t('set.fwFailed', { e: esc(e) })));
  const urls = (fw.urls || []).map((u) => `<li><a class="mono" dir="ltr" href="${esc(u.url)}">${esc(u.url)}</a>
    — ${esc(LANG === 'fa' ? u.note.fa : u.note.en)}</li>`);
  $('setFirewall').innerHTML = `<h3>${t('set.fwTitle')}</h3><p>${head}</p>${warn.join('')}${failed.join('')}
    ${urls.length ? `<p>${t('set.urlsTitle')}:</p><ul>${urls.join('')}</ul>` : ''}`;
}

/* What came of it, or whom it would lock out. */
function drawAccessOut() {
  const box = $('setAccessOut');
  if (!LOCKS_OUT) {
    patch(box, PEER_OUT ? alertBox('warn', `${esc(msg(PEER_OUT))} ${t('set.peerOut')}`)
      : ACCESS_NOTE ? ACCESS_NOTE() : '');
    return;
  }
  const typed = $('setConfirm') ? $('setConfirm').value : '';
  box.innerHTML = (PEER_OUT ? alertBox('warn', esc(msg(PEER_OUT))) : '') + alertBox('error', `<strong>${t('set.lockTitle')}</strong>
    ${t('set.lockOut', { ip: `<bdi class="mono">${esc(LOCKS_OUT)}</bdi>` })}
    <div class="confirm-row"><label for="setConfirm" class="lbl">${t('allow.typeToConfirm', { t: esc(LOCKS_OUT) })}</label>
      <input id="setConfirm" size="20" autocomplete="off" dir="ltr"></div>`);
  $('setConfirm').value = typed;
}

function accessEdited(dirty) {
  ACCESS_DIRTY = dirty;
  ACCESS_NOTE = LOCKS_OUT = PEER_OUT = null;
  drawAccess();
  applyRole();
}
['setListen', 'setPort', 'setAllow', 'setProxy'].forEach((id) =>
  $(id).addEventListener('input', () => accessEdited(true)));
$('setAccessReset').addEventListener('click', () => accessEdited(false));

$('setAccessGo').addEventListener('click', async () => {
  const body = {
    listen: $('setListen').value, port: Number($('setPort').value),
    allow_ips: $('setAllow').value.split(/[\s,]+/).filter(Boolean),
    trusted_proxy: $('setProxy').value.trim(),
    confirm: LOCKS_OUT ? $('setConfirm').value.trim() : undefined,
  };
  $('setAccessGo').disabled = true;
  try {
    if (!LOCKS_OUT) {
      const would = await post('/api/settings/access/preview', body), told = PEER_OUT;
      LOCKS_OUT = would.locks_out;
      PEER_OUT = would.peer_note || null;
      if (LOCKS_OUT || (PEER_OUT && !told)) {
        drawAccess();
        if (LOCKS_OUT) $('setConfirm').focus();
        return;
      }
    }
    const was = SET.access, done = await post('/api/settings/access/apply', body);
    LOCKS_OUT = PEER_OUT = null;
    ACCESS_DIRTY = false;
    ACCESS_NOTE = () => (done.restart ? alertBox('info', whereNow(done, was)) : savedBox(t('set.saved')));
    SET.access = { ...was, ...done };
    MOVED = done.restart;
    TRIAL_ENDS = done.trial ? Date.now() + done.trial.seconds_left * 1000 : 0;
    drawSettings();
    if (!done.restart) loadSettings();
  } catch (e) {
    $('setAccessGo').disabled = false;
    box400($('setAccessOut'), e.message);
    if (LOCKS_OUT) wrongWord($('setConfirm'), LOCKS_OUT);
  }
});

/** It starts again. Either this page finds it where it was, or it has to be
 *  opened at another address. */
function whereNow(now, was) {
  const here = location.hostname;
  const found = now.listen === was.listen || now.listen === '0.0.0.0' || now.listen === here || (isLoopback(now.listen) && isLoopback(here));
  if (found && now.port === was.port) return t('set.restarting');
  const host = found ? here : now.listen;
  const url = esc(`${now.scheme}://${host}:${now.port}${BASE}/#settings`);
  return `${t('set.movedTo')} <a class="mono" dir="ltr" href="${url}">${url}</a>`
    + (isLoopback(host) ? `<br>${t('set.movedTunnel')} <code dir="ltr">ssh -L ${now.port}:127.0.0.1:${now.port} …</code>` : '');
}

/** A refusal on top of what is already there. */
function box400(box, text) {
  const old = box.querySelector('.refusal');
  if (old) old.remove();
  box.insertAdjacentHTML('afterbegin', `<div class="alert error refusal">${esc(text)}</div>`);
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
  const hidden = id.withheld || [];
  const cell = (from, f, differs) => `<td class="name ${differs ? 'differs' : ''}"><bdi>${hidden.includes(f) ? t('set.hidden') : esc(from[f] || '—')}</bdi>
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
    out = savedBox(t('set.saved'));
  } catch (e) {
    out = alertBox('error', esc(e.message));
  }
  IDENTITY_OPEN = false;
  await loadSettings();
  $('setIdOut').innerHTML = out;
  api('/api/status').then(renderStatus).catch(() => {});
}

/* ================= the other server ================= */
/* How long a passed test counts for "Apply to both" (AppState.PEER_TEST_S);
   the card is not green for longer, and tests by itself after it. */
const PEER_TEST_S = 600;
let PEER_ASKING = false;    // the card's own test is under way
let PEER_ASK_NO = 0;        // ...it could not be asked, at this moment
let PAIR_OFFER = null;      // the secret this page was shown, until it is used
/** How old a test is now, in seconds: the age the server gave it, and what
 *  has passed since on this page. No clock is compared with another. */
function testAge(r) {
  if (r.seen === undefined) r.seen = Date.now();
  return (r.age_s || 0) + (Date.now() - r.seen) / 1000;
}
const testAgo = (r) => `<span class="peer-age" title="${esc(dateTime(r.ts))}">${esc(t('hc.ago', { a: span(testAge(r)) }))}</span>`;

let PEER_SAVED = false;     // the last thing done with this form

/* What the last test said, and when. Drawn again without the form around
   it, which somebody may be using. */
function drawPeerResult() {
  const p = SET.peer, r = p.test, paired = p.method === 'api', box = $('setPeerResult');
  const need = esc(paired ? p.api_min_version : p.min_version);
  /* That it was saved stays while the connection is tested by itself. */
  const saved = PEER_SAVED ? savedBox(t('set.saved')) : '';
  if (PEER_ASKING) { box.innerHTML = saved + stateHtml('loading', t('set.peerTesting')); return; }
  if (!r) {
    box.innerHTML = saved + `<p class="hint">${t(paired ? 'set.peerApiUntested' : 'set.peerUntested', { v: need })}</p>`;
    return;
  }
  const a = { a: testAgo(r), v: esc(r.version), w: esc(msg(r.reason)) };
  const old = testAge(r) > PEER_TEST_S;
  box.innerHTML = saved + (r.ok
    ? alertBox(old ? 'info' : 'ok', t('set.peerOk', a)) + (old ? `<p class="hint">${t('set.peerOld')}</p>` : '')
    : alertBox('warn', t(r.ssh || r.version ? 'set.peerUnfit' : 'set.peerFailed', a)));
}

/* How the two lists compared the last time (app.js comparedHtml). */
function drawCompared() {
  const p = SET.peer, box = $('setPeerCompared');
  if (!p.enabled || !(p.host || p.host_set)) { patch(box, ''); return; }
  patch(box, comparedHtml(p.compared)
    + `<p class="hint">${p.compares ? t('set.cmpHourly') : ''} <a class="link" href="#peer">${t('tab.peer')}</a></p>`);
}

/* The operator opened this place: the last test is too old, or there is
   none. One request; the form can be used meanwhile. */
async function testPeerIfOld() {
  const p = SET && SET.peer;
  if (!p || READONLY || p.withheld || PEER_ASKING || TAB !== 'settings') return;
  if (!p.enabled || !p.host || (p.test && testAge(p.test) <= PEER_TEST_S)) return;
  if (PEER_ASK_NO && Date.now() - PEER_ASK_NO < 60000) return;
  PEER_ASKING = true;
  drawPeerResult();
  let got = null, why = '';
  try { got = await api('/api/peer/ready'); } catch (e) { why = e.message; }
  PEER_ASKING = false;
  PEER_ASK_NO = why ? Date.now() : 0;
  /* Of the pairing it was asked for; a newer answer is the button's. */
  const now = SET.peer;
  if (got && now.host === p.host && now.method === p.method
      && !(now.test && now.test.ts > got.ts)) now.test = got;
  drawPeerResult();
  if (why) $('setPeerResult').insertAdjacentHTML('beforeend', alertBox('warn', t('set.peerAutoFailed', { w: esc(why) })));
}
setInterval(() => {
  /* So that its age goes on, and green ends when it should; not over what a
     button has said there meanwhile. */
  if (SET && TAB === 'settings' && !document.hidden && $('setPeerResult').querySelector('.peer-age')) {
    (SET.peer.withheld ? drawPeerWithheld : drawPeerResult)();
  }
}, 30000);

function drawPeerForm() {
  drawCompared();
  if (SET.peer.withheld) { drawPeerWithheld(); return; }
  const p = SET.peer, paired = p.method === 'api';
  if (!PEER_DIRTY) {
    $('setPeerOn').checked = p.enabled;
    $('setPeerHost').value = p.host;
    $('setPeerName').value = p.name;
  }
  /* The address is the pairing's while there is one. */
  $('setPeerHost').disabled = paired;
  $('setPeerTest').disabled = PEER_DIRTY || !p.enabled || !p.host;
  $('setPeerReset').classList.toggle('hidden', !PEER_DIRTY);
  const ssh = t('set.peerSsh', {
    u: `<bdi class="mono">${esc(p.ssh_user)}</bdi>`, p: String(p.ssh_port),
    k: p.has_key ? t('set.peerKey') : t('set.peerNoKey') });
  const q = p.pairing || {};
  $('setPeerHow').innerHTML = paired
    ? t('set.peerApi', { s: esc(q.scheme), p: String(q.port), n: `<bdi>${esc(p.name)}</bdi>`,
        h: `<bdi class="mono">${esc(q.hostname || '?')}</bdi>`, i: `<bdi class="mono">${esc(q.public_ip || '?')}</bdi>`,
        d: q.since ? dateTime(Number(q.since)) : '?' })
      + ` <button id="setUnpair" class="danger" data-writes>${t('set.unpair')}</button><span id="setUnpairAsk"></span>`
    : p.method === 'ssh' ? `${ssh}<br><strong>${t('set.peerSshHint')}</strong>` : ssh;
  if (paired) $('setUnpair').addEventListener('click', askUnpair);
  /* Paired: the pairing is the line above; showing a new secret is for an
     unpaired server only. */
  $('setPairBox').classList.toggle('hidden', paired);
  const mp = p.moved_pending;
  if (paired && mp) {
    $('setPeerHow').insertAdjacentHTML('beforeend', '<br>' + alertBox('warn',
      t('set.peerMovedPending', { n: `<bdi>${esc(p.name)}</bdi>`, s: esc(mp.scheme),
        p: String(mp.port) })));
  }
  drawPeerResult();
  /* Open by itself where there is no pairing yet. */
  if (!paired && !PEER_DIRTY && !$('setPairBox').dataset.seen) {
    $('setPairBox').open = true;
    $('setPairBox').dataset.seen = '1';
  }
  drawOffer();
  applyRole();
}

/* The read-only account: that there is another server, its name, and
   whether it answered; how it is reached is the operator's. */
function drawPeerWithheld() {
  const p = SET.peer, r = p.test;
  $('setPeerOn').checked = p.enabled;
  $('setPeerHost').value = '';
  $('setPeerHost').placeholder = p.host_set ? t('set.hiddenSet') : t('set.notSet');
  $('setPeerName').value = p.name;
  $('setPeerTest').disabled = true;
  $('setPeerHow').innerHTML = esc(t('set.peerHidden'));
  $('setPairBox').classList.add('hidden');
  $('setPeerResult').innerHTML = !r ? `<p class="hint">${t('set.peerNotTested')}</p>`
    : alertBox(!r.ok ? 'warn' : testAge(r) > PEER_TEST_S ? 'info' : 'ok',
      t(r.ok ? 'set.peerAnswers' : 'set.peerSilent', { a: testAgo(r) }));
  applyRole();
}

function drawOffer() {
  const open = SET.peer.offer;
  $('setPairWithdraw').classList.toggle('hidden', !open);
  if (PAIR_OFFER && open && PAIR_OFFER.until === open.until) {
    const o = PAIR_OFFER, time = esc(dateTime(o.until));
    $('setPairOffered').innerHTML = alertBox('info', `<p>${t('set.pairOffered', { t: time })}</p>
      <table class="t"><tbody>
        <tr><th>${t('set.pairAddress')}</th><td class="mono" dir="ltr">${o.addresses.map(esc).join('<br>')}</td></tr>
        <tr><th>${t('set.pairPort')}</th><td class="mono" dir="ltr">${esc(String(o.port))}</td></tr>
        <tr><th>${t('set.pairSecret')}</th><td class="mono secret" dir="ltr">${esc(o.secret)}</td></tr>
      </tbody></table>`);
  } else {
    if (!open) PAIR_OFFER = null;
    $('setPairOffered').innerHTML = open
      ? `<p class="hint">${t('set.pairOpen', { t: esc(dateTime(open.until)) })}</p>` : '';
  }
}

function askUnpair() {
  $('setUnpair').disabled = true;
  $('setUnpairAsk').innerHTML = ` ${t('set.unpairAsk', { n: `<bdi>${esc(SET.peer.name)}</bdi>` })}
    <button id="setUnpairYes" class="danger" data-writes>${t('set.unpair')}</button>
    <button id="setUnpairNo" data-writes>${t('set.cancel')}</button>`;
  $('setUnpairNo').addEventListener('click', () => drawPeerForm());
  $('setUnpairYes').addEventListener('click', async () => {
    $('setUnpairYes').disabled = true;
    try {
      SET.peer = await post('/api/settings/peer/unpair');
      drawPeerForm();
      $('setPeerResult').innerHTML = savedBox(t('set.saved'));
    } catch (e) { $('setPeerResult').innerHTML = alertBox('error', esc(e.message)); }
  });
}

/** Changed is what differs from what is saved. */
function peerEdited() {
  const p = SET && SET.peer;
  PEER_SAVED = false;
  PEER_DIRTY = !p || $('setPeerOn').checked !== p.enabled || $('setPeerHost').value !== p.host || $('setPeerName').value !== p.name;
  $('setPeerTest').disabled = PEER_DIRTY || !p.enabled || !p.host;
  $('setPeerReset').classList.toggle('hidden', !PEER_DIRTY);
}
$('setPeerReset').addEventListener('click', () => { PEER_DIRTY = false; drawPeerForm(); });
['setPeerHost', 'setPeerName'].forEach((id) => $(id).addEventListener('input', peerEdited));
$('setPeerOn').addEventListener('change', peerEdited);

$('setPeerSave').addEventListener('click', async () => {
  $('setPeerSave').disabled = true;
  try {
    await post('/api/settings/peer', {
      enabled: $('setPeerOn').checked, host: $('setPeerHost').value, name: $('setPeerName').value });
    PEER_DIRTY = false;
    PEER_SAVED = true;
    LAST_PROBE = null;          // Compare servers asks again
    /* Not by loading the page again: what is typed in the other cards stays. */
    await loadSettings();
    PEER_NAME = SET.peer.name || 'peer';
    $('peerProbe').textContent = t('peer.probe') + ' ' + PEER_NAME;
    drawPeerResult();
    api('/api/status').then(renderStatus).catch(() => {});
  } catch (e) { $('setPeerResult').innerHTML = alertBox('error', esc(e.message)); }
  $('setPeerSave').disabled = false;
});
$('setPeerTest').addEventListener('click', async () => {
  PEER_SAVED = false;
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

$('setPairOffer').addEventListener('click', async () => {
  $('setPairOffer').disabled = true;
  try {
    PAIR_OFFER = await post('/api/settings/peer/offer');
    SET.peer.offer = { until: PAIR_OFFER.until };
    drawOffer();
  } catch (e) {
    $('setPairOffered').innerHTML = alertBox('error', esc(e.message));
  } finally { $('setPairOffer').disabled = false; }
});
$('setPairWithdraw').addEventListener('click', async () => {
  try {
    SET.peer = await post('/api/settings/peer/offer/cancel');
    PAIR_OFFER = null;
    drawOffer();
  } catch (e) { $('setPairOffered').innerHTML = alertBox('error', esc(e.message)); }
});
$('setPairGo').addEventListener('click', async () => {
  $('setPairGo').disabled = true;
  $('setPairOut').innerHTML = alertBox('info', t('set.peerTesting'));
  try {
    SET.peer = await post('/api/settings/peer/pair', {
      host: $('setPairHost').value.trim(), port: $('setPairPort').value.trim(),
      secret: $('setPairSecret').value.trim() });
    $('setPairSecret').value = '';
    $('setPairOut').innerHTML = savedBox(t('set.pairDone', { n: `<bdi>${esc(SET.peer.name)}</bdi>` }));
    PEER_DIRTY = false;
    drawPeerForm();
  } catch (e) {
    $('setPairOut').innerHTML = alertBox('error', esc(e.message));
  } finally { $('setPairGo').disabled = false; }
});

/* ================= what this server is for ================= */
/* Chosen, then saved, as in every other card: the choice it has now cannot
   be saved again. */
function drawRole() {
  const h = SET.health, pick = ROLE_PICK || h.role;
  $('setRole').innerHTML = [['dns', t('set.roleDns')], ['dns-psn-direct', t('set.rolePsn')],
    ['heavy-only', t('set.roleHeavy')]].map(([role, words]) => `<label class="check">
      <input type="radio" name="role" value="${role}" ${WRITES} ${role === pick ? 'checked' : ''}>
      <span>${words}</span></label>`).join('') + (h.enabled ? '' : alertBox('warn', t('set.roleOff')));
  $('setRole').querySelectorAll('input').forEach((i) => i.addEventListener('change', () => {
    ROLE_PICK = i.value;
    $('setRoleOut').innerHTML = '';
    roleButtons();
  }));
  roleButtons();
}

function roleButtons() {
  const changed = !!ROLE_PICK && ROLE_PICK !== SET.health.role;
  $('setRoleGo').disabled = READONLY || !changed;
  $('setRoleReset').classList.toggle('hidden', !changed);
}

$('setRoleGo').addEventListener('click', () => saveRole(ROLE_PICK));
$('setRoleReset').addEventListener('click', () => { ROLE_PICK = null; $('setRoleOut').innerHTML = ''; drawRole(); });

async function saveRole(role) {
  if (!role || role === SET.health.role) return;
  $('setRoleGo').disabled = true;
  let out;
  try {
    await post('/api/settings/health', { role });
    ROLE_PICK = null;
    out = savedBox(t('set.saved'));
  } catch (e) {
    out = alertBox('error', esc(e.message));
  }
  await loadSettings();
  roleButtons();
  $('setRoleOut').innerHTML = out;
}

/* ================= a newer version ================= */
/* One look at a time, however often the panel is opened meanwhile. */
let UPD_NEXT = 0;
function updateAgain() { clearTimeout(UPD_NEXT); UPD_NEXT = setTimeout(loadUpdate, 1500); }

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
  if (running) updateAgain();
  drawUpdate();
  if (problem) box400($('updOut'), problem);
  applyRole();
}

function updStage(stage) {
  return { start: t('upd.start'), download: t('upd.download'), backup: t('upd.backup'),
    install: t('upd.install'), check: t('upd.check'), watch: t('upd.watch'), rollback: t('upd.rollback') }[stage] || esc(stage);
}

function updResult(run) {
  const v = { v: esc(run.version), o: esc(run.from) };
  const text = { ok: t('upd.ok', v), failed: t('upd.failed', v), 'rolled-back': t('upd.rolledBack', v),
    broken: t('upd.broken', v), interrupted: t('upd.interrupted', v) }[run.result] || esc(run.result);
  return alertBox(run.result === 'ok' ? 'ok' : 'error',
    `<strong>${text}</strong> <span class="meta">${run.updated ? timeSpan(fullTime(run.updated)) : '-'}</span>`
    /* `why` is since 1.9.6 the same in both languages. */
    + (run.error ? `<br><bdi>${esc(msg(run.why || run.error))}</bdi>` : ''));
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
    patch(box, alertBox('info', `<strong>${t('upd.running', { v: esc(run.version) })}</strong>
      ${updStage(run.stage)}<br>${t('upd.goesOn')}`) + updLog(run));
    return;
  }
  const typed = $('updConfirm') ? $('updConfirm').value : '';
  const canGo = UPD.newer && !UPD.unavailable && !READONLY;
  const parts = [];
  if (run) parts.push(updResult(run) + (run.result === 'ok' ? '' : updLog(run)));
  parts.push(`<dl class="kv"><dt>${t('upd.current')}</dt><dd class="mono">${esc(UPD.current)}</dd>
    <dt>${t('upd.latest')}</dt><dd class="mono">${esc(UPD.latest || '—')}</dd></dl>`);
  if (UPD.error) {
    parts.push(alertBox('warn', `${t('upd.noAnswer')}<br><bdi>${esc(msg(UPD.error))}</bdi>`));
  } else if (!UPD.newer) {
    parts.push(alertBox('ok', t('upd.none')));
  }
  (UPD.changes || []).forEach((c) => parts.push(`<details open><summary><bdi>${esc(c.version)}</bdi></summary>
    <div class="changes" dir="ltr">${esc(unwrap(c.text))}</div></details>`));
  if (UPD.newer && UPD.unavailable) parts.push(alertBox('warn', esc(msg(UPD.unavailable))));
  if (UPD.newer && UPD.config_problem) parts.push(alertBox('warn', `<bdi>${esc(msg(UPD.config_problem))}</bdi>`));
  if (canGo) {
    parts.push(`<p class="hint">${t('upd.how')} ${helpButton('helpUpdate')}</p>${helpText('helpUpdate', t('upd.howMore'))}
      <div class="confirm-row">
      <label for="updConfirm" class="lbl">${t('allow.typeToConfirm', { t: esc(UPD.latest) })}</label>
      <input id="updConfirm" size="10" autocomplete="off" dir="ltr">
      <button id="updGo" class="danger">${t('upd.go', { v: esc(UPD.latest) })}</button></div>`);
  }
  if (UPD.checked_at) parts.push(`<p class="meta">${t('upd.checked', { w: timeSpan(fullTime(UPD.checked_at)) })}</p>`);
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
    updateAgain();
  } catch (e) {
    $('updGo').disabled = false;
    box400($('updOut'), e.message);
    wrongWord($('updConfirm'), UPD.latest);
  }
}

/* A change of who may connect ends every stream (`again`), so each open page
   comes by here and asks; so does one after a restart, or while a change is on
   trial. A stream that only dropped and came back has changed nothing here. */
document.addEventListener('sd:hello', (e) => {
  const d = e.detail || {};
  if (d.again || d.restarted || TRIAL_ENDS || MOVED) loadSettings();
});
document.addEventListener('sd:redraw', drawSettings);
document.addEventListener('sd:trial', loadSettings);
/* Loaded when the tab is opened; before that only for a change on trial,
   which every panel shows. */
STATUS_AT_OPEN.then((d) => { if (d && d.trial && !TRIAL_ENDS) loadSettings(); });
document.addEventListener('sd:tab', (e) => {
  if (e.detail === 'settings') { loadSettings().then(testPeerIfOld); loadUpdate(); }
});
