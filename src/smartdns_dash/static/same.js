/* Settings > The other server: "Same on both servers" (same.py), and the
 * version of the other dashboard with the button that updates it
 * (peerupdate.py). For admins only.
 *
 * A part that is ticked goes over by itself. Before the first time an admin
 * sees what each choice would make of it, and chooses: nothing is preselected
 * that could take something away from one of the two.
 */
'use strict';

/* What each part holds, in the order of the card. */
const SA_HOLDS = {
  groups: () => t('sa.hGroups'), accounts: () => t('sa.hAccounts'), decisions: () => t('sa.hDecisions'),
  tests: () => t('sa.hTests'), telegram: () => t('sa.hTelegram'), system: () => t('sa.hSystem'), limits: () => t('sa.hLimits'),
};
/* What somebody is choosing: { token, parts, how: { part: 'here' | 'there' | 'both' }, skip: Set, busy } */
let SA_LOOK = null;
let SA = null;
/** A fold that somebody has opened, or closed, stays so when it is drawn anew. */
function patchFolds(box, html) {
  const was = new Map([...box.querySelectorAll('details[data-row-id]')].map((d) => [d.dataset.rowId, d.open]));
  if (!patch(box, html)) return;
  box.querySelectorAll('details[data-row-id]').forEach((d) => { if (was.has(d.dataset.rowId)) d.open = was.get(d.dataset.rowId); });
}
const peerWord = () => `<bdi>${esc((SA && SA.peer) || PEER_NAME)}</bdi>`;
const hereWord = () => `<bdi>${esc((SA && SA.here) || '')}</bdi>`;

function saState(p) {
  return { off: () => pill('', t('sa.off')), same: () => pill('ok', t('sa.same')), waiting: () => pill('warn', t('sa.waiting')),
    differs: () => pill('warn', t('sa.differs', { n: p.apart.length + (p.away || []).length })), trouble: () => pill('bad', t('sa.trouble')) }[p.state]();
}
function saUnder(p) {
  const rows = [...p.apart, ...(p.away || [])].map((a) => `<li><strong>${esc(msg(a.name))}</strong>${a.why ? `: ${esc(msg(a.why))}` : ''}${a.held
    ? ` ${t('sa.held')} <button type="button" data-sa="settle" data-key="${esc(a.key)}" data-whose="here">${t('sa.asHere')}</button>
      <button type="button" data-sa="settle" data-key="${esc(a.key)}" data-whose="there">${t('sa.asThere', { n: peerWord() })}</button>` : ''}</li>`);
  return (p.trouble ? alertBox('error', esc(msg(p.trouble))) : '') + (rows.length ? `<ul class="sa-apart">${rows.join('')}</ul>` : '');
}
function saRow(p) {
  const last = p.last && p.last.at ? `${when(p.last.at)}<br><span class="meta">${p.last.by ? `<bdi>${esc(p.last.by)}</bdi> · ` : ''}<bdi>${esc(p.last.on)}</bdi></span>` : '–';
  return `<tr data-row-id="${esc(p.id)}">
    <td class="name"><label class="check"><input type="checkbox" data-sa-part="${esc(p.id)}" ${p.on ? 'checked' : ''}><span>${esc(msg(p.title))}</span></label>
      <div class="meta">${SA_HOLDS[p.id] ? SA_HOLDS[p.id]() : ''}</div>${saUnder(p)}</td>
    ${cell(t('us.state'), saState(p))}${cell(t('sa.last'), last)}</tr>`;
}
const saAll = () => SA.parts.filter((p) => !p.on).map((p) => p.id);

function drawSame() {
  const box = $('saList');
  if (!box || !SA) return;
  const n = peerWord();
  $('saNow').classList.toggle('hidden', !SA.paired || !SA.parts.some((p) => p.on));
  if (!SA.paired) {
    patch($('saState'), `<p class="hint">${t('sa.notPaired')}</p>`);
    patch(box, ''); patch($('saMore'), saNever()); patch($('saLook'), '');
    return;
  }
  const wrong = SA.older ? alertBox('warn', t('sa.older', { n, v: esc(SA.min_version) }))
    : SA.not_now ? alertBox('info', esc(msg(SA.not_now)))
      : SA.error ? alertBox('warn', `${esc(msg(SA.error))} ${t('sa.again')}`) : '';
  patch($('saState'), wrong + (SA.clocks > 60 ? `<p class="hint">${t('sa.clocks', { a: span(SA.clocks) })}</p>` : '')
    + (SA.ok_at ? `<p class="meta">${t('sa.okAt', { t: when(SA.ok_at) })}</p>` : ''));
  patch(box, `<table class="t cards sa-t"><thead><tr><th>${t('sa.part')}</th><th>${t('us.state')}</th><th>${t('sa.last')}</th></tr></thead>
    <tbody>${SA.parts.map(saRow).join('')}</tbody></table>
    ${!SA_LOOK && saAll().length > 1 ? `<div class="btn-line"><button type="button" data-sa="all" class="${SA.parts.some((p) => p.on) ? '' : 'primary'}">${t('sa.all')}</button></div>` : ''}
    <label class="check"><input type="checkbox" id="saAccept" ${SA.accepts ? 'checked' : ''}><span>${t('sa.accept')}</span></label>
    <p class="hint">${t('sa.acceptHint')}</p>
    <label class="check"><input type="checkbox" id="saShows" ${SA.shows ? 'checked' : ''}><span>${t('sa.shows')}</span></label>
    <p class="hint">${t('sa.showsHint')}</p>`);
  drawLook();
  patchFolds($('saMore'), saLimits() + saAllow() + saReplaced() + saNever());
}
const saNever = () => `<p class="hint">${t('sa.never', { w: esc(msg(SA.never)) })}</p>`;
/** Single limits may be left out: a server may be set otherwise on purpose. */
function saLimits() {
  const on = SA.parts.some((p) => p.id === 'limits' && p.on);
  if (!on) return '';
  const out = new Set(SA.left_out.map((x) => x.key));
  return `<details data-row-id="limits"><summary>${t('sa.limits')}${out.size ? ` <span class="meta">${t('sa.leftOut', { n: out.size })}</span>` : ''}</summary>
    <ul class="sa-limits">${SA.limits.map((l) => (out.has(l.key)
    ? `<li>${esc(msg(l.name))} <span class="meta">${t('sa.ownEach')}</span>
        <button type="button" data-sa="in" data-key="${esc(l.key)}" data-whose="here">${t('sa.asHere')}</button>
        <button type="button" data-sa="in" data-key="${esc(l.key)}" data-whose="there">${t('sa.asThere', { n: peerWord() })}</button></li>`
    : `<li>${esc(msg(l.name))} <button type="button" class="link" data-sa="out" data-key="${esc(l.key)}">${t('sa.leave')}</button></li>`)).join('')}</ul></details>`;
}
/** Who may connect never goes over; only that it differs is shown. */
function saAllow() {
  const a = SA.allow;
  if (!a || !(a.here.length || a.there.length)) return '';
  const line = (words, list) => (list.length ? `<p>${words} ${list.map(mono).join(LIST_COMMA())}</p>` : '');
  return `<details data-row-id="allow"><summary>${t('sa.allow')}</summary>${line(t('sa.onlyHere'), a.here)}${line(t('sa.onlyThere', { n: peerWord() }), a.there)}
    <p class="hint">${t('sa.allowHint')}</p></details>`;
}
function saReplaced() {
  if (!SA.replaced.length) return '';
  return `<details data-row-id="replaced"><summary>${t('sa.replaced')} <span class="meta">${num(SA.replaced.length)}</span></summary>
    <p class="hint">${t('sa.replacedHint')}</p><ul class="sa-replaced">${SA.replaced.map((r) => `<li data-row-id="${esc(r.id)}">
      <strong>${esc(msg(r.part))}: ${esc(msg(r.name))}</strong> <span class="meta">${when(r.ts)}</span><br>
      ${t('sa.was', { w: r.was ? esc(msg(r.was)) : t('sa.nothing'), u: `<bdi>${esc(r.by || '?')}</bdi>`, s: `<bdi>${esc(r.on)}</bdi>` })}
      ${t('sa.by', { u: `<bdi>${esc(r.new_by || '?')}</bdi>`, s: `<bdi>${esc(r.new_on)}</bdi>` })}
      <button type="button" data-sa="back" data-id="${esc(r.id)}">${t('sa.putBack')}</button></li>`).join('')}</ul></details>`;
}

/* ================= the first time ================= */
function lookPart(p) {
  const how = SA_LOOK.how[p.id], n = peerWord(), said = (m) => (m ? esc(msg(m)) : '–');
  if (!p.rows.length) return `<h3>${esc(msg(p.title))}</h3><p class="hint">✓ ${t('sa.already', { n: p.same })}</p>`;
  const way = (id, words, more) => `<label class="check"><input type="radio" name="sa-${esc(p.id)}" data-sa-how="${esc(p.id)}" value="${id}" ${how === id ? 'checked' : ''}>
    <span>${words} <span class="meta">${more}</span></span></label>`;
  const out = (r) => (how === 'here' ? r.here : how === 'there' ? r.there : r.both);
  const lost = p.rows.filter((r) => !out(r)).length;
  return `<h3>${esc(msg(p.title))}</h3><div class="choices" role="radiogroup" aria-label="${esc(msg(p.title))}">
      ${way('both', t('sa.both'), t('sa.bothHint'))}
      ${way('here', t('sa.mine', { n: hereWord() }), p.here ? t('sa.has', { n: p.here }) : t('sa.empty'))}
      ${way('there', t('sa.mine', { n }), p.there ? t('sa.has', { n: p.there }) : t('sa.empty'))}</div>
    ${how && lost ? alertBox('warn', t('sa.lost', { n: lost })) : ''}
    <details data-row-id="look-${esc(p.id)}" ${p.rows.length < 9 ? 'open' : ''}><summary>${t('sa.rows', { n: p.rows.length })}${p.same ? ` · ${t('sa.sameRows', { n: p.same })}` : ''}</summary>
    <table class="t cards sa-look"><thead><tr><th></th><th>${hereWord()}</th><th>${n}</th><th>${t('sa.after')}</th></tr></thead><tbody>
    ${p.rows.map((r) => `<tr><td class="name">${esc(msg(r.name))}${p.id === 'limits' ? `<br><label class="check"><input type="checkbox" data-sa-skip="limits/${esc(r.key)}" ${SA_LOOK.skip.has(`limits/${r.key}`) ? 'checked' : ''}><span>${t('sa.leave')}</span></label>` : ''}</td>
      <td data-l="${esc(SA.here)}"><span>${said(r.here)}</span></td><td data-l="${esc(SA.peer)}"><span>${said(r.there)}${r.secret ? ` <span class="meta">${t('sa.secret')}</span>` : ''}</span></td>
      <td data-l="${t('sa.after')}"><span>${p.id === 'limits' && SA_LOOK.skip.has(`limits/${r.key}`) ? t('sa.ownEach') : !how ? '' : out(r) ? said(out(r)) : `<strong>${t('sa.gone')}</strong>`}</span></td></tr>`).join('')}</tbody></table></details>`;
}
const lookReady = () => SA_LOOK.parts.every((p) => !p.rows.length || SA_LOOK.how[p.id]);
function drawLook() {
  const box = $('saLook'), d = SA_LOOK;
  if (!d) { patch(box, ''); return; }
  if (!d.parts) { patch(box, stateHtml('loading', t('sa.looking', { n: peerWord() }))); return; }
  patchFolds(box, `<div class="sa-choose"><p><strong>${t('sa.choose')}</strong> ${t('sa.chooseHint')}</p>${d.parts.map(lookPart).join('')}
    <div class="btn-line"><button type="button" class="primary" data-sa="go" ${d.busy || !lookReady() ? 'disabled' : ''}>${t('sa.go')}</button>
      <button type="button" data-sa="no" ${d.busy ? 'disabled' : ''}>${t('set.cancel')}</button></div></div>`);
}
async function lookAt(parts) {
  if (SA_LOOK && SA_LOOK.busy) return;
  const mine = SA_LOOK = { parts: null, how: {}, skip: new Set() };
  sayIn('sa', null);
  drawSame();
  try {
    const got = await post('/api/same/look', { parts });
    if (SA_LOOK !== mine) return;
    /* Both put together takes nothing away from either. */
    got.parts.forEach((p) => { mine.how[p.id] = 'both'; });
    Object.assign(mine, got);
  } catch (e) {
    if (SA_LOOK !== mine) return;
    SA_LOOK = null;
    wrongIn('sa', e);
  }
  drawSame();
  if (SA_LOOK) $('saLook').scrollIntoView({ block: 'nearest' });
}
async function sameDo(what, body, said) {
  const got = await post(`/api/same/${what}`, body);
  asking('same');                   // an answer from before comes to nothing
  SA = got.same;
  drawSame();
  sayIn('sa', () => savedBox(said(got)));
}
async function acceptSame(box) {
  const accept = box.checked;
  box.disabled = true;
  try {
    SA = await post('/api/settings/peer/same', { accept });
    asking('same');
    SA_LOOK = null;
    drawSame();
    sayIn('sa', () => savedBox(t('set.saved')));
  } catch (e) { box.checked = !accept; wrongIn('sa', e); }
  box.disabled = false;
}
/** Another setting than the one above: what goes over is shown and not kept. */
async function showOver(box) {
  const accept = box.checked;
  box.disabled = true;
  try {
    await post('/api/settings/peer/view', { accept });
    asking('same');
    if (SA) SA.shows = accept;
    sayIn('sa', () => savedBox(t('set.saved')));
  } catch (e) { box.checked = !accept; wrongIn('sa', e); }
  box.disabled = false;
}
async function chooseSame() {
  const d = SA_LOOK;
  if (!d || d.busy || !lookReady()) return;
  d.busy = true;
  drawLook();
  try {
    const got = await post('/api/same/choose', { token: d.token, how: d.how, skip: [...d.skip] });
    asking('same');
    SA = got.same;
    SA_LOOK = null;
    drawSame();
    sayIn('sa', () => savedBox(t('sa.chosen')));
  } catch (e) {
    d.busy = false;
    drawLook();
    wrongIn('sa', e);
  }
  $('saOut').scrollIntoView({ block: 'nearest' });
}
const talked = (g) => t(g.came || g.went || g.lost ? 'sa.talked' : 'sa.talkedNone', { a: g.came, b: g.went }) + (g.lost ? ` ${t('sa.talkedLost', { n: g.lost })}` : '');

if ($('saList')) {
  $('saCard').addEventListener('change', (e) => {
    if (e.target.id === 'saAccept') { acceptSame(e.target); return; }
    if (e.target.id === 'saShows') { showOver(e.target); return; }
    const part = e.target.closest('[data-sa-part]'), how = e.target.closest('[data-sa-how]'), skip = e.target.closest('[data-sa-skip]');
    if (how) { SA_LOOK.how[how.dataset.saHow] = how.value; drawLook(); }
    if (skip) { SA_LOOK.skip[skip.checked ? 'add' : 'delete'](skip.dataset.saSkip); drawLook(); }
    if (!part) return;
    const id = part.dataset.saPart, on = part.checked;
    part.checked = !on;                 // the card says what is
    if (on) { lookAt([id]); return; }
    const title = esc(msg(SA.parts.find((p) => p.id === id).title));
    askFirst('sa', () => t('sa.askOff', { p: title }), () => sameDo('off', { part: id }, () => t('sa.isOff')), () => t('sa.offYes'), false);
  });
  $('saCard').addEventListener('click', async (e) => {
    const b = e.target.closest('button[data-sa]');
    if (!b) return;
    const { sa, key, whose, id } = b.dataset;
    if (sa === 'all') return void lookAt(saAll());
    if (sa === 'go') return void chooseSame();
    if (sa === 'no') { SA_LOOK = null; drawSame(); return; }
    b.disabled = true;
    try {
      if (sa === 'settle') await sameDo('settle', { key, whose }, () => t('set.saved'));
      if (sa === 'out') await sameDo('leave-out', { key, out: true, whose: '' }, () => t('sa.isLeft'));
      if (sa === 'in') await sameDo('leave-out', { key, out: false, whose }, () => t('set.saved'));
      if (sa === 'back') await sameDo('put-back', { id }, () => t('sa.isBack'));
    } catch (err) { wrongIn('sa', err); }
    b.disabled = false;
    $('saOut').scrollIntoView({ block: 'nearest' });
  });
  $('saNow').addEventListener('click', async () => {
    $('saNow').disabled = true;
    sayIn('sa', () => stateHtml('loading', t('sa.syncing', { n: peerWord() })));
    try { await sameDo('now', {}, talked); } catch (e) { wrongIn('sa', e); loadSame(); }
    $('saNow').disabled = false;
  });
}
async function loadSame() {
  if (!$('saList')) return;
  const current = asking('same');
  if (!SA) $('saList').innerHTML = stateHtml('loading', '', 6);
  try {
    const got = await api('/api/same');
    if (!current()) return;
    SA = got;
    drawSame();
  } catch (e) { if (current() && !SA) $('saList').innerHTML = stateHtml('error', e.message); }
}

/* ================= the other dashboard's version ================= */
let PU = null;
let PU_AWAY = false;
function drawPeerUpdate() {
  const box = $('puBox'), d = PU, p = SET && SET.peer;
  if (!box || !p) return;
  if (p.method !== 'api') { patch(box, ''); return; }
  if (!d) { patch(box, PU_AWAY ? stateHtml('error', t('set.loadFailed', { e: PU_AWAY })) : stateHtml('loading', '', 2)); return; }
  const n = `<bdi>${esc(p.name)}</bdi>`, run = d.run, running = d.pending || (run && run.running);
  const parts = [`<h3>${t('pu.title')}</h3><dl class="kv"><dt>${n}</dt><dd class="mono">${esc(d.there || '–')}</dd><dt>${t('pu.here')}</dt><dd class="mono">${esc(d.here)}</dd></dl>`];
  if (running) {
    parts.push(alertBox('info', `<strong>${t('pu.running', { n })}</strong> ${run && run.stage ? updStage(run.stage) : t('pu.away')}<br>${t('pj.goesOn')}`));
  } else if (run && run.result && (run.version === d.here || d.older)) parts.push(updResult(run));
  if (!running && d.older) {
    parts.push(d.can ? `<div class="btn-line"><button type="button" class="primary" id="puGo">${t('pu.go', { n, v: esc(d.here) })}</button></div>` : '');
  }
  if (!running && d.why && (d.older || !d.there)) parts.push(alertBox('info', esc(msg(d.why))));
  if (!running && !d.older && d.there && !d.why) parts.push(`<p class="hint">${t(d.there === d.here ? 'pu.same' : 'pu.newer', { n })}</p>`);
  parts.push(`<label class="check"><input type="checkbox" id="puAccept" ${d.accepts_here ? 'checked' : ''}><span>${t('pu.accept', { n })}</span></label>`);
  patch(box, parts.join(''));
}
async function loadPeerUpdate() {
  if (!$('puBox') || !SET || SET.peer.method !== 'api') { drawPeerUpdate(); return; }
  const current = asking('peerUpdate');
  const ran = PU && PU.pending;
  try {
    const got = await api('/api/peer/update');
    if (!current()) return;
    PU = got;
    PU_AWAY = false;
  } catch (e) { if (!current()) return; PU_AWAY = e.message || '?'; }
  drawPeerUpdate();
  if (!PU || PU.pending) setTimeout(() => { if (current() && TAB === 'pair') loadPeerUpdate(); }, !PU ? 15000 : PU_AWAY ? 6000 : 3000);
  else if (ran) loadSame();
}
if ($('puBox')) {
  $('puBox').addEventListener('click', (e) => {
    if (!e.target.closest('#puGo')) return;
    const n = `<bdi>${esc(SET.peer.name)}</bdi>`, version = PU.here;
    askFirst('pu', () => t('pu.ask', { n, v: esc(version) }), async () => {
      const got = await post('/api/peer/update', { version });
      PU = { ...PU, pending: true, can: false, run: got.run };
      drawPeerUpdate();
      loadPeerUpdate();
    }, () => t('pu.yes'), false);
  });
  $('puBox').addEventListener('change', async (e) => {
    if (e.target.id !== 'puAccept') return;
    const accept = e.target.checked;
    e.target.disabled = true;
    try {
      SET.peer = await post('/api/settings/peer/updates', { accept });
      PU.accepts_here = accept;
      sayIn('pu', () => savedBox(t('set.saved')));
    } catch (err) { e.target.checked = !accept; wrongIn('pu', err); }
    e.target.disabled = false;
  });
}

/** Paired, or not any more: the cards beside it say something else now. */
function pairingChanged() { SA = SA_LOOK = PU = null; loadSame(); loadPeerUpdate(); }
document.addEventListener('sd:tab', (e) => {
  if (e.detail === 'pair') loadSame(); else SA_LOOK = null;
});
document.addEventListener('sd:redraw', () => { drawSame(); drawPeerUpdate(); });
poll(15000, ['pair'], () => { if (!SA_LOOK) loadSame(); });
if (TAB === 'pair') loadSame();
