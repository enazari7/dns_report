/* The domain lists of the two servers of a pair: the line over the list that
 * says whether they are the same, the dialog that makes them the same, and the
 * steps of a change that goes over both servers.
 *
 * Never both at once: the server does it, one after the other, with minutes in
 * between (turns.py). So a change of both takes about four minutes, and the
 * steps are asked for while it runs. Closing the page or the dialog ends
 * nothing.
 */
'use strict';

/* ================= the steps ================= */
const STEP_MARK = { done: '✓', failed: '✗', now: '●', waits: '○', left: '–' };
/** `now` is the server's clock, which `until` is of. */
function stepsHtml(job, now) {
  return `<ol class="job">${(job.steps || []).map((s) => `<li class="st-${esc(s.state)}"><span aria-hidden="true">${STEP_MARK[s.state] || ''}</span>
    <span>${esc(msg(s.title))}${s.state === 'now' && s.until > now ? ` <span class="meta">${t('pj.more', { a: span(s.until - now) })}</span>` : ''}${
  s.state === 'left' ? ` <span class="meta">${t('pj.left')}</span>` : ''}${s.note ? `<br><span class="meta">${esc(msg(s.note))}</span>` : ''}</span></li>`).join('')}</ol>`;
}
function runningHtml(job, now, away) {
  return `<div class="alert info"><strong>${t('pj.running')}</strong> ${t('pj.goesOn')}${stepsHtml(job, now)}
    ${away ? `<p>${t('pj.away')}</p>` : ''}</div>`;
}
/* The change whose steps are shown where it was started: not over the list too. */
let JOB_SHOWN = '';
/** Shows the steps in `el` until the change is over. Returns what its request
 *  would have answered; `lost` if that is not known any more. */
async function followJob(el, job, now = Date.now() / 1000) {
  const id = JOB_SHOWN = job.id;
  drawPairNote();
  for (let away = 0; ;) {
    patch(el, runningHtml(job, now, away > 1));
    await new Promise((ok) => setTimeout(ok, 2000));
    try {
      const got = await api('/api/pair/job');
      away = 0;
      if (!got.job || got.job.id !== id) { job = { steps: [], running: false }; break; }
      [job, now] = [got.job, got.now];
      if (!job.running) break;
    } catch (e) {
      if (++away > 150) break;
    }
  }
  JOB_SHOWN = '';
  loadPairNote();
  return job.result || { ok: false, lost: true, error: job.error, job, now };
}
/** The dashboard was started again meanwhile, or the change stopped before it
 *  could say more: how far it was. */
const lostHtml = (r) => `<div class="alert warn"><strong>${t('pj.lost')}</strong> ${r.error ? esc(msg(r.error)) : t('pj.look')}${stepsHtml(r.job, r.now)}</div>`;

/* ================= the line over the list ================= */
let PAIR_LIST = null;
/** What is known of the two lists now: from this run of the dashboard, else
 *  what the last look by itself found, over a restart too. */
const lastCompared = (c) => (c && c.ts ? c : c && c.auto && c.auto.ts ? c.auto : null);
/** How they differ, in words: only what there is of it. */
function apartWords(c) {
  const some = [c.only_here ? t('pn.here', { n: c.only_here }) : '', c.only_there ? t('pn.there', { n: c.only_there }) : '',
    c.regrouped ? t('pn.groups', { n: c.regrouped }) : ''].filter(Boolean);
  return some.length ? some.join(LIST_COMMA()) : t('pn.lines');
}
function pairNoteHtml(d) {
  const n = `<bdi>${esc(d.name)}</bdi>`, job = d.job;
  if (job && job.running) return runningHtml(job, d.now);
  const failed = job && job.ok === false && d.now - job.ended < 3600
    ? `<div class="alert warn"><strong>${t('pj.failed')}</strong> ${job.error ? esc(msg(job.error)) : ''}
      <details><summary>${t('pj.steps')}</summary>${stepsHtml(job, d.now)}</details></div>` : '';
  const c = lastCompared(d.compared);
  const button = d.paired ? `<button type="button" id="pairSame">${t('pn.make')}</button>` : `<a class="link" href="#peer">${t('tab.peer')}</a>`;
  if (!d.compared) return failed;
  if (!c || c.stale || c.unknown) return `${failed}<p class="meta">${t('pn.notYet', { n })} ${button}</p>`;
  const at = timeSpan(fullTime(c.ts));
  if (c.in_sync && c.same_file) return `${failed}<p class="meta pair-same">✓ ${t('pn.same', { n, t: at })}</p>`;
  return `${failed}<div class="alert warn pair-differ"><div><strong>${t('pn.differ', { n })}</strong> ${apartWords(c)}.
    <span class="meta">${t('pn.at', { t: at })}</span></div> ${button}</div>`;
}
function drawPairNote() {
  const box = $('pairNote'), d = PAIR_LIST;
  if (!box || !d) return;
  patch(box, d.job && d.job.id === JOB_SHOWN && JOB_SHOWN ? '' : pairNoteHtml(d));
}
async function loadPairNote() {
  if (READONLY || !$('pairNote')) return;
  const current = asking('pairNote');
  let got;
  try { got = await api('/api/pair/list'); } catch (e) { return; }
  if (!current()) return;
  const ran = PAIR_LIST && PAIR_LIST.job && PAIR_LIST.job.running;
  PAIR_LIST = got;
  drawPairNote();
  if (got.job && got.job.running) setTimeout(() => { if (current()) loadPairNote(); }, 2000);
  else if (ran && TAB === 'allow') loadAllow();
}
if ($('pairNote')) $('pairNote').addEventListener('click', (e) => { if (e.target.closest('#pairSame')) openSync('push'); });

/* ================= making the two the same ================= */
let SYNC_PLAN = null;
const syncWay = () => ($('syncPull').checked ? 'pull' : 'push');
function drawSyncWays(name) {
  const n = `<bdi>${esc(name)}</bdi>`;
  patch($('syncPushWord'), t('sync.push', { n }));
  patch($('syncPullWord'), t('sync.pull', { n }));
}

function syncLine(x) {
  const cls = x.kind === 'start' ? 'add name' : x.kind === 'stop' ? 'del name'
    : x.kind === 'text' ? 'txt' : x.sign === '@' ? 'hunk' : '';
  return `<span class="${cls}">${esc(x.sign + x.text)}</span>`;
}

function renderSync(p) {
  SYNC_PLAN = p;
  const parts = [];
  if (p.blockers && p.blockers.length) {
    parts.push(`<div class="alert warn">${p.blockers.map((b) => esc(msg(b))).join('<br>')}</div>`);
    $('syncOut').innerHTML = parts.join('');
    return;
  }
  const n = `<bdi>${esc(p.target)}</bdi>`;
  parts.push('<div class="pills">' +
    `<span class="pill ok">${t('sync.start', { c: p.start.length, s: n })}</span>` +
    `<span class="pill bad">${t('sync.stop', { c: p.stop.length, s: n })}</span>` +
    `<span class="pill">${t('sync.other', { c: p.other })}</span></div>`);
  const c = p.counts;
  parts.push(`<p class="meta">${t('sync.counts', { s: n, a: c.target_lines, b: c.target_names,
    c: c.source_lines, d: c.source_names })}</p>`);
  for (const w of p.warnings || []) parts.push(`<div class="alert warn">${esc(msg(w))}</div>`);
  parts.push(`<pre class="diff" dir="ltr">${p.lines.map(syncLine).join('\n')}</pre>`);
  parts.push(`<div class="alert ${p.names_same ? 'info' : 'warn'}">${t(p.names_same ? 'sync.willNot' : 'sync.willRestart', { s: n })}</div>`);
  if (p.restarts_always) parts.push(`<div class="alert warn">${t('mirror.restartsThere', { v: esc(p.their_version || '?') })}</div>`);
  parts.push(`<div class="toolbar"><div class="field">
      <label for="syncConfirm">${t('sync.confirm', { s: n })}</label>
      <input id="syncConfirm" type="text" size="18" dir="ltr" autocomplete="off" data-writes></div>` +
    (p.shrink ? `<div class="field"><label for="syncShrink">${t('sync.shrinkConfirm',
      { w: `<code>${esc(p.shrink_word)}</code>` })}</label>
      <input id="syncShrink" type="text" size="10" dir="ltr" autocomplete="off" data-writes></div>` : '') +
    `<button id="syncGo" class="danger" data-writes disabled>${t('sync.go', { s: n })}</button></div>
    <div id="syncResult"></div>`);
  keepTyped($('syncOut'), () => { $('syncOut').innerHTML = parts.join(''); });
  const ready = () => {
    $('syncGo').disabled = !!p.busy || $('syncConfirm').value.trim() !== p.target
      || (p.shrink && $('syncShrink').value.trim() !== p.shrink_word);
  };
  $('syncConfirm').addEventListener('input', ready);
  if (p.shrink) $('syncShrink').addEventListener('input', ready);
  ready();
  $('syncGo').addEventListener('click', applySync);
  applyRole();
}

async function previewSync() {
  if (SYNC_PLAN && SYNC_PLAN.busy) return;
  const current = asking('sync');
  SYNC_PLAN = null;
  $('syncOut').innerHTML = stateHtml('loading', t('sync.reading'));
  try {
    const p = await api('/api/peer/sync/preview', {
      method: 'POST', body: { direction: syncWay() } });
    if (current()) renderSync(p);
  } catch (e) {
    if (current()) $('syncOut').innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
  }
}

async function applySync() {
  const p = SYNC_PLAN;
  if (!p || p.busy) return;
  p.busy = true;
  $('syncGo').disabled = true;
  /* The other way would take this preview, and with it the result, away. */
  $('syncPush').disabled = $('syncPull').disabled = true;
  $('syncResult').innerHTML = `<div class="alert info">${p.names_same ? t('sync.writing') : t('sync.running')}</div>`;
  try {
    let r = await api('/api/peer/sync/apply', { method: 'POST', body: {
      token: p.token, confirm: $('syncConfirm').value.trim(),
      shrink: p.shrink ? $('syncShrink').value.trim() : '' } });
    if (r.running) r = await followJob($('syncResult'), r.job);
    const n = `<bdi>${esc(p.target)}</bdi>`;
    $('syncResult').innerHTML = r.lost ? lostHtml(r) : outcomeHtml(r.ok, `<strong>${r.ok ? t('sync.done', { s: n }) : t('sync.failed')}</strong>
      ${r.error ? esc(msg(r.error)) : ''}
      ${r.told === false ? '<br>' + t('sync.notTold') : ''}${r.dns ? `<br>${esc(msg(r.dns))}` : ''}
      <ul>${stepList(r.steps)}</ul>`, r.outcome === 'refused' ? 'warn' : 'error');
    SYNC_PLAN = null;
    loadChanges();
    loadPairNote();
    if (TAB === 'allow') { loadAllow(); loadLast(); }
  } catch (e) {
    p.busy = false;
    $('syncResult').innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
    wrongWord($('syncConfirm'), p.target);
    $('syncGo').disabled = false;
  } finally {
    $('syncPush').disabled = $('syncPull').disabled = false;
  }
}

/** The dialog, from wherever it is asked for. While a change is being written
 *  it shows that one. */
function openSync(direction) {
  const box = $('syncBox');
  drawSyncWays((PAIR_LIST && PAIR_LIST.name) || PEER_NAME);
  if (box.showModal && !box.open) box.showModal();
  if (SYNC_PLAN && SYNC_PLAN.busy) return;
  $('syncPush').checked = direction !== 'pull';
  $('syncPull').checked = direction === 'pull';
  previewSync();
}
$('syncOpen').addEventListener('click', () => openSync('push'));
['syncPush', 'syncPull'].forEach((id) => $(id).addEventListener('change', previewSync));
$('syncClose').addEventListener('click', () => $('syncBox').close());

/** This server's list alone was changed: is the other one's different now?
 *  Then the way to make it the same: the dialog, with its own preview and
 *  name to type. Nothing is written from here. */
async function offerSync(id, r) {
  if (!r.ok || !r.can_sync) return;
  const n = PEER_NAME;
  $(id).insertAdjacentHTML('beforeend', `<div id="${id}Sync">${stateHtml('loading', t('sync.looking', { n }))}</div>`);
  const out = $(id + 'Sync');   // this one, whatever is previewed meanwhile
  let d = null, w = '';
  try { d = await api('/api/peer/diff'); } catch (e) { w = e.message; }
  loadPairNote();
  if (d && d.in_sync && sameFile(d)) {
    out.innerHTML = `<div class="alert ok">${esc(t('sync.nowSame', { n }))}</div>`;
    return;
  }
  const now = !d ? t('sync.nowUnknown', { n, w }) : d.in_sync ? t('sync.nowNames', { n }) : t('sync.nowDiffers', { n });
  out.innerHTML = `<div class="alert warn">${esc(now)}
    <button id="${id}SyncGo" class="ghost">${esc(t('sync.offer'))}</button></div>`;
  const go = $(id + 'SyncGo');
  if (go) go.addEventListener('click', () => openSync('push'));
}

document.addEventListener('sd:tab', (e) => { if (String(e.detail).split(/[/?]/)[0] === 'allow') loadPairNote(); });
document.addEventListener('sd:redraw', () => {
  drawPairNote();
  drawSyncWays((PAIR_LIST && PAIR_LIST.name) || PEER_NAME);
  if (SYNC_PLAN && !SYNC_PLAN.busy) renderSync(SYNC_PLAN);
});
poll(60000, ['allow'], loadPairNote);
if (TAB === 'allow') loadPairNote();
