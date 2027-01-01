/* Under each problem: what happened in the hour before it, and what people
 * wrote about it. And planned work: the banner on every place, and its form.
 *
 * The hour is asked for when somebody opens it, once. What is being typed
 * outlives every redraw of the list, and a change of the language.
 */
'use strict';

/* A problem that could not be written yet gets another id when it is: what is
   open or typed under it belongs to pbKey(). */
const pbKey = (e) => `${e.started_at}:${e.fingerprint}`;
/* pbKey => { state: 'loading' | 'no' | 'ok', d, why } */
const BEFORE = new Map();
/* The open parts, 'before' or 'notes' and pbKey. */
const PB_OPEN = new Set();
const PB_DRAFT = new Map();     // pbKey => what is typed as its note
const PB_NO = new Map();        // pbKey => what the server said to a note
let PB_ASK = 0;                 // the note that is about to be removed
let PLANNED = null, PLANNED_NO = '', PLANNED_FORM = false;
const PLANNED_TYPED = { reason: '', minutes: '30' };

/* ================= the hour before ================= */

/** One line for each thing, the last one first: [when, a level or '', html]. */
function beforeLines(d) {
  const quiet = (text) => ` <span class="meta">${esc(text)}</span>`;
  const out = [];
  for (const a of d.changes) {
    const target = a.target || '', said = auditSaid(target, a) || ltr(target);
    const more = auditSaid(a.detail || '', a) || (LANG === 'fa' && a.detail_fa) || a.detail || '';
    const well = ['applied', 'ok', 'kept', 'ran', 'started'].includes(a.outcome);
    out.push([a.ts, well ? '' : 'warn', `<b>${esc(actionWord(a.action))}</b>`
      + (target ? ` ${esc(said)}` : '') + (well ? '' : ` <span class="tag warn">${esc(outcomeWord(a.outcome))}</span>`)
      + quiet(actorWord(a.actor)) + (more && more !== target ? `<div class="meta" title="${esc(a.detail)}">${esc(String(more).slice(0, 200))}</div>` : '')]);
  }
  for (const s of d.starts) out.push([s.started_at, 'warn', `<b>${t('pb.started', { u: mono(s.unit) })}</b>`]);
  for (const [from, to] of d.off) out.push([to, 'warn', t('pb.off', { a: esc(ltr(clock(from))), b: esc(ltr(clock(to))) })]);
  const lv = (e) => (e.severity === 'critical' ? 'bad' : e.severity === 'warning' ? 'warn' : '');
  for (const e of d.problems) {
    if (e.started_at >= d.from) out.push([e.started_at, lv(e), t('pb.began', { p: `<b>${esc(headline(e))}</b>` })]);
    if (e.resolved_at && e.resolved_at <= d.until) out.push([e.resolved_at, 'ok', t('pb.ended', { p: `<b>${esc(headline(e))}</b>` })]);
  }
  for (const p of d.ping) {
    out.push([p.from, p.lost * 2 >= p.sent ? 'bad' : 'warn', t('pb.lost', { t: `<b><bdi>${esc(p.label)}</bdi></b>`, l: p.lost, s: p.sent,
      a: esc(ltr(clock(p.from))), b: esc(ltr(clock(p.until))) })]);
  }
  return out.sort((a, b) => b[0] - a[0]);
}

function beforeHtml(key) {
  const got = BEFORE.get(key);
  if (!got || got.state === 'loading') return `<p class="meta">${t('pb.loading')}</p>`;
  if (got.state === 'no') return `<p class="bad-text" role="alert">${esc(msg(got.why))}</p>`;
  const d = got.d, lines = beforeLines(d);
  const notes = [d.changes_known ? '' : t('pb.tooOld'), d.more ? t('pb.more') : ''].filter(Boolean);
  return (lines.length ? `<ol class="before">${lines.map(([ts, level, html]) => `<li${level ? ` class="lv-${level}"` : ''}>
      <span class="before-at" title="${esc(`${fullTime(ts)} · ${t('pb.earlier', { a: span(d.until - ts) })}`)}">${esc(ltr(clock(ts)))}</span>
      <div>${html}</div></li>`).join('')}</ol>` : d.changes_known ? `<p>${t('pb.nothing')}</p>` : '')
    + notes.map((n) => `<p class="meta">${n}</p>`).join('')
    + `<p class="meta">${t('pb.noCause')}</p>`;
}

/** What a refusal says, in both languages if it has them. */
const whyOf = (e) => e.said || e.message;

async function askBefore(key, id) {
  BEFORE.set(key, { state: 'loading' });
  renderEvents();
  try {
    BEFORE.set(key, { state: 'ok', d: await api(`/api/events/before?id=${id}`) });
  } catch (e) { BEFORE.set(key, { state: 'no', why: whyOf(e) }); }
  renderEvents();
}

/* ================= notes ================= */

function noteHtml(n, e) {
  const earlier = n.started_at !== e.started_at;
  const end = READONLY ? '' : PB_ASK === n.id
    ? `<button class="danger" data-note-drop="${n.id}" data-key="${esc(pbKey(e))}">${t('pb.dropSure')}</button><button data-note-keep="1">${t('set.cancel')}</button>`
    : `<button class="link" data-note-ask="${n.id}">${t('pb.drop')}</button>`;
  return `<li data-row-id="note${n.id}"><div class="note-text">${esc(n.text)}</div>
    <span class="meta">${esc(actorWord(n.author))} · ${timeSpan(fullTime(n.ts, false))}${earlier ? ` · <span class="tag">${t('pb.earlierTime')}</span>` : ''}</span>
    ${end}</li>`;
}

/** What stands under a problem: `open` is one of "Open now", which shows what
 *  was written before without being asked. */
function underProblem(e, open) {
  const notes = ((EVENTS && EVENTS.notes) || {})[e.fingerprint] || [];
  const its = notes.filter((n) => n.started_at === e.started_at);
  const key = pbKey(e), before = PB_OPEN.has(`before ${key}`), all = PB_OPEN.has(`notes ${key}`);
  const shown = all ? notes : open ? notes.slice(0, 2) : [];
  const count = open ? notes.length : its.length;
  const no = PB_NO.get(key);
  const write = READONLY || !all ? '' : `<form class="note-form" data-note-form="${e.id}" data-key="${esc(key)}">
      <label class="meta" for="note${e.id}">${t('pb.write')}</label>
      <textarea id="note${e.id}" rows="2" maxlength="1000" dir="auto" data-note-of="${esc(key)}"></textarea>
      <button class="primary" type="submit">${t('pb.save')}</button></form>`;
  return `<div class="pb-more">
    <div class="btn-line"><button class="link" data-pb="before" data-key="${esc(key)}" data-of="${e.id}" aria-expanded="${before}">${t('pb.before')}</button>
      <button class="link" data-pb="notes" data-key="${esc(key)}" data-of="${e.id}" aria-expanded="${all}">${count ? t('pb.notesN', { n: count }) : t('pb.notes')}</button></div>
    ${before ? `<div class="before-box">${beforeHtml(key)}</div>` : ''}
    ${shown.length ? `<ul class="notes">${shown.map((n) => noteHtml(n, e)).join('')}</ul>` : ''}
    ${all && !notes.length && READONLY ? `<p class="meta">${t('pb.noNotes')}</p>` : ''}${write}
    ${no ? `<p class="bad-text" role="alert">${esc(msg(no))}</p>` : ''}</div>`;
}

/** After each drawing: what was being typed is in its field again. */
function putDrafts() {
  document.querySelectorAll('[data-note-of]').forEach((el) => {
    const text = PB_DRAFT.get(el.dataset.noteOf) || '';
    if (el.value !== text) el.value = text;
  });
}

async function noteDo(key, path, body) {
  PB_NO.delete(key);
  try {
    await api(path, { method: 'POST', body });
    /* What was typed since is the next note. */
    if (body.text && PB_DRAFT.get(key) === body.text) PB_DRAFT.delete(key);
  } catch (e) { PB_NO.set(key, whyOf(e)); }
  PB_ASK = 0;
  await loadEvents();
}

document.addEventListener('input', (e) => {
  const of = e.target.dataset && e.target.dataset.noteOf;
  if (of) PB_DRAFT.set(of, e.target.value);
});
document.addEventListener('submit', async (e) => {
  const of = e.target.dataset && e.target.dataset.noteForm;
  if (!of) return;
  e.preventDefault();
  const b = e.target.querySelector('button');
  if (b.disabled) return;
  b.disabled = true;
  const key = e.target.dataset.key;
  await noteDo(key, '/api/events/note', { id: +of, text: PB_DRAFT.get(key) || '' });
  b.disabled = false;
});
document.addEventListener('click', async (e) => {
  const b = e.target.closest && e.target.closest('[data-pb], [data-note-ask], [data-note-keep], [data-note-drop]');
  if (!b) return;
  if (b.dataset.pb) {
    const { pb, key, of } = b.dataset;
    if (!PB_OPEN.delete(`${pb} ${key}`)) {
      PB_OPEN.add(`${pb} ${key}`);
      if (pb === 'before') { await askBefore(key, +of); return; }
    }
  } else if (b.dataset.noteDrop) {
    b.disabled = true;
    await noteDo(b.dataset.key, '/api/events/note/remove', { id: +b.dataset.noteDrop });
    return;
  } else {
    PB_ASK = +(b.dataset.noteAsk || 0);
  }
  renderEvents();
});

/* ================= planned work ================= */

function drawPlanned() {
  const box = $('plannedBanner'), w = PLANNED;
  box.className = w ? 'banner note' : 'banner hidden';
  patch(box, !w ? '' : `<strong>${t('pw.until', { t: esc(shortTime(fullTime(w.until, false))) })}:</strong>
    <bdi>${esc(w.reason)}</bdi> <span class="meta">(${esc(actorWord(w.by))})</span> — ${t('pw.means')}
    ${READONLY ? '' : `<span class="banner-buttons"><button data-planned="end">${t('pw.end')}</button></span>`}
    ${PLANNED_NO && !PLANNED_FORM ? `<p class="bad-text" role="alert">${esc(msg(PLANNED_NO))}</p>` : ''}`);
  if (READONLY) return;
  $('plannedOpen').textContent = w ? t('pw.reopen') : t('pw.open');
  $('plannedOpen').setAttribute('aria-expanded', String(PLANNED_FORM));
  const choice = (m, words) => `<option value="${m}">${words}</option>`;
  const drawn = $('plannedReason');
  patch($('plannedForm'), !PLANNED_FORM ? '' : `<p class="hint">${t('pw.about')}</p>
    <div class="toolbar"><span class="field"><label for="plannedMinutes">${t('pw.for')}</label>
      <select id="plannedMinutes">${w ? choice(0, t('pw.same', { t: esc(clock(w.until)) })) : ''}${choice(30, t('pw.min', { n: 30 }))}${choice(60, t('pw.hour'))}${choice(120, t('pw.hours', { n: 2 }))}${choice(240, t('pw.hours', { n: 4 }))}</select></span>
      <span class="field pw-why"><label for="plannedReason">${t('pw.why')}</label>
      <input id="plannedReason" type="text" maxlength="200" dir="auto" required placeholder="${esc(t('pw.example'))}"></span>
      <button class="primary" type="submit">${w ? t('pw.change') : t('pw.begin')}</button>
      <button type="button" data-planned="close">${t('set.cancel')}</button></div>
    ${PLANNED_NO ? `<p class="bad-text" role="alert">${esc(msg(PLANNED_NO))}</p>` : ''}`);
  if (PLANNED_FORM) {
    for (const [id, typed] of [['plannedReason', PLANNED_TYPED.reason], ['plannedMinutes', PLANNED_TYPED.minutes]]) {
      if ($(id).value !== typed) $(id).value = typed;
    }
    if (!drawn) $('plannedReason').focus();
  }
}

async function plannedDo(path, body) {
  PLANNED_NO = '';
  try {
    PLANNED = (await api(path, { method: 'POST', body })).planned;
    PLANNED_FORM = false;
  } catch (e) { PLANNED_NO = whyOf(e); }
  drawPlanned();
}

function plannedOf(status) {
  /* A status without the field is of a program that is older than this page. */
  if (!status || status.planned === undefined) return;
  PLANNED = status.planned;
  if (!PLANNED && PLANNED_TYPED.minutes === '0') PLANNED_TYPED.minutes = '30';      // it is over
  drawPlanned();
}
document.addEventListener('sd:status', (e) => plannedOf(e.detail));
document.addEventListener('click', async (e) => {
  const b = e.target.closest && e.target.closest('[data-planned]');
  if (!b) return;
  if (b.dataset.planned === 'end') {
    b.disabled = true;
    await plannedDo('/api/planned/end', {});
    b.disabled = false;
    return;
  }
  PLANNED_FORM = b.dataset.planned === 'open' && !PLANNED_FORM;
  PLANNED_NO = '';
  if (PLANNED_FORM && PLANNED) Object.assign(PLANNED_TYPED, { reason: PLANNED.reason, minutes: '0' });
  drawPlanned();
  if (!PLANNED_FORM) $('plannedOpen').focus();
});
if (!READONLY) {
  $('plannedForm').addEventListener('input', () => {
    PLANNED_TYPED.reason = $('plannedReason').value;
    PLANNED_TYPED.minutes = $('plannedMinutes').value;
  });
  $('plannedForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const b = $('plannedForm').querySelector('button');
    if (b.disabled) return;
    b.disabled = true;
    /* 0: its end stays, which the server knows best. */
    await plannedDo('/api/planned', { minutes: +PLANNED_TYPED.minutes, reason: PLANNED_TYPED.reason });
    b.disabled = false;
  });
}
/* The first status may have come before this script. */
plannedOf(LAST_STATUS);
