/* Domains -> Maybe missing: names that users ask for, that do not go through
 * this server, and that sit next to names of the list (missing.py). Nothing is
 * added from here: "Add" fills in the form of the domain list and shows its
 * preview, and that has its own confirmation and backup.
 */
'use strict';

let MM = null, MM_BUSY = false, MM_SAID = '', MM_UNDO = '';

async function loadMissing() {
  await readList('mm', { path: '/api/missing',
    state: (kind, text) => { MM = null; patch($('mmBody'), stateHtml(kind, text, 6)); },
    show: (d) => { MM = d; drawMissing(); } });
}

function drawMissing() {
  const d = MM;
  if (!d) return;
  if ($('mmLook')) $('mmLook').disabled = MM_BUSY || !d.recording;
  $('mmMeta').textContent = d.at ? t('mm.at', { t: shortTime(fullTime(d.at, false)), n: d.names.length }) : '';
  patch($('mmSaid'), (MM_BUSY ? stateHtml('loading', t('mm.looking')) : '') + (MM_SAID ? `<p class="hint" role="status">${esc(MM_SAID)}${
    MM_UNDO ? ` <button class="link" data-mm-back="${esc(MM_UNDO)}">${t('mm.undo')}</button>` : ''}</p>` : ''));
  const add = (name, group, words) => (READONLY ? '' : `<button class="ghost" data-mm-add="${esc(name)}" data-mm-group="${esc(group)}">${words}</button>`);
  patch($('mmBody'), !d.recording && !d.at ? stateHtml('empty', t('mm.off')) : !d.at ? quietHtml('idle', t('mm.never'))
    : !d.names.length ? quietHtml('ok', t('mm.none')) : `${d.broader.map((b) => `<div class="alert info mm-broad" data-row-id="b ${esc(b.name)}"><div><b>${esc(t('mm.broader', { n: b.covers.length }))}</b> <bdi class="mono" dir="ltr">${esc(b.name)}</bdi>
      <p>${b.covers.map((n) => `<bdi class="mono" dir="ltr">${esc(n)}</bdi>`).join(LIST_COMMA())}</p><p>${esc(t(b.root ? 'mm.coversSite' : 'mm.coversMore', { d: ltr(b.name) }))}</p></div>${add(b.name, b.group, t('mm.addBroader'))}</div>`).join('')}
    <div class="scroll"><table class="t mm-t"><thead><tr><th>${t('col.name')}</th><th class="num">${t(d.by_user ? 'mm.users' : 'mm.addresses')}</th><th class="num">${t('mm.asked')}</th>
      <th class="num">${t('mm.days')}</th><th>${t('mm.group')}</th><th>${t('mm.address')}</th><th></th></tr></thead><tbody>${d.names.map((r) => {
    const word = r.address === true ? t('mm.gets') : r.address === false ? t('mm.getsNone') : t('mm.getsUnknown');
    return `<tr data-row-id="${esc(r.name)}"><td class="name mono" dir="ltr">${esc(r.name)}</td><td class="num" data-l="${esc(t(d.by_user ? 'mm.users' : 'mm.addresses'))}">${num(r.users)}</td><td class="num" data-l="${esc(t('mm.asked'))}">${num(r.asked)}</td><td class="num" data-l="${esc(t('mm.days'))}">${esc(t('mm.ofDays', { n: r.days, d: d.days }))}</td>
      <td class="phrase">${r.groups.map((g) => groupTag(g)).join(' ')}<small>${esc(msg(r.why))}</small></td>
      <td><span class="${r.address === false ? 'warn-text' : 'meta'}">${word}</span></td><td class="mm-do">${add(r.name, r.groups.length === 1 ? r.groups[0] : '', t('mm.add'))}${READONLY ? '' : `<button class="ghost" data-mm-no="${esc(r.name)}">${t('mm.no')}</button>`}</td></tr>`;
  }).join('')}</tbody></table></div>`);
  $('mmNotCard').classList.toggle('hidden', !d.not_this.length);
  patch($('mmNot'), d.not_this.map((r) => `<li data-row-id="${esc(r.name)}"><bdi class="mono" dir="ltr">${esc(r.name)}</bdi> <span class="meta">${esc(t(r.by ? 'uu.knownBy' : 'uu.knownAt', { u: r.by, t: shortTime(fullTime(r.at, false)) }))}</span>
    ${READONLY ? '' : `<button class="link" data-mm-back="${esc(r.name)}">${t('mm.undo')}</button>`}</li>`).join(''));
}

/** The form of the domain list with this name and group, and its preview. */
async function mmAdd(name, group) {
  if (!CHOICE.includes(group)) await loadAllow();      // the list was not open yet
  showTab('allow');
  $('addDomain').value = name;
  $('addNote').value = '';
  addHere(CHOICE.includes(group) ? group : '');
  previewAdd();
}

async function mmSay(path, name, said, undo) {
  MM_SAID = '';
  MM_UNDO = '';
  try {
    await post(path, { name });
    MM_SAID = said;
    MM_UNDO = undo;
  } catch (e) { MM_SAID = e.message; }
  await loadMissing();
  drawMissing();
}

$('tab-missing').addEventListener('click', async (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  const d = b.dataset;
  if (d.mmAdd) mmAdd(d.mmAdd, d.mmGroup);
  else if (d.mmNo) mmSay('/api/missing/not-this', d.mmNo, t('mm.gone', { d: ltr(d.mmNo) }), d.mmNo);
  else if (d.mmBack) mmSay('/api/missing/maybe-this', d.mmBack, t('mm.back', { d: ltr(d.mmBack) }), '');
  else if (b.id === 'mmLook') {
    MM_BUSY = true;
    MM_SAID = MM_UNDO = '';
    drawMissing();
    try { await post('/api/missing/look', {}); } catch (err) { MM_SAID = err.message; }
    MM_BUSY = false;
    await loadMissing();
    drawMissing();
  }
});
$('mmReload').addEventListener('click', loadMissing);
TAB_LOADERS.missing = () => loadMissing();
document.addEventListener('sd:redraw', drawMissing);
document.addEventListener('sd:said', drawMissing);
