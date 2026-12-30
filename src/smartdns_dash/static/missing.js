/* Domains -> Maybe missing: names that users ask for, that do not go through
 * this server, and that sit next to names of the list (missing.py). Nothing is
 * added from here: "Add" fills in the form of the domain list and shows its
 * preview, and that has its own confirmation and backup.
 */
'use strict';

let MM = null, MM_BUSY = false, MM_SAID = '', MM_UNDO = '';
const MM_OPEN = new Set();          // the entries in place of several whose names are shown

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
  /* Who asked: the users, and apart from them the addresses that nobody is
     known for. What was looked at before 1.17.1 has the two as one number. */
  const who = !d.by_user ? t('mm.addresses') : d.apart === false ? t('mm.either') : t('mm.users');
  const asked = (r) => num(r.users) + (r.others ? ` <small title="${esc(t('mm.othersWhy'))}">${esc(t('mm.others', { n: r.others }))}</small>` : '');
  patch($('mmBody'), !d.recording && !d.at ? stateHtml('empty', t('mm.off')) : !d.at ? quietHtml('idle', t('mm.never'))
    : !d.names.length ? quietHtml('ok', t('mm.none')) : `<div class="scroll"><table class="t mm-t"><thead><tr><th>${t('col.name')}</th><th class="num">${who}</th><th class="num">${t('mm.asked')}</th>
      <th class="num">${t('mm.days')}</th><th>${t('mm.group')}</th><th>${t('mm.address')}</th><th></th></tr></thead><tbody>${d.names.map((r) => {
    const word = r.address === true ? t('mm.gets') : r.address === false ? t('mm.getsNone') : t('mm.getsUnknown');
    return `<tr data-row-id="${esc(r.name)}"><td class="name mono" dir="ltr">${esc(r.name)}</td><td class="num" data-l="${esc(who)}">${asked(r)}</td><td class="num" data-l="${esc(t('mm.asked'))}">${num(r.asked)}</td><td class="num" data-l="${esc(t('mm.days'))}">${esc(t('mm.ofDays', { n: r.days, d: d.days }))}</td>
      <td class="phrase">${r.groups.map((g) => groupTag(g)).join(' ')}<small>${esc(msg(r.why))}</small></td>
      <td><span class="${r.address === false ? 'warn-text' : 'meta'}">${word}</span></td><td class="mm-do">${add(r.name, r.groups.length === 1 ? r.groups[0] : '', t('mm.add'))}${READONLY ? '' : `<button class="ghost" data-mm-no="${esc(r.name)}">${t('mm.no')}</button>`}</td></tr>`;
  }).join('')}</tbody></table></div>${mmBroader(d.broader, add)}`);
  $('mmNotCard').classList.toggle('hidden', !d.not_this.length);
  patch($('mmNot'), d.not_this.map((r) => `<li data-row-id="${esc(r.name)}"><bdi class="mono" dir="ltr">${esc(r.name)}</bdi> <span class="meta">${esc(t(r.by ? 'uu.knownBy' : 'uu.knownAt', { u: r.by, t: shortTime(fullTime(r.at, false)) }))}</span>
    ${READONLY ? '' : `<button class="link" data-mm-back="${esc(r.name)}">${t('mm.undo')}</button>`}</li>`).join(''));
}

/** One entry in place of several, after the list: a line each, its names when
 *  it is opened. Those for a whole site are the last, under what that means. */
function mmBroader(all, add) {
  const line = (b) => `<li data-row-id="b ${esc(b.name)}"><details data-mm-broad="${esc(b.name)}"${MM_OPEN.has(b.name) ? ' open' : ''}>
      <summary>${b.root ? '<svg class="i warn-text" aria-hidden="true"><use href="#i-warn"/></svg> ' : ''}<bdi class="mono" dir="ltr">${esc(b.name)}</bdi> <span class="meta">${esc(t('mm.broader', { n: b.covers.length }))}</span> ${groupTag(b.group)}</summary>
      ${nameList(b.covers)}</details>${add(b.name, b.group, t('mm.addBroader'))}</li>`;
  const part = (rows, title, why, cls) => (!rows.length ? '' : `<h3>${esc(title)}</h3><p class="${cls}">${esc(why)}</p><ul class="mm-broad">${rows.map(line).join('')}</ul>`);
  return part(all.filter((b) => !b.root), t('mm.broaderHead'), t('mm.coversMore'), 'hint') + part(all.filter((b) => b.root), t('mm.siteHead'), t('mm.coversSite'), 'warn-text');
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
/* "toggle" does not go up: it is caught on its way down. */
$('tab-missing').addEventListener('toggle', (e) => {
  const name = e.target.dataset.mmBroad;
  if (name === undefined) return;
  if (e.target.open) MM_OPEN.add(name); else MM_OPEN.delete(name);
}, true);
$('mmReload').addEventListener('click', loadMissing);
TAB_LOADERS.missing = () => loadMissing();
document.addEventListener('sd:redraw', drawMissing);
document.addEventListener('sd:said', drawMissing);
