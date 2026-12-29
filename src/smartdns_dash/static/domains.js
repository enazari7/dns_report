/* Domains > Domain list: the list in its groups, or flat; choosing names and
 * moving them to a group; another name for a group; groups suggested for names
 * without one; taking the list out as a file; and "Back up now",
 * which is in Backups too.
 *
 * What is read (ALLOW) and what is changed (preview(), applyPlan()) is in
 * app.js. Nothing here writes to the list by itself: the buttons ask for a
 * preview, as everywhere.
 */
'use strict';

/* What is open and how it is shown. The choice of the two views is the
   browser's; what is open is not kept: the list begins folded. */
const DL = { view: prefs.get('sd_domains_view') === 'flat' ? 'flat' : 'groups',
  open: new Set(), find: '', shut: new Set(), offOnly: false,
  said: { group: null, html: '' },         // what came of the last export of one group
  pick: false, picked: new Set(),          // choosing names to move, and those chosen
  rename: null,                            // { group, to }: the form that is open, and what is typed
  hints: null };                           // { data, error, ticked }: suggested groups, when open

/* ---------- what is found ---------- */
/** For comparing: small letters, and the two Arabic letters that a Persian
 *  keyboard writes another way. As long as what goes in. */
function fold(s) {
  const low = String(s || '').replace(/ي/g, 'ی').replace(/ك/g, 'ک');
  return [...low].map((c) => (c.toLowerCase().length === c.length ? c.toLowerCase() : c)).join('');
}
/** A group's name for people. The stored one stays as it is. */
const groupWords = (name) => String(name).replace(/-/g, ' ').trim() ? String(name).replace(/-/g, ' ') : String(name);
/** The comment without the group's marker, which the page says itself. */
const plainComment = (c) => String(c || '').replace(/@group\s+[A-Za-z0-9._-]{1,40}/g, '').replace(/\s+/g, ' ').trim();

/** `text` as HTML, with what was looked for marked. */
function found(text, find) {
  const s = String(text || ''), low = fold(s);
  if (!find) return esc(s);
  let out = '', at = 0;
  for (let i = low.indexOf(find); i >= 0; i = low.indexOf(find, at)) {
    out += `${esc(s.slice(at, i))}<mark>${esc(s.slice(i, i + find.length))}</mark>`;
    at = i + find.length;
  }
  return out + esc(s.slice(at));
}

/** The groups of the list, each once however often it is in the file, and
 *  first what is in none (`name` ''). By name, in themselves too. */
function groupsOf(d) {
  const all = new Map();
  const add = (e, off) => {
    const name = e.group || '';
    if (!all.has(name)) all.set(name, { name, rows: [], on: 0, off: 0 });
    const g = all.get(name);
    g.rows.push({ ...e, off, comment: plainComment(e.comment) });
    if (off) g.off++; else g.on++;
  };
  (d.entries || []).forEach((e) => add(e, false));
  (d.disabled || []).forEach((e) => add(e, true));
  const by = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  all.forEach((g) => g.rows.sort((a, b) => by(a.suffix, b.suffix)));
  return [...all.values()].sort((a, b) => by(a.name, b.name));
}
/** What of them is shown: with "only switched off", and for a search. A group
 *  whose own name fits is shown whole. */
function shownGroups(groups) {
  const find = DL.find, words = find.replace(/-/g, ' ');
  return groups.map((g) => {
    const rows = DL.offOnly ? g.rows.filter((r) => r.off) : g.rows;
    const named = !!find && !!g.name && [groupWords(g.name), saidOf(g.name).en, saidOf(g.name).fa].some((n) => fold(n).includes(words));
    return { ...g, named, rows: !find || named ? rows
      : rows.filter((r) => r.suffix.includes(find) || fold(r.comment).includes(find)) };
  }).filter((g) => g.rows.length);
}
const isOpen = (name) => (DL.find ? !DL.shut.has(name) : DL.open.has(name));

/* ---------- drawn ---------- */
const chevron = '<svg class="i dl-chev" aria-hidden="true" viewBox="0 0 24 24"><path d="m9 6 6 6-6 6"/></svg>';

function dlRow(r) {
  const act = r.off ? `<button class="ghost" ${WRITES} data-en="${esc(r.suffix)}">${t('groups.enableOne')}</button>`
    : `<button class="ghost" ${WRITES} data-dis="${esc(r.suffix)}">${t('allow.disableBtn')}</button>`;
  const what = `<bdi class="mono" title="${esc(t('dl.line', { n: r.lineno }))}">${found(r.suffix, DL.find)}</bdi>${
    r.off ? ` <span class="tag warn">${t('groups.off')}</span>` : ''}${
    r.comment ? ` <span class="dl-note" dir="auto">${found(r.comment, DL.find)}</span>` : ''}`;
  if (DL.pick) return `<li class="${r.off ? 'off' : ''}"><label class="dl-pick">${pickBox(r)}<span class="dl-what">${what}</span></label></li>`;
  return `<li class="${r.off ? 'off' : ''}"><div class="dl-what">${what}</div>${act}</li>`;
}
/** While names are chosen a row has a box instead of its button. */
const pickBox = (r) => `<input type="checkbox" data-pick="${esc(r.suffix)}"${DL.picked.has(r.suffix) ? ' checked' : ''}>`;
const pickAll = (rows) => `<label class="dl-pick"><input type="checkbox" data-pickall="1"${
  rows.every((r) => DL.picked.has(r.suffix)) ? ' checked' : ''}><span>${t('dl.pickAll', { n: rows.length })}</span></label>`;
function dlInside(g) {
  const tools = [];
  if (DL.pick) tools.push(pickAll(g.rows));
  else if (g.name) {
    const act = !g.on ? 'group-enable' : 'group-disable';
    tools.push(`<button class="ghost" ${WRITES} data-grp="${esc(g.name)}" data-act="${act}">${g.on ? t('dl.turnOff') : t('dl.turnOn')}</button>`);
    if (!READONLY) tools.push(`<button class="ghost" data-here="${esc(g.name)}">${t('dl.addHere')}</button>`);
    if (!READONLY && g.on) tools.push(`<button class="ghost" data-export="names" data-of="${esc(g.name)}">${t('dl.exportGroup')}</button>`);
    if (!READONLY) tools.push(`<button class="ghost" data-rename="${esc(g.name)}">${t('dl.rename')}</button>`);
    if (groupWords(g.name) !== g.name) tools.push(`<span class="meta">${t('dl.stored', { n: `<bdi class="mono" dir="ltr">${esc(g.name)}</bdi>` })}</span>`);
  } else {
    tools.push(`<span class="meta">${t('dl.noneHint')}</span>`);
    if (!READONLY) tools.push(`<button class="ghost" data-suggest="1" aria-expanded="${!!DL.hints}">${DL.hints ? t('dl.suggestEnd') : t('dl.suggest')}</button>`);
  }
  const more = DL.pick ? '' : !g.name ? hintsHtml() : DL.rename && DL.rename.group === g.name ? renameHtml(g) : '';
  return `<div class="dl-tools">${tools.join('')}</div>${more}<div class="dl-said" role="status">${DL.said.group === g.name ? DL.said.html : ''}</div><ul class="dl-names">${g.rows.map(dlRow).join('')}</ul>`;
}
function dlGroup(g, i) {
  const open = isOpen(g.name), said = [];
  if (g.name && !g.on) said.push(`<span class="tag warn">${t('groups.off')}</span>`);
  else if (g.off) said.push(`<span class="tag warn">${t('dl.someOff', { n: g.off })}</span>`);
  const n = DL.find || DL.offOnly ? g.rows.length : g.on || g.off;
  return `<section class="dl-g${g.name ? '' : ' none'}${open ? ' open' : ''}" data-group="${esc(g.name)}">
    <button class="dl-h" data-fold="${esc(g.name)}" aria-expanded="${open}" aria-controls="dlIn${i}">${chevron}
      <bdi class="dl-name">${g.name ? found(groupWords(g.name), g.named ? DL.find.replace(/-/g, ' ') : '') : t('dl.none')}</bdi>${
        groupCalled(g.name) ? `<bdi class="dl-called">${found(groupCalled(g.name), g.named ? DL.find : '')}</bdi>` : ''}
      ${said.join(' ')} <span class="dl-n">${num(n)}</span></button>
    <div class="dl-in" id="dlIn${i}">${open ? dlInside(g) : ''}</div></section>`;
}
function dlFlat(rows) {
  return `${DL.pick ? `<div class="dl-tools">${pickAll(rows)}</div>` : ''}<table class="t"><thead><tr><th>#</th><th class="wide">${t('col.suffix')}</th><th>${t('dl.group')}</th>
    <th class="wide">${t('col.comment')}</th><th></th></tr></thead><tbody>${rows.map((r) => `<tr class="${r.off ? 'off' : ''}">
    <td>${r.lineno}</td><td class="name">${DL.pick ? `<label class="dl-pick">${pickBox(r)}<span>${found(r.suffix, DL.find)}</span></label>` : found(r.suffix, DL.find)}</td>
    <td class="dl-of"><bdi>${found(groupWords(r.group || ''), DL.find.replace(/-/g, ' '))}</bdi>${groupCalled(r.group) ? ` <bdi class="dl-called">${esc(groupCalled(r.group))}</bdi>` : ''}</td>
    <td class="name">${found(r.comment, DL.find)}</td>
    <td>${DL.pick ? (r.off ? `<span class="tag warn">${t('groups.off')}</span>` : '') : r.off ? `<button class="ghost" ${WRITES} data-en="${esc(r.suffix)}">${t('groups.enableOne')}</button>`
    : `<button class="ghost" ${WRITES} data-dis="${esc(r.suffix)}">${t('allow.disableBtn')}</button>`}</td></tr>`).join('')}</tbody></table>`;
}

/* ---------- another name for a group (admins) ---------- */
const sizeOf = (g) => g.on + g.off;
/** As the server stores it (domains.group_key). */
const groupKey = (s) => String(s || '').trim().replace(/\s+/g, '-').toLowerCase();
function renameSays() {
  const { group, to } = DL.rename, key = groupKey(to);
  if (!key) return t('dl.renameHint');
  if (key === group) return t('dl.renameSame');
  const there = DL_GROUPS.find((g) => g.name === key), mine = DL_GROUPS.find((g) => g.name === group);
  return there && mine ? t('dl.renameMerge', { g: ltr(groupWords(key)), a: num(sizeOf(mine)), b: num(sizeOf(there)) }) : t('dl.renameHint');
}
function renameHtml(g) {
  return `<div class="dl-sub"><div class="dl-line"><label for="dlRename">${t('dl.renameTo')}</label>
    <input id="dlRename" type="text" maxlength="40" dir="ltr" autocomplete="off" list="dlNames" value="${esc(DL.rename.to)}" title="${esc(t('dl.addNewHint'))}">
    <datalist id="dlNames">${DL_GROUPS.filter((x) => x.name && x.name !== g.name).map((x) => `<option value="${esc(x.name)}"></option>`).join('')}</datalist>
    <button class="primary" data-renamego="1">${t('dl.renameGo')}</button><button class="link" data-renameend="1">${t('dl.renameEnd')}</button></div>
    <p class="meta" id="dlRenameSays" role="status">${esc(renameSays())}</p></div>`;
}
async function previewRename() {
  const { group, to } = DL.rename;
  if (!groupKey(to) || groupKey(to) === group) { $('dlRename').focus({ preventScroll: true }); shake($('dlRename')); return; }
  await preview('group-rename', group, '', { group: to });
  if (LAST_PLAN && LAST_PLAN.target === groupKey(to)) LAST_PLAN.renames = group;
  $('planBox').scrollIntoView({ block: 'nearest' });
}

/* ---------- groups suggested for names without one (admins) ---------- */
const hintGo = (n) => (n ? t('dl.suggestGo', { n: num(n) }) : t('dl.suggestGo0'));
function hintsHtml() {
  const h = DL.hints;
  if (!h) return '';
  if (!h.data) return `<div class="dl-sub">${stateHtml(h.error ? 'error' : 'loading', h.error || t('dl.suggestWait'))}</div>`;
  const d = h.data, given = d.groups.reduce((n, g) => n + g.names.length, 0), rest = d.without - d.shared - given;
  const said = [given && rest ? t('dl.suggestRest', { n: num(rest) }) : '', d.shared ? t('dl.suggestShared', { n: num(d.shared) }) : ''].filter(Boolean);
  return `<div class="dl-sub"><p class="meta">${t(given ? 'dl.suggestHow' : 'dl.suggestNone')}</p>${d.groups.map((g) => {
    const n = g.names.filter((x) => h.ticked.has(x.suffix)).length;
    return `<fieldset class="dl-hint" data-into="${esc(g.group)}"><legend>${t('dl.suggestTo', { g: groupName(g.group) })}</legend>
      <ul>${g.names.map((x) => `<li><label class="dl-pick"><input type="checkbox" data-hint="${esc(x.suffix)}"${h.ticked.has(x.suffix) ? ' checked' : ''}>
        <span class="dl-what"><bdi class="mono">${esc(x.suffix)}</bdi>${x.off ? ` <span class="tag warn">${t('groups.off')}</span>` : ''}
        <span class="dl-why">${x.why.map((w) => esc(msg(w))).join(LIST_COMMA())}</span></span></label></li>`).join('')}</ul>
      <button data-hintgo="${esc(g.group)}"${n ? '' : ' disabled'}>${hintGo(n)}</button></fieldset>`;
  }).join('')}${said.length ? `<p class="meta">${said.join(' ')}</p>` : ''}</div>`;
}
async function loadHints() {
  const current = asking('hints'), was = DL.hints;
  if (!was) return;
  let data = null, error = '';
  try {
    data = await api('/api/domains/suggestions');
    error = data.error || '';
  } catch (e) { error = e.message; }
  if (!current() || !DL.hints) return;
  /* What was ticked and is still suggested stays so. */
  const there = new Set(error ? [] : data.groups.flatMap((g) => g.names.map((x) => x.suffix)));
  DL.hints = { data: error ? null : data, error, ticked: new Set([...was.ticked].filter((x) => there.has(x))) };
  drawAllow();
}
async function previewHints(group) {
  const g = DL.hints.data.groups.find((x) => x.group === group);
  const names = g.names.map((x) => x.suffix).filter((x) => DL.hints.ticked.has(x));
  if (!names.length) return;
  await preview('move', '', '', { names, group });
  $('planBox').scrollIntoView({ block: 'nearest' });
}
/** After a change that worked, before the list is read again. */
function listChanged(p) {
  if (p.action !== 'group-rename') return;
  if (DL.open.delete(p.renames)) DL.open.add(p.target);
  /* Not the form of another group, that was opened meanwhile. */
  if (DL.rename && DL.rename.group === p.renames) DL.rename = null;
}

let DL_GROUPS = [];             // of the list that was read last
function renderAllow() {
  const why = ALLOW ? ALLOW.error : ALLOW_ERROR, box = $('allowBody');
  /* Not read yet, or not readable, is not an empty list. */
  $('dlBar').classList.toggle('hidden', !ALLOW || !!why);
  if (!ALLOW || why) {
    DL_GROUPS = [];
    box.innerHTML = stateHtml(why ? 'error' : 'loading', why);
    return;
  }
  const find = fold($('allowFilter').value.trim());
  if (find !== DL.find) { DL.find = find; DL.shut.clear(); }
  DL_GROUPS = groupsOf(ALLOW);
  const named = DL_GROUPS.filter((g) => g.name).length;
  const off = DL_GROUPS.reduce((n, g) => n + g.off, 0);
  if (!off) DL.offOnly = false;
  /* A list without groups is a flat one, whatever was chosen for the others. */
  const flat = DL.view === 'flat' || !named;
  const shown = shownGroups(DL_GROUPS);
  const count = shown.reduce((n, g) => n + g.rows.length, 0);

  $('dlViews').classList.toggle('hidden', !named);
  $('dlViews').querySelectorAll('button').forEach((b) => {
    const on = b.dataset.view === (flat ? 'flat' : 'groups');
    b.classList.toggle('active', on);
    b.setAttribute('aria-pressed', String(on));
  });
  const none = DL_GROUPS.find((g) => !g.name && g.on);
  $('dlSays').textContent = find ? t('dl.found', { n: count, a: DL_GROUPS.reduce((n, g) => n + g.rows.length, 0) })
    : !named ? t('groups.none')
      : t('dl.says', { g: named }) + (none ? LIST_COMMA() + t('dl.saysNone', { n: none.on }) : '');
  $('dlOff').classList.toggle('hidden', !off);
  $('dlOff').textContent = t('dl.offOnly', { n: off });
  $('dlOff').setAttribute('aria-pressed', String(DL.offOnly));
  const all = shown.length > 0 && shown.every((g) => isOpen(g.name));
  $('dlAll').classList.toggle('hidden', flat || !shown.length);
  $('dlAll').textContent = all ? t('dl.closeAll') : t('dl.openAll');
  $('dlAll').dataset.open = all ? '' : '1';
  const have = new Set(DL_GROUPS.flatMap((g) => g.rows.map((r) => r.suffix)));
  DL.picked.forEach((n) => { if (!have.has(n)) DL.picked.delete(n); });
  drawPicked();

  if (!shown.length) {
    box.innerHTML = find ? quietHtml('idle', t('allow.noneMatch'), `<button class="link" data-next="allowFilter" data-clear="1">${t('next.clear')}</button>`)
      : quietHtml('idle', t('allow.none'), READONLY ? '' : `<button class="link" data-next="addDomain">${t('next.add')}</button>`);
  } else if (flat) {
    /* In the order of the file. What is switched off only when asked for. */
    const rows = shown.flatMap((g) => g.rows).filter((r) => DL.offOnly || find || !r.off).sort((a, b) => a.lineno - b.lineno);
    box.innerHTML = rows.length ? dlFlat(rows) : quietHtml('idle', t('allow.none'));
  } else box.innerHTML = `<div class="dl-groups">${shown.map(dlGroup).join('')}</div>`;
  if (READONLY) applyRole();             // says on the buttons why they are off
}
const drawAllow = () => keepFocus($('allowBody'), renderAllow);

$('allowFilter').addEventListener('input', renderAllow);
$('allowReload').addEventListener('click', loadAllow);
$('dlViews').addEventListener('click', (e) => {
  const b = e.target.closest('[data-view]');
  if (!b) return;
  DL.view = b.dataset.view;
  prefs.set('sd_domains_view', DL.view);
  renderAllow();
});
$('dlOff').addEventListener('click', () => { DL.offOnly = !DL.offOnly; renderAllow(); });
$('dlAll').addEventListener('click', () => {
  const open = $('dlAll').dataset.open === '1';
  shownGroups(DL_GROUPS).forEach((g) => {
    const set = DL.find ? DL.shut : DL.open;
    if (open === !DL.find) set.add(g.name); else set.delete(g.name);
  });
  renderAllow();
});
function toggleGroup(name) {
  const set = DL.find ? DL.shut : DL.open;
  if (set.has(name)) set.delete(name); else set.add(name);
  drawAllow();
}
$('allowBody').addEventListener('click', async (e) => {
  const b = e.target.closest && e.target.closest('button');
  if (!b || b.disabled) return;
  const d = b.dataset;
  if (d.fold !== undefined) toggleGroup(d.fold);
  else if (d.here) addHere(d.here);
  else if (d.rename) {
    DL.rename = DL.rename && DL.rename.group === d.rename ? null : { group: d.rename, to: '' };
    renderAllow();
    if (DL.rename) $('dlRename').focus({ preventScroll: true });
  } else if (d.renamego) previewRename();
  else if (d.renameend) { DL.rename = null; renderAllow(); }
  else if (d.suggest) {
    DL.hints = DL.hints ? null : { data: null, error: '', ticked: new Set() };
    drawAllow();
    loadHints();
  } else if (d.hintgo) previewHints(d.hintgo);
  else if (d.export) exportList(d.export, d.of, (html) => {
    /* The list may have been drawn again since. */
    DL.said = { group: d.of, html };
    const at = [...$('allowBody').querySelectorAll('.dl-g')].find((g) => g.dataset.group === d.of);
    if (at && at.querySelector('.dl-said')) at.querySelector('.dl-said').innerHTML = html;
  }, b);
  else if (d.dis || d.en || d.grp) {
    preview(d.grp ? d.act : d.dis ? 'disable' : 'enable', d.grp || d.dis || d.en, d.en ? '' : t('allow.disableNote'));
    $('planBox').scrollIntoView({ block: 'nearest' });
  }
});

/* ---------- the group of a new name ---------- */
const NEW_GROUP = '+';          // no group can be called that
let CHOICE = [];                // the groups of the last list that could be read
function drawGroupChoice() {
  const box = $('addGroup'), was = box.value;
  if (ALLOW && !ALLOW.error) CHOICE = DL_GROUPS.filter((g) => g.name).map((g) => g.name);
  box.innerHTML = `<option value="">${t('dl.addNone')}</option><option value="${NEW_GROUP}">${t('dl.addNew')}</option>`
    + CHOICE.map((g) => `<option value="${esc(g)}">${esc(groupCalled(g) ? groupText(g) : ltr(groupWords(g)))}</option>`).join('');
  box.value = was === NEW_GROUP || CHOICE.includes(was) ? was : '';
  $('addGroupNew').classList.toggle('hidden', box.value !== NEW_GROUP);
  drawMoveChoice();
}
/** The form for a new name, with this group chosen in it. */
function addHere(group) {
  $('addGroup').value = group;
  $('addGroupNew').classList.add('hidden');
  $('addDomain').scrollIntoView({ block: 'center' });
  $('addDomain').focus({ preventScroll: true });
}
$('addGroup').addEventListener('change', () => {
  const fresh = $('addGroup').value === NEW_GROUP;
  $('addGroupNew').classList.toggle('hidden', !fresh);
  if (fresh) $('addGroupNew').focus({ preventScroll: true });
});
/** { group } for the preview, or null: a new group without a name. */
function chosenGroup() {
  const v = $('addGroup').value || '';
  if (v !== NEW_GROUP) return { group: v };
  const name = $('addGroupNew').value.trim();
  return name ? { group: name } : null;
}
function previewAdd() {
  if ($('addPreview').disabled) return;          // the read-only account
  const more = chosenGroup();
  if (!more) { $('addGroupNew').focus({ preventScroll: true }); shake($('addGroupNew')); return; }
  preview('add', $('addDomain').value.trim(), $('addNote').value, more);
}
$('addPreview').addEventListener('click', previewAdd);
['addDomain', 'addGroupNew', 'addNote'].forEach((id) => {
  $(id).addEventListener('keydown', (e) => { if (e.key === 'Enter') previewAdd(); });
});

/* ---------- moving names to another group (admins) ---------- */
const OUT_OF = '!';             // nor that
function drawPicked() {
  if (READONLY) return;
  const n = DL.picked.size;
  $('dlPick').textContent = DL.pick ? t('dl.pickEnd') : t('dl.pick');
  $('dlPick').setAttribute('aria-pressed', String(DL.pick));
  $('dlMove').classList.toggle('hidden', !DL.pick);
  $('dlPicked').textContent = n ? t('dl.picked', { n }) : t('dl.pickHint');
  $('dlPickNone').classList.toggle('hidden', !n);
  $('dlMoveGo').disabled = !n || !$('dlTo').value;
}
function drawMoveChoice() {
  if (READONLY) return;
  const box = $('dlTo'), was = box.value;
  box.innerHTML = `<option value="">${t('dl.moveWhere')}</option><option value="${NEW_GROUP}">${t('dl.addNew')}</option><option value="${OUT_OF}">${t('dl.moveOut')}</option>`
    + CHOICE.map((g) => `<option value="${esc(g)}">${esc(groupCalled(g) ? groupText(g) : ltr(groupWords(g)))}</option>`).join('');
  box.value = [NEW_GROUP, OUT_OF, ...CHOICE].includes(was) ? was : '';
  $('dlToNew').classList.toggle('hidden', box.value !== NEW_GROUP);
  drawPicked();
}
function pickNone() { DL.picked.clear(); drawAllow(); }
async function previewMove() {
  if ($('dlMoveGo').disabled) return;
  const to = $('dlTo').value, name = $('dlToNew').value.trim();
  if (to === NEW_GROUP && !name) { $('dlToNew').focus({ preventScroll: true }); shake($('dlToNew')); return; }
  await preview('move', '', '', { names: [...DL.picked], group: to === OUT_OF ? '' : to === NEW_GROUP ? name : to });
  $('planBox').scrollIntoView({ block: 'nearest' });
}
if (!READONLY) {
  $('allowBody').addEventListener('input', (e) => {
    if (e.target.id !== 'dlRename' || !DL.rename) return;
    DL.rename.to = e.target.value;
    $('dlRenameSays').textContent = renameSays();
  });
  $('allowBody').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.id === 'dlRename') previewRename();
  });
  $('allowBody').addEventListener('change', (e) => {
    const d = e.target.dataset || {};
    if (!d.hint || !DL.hints) return;
    if (e.target.checked) DL.hints.ticked.add(d.hint); else DL.hints.ticked.delete(d.hint);
    const box = e.target.closest('.dl-hint'), n = [...box.querySelectorAll('[data-hint]')].filter((b) => b.checked).length;
    const go = box.querySelector('[data-hintgo]');
    go.disabled = !n;
    go.textContent = hintGo(n);
  });
  $('dlPick').addEventListener('click', () => {
    DL.pick = !DL.pick;
    if (!DL.pick) DL.picked.clear();
    drawAllow();
  });
  $('dlPickNone').addEventListener('click', pickNone);
  $('allowBody').addEventListener('change', (e) => {
    const box = e.target;
    if (!box.dataset || !(box.dataset.pick || box.dataset.pickall)) return;
    const of = box.closest('.dl-g') || $('allowBody');
    const boxes = [...of.querySelectorAll('[data-pick]')];
    if (box.dataset.pickall) boxes.forEach((b) => { b.checked = box.checked; });
    boxes.forEach((b) => (b.checked ? DL.picked.add(b.dataset.pick) : DL.picked.delete(b.dataset.pick)));
    of.querySelector('[data-pickall]').checked = boxes.every((b) => b.checked);
    drawPicked();
  });
  $('dlTo').addEventListener('change', () => {
    const fresh = $('dlTo').value === NEW_GROUP;
    $('dlToNew').classList.toggle('hidden', !fresh);
    if (fresh) $('dlToNew').focus({ preventScroll: true });
    drawPicked();
  });
  $('dlMoveGo').addEventListener('click', previewMove);
  $('dlToNew').addEventListener('keydown', (e) => { if (e.key === 'Enter') previewMove(); });
}

/* ---------- files, and a backup now (admins) ---------- */
/** The button is off while it works, and has the keyboard again after. */
function working(button, on) {
  const had = document.activeElement === button;
  button.disabled = on;
  if (on) button.hadFocus = had;
  else if (button.hadFocus && (!document.activeElement || document.activeElement === document.body)) button.focus({ preventScroll: true });
}
/** Ask for a file and save it; `say` gets what came of it, as HTML. */
async function fetchFile(path, body, say, button) {
  working(button, true);
  try {
    const name = await saveFile(await api(path, { method: 'POST', body, raw: true }));
    say(`<p class="meta dl-ok">${t('dl.saved', { n: `<bdi class="mono" dir="ltr">${esc(name)}</bdi>` })}</p>`);
  } catch (e) {
    say(`<div class="alert error">${esc(e.message)}</div>`);
  }
  working(button, false);
}
const exportList = (what, group, say, button) =>
  fetchFile('/api/domains/export', { what, group: group || '' }, say, button);
const putIn = (id) => (html) => { $(id).innerHTML = html; };

if (!READONLY) {
  $('dlCopies').addEventListener('click', (e) => {
    const b = e.target.closest('[data-export]');
    if (b) exportList(b.dataset.export, '', putIn('dlCopiesOut'), b);
  });
  /* The same form in both places: { go, note, out }. */
  [['dlBackup', 'dlBackupNote', 'dlCopiesOut'], ['bkNow', 'bkNowNote', 'bkNowOut']].forEach(([go, note, out]) => {
    const make = async () => {
      if ($(go).disabled) return;
      working($(go), true);
      try {
        const r = await api('/api/backups/make', { method: 'POST', body: { note: $(note).value } });
        $(note).value = '';
        $(out).innerHTML = doneHtml(`${t('dl.backedUp')} <bdi class="mono" dir="ltr">${esc(r.name)}</bdi>`)
          + (r.warning ? `<div class="alert warn">${esc(msg(r.warning))}</div>` : '');
        if (TAB === 'backups') loadBackups();
      } catch (e) {
        $(out).innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
      }
      working($(go), false);
    };
    $(go).addEventListener('click', make);
    $(note).addEventListener('keydown', (e) => { if (e.key === 'Enter') make(); });
  });
  $('bkBody').addEventListener('click', (e) => {
    const b = e.target.closest && e.target.closest('[data-bkget]');
    if (b) fetchFile('/api/backups/download', { name: b.dataset.bkget }, putIn('bkNowOut'), b);
  });
}

document.addEventListener('sd:redraw', () => { renderAllow(); drawGroupChoice(); });
renderAllow();
drawGroupChoice();
document.addEventListener('sd:said', () => { renderAllow(); drawGroupChoice(); });
