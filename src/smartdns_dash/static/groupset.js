/* Settings -> Groups: what the admins say of the groups of the domain list
 * (groupinfo.py): the kind, the platforms, a name for people, and which are
 * important; kinds of one's own; the names that are always downloads or always
 * play; and all of it as one file for the other servers.
 *
 * Each change is kept at once and is in the audit log. The domain list is not
 * touched. An import shows what would change before anything is kept.
 */
'use strict';

const GS = { got: null, names: null, find: '', picked: new Set(), edit: null, kind: null, ask: '', said: '', bad: false, busy: false, file: null };

async function loadGroupSet() {
  await readList('gs', { read: () => Promise.all([api('/api/groups/said'), api('/api/groups/names')]),
    state: (kind, text) => { GS.got = null; patch($('gsBody'), emptyRow(6, text, kind, 8)); },
    show: ([said, names]) => {
      takeSaid(said);
      GS.got = said;
      GS.names = names.names;
      GS.picked.forEach((g) => { if (!said.all.includes(g)) GS.picked.delete(g); });
      drawGroupSet();
    } });
}

/** Send one change, and show the list as it is then. Until that is there a
 *  second press would be answered about a change that is done. */
async function gsDo(path, body, words = '') {
  if (GS.busy) return null;
  GS.busy = true;
  GS.said = '';
  GS.stale = false;
  drawGroupSet();
  let got = null;
  try {
    got = await api(path, { method: 'POST', body });
    GS.said = words;
    GS.bad = false;
  } catch (e) {
    GS.said = e.message;
    GS.bad = true;
    GS.stale = e.status === 409;
  }
  drawGroupSet();                       // what was said to it, before the new list
  await loadGroupSet();
  GS.busy = false;
  if (GS.got) drawGroupSet();
  return got;
}

const gsShown = () => GS.got.all.filter((g) => !GS.find || groupFits(g, GS.find));
const gsKindOptions = (now, first) => (first || '') + guKinds().map((k) => `<option value="${esc(k)}"${k === now ? ' selected' : ''}>${esc(guKindWord(k))}</option>`).join('');

function gsRow(g) {
  const it = saidOf(g), off = GS.busy ? ' disabled' : '', of = esc(t('gs.of', { g: groupText(g) }));
  const kind = READONLY ? guKindTag(it.kind) || '<span class="meta">–</span>'
    : `<select data-gs-kind="${esc(g)}" aria-label="${esc(t('gu.kindOf', { g: groupText(g) }))}"${off}>${gsKindOptions(it.kind || '')}</select>`;
  const plats = READONLY ? platTags(g) || '<span class="meta">–</span>'
    : `<span class="gs-plats" role="group" aria-label="${esc(t('gs.platforms'))} ${of}">${SAID.platforms.map((p) => `<button type="button" class="gs-plat" data-gs-plat="${p}" data-of="${esc(g)}" aria-pressed="${it.platforms.includes(p)}"${off}>${esc(platWord(p))}</button>`).join('')}</span>`;
  const pin = READONLY ? (it.pin ? `<span class="tag">${t('gs.important')}</span>` : '<span class="meta">–</span>')
    : `<button type="button" class="gs-pin" data-gs-pin="${esc(g)}" aria-pressed="${it.pin}" title="${esc(t('gs.pinHelp'))}" aria-label="${esc(t('gs.important'))} ${of}"${off}><svg class="i" aria-hidden="true"><use href="#i-pin"/></svg></button>`;
  const names = GS.edit && GS.edit.group === g ? `<form class="gs-names" data-gs-names="${esc(g)}">
      <input name="fa" dir="rtl" lang="fa" maxlength="40" value="${esc(GS.edit.fa)}" placeholder="${esc(t('gs.nameFa'))}" aria-label="${esc(t('gs.nameFa'))} ${of}">
      <input name="en" dir="ltr" lang="en" maxlength="40" value="${esc(GS.edit.en)}" placeholder="${esc(t('gs.nameEn'))}" aria-label="${esc(t('gs.nameEn'))} ${of}">
      <button class="primary"${off}>${t('set.save')}</button><button type="button" class="ghost" data-gs-noname>${t('set.cancel')}</button></form>`
    : `${(LANG === 'fa' ? [it.fa, it.en] : [it.en, it.fa]).filter(Boolean).map((n) => `<bdi>${esc(n)}</bdi>`).join(' · ') || '<span class="meta">–</span>'}${
      READONLY ? '' : ` <button type="button" class="link" data-gs-name="${esc(g)}" aria-label="${esc(t('gs.rename'))} ${of}"${off}>${t('gs.rename')}</button>`}`;
  return `<tr data-row-id="${esc(g)}">${READONLY ? '' : `<td class="gs-pick"><input type="checkbox" data-gs-pick="${esc(g)}"${GS.picked.has(g) ? ' checked' : ''} aria-label="${esc(t('gs.pick', { g: groupText(g) }))}"></td>`}
    <td class="name"><bdi class="mono" dir="ltr">${esc(g)}</bdi></td>${cell(t('gs.names'), names)}${cell(t('gu.kind'), kind)}${cell(t('gs.platforms'), plats)}${cell(t('gs.important'), pin)}</tr>`;
}

function drawGroupSet() {
  if (!GS.got) return;
  const shown = gsShown(), off = GS.busy ? ' disabled' : '';
  $('gsCount').textContent = t('gs.count', { n: GS.got.all.length, k: GS.got.all.filter((g) => saidOf(g).kind).length });
  patch($('gsSaid'), GS.said ? alertBox(GS.bad ? 'error' : 'ok', esc(GS.said)) : '');
  if (!READONLY) {
    const n = GS.picked.size, box = $('gsAll');
    box.checked = shown.length > 0 && shown.every((g) => GS.picked.has(g));
    $('gsMany').classList.toggle('hidden', !n);
    patch($('gsMany'), !n ? '' : `<b>${esc(t('gs.chosen', { n }))}</b>
      <select id="gsManyKind" aria-label="${esc(t('gu.kind'))}"${off}><option value="-">${esc(t('gs.setKind'))}</option>${gsKindOptions(null)}</select>
      <select id="gsManyPlat" aria-label="${esc(t('gs.platforms'))}"${off}><option value="">${esc(t('gs.setPlatform'))}</option>${
        SAID.platforms.map((p) => `<option value="add ${p}">+ ${esc(platWord(p))}</option>`).join('')}${SAID.platforms.map((p) => `<option value="drop ${p}">− ${esc(platWord(p))}</option>`).join('')}</select>
      <button type="button" class="ghost" data-gs-pins="1"${off}>${t('gs.pinOn')}</button><button type="button" class="ghost" data-gs-pins="0"${off}>${t('gs.pinOff')}</button>
      <button type="button" class="link" data-gs-none>${t('gs.none')}</button>`);
  }
  keepFocus($('gsBody'), () => patch($('gsBody'), shown.map(gsRow).join('') || emptyRow(6, t(GS.got.all.length ? 'gs.noFit' : 'gm.noGroups'))));
  /* What was chosen and refused is not what is kept. */
  if (!GS.busy) $('gsBody').querySelectorAll('[data-gs-kind]').forEach((s) => { s.value = saidOf(s.dataset.gsKind).kind; });
  drawGsKinds();
  drawGsNames();
  drawGsFile();
}

const gsColour = (now) => `<span class="gs-colours" role="radiogroup" aria-label="${esc(t('gs.colour'))}">${[1, 2, 3, 4, 5, 6, 7, 8].map((c) =>
  `<label class="kd-pick"><input type="radio" name="colour" value="${c}"${c === now ? ' checked' : ''} aria-label="${num(c)}"><i class="sw kd-${c}"></i></label>`).join('')}</span>`;

/** The form of a new kind, or of one that is changed. */
const gsKindForm = (k) => `<form class="gs-kind-form" data-gs-kindform="${esc(k.id || '')}">
    <input name="fa" dir="rtl" lang="fa" maxlength="40" required value="${esc(k.fa || '')}" placeholder="${esc(t('gs.nameFa'))}" aria-label="${esc(t('gs.nameFa'))}">
    <input name="en" dir="ltr" lang="en" maxlength="40" required value="${esc(k.en || '')}" placeholder="${esc(t('gs.nameEn'))}" aria-label="${esc(t('gs.nameEn'))}">
    ${gsColour(k.colour || 1)}<button class="primary">${t('set.save')}</button><button type="button" class="ghost" data-gs-nokind>${t('set.cancel')}</button></form>`;

function drawGsKinds() {
  const of = (id) => GS.got.all.filter((g) => saidOf(g).kind === id).length, off = GS.busy ? ' disabled' : '';
  const own = SAID.kinds.map((k) => `<li data-row-id="${esc(k.id)}">${GS.kind && GS.kind.id === k.id ? gsKindForm(GS.kind) : `<i class="sw kd-${k.colour}"></i> <b><bdi>${esc(LANG === 'fa' ? k.fa : k.en)}</bdi></b> <bdi>${esc(LANG === 'fa' ? k.en : k.fa)}</bdi>
      <span class="meta">${esc(t('gs.groupsN', { n: of(k.id) }))}</span>${READONLY ? '' : GS.ask === k.id
    ? `<span class="btn-line end"><span>${esc(t('gs.removeAsk', { n: of(k.id) }))}</span><button type="button" class="danger" data-gs-gone="${esc(k.id)}"${off}>${t('gs.removeYes')}</button><button type="button" class="ghost" data-gs-keep>${t('set.cancel')}</button></span>`
    : `<span class="btn-line end"><button type="button" class="ghost" data-gs-kindedit="${esc(k.id)}"${off}>${t('gs.change')}</button><button type="button" class="ghost" data-gs-kindgone="${esc(k.id)}"${off}>${t('gs.remove')}</button></span>`}`}</li>`);
  const fixed = ['game', 'download', 'other'].map((k) => `<li data-row-id="${k}"><i class="sw kd-0"></i> <b>${esc(guKindWord(k))}</b> <span class="meta">${esc(t('gs.groupsN', { n: of(k) }))} · ${t('gs.always')}</span></li>`);
  const full = SAID.kinds.length >= GS.got.most;
  patch($('gsKinds'), `<ul class="gs-kinds">${fixed.concat(own).join('')}${GS.kind && !SAID.kinds.some((k) => k.id === GS.kind.id) ? `<li data-row-id=" new">${gsKindForm(GS.kind)}</li>` : ''}</ul>${
    READONLY || GS.kind ? '' : full ? `<p class="hint">${esc(t('gs.full', { n: GS.got.most }))}</p>` : `<div class="btn-line"><button type="button" data-gs-newkind=""${off}>${t('gs.newKind')}</button></div>${
      GS.got.offered.length ? `<p class="hint">${t('gs.offered')}</p><div class="btn-line">${GS.got.offered.map((k) => `<button type="button" class="ghost" data-gs-newkind="${esc(k.id)}"${off}><i class="sw kd-${k.colour}"></i> <bdi>${esc(LANG === 'fa' ? k.fa : k.en)}</bdi></button>`).join('')}</div>` : ''}`}`);
}

function drawGsNames() {
  patch($('gsNames'), !GS.names.length ? quietHtml('idle', t('gs.noNames')) : `<ul class="gs-kinds">${GS.names.map((r) => `<li data-row-id="${esc(r.sni)}"><bdi class="mono" dir="ltr">${esc(r.sni)}</bdi>
      <span class="tag">${t(r.part === 'play' ? 'gu.alwaysPlay' : 'gu.alwaysDownload')}</span>${r.group ? ` ${groupTag(r.group)}` : ''} <span class="meta">${esc(guWhoSaid(r))}</span>${
      READONLY ? '' : `<button type="button" class="ghost end" data-gs-unname="${esc(r.sni)}"${GS.busy ? ' disabled' : ''}>${t('gu.takeBack')}</button>`}</li>`).join('')}</ul>`);
}

/* ================= one file for all servers ================= */
/** One change of an import, in words. */
function gsChange(what, c) {
  const kinds = new Map(SAID.kinds.concat((GS.file.got.kinds || []).filter((k) => k.now).map((k) => ({ id: k.id, ...k.now }))).map((k) => [k.id, k]));
  const kindOf = (id) => { const k = kinds.get(id); return k ? (LANG === 'fa' ? k.fa : k.en) : guKindWord(id || ''); };
  const no = '–', two = (a, b) => `<del>${esc(a || no)}</del> → <b><bdi>${esc(b || no)}</bdi></b>`;
  if (what === 'kinds') return `<b><bdi>${esc(c.now.fa)}</bdi> · <bdi>${esc(c.now.en)}</bdi></b> <i class="sw kd-${c.now.colour}"></i> ${c.was ? t('gs.changes') : t('gs.isNew')}`;
  const part = (p) => (p === 'play' ? t('gu.alwaysPlay') : p ? t('gu.alwaysDownload') : t('gu.asEstimated'));
  if (what === 'names') return `<bdi class="mono" dir="ltr">${esc(c.id)}</bdi>: ${two(part(c.was), part(c.now))}`;
  const a = c.was, b = c.now, plats = (x) => x.platforms.map(platWord).join(LIST_COMMA());
  return `<bdi class="mono" dir="ltr">${esc(c.id)}</bdi>: ${[
    a.kind !== b.kind && `${t('gu.kind')} ${two(kindOf(a.kind), kindOf(b.kind))}`, a.pin !== b.pin && t(b.pin ? 'gs.pinOn' : 'gs.pinOff'),
    plats(a) !== plats(b) && `${t('gs.platforms')} ${two(plats(a), plats(b))}`, a.fa !== b.fa && two(a.fa, b.fa), a.en !== b.en && two(a.en, b.en)].filter(Boolean).join(' · ')}`;
}

function drawGsFile() {
  if (READONLY) return;
  const f = GS.file;
  if (!f) { patch($('gsFile'), ''); return; }
  if (f.error) { patch($('gsFile'), alertBox('error', esc(f.error))); return; }
  if (!f.got) { patch($('gsFile'), stateHtml('loading', '', 3)); return; }
  const g = f.got, rows = ['kinds', 'groups', 'names'].flatMap((w) => g[w].map((c) => `<li>${gsChange(w, c)}</li>`));
  const left = [...g.left_out.groups, ...g.left_out.names];
  patch($('gsFile'), `<h3>${rows.length ? esc(t('gs.wouldChange', { n: rows.length })) : t('gs.wouldNot')}</h3>${rows.length ? `<ul class="gs-changes">${rows.join('')}</ul>` : ''}${
    left.length ? `<p class="hint">${esc(t('gs.leftOut', { n: left.length }))}</p>${nameList(left)}` : ''}
    <div class="btn-line">${rows.length ? `<button type="button" class="primary" data-gs-take${GS.busy ? ' disabled' : ''}>${t('gs.take')}</button>` : ''}<button type="button" class="ghost" data-gs-nofile>${rows.length ? t('set.cancel') : t('gm.close')}</button></div>`);
}

async function gsReadFile(file) {
  GS.said = '';
  await gsLook(async () => {
    if (file.size > 2e6) throw new Error(t('gs.tooBig'));
    return file.text();
  });
}
async function gsLook(read) {
  const mine = {};
  GS.file = mine;
  drawGroupSet();
  try {
    mine.text = await read();
    mine.got = await api('/api/groups/import/preview', { method: 'POST', body: { text: mine.text } });
  } catch (e) { mine.error = e.message; }
  if (GS.file === mine) drawGsFile();
}

/* ================= what is pressed ================= */
$('gsReload').addEventListener('click', loadGroupSet);
$('gsFind').addEventListener('input', () => { GS.find = $('gsFind').value.trim(); drawGroupSet(); });
if (!READONLY) {
  $('gsAll').addEventListener('change', () => {
    gsShown().forEach((g) => { if ($('gsAll').checked) GS.picked.add(g); else GS.picked.delete(g); });
    drawGroupSet();
  });
  $('gsExport').addEventListener('click', async () => {
    GS.said = '';
    try { await saveFile(await api('/api/groups/export', { method: 'POST', body: {}, raw: true }), 'dashboard-groups.json'); } catch (e) { GS.said = e.message; GS.bad = true; }
    drawGroupSet();
  });
  $('gsPick').addEventListener('click', () => $('gsImport').click());
  $('gsImport').addEventListener('change', () => {
    const file = $('gsImport').files[0];
    if (file) gsReadFile(file);
    $('gsImport').value = '';               // the same file again is a change, too
  });
}
$('tab-groupset').addEventListener('change', (e) => {
  const d = { ...e.target.dataset }, v = e.target.value, all = [...GS.picked];
  if (d.gsPick !== undefined) {
    if (e.target.checked) GS.picked.add(d.gsPick); else GS.picked.delete(d.gsPick);
    drawGroupSet();
  }
  if (d.gsKind !== undefined) gsDo('/api/groups/say', { groups: [d.gsKind], kind: v });
  /* Each does one thing, once: the same again can be chosen after it. */
  if (e.target.id === 'gsManyKind') e.target.value = '-';
  if (e.target.id === 'gsManyPlat') e.target.value = '';
  if (e.target.id === 'gsManyKind' && v !== '-') gsDo('/api/groups/say', { groups: all, kind: v }, t('gs.done', { n: all.length }));
  if (e.target.id === 'gsManyPlat' && v) {
    const [how, p] = v.split(' ');
    gsDo('/api/groups/say', { groups: all, [how]: [p] }, t('gs.done', { n: all.length }));
  }
});
$('tab-groupset').addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  /* As it was when it was pressed: drawing makes another button of this one,
     and one press would be two. */
  const d = { ...b.dataset }, all = [...GS.picked];
  const focusOn = (sel) => { const el = document.querySelector(sel); if (el) el.focus(); };
  if (d.gsPlat) {
    const on = saidOf(d.of).platforms.includes(d.gsPlat);
    gsDo('/api/groups/say', { groups: [d.of], [on ? 'drop' : 'add']: [d.gsPlat] });
  }
  if (d.gsPin !== undefined) gsDo('/api/groups/say', { groups: [d.gsPin], pin: !saidOf(d.gsPin).pin });
  if (d.gsPins) gsDo('/api/groups/say', { groups: all, pin: d.gsPins === '1' }, t('gs.done', { n: all.length }));
  if (d.gsNone !== undefined) { GS.picked.clear(); drawGroupSet(); }
  if (d.gsName !== undefined) {
    GS.edit = { group: d.gsName, en: saidOf(d.gsName).en, fa: saidOf(d.gsName).fa };
    drawGroupSet();
    focusOn('.gs-names input');
  }
  if (d.gsNoname !== undefined) { GS.edit = null; drawGroupSet(); }
  if (d.gsNewkind !== undefined) {
    GS.kind = { id: '', ...(GS.got.offered.find((k) => k.id === d.gsNewkind) || {}) };
    drawGroupSet();
    focusOn('.gs-kind-form input');
  }
  if (d.gsKindedit) {
    GS.kind = { ...SAID.kinds.find((k) => k.id === d.gsKindedit) };
    drawGroupSet();
    focusOn('.gs-kind-form input');
  }
  if (d.gsNokind !== undefined) { GS.kind = null; drawGroupSet(); }
  if (d.gsKindgone) { GS.ask = d.gsKindgone; drawGroupSet(); focusOn('[data-gs-gone]'); }
  if (d.gsKeep !== undefined) { GS.ask = ''; drawGroupSet(); }
  if (d.gsGone) { GS.ask = ''; gsDo('/api/groups/kinds/remove', { id: d.gsGone }); }
  if (d.gsUnname) gsDo('/api/groups/part', { name: d.gsUnname, part: '' });
  if (d.gsNofile !== undefined) { GS.file = null; drawGroupSet(); }
  if (d.gsTake !== undefined && GS.file && GS.file.got) {
    const f = GS.file;
    gsDo('/api/groups/import', { text: f.text, stamp: f.got.stamp }, t('gs.taken')).then((ok) => {
      if (GS.file !== f) return;
      if (ok) { GS.file = null; drawGroupSet(); }
      else if (GS.stale) gsLook(() => f.text);      // as it would be now
    });
  }
});
$('tab-groupset').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.target, d = form.dataset, of = (n) => form.elements[n].value.trim();
  if (d.gsNames !== undefined) {
    const ok = await gsDo('/api/groups/say', { groups: [d.gsNames], en: of('en'), fa: of('fa') });
    if (ok) { GS.edit = null; drawGroupSet(); }
  }
  if (d.gsKindform !== undefined) {
    const kind = { en: of('en'), fa: of('fa'), colour: Number(form.elements.colour.value) };
    GS.kind = { ...GS.kind, ...kind };
    const ok = await gsDo('/api/groups/kinds', d.gsKindform ? { id: d.gsKindform, ...kind } : kind);
    if (ok) { GS.kind = null; drawGroupSet(); }
  }
});
/* What is typed stays when the list is drawn again. */
$('tab-groupset').addEventListener('input', (e) => {
  const form = e.target.form, to = form && (form.dataset.gsNames !== undefined ? GS.edit : form.dataset.gsKindform !== undefined ? GS.kind : null);
  if (to && e.target.name) to[e.target.name] = e.target.name === 'colour' ? Number(e.target.value) : e.target.value;
});
TAB_LOADERS.groupset = () => loadGroupSet();
document.addEventListener('sd:redraw', drawGroupSet);
