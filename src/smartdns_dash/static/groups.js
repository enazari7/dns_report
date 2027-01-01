/* Traffic -> By group: what the network is used for. Each group of the domain
 * list with its data, over time and in a table; a click opens one: its biggest
 * names and users. An admin says what kind of thing a group is.
 *
 * A group of a game holds both playing and downloading. Which a name is, the
 * server estimates from the data of each of its connections (parts.py); an
 * admin can overrule it. The shares at the top are of names, not of groups.
 *
 * A colour belongs to a group and not to its place: it stays when another
 * window has another order.
 */
'use strict';

const GU = { hours: 24, got: null, users: null, usersError: '', open: null, one: null, oneError: '', said: '', plat: '' };
const GU_TOP = 5;
const GU_COLOUR = new Map();        // group -> 1 to 5

const GU_FIXED = { game: () => t('gu.game'), download: () => t('gu.download'), other: () => t('gu.other'), '': () => t('gu.unsaid') };
const guOwn = (k) => SAID.kinds.find((x) => x.id === k);
/** Not said yet, the three, and the kinds of the admins' own. */
const guKinds = () => ['', 'game', 'download', 'other', ...SAID.kinds.map((k) => k.id)];
const guKindWord = (k) => { const own = guOwn(k); return own ? (LANG === 'fa' ? own.fa : own.en) : (GU_FIXED[k] || GU_FIXED[''])(); };
const guKindTag = (k) => (k ? `<span class="tag kind"><i class="sw kd-${guOwn(k) ? guOwn(k).colour : 0}"></i> <bdi>${esc(guKindWord(k))}</bdi></span>` : '');

const PLATFORMS = { playstation: () => t('pl.playstation'), xbox: () => t('pl.xbox'), pc: () => t('pl.pc'), mobile: () => t('pl.mobile'), nintendo: () => t('pl.nintendo') };
const platWord = (p) => (PLATFORMS[p] ? PLATFORMS[p]() : p);
const platTags = (g) => saidOf(g).platforms.map((p) => `<span class="tag plat">${esc(platWord(p))}</span>`).join('');
/** The choice of a platform: those that a group has, hidden without any. */
function platChoice(box, now) {
  const has = SAID.platforms.filter((p) => Object.values(SAID.groups).some((it) => it.platforms.includes(p)));
  const to = has.includes(now) ? now : '';
  box.classList.toggle('hidden', !has.length);
  box.setAttribute('aria-label', t('gu.platform'));
  box.innerHTML = `<option value="">${esc(t('gu.everyPlatform'))}</option>${has.map((p) => `<option value="${p}"${p === to ? ' selected' : ''}>${esc(platWord(p))}</option>`).join('')}`;
  box.value = to;
  return SAID.v === null ? now : to;
}

const guSize = (g) => g.from_origin + g.to_origin;
const guKind = (g) => (g ? (GU.got.kinds[g] || '') : 'none');
/** Only of what may be a game: a film is no "play". */
const guSplits = (g) => ['game', ''].includes(guKind(g.group));
const guWhoSaid = (it) => t(it.by ? 'uu.knownBy' : 'uu.knownAt', { u: it.by, t: shortTime(fullTime(it.at, false)) });

/** The users, and apart from them the addresses that nobody is known for. */
function guWho(users, what, of) {
  const more = users.by_user && users.others && users.others[what][of];
  return num(users[what][of] || 0) + (more ? ` <small class="meta" title="${esc(t('mm.othersWhy'))}">${esc(t('mm.others', { n: more }))}</small>` : '');
}

async function loadGroups() {
  const hours = GU.hours;
  await readList('gu', { key: String(hours),
    read: (soon) => (bothOn() ? bothRead('gu', 'groups-use', { hours }, { tab: 'groups', soon }) : api(`/api/groups/use?hours=${hours}`)),
    state: (kind, text) => {
      GU.got = null;
      $('guKinds').innerHTML = '';
      $('guChart').innerHTML = stateHtml(kind, text, 5);
      $('guBody').innerHTML = emptyRow(8, text, kind, 6);
      $('guDowns').innerHTML = stateHtml(kind, text, 4);
      drawGroupOne();
    },
    show: (d) => {
      if (!GU.got || GU.got.hours !== d.hours) GU.users = null;
      GU.got = d;
      GU.usersError = '';
      guColours();
      drawGroups();
    } });
  if (!GU.got || GU.got.hours !== hours) return;
  if (GU.open !== null) openGroup(GU.open);
  if (!GU.got.users) return;
  const current = asking('gu-users');
  try {
    const put = (got) => { if (current() && GU.hours === hours) { GU.users = got; drawGroups(); } };
    const got = await (bothOn() ? bothRead('gu-users', 'groups-users', { hours, also: GU.got.downloads.map((r) => r.sni) },
      { tab: 'groups', word: () => t('gu.users'), soon: put }) : api(`/api/groups/users?hours=${hours}`));
    if (!current() || GU.hours !== hours) return;
    GU.users = got;
  } catch (e) {
    if (!current()) return;
    GU.usersError = e.message;
  }
  drawGroups();
}

/** The biggest five have a colour, and those that had one keep it. */
function guColours() {
  const top = GU.got.groups.slice(0, GU_TOP).map((g) => g.group);
  [...GU_COLOUR.keys()].forEach((g) => { if (!top.includes(g)) GU_COLOUR.delete(g); });
  const free = [1, 2, 3, 4, 5].filter((c) => ![...GU_COLOUR.values()].includes(c));
  top.forEach((g) => { if (!GU_COLOUR.has(g)) GU_COLOUR.set(g, free.shift()); });
}

function drawGroups() {
  const d = GU.got;
  if (!d) return;
  const all = d.total.from_origin + d.total.to_origin, users = GU.users;
  drawGuTop(d, all);
  drawFitting($('guChart'), (width) => drawGroupBars($('guChart'), d, width));
  const kind = (g) => (!g ? '' : READONLY ? guKindTag(d.kinds[g]) || '<span class="meta">–</span>'
    : `<select data-gu-kind="${esc(g)}" aria-label="${esc(t('gu.kindOf', { g: groupText(g) }))}">${guKinds().map((k) =>
      `<option value="${esc(k)}"${(d.kinds[g] || '') === k ? ' selected' : ''}>${esc(guKindWord(k))}</option>`).join('')}</select>`);
  const usersBy = (x, what, of) => { const its = ((users || {}).by || []).find((u) => u.server === x.server); return its ? guWho({ ...its, by_user: users.by_user }, what, of) : '–'; };
  const usersOf = (g) => (users ? guWho(users, 'groups', g.group) : d.users && !GU.usersError ? '<span class="meta">…</span>' : '–');
  $('guUsersHead').textContent = t(users && !users.by_user ? 'gu.addresses' : 'gu.users') + (users && users.hours < d.hours ? ` (${t('win.d7')})` : '');
  GU.plat = platChoice($('guPlat'), GU.plat);
  const shown = GU.plat ? d.groups.filter((g) => saidOf(g.group).platforms.includes(GU.plat)) : d.groups;
  patch($('guBody'), shown.map((g) => `<tr data-row-id="g ${esc(g.group)}"${GU.open === g.group ? ' class="on"' : ''}>
    <td class="gu-name"><i class="sw gu-c${GU_COLOUR.get(g.group) || 0}"></i> <button class="link" data-gu-open="${esc(g.group)}" aria-expanded="${GU.open === g.group}" aria-controls="guOne">${groupName(g.group)}</button>${srvFold(g, `gu ${g.group}`)} ${platTags(g.group)}</td>
    <td class="num"><meter min="0" max="1" value="${all ? guSize(g) / all : 0}"></meter> ${pct(all ? guSize(g) / all : 0)}</td>
    <td class="gu-two">${guSplits(g) ? guSplit(g) : '<span class="meta">–</span>'}</td>
    <td class="num">${bytes(g.from_origin)}</td><td class="num">${bytes(g.to_origin)}</td>
    <td class="num">${num(g.conns)}</td><td class="num">${usersOf(g)}</td><td>${kind(g.group)}</td></tr>${srvRows(g, `gu ${g.group}`, (x) =>
      `<td class="num">${pct(all ? guSize(x) / all : 0)}</td><td></td><td class="num">${bytes(x.from_origin)}</td><td class="num">${bytes(x.to_origin)}</td>
      <td class="num">${num(x.conns)}</td><td class="num">${usersBy(x, 'groups', g.group)}</td><td></td>`)}`).join('') || emptyRow(8, GU.plat ? t('gu.noPlat', { p: platWord(GU.plat) }) : t('traffic.empty')));
  const notes = [GU.said, GU.usersError, users && users.unsure ? t('gu.unsure', { n: users.unsure }) : ''].filter(Boolean);
  patch($('guNote'), notes.map((n) => `<p class="hint">${esc(n)}</p>`).join(''));
  drawDownloads(d);
  drawGroupOne();
}

/** What it is spent on. Of the games' groups each name counts for itself. */
function drawGuTop(d, all) {
  const set = Object.keys(d.kinds).length > 0, sums = new Map();
  const add = (k, n) => sums.set(k, (sums.get(k) || 0) + n);
  d.groups.forEach((g) => {
    if (guKind(g.group) !== 'game') { add(guKind(g.group), guSize(g)); return; }
    add('play', g.play);
    add('fetch', g.download);
    add('unclear', guSize(g) - g.play - g.download);
  });
  const parts = { play: () => t('gu.playing'), fetch: () => t('gu.fetching'), unclear: () => t('gu.unclear') };
  const word = (k) => (parts[k] ? parts[k]() : k === 'none' ? t('gm.noGroup') : guKindWord(k));
  const order = ['play', 'fetch', 'unclear', 'download', ...SAID.kinds.map((k) => k.id), 'other', '', 'none'];
  const guessed = ['play', 'fetch', 'unclear'].some((k) => sums.get(k));
  patch($('guKinds'), !all ? '' : `<div class="gu-kinds">${order.filter((k) => sums.get(k)).map((k) =>
    `<div data-row-id="k ${esc(k)}"><b>${parts[k] ? '≈ ' : ''}${pct(sums.get(k) / all)}</b><span>${guOwn(k) ? `<i class="sw kd-${guOwn(k).colour}"></i> ` : ''}<bdi>${esc(word(k))}</bdi></span><span class="meta">${bytes(sums.get(k))}</span></div>`).join('')}</div>${
    guessed ? `<p class="hint">${esc(t('gu.estimate', { d: num(d.limits.download_mb), p: num(d.limits.play_mb) }))}</p>` : ''}${set || READONLY ? '' : `<p class="hint">${esc(t('gu.sayKinds'))}</p>`}`);
}

/** The two parts of a group: a bar, and their shares in words. */
function guSplit(g) {
  const all = guSize(g) || 1, a = g.play / all, b = g.download / all, said = [[a, t('gu.play1')], [b, t('gu.fetch1')]].filter((x) => x[0] >= 0.005);
  const text = said.map(([n, w]) => `${pct(n)} ${w}`).join(' · ') || t('gu.unclear');
  return `<svg class="gu-split" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class="r" width="100" height="6"/><rect class="p" width="${(100 * a).toFixed(1)}" height="6"/><rect class="d" x="${(100 * a).toFixed(1)}" width="${(100 * b).toFixed(1)}" height="6"/></svg><span class="meta">${esc(text)}</span>`;
}

/** What each name of the list is thought to be, or was said to be. */
const guPart = (r) => (r.part === 'play' ? t('gu.play1') : r.part === 'download' ? t('gu.fetch1') : t('gu.unclear1'));
function guPartCell(r) {
  if (isNoName(r.sni)) return '<span class="meta">–</span>';     // no name to say anything of
  const how = r.said ? guWhoSaid(r.said) : r.by_name ? t('gu.byName') : '';
  if (READONLY) return `<span class="tag">${esc(guPart(r))}</span>${how ? ` <small class="meta">${esc(how)}</small>` : ''}`;
  const now = r.said ? r.said.part : '';
  return `<select data-gu-part="${esc(r.sni)}" aria-label="${esc(t('gu.partOf', { n: ltr(r.sni) }))}"><option value="">${esc(r.said ? t('gu.asEstimated') : t('gu.estimated', { p: guPart(r) }))}</option>
      <option value="download"${now === 'download' ? ' selected' : ''}>${esc(t('gu.alwaysDownload'))}</option><option value="play"${now === 'play' ? ' selected' : ''}>${esc(t('gu.alwaysPlay'))}</option></select>${how ? ` <small class="meta">${esc(how)}</small>` : ''}`;
}

/** Biggest downloads through this server: what to think about, no more. */
function drawDownloads(d) {
  const all = guSize(d.total) || 1;
  const users = (n) => (GU.users ? guWho(GU.users, 'names', n) : d.users && !GU.usersError ? '<span class="meta">…</span>' : '–');
  const head = t(GU.users && !GU.users.by_user ? 'gu.addresses' : 'gu.users') + (GU.users && GU.users.hours < d.hours ? ` (${t('win.d7')})` : '');
  patch($('guDowns'), !d.downloads.length ? quietHtml('idle', t('gu.noDowns')) : `<div class="scroll"><table class="t gu-t"><thead><tr><th>${t('col.name')}</th><th>${t('gu.group')}</th>
      <th class="num">${t('gu.data')}</th><th class="num">${t('gu.share')}</th><th class="num">${t('col.conns')}</th><th class="num">${esc(head)}</th></tr></thead><tbody>${d.downloads.map((r) => `<tr data-row-id="${esc(r.sni)}">
      <td class="name mono" dir="ltr">${nameCell(r.sni)}${srvFold(r, `gd ${r.sni}`)}</td><td>${r.group ? `<button class="link" data-gu-open="${esc(r.group)}">${groupName(r.group)}</button>` : `<span class="meta">${esc(t('gm.noGroup'))}</span>`}</td>
      <td class="num">${bytes(guSize(r))}</td><td class="num">${pct(guSize(r) / all)}</td><td class="num">${num(r.conns)}</td><td class="num">${users(r.sni)}</td></tr>${srvRows(r, `gd ${r.sni}`, (x) =>
        `<td></td><td class="num">${bytes(guSize(x))}</td><td class="num">${pct(guSize(x) / all)}</td><td class="num">${num(x.conns)}</td><td></td>`)}`).join('')}${
      d.downloads_more ? `<tr><td colspan="6" class="meta">${esc(t('gm.andMore', { n: d.downloads_more }))}</td></tr>` : ''}</tbody></table></div>`);
}

/** Data over time: the biggest five, one on the other, and the rest on top. */
function drawGroupBars(el, d, width) {
  const names = [...GU_COLOUR.entries()].sort((a, b) => a[1] - b[1]).map(([g]) => g);
  if (!d.groups.length) { el.innerHTML = stateHtml('empty', t('traffic.empty')); return; }
  const left = 52, right = 6, top = 10, height = 240, base = height - 20, plotW = width - left - right;
  const bars = chartBars({ hours: d.hours, bucket_seconds: d.bucket_seconds, ts: d.ts, series: [] }, Math.floor(plotW / 8));
  const secs = bars[0].end - bars[0].ts, slot = plotW / bars.length, bw = Math.min(24, Math.max(2, slot - 2));
  bars.forEach((b) => { b.of = new Map(); b.all = 0; });
  Object.entries(d.series).concat([[null, d.rest]]).forEach(([g, rows]) => rows.forEach(([ts, n]) => {
    const b = bars[Math.floor((ts - bars[0].ts) / secs)];
    if (!b) return;
    b.of.set(g, (b.of.get(g) || 0) + n);
    b.all += n;
  }));
  const ticks = niceBytes(Math.max(1, ...bars.map((b) => b.all))), max = ticks[ticks.length - 1], tall = (v) => (v / max) * (base - top);
  const out = ticks.map((v) => `<line class="${v ? 'grid' : 'axis'}" x1="${left}" x2="${width - right}" y1="${base - tall(v)}" y2="${base - tall(v)}"/>
    <text x="${left - 8}" y="${base - tall(v) + 4}" text-anchor="end">${v ? bytes(v).replace('.0', '') : num(0)}</text>`);
  const every = LABEL_STEPS.find((s) => s >= secs && (s / secs) * slot >= 62) || 604800, order = [...names, null];
  bars.forEach((b, i) => {
    let y = base;
    const x = left + i * slot + (slot - bw) / 2, last = order.filter((g) => b.of.get(g)).pop();
    out.push(`<g class="bar${b.open ? ' open' : ''}">${order.map((g) => {
      const h = tall(b.of.get(g) || 0), gap = h >= 4 ? 1 : 0;
      if (h < 0.5) return '';
      y -= h;
      return `<path class="gu-c${g === null ? 0 : GU_COLOUR.get(g)}" d="${barPath(x, y + gap, bw, h - gap, g === last)}"/>`;
    }).join('')}</g>`);
    if ((b.ts + SERVER_TZ) % every === 0 && left + i * slot < width - 34) out.push(`<text x="${left + i * slot}" y="${height - 4}">${esc(chartTime(b.ts, d.hours))}</text>`);
  });
  const pauses = pauseBoxes(d.down, (ts) => left + ((ts - bars[0].ts) / secs) * slot, left, width - right);
  const rest = d.groups.length > names.length, word = (g) => (g === null ? t('gu.others') : groupText(g));
  chartFrame(el, { width, height, top, h: base - top, cursor: slot, inside: out.join('') + pauseMarks(pauses, top, base - top), label: chartLabel(t('gu.chart'), pauses),
    under: `<div class="legend">${names.concat(rest ? [null] : []).map((g) => `<span><i class="sw gu-c${g === null ? 0 : GU_COLOUR.get(g)}"></i><bdi>${esc(word(g))}</bdi></span>`).join('')}${pauses.length ? pauseKey() : ''}</div>` });
  chartHover(el, { count: bars.length, width, pauses, down: d.down, span: (i) => [bars[i].ts, bars[i].end],
    pick: (x) => (x < left ? -1 : Math.floor((x - left) / slot)), at: (i) => left + (i + 0.5) * slot, cursor: (i) => left + i * slot,
    tip: (i) => [`${chartWhen(bars[i].ts, d.hours)} – ${chartTime(bars[i].end, 1)}` + (bars[i].open ? ` (${t('ov.partial')})` : ''),
      ...order.filter((g) => bars[i].of.get(g)).reverse().map((g) => [`gu-c${g === null ? 0 : GU_COLOUR.get(g)}`, bytes(bars[i].of.get(g)), word(g)])] });
}

function drawGroupOne() {
  const el = $('guOne');
  el.classList.toggle('hidden', GU.open === null);
  if (GU.open === null) { patch(el, ''); return; }
  const d = GU.one, head = `<div class="game-head"><h2>${groupName(GU.open)}</h2><button class="ghost" data-gu-close>${t('gm.close')}</button></div>`;
  if (!d || d.group !== GU.open || d.hours !== GU.hours) { patch(el, head + stateHtml(GU.oneError ? 'error' : 'loading', GU.oneError, 5)); return; }
  const cells = (r) => `<td class="num">${bytes(guSize(r))}</td><td class="num">${num(r.conns)}</td>`;
  const more = (n, cols = 3) => (n ? `<tr><td colspan="${cols}" class="meta">${esc(t('gm.andMore', { n }))}</td></tr>` : '');
  if (d.users) d.users.forEach((r) => r.shown && whoCall({ [r.user]: r.shown }));
  patch(el, `${head}<div class="grid2 gu-parts"><div><h3>${t('gu.bigNames')}</h3><table class="t"><tbody>${d.names.map((r) => `<tr data-row-id="${esc(r.sni)}">
      <td class="name mono" dir="ltr">${nameCell(r.sni)}${srvFold(r, `go ${r.sni}`)}</td><td class="gu-part">${guPartCell(r)}</td>${cells(r)}</tr>${
        srvRows(r, `go ${r.sni}`, (x) => `<td></td>${cells(x)}`)}`).join('') + more(d.names_more, 4) || emptyRow(4, t('traffic.empty'))}</tbody></table>
      <p class="hint">${esc(t('gu.partHint'))}</p></div>
    <div><h3>${t(d.by_user ? 'gu.bigUsers' : 'gu.bigIps')} <span class="meta">${d.user_hours < d.hours ? t('gu.lastDay') : ''}</span></h3>${!d.users ? stateHtml('empty', t('gu.noLog')) : `<table class="t"><tbody>${
      d.users.map((r) => `<tr data-row-id="${esc(r.user || r.client_ip)}">${srvFirst(r, r.user ? whoUser(r.user) : ipCell(r.client_ip, -3600 * d.user_hours, NOW), `gw ${r.user || r.client_ip}`)}${cells(r)}</tr>${
        srvRows(r, `gw ${r.user || r.client_ip}`, cells)}`).join('') + more(d.users_more)
      + (d.unsure ? `<tr class="who-rest"><td><span title="${esc(whoWord('unsureWhy'))}">${esc(whoWord('unsure'))}</span></td>${cells(d.unsure)}</tr>` : '') || emptyRow(3, t('gm.nobody'))}</tbody></table>`}</div></div>`);
}

async function openGroup(group) {
  if (!GU.one || GU.one.group !== group || GU.one.hours !== GU.hours) GU.one = null;
  GU.open = group;
  GU.oneError = '';
  drawGroups();
  if (group === null) { bothDrop('gu-one'); return; }
  const current = asking('gu-one'), hours = GU.hours;
  try {
    /* Another window meanwhile: these numbers would stand under it. */
    const still = () => current() && GU.open === group && GU.hours === hours;
    const put = (got) => { if (still()) { GU.one = got; drawGroupOne(); } };
    const got = await (bothOn() ? bothRead('gu-one', 'groups-open', { group, hours }, { tab: 'groups', word: () => groupText(group), soon: put })
      : api(`/api/groups/open?group=${encodeURIComponent(group)}&hours=${hours}`));
    if (!still()) return;
    GU.one = got;
  } catch (e) {
    if (!current() || GU.hours !== hours) return;
    GU.oneError = e.message;
  }
  drawGroupOne();
}

$('guHours').addEventListener('change', () => { GU.hours = Number($('guHours').value); GU.one = null; loadGroups(); });
$('guReload').addEventListener('click', loadGroups);
$('guBody').addEventListener('click', (e) => {
  const b = e.target.closest('[data-gu-open]');
  if (b) openGroup(GU.open === b.dataset.guOpen ? null : b.dataset.guOpen);
});
$('guBody').addEventListener('change', async (e) => {
  const box = e.target, group = box.dataset.guKind;
  if (group === undefined) return;
  box.disabled = true;
  GU.said = '';
  try {
    await api('/api/groups/kind', { method: 'POST', body: { group, kind: box.value } });
    if (box.value) GU.got.kinds[group] = box.value; else delete GU.got.kinds[group];
  } catch (err) { GU.said = err.message; box.value = GU.got.kinds[group] || ''; }
  box.disabled = false;
  drawGroups();
});
$('guPlat').addEventListener('change', () => { GU.plat = $('guPlat').value; drawGroups(); });
$('guOne').addEventListener('click', (e) => { if (e.target.closest('[data-gu-close]')) openGroup(null); });
$('guOne').addEventListener('change', async (e) => {
  const box = e.target, name = box.dataset.guPart;
  if (name === undefined) return;
  box.disabled = true;
  GU.said = '';
  try {
    await api('/api/groups/part', { method: 'POST', body: { name, part: box.value } });
    await loadGroups();                 // its data stands in other sums now
  } catch (err) {
    GU.said = err.message;
    /* What was chosen was not kept: it must not stand there as if. */
    const r = GU.one && GU.one.names.find((x) => x.sni === name);
    box.value = r && r.said ? r.said.part : '';
    drawGroups();
  }
  box.disabled = false;
});
$('guDowns').addEventListener('click', (e) => {
  const b = e.target.closest('[data-gu-open]');
  if (!b) return;
  openGroup(b.dataset.guOpen);
  $('guOne').scrollIntoView({ block: 'nearest' });
});
/* From the search box: this group, whether it had traffic or not. */
document.addEventListener('sd:group', (e) => {
  const here = TAB === 'groups';
  GU.open = e.detail;
  GU.one = null;
  if (here) loadGroups(); else showTab('groups');
});
TAB_LOADERS.groups = () => loadGroups();
document.addEventListener('sd:redraw', drawGroups);
/* Said in Settings, or by somebody else: the kinds of this page are the server's. */
document.addEventListener('sd:said', () => {
  if (GU.got) GU.got.kinds = Object.fromEntries(Object.entries(SAID.groups).filter(([, it]) => it.kind).map(([g, it]) => [g, it.kind]));
  drawGroups();
});
document.addEventListener('sd:both', (e) => { if (e.detail === 'choice') Object.assign(GU, { got: null, users: null, one: null }); });
document.addEventListener('sd:first', () => { if (GU.got) { GU.users = null; GU.one = null; loadGroups(); } });
