/* Traffic -> By group: what the network is used for. Each group of the domain
 * list with its data, over time and in a table; a click opens one: its biggest
 * names and users. An admin says what kind of thing a group is.
 *
 * A colour belongs to a group and not to its place: it stays when another
 * window has another order.
 */
'use strict';

const GU = { hours: 24, got: null, users: null, usersError: '', open: null, one: null, oneError: '', said: '' };
const GU_TOP = 5;
const GU_COLOUR = new Map();        // group -> 1 to 5

const GU_KIND = { game: () => t('gu.game'), download: () => t('gu.download'), other: () => t('gu.other'), '': () => t('gu.unsaid'), none: () => t('gm.noGroup') };

const guSize = (g) => g.from_origin + g.to_origin;
const guKind = (g) => (g ? (GU.got.kinds[g] || '') : 'none');

async function loadGroups() {
  const hours = GU.hours;
  await readList('gu', { key: String(hours), path: `/api/groups/use?hours=${hours}`,
    state: (kind, text) => {
      GU.got = null;
      $('guKinds').innerHTML = '';
      $('guChart').innerHTML = stateHtml(kind, text, 5);
      $('guBody').innerHTML = emptyRow(7, text, kind, 6);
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
    const got = await api(`/api/groups/users?hours=${hours}`);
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
  const set = Object.keys(d.kinds).length > 0, sums = { game: 0, download: 0, other: 0, '': 0, none: 0 };
  d.groups.forEach((g) => { sums[guKind(g.group)] += guSize(g); });
  patch($('guKinds'), !all ? '' : `<div class="gu-kinds">${['game', 'download', 'other', '', 'none'].filter((k) => sums[k] || (k === 'game' && set)).map((k) =>
    `<div><b>${pct(sums[k] / all)}</b><span>${GU_KIND[k]()}</span><span class="meta">${bytes(sums[k])}</span></div>`).join('')}</div>${
    set || READONLY ? '' : `<p class="hint">${esc(t('gu.sayKinds'))}</p>`}`);
  drawFitting($('guChart'), (width) => drawGroupBars($('guChart'), d, width));
  const kind = (g) => (!g ? '' : READONLY ? (d.kinds[g] ? GU_KIND[d.kinds[g]]() : '<span class="meta">–</span>')
    : `<select data-gu-kind="${esc(g)}" aria-label="${esc(t('gu.kindOf', { g }))}">${['', 'game', 'download', 'other'].map((k) =>
      `<option value="${k}"${(d.kinds[g] || '') === k ? ' selected' : ''}>${GU_KIND[k]()}</option>`).join('')}</select>`);
  const usersOf = (g) => (users ? num(users.groups[g.group] || 0) : d.users && !GU.usersError ? '<span class="meta">…</span>' : '–');
  $('guUsersHead').textContent = t(users && !users.by_user ? 'gu.addresses' : 'gu.users') + (users && users.hours < d.hours ? ` (${t('win.d7')})` : '');
  patch($('guBody'), d.groups.map((g) => `<tr data-row-id="g ${esc(g.group)}"${GU.open === g.group ? ' class="on"' : ''}>
    <td><i class="sw gu-c${GU_COLOUR.get(g.group) || 0}"></i> <button class="link" data-gu-open="${esc(g.group)}" aria-expanded="${GU.open === g.group}" aria-controls="guOne">${groupName(g.group)}</button></td>
    <td class="num"><meter min="0" max="1" value="${all ? guSize(g) / all : 0}"></meter> ${pct(all ? guSize(g) / all : 0)}</td>
    <td class="num">${bytes(g.from_origin)}</td><td class="num">${bytes(g.to_origin)}</td>
    <td class="num">${num(g.conns)}</td><td class="num">${usersOf(g)}</td><td>${kind(g.group)}</td></tr>`).join('') || emptyRow(7, t('traffic.empty')));
  const notes = [GU.said, GU.usersError, users && users.unsure ? t('gu.unsure', { n: users.unsure }) : ''].filter(Boolean);
  patch($('guNote'), notes.map((n) => `<p class="hint">${esc(n)}</p>`).join(''));
  drawGroupOne();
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
  const rest = d.groups.length > names.length, word = (g) => (g === null ? t('gu.others') : g || t('gm.noGroup'));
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
  if (!d || d.group !== GU.open) { patch(el, head + stateHtml(GU.oneError ? 'error' : 'loading', GU.oneError, 5)); return; }
  const cells = (r) => `<td class="num">${bytes(guSize(r))}</td><td class="num">${num(r.conns)}</td>`;
  const more = (n) => (n ? `<tr><td colspan="3" class="meta">${esc(t('gm.andMore', { n }))}</td></tr>` : '');
  if (d.users) d.users.forEach((r) => r.shown && whoCall({ [r.user]: r.shown }));
  patch(el, `${head}<div class="grid2 gu-parts"><div><h3>${t('gu.bigNames')}</h3><table class="t"><tbody>${d.names.map((r) => `<tr data-row-id="${esc(r.sni)}">
      <td class="name mono" dir="ltr">${esc(r.sni)}</td>${cells(r)}</tr>`).join('') + more(d.names_more) || emptyRow(3, t('traffic.empty'))}</tbody></table></div>
    <div><h3>${t(d.by_user ? 'gu.bigUsers' : 'gu.bigIps')} <span class="meta">${d.user_hours < d.hours ? t('gu.lastDay') : ''}</span></h3>${!d.users ? stateHtml('empty', t('gu.noLog')) : `<table class="t"><tbody>${
      d.users.map((r) => `<tr data-row-id="${esc(r.user || r.client_ip)}"><td>${r.user ? whoUser(r.user) : ipCell(r.client_ip, -3600 * d.user_hours, NOW)}</td>${cells(r)}</tr>`).join('') + more(d.users_more)
      + (d.unsure ? `<tr class="who-rest"><td><span title="${esc(whoWord('unsureWhy'))}">${esc(whoWord('unsure'))}</span></td>${cells(d.unsure)}</tr>` : '') || emptyRow(3, t('gm.nobody'))}</tbody></table>`}</div></div>`);
}

async function openGroup(group) {
  if (!GU.one || GU.one.group !== group) GU.one = null;
  GU.open = group;
  GU.oneError = '';
  drawGroups();
  if (group === null) return;
  const current = asking('gu-one');
  try {
    const got = await api(`/api/groups/open?group=${encodeURIComponent(group)}&hours=${GU.hours}`);
    if (!current() || GU.open !== group) return;
    GU.one = got;
  } catch (e) {
    if (!current()) return;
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
$('guOne').addEventListener('click', (e) => { if (e.target.closest('[data-gu-close]')) openGroup(null); });
TAB_LOADERS.groups = () => loadGroups();
document.addEventListener('sd:redraw', drawGroups);
document.addEventListener('sd:first', () => { if (GU.got) { GU.users = null; GU.one = null; loadGroups(); } });
