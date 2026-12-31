/* The state of the games: the groups of the domain list, on the Overview.
 *
 * The tiles come with GET /api/overview and are the server's verdicts: the
 * worst first, and red only if more than one client is hit. A click opens one:
 * the names that fail, who is affected, and the last hours (GET /api/games),
 * asked for once, when it is opened.
 */
'use strict';

const GM_FEW = 14;          // tiles; the rest one click away
let GM_ALL = false;
let GM_OPEN = null;         // the group that is open; '' is the one without a group
let GM = null;              // its answer
let GM_ERROR = '';

const gmUsers = (n, users) => (n === 1 ? t(users ? 'gm.user1' : 'gm.address1') : t(users ? 'gm.usersN' : 'gm.addressesN', { n }));

let GM_PLAT = prefs.get('sd_gm_plat') || '';       // only the groups of this platform

const gmDown = (g) => new Set((g.tests || []).filter((x) => x.state === 'down').map((x) => x.group));
/** First what is important to an admin, then what is in trouble, then the
 *  games, and what somebody called something else after them: each part the
 *  worst first, as the server has put them. An important group and a tested
 *  one have a tile without a connection, too. */
function gmOrder(g) {
  const down = gmDown(g), pins = Object.keys(SAID.groups).filter((x) => SAID.groups[x].pin).sort();
  const quiet = [...new Set(pins.concat((g.tests || []).map((x) => x.group)))].filter((x) => x && !g.tiles.some((y) => y.group === x))
    .map((group) => ({ group, conns: 0, problems: 0, users: 0, level: 'few', kind: saidOf(group).kind }));
  const bad = (x) => down.has(x.group) || x.level === 'bad';
  const place = (x) => (saidOf(x.group).pin ? (bad(x) ? 0 : 1) : bad(x) ? 2 : x.kind && x.kind !== 'game' ? 4 : 3);
  return g.tiles.concat(quiet).map((x, i) => [place(x), i, x]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map((x) => ({ ...x[2], first: x[0] < 3 }));
}
/** Under a tile: what its test says, or that only one is hit, or what kind of
 *  thing it is; and its platforms. */
function gmUnder(x, users) {
  const line = gtTile(x.group) || (x.level === 'one' ? `<span class="gt-line">${esc(x.failed_users === 1 ? t(users ? 'gm.oneUser' : 'gm.oneAddress') : t('gm.onlyFew', { u: gmUsers(x.failed_users, users) }))}</span>`
    : x.kind && x.kind !== 'game' ? `<span class="gt-line">${esc(guKindWord(x.kind))}</span>` : '');
  return line + (saidOf(x.group).platforms.length ? `<span class="gt-line">${platTags(x.group)}</span>` : '');
}

function drawGames() {
  const el = $('ovGames'), g = OV && OV.games;
  if (!g) { patch(el, stateHtml(OV_ERROR ? 'error' : 'loading', OV_ERROR, 3)); return; }
  const short = g.since && Date.now() / 1000 - g.since < OV.window_minutes * 60;
  $('gmSub').textContent = t('gm.sub', { m: OV.window_minutes }) + (short ? ' · ' + t('gm.since', { t: clock(g.since) }) : '');
  $('gmHelp').textContent = t('gm.help', { n: g.least, c: g.clients });
  $('gmAll').textContent = g.groups ? t('gm.all', { n: g.groups }) : t('gm.list');
  const all = gmOrder(g);
  GM_PLAT = platChoice($('gmPlat'), GM_PLAT);
  const shown = GM_PLAT ? all.filter((x) => saidOf(x.group).platforms.includes(GM_PLAT)) : all;
  /* What is broken does not go unseen because of a filter. */
  const down = gmDown(g), unseen = all.filter((x) => !shown.includes(x) && (x.level === 'bad' || down.has(x.group))).length;
  const note = unseen ? `<p class="hint gm-unseen">${esc(unseen === 1 ? t('gm.unseen1') : t('gm.unseen', { n: unseen }))}</p>` : '';
  if (!shown.length && GM_PLAT) {
    patch(el, quietHtml('idle', t('gm.noPlat', { m: OV.window_minutes, p: platWord(GM_PLAT) })) + note);
  } else if (!shown.length) {
    patch(el, quietHtml('idle', g.groups ? t('gm.none', { m: OV.window_minutes }) : t('gm.noGroups')));
  } else {
    const most = Math.max(GM_FEW, shown.filter((x) => x.first).length);
    const few = GM_ALL || shown.length <= most + 1 ? shown : shown.slice(0, most), rest = shown.length - few.length;
    patch(el, `${note}<div class="games">${few.map((x) => gameTile(x, x.conns ? gmUsers(x.users, g.by_user) : '',
      `data-game="${esc(x.group)}" aria-expanded="${GM_OPEN === x.group}" aria-controls="ovGame"`,
      [x.problems ? t('gm.hit', { u: gmUsers(x.failed_users, g.by_user) }) : '', bySaid(x, (y) => `${num(y.problems)}/${num(y.conns)}`)].filter(Boolean).join(' · '),
      gmUnder(x, g.by_user))).join('')}</div>${
      rest || (GM_ALL && shown.length > most + 1) ? `<button class="link gm-more" data-gm-all>${rest ? t('gm.more', { n: rest }) : t('gm.fewer')}</button>` : ''}`);
  }
  drawGame();
}

/** One group, opened under the tiles. */
function drawGame() {
  const el = $('ovGame');
  el.classList.toggle('hidden', GM_OPEN === null);
  if (GM_OPEN === null) { patch(el, ''); return; }
  const head = `<div class="game-head"><h3>${groupName(GM_OPEN)} <span class="meta">${GM && GM.group === GM_OPEN ? esc(t('gm.asOf', { t: clock(GM.ts) })) : ''}</span></h3>
    <button class="ghost" data-game-close>${t('gm.close')}</button></div>`;
  if (!GM || GM.group !== GM_OPEN) { patch(el, head + stateHtml(GM_ERROR ? 'error' : 'loading', GM_ERROR, 6)); return; }
  const more = (n, cols) => (n ? `<tr><td colspan="${cols}" class="meta">${esc(t('gm.andMore', { n }))}</td></tr>` : '');
  patch(el, `${head}<div class="game-parts">
    <div><h4>${t('gm.names')}</h4><table class="t"><tbody>${GM.names.map((r) => `<tr data-row-id="${esc(r.sni)}">
      <td class="name"><button class="link mono" data-game-name="${esc(r.sni)}" title="${esc(t('ov.seeInFeed'))}">${nameCell(r.sni)}</button>${srvFold(r, `gm ${r.sni}`)}</td>
      <td class="num">${esc(t('ov.failedOf', { p: r.problems, c: r.conns }))}</td></tr>${
        srvRows(r, `gm ${r.sni}`, (x) => `<td class="num">${esc(t('ov.failedOf', { p: x.problems, c: x.conns }))}</td>`)}`).join('') + more(GM.names_more, 2)
      || emptyRow(2, t('gm.noFail', { m: OV.window_minutes }))}</tbody></table></div>
    <div><h4>${whoFirst() ? t('gm.usersHit') : t('gm.addressesHit')}</h4><table class="t"><tbody>${GM.clients.map((r) => `<tr data-row-id="${esc(r.client_ip)}">
      <td>${ipCell(r.client_ip, Math.floor(GM.ts) - 60 * OV.window_minutes, Math.floor(GM.ts))}${srvFold(r, `gc ${r.client_ip}`)}</td>
      <td class="num">${esc(t('gm.failedN', { n: r.problems }))}</td></tr>${
        srvRows(r, `gc ${r.client_ip}`, (x) => `<td class="num">${esc(t('gm.failedN', { n: x.problems }))}</td>`)}`).join('') + more(GM.clients_more, 2)
      || emptyRow(2, t('gm.nobody'))}</tbody></table></div>
    <div><h4>${t('gm.chart', { h: GM.hours })}</h4><div id="gmChart" data-keep></div></div></div>${gtOpened(GM.tests)}`);
  gtDrawOpened(GM);
  drawFitting($('gmChart'), (width) => drawGameChart($('gmChart'), GM, width));
}

/** Connections, those that worked and on top those that failed. */
function drawGameChart(el, data, width) {
  if (!data.series.length) { el.innerHTML = stateHtml('empty', t('traffic.empty')); return; }
  const left = 38, right = 4, top = 8, height = 170, base = height - 20, plotW = width - left - right;
  const bars = chartBars(data, Math.floor(plotW / 8)), slot = plotW / bars.length, bw = Math.min(24, Math.max(2, slot - 2));
  const ticks = niceNumbers(Math.max(3, ...bars.map((b) => b.conns))), yMax = ticks[ticks.length - 1];
  const tall = (v) => (v / yMax) * (base - top);
  const out = ticks.map((v) => `<line class="${v ? 'grid' : 'axis'}" x1="${left}" x2="${width - right}" y1="${base - tall(v)}" y2="${base - tall(v)}"/>
    <text x="${left - 6}" y="${base - tall(v) + 4}" text-anchor="end">${compact(v)}</text>`);
  const secs = bars[0].end - bars[0].ts, at = (ts) => left + ((ts - bars[0].ts) / secs) * slot;
  const every = LABEL_STEPS.find((s) => s >= secs && (s / secs) * slot >= 62) || 604800;
  bars.forEach((b, i) => {
    const x = left + i * slot + (slot - bw) / 2, bad = b.problems ? Math.max(2, tall(b.problems)) : 0, good = tall(b.conns - b.problems);
    out.push(`<g class="bar${b.open ? ' open' : ''}">${good > 0 ? `<path class="s1" d="${barPath(x, base - good, bw, good, !bad)}"/>` : ''}${
      bad ? `<path class="sbad" d="${barPath(x, base - good - bad, bw, bad, true)}"/>` : ''}</g>`);
    if ((b.ts + SERVER_TZ) % every === 0 && left + i * slot < width - 34) out.push(`<text x="${left + i * slot}" y="${height - 4}">${esc(chartTime(b.ts, data.hours))}</text>`);
  });
  const pauses = pauseBoxes(data.down, at, left, width - right);
  chartFrame(el, { width, height, top, h: base - top, cursor: slot, inside: out.join('') + pauseMarks(pauses, top, base - top),
    label: chartLabel(`${groupText(data.group)}, ${t('gm.chart', { h: data.hours })}`, pauses),
    under: `<div class="legend"><span><i class="sw sw-from"></i>${esc(t('gm.worked'))}</span><span><i class="sw sw-bad"></i>${esc(t('gm.failed'))}</span>${pauses.length ? pauseKey() : ''}</div>` });
  chartHover(el, { count: bars.length, width, pauses, down: data.down, span: (i) => [bars[i].ts, bars[i].end],
    pick: (x) => (x < left ? -1 : Math.floor((x - left) / slot)), at: (i) => left + (i + 0.5) * slot, cursor: (i) => left + i * slot,
    tip: (i) => [`${chartWhen(bars[i].ts, data.hours)} – ${chartTime(bars[i].end, 1)}`,
      ['sw-from', num(bars[i].conns - bars[i].problems), t('gm.worked')], ['sw-bad', num(bars[i].problems), t('gm.failed')]] });
}

async function openGame(group) {
  GM_OPEN = group;
  GM = null;
  GM_ERROR = '';
  drawGames();
  if (group === null) { bothDrop('game'); return; }
  const current = asking('game');
  try {
    const put = (got) => { if (current() && GM_OPEN === group) { GM = got; drawGame(); } };
    const got = await (bothOn() ? bothRead('game', 'game', { group }, { tab: 'overview', word: () => groupText(group), soon: put })
      : api('/api/games?group=' + encodeURIComponent(group)));
    if (!current() || GM_OPEN !== group) return;
    GM = got;
  } catch (e) {
    if (!current()) return;
    GM_ERROR = e.message;
  }
  drawGame();
}

$('ovGames').addEventListener('click', (e) => {
  const b = e.target.closest('[data-game]');
  if (b) openGame(GM_OPEN === b.dataset.game ? null : b.dataset.game);
  if (e.target.closest('[data-gm-all]')) { GM_ALL = !GM_ALL; drawGames(); }
});
$('gmPlat').addEventListener('change', () => { GM_PLAT = $('gmPlat').value; prefs.set('sd_gm_plat', GM_PLAT); drawGames(); });
$('ovGame').addEventListener('click', (e) => {
  const name = e.target.closest('[data-game-name]');
  if (name) ovOpenFeed(name.dataset.gameName, true);
  if (!e.target.closest('[data-game-close]')) return;
  const was = GM_OPEN;
  openGame(null);
  const tile = [...$('ovGames').querySelectorAll('[data-game]')].find((x) => x.dataset.game === was);
  if (tile) tile.focus({ preventScroll: true });
});
document.addEventListener('sd:overview', drawGames);
document.addEventListener('sd:redraw', drawGames);
document.addEventListener('sd:said', drawGames);
document.addEventListener('sd:both', () => { if (GM_OPEN !== null) openGame(GM_OPEN); });
drawGames();
