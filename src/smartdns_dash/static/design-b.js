/* Design B: how the card overview lays out what overview.js knows. */
'use strict';

/* ---------- five destinations ---------- */
const LAST_IN_GROUP = {};

function drawGroups() {
  const active = document.querySelector('.tab.active');
  const group = active ? active.dataset.group : 'overview';
  LAST_IN_GROUP[group] = TAB;
  let shown = 0;
  document.querySelectorAll('.tab').forEach((b) => {
    const on = b.dataset.group === group;
    b.classList.toggle('hidden', !on);
    if (on) shown += 1;
  });
  $('subtabs').classList.toggle('hidden', shown < 2);
  document.querySelectorAll('.group').forEach((b) => {
    const on = b.dataset.group === group;
    b.classList.toggle('active', on);
    if (on) b.setAttribute('aria-current', 'true');
    else b.removeAttribute('aria-current');
  });
}
document.querySelectorAll('.group').forEach((b) => b.addEventListener('click', () => {
  showTab(LAST_IN_GROUP[b.dataset.group] || b.dataset.tabs.split(' ')[0]);
  window.scrollTo(0, 0);
}));

/* ---------- hero and tiles ---------- */
const TILES = ['server', 'proxy', 'now'];

function drawHero() {
  const head = ovHeadline();
  $('hero').className = 'hero lv-' + head.level;
  $('hero').innerHTML = `<h1>${icon(head.level)}<span>${esc(head.text)}</span></h1>
    <div class="tiles">${ovAnswers().map((a, i) => `
      <button class="tile lv-${a.level}" data-tile="${TILES[i]}">
        <span class="tile-label">${icon(a.level)}${esc(a.label)}</span>
        <strong>${esc(a.word)}</strong>
        <span class="tile-sub">${esc(a.sub)}</span>
      </button>`).join('')}</div>`;
  $('hero').querySelectorAll('[data-tile]').forEach((b) =>
    b.addEventListener('click', () => openTile(b.dataset.tile)));
}

/* ---------- cards ---------- */
function item(i, title, note, share, phrase) {
  return `<button class="item" data-row="${i}">
    <span class="item-name ${phrase ? '' : 'mono'}">${esc(title)}</span>
    <span class="item-note">${esc(note)}</span>
    <meter min="0" max="1" value="${share}"></meter></button>`;
}

function drawFailing() {
  if (!OV) return;
  $('ovWindow').textContent = t('ov.failingSub', { m: OV.window_minutes });
  const rows = ovFailing().slice(0, 6);
  $('ovFailing').innerHTML = rows.length
    ? rows.map((r, i) => item(i, ovName(r.sni), t('ov.failedOf', { p: r.problems, c: r.of }),
      r.share, r.sni === '(none)')).join('')
    : `<div class="alert ok">${icon('ok')} ${t('ov.failingNone', { m: OV.window_minutes })}</div>`;
  $('ovFailing').querySelectorAll('[data-row]').forEach((b) =>
    b.addEventListener('click', () => openDestination(rows[b.dataset.row])));
}

function drawOvTraffic() {
  document.querySelectorAll('.hour').forEach((b) =>
    b.classList.toggle('active', +b.dataset.h === OV_HOURS));
  if (!HISTORY_ENABLED) {
    $('ovChart').innerHTML = `<div class="alert info">${t('traffic.historyOff')}</div>`;
    return;
  }
  if (!OV_TRAFFIC) return;
  drawTraffic($('ovChart'), OV_TRAFFIC, window.innerWidth < 640 ? 230 : 300);
  const rows = OV_TRAFFIC.top_clients.slice(0, 6);
  const size = (r) => r.from_origin + r.to_origin;
  const max = Math.max(1, ...rows.map(size));
  $('ovClients').innerHTML = rows.length
    ? rows.map((r, i) => item(i, r.client_ip, bytes(size(r)), size(r) / max)).join('')
    : `<div class="empty">${t('traffic.empty')}</div>`;
  $('ovClients').querySelectorAll('[data-row]').forEach((b) =>
    b.addEventListener('click', () => openClient(rows[b.dataset.row])));
}

/* ---------- the sheet: details on click ---------- */
function openSheet(title, html, actions) {
  $('sheetTitle').textContent = title;
  $('sheetBody').innerHTML = html + (actions ? '<div class="btn-row">' + actions.map((a, i) =>
    `<button class="${i ? '' : 'primary'}" data-act="${i}">${esc(a[0])}</button>`).join('') + '</div>' : '');
  $('sheetBody').querySelectorAll('[data-act]').forEach((b) => b.addEventListener('click', () => {
    $('sheet').close();
    actions[b.dataset.act][1]();
  }));
  if (!$('sheet').open) $('sheet').showModal();
}
$('sheetClose').addEventListener('click', () => $('sheet').close());
$('sheet').addEventListener('click', (e) => { if (e.target === $('sheet')) $('sheet').close(); });

function findingsHtml(list) {
  return list.map((f) => `<div class="alert ${severityClass(f.severity)}">
    <strong>${esc(subjectOf(f.id, f.subject))}</strong> <span class="meta">${esc(ovSince(f.id))}</span>
    <div>${esc(msg(f.detail))}</div></div>`).join('');
}
function componentsHtml() {
  return `<h3>${t('ov.components')}</h3>` + ovComponents(LAST_STATUS).map((c) => `
    <div class="comp lv-${c.level}">${icon(c.level)}
      <span class="comp-name"><bdi>${esc(c.name)}</bdi></span>
      <span class="comp-state"><bdi>${esc(c.state)}</bdi></span>
      <span class="comp-note"><bdi>${esc(c.note)}</bdi></span></div>`).join('');
}
function recentHtml(rows) {
  return `<h3>${t('ov.recentFor')}</h3>` + (rows.length
    ? `<div class="scroll"><table class="t"><tbody>${rows.map((r) => `
        <tr class="${r.problem ? 'problem' : ''}"><td>${esc(r.time)}</td><td>${esc(r.client_ip)}</td>
        <td class="name">${sniCell(r)}</td><td>${originCell(r, false)}</td></tr>`).join('')}</tbody></table></div>`
    : `<p class="meta">${t('ov.noRecent')}</p>`);
}

function openTile(which) {
  if (!OV) return;
  if (which === 'server') {
    openSheet(t('ov.server'), findingsHtml(OV.server.findings) + componentsHtml());
  } else if (which === 'proxy') {
    const a = ovAnswers()[1];
    openSheet(t('ov.proxy'), findingsHtml(OV.proxy.findings) +
      `<p>${esc(a.sub)}${OV.proxy.conns ? ` (${esc(pct(OV.proxy.rate))})` : ''}` +
      (OV.last_connection ? `<br>${esc(t('ov.lastConn', { t: t('u.ago', { t: ago(OV.last_connection) }) }))}` : '') +
      '</p>' + recentHtml(ovRecentFor((r) => r.problem)),
    [[t('ov.seeInFeed'), () => ovOpenFeed('', true)]]);
  } else {
    const list = ovProblems();
    openSheet(t('ov.now'), list.length ? findingsHtml(list)
      : `<div class="alert ok">${t('events.none')}</div>`,
    [[t('tab.events'), () => showTab('events')]]);
  }
}

function openDestination(r) {
  const none = r.sni === '(none)';
  openSheet(ovName(r.sni),
    `<p class="big">${esc(t('ov.failedOf', { p: r.problems, c: r.of }))}</p>
     <meter min="0" max="1" value="${r.share}"></meter>` +
    (none ? `<div class="alert info">${t('ov.noNameHelp')}</div>` : '') +
    recentHtml(ovRecentFor((x) => (none ? !x.sni : x.sni === r.sni))),
    none ? [[t('ov.seeInFeed'), () => ovOpenFeed(r.sni, true)]]
      : [[t('ov.checkName'), () => ovCheckName(r.sni)],
         [t('ov.seeInFeed'), () => ovOpenFeed(r.sni, false)]]);
}

function openClient(r) {
  openSheet(r.client_ip,
    `<p class="big">${bytes(r.from_origin + r.to_origin)}</p>
     <p>${esc(t('ov.failedOf', { p: r.problems, c: r.conns }))}</p>` +
    recentHtml(ovRecentFor((x) => x.client_ip === r.client_ip)),
    [[t('ov.debugClient'), () => ovDebugClient(r.client_ip)]]);
}

/* ---------- wiring ---------- */
function drawAll() { drawGroups(); drawHero(); drawFailing(); drawOvTraffic(); }

document.addEventListener('sd:overview', () => { drawHero(); drawFailing(); });
document.addEventListener('sd:traffic', drawOvTraffic);
document.addEventListener('sd:link', drawHero);
document.addEventListener('sd:redraw', () => { if ($('sheet').open) $('sheet').close(); drawAll(); });
document.addEventListener('sd:tab', drawAll);
document.querySelectorAll('.hour').forEach((b) => b.addEventListener('click', () => {
  OV_HOURS = +b.dataset.h;
  loadOverviewTraffic();
}));

drawAll();
