/* Design A: how the operations console lays out what overview.js knows. */
'use strict';

const STRIP_GOES_TO = ['overview', 'traffic', 'events'];

function drawStrip() {
  $('strip').innerHTML = ovAnswers().map((a, i) => `
    <button class="cell lv-${a.level}" data-go="${STRIP_GOES_TO[i]}">
      ${icon(a.level)}
      <span class="cell-label">${esc(a.label)}</span>
      <strong>${esc(a.word)}</strong>
      <span class="cell-sub">${esc(a.sub)}</span>
    </button>`).join('');
}

function drawProblems() {
  const list = ovProblems();
  $('ovProblems').innerHTML = !OV ? `<p class="empty">${t('ov.loading')}</p>`
    : list.length ? list.map((f) => {
      const lv = f.severity === 'critical' ? 'bad' : 'warn';
      return `<div class="problem-row lv-${lv}">${icon(lv)}
        <div><strong>${esc(subjectOf(f.id, f.subject))}</strong> <span class="meta">${esc(ovSince(f.id))}</span>
        <p>${esc(msg(f.detail))}</p></div></div>`;
    }).join('')
    : `<div class="problem-row lv-ok">${icon('ok')}<div><strong>${t('events.none')}</strong></div></div>`;
}

function drawFailing() {
  if (!OV) return;
  $('ovWindow').textContent = t('ov.failingSub', { m: OV.window_minutes });
  const rows = ovFailing();
  const body = $('ovFailing');
  body.innerHTML = rows.length ? rows.map((r, i) => `<tr>
      <td class="name ${r.sni === '(none)' ? 'phrase' : ''}"><button class="link ${r.sni === '(none)' ? '' : 'mono'}"
        data-row="${i}" title="${esc(r.sni === '(none)' ? t('ov.noNameHelp') : t('ov.seeInFeed'))}">${esc(ovName(r.sni))}</button></td>
      <td class="phrase">${esc(t('ov.failedOf', { p: r.problems, c: r.of }))}</td>
      <td class="meter-cell"><meter min="0" max="1" value="${r.share}"></meter></td>
      <td class="num">${Math.round(100 * r.share)}%</td></tr>`).join('')
    : emptyRow(4, t('ov.failingNone', { m: OV.window_minutes }));
  body.querySelectorAll('[data-row]').forEach((b) => b.addEventListener('click', () =>
    ovOpenFeed(rows[b.dataset.row].sni, true)));
}

function drawComponents() {
  $('ovComp').innerHTML = ovComponents(LAST_STATUS).map((c) => `
    <div class="comp lv-${c.level}">${icon(c.level)}
      <span class="comp-name"><bdi>${esc(c.name)}</bdi></span>
      <span class="comp-state"><bdi>${esc(c.state)}</bdi></span>
      <span class="comp-note"><bdi>${esc(c.note)}</bdi></span></div>`).join('');
}

function drawOvTraffic() {
  document.querySelectorAll('.hour').forEach((b) =>
    b.classList.toggle('active', +b.dataset.h === OV_HOURS));
  if (!HISTORY_ENABLED) {
    $('ovChart').innerHTML = `<p class="empty">${t('traffic.historyOff')}</p>`;
    $('ovClients').innerHTML = emptyRow(4, '—');
    return;
  }
  if (!OV_TRAFFIC) return;
  drawTraffic($('ovChart'), OV_TRAFFIC, 190);
  const rows = OV_TRAFFIC.top_clients.slice(0, 8);
  $('ovClients').innerHTML = rows.length ? rows.map((r) => `<tr>
      <td><button class="link mono" data-ip="${esc(r.client_ip)}" title="${esc(t('ov.debugClient'))}">${esc(r.client_ip)}</button></td>
      <td class="num">${r.conns}</td><td class="num">${r.problems}</td>
      <td class="num">${bytes(r.from_origin + r.to_origin)}</td></tr>`).join('')
    : emptyRow(4, t('traffic.empty'));
  $('ovClients').querySelectorAll('[data-ip]').forEach((b) =>
    b.addEventListener('click', () => ovDebugClient(b.dataset.ip)));
}

function drawOvFeed() {
  if (TAB !== 'overview') return;
  const rows = feedRows.slice(-12).reverse();
  $('ovFeed').innerHTML = rows.length ? rows.map((r) => `<tr class="${r.problem ? 'problem' : ''}">
      <td>${esc(r.time)}</td><td>${esc(r.client_ip)}</td><td class="name">${sniCell(r)}</td>
      <td>${originCell(r, false)}</td><td class="num">${bytes(r.from_origin)}</td></tr>`).join('')
    : emptyRow(5, t('feed.empty'));
}

function drawAll() {
  drawStrip(); drawProblems(); drawFailing(); drawComponents(); drawOvTraffic(); drawOvFeed();
  $('phoneTab').textContent = TAB ? document.querySelector('.tab.active span').textContent : '';
}

document.addEventListener('sd:overview', () => { drawStrip(); drawProblems(); drawFailing(); });
document.addEventListener('sd:status', drawComponents);
document.addEventListener('sd:events', drawProblems);
document.addEventListener('sd:traffic', drawOvTraffic);
document.addEventListener('sd:feed', drawOvFeed);
document.addEventListener('sd:link', drawStrip);
document.addEventListener('sd:redraw', drawAll);
document.addEventListener('sd:tab', () => { menu(false); drawAll(); });
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-go]');
  if (b) showTab(b.dataset.go);
});
document.querySelectorAll('.hour').forEach((b) => b.addEventListener('click', () => {
  OV_HOURS = +b.dataset.h;
  loadOverviewTraffic();
}));

/* The sidebar is a drawer on a phone. */
function menu(open) {
  document.body.classList.toggle('menu-open', open);
  $('menuBtn').setAttribute('aria-expanded', open);
}
$('menuBtn').addEventListener('click', () =>
  menu(!document.body.classList.contains('menu-open')));
$('shade').addEventListener('click', () => menu(false));
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') menu(false); });

drawAll();
