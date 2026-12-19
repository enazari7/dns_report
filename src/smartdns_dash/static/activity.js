/* The activity log, for the logs account: one search form, a summary and the
 * rows. Plain JS, no build step, like the rest. Times come from the server,
 * already in its time zone. */
'use strict';

const B = document.body;
const CSRF = B.dataset.csrf;
const BASE = B.dataset.base || '';
const $ = (id) => document.getElementById(id);

const STR = {
  'act.title':   ['Activity log', 'گزارش فعالیت'],
  'act.theme':   ['Light or dark', 'روشن یا تیره'],
  'act.signout': ['Sign out', 'خروج'],
  'act.search':  ['Search', 'جست‌وجو'],
  'act.notice':  [
    'An address is not a person. Addresses change hands: one user gets a new address, another inherits the old one. What is here says what an address did, at a time. Every search and export is recorded, with what was searched for, and the operator can see it.',
    'آدرس IP یک شخص نیست. آدرس‌ها دست‌به‌دست می‌شوند: یک کاربر آدرس تازه می‌گیرد و کاربر دیگری آدرس قبلی را. آن‌چه این‌جاست می‌گوید یک آدرس در یک زمان چه کرده است. هر جست‌وجو و هر خروجی، با آن‌چه جست‌وجو شده، ثبت می‌شود و اپراتور آن را می‌بیند.'],
  'act.how': [
    'Give an address to see the names it asked for and the connections it made; a domain to see which addresses used it (the domain and everything under it); or only a time range to see every row in it (at most %h hours). DNS rows are per minute, with how many times; connections are to the second.',
    'یک آدرس بده تا نام‌هایی که پرسیده و اتصال‌هایی که برقرار کرده را ببینی؛ یک دامنه تا ببینی کدام آدرس‌ها از آن استفاده کرده‌اند (خود دامنه و همهٔ زیردامنه‌ها)؛ یا فقط یک بازهٔ زمانی تا همهٔ ردیف‌های آن را ببینی (حداکثر %h ساعت). ردیف‌های DNS دقیقه‌ای‌اند، با تعداد دفعات؛ اتصال‌ها تا ثانیه.'],
  'act.ip':      ['IP address', 'آدرس IP'],
  'act.domain':  ['Domain', 'دامنه'],
  'act.from':    ['From', 'از'],
  'act.to':      ['To', 'تا'],
  'act.go':      ['Search', 'جست‌وجو'],
  'act.csv':     ['Export CSV', 'خروجی CSV'],
  'act.tz':      ['Times are the server\'s (%z).', 'زمان‌ها به وقت سرور است (%z).'],
  'act.kept':    ['%h days for fast search, %k in all · %d days kept', '%h روز برای جست‌وجوی سریع، %k روز در کل · %d روز نگه‌داری شده'],
  'act.working': ['Searching… %p', 'در حال جست‌وجو… %p'],
  'act.cancel':  ['Cancel', 'لغو'],
  'act.cancelled': ['Cancelled. What was found until then:', 'لغو شد. آن‌چه تا آن موقع پیدا شد:'],
  'act.names':   ['Names this address used', 'نام‌هایی که این آدرس استفاده کرده'],
  'act.ips':     ['Addresses that used this domain', 'آدرس‌هایی که از این دامنه استفاده کرده‌اند'],
  'act.rows':    ['Rows %a–%b of %n, in time order', 'ردیف‌های %a تا %b از %n، به ترتیب زمان'],
  'act.noRows':  ['Nothing found in this range.', 'در این بازه چیزی پیدا نشد.'],
  'act.rowsLater': ['For a domain over more than a day, the addresses are listed; give an address, or a day, to see the rows.',
                    'برای یک دامنه در بیش از یک روز، فقط آدرس‌ها فهرست می‌شوند؛ برای دیدن ردیف‌ها یک آدرس یا یک روز بده.'],
  'act.prev':    ['Earlier rows', 'ردیف‌های قبلی'],
  'act.next':    ['Later rows', 'ردیف‌های بعدی'],
  'act.archived':['%n of these days are archived: slower to search.', '%n روز از این روزها بایگانی شده: جست‌وجو کندتر است.'],
  'act.missing': ['Nothing is kept for %n of these days.', 'برای %n روز از این روزها چیزی نگه داشته نشده.'],
  'col.when':    ['When', 'زمان'],
  'col.first':   ['First', 'اولین بار'],
  'col.last':    ['Last', 'آخرین بار'],
  'col.name':    ['Name', 'نام'],
  'col.ip':      ['Address', 'آدرس'],
  'col.what':    ['What', 'چه'],
  'col.times':   ['Times', 'دفعات'],
  'col.dns':     ['DNS', 'DNS'],
  'col.conns':   ['Connections', 'اتصال‌ها'],
  'k.dns':       ['DNS %t', 'DNS %t'],
  'k.conn':      ['connection', 'اتصال'],
  'k.proxied':   ['through us', 'از طریق ما'],
  'k.direct':    ['direct', 'مستقیم'],
  'k.bytes':     ['↓%d ↑%u in %s s', '↓%d ↑%u در %s ثانیه'],
  'k.failed':    ['failed: %r', 'ناموفق: %r'],
};

let LANG = localStorage.getItem('sd_lang') || B.dataset.lang || 'fa';
let STATUS = null;
let LAST = null;     // the last query: {ip, domain, from, to}
let JOB = null;

function t(key, vars) {
  const row = STR[key];
  let s = row ? (LANG === 'fa' ? row[1] : row[0]) : key;
  for (const k in vars || {}) {
    const v = vars[k];
    s = s.split('%' + k).join(typeof v === 'number' ? num(v) : v);
  }
  return s;
}
function msg(m) { return m == null ? '' : typeof m === 'string' ? m : (m[LANG] || m.en || ''); }
function num(n) { return Number(n).toLocaleString(LANG === 'fa' ? 'fa-IR' : 'en-US'); }
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function bytes(n) {
  if (n == null || n === '') return '-';
  if (n < 1024) return String(n);
  if (n < 1048576) return (n / 1024).toFixed(1) + 'K';
  if (n < 1073741824) return (n / 1048576).toFixed(1) + 'M';
  return (n / 1073741824).toFixed(1) + 'G';
}

async function api(path, opts) {
  const o = Object.assign({ headers: {} }, opts || {});
  if (o.body !== undefined && typeof o.body !== 'string') {
    o.body = JSON.stringify(o.body);
    o.headers['Content-Type'] = 'application/json';
  }
  if (o.method && o.method !== 'GET') o.headers['X-CSRF-Token'] = CSRF;
  const r = await fetch(BASE + path, Object.assign({ credentials: 'same-origin' }, o));
  if (r.status === 401) { location.href = BASE + '/login'; throw new Error('signed out'); }
  if (!r.ok) {
    let d = null;
    try { d = (await r.json()).detail; } catch (e) { /* not JSON */ }
    throw new Error(msg(d) || `HTTP ${r.status}`);
  }
  return opts && opts.raw ? r : r.json();
}

function applyLang() {
  document.documentElement.lang = LANG;
  document.documentElement.dir = LANG === 'fa' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    el.textContent = t(el.dataset.i18n, { h: STATUS ? STATUS.limits.all_hours : 6 });
  });
  document.querySelectorAll('[data-i18n-title]').forEach((el) => { el.title = t(el.dataset.i18nTitle); });
  document.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b.dataset.lang === LANG));
  drawStatus();
  if (LAST && LAST.result) draw(LAST.result);
}

document.querySelectorAll('.seg-btn').forEach((b) => b.addEventListener('click', () => {
  LANG = b.dataset.lang;
  localStorage.setItem('sd_lang', LANG);
  applyLang();
}));
$('themeBtn').addEventListener('click', () => {
  const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  document.documentElement.dataset.theme = next;
  localStorage.setItem('sd_theme', next);
});
$('actHelpBtn').addEventListener('click', () => {
  const open = $('actHelp').classList.toggle('hidden') === false;
  $('actHelpBtn').setAttribute('aria-expanded', String(open));
});

function drawStatus() {
  const s = STATUS;
  if (!s) return;
  $('actTz').textContent = t('act.tz', { z: s.timezone });
  $('actKept').textContent = t('act.kept', { h: s.hot_days, k: s.keep_days, d: s.days.length });
  $('actOff').innerHTML = s.off ? `<div class="alert warn">${esc(msg(s.off))}</div>` : '';
}

function what(r) {
  if (r.kind === 'dns') {
    return `${esc(t('k.dns', { t: r.type }))} · ${esc(r.rcode)} · ` +
      `<span class="tag ${r.proxied ? 'ok' : ''}">${t(r.proxied ? 'k.proxied' : 'k.direct')}</span>`;
  }
  return `${t('k.conn')} · ` + (r.result === 'ok'
    ? esc(t('k.bytes', { d: bytes(r.down), u: bytes(r.up), s: r.seconds }))
    : `<span class="tag bad">${esc(t('k.failed', { r: r.result }))}</span>`);
}

function draw(res) {
  const out = [];
  const arch = res.days.filter((d) => d.kind === 'archive').length;
  const miss = res.days.filter((d) => d.kind === 'missing').length;
  if (res.cancelled) out.push(`<div class="alert warn">${t('act.cancelled')}</div>`);
  if (arch) out.push(`<p class="meta">${t('act.archived', { n: arch })}</p>`);
  if (miss) out.push(`<p class="meta">${t('act.missing', { n: miss })}</p>`);
  if (res.summary.length) {
    const byIp = !!LAST.ip;
    out.push(`<div class="card"><h2>${t(byIp ? 'act.names' : 'act.ips')} <span class="meta">${num(res.summary_total)}</span></h2>
      <div class="scroll"><table class="t"><thead><tr>
      <th>${t(byIp ? 'col.name' : 'col.ip')}</th><th>${t('col.first')}</th><th>${t('col.last')}</th>
      ${byIp ? `<th class="num">${t('col.dns')}</th><th class="num">${t('col.conns')}</th>` : `<th class="num">${t('col.times')}</th>`}
      </tr></thead><tbody>${res.summary.map((e) => `<tr>
        <td class="name mono" dir="ltr"><a href="#" data-pick="${esc(byIp ? e.name : e.ip)}">${esc(byIp ? e.name : e.ip)}</a>
          ${byIp && e.proxied ? `<span class="tag ok">${t('k.proxied')}</span>` : ''}</td>
        <td dir="ltr">${esc(e.first_when)}</td><td dir="ltr">${esc(e.last_when)}</td>
        ${byIp ? `<td class="num">${num(e.dns)}</td><td class="num">${num(e.conn)}</td>` : `<td class="num">${num(e.n)}</td>`}
      </tr>`).join('')}</tbody></table></div></div>`);
  }
  if (!res.rows_shown) {
    out.push(`<div class="alert info">${t('act.rowsLater')}</div>`);
  } else if (!res.rows.length) {
    out.push(`<div class="card"><div class="empty">${t('act.noRows')}</div></div>`);
  } else {
    const a = res.offset + 1, b = res.offset + res.rows.length;
    out.push(`<div class="card"><div class="toolbar"><h2>${t('act.rows', { a, b, n: res.total })}</h2>
      <div class="end btn-line">
      <button id="actPrev" class="ghost" ${res.offset ? '' : 'disabled'}>${t('act.prev')}</button>
      <button id="actNext" class="ghost" ${b < res.total ? '' : 'disabled'}>${t('act.next')}</button></div></div>
      <div class="scroll tall"><table class="t"><thead><tr>
      <th>${t('col.when')}</th><th>${t('col.ip')}</th><th>${t('col.name')}</th><th>${t('col.what')}</th><th class="num">${t('col.times')}</th>
      </tr></thead><tbody>${res.rows.map((r) => `<tr>
        <td dir="ltr" class="mono">${esc(r.when)}</td><td dir="ltr" class="mono">${esc(r.ip)}</td>
        <td dir="ltr" class="name mono">${esc(r.name || '-')}</td><td>${what(r)}</td>
        <td class="num">${r.kind === 'dns' ? num(r.count) : ''}</td></tr>`).join('')}</tbody></table></div></div>`);
  }
  $('actOut').innerHTML = out.join('');
  document.querySelectorAll('[data-pick]').forEach((el) => el.addEventListener('click', (e) => {
    e.preventDefault();
    if (LAST.ip) { $('actDomain').value = el.dataset.pick; } else { $('actIp').value = el.dataset.pick; }
    run(0);
  }));
  if ($('actPrev')) {
    $('actPrev').addEventListener('click', () => run(Math.max(0, res.offset - res.page), true));
    $('actNext').addEventListener('click', () => run(res.offset + res.page, true));
  }
}

function form() {
  return { ip: $('actIp').value.trim(), domain: $('actDomain').value.trim(),
           from: $('actFrom').value, to: $('actTo').value };
}

async function run(offset, samePage) {
  const q = samePage && LAST ? LAST : form();
  LAST = Object.assign({}, q);
  if (JOB) JOB.cancelled = true;
  const me = JOB = { cancelled: false };
  $('actOut').innerHTML = `<div class="alert info">${t('act.working', { p: '' })}
    <button id="actStop" class="ghost">${t('act.cancel')}</button></div>`;
  try {
    let j = await api('/api/activity/search', { method: 'POST', body: Object.assign({ offset }, q) });
    $('actStop').addEventListener('click', () => {
      api(`/api/activity/jobs/${j.id}/cancel`, { method: 'POST' }).catch(() => {});
    });
    while (!j.done) {
      if (me.cancelled) return;
      const [d, n] = j.progress;
      const p = $('actOut').querySelector('.alert');
      if (p && n) p.firstChild.textContent = t('act.working', { p: `${num(d)}/${num(n)}` }) + ' ';
      await new Promise((res) => setTimeout(res, 500));
      j = await api(`/api/activity/jobs/${j.id}`);
    }
    if (me.cancelled) return;
    if (j.error) throw new Error(msg(j.error));
    LAST.result = j.result;
    draw(j.result);
  } catch (e) {
    $('actOut').innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
  }
}

$('actForm').addEventListener('submit', (e) => { e.preventDefault(); run(0); });
$('actCsv').addEventListener('click', async () => {
  try {
    const r = await api('/api/activity/export', { method: 'POST', body: form(), raw: true });
    const blob = await r.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = (r.headers.get('Content-Disposition') || '').split('filename="')[1]?.replace('"', '') || 'activity.csv';
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  } catch (e) {
    $('actOut').innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
  }
});

(async () => {
  try {
    STATUS = await api('/api/activity/status');
    $('actFrom').value = STATUS.day_ago;
    $('actTo').value = STATUS.now;
  } catch (e) {
    $('actOut').innerHTML = `<div class="alert error">${esc(e.message)}</div>`;
  }
  applyLang();
})();
