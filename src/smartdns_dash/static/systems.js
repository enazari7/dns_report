/* Settings > Users and API, and Settings > Other systems: who may sign in,
 * the tokens of other systems, the webhook, Telegram, the neighbour, the reference servers and where
 * the user names come from; and
 * "Compare with a reference server" in Compare servers.
 *
 * Every rule here is the server's. A list is drawn again when it changes, a
 * form is not: what somebody is typing stays. What ends something asks first,
 * in the card itself. A token or a secret is shown once, until it is closed or
 * the place is left.
 */
'use strict';

const SY = { users: null, tokens: null, hook: null, refs: null, names: null, tg: null, near: null };
/* What each card says of the last thing done in it: () => html, so that it is
   in the right language after a change of that. */
const SY_SAID = { us: null, tk: null, wh: null, rf: null, nm: null, tg: null, nb: null };
/* A token or a secret stays while something else is done in its card:
   key => html, for each card. */
const SY_ONCE = { us: new Map(), tk: new Map(), wh: new Map(), rf: new Map(), nm: new Map(), tg: new Map(), nb: new Map() };
/* The question that waits for its answer: { card, html(), go(), yes, back } */
let SY_ASK = null;

const pill = (kind, words) => `<span class="pill ${kind}">${words}</span>`;
const mono = (text) => `<bdi class="mono" dir="ltr">${esc(text)}</bdi>`;
const roleName = (r) => ({ operator: t('us.admin'), support: t('us.support'), viewer: t('us.viewer'), logs: t('us.logs') }[r] || esc(r));
const when = (ts) => (ts ? timeSpan(fullTime(ts, false)) : t('sy.never'));
/** A cell that is a line of its own card on a phone, with its column's name. */
const cell = (label, html, cls) => `<td data-l="${esc(label)}" ${cls ? `class="${cls}"` : ''}><div>${html}</div></td>`;

function drawSaid(card) {
  if ($(`${card}Out`)) patch($(`${card}Out`), [...SY_ONCE[card].values(), SY_SAID[card]].map((fn) => (fn ? fn() : '')).join(''));
}
function sayIn(card, fn) { SY_SAID[card] = fn; drawSaid(card); }
const wrongIn = (card, e) => sayIn(card, () => alertBox('error', esc(e.message)));

/** A secret, once: shown whole, with a button that copies it. */
function onceHtml(words, secret, key) {
  return `<div class="alert ok" data-row-id="once ${esc(key)}"><strong>${words}</strong> ${t('sy.once')}
    <div class="once"><code class="mono" dir="ltr">${esc(secret)}</code>
    <button type="button" data-copy="${esc(secret)}">${t('sy.copy')}</button>
    <button type="button" class="ghost" data-once="${esc(key)}">${t('sy.close')}</button></div></div>`;
}
/* Where each card is. */
const SY_HOME = { us: 'users', tk: 'users', wh: 'systems', rf: 'systems', nm: 'systems', tg: 'systems', nb: 'systems' };
/** `left`: what is said instead if the place was left before the answer came: a
 *  secret does not wait there for whoever comes next. */
function sayOnce(card, key, words, secret, left) {
  if (TAB !== SY_HOME[card]) { sayIn(card, () => alertBox('warn', left())); return; }
  SY_ONCE[card].set(key, () => onceHtml(words(), secret, key));
  sayIn(card, null);
}

/* ================= a question first ================= */
function askFirst(card, html, go, yes, danger = true) {
  SY_ASK = { card, html, go, yes, danger, back: document.activeElement };
  sayIn(card, null);
  drawAsk();
  toAsk(card);
}
function toAsk(card) {
  const first = $(`${card}Ask`).querySelector('input, [data-ask="yes"]');
  if (first) first.focus();
}
/** Whoever has gone on to something else meanwhile stays there. */
function movedOn(card) {
  const now = document.activeElement;
  return !!now && now !== document.body && now.isConnected && !$(`${card}Ask`).contains(now);
}
/** The question is gone: back to where it was asked from, or, if that went with
 *  it, to what is said of it. */
function backFrom(a) {
  if (movedOn(a.card)) return;
  const at = a.back, out = $(`${a.card}Out`);
  const to = at && at !== document.body && at.isConnected && !at.disabled ? at : out;
  if (to === out) out.tabIndex = -1;
  to.focus({ preventScroll: true });
}
function drawAsk() {
  Object.keys(SY_HOME).forEach((card) => {
    const box = $(`${card}Ask`);
    if (!box) return;
    const a = SY_ASK && SY_ASK.card === card ? SY_ASK : null;
    /* What was typed belongs to its own question. */
    const typed = a && box.asks === a && box.querySelector('input') ? box.querySelector('input').value : null;
    box.asks = a;
    if (!a) { box.innerHTML = ''; return; }
    box.innerHTML = `<form class="alert ${a.danger ? 'warn' : 'info'} asks">${a.html()}
      <span class="btn-line"><button type="submit" data-ask="yes" class="${a.danger ? 'danger' : 'primary'}">${a.yes()}</button>
      <button type="button" data-ask="no">${t('set.cancel')}</button></span></form>`;
    if (typed !== null) box.querySelector('input').value = typed;
    const lock = () => box.querySelectorAll('button').forEach((b) => { b.disabled = !!a.busy; });
    lock();
    box.querySelector('form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const input = box.querySelector('input'), value = input ? input.value : '';
      if (a.busy) return;
      a.busy = true;
      lock();
      let done = false;
      try {
        await a.go(value);
        done = true;
      } catch (err) { wrongIn(card, err); }
      a.busy = false;
      /* Another question meanwhile: it is left as it is. */
      if (SY_ASK !== a) return;
      const away = movedOn(card);
      if (done) SY_ASK = null;
      drawAsk();
      if (done) backFrom(a); else if (!away) toAsk(card);
    });
  });
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest && e.target.closest('[data-ask="no"], [data-copy], [data-once]');
  if (!b) return;
  if (b.dataset.once) {
    const card = Object.keys(SY_ONCE).find((k) => SY_ONCE[k].delete(b.dataset.once));
    if (card) { drawSaid(card); backFrom({ card }); }
    return;
  }
  if (b.dataset.copy) {
    const ok = await copyText(b.dataset.copy);
    b.textContent = ok ? t('sy.copied') : copyNo();
    return;
  }
  const a = SY_ASK;
  SY_ASK = null;
  drawSystems();
  if (a) backFrom(a);
});

/* ================= users ================= */
function drawUsers() {
  const box = $('usList');
  if (!box || !SY.users) return;
  const rows = SY.users.users.map((u) => {
    const me = u.you ? 'disabled' : '', n = esc(u.name);
    const roles = ['operator', 'support', 'viewer', 'logs'].map((r) =>
      `<option value="${r}" ${r === u.role ? 'selected' : ''}>${roleName(r)}</option>`).join('');
    return `<tr data-row-id="${n}">
      ${cell(t('us.name'), `${mono(u.name)}${u.you ? ` <span class="tag">${t('us.you')}</span>` : ''}`, 'name')}
      ${cell(t('us.role'), `<select data-us="role" data-n="${n}" aria-label="${t('us.role')}" ${me}>${roles}</select>`)}
      ${cell(t('us.state'), u.disabled ? pill('warn', t('us.off')) : pill('ok', t('us.on')))}
      ${cell(t('us.last'), when(u.last_login))}
      <td class="acts"><button data-us="${u.disabled ? 'enable' : 'disable'}" data-n="${n}" ${me}>${u.disabled ? t('us.enable') : t('us.disable')}</button>
        <button data-us="password" data-n="${n}">${t('us.reset')}</button>
        <button data-us="remove" data-n="${n}" class="danger" ${me}>${t('us.remove')}</button></td></tr>`;
  }).join('');
  patch(box, (SY.users.trouble ? alertBox('error', esc(SY.users.trouble)) : '')
    + `<table class="t cards"><thead><tr><th>${t('us.name')}</th><th>${t('us.role')}</th><th>${t('us.state')}</th>
      <th>${t('us.last')}</th><th></th></tr></thead><tbody>${rows}</tbody></table>`);
  [...$('usRole').options].forEach((o) => { o.textContent = roleName(o.value); });
  $('usExport').checked = SY.users.support_export;
  drawRoleHint();
}
const least = (role) => t('us.min', { n: num(SY.users ? SY.users.min_password[role] : 8) });
function drawRoleHint() {
  const r = $('usRole').value;
  $('usRoleHint').textContent = `${{ operator: t('us.adminHint'), support: t('us.supportHint'), viewer: t('us.viewerHint'), logs: t('us.logsHint') }[r]} ${least(r)}`;
}
async function userDo(what, body) {
  SY.users = await post(`/api/settings/users/${what}`, body);
  drawUsers();
}
function userAsk(what, name, role) {
  const n = mono(name);
  const go = async (typed) => {
    await userDo(what, { name, role, password: typed });
    sayIn('us', () => savedBox(what === 'enable' ? t('us.enabled', { n }) : t('us.ended', { n })));
  };
  if (what === 'enable') { go().catch((e) => wrongIn('us', e)); return; }
  const field = (label) => `<label for="usNew">${label}</label>
      <input id="usNew" type="password" size="20" dir="ltr" autocomplete="new-password">`;
  const words = {
    remove: () => t('us.askRemove', { n }), disable: () => t('us.askDisable', { n }),
    role: () => t('us.askRole', { n, r: roleName(role) }) + (['logs', 'support'].includes(role) ? field(`${t('us.askLogs')} ${least(role)}`) : ''),
    password: () => field(t('us.askPassword', { n })),
  }[what];
  const yes = { remove: () => t('us.remove'), disable: () => t('us.disable'), role: () => t('us.change'), password: () => t('us.reset') }[what];
  askFirst('us', words, go, yes, what !== 'password');
}
if ($('usList')) {
  $('usList').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-us]');
    if (b) userAsk(b.dataset.us, b.dataset.n);
  });
  $('usList').addEventListener('change', (e) => {
    const s = e.target.closest('select[data-us]');
    if (!s) return;
    const role = s.value, was = SY.users.users.find((u) => u.name === s.dataset.n);
    /* Not before the answer: the list says what is. */
    s.value = was ? was.role : role;
    userAsk('role', s.dataset.n, role);
  });
  $('usRole').addEventListener('change', drawRoleHint);
  $('usExport').addEventListener('change', async () => {
    $('usExport').disabled = true;
    try {
      await userDo('support', { export: $('usExport').checked });
      sayIn('us', () => savedBox(t('set.saved')));
    } catch (err) { drawUsers(); wrongIn('us', err); }
    $('usExport').disabled = false;
  });
  $('usForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = $('usName').value.trim();
    $('usAdd').disabled = true;
    try {
      await userDo('add', { name, password: $('usPass').value, role: $('usRole').value });
      $('usName').value = $('usPass').value = '';
      sayIn('us', () => savedBox(t('us.added', { n: mono(name) })));
    } catch (err) { wrongIn('us', err); }
    $('usAdd').disabled = false;
  });
}

/* ================= API tokens ================= */
const SCOPE_WORDS = {
  monitor: () => t('tk.sMonitor'), alerts: () => t('tk.sAlerts'), traffic: () => t('tk.sTraffic'),
  logs: () => t('tk.sLogs'), 'domains:read': () => t('tk.sDomains'),
};
function drawTokens() {
  const box = $('tkList'), d = SY.tokens;
  if (!box || !d) return;
  const soon = Date.now() / 1000 + 14 * 86400;
  const rows = d.tokens.map((k) => `<tr data-row-id="${esc(k.id)}">
      ${cell(t('us.name'), mono(k.name), 'name')}
      ${cell(t('tk.scopesCol'), k.scopes.map((s) => `<span class="tag" title="${esc(SCOPE_WORDS[s] ? SCOPE_WORDS[s]() : s)}">${mono(s)}</span>`).join(' '))}
      ${cell(t('tk.from'), k.from.map(mono).join('<br>'))}
      ${cell(t('tk.used'), k.last_used ? `${when(k.last_used)}<br>${mono(k.last_from)}` : t('sy.never'))}
      ${cell(t('tk.until'), k.expired ? pill('warn', t('tk.expired'))
    : `${when(k.expires)}${k.expires < soon ? ` ${pill('warn', t('tk.soon'))}` : ''}`)}
      <td class="acts"><button data-tk-more="${esc(k.name)}">${t('tk.extend')}</button>
        <button class="danger" data-tk="${esc(k.name)}">${t('tk.revoke')}</button></td></tr>`).join('');
  patch(box, (d.trouble ? alertBox('error', esc(d.trouble)) : '') + (rows
    ? `<table class="t cards"><thead><tr><th>${t('us.name')}</th><th>${t('tk.scopesCol')}</th><th>${t('tk.from')}</th>
      <th>${t('tk.used')}</th><th>${t('tk.until')}</th><th></th></tr></thead><tbody>${rows}</tbody></table>`
    : `<p class="hint">${t('tk.none')}</p>`));
  if (!$('tkScopes').firstChild) {
    $('tkScopes').innerHTML = d.scopes.map((s) => `<label class="check"><input type="checkbox" value="${esc(s)}">
      <span>${mono(s)} <span class="hint" data-scope="${esc(s)}"></span></span></label>`).join('');
  }
  $('tkScopes').querySelectorAll('[data-scope]').forEach((el) => {
    el.textContent = SCOPE_WORDS[el.dataset.scope] ? SCOPE_WORDS[el.dataset.scope]() : '';
  });
  $('tkHow').innerHTML = `${d.https ? '' : `${t('tk.plain')} `}${t('tk.how', {
    a: mono(`${location.origin}${BASE}/api/v1/`), o: mono('openapi.json'), g: mono('docs/API-v1.md') })}
    ${d.fingerprint ? `<br>${t('tk.fingerprint')} ${mono(d.fingerprint)}` : ''}`;
}
if ($('tkList')) {
  $('tkList').addEventListener('click', (e) => {
    const more = e.target.closest('button[data-tk-more]');
    if (more) {
      const name = more.dataset.tkMore;
      askFirst('tk', () => `<label for="tkMore">${t('tk.askExtend', { n: mono(name) })}</label>
        <input id="tkMore" type="number" min="1" max="3650" dir="ltr" inputmode="numeric" required value="${SY.tokens.days}">`, async (typed) => {
        SY.tokens = await post('/api/settings/tokens/extend', { name, days: Number(typed) });
        drawTokens();
        const now = SY.tokens.tokens.find((k) => k.name === name);
        sayIn('tk', () => savedBox(t('tk.extended', { n: mono(name), t: now ? when(now.expires) : '' })));
      }, () => t('tk.extend'), false);
      return;
    }
    const b = e.target.closest('button[data-tk]');
    if (!b) return;
    const name = b.dataset.tk;
    askFirst('tk', () => t('tk.askRevoke', { n: mono(name) }), async () => {
      SY.tokens = await post('/api/settings/tokens/revoke', { name });
      SY_ONCE.tk.delete(name);
      drawTokens();
      sayIn('tk', () => savedBox(t('tk.revoked', { n: mono(name) })));
    }, () => t('tk.revoke'));
  });
  $('tkForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = $('tkName').value.trim();
    $('tkAdd').disabled = true;
    try {
      const got = await post('/api/settings/tokens/add', { name, sources: $('tkFrom').value, days: Number($('tkDays').value) || 0,
        scopes: [...$('tkScopes').querySelectorAll('input')].filter((i) => i.checked).map((i) => i.value) });
      const { token } = got;
      delete got.token;
      SY.tokens = got;
      $('tkName').value = $('tkFrom').value = '';
      $('tkScopes').querySelectorAll('input').forEach((i) => { i.checked = false; });
      drawTokens();
      sayOnce('tk', name, () => t('tk.made', { n: mono(name) }), token, () => t('tk.left', { n: mono(name) }));
    } catch (err) { wrongIn('tk', err); }
    $('tkAdd').disabled = false;
  });
}

/* ================= the webhook ================= */
function drawHook() {
  const box = $('whNow'), h = SY.hook;
  if (!box || !h) return;
  $('whUrlWord').textContent = h.set ? t('wh.other') : t('wh.url');
  const why = h.failed ? alertBox('warn', t('wh.failing', { t: when(h.since || h.failed.at), w: esc(msg(h.failed.why)) })) : '';
  patch(box, !h.set ? `<p class="hint">${t('wh.none')}</p>` : `<dl class="kv">
      <dt>${t('wh.url')}</dt><dd>${mono(h.url)}</dd>
      ${h.pin ? `<dt>${t('sy.pin')}</dt><dd>${mono(h.pin)}</dd>` : ''}
      <dt>${t('wh.last')}</dt><dd>${h.last_ok ? when(h.last_ok) : t('wh.notYet')}</dd>
      <dt>${t('wh.waiting')}</dt><dd>${h.waiting === null ? '–' : num(h.waiting)}</dd></dl>${h.blind ? alertBox('error', esc(msg(h.blind))) : ''}${why}
    <div class="btn-line"><button data-wh="test">${t('wh.test')}</button>
      <button data-wh="secret">${t('wh.newSecret')}</button>
      <button data-wh="remove" class="danger">${t('us.remove')}</button></div>`);
}
if ($('whNow')) {
  $('whNow').addEventListener('click', async (e) => {
    const b = e.target.closest('button[data-wh]');
    if (!b) return;
    if (b.dataset.wh === 'test') {
      b.disabled = true;
      try {
        const got = await post('/api/settings/webhook/test');
        sayIn('wh', () => savedBox(t('wh.tested', { m: num(got.ms) })));
      } catch (err) { wrongIn('wh', err); }
      b.disabled = false;
      return;
    }
    if (b.dataset.wh === 'remove') {
      askFirst('wh', () => t('wh.askRemove'), async () => {
        SY.hook = await post('/api/settings/webhook/remove');
        SY_ONCE.wh.clear();
        drawHook();
        sayIn('wh', () => savedBox(t('wh.removed')));
      }, () => t('us.remove'));
      return;
    }
    askFirst('wh', () => t('wh.askSecret'), async () => {
      const { secret, ...now } = await post('/api/settings/webhook/secret');
      SY.hook = now;
      drawHook();
      sayOnce('wh', 'webhook', () => t('wh.secret'), secret, () => t('wh.left'));
    }, () => t('wh.newSecret'));
  });
  $('whForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const go = async () => {
      const { secret, ...now } = await post('/api/settings/webhook/set', { url: $('whUrl').value, pin: $('whPin').value });
      SY.hook = now;
      $('whUrl').value = $('whPin').value = '';
      drawHook();
      sayOnce('wh', 'webhook', () => t('wh.secret'), secret, () => t('wh.left'));
    };
    if (SY.hook && SY.hook.set) askFirst('wh', () => t('wh.askReplace', { u: mono(SY.hook.url) }), go, () => t('set.save'));
    else go().catch((err) => wrongIn('wh', err));
  });
}

/* ================= reference servers ================= */
/** How the last comparison went, in a line. */
function refLast(r) {
  const l = r.last || {};
  const said = !l.ts ? t('rf.notYet') : l.in_sync
    ? (l.same_file || !l.other_lines ? t('rf.same') : t('rf.lines', { n: num(l.other_lines) }))
    : t('rf.differ', { a: num(l.only_here), b: num(l.only_there) });
  const f = l.failed;
  return `${said}${l.ts ? ` · <span class="meta">${when(l.ts)}</span>` : ''}`
    + (f ? `<br><span class="hint">${t('rf.failed', { t: when(f.ts), w: f.why ? esc(msg(f.why)) : t('rf.adminSees') })}</span>` : '');
}
function drawRefs() {
  const refs = SY.refs;
  if (!refs) return;
  const rows = refs.map((r) => `<tr data-row-id="${esc(r.id)}">
      ${cell(t('us.name'), `${mono(r.name)}${r.url ? `<br><span class="meta" title="${esc(r.url)}">${mono(r.url.replace(/^https?:\/\//, ''))}</span>` : ''}`, 'name')}
      ${cell(t('rf.last'), refLast(r))}
      ${cell(t('rf.auto'), `<input type="checkbox" data-rf-auto="${esc(r.id)}" aria-label="${t('rf.auto')}" ${WRITES} ${r.auto ? 'checked' : ''}>`)}
      <td class="acts"><button data-rf="${esc(r.id)}">${t('rf.go')}</button>
        ${READONLY ? '' : `<button class="danger" data-rf-remove="${esc(r.id)}">${t('us.remove')}</button>`}</td></tr>`).join('');
  patch($('rfList'), rows ? `<table class="t cards"><thead><tr><th>${t('us.name')}</th><th>${t('rf.last')}</th><th>${t('rf.auto')}</th><th></th></tr></thead>
    <tbody>${rows}</tbody></table>` : `<p class="hint">${t('rf.none')}</p>`);
  /* The same in Compare servers, where there is one to compare with. */
  const pick = $('prWhich'), was = pick.value;
  $('peerRefs').classList.toggle('hidden', !refs.length);
  pick.innerHTML = refs.map((r) => `<option value="${esc(r.id)}">${esc(r.name)}</option>`).join('');
  if (refs.some((r) => r.id === was)) pick.value = was;
  const one = refs.find((r) => r.id === pick.value) || refs[0];
  $('prLast').innerHTML = one ? refLast(one) : '';
  applyRole();
}
/** To Compare servers, with the answer under it. */
async function compareRef(id) {
  if (TAB !== 'peer') location.hash = '#peer';
  $('prWhich').value = id;
  const name = ((SY.refs || []).find((r) => r.id === id) || {}).name || '';
  const box = $('refOut');
  box.innerHTML = `<div class="card">${stateHtml('loading', t('peer.apiReading', { n: name }))}</div>`;
  $('peerRefs').scrollIntoView({ block: 'start' });
  const current = asking('ref-diff');
  $('prGo').disabled = true;
  try {
    const d = await api('/api/references/diff?id=' + encodeURIComponent(id));
    if (!current()) return;
    LAST_REF = d;
    box.innerHTML = compareHtml(d);
  } catch (e) {
    if (current()) { LAST_REF = null; box.innerHTML = `<div class="card">${stateHtml('error', e.message)}</div>`; }
  }
  if (current()) $('prGo').disabled = false;
  loadRefs();
}
let LAST_REF = null;
$('prGo').addEventListener('click', () => compareRef($('prWhich').value));
$('prWhich').addEventListener('change', drawRefs);
$('rfList').addEventListener('click', (e) => {
  const go = e.target.closest('button[data-rf]'), no = e.target.closest('button[data-rf-remove]');
  if (go) compareRef(go.dataset.rf);
  if (!no) return;
  const r = SY.refs.find((x) => x.id === no.dataset.rfRemove);
  askFirst('rf', () => t('rf.askRemove', { n: mono(r.name) }), async () => {
    SY.refs = (await post('/api/settings/references/remove', { id: r.id })).references;
    drawRefs();
    sayIn('rf', () => savedBox(t('rf.removed', { n: mono(r.name) })));
  }, () => t('us.remove'));
});
$('rfList').addEventListener('change', async (e) => {
  const box = e.target.closest('input[data-rf-auto]');
  if (!box) return;
  box.disabled = true;
  try {
    SY.refs = (await post('/api/settings/references/auto', { id: box.dataset.rfAuto, on: box.checked })).references;
    sayIn('rf', () => savedBox(t('set.saved')));
  } catch (err) { box.checked = !box.checked; wrongIn('rf', err); }
  box.disabled = false;
  drawRefs();
});
if ($('rfForm')) {
  $('rfForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = $('rfName').value.trim();
    $('rfAdd').disabled = true;
    sayIn('rf', () => stateHtml('loading', t('rf.asking')));
    try {
      const got = await post('/api/settings/references/add', {
        name, url: $('rfUrl').value, token: $('rfToken').value, pin: $('rfPin').value });
      SY.refs = got.references;
      ['rfName', 'rfUrl', 'rfToken', 'rfPin'].forEach((id) => { $(id).value = ''; });
      $('rfNew').open = false;
      drawRefs();
      sayIn('rf', () => savedBox(`${t('rf.added', { n: mono(name) })} ${esc(msg(got.diff.message))}`));
    } catch (err) { wrongIn('rf', err); }
    $('rfAdd').disabled = false;
  });
}

/* ================= user names ================= */
function drawNames() {
  const box = $('nmNow'), n = SY.names;
  if (!box || !n) return;
  $('nmNewWord').textContent = t(n.set ? 'nm.other' : 'nm.add');
  $('nmToken').placeholder = n.set ? t('nm.keepToken') : '';
  const f = n.failed, l = n.list;
  const notes = (n.trouble ? alertBox('error', esc(n.trouble)) : '')
    + (f && n.on ? alertBox('warn', t('nm.failing', { t: when(f.since), w: esc(msg(f.why)) })) : '')
    + (l && l.note && n.on ? alertBox('info', t('nm.list', { t: when(l.ts), w: esc(l.why ? msg(l.why) : msg(l.words)) })) : '')
    + (n.skipped && n.on ? alertBox('info', t('nm.skipped', { n: n.skipped.n })) : '')
    + (!n.on && n.stored ? alertBox('info', `${t('nm.stored', { s: bytes(n.bytes) })}
      <button type="button" class="danger" data-nm="forget">${t('nm.forget')}</button>`) : '');
  const box2 = (key, on, label, no) => `<label class="check"><input type="checkbox" data-nm-box="${key}" ${on ? 'checked' : ''}${no ? ' disabled' : ''}><span>${label}</span></label>`;
  patch(box, !n.set ? `<p class="hint">${t('nm.none')}</p>${notes}` : `<dl class="kv">
      <dt>${t('nm.url')}</dt><dd>${mono(n.url)}</dd>
      ${n.pin ? `<dt>${t('sy.pin')}</dt><dd>${mono(n.pin)}</dd>` : ''}
      <dt>${t('nm.fetched')}</dt><dd>${n.ok ? when(n.ok) : t('wh.notYet')}${n.behind ? ` · ${t('nm.behind')}` : ''}</dd>
      <dt>${t('nm.ips')}</dt><dd>${num(n.ips)}</dd>
      <dt>${t('nm.size')}</dt><dd>${esc(bytes(n.bytes))}</dd></dl>
    ${box2('on', n.on, t('nm.onoff'))}${box2('viewers', n.viewers, t('nm.viewers'))}${box2('first', n.first, t('nm.first'), !n.first && !n.came)}
    <p class="hint">${t(n.first || n.came ? 'nm.firstHint' : 'nm.firstWait')}</p>${notes}
    <div class="btn-line"><button type="button" data-nm="test">${t('nm.test')}</button>
      <button type="button" data-nm="remove" class="danger">${t('us.remove')}</button></div>`);
}
/** What each step of a test is called; from the token on they are what stopped it. */
const NAME_STEPS = {
  health: () => t('nm.s.health'), clock: () => t('nm.s.clock'), changes: () => t('nm.s.changes'), current: () => t('nm.s.current'),
  token: () => t('nm.s.token'), denied: () => t('nm.s.denied'), shape: () => t('nm.s.shape'), answer: () => t('nm.s.answer'), down: () => t('nm.s.down'), cursor: () => t('nm.s.cursor'),
};
/** Each step of a test, in the order it was taken. */
const nameSteps = (steps) => alertBox(steps.every((s) => s.ok) ? 'ok' : 'warn', `<div class="nm-steps">${steps.map((s) =>
  `<div><strong>${s.ok ? '✓' : '✕'} ${NAME_STEPS[s.what]()}:</strong> ${esc(msg(s.said))}</div>`).join('')}</div>`);
async function namesDo(what, body) {
  const { steps, ...now } = await post(`/api/settings/names/${what}`, body);
  SY.names = now;
  drawNames();
  if (what !== 'test') loadStatus();        // the page begins, or stops, to show them
  return steps;
}
if ($('nmNow')) {
  const typed = () => ({ url: $('nmUrl').value.trim(), token: $('nmToken').value.trim(), pin: $('nmPin').value.trim() });
  const asked = async (what, body, buttons, then) => {
    buttons.forEach((b) => { b.disabled = true; });
    sayIn('nm', () => stateHtml('loading', t('nm.asking')));
    try {
      const steps = await namesDo(what, body);
      sayIn('nm', () => (what === 'set' ? savedBox(t('nm.saved')) : '') + nameSteps(steps));
      if (then) then();
    } catch (err) { wrongIn('nm', err); }
    buttons.forEach((b) => { b.disabled = false; });
  };
  const forget = () => askFirst('nm', () => t('nm.askForget'), async () => {
    await namesDo('forget');
    sayIn('nm', () => savedBox(t('nm.forgotten')));
  }, () => t('nm.forget'));
  $('nmNow').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-nm]');
    if (!b) return;
    if (b.dataset.nm === 'test') asked('test', {}, [b]);
    if (b.dataset.nm === 'forget') forget();
    if (b.dataset.nm === 'remove') {
      askFirst('nm', () => t('nm.askRemove', { u: mono(SY.names.url) }), async () => {
        await namesDo('remove', {});
        sayIn('nm', () => savedBox(t('nm.removed')));
        if (SY.names.stored) setTimeout(forget);
      }, () => t('us.remove'));
    }
  });
  $('nmNow').addEventListener('change', async (e) => {
    const box = e.target.closest('input[data-nm-box]');
    if (!box) return;
    const key = box.dataset.nmBox, on = box.checked;
    const go = async () => {
      await namesDo('switch', { [key]: on });
      sayIn('nm', () => savedBox(t('set.saved')));
      if (key === 'on' && !on && SY.names.stored) setTimeout(forget);
    };
    if (key === 'on' && !on) { box.checked = true; askFirst('nm', () => t('nm.askOff'), go, () => t('nm.off')); return; }
    try { await go(); } catch (err) { box.checked = !on; wrongIn('nm', err); }
  });
  $('nmTest').addEventListener('click', () => { if ($('nmForm').reportValidity()) asked('test', typed(), [$('nmTest'), $('nmSet')]); });
  $('nmForm').addEventListener('submit', (e) => {
    e.preventDefault();
    asked('set', typed(), [$('nmTest'), $('nmSet')], () => {
      ['nmUrl', 'nmToken', 'nmPin'].forEach((id) => { $(id).value = ''; });
      $('nmNew').open = false;
    });
  });
}

/* ================= Telegram ================= */
const GRADE_WORDS = { 3: () => t('tg.g3'), 2: () => t('tg.g2'), 1: () => t('tg.g1'), 0: () => t('tg.g0') };
const kindName = (id) => { const g = SY.tg && SY.tg.groups.find((x) => x.id === id); return g ? esc(msg(g.name)) : esc(id); };
/** Which alerts go to a place, in words. */
const placeWords = (r) => [r.critical ? t('tg.critShort') : '', r.default ? t('tg.rest') : '', ...r.groups.map(kindName)].filter(Boolean).join(LIST_COMMA());
const topicWord = (n) => (n ? t('tg.inTopic', { n: mono(n) }) : t('tg.noTopic'));
function drawTelegram() {
  const box = $('tgNow'), d = SY.tg;
  if (!box || !d) return;
  $('tgNewWord').textContent = t(d.set ? 'tg.other' : 'tg.add');
  $('tgToken').placeholder = d.set ? t('nm.keepToken') : '';
  $('tgToken').required = !d.set;
  const q = d.how.quiet;
  const moved = Object.entries(d.moved || {}).map(([old, now]) => alertBox('warn', `${t('tg.moved', { a: mono(old), b: mono(now) })}
    ${old === d.chat ? `<button type="button" data-tg-chat="${esc(now)}">${t('tg.useIt')}</button>` : ''}`)).join('');
  patch(box, !d.set ? `<p class="hint">${t('tg.none')}</p>` : `<label class="check"><input type="checkbox" id="tgOn" ${d.on ? 'checked' : ''}><span>${t('tg.onoff')}</span></label>
    <dl class="kv">
      <dt>${t('tg.chat')}</dt><dd>${mono(d.chat)} · ${topicWord(d.topic)}</dd>
      <dt>${t('tg.last')}</dt><dd>${d.last_ok ? when(d.last_ok) : t('wh.notYet')}</dd>
      <dt>${t('wh.waiting')}</dt><dd>${d.waiting === null ? '–' : num(d.waiting)}</dd>
      <dt>${t('tg.quiet')}</dt><dd>${q.on ? ltr(`${q.from}–${q.to}`) : t('tg.off')}</dd></dl>
    ${d.blind ? alertBox('error', esc(msg(d.blind))) : ''}
    ${d.on && d.why ? alertBox('warn', d.since ? t('tg.failing', { t: when(d.since), w: esc(msg(d.why)) }) : esc(msg(d.why))) : ''}
    ${d.gone ? alertBox('warn', t('tg.gone')) : ''}${moved}
    <div class="btn-line"><button type="button" data-tg="test">${t('tg.test')}</button>
      <button type="button" data-tg="remove" class="danger">${t('us.remove')}</button></div>`);
  drawGrades();
}
function drawGrades() {
  const d = SY.tg;
  $('tgWhatHint').textContent = t('tg.whatHint', { n: num(d.delay_min) });
  patch($('tgGrades'), d.groups.map((g) => `<details class="tg-group" data-row-id="${esc(g.id)}"><summary>${esc(msg(g.name))}
      <span class="meta">${[3, 2, 1, 0].map((n) => [n, g.kinds.filter((k) => k.grade === n).length]).filter((x) => x[1]).map(([n, c]) => `${GRADE_WORDS[n]()}: ${num(c)}`).join(' · ')}</span></summary>
    <ul>${g.kinds.map((k) => `<li><label for="tgG-${esc(k.id)}">${esc(msg(k.name))}</label>
      <select id="tgG-${esc(k.id)}" data-tg-grade="${esc(k.id)}">${[3, 2, 1, 0].map((n) =>
    `<option value="${n}" ${n === k.grade ? 'selected' : ''}>${GRADE_WORDS[n]()}${n === k.default ? ` ${t('tg.default')}` : ''}</option>`).join('')}</select></li>`).join('')}</ul></details>`).join(''));
}
/** What is typed stays until its own form is saved or opened anew. */
function fillTelegram() {
  const d = SY.tg;
  $('tgToken').value = '';
  $('tgChat').value = d.chat || '';
  $('tgTopic').value = String(d.topic || '');
  $('tgCritical').value = String(d.critical || '');
  $('tgKinds').innerHTML = d.groups.map((g) => {
    const own = (d.kinds || {})[g.id] || {}, name = esc(msg(g.name));
    return `<div class="tg-place" data-kind="${esc(g.id)}"><span data-tg-name="${esc(g.id)}">${name}</span>
      <input type="text" data-of="topic" dir="ltr" inputmode="numeric" size="7" value="${esc(own.topic || '')}">
      <input type="text" data-of="chat" dir="ltr" size="18" value="${esc(own.chat || '')}"></div>`;
  }).join('');
  nameKinds();
}
function nameKinds() {
  if (!$('tgKinds') || !SY.tg) return;
  $('tgKinds').querySelectorAll('.tg-place').forEach((row) => {
    const g = SY.tg.groups.find((x) => x.id === row.dataset.kind);
    row.querySelector('span').textContent = msg(g.name);
    ['topic', 'chat'].forEach((of) => {
      const i = row.querySelector(`[data-of="${of}"]`), word = of === 'topic' ? t('tg.topicPh') : t('tg.chatPh');
      i.placeholder = word;
      i.setAttribute('aria-label', `${msg(g.name)}: ${word}`);
    });
  });
  $('tgLang').options[0].textContent = t('tg.asPage');
}
function fillHow() {
  const h = SY.tg.how;
  $('tgLang').value = h.lang;
  $('tgZone').value = h.zone;
  $('tgLink').value = h.link;
  $('tgQuiet').checked = h.quiet.on;
  $('tgFrom').value = h.quiet.from;
  $('tgTo').value = h.quiet.to;
  if (!$('tgZones').firstChild && Intl.supportedValuesOf) {
    $('tgZones').innerHTML = Intl.supportedValuesOf('timeZone').map((z) => `<option value="${esc(z)}"></option>`).join('');
  }
}
async function telegramDo(what, body) {
  const { tested, ...now } = await post(`/api/settings/telegram/${what}`, body);
  SY.tg = now;
  drawTelegram();
  return tested;
}
/** What is wrong with a form stands over it: to where it can be seen. */
function wrongTelegram(err) {
  wrongIn('tg', err);
  $('tgOut').scrollIntoView({ block: 'nearest' });
}
const testedHtml = (rows) => alertBox(rows.every((r) => r.ok) ? 'ok' : 'warn', `<div class="nm-steps">${rows.map((r) =>
  `<div><strong>${r.ok ? '✓' : '✕'} ${placeWords(r)}</strong> <span class="meta">${mono(r.chat)} · ${topicWord(r.topic)}</span><br>${
    r.ok ? t('tg.arrived') : esc(msg(r.why))}${r.moved ? ` ${mono(r.moved)}` : ''}</div>`).join('')}</div>`);
async function testTelegram() {
  sayIn('tg', () => stateHtml('loading', t('tg.testing')));
  try {
    const rows = await telegramDo('test');
    sayIn('tg', () => testedHtml(rows));
  } catch (err) { wrongIn('tg', err); }
}
if ($('tgNow')) {
  $('tgNow').addEventListener('click', async (e) => {
    const b = e.target.closest('button[data-tg], button[data-tg-chat]');
    if (!b) return;
    if (b.dataset.tg === 'test') { b.disabled = true; await testTelegram(); b.disabled = false; return; }
    if (b.dataset.tgChat) {
      const chat = b.dataset.tgChat;
      askFirst('tg', () => t('tg.askChat', { n: mono(chat) }), async () => {
        await telegramDo('set', { chat });
        fillTelegram();
        sayIn('tg', () => savedBox(t('set.saved')));
      }, () => t('tg.useIt'), false);
      return;
    }
    askFirst('tg', () => t('tg.askRemove'), async () => {
      await telegramDo('remove');
      fillTelegram();
      sayIn('tg', () => savedBox(t('tg.removed')));
    }, () => t('us.remove'));
  });
  $('tgNow').addEventListener('change', async (e) => {
    if (e.target.id !== 'tgOn') return;
    const on = e.target.checked;
    e.target.disabled = true;
    try {
      await telegramDo('set', { on });
      sayIn('tg', () => savedBox(t('set.saved')));
    } catch (err) { e.target.checked = !on; wrongIn('tg', err); }
    e.target.disabled = false;
  });
  $('tgNew').addEventListener('toggle', () => { if ($('tgNew').open && SY.tg) fillTelegram(); });
  $('tgHow').addEventListener('toggle', () => { if ($('tgHow').open && SY.tg) fillHow(); });
  $('tgForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const kinds = {};
    $('tgKinds').querySelectorAll('.tg-place').forEach((row) => {
      kinds[row.dataset.kind] = { topic: row.querySelector('[data-of="topic"]').value.trim(), chat: row.querySelector('[data-of="chat"]').value.trim() };
    });
    $('tgSet').disabled = true;
    try {
      await telegramDo('set', { token: $('tgToken').value.trim(), chat: $('tgChat').value.trim(), topic: $('tgTopic').value.trim(), critical: $('tgCritical').value.trim(), kinds });
      $('tgToken').value = '';
      $('tgNew').open = false;
      sayIn('tg', () => savedBox(t('tg.saved')));
    } catch (err) { wrongTelegram(err); }
    $('tgSet').disabled = false;
  });
  $('tgHowForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('tgHowSet').disabled = true;
    try {
      await telegramDo('how', { lang: $('tgLang').value, zone: $('tgZone').value.trim(), link: $('tgLink').value.trim(),
        quiet: { on: $('tgQuiet').checked, from: $('tgFrom').value.trim(), to: $('tgTo').value.trim() } });
      $('tgHow').open = false;
      sayIn('tg', () => savedBox(t('set.saved')));
    } catch (err) { wrongTelegram(err); }
    $('tgHowSet').disabled = false;
  });
  $('tgGrades').addEventListener('change', async (e) => {
    const s = e.target.closest('select[data-tg-grade]');
    if (!s) return;
    s.disabled = true;
    try {
      await telegramDo('how', { grades: { [s.dataset.tgGrade]: Number(s.value) } });
      sayIn('tg', () => savedBox(t('set.saved')));
    } catch (err) { drawGrades(); wrongTelegram(err); }
    s.disabled = false;
  });
}

/* ================= the neighbour ================= */
function drawNear() {
  const box = $('nbNow'), n = SY.near;
  if (!box || !n) return;
  const state = { ok: () => pill('ok', t('nb.there')), down: () => pill('bad', t('nb.gone')), unsure: () => pill('warn', t('nb.unsure')) }[n.state];
  const other = n.other && (n.other.down ? pill('bad', t('nb.wayDown', { t: when(n.other.down) })) : pill('ok', t('nb.wayOpen')));
  patch(box, (!n.set ? `<p class="hint">${t('nb.none')}</p>` : `<dl class="kv">
      <dt>${t('us.name')}</dt><dd><bdi>${esc(n.name)}</bdi></dd>
      <dt>${t('nb.host')}</dt><dd>${mono(`${n.host}:${n.port}`)}</dd>
      <dt>${t('nb.state')}</dt><dd>${state ? state() : '–'}${n.ok_at ? ` <span class="meta">${t('nb.seen', { t: when(n.ok_at) })}</span>` : ''}</dd></dl>`)
    + `<dl class="kv"><dt>${t('nb.tells')}</dt><dd>${n.paired ? `<bdi>${esc(n.peer)}</bdi>: ${other || t('wh.notYet')}` : t('nb.notPaired')}</dd></dl>
    ${n.paired && n.error ? alertBox('warn', n.older ? t('nb.older') : esc(msg(n.error))) : ''}
    ${n.same_exit ? alertBox('info', t('nb.sameExit')) : ''}
    <p class="hint">${t('nb.cannot')}</p>
    ${n.set || n.paired ? `<div class="btn-line"><button type="button" data-nb="test">${t('nb.test')}</button>
      ${n.set ? `<button type="button" data-nb="remove" class="danger">${t('us.remove')}</button>` : ''}</div>` : ''}`);
}
/** The server of the pair is offered; whoever wants another one types it. */
function fillNear() {
  const n = SY.near;
  $('nbHost').value = n.set ? n.host : n.peer_host;
  $('nbPort').value = String((n.set ? n.port : n.peer_port) || '');
  $('nbName').value = n.set ? n.name : n.peer;
}
async function nearDo(what, body) {
  const { tested, ...now } = await post(`/api/settings/neighbour/${what}`, body);
  SY.near = now;
  drawNear();
  return tested;
}
if ($('nbNow')) {
  $('nbNow').addEventListener('click', async (e) => {
    const b = e.target.closest('button[data-nb]');
    if (!b) return;
    if (b.dataset.nb === 'remove') {
      askFirst('nb', () => t('nb.askRemove', { n: `<bdi>${esc(SY.near.name)}</bdi>` }), async () => {
        await nearDo('remove');
        fillNear();
        sayIn('nb', () => savedBox(t('nb.removed')));
      }, () => t('us.remove'));
      return;
    }
    b.disabled = true;
    sayIn('nb', () => stateHtml('loading', t('nm.asking')));
    try {
      const got = await nearDo('test');
      const line = (ok, words) => (ok === null ? '' : `<div><strong>${ok ? '✓' : '✕'}</strong> ${words}</div>`);
      sayIn('nb', () => alertBox(got.told === false || (got.ping === false && !got.web) ? 'warn' : 'ok', `<div class="nm-steps">${
        line(got.ping, t('nb.tPing'))}${line(got.web, t('nb.tWeb'))}${line(got.told, t('nb.tTold'))}${got.why ? `<div>${esc(msg(got.why))}</div>` : ''}</div>`));
    } catch (err) { wrongIn('nb', err); }
    b.disabled = false;
  });
  $('nbForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('nbSet').disabled = true;
    try {
      await nearDo('set', { host: $('nbHost').value.trim(), port: $('nbPort').value.trim(), name: $('nbName').value.trim() });
      fillNear();
      sayIn('nb', () => savedBox(t('nb.saved')));
    } catch (err) { wrongIn('nb', err); }
    $('nbSet').disabled = false;
  });
}

/* ================= reading them ================= */
async function readInto(what, path, box, draw, pickOut = (d) => d) {
  const current = asking('sy-' + what);
  if (!SY[what] && $(box)) $(box).innerHTML = stateHtml('loading', '', 4);
  try {
    const got = pickOut(await api(path));
    if (!current()) return;
    SY[what] = got;
    draw();
  } catch (e) {
    if (current() && $(box)) $(box).innerHTML = stateHtml('error', t('set.loadFailed', { e: e.message }));
  }
}
const loadUsers = () => readInto('users', '/api/settings/users', 'usList', drawUsers);
const loadTokens = () => readInto('tokens', '/api/settings/tokens', 'tkList', drawTokens);
const loadHook = () => readInto('hook', '/api/settings/webhook', 'whNow', drawHook);
const loadTelegram = (first) => readInto('tg', '/api/settings/telegram', 'tgNow', () => { drawTelegram(); if (first) { fillTelegram(); fillHow(); } });
const loadNear = (first) => readInto('near', '/api/settings/neighbour', 'nbNow', () => { drawNear(); if (first) fillNear(); });
const loadNames = () => readInto('names', '/api/settings/names', 'nmNow', drawNames);
const loadRefs = () => readInto('refs', '/api/references', 'rfList', drawRefs, (d) => d.references);

function drawSystems() {
  drawUsers(); drawTokens(); drawHook(); drawRefs(); drawNames(); drawTelegram(); nameKinds(); drawNear(); drawAsk();
  Object.keys(SY_SAID).forEach(drawSaid);
  if (LAST_REF) $('refOut').innerHTML = compareHtml(LAST_REF);
}
function openedSystems(tab) {
  /* A secret does not wait there for whoever comes next. */
  Object.entries(SY_HOME).forEach(([card, home]) => {
    if (tab !== home) { SY_SAID[card] = null; SY_ONCE[card].clear(); }
    drawSaid(card);
  });
  SY_ASK = null;
  drawAsk();
  if (tab === 'users') { loadUsers(); loadTokens(); }
  if (tab === 'systems') { loadRefs(); if (!READONLY) { loadHook(); loadNames(); loadTelegram(true); loadNear(true); } }
  if (tab === 'peer') loadRefs();
}
document.addEventListener('sd:tab', (e) => openedSystems(e.detail));
document.addEventListener('sd:redraw', drawSystems);
/* These say how it goes while they are looked at. */
if (!READONLY) poll(15000, ['systems'], () => { loadHook(); loadTelegram(); loadNear(); });
if (TAB) openedSystems(TAB);
