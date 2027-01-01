/* Settings > Alerts > Telegram: a short path of five steps (bot, group,
 * topics, test, what is sent), over them how it goes, and under them one Save
 * for everything that was changed. Nothing is saved by itself, and what is not
 * saved is said beside the button.
 *
 * A link to a message, pasted into the group or a topic, fills in both. The
 * topics can be made by the bot. The dashboard never reads the group.
 */
'use strict';

const GRADE_WORDS = { 3: () => t('tg.g3'), 2: () => t('tg.g2'), 1: () => t('tg.g1'), 0: () => t('tg.g0') };
/* What was chosen in the table and is not saved: kind => grade. */
let TG_GRADES = {};
/* What the form was filled from. What is typed stays until it is saved; a field
 * that nobody touched follows what another admin, or the other server, saves. */
let TG_FILLED = null;
let TG_BUSY = false;

const tgGroupOf = (id) => SY.tg.groups.find((x) => x.id === id);
const kindName = (id) => { const g = SY.tg && tgGroupOf(id); return g ? esc(msg(g.name)) : esc(id); };
/** Which alerts go to a place, in words. */
const placeWords = (r) => [r.critical ? t('tg.critShort') : '', r.default ? t('tg.rest') : '', ...r.groups.map(kindName)].filter(Boolean).join(LIST_COMMA());
const topicWord = (n) => (n ? t('tg.inTopic', { n: mono(n) }) : t('tg.noTopic'));
const tgRowIds = () => ['critical', 'default', ...SY.tg.groups.map((g) => g.id)];
const tgRowName = (id) => (id === 'critical' ? t('tg.critShort') : id === 'default' ? t('tg.rest') : msg(tgGroupOf(id).name));
const tgInput = (row, of) => $('tgRows').querySelector(`input[data-row="${row}"][data-of="${of}"]`);

/* ================= a link to a message ================= */
/** { chat, topic } of what was pasted; null if it is no link; { invite } for
 *  an invitation, which says nothing about either. `alone`: what the only
 *  number after the group is taken for: a link to a topic has one, a link to a
 *  message of a group without topics as well. */
function readLink(text, alone) {
  const s = String(text).trim().replace(/[۰-۹]/g, (c) => '۰۱۲۳۴۵۶۷۸۹'.indexOf(c));
  const group = (id) => (/^\d+$/.test(id) ? `-100${id}` : `@${id}`);
  let m = s.match(/^tg:\/{0,2}(privatepost|resolve)\?(.+)$/i);
  if (m) {
    const q = new URLSearchParams(m[2]), id = q.get('channel') || q.get('domain');
    return id ? { chat: group(id), topic: q.get('thread') || '' } : null;
  }
  m = s.match(/web\.telegram\.org\/[^#]*#(-100\d{6,})(?:_(\d+))?/i);
  if (m) return { chat: m[1], topic: m[2] || '' };
  m = s.match(/^(?:https?:\/{2})?(?:www\.)?(?:t\.me|telegram\.me|telegram\.dog)\/([^?#]+)(?:\?([^#]*))?/i);
  if (!m) return null;
  const at = m[1].split('/').filter(Boolean), thread = new URLSearchParams(m[2] || '').get('thread');
  if (/^(\+|joinchat$)/.test(at[0])) return { invite: true };
  if (at[0] === 's') at.shift();
  const id = at[0] === 'c' ? (at.shift(), at.shift()) : at.shift();
  if (!id || !/^\w+$/.test(id)) return null;
  const [a, b] = at.map((x) => (/^\d+$/.test(x) ? x : ''));
  return { chat: group(id), topic: thread || (b ? a : alone && a) || '' };
}
const isLinkField = (i) => i.id === 'tgChat' || Boolean(i.dataset && i.dataset.of);
/** Whatever is typed into the group or a topic comes by here. */
function takeLink(input) {
  const row = input.dataset.row, of = input.id === 'tgChat' ? 'group' : input.dataset.of;
  const says = of === 'group' ? $('tgChatSays') : $('tgTopicSays');
  const got = readLink(input.value, of === 'topic');
  says.textContent = '';
  if (!got) return;
  if (got.invite) { says.textContent = t('tg.linkInvite'); return; }
  const chat = $('tgChat').value.trim();
  if (of === 'group') {
    input.value = got.chat;
    /* The first link that is pasted is usually of the topic for everything. */
    if (got.topic && !tgInput('default', 'topic').value.trim()) {
      tgInput('default', 'topic').value = got.topic;
      says.textContent = t('tg.linkBoth', { g: ltr(got.chat), n: ltr(got.topic) });
    } else says.textContent = t('tg.linkGroup', { g: ltr(got.chat) });
    return;
  }
  if (of === 'chat') { input.value = got.chat; if (got.topic) tgInput(row, 'topic').value = got.topic; return; }
  input.value = got.topic;
  const own = tgInput(row, 'chat');
  if (!got.topic) says.textContent = t('tg.linkNoTopic');
  else if (!chat || chat === got.chat) {
    $('tgChat').value = got.chat;
    if (own) own.value = '';
    says.textContent = t(chat ? 'tg.linkTopic' : 'tg.linkBoth', { g: ltr(got.chat), n: ltr(got.topic) });
  } else if (own) {
    own.value = got.chat;
    showOther(true);
    says.textContent = t('tg.linkOther', { g: ltr(got.chat) });
  } else if (chat[0] !== got.chat[0]) {
    /* One is a name and the other a number: nobody here knows whether they are the same. */
    says.textContent = t('tg.linkMaybe', { g: ltr(got.chat), n: ltr(got.topic) });
  } else {
    input.value = '';
    says.textContent = t('tg.linkWrong', { g: ltr(got.chat) });
  }
}

/* ================= what is in the form ================= */
function tgSaved(d) {
  const kinds = {}, h = d.how;
  d.groups.forEach((g) => { const own = (d.kinds || {})[g.id] || {}; kinds[g.id] = { topic: String(own.topic || ''), chat: String(own.chat || '') }; });
  return { chat: d.chat || '', topic: String(d.topic || ''), critical: String(d.critical || ''), kinds,
    how: { lang: h.lang, zone: h.zone, link: h.link, quiet: { on: h.quiet.on, from: h.quiet.from, to: h.quiet.to } } };
}
function tgTyped() {
  const kinds = {}, of = (row, what) => tgInput(row, what).value.trim();
  SY.tg.groups.forEach((g) => { kinds[g.id] = { topic: of(g.id, 'topic'), chat: of(g.id, 'chat') }; });
  return { chat: $('tgChat').value.trim(), topic: of('default', 'topic'), critical: of('critical', 'topic'), kinds,
    how: { lang: $('tgLang').value, zone: $('tgZone').value.trim(), link: $('tgLink').value.trim(),
      quiet: { on: $('tgQuiet').checked, from: $('tgFrom').value.trim(), to: $('tgTo').value.trim() } } };
}
/** What was changed and is not saved: { what is to be sent, the steps it is in }. */
function tgChanged() {
  if (!TG_FILLED) return { body: {}, steps: [] };
  const was = tgSaved(SY.tg), now = tgTyped(), body = {}, steps = [];
  const differs = (a, b) => JSON.stringify(a) !== JSON.stringify(b);
  const token = $('tgToken').value.trim();
  if (token) { body.token = token; steps.push(t('tg.s1')); }
  if (now.chat !== was.chat) { body.chat = now.chat; steps.push(t('tg.s2')); }
  ['topic', 'critical'].forEach((k) => { if (differs(now[k], was[k])) body[k] = now[k]; });
  /* Only the rows that were changed: of the others the server may know more. */
  const rows = Object.entries(now.kinds).filter(([g, k]) => differs(k, was.kinds[g]));
  if (rows.length) body.kinds = Object.fromEntries(rows);
  if (body.topic !== undefined || body.critical !== undefined || body.kinds) steps.push(t('tg.s3'));
  const how = {};
  Object.keys(now.how).forEach((k) => { if (differs(now.how[k], was.how[k])) how[k] = now.how[k]; });
  if (Object.keys(TG_GRADES).length) {
    how.grades = {};
    SY.tg.groups.forEach((g) => g.kinds.forEach((k) => { if (k.id in TG_GRADES) how.grades[k.id] = TG_GRADES[k.id] === k.default ? null : TG_GRADES[k.id]; }));
  }
  if (Object.keys(how).length) { body.how = how; steps.push(t('tg.s5')); }
  return { body, steps };
}
/** `now`, with everything that is still as it was in `base` taken from `saved`. */
function followed(base, now, saved) {
  if (typeof now !== 'object') return now === base ? saved : now;
  return Object.fromEntries(Object.keys(saved).map((k) => [k, k in now && k in base ? followed(base[k], now[k], saved[k]) : saved[k]]));
}
function followTelegram() {
  const saved = tgSaved(SY.tg);
  if (JSON.stringify(saved) !== JSON.stringify(TG_FILLED)) putTelegram(followed(TG_FILLED, tgTyped(), saved));
  TG_FILLED = saved;
  SY.tg.groups.forEach((g) => g.kinds.forEach((k) => { if (TG_GRADES[k.id] === k.grade) delete TG_GRADES[k.id]; }));
}
function drawDirty() {
  if (!SY.tg) return;               // nothing was read yet: nothing to save
  const d = SY.tg, { steps } = tgChanged(), dirty = steps.length > 0;
  $('tgSet').disabled = !dirty || TG_BUSY;
  $('tgUndo').classList.toggle('hidden', !dirty);
  $('tgSaveBar').classList.toggle('dirty', dirty);
  $('tgDirty').textContent = dirty ? t('tg.unsaved', { w: steps.join(LIST_COMMA()) }) : d.set ? t('tg.allSaved') : '';
  /* What the bot does, it does with what is saved. */
  $('tgTest').disabled = !d.set || dirty || TG_BUSY;
  $('tgRows').querySelectorAll('button').forEach((b) => { b.disabled = $('tgTest').disabled; });
  const none = (d.missing || []).length;
  $('tgMake').disabled = $('tgTest').disabled || !none;
  $('tgMake').textContent = none ? t('tg.make', { n: none }) : t('tg.makeNone');
  $('tgMake').title = $('tgTest').title = dirty || !d.set ? t('tg.saveFirst') : '';
}

/* ================= how it goes, and the steps ================= */
const tgTested = (x) => (!x ? `<span class="meta">${t('tg.notTested')}</span>`
  : x.ok ? `<strong class="ok">✓</strong>&nbsp;${when(x.at)}` : `<strong class="bad">✕</strong>&nbsp;${when(x.at)}<br>${esc(msg(x.why))}`);
function drawTelegram() {
  const box = $('tgNow'), d = SY.tg;
  if (!box || !d) return;
  const q = d.how.quiet, at = {};
  (d.rows || []).forEach((r) => { (at[`${r.chat} ${r.topic}`] ||= { ...r, ids: [] }).ids.push(r.id); });
  const moved = Object.entries(d.moved || {}).map(([old, now]) => alertBox('warn', `${t('tg.moved', { a: mono(old), b: mono(now) })}
    ${old === d.chat ? `<button type="button" data-tg-chat="${esc(now)}">${t('tg.useIt')}</button>` : ''}`)).join('');
  patch(box, !d.set ? `<p class="hint">${t('tg.none')}</p>` : `<label class="check"><input type="checkbox" id="tgOn" ${d.on ? 'checked' : ''}><span>${t('tg.onoff')}</span></label>
    ${d.blind ? alertBox('error', esc(msg(d.blind))) : ''}
    ${d.on && d.why ? alertBox('warn', d.since ? t('tg.failing', { t: when(d.since), w: esc(msg(d.why)) }) : esc(msg(d.why))) : ''}
    ${d.gone ? alertBox('warn', t('tg.gone')) : ''}${moved}
    <dl class="kv">
      <dt>${t('tg.last')}</dt><dd>${d.last_ok ? when(d.last_ok) : t('wh.notYet')}${d.waiting ? ` · ${t('wh.waiting')}: ${num(d.waiting)}` : ''}</dd>
      <dt>${t('tg.quiet')}</dt><dd>${q.on ? ltr(`${q.from}–${q.to}`) : t('tg.off')}</dd></dl>
    <table class="t tg-sum"><tbody>${Object.values(at).map((r) => `<tr><td>${r.topic ? t('tg.inTopic', { n: mono(r.topic) }) : t('tg.noTopic')}${
    r.chat !== d.chat ? `<br><span class="meta">${mono(r.chat)}</span>` : ''}</td>
      <td class="wrap">${r.ids.filter((id) => !r.ids.includes('default') || !tgGroupOf(id) || (d.kinds || {})[id]).map((id) => esc(tgRowName(id))).join(LIST_COMMA())}</td><td>${tgTested(r.test)}</td></tr>`).join('')}</tbody></table>
    <div class="btn-line"><button type="button" data-tg="remove" class="danger">${t('us.remove')}</button></div>`);
  $('tgToken').placeholder = d.set ? t('nm.keepToken') : '';
  if (TG_FILLED) followTelegram(); else fillTelegram();
  tgRowIds().forEach((id) => {
    const r = (d.rows || []).find((x) => x.id === id), said = $('tgRows').querySelector(`[data-tg-said="${id}"]`);
    if (said) patch(said, r ? tgTested(r.test) : '–');
  });
  const own = tgRowIds().length - (d.missing || []).length;
  $('tgBotSays').textContent = d.set ? t('tg.done') : '';
  $('tgGroupSays').innerHTML = d.set ? mono(d.chat) : '';
  $('tgTopicsSays').textContent = d.set ? t('tg.ownTopic', { a: own, b: tgRowIds().length }) : '';
  const tested = Object.values(at).map((r) => r.test);
  $('tgTrySays').textContent = !d.set ? '' : tested.every((x) => x && x.ok) ? t('tg.allArrived') : tested.some((x) => x && !x.ok) ? t('tg.someNot') : t('tg.notTested');
  $('tgOther').textContent = t($('tgTopics').classList.contains('show-other') ? 'tg.hideOther' : 'tg.showOther');
  drawGrades();
  drawDirty();
}
function showOther(on) {
  $('tgTopics').classList.toggle('show-other', on);
  $('tgOther').textContent = t(on ? 'tg.hideOther' : 'tg.showOther');
}
function tgWhat(id) {
  if (id === 'critical') return t('tg.whatCrit');
  if (id === 'default') return t('tg.whatRest');
  const names = tgGroupOf(id).kinds.map((k) => msg(k.name)), all = names.join(LIST_COMMA());
  return names.length < 5 ? esc(all) : `<span title="${esc(all)}">${esc(names.slice(0, 3).join(LIST_COMMA()))} ${t('tg.andMore', { n: names.length - 3 })}</span>`;
}
/** The rows of the topics, with what is saved or, over a change of the
 *  language, what is typed. */
function drawTopicRows(now) {
  $('tgRows').innerHTML = tgRowIds().map((id) => {
    const name = esc(tgRowName(id)), own = now.kinds[id], label = (w) => `aria-label="${name}: ${esc(w)}"`;
    const topic = own ? own.topic : id === 'critical' ? now.critical : now.topic;
    return `<tr data-row-id="${esc(id)}">
      <td class="name">${name}</td>${cell(t('tg.colWhat'), tgWhat(id), 'wrap tg-what')}
      ${cell(t('tg.colTopic'), `<input type="text" data-row="${esc(id)}" data-of="topic" dir="ltr" size="8" autocomplete="off" ${label(t('tg.colTopic'))} value="${esc(topic)}">`, 'tg-num')}
      ${cell(t('tg.colOther'), own ? `<input type="text" data-row="${esc(id)}" data-of="chat" dir="ltr" size="17" autocomplete="off" ${label(t('tg.colOther'))} value="${esc(own.chat)}">` : '–', 'tg-other')}
      ${cell(t('tg.colTest'), `<span data-tg-said="${esc(id)}"></span>`)}
      <td class="acts"><button type="button" data-tg-test="${esc(id)}">${t('tg.testRow')}</button></td></tr>`;
  }).join('');
}
function putTelegram(s) {
  const h = s.how;
  $('tgChat').value = s.chat;
  drawTopicRows(s);
  $('tgLang').value = h.lang;
  $('tgZone').value = h.zone;
  $('tgLink').value = h.link;
  $('tgQuiet').checked = h.quiet.on;
  $('tgFrom').value = h.quiet.from;
  $('tgTo').value = h.quiet.to;
  if (Object.values(s.kinds).some((k) => k.chat)) showOther(true);
}
/** Everything as it is saved. */
function fillTelegram() {
  const s = tgSaved(SY.tg);
  TG_GRADES = {};
  $('tgToken').value = '';
  putTelegram(s);
  $('tgLang').options[0].textContent = t('tg.asPage');
  $('tgChatSays').textContent = $('tgTopicSays').textContent = '';
  if (!$('tgZones').firstChild && Intl.supportedValuesOf) {
    $('tgZones').innerHTML = Intl.supportedValuesOf('timeZone').map((z) => `<option value="${esc(z)}"></option>`).join('');
  }
  /* The first time, the steps that are needed are open; after that, none. */
  if (!TG_FILLED && !SY.tg.set) $('tgBot').open = $('tgGroup').open = true;
  TG_FILLED = s;
}

/* ================= what is sent ================= */
const gradeOf = (k) => (k.id in TG_GRADES ? TG_GRADES[k.id] : k.grade);
function setGrade(k, grade) {
  if (grade === k.grade) delete TG_GRADES[k.id]; else TG_GRADES[k.id] = grade;
}
/** The kinds of a group that the table shows. */
function kindsShown(g) {
  const text = groupFold($('tgFind').value.trim()), own = $('tgOnlyOwn').checked;
  return g.kinds.filter((k) => (!text || groupFold(`${msg(k.name)} ${k.id} ${msg(g.name)}`).includes(text)) && (!own || gradeOf(k) !== k.default));
}
function drawGrades() {
  if (!SY.tg) return;
  const d = SY.tg;
  const all = d.groups.flatMap((g) => g.kinds), changed = all.filter((k) => gradeOf(k) !== k.default).length;
  $('tgWhatHint').textContent = t('tg.whatHint', { n: num(d.delay_min) });
  $('tgWhatSays').textContent = changed ? t('tg.gradesOwn', { n: changed }) : t('tg.gradesDefault');
  $('tgReset').disabled = !changed;
  const rows = d.groups.map((g) => {
    const kinds = kindsShown(g);
    if (!kinds.length) return '';
    const some = kinds.length < g.kinds.length, to = (w) => (some ? t('tg.shownTo', { g: msg(g.name), n: kinds.length, w }) : t('tg.allTo', { g: msg(g.name), w }));
    const head = `<tr class="tg-gh" data-row-id="g-${esc(g.id)}"><th>${esc(msg(g.name))}</th>${[3, 2, 1].map((n) =>
      `<td><button type="button" class="link" data-tg-all="${esc(g.id)}" data-grade="${n}" title="${esc(to(GRADE_WORDS[n]()))}">${t('tg.all')}</button></td>`).join('')}</tr>`;
    return head + kinds.map((k) => {
      const now = gradeOf(k), mine = now !== k.default;
      return `<tr data-row-id="k-${esc(k.id)}" class="${mine ? 'own' : ''}"><td class="wrap">${esc(msg(k.name))}${
        mine ? ` <span class="tag">${t('tg.wasDefault', { w: GRADE_WORDS[k.default]() })}</span>` : ''}${now === 0 ? ` <span class="tag">${t('tg.g0')}</span>` : ''}</td>
        ${[3, 2, 1].map((n) => `<td><label class="tg-r" title="${esc(GRADE_WORDS[n]())}"><input type="radio" name="tgG-${esc(k.id)}" data-tg-grade="${esc(k.id)}" value="${n}"
          aria-label="${esc(msg(k.name))}: ${esc(GRADE_WORDS[n]())}" ${n === now ? 'checked' : ''}></label></td>`).join('')}</tr>`;
    }).join('');
  }).join('');
  patch($('tgGrades'), rows || emptyRow(4, t('tg.noKind')));
}
let TG_LOOKS = '';
/** Two messages in the chosen language and zone, before anything is saved. */
async function drawLooks(again) {
  if (!SY.tg || !$('tgWhat').open) return;
  const q = new URLSearchParams({ lang: $('tgLang').value, zone: $('tgZone').value.trim(), link: $('tgLink').value.trim() }).toString();
  if (q === TG_LOOKS && !again) return;
  TG_LOOKS = q;
  const current = asking('tgLooks');
  try {
    const got = await api(`/api/settings/telegram/preview?${q}`);
    if (current()) patch($('tgLooks'), got.messages.map((m) => `<div class="tg-msg" dir="auto">${esc(m)}</div>`).join(''));
  } catch (e) { if (current()) { TG_LOOKS = ''; patch($('tgLooks'), alertBox('warn', esc(e.message))); } }
}

/* ================= doing it ================= */
async function telegramDo(what, body) {
  const { tested, made, ...now } = await post(`/api/settings/telegram/${what}`, body);
  /* An answer to an older question comes to nothing. */
  asking('sy-tg');
  SY.tg = now;
  return { tested, made };
}
/** How many arrived, and each that did not: the rows say the rest. */
function testedHtml(rows) {
  const bad = rows.filter((r) => !r.ok);
  return alertBox(bad.length ? 'warn' : 'ok', `${t('tg.arrivedOf', { a: rows.length - bad.length, b: rows.length })}${bad.length ? `<div class="nm-steps">${bad.map((r) =>
    `<div><strong>✕ ${placeWords(r)}</strong> <span class="meta">${mono(r.chat)} · ${topicWord(r.topic)}</span><br>${
      esc(msg(r.why))}${r.moved ? ` ${mono(r.moved)}` : ''}</div>`).join('')}</div>` : ''}`);
}
/** One thing after the other: the buttons are off meanwhile. */
async function tgBusy(words, work) {
  if (!SY.tg || TG_BUSY) return;
  TG_BUSY = true;
  drawDirty();
  sayIn('tg', words && (() => stateHtml('loading', words())));
  try { await work(); } catch (err) { wrongIn('tg', err); }
  TG_BUSY = false;
  drawTelegram();
}
const testTelegram = (row) => tgBusy(() => (row ? t('tg.testingOne') : t('tg.testing')), async () => {
  const { tested } = await telegramDo('test', row ? { row } : {});
  sayIn('tg', () => testedHtml(tested));
});
const saveTelegram = () => tgBusy(null, async () => {
  const { body } = tgChanged(), first = !SY.tg.set;
  if (!Object.keys(body).length) return;
  /* Without a bot the grades and the language can be kept all the same. */
  const only = Object.keys(body).length === 1 && body.how;
  const sent = tgTyped(), token = $('tgToken').value;
  await telegramDo(only ? 'how' : 'set', only ? body.how : body);
  /* What was sent is saved; what was typed after it is not yet. */
  if ($('tgToken').value === token) $('tgToken').value = '';
  $('tgChatSays').textContent = $('tgTopicSays').textContent = '';
  TG_FILLED = sent;
  followTelegram();
  if (first && SY.tg.set) { $('tgBot').open = $('tgGroup').open = false; $('tgTopics').open = true; }
  sayIn('tg', () => savedBox(t(only ? 'set.saved' : 'tg.saved')));
});
function askTopics() {
  if (!SY.tg) return;
  const names = SY.tg.missing, same = SA && SA.paired && !SA.parts.some((p) => p.id === 'telegram' && p.on);
  askFirst('tg', () => `${t('tg.askMake', { g: mono(SY.tg.chat) })}<ul>${names.map((m) => `<li>${esc(m.name[SY.tg.lang] || msg(m.name))}</li>`).join('')}</ul>
    ${t('tg.askMakeRight')}${same ? `<br><strong>${t('tg.askMakePair')}</strong>` : ''}`, async () => {
    TG_BUSY = true;                 // it may take a minute, and one thing is done at a time
    drawDirty();
    let made;
    try { ({ made } = await telegramDo('topics', { rows: names.map((m) => m.id) })); } finally { TG_BUSY = false; drawTelegram(); }
    sayIn('tg', () => alertBox(made.every((m) => m.ok) ? 'ok' : 'warn', !made.length ? t('tg.makeNone') : `<div class="nm-steps">${made.map((m) =>
      `<div><strong>${m.ok ? '✓' : '✕'} <bdi>${esc(m.name)}</bdi></strong> ${m.ok ? topicWord(m.topic) : esc(msg(m.why))}</div>`).join('')}</div>`));
  }, () => t('tg.makeYes', { n: names.length }), false);
}

if ($('tgNow')) {
  $('tgNow').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-tg], button[data-tg-chat]');
    if (!b) return;
    if (b.dataset.tgChat) {
      const chat = b.dataset.tgChat;
      askFirst('tg', () => t('tg.askChat', { n: mono(chat) }), async () => {
        await telegramDo('set', { chat });
        drawTelegram();
        sayIn('tg', () => savedBox(t('set.saved')));
      }, () => t('tg.useIt'), false);
      return;
    }
    askFirst('tg', () => t('tg.askRemove'), async () => {
      await telegramDo('remove');
      TG_FILLED = null;
      drawTelegram();
      sayIn('tg', () => savedBox(t('tg.removed')));
    }, () => t('us.remove'));
  });
  $('tgNow').addEventListener('change', async (e) => {
    if (e.target.id !== 'tgOn') return;
    const on = e.target.checked;
    e.target.disabled = true;
    try {
      await telegramDo('set', { on });
      drawTelegram();
      sayIn('tg', () => savedBox(t('set.saved')));
    } catch (err) { e.target.checked = !on; wrongIn('tg', err); }
    e.target.disabled = false;
  });
  const form = $('tgForm');
  form.addEventListener('input', (e) => {
    const i = e.target;
    /* A pasted link is taken at once. One that is typed is none yet after the first letters of the name: at the end of it (change). */
    if (SY.tg && isLinkField(i) && i.value.length - (i.had || 0) !== 1) takeLink(i);
    i.had = i.value.length;
    if (i.id === 'tgFind') drawGrades();
    drawDirty();
  });
  form.addEventListener('change', (e) => {
    const i = e.target;
    if (SY.tg && isLinkField(i) && readLink(i.value, i.dataset.of === 'topic')) takeLink(i);
    if (SY.tg && i.dataset && i.dataset.tgGrade) setGrade(SY.tg.groups.flatMap((g) => g.kinds).find((k) => k.id === i.dataset.tgGrade), Number(i.value));
    if (i.id === 'tgOnlyOwn' || (i.dataset && i.dataset.tgGrade)) drawGrades();
    drawLooks();
    drawDirty();
  });
  form.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.tagName === 'INPUT' && e.target.id !== 'tgFind' && !$('tgSet').disabled) { e.preventDefault(); saveTelegram(); }
  });
  form.addEventListener('click', (e) => {
    const test = e.target.closest('[data-tg-test]'), all = e.target.closest('[data-tg-all]');
    if (test) testTelegram(test.dataset.tgTest);
    if (all && SY.tg) {
      kindsShown(tgGroupOf(all.dataset.tgAll)).forEach((k) => setGrade(k, Number(all.dataset.grade)));
      drawGrades();
      drawDirty();
    }
  });
  $('tgWhat').addEventListener('toggle', () => drawLooks());
  $('tgReset').addEventListener('click', () => {
    if (!SY.tg) return;
    SY.tg.groups.forEach((g) => g.kinds.forEach((k) => setGrade(k, k.default)));
    drawGrades();
    drawDirty();
  });
  $('tgOther').addEventListener('click', () => showOther(!$('tgTopics').classList.contains('show-other')));
  $('tgMake').addEventListener('click', askTopics);
  $('tgTest').addEventListener('click', () => testTelegram(''));
  $('tgSet').addEventListener('click', saveTelegram);
  $('tgUndo').addEventListener('click', () => { if (!SY.tg) return; fillTelegram(); sayIn('tg', null); drawTelegram(); drawLooks(); });
}
const loadTelegram = () => readInto('tg', '/api/settings/telegram', 'tgNow', drawTelegram);
document.addEventListener('sd:tab', (e) => {
  /* A token that was typed does not wait there for whoever comes next. */
  if (e.detail !== 'alerts') { if ($('tgToken').value) { $('tgToken').value = ''; if (SY.tg) drawDirty(); } return; }
  loadTelegram();
  loadSame();
});
document.addEventListener('sd:redraw', () => {
  if (!SY.tg || !TG_FILLED) return;
  drawTopicRows(tgTyped());
  $('tgLang').options[0].textContent = t('tg.asPage');
  drawTelegram();
});
poll(15000, ['alerts'], () => { if (!TG_BUSY) loadTelegram(); });
if (TAB === 'alerts') { loadTelegram(); loadSame(); }
