/* What moves on the page, and how a panel is drawn again without a jump.
 *
 * Loaded right after common.js, by both pages. The rules:
 *  - Nothing moves while the tab is hidden, while the system asks for less
 *    motion, or with the button beside the theme pressed. style.css switches
 *    every animation and transition off for the last two; calm() is the same
 *    question for the scripts.
 *  - Nothing repeats for ever. Every movement answers something: a place was
 *    opened, a number changed, a row came, a word was wrong.
 *  - Only transform and opacity, so that nothing around it moves.
 *  - The value is in the page at once; what moves is only how it appears.
 */
'use strict';

const LESS_MOTION = matchMedia('(prefers-reduced-motion: reduce)');
function calm() {
  return document.hidden || LESS_MOTION.matches || document.documentElement.dataset.motion === 'off';
}

/** A class for `ms`, long enough for its one animation; none while calm. */
function once(el, cls, ms) {
  if (!el || calm()) return;
  if (el.classList.contains(cls)) {
    el.classList.remove(cls);
    void el.offsetWidth;                  // so that a second time starts anew
  }
  el.classList.add(cls);
  setTimeout(() => el.classList.remove(cls), ms);
}

/** Something changed its level: a short glow around it, in the new colour. */
const glow = (el) => once(el, 'glow', 1600);
/** The typed word was not the right one. */
function shake(el) {
  if (!el) return;
  el.classList.add('wrong');              // stays until it is typed again
  el.addEventListener('input', () => el.classList.remove('wrong'), { once: true });
  once(el, 'shake', 400);
}
/** The row of a refused confirmation: marked if the word in it was the reason. */
function wrongWord(input, want) {
  if (input && input.value.trim() !== want) shake(input.closest('.confirm-row, .toolbar'));
}
/** Data really came: one beat of the light that says "live". */
function beat(dot) {
  if (dot && dot.classList.contains('live')) once(dot, 'beat', 1150);
}

/* ================= a panel drawn again ================= */
/** Write `html` into `el`, changing only what differs from what stands there:
 *  the rest keeps its focus, its selected text, its scroll position and its
 *  open tooltip. False if there was nothing to change. A row is found again
 *  by `data-row-id`; what an element with `data-keep` holds is another
 *  script's (a chart) and is left alone.
 *
 *  Handlers of what is drawn this way are set with `onclick =`, not added: an
 *  element may live through many drawings. */
function patch(el, html) {
  if (el.drawnHtml === html && el.drawnFirst === el.firstChild) return false;
  /* The first time, after another hand, and after "loading" or an error, there
     is nothing to compare with. */
  if (!el.firstChild || el.drawnFirst !== el.firstChild || el.querySelector('.state-loading, .state-error, .state-cell')) {
    keepFocus(el, () => { el.innerHTML = html; });
  } else {
    const next = document.createElement('template');
    next.innerHTML = html;
    keepFocus(el, () => patchKids(el, next.content));
  }
  el.drawnHtml = html;
  el.drawnFirst = el.firstChild;
  return true;
}

const keyOf = (n) => (n.nodeType === 1 && (n.dataset.rowId || n.id)) || '';
const alike = (a, b) => a.nodeType === b.nodeType && a.nodeName === b.nodeName && keyOf(a) === keyOf(b);
/* More new rows at once than this are a new list, not news. */
const NEWS_MAX = 12;

function patchKids(el, next) {
  const fresh = [...next.childNodes];
  const wanted = new Set(fresh.map(keyOf).filter(Boolean));
  const loose = [], keyed = new Map();
  for (const n of [...el.childNodes]) {
    const key = keyOf(n);
    if (!key) loose.push(n);
    else if (wanted.has(key)) keyed.set(key, [...(keyed.get(key) || []), n]);
    else n.remove();                      // first, so that the others need not move
  }
  const news = [];
  let at = el.firstChild, j = 0;
  for (const n of fresh) {
    const key = keyOf(n);
    let was = null;
    if (key) {
      /* Two rows may have the same key (two connections in one second): the
         first goes with the first, and so on. */
      was = (keyed.get(key) || []).shift() || null;
      if (was && was.nodeName !== n.nodeName) {
        if (was === at) at = at.nextSibling;
        was.remove();
        was = null;
      }
    } else {
      const k = loose.findIndex((x, i) => i >= j && alike(x, n));
      if (k >= 0) {
        for (; j < k; j++) { if (loose[j] === at) at = at.nextSibling; loose[j].remove(); }
        was = loose[j++];
      }
    }
    if (!was) {
      el.insertBefore(n, at);
      if (key && n.nodeType === 1) news.push(n);
      continue;
    }
    /* In its place first: a text whose digits roll is not one node any more. */
    if (was === at) at = at.nextSibling; else el.insertBefore(was, at);
    patchNode(was, n);
  }
  for (; j < loose.length; j++) loose[j].remove();
  keyed.forEach((left) => left.forEach((n) => n.remove()));
  if (news.length <= NEWS_MAX) news.forEach((n) => once(n, 'fresh', 1500));
}

/* Classes that once() has put there: the drawing knows nothing of them. */
const MOVING = ['fresh', 'glow', 'shake', 'beat', 'enter'];
const LEVEL = /\b(?:lv|pg-s)-(?:ok|warn|bad)\b/;

function patchNode(a, b) {
  if (a.nodeType === 3) {
    if (a.data !== b.data) { const was = a.data; a.data = b.data; rollDigits(a, was); }
    return;
  }
  if (a.nodeType !== 1) return;
  stillDigits(a);
  if (a.isEqualNode(b)) return;
  const was = a.getAttribute('class') || '', now = b.getAttribute('class') || '';
  for (const { name } of [...a.attributes]) {
    if (b.hasAttribute(name)) continue;
    a.removeAttribute(name);
    if (name === 'checked') a.checked = false;
  }
  for (const { name, value } of [...b.attributes]) {
    const v = name === 'class' ? [value, ...MOVING.filter((c) => a.classList.contains(c))].join(' ') : value;
    if (a.getAttribute(name) === v) continue;
    a.setAttribute(name, v);
    /* Once somebody has used it, a box or a list does not look at these. */
    if (name === 'checked' || name === 'selected') a[name] = true;
  }
  if (!b.hasAttribute('data-keep')) patchKids(a, b);
  const from = LEVEL.exec(was), to = LEVEL.exec(now);
  if (from && to && from[0] !== to[0]) glow(a);
}

/* ================= numbers ================= */
/* Where a changed number is worth seeing change. */
const ROLLING = '.pg-stats b, .nt b, .lg-nums b, .lg-tile b, .cell strong, .cell-sub, .now strong, .num-card b, .game em';
const NUMBER = /[0-9۰-۹][0-9۰-۹.,٬٫:]*/g;

/** The digits of `node` that differ from those of `was` roll in. The text is
 *  the new one from the start, and plain text again right after. */
function rollDigits(node, was) {
  const el = node.parentElement;
  if (calm() || !el || !el.closest(ROLLING)) return;
  const old = was.match(NUMBER) || [], text = node.data, bits = [];
  let done = 0, n = 0, any = false;
  for (const m of text.matchAll(NUMBER)) {
    const from = old[n++] || '';
    if (from === m[0]) continue;
    any = true;
    bits.push(text.slice(done, m.index));
    done = m.index + m[0].length;
    /* Left to right as one number, also in a Persian line: each digit by
       itself would be laid out from the right. */
    const box = document.createElement('span');
    box.className = 'reel';
    const pad = from.length - m[0].length;
    [...m[0]].forEach((c, i) => {
      if (from[i + pad] === c) { box.append(c); return; }
      const s = document.createElement('span');
      s.className = 'roll';
      s.textContent = c;
      box.append(s);
    });
    bits.push(box);
  }
  if (!any) return;
  bits.push(text.slice(done));
  node.replaceWith(...bits.filter((x) => x !== ''));
  el.rolling = setTimeout(() => stillDigits(el), 320);
}
/** Back to plain text: when it is over, or the next number is there first. */
function stillDigits(el) {
  if (!el.rolling) return;
  clearTimeout(el.rolling);
  el.rolling = 0;
  el.querySelectorAll(':scope > .reel').forEach((x) => x.replaceWith(x.textContent));
  el.normalize();
}

/* ================= opening and closing ================= */
/** Show or hide what a button unfolds. The keyboard and a screen reader know
 *  at once; only the picture takes a moment. */
function unfold(el, open) {
  clearTimeout(el.folding);
  el.classList.remove('leave');
  if (open || calm()) {
    el.classList.toggle('hidden', !open);
    if (open) once(el, 'arrive', 220);
    return;
  }
  el.classList.add('leave');
  el.folding = setTimeout(() => { el.classList.remove('leave'); el.classList.add('hidden'); }, 120);
}

/** It worked: a tick that pops once, before what was done. `html` is HTML. */
function doneHtml(html) {
  return `<div class="alert ok done"><span class="done-mark" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="m6 12.500 4 4 8-9"/></svg></span><div>${html}</div></div>`;
}

/* ================= the button ================= */
/** "Reduce motion", beside the theme. Kept per browser; what the system asks
 *  for always wins, and then there is nothing to choose. */
function bindMotion(button) {
  const draw = () => {
    const off = LESS_MOTION.matches || document.documentElement.dataset.motion === 'off';
    button.setAttribute('aria-pressed', String(off));
    button.disabled = LESS_MOTION.matches;
    button.title = fmtWord(LESS_MOTION.matches ? 'motionSystem' : 'motion');
    button.setAttribute('aria-label', button.title);
  };
  button.addEventListener('click', () => {
    const off = document.documentElement.dataset.motion !== 'off';
    document.documentElement.dataset.motion = off ? 'off' : 'on';
    prefs.set('sd_motion', off ? 'off' : 'on');
    draw();
  });
  if (LESS_MOTION.addEventListener) LESS_MOTION.addEventListener('change', draw);
  document.addEventListener('sd:lang', draw);
  draw();
}
