/* A small document for the page's tests: enough of the DOM for what draws a
 * panel again (static/motion.js, static/chart.js), and no dependency. It
 * reads the HTML the scripts write, with every tag closed, void or
 * self-closing; it is no browser and forgives nothing. */

const VOID = new Set(['br', 'hr', 'img', 'input', 'link', 'meta', 'use', 'col']);
const ENTITY = { amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'", nbsp: '\u00a0' };
const plain = (s) => s.replace(/&(amp|lt|gt|quot|#39|nbsp);/g, (_, e) => ENTITY[e]);
const safe = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

class Node {
  parentNode = null;
  get parentElement() { return this.parentNode; }
  get nextSibling() {
    const all = this.parentNode ? this.parentNode.childNodes : [];
    return all[all.indexOf(this) + 1] || null;
  }
  remove() {
    if (this.parentNode) this.parentNode.childNodes.splice(this.parentNode.childNodes.indexOf(this), 1);
    this.parentNode = null;
  }
  replaceWith(...nodes) {
    const home = this.parentNode, next = this.nextSibling;
    this.remove();
    nodes.forEach((n) => home.insertBefore(typeof n === 'string' ? new Text(n) : n, next));
  }
}

class Text extends Node {
  nodeType = 3; nodeName = '#text';
  constructor(data) { super(); this.data = data; }
  get textContent() { return this.data; }
  get outerHTML() { return safe(this.data); }
  isEqualNode(b) { return b.nodeType === 3 && b.data === this.data; }
}

export class El extends Node {
  nodeType = 1; childNodes = []; attrs = new Map(); style = {}; handlers = {};
  typed = null; checked = false; disabled = false;
  clientWidth = 800; offsetWidth = 1; offsetHeight = 1;
  constructor(doc, tag) { super(); this.doc = doc; this.localName = tag; this.nodeName = tag.toUpperCase(); }

  /* As the browser: what is in the HTML, until somebody writes into it. */
  get value() { return this.typed !== null ? this.typed : (this.localName === 'input' && this.getAttribute('value')) || ''; }
  set value(v) { this.typed = v; }
  get id() { return this.getAttribute('id') || ''; }
  set id(v) { this.setAttribute('id', v); }
  get title() { return this.getAttribute('title') || ''; }
  set title(v) { this.setAttribute('title', v); }
  get className() { return this.getAttribute('class') || ''; }
  set className(v) { this.setAttribute('class', v); }
  get attributes() { return [...this.attrs].map(([name, value]) => ({ name, value })); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  removeAttribute(k) { this.attrs.delete(k); }
  hasAttribute(k) { return this.attrs.has(k); }
  toggleAttribute(k, on) { if (on) this.setAttribute(k, ''); else this.removeAttribute(k); }
  get dataset() {
    const key = (k) => 'data-' + String(k).replace(/[A-Z]/g, (c) => '-' + c.toLowerCase());
    return new Proxy({}, {
      get: (_, k) => (this.attrs.has(key(k)) ? this.attrs.get(key(k)) : undefined),
      set: (_, k, v) => { this.setAttribute(key(k), v); return true; },
      has: (_, k) => this.attrs.has(key(k)),
      ownKeys: () => [...this.attrs.keys()].filter((a) => a.startsWith('data-')).map((a) => a.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase())),
      getOwnPropertyDescriptor: (_, k) => (this.attrs.has(key(k)) ? { value: this.attrs.get(key(k)), enumerable: true, configurable: true, writable: true } : undefined),
    });
  }
  get classList() {
    const now = () => this.className.split(/\s+/).filter(Boolean);
    const put = (list) => { this.className = list.join(' '); };
    return {
      contains: (c) => now().includes(c),
      add: (...cs) => put([...new Set([...now(), ...cs])]),
      remove: (...cs) => put(now().filter((c) => !cs.includes(c))),
      toggle: (c, on = !now().includes(c)) => { put(on ? [...new Set([...now(), c])] : now().filter((x) => x !== c)); return on; },
    };
  }

  get firstChild() { return this.childNodes[0] || null; }
  get children() { return this.childNodes.filter((n) => n.nodeType === 1); }
  get rows() { return this.querySelectorAll('tr'); }
  deleteRow(i) { this.rows[i].remove(); }
  get options() { return this.children; }
  get lastElementChild() { const all = this.children; return all[all.length - 1] || null; }
  get childElementCount() { return this.children.length; }
  insertBefore(n, at) {
    n.remove();
    this.childNodes.splice(at ? this.childNodes.indexOf(at) : this.childNodes.length, 0, n);
    n.parentNode = this;
    return n;
  }
  appendChild(n) { return this.insertBefore(n, null); }
  append(...nodes) { nodes.forEach((n) => this.insertBefore(typeof n === 'string' ? new Text(n) : n, null)); }
  contains(n) { for (; n; n = n.parentNode) if (n === this) return true; return false; }
  get isConnected() { let n = this; while (n.parentNode) n = n.parentNode; return n === this.doc.body; }
  normalize() {
    const was = this.childNodes.splice(0);
    was.forEach((n) => {
      const last = this.childNodes[this.childNodes.length - 1];
      if (n.nodeType === 3 && last && last.nodeType === 3) last.data += n.data;
      else this.childNodes.push(n);
    });
  }
  isEqualNode(b) {
    return b.nodeType === 1 && b.nodeName === this.nodeName && b.attrs.size === this.attrs.size
      && [...this.attrs].every(([k, v]) => b.getAttribute(k) === v)
      && b.childNodes.length === this.childNodes.length && this.childNodes.every((n, i) => n.isEqualNode(b.childNodes[i]));
  }

  get textContent() { return this.childNodes.map((n) => n.textContent).join(''); }
  set textContent(s) { this.innerHTML = safe(String(s)); }
  get innerHTML() { return this.childNodes.map((n) => n.outerHTML).join(''); }
  set innerHTML(html) {
    this.writes = (this.writes || 0) + 1;
    this.childNodes.slice().forEach((n) => n.remove());
    read(this.doc, this, String(html));
  }
  get outerHTML() {
    const at = [...this.attrs].map(([k, v]) => ` ${k}="${safe(v)}"`).join('');
    return `<${this.localName}${at}>` + (VOID.has(this.localName) ? '' : `${this.innerHTML}</${this.localName}>`);
  }
  insertAdjacentHTML(where, html) {
    const box = new El(this.doc, 'template'), first = where === 'afterbegin' ? this.firstChild : null;
    box.innerHTML = html;
    box.childNodes.slice().forEach((n) => this.insertBefore(n, first));
  }
  /* A template keeps what it reads in here itself. */
  get content() { return this; }

  matches(sel) { return parts(sel).some((s) => fits(this, s, null)); }
  closest(sel) { for (let n = this; n; n = n.parentNode) if (n.matches(sel)) return n; return null; }
  querySelectorAll(sel) {
    const all = [], want = parts(sel);
    const walk = (el) => el.children.forEach((c) => { if (want.some((s) => fits(c, s, this))) all.push(c); walk(c); });
    walk(this);
    return all;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }

  addEventListener(type, f, o) { 
    /* At the element itself, those that catch an event come first. */
    const h = { f, once: !!(o && o.once), first: o === true || !!(o && o.capture) }, all = (this.handlers[type] ||= []);
    all.splice(h.first ? all.filter((x) => x.first).length : all.length, 0, h);
  }
  /** Sent to this element, and up from there. */
  fire(type, more) {
    let over = false;
    const e = { type, target: this, preventDefault() {}, stopPropagation() {}, stopImmediatePropagation() { over = true; }, ...more };
    for (let n = this; n; n = n.parentNode) {
      if (n['on' + type]) n['on' + type](e);
      (n.handlers[type] || []).slice().forEach((h) => {
        if (over) return;
        if (h.once) n.handlers[type].splice(n.handlers[type].indexOf(h), 1);
        h.f(e);
      });
    }
    if (this.isConnected && !over) this.doc.dispatchEvent(e);
  }
  click() { this.fire('click'); }
  focus() { this.doc.activeElement = this; }
  scrollIntoView() {}
  getBoundingClientRect() { return { left: 0, top: 0, width: 800, height: 20, right: 800, bottom: 20 }; }
}

/* ---- selectors: a list of `a > b c`, each of tag, #id, .class, [attr="v"] ---- */
function parts(sel) {
  const list = []; let deep = 0, from = 0;
  [...sel].forEach((c, i) => {
    if (c === '(') deep++; else if (c === ')') deep--;
    else if (c === ',' && !deep) { list.push(sel.slice(from, i)); from = i + 1; }
  });
  return [...list, sel.slice(from)].map((s) => s.trim());
}
function fits(el, sel, scope) {
  const steps = sel.replace(/\s*>\s*/g, ' > ').split(/\s+/);
  const last = steps.pop();
  if (last === ':scope') return el === scope;
  if (!one(el, last)) return false;
  if (!steps.length) return true;
  if (steps[steps.length - 1] === '>') {
    steps.pop();
    return !!el.parentNode && fits(el.parentNode, steps.join(' '), scope);
  }
  for (let n = el.parentNode; n; n = n.parentNode) if (fits(n, steps.join(' '), scope)) return true;
  return false;
}
function one(el, sel) {
  let rest = sel;
  const take = (re, ok) => { rest = rest.replace(re, (...m) => (ok(m) ? '' : '!')); };
  take(/\[([\w-]+)(?:="([^"]*)")?\]/g, (m) => el.hasAttribute(m[1]) && (m[2] === undefined || el.getAttribute(m[1]) === m[2]));
  take(/\.([\w-]+)/g, (m) => el.classList.contains(m[1]));
  take(/#([\w-]+)/g, (m) => el.id === m[1]);
  if (/[:[]/.test(rest)) throw new Error(`the test document does not know the selector ${sel}`);
  return !rest || rest === '*' || rest === el.localName;
}

function read(doc, into, html) {
  let at = into;
  for (const m of html.matchAll(/<!--[\s\S]*?-->|<\/([\w-]+)\s*>|<([\w-]+)((?:\s+[^\s=>/]+(?:="[^"]*")?)*)\s*(\/?)>|([^<]+)/g)) {
    if (m[5] !== undefined) at.append(new Text(plain(m[5])));
    else if (m[1]) {
      if (at.localName !== m[1]) throw new Error(`</${m[1]}> closes <${at.localName}> in ${html.slice(0, 200)}`);
      at = at.parentNode;
    } else if (m[2]) {
      const el = new El(doc, m[2]);
      for (const a of m[3].matchAll(/([^\s=]+)(?:="([^"]*)")?/g)) el.setAttribute(a[1], plain(a[2] || ''));
      at.append(el);
      if (!m[4] && !VOID.has(m[2])) at = el;
    }
  }
  if (at !== into) throw new Error(`<${at.localName}> is not closed in ${html.slice(0, 200)}`);
}

/** A document with a body, and an element for every id that is asked for. */
export function newDocument(tags = {}) {
  const doc = {
    hidden: false, activeElement: null, currentScript: null, listeners: {},
    addEventListener(type, f) { (this.listeners[type] ||= []).push(f); },
    removeEventListener(type, f) { this.listeners[type] = (this.listeners[type] || []).filter((x) => x !== f); },
    dispatchEvent(e) { (this.listeners[e.type] || []).slice().forEach((f) => f(e)); },
  };
  doc.body = new El(doc, 'body');
  doc.documentElement = new El(doc, 'html');
  doc.createElement = (tag) => new El(doc, tag);
  doc.createElementNS = (_, tag) => new El(doc, tag);
  doc.querySelector = (sel) => doc.body.querySelector(sel);
  doc.querySelectorAll = (sel) => doc.body.querySelectorAll(sel);
  doc.getElementById = (id) => {
    const had = doc.body.querySelector(`#${id}`);
    if (had) return had;
    const el = new El(doc, tags[id] || 'div');
    el.setAttribute('id', id);
    doc.body.append(el);
    return el;
  };
  return doc;
}
