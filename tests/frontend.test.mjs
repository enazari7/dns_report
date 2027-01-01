/* The page's own scripts, run with a pretend page.
 *
 *   node --test tests/frontend.test.mjs
 *
 * Every element exists and does nothing, no request leaves, and no timer runs
 * unless a test runs it. The clock stands still unless a test moves it.
 * Tested here is what goes wrong with the timing of answers: that cannot be
 * seen by reading the HTML, and hardly by clicking around.
 */
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';
import { newDocument } from './dom.mjs';

const STATIC = new URL('../src/smartdns_dash/static/', import.meta.url);

class Target {
  listeners = {};
  addEventListener(name, fn) { (this.listeners[name] ||= []).push(fn); }
  dispatchEvent(e) { (this.listeners[e.type] || []).forEach((fn) => fn(e)); }
  fire(type, data) {
    this.dispatchEvent({ type, target: this, data: JSON.stringify(data) });
  }
}

/** Table rows are counted: what innerHTML and insertAdjacentHTML put in, less
 *  what deleteRow takes out. */
const trs = (html) => Array.from(String(html).matchAll(/<tr\b/g), () => ({ classList: { add() {}, remove() {}, contains: () => false } }));

class Element extends Target {
  value = ''; textContent = ''; className = ''; title = '';
  checked = false; disabled = false; clientWidth = 800;
  dataset = {}; style = {}; options = []; rows = []; html = '';
  classList = { add() {}, remove() {}, toggle() {}, contains: () => false };
  get innerHTML() { return this.html; }
  set innerHTML(html) { this.html = html; this.rows = trs(html); }
  /* Never the one of before, so patch() writes all of it: what it leaves
     alone is tested with real elements, further down. */
  get firstChild() { return this.html ? {} : null; }
  setAttribute() {}
  removeAttribute() {}
  getAttribute() { return null; }
  insertAdjacentHTML(where, html) {
    this.html = html + this.html;
    this.rows.unshift(...trs(html));
  }
  deleteRow(i) { this.rows.splice(i, 1); }
  focus() {}
  blur() {}
  scrollIntoView() {}
  remove() {}
  append() {}
  closest() { return null; }
  /* A class is there if the HTML has it; anything else always is. */
  querySelector(sel) {
    return sel.startsWith('.') && !this.html.includes(sel.slice(1)) ? null : new Element();
  }
  querySelectorAll() { return []; }
}

/** A freshly loaded page. `run` evaluates an expression in it, `asked` does
 *  something and returns the requests that came of it. */
function openPage(opts = {}) {
  const byId = {}, requests = [], streams = [], visited = [], timers = [], intervals = [];
  let now = Date.UTC(2026, 11, 18, 12);
  class Clock extends Date {
    constructor(...a) { super(...(a.length ? a : [now])); }
    static now() { return now; }
  }
  const real = opts.dom && newDocument(opts.tags);
  const $ = (id) => (real ? real.getElementById(id) : byId[id] ||= new Element());
  const document = real || Object.assign(new Target(), {
    body: new Element(),
    documentElement: new Element(),
    hidden: false,
    getElementById: $,
    querySelector: () => new Element(),
    /* `opts.all`: what a selector finds, for a test that needs it. */
    querySelectorAll: (sel) => (opts.all && opts.all[sel]) || [],
    createElementNS: () => new Element(),
  });
  document.currentScript = { src: 'http://127.0.0.1/static/app.js?v=0' };
  /* The server is three and a half hours east of UTC, whatever this machine's zone. */
  Object.assign(document.body.dataset, { csrf: 'x', history: '1', alerts: '1', utcOffset: '12600' }, opts.body);

  const context = vm.createContext(Object.assign({ window: new Target() }, {
    document, console, URLSearchParams,
    URL: class extends URL { static createObjectURL(b) { return `blob:${b}`; } static revokeObjectURL() {} },
    CustomEvent: class {
      constructor(type, o) { this.type = type; this.detail = o && o.detail; }
    },
    EventSource: class extends Target {
      constructor() { super(); streams.push(this); }
      close() {}
    },
    ResizeObserver: class { observe() {} disconnect() {} },
    fetch: (path, opts) => new Promise((resolve) => {
      requests.push({
        path, method: (opts && opts.method) || 'GET', body: opts && opts.body,
        /* A string is sent as it is: a log, a diff. */
        async reply(body, status = 200, headers = {}) {
          const text = typeof body === 'string' ? body : JSON.stringify(body);
          resolve({ status, ok: status < 400, text: async () => text, blob: async () => text, headers: { get: (k) => headers[k] || null } });
          await settle();
        },
      });
    }),
    localStorage: { getItem: (k) => (opts.kept && opts.kept[k]) || null, setItem(k, v) { if (opts.kept) opts.kept[k] = v; } },
    history: { replaceState(a, b, to) { context.location.hash = to; } },
    location: { hash: '', assign: (to) => visited.push(to) },
    navigator: {},
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    setTimeout: (f, ms) => timers.push({ f, ms }), setInterval: (f, ms) => intervals.push({ f, ms }),
    clearTimeout() {}, clearInterval() {}, Date: Clock,
    requestAnimationFrame: () => 0, scrollTo() {},
  }));
  for (const name of ['common.js', 'both.js', 'names.js', 'asked.js', 'search.js', 'motion.js', 'app.js', 'domains.js', 'missing.js', 'chart.js', 'overview.js', 'usage.js', 'groups.js', 'gametests.js', 'games.js', 'health.js', 'settings.js', 'ping.js', 'systems.js', 'pair.js', 'same.js', 'telegram.js', 'groupset.js', 'problems.js']) {
    vm.runInContext(readFileSync(new URL(name, STATIC), 'utf8'), context, { filename: name });
  }

  const run = (code) => vm.runInContext(code, context);
  const settle = async () => { for (let i = 0; i < 10; i++) await new Promise(setImmediate); };
  const asked = async (what) => {
    const before = requests.length;
    if (typeof what === 'string') run(what); else await what();
    await settle();
    return requests.slice(before);
  };
  const later = (ms) => { now += ms; };
  return { $, run, asked, streams, visited, timers, intervals, later, document, opening: [...requests] };
}

/* ================= an ended session ================= */

test('a request without a session goes to the login page', async () => {
  const p = openPage();
  const [r] = await p.asked("void api('/api/clients').catch(() => {})");
  await r.reply({ detail: 'not authenticated' }, 401);
  assert.deepEqual(p.visited, ['/login']);
});

test('a lost stream asks whether the session has ended', async () => {
  const p = openPage();                 // the browser only says "error"
  const requests = await p.asked(() => p.streams.at(-1).fire('error'));
  assert.equal(requests.length, 1);
  await requests[0].reply({ detail: 'not authenticated' }, 401);
  assert.deepEqual(p.visited, ['/login']);
});

test('an outage does not leave the page', async () => {
  const p = openPage();
  for (const r of await p.asked(() => p.streams.at(-1).fire('error'))) {
    await r.reply({ detail: 'down' }, 502);
  }
  assert.deepEqual(p.visited, []);
});

/* ================= answers in the wrong order ================= */

const traffic = (hours) => ({
  hours, series: [], top_clients: [], top_snis: [], problem_rate: {}, bucket_seconds: 300,
});

for (const status of [200, 500]) {
  test(`Traffic shows the last question, not the last answer (${status})`, async () => {
    const p = openPage();
    p.$('trHours').value = '336';
    const [slow] = await p.asked('loadTraffic()');
    p.$('trHours').value = '6';
    const [quick] = await p.asked('loadTraffic()');
    await quick.reply(traffic(6));
    const shown = p.$('trChart').innerHTML;
    await slow.reply(traffic(336), status);
    assert.equal(p.run('TRAFFIC.hours'), 6);
    assert.equal(p.$('trChart').innerHTML, shown);
  });
}

test('the chart on the Overview shows the last question too', async () => {
  const p = openPage();
  const [slow] = await p.asked('OV_HOURS = 24; loadOverviewTraffic()');
  const [quick] = await p.asked('OV_HOURS = 1; loadOverviewTraffic()');
  await quick.reply(traffic(1));
  await slow.reply(traffic(24));
  assert.equal(p.run('OV_TRAFFIC.hours'), 1);
});

test("one client's data never appears under another", async () => {
  const p = openPage();
  const about = (ip) => ({
    proxy_rows: [], permitted_hint: { en: '', fa: '' },
    grepq: { client_ip: ip, ts: 1, rows: 0, unproxied: [], proxied: [] },
  });
  // The first client's data is on its way when the second one is asked for.
  const [watchA] = await p.asked("dbgLoad('198.51.100.1')");
  const [dataA] = await p.asked(() => watchA.reply({}));
  const [watchB] = await p.asked("dbgLoad('198.51.100.2')");
  const [dataB] = await p.asked(() => watchB.reply({}));
  assert.equal(dataA.path, '/api/client/198.51.100.1');
  await dataB.reply(about('198.51.100.2'));
  await dataA.reply(about('198.51.100.1'));
  assert.equal(p.run('LAST_GREPQ.client_ip'), '198.51.100.2');
});

test('the resource charts show the last question too', async () => {
  const p = openPage();
  const usage = (hours) => ({ hours, step: 60, series: [], now: null, peaks: {}, limits: {} });
  const [slow] = await p.asked('RES_HOURS = 168; loadResources()');
  const [quick] = await p.asked('RES_HOURS = 24; loadResources()');
  assert.match(slow.path, /hours=168$/);
  await quick.reply(usage(24));
  await slow.reply(usage(168));
  assert.equal(p.run('RES.hours'), 24);
});

test('a gap in the samples is a gap in the line', () => {
  const p = openPage();
  p.run('var rows = [[0, 1], [60, 2], [120, null], [180, 3], [600, 4]].map(([ts, v]) => ({ ts, v }))');
  assert.equal(p.run("JSON.stringify(linePieces(rows, 'v', 60).map((x) => x.map((r) => r.v)))"), '[[1,2],[3],[4]]');
});

test('an axis ends at a round number that the data does not pass', () => {
  const p = openPage();
  for (const max of [0.07, 1, 5, 37, 99.9, 100, 6543]) {
    const ticks = JSON.parse(p.run(`JSON.stringify(niceNumbers(${max}))`));
    assert.ok(ticks.at(-1) >= max && ticks.at(-2) < max && ticks.length <= 5, `${max}: ${ticks}`);
  }
});

/* ================= the live feed ================= */

const row = (seq) => ({
  seq, time: '10:00:00', source: 's', client_ip: '198.51.100.1', sni: `n${seq}.example`,
  origin_ip: '192.0.2.1', from_origin: 1, to_origin: 1, duration: 1, problem: false,
});
const seqs = (p) => p.run('feedRows.map((r) => r.seq).join()');

/** An open page whose feed ends with row 2. */
async function feeding() {
  const p = openPage();
  const [first] = await p.asked(() => p.streams.at(-1).fire('hello', { started: 7, seq: 2 }));
  assert.match(first.path, /^\/api\/feed\?/);
  await first.reply({ rows: [row(2), row(1)] });
  assert.equal(seqs(p), '1,2');
  return p;
}
const gapOf = (requests) => requests.find((r) => r.path.startsWith('/api/feed'));

test('a reconnected page fetches what it has missed', async () => {
  const p = await feeding();
  const stream = p.streams.at(-1);
  const gap = gapOf(await p.asked(() => stream.fire('hello', { started: 7, seq: 4 })));
  assert.match(gap.path, /since_seq=2$/);
  stream.fire('feed', [row(5)]);              // the stream is quicker
  await gap.reply({ rows: [row(5), row(4), row(3)] });
  assert.equal(seqs(p), '1,2,3,4,5');
});

test('a restarted server, which counts from 1 again, is read from the start', async () => {
  const p = await feeding();
  const gap = gapOf(await p.asked(() => p.streams.at(-1).fire('hello', { started: 8, seq: 9 })));
  assert.match(gap.path, /since_seq=0$/);
  await gap.reply({ rows: [row(1)] });
  assert.equal(seqs(p), '1');
});

test('rows that came in during a pause are shown after it', async () => {
  const p = await feeding();
  p.$('fPause').checked = true;
  p.streams.at(-1).fire('feed', [row(3)]);
  assert.doesNotMatch(p.$('feedBody').innerHTML, /n3\.example/);
  p.$('fPause').checked = false;
  p.$('fPause').fire('change');
  assert.match(p.$('feedBody').innerHTML, /n3\.example/);
});

test('a stream that the server ends is opened again after a moment', async () => {
  const p = await feeding();
  p.run('let link = []; document.addEventListener("sd:link", (e) => link.push(e.detail))');
  const n = p.streams.length, before = p.timers.length;
  p.streams.at(-1).fire('again', {});
  assert.equal(p.streams.length, n);         // every page heard it: not all at once
  const [wait] = p.timers.slice(before);
  assert.ok(wait.ms >= 1000 && wait.ms <= 3000, wait.ms);
  wait.f();
  assert.equal(p.streams.length, n + 1);
  assert.equal(p.run('link.length'), 0);
});

test('a server that keeps ending the stream is asked less and less often', async () => {
  const p = await feeding();
  const waits = [];
  for (let i = 0; i < 8; i++) {
    const before = p.timers.length;
    p.streams.at(-1).fire('again', {});
    const [wait] = p.timers.slice(before);
    waits.push(wait.ms);
    p.later(wait.ms);
    wait.f();
    p.streams.at(-1).fire('hello', { started: 7, seq: 2 });
    p.later(5000);                           // and soon ended again
  }
  assert.ok(waits[0] <= 3000 && waits[3] > 3000 && waits.at(-1) <= 30000, waits);
  /* After a quiet hour it is a moment again. */
  p.later(3600e3);
  const before = p.timers.length;
  p.streams.at(-1).fire('again', {});
  assert.ok(p.timers[before].ms <= 3000);
});

/* What a page asks when its stream comes back. `again`: the server ended it. */
async function comingBack(p, hello, again) {
  const before = p.timers.length;
  if (again) {
    p.streams.at(-1).fire('again', {});
    p.timers[before].f();
  } else {
    p.run('connectSSE()');
  }
  return (await p.asked(() => p.streams.at(-1).fire('hello', hello))).map((r) => `${r.method} ${r.path.split('?')[0]}`);
}

test('a stream back from the same server asks for neither the watch nor the settings', async () => {
  const p = await feeding();
  const [w] = await p.asked("dbgLoad('198.51.100.1')");
  await w.reply({});
  assert.deepEqual(await comingBack(p, { started: 7, seq: 2 }), []);
});

test('the settings are asked for again after the server ended the streams', async () => {
  const p = await feeding();
  const [w] = await p.asked("dbgLoad('198.51.100.1')");
  await w.reply({});
  assert.deepEqual(await comingBack(p, { started: 7, seq: 2 }, true), ['GET /api/settings']);
});

test('the settings are asked for again while a change is on trial, or after a restart', async () => {
  const p = await feeding();
  p.run('TRIAL_ENDS = Date.now() + 60000');
  assert.deepEqual(await comingBack(p, { started: 7, seq: 2 }), ['GET /api/settings']);
  p.run('TRIAL_ENDS = 0');
  const asked = await comingBack(p, { started: 8, seq: 0 });
  assert.ok(asked.includes('GET /api/settings'), asked);
});

test('a page that was away for a while tells the same server the watch again', async () => {
  /* The server forgets a watch half a minute after the last page went. */
  const p = await feeding();
  const [w] = await p.asked("dbgLoad('198.51.100.1')");
  await w.reply({});
  p.streams.at(-1).fire('error');
  p.later(120e3);
  assert.ok((await comingBack(p, { started: 7, seq: 2 })).includes('POST /api/watch'));
}); 

test('trouble on the server is shown, and is no lost connection', async () => {
  const p = await feeding();
  p.run('let link = []; document.addEventListener("sd:link", (e) => link.push(e.detail))');
  p.streams.at(-1).fire('trouble', { where: 'logs', message: 'no space left' });
  assert.match(p.$('troubleBanner').textContent, /no space left/);
  assert.equal(p.run('link.length'), 0);
});

/* ================= the watched client ================= */

test('after a reload the watched client is in its field again', async () => {
  const p = openPage();
  const watch = p.opening.find((r) => r.path === '/api/watch');
  const [load] = await p.asked(() => watch.reply({ client_ip: '198.51.100.1' }));
  assert.equal(p.$('dbgClient').value, '198.51.100.1');
  assert.equal(load.path, '/api/watch');
});

test('a restarted server is told again which client is watched', async () => {
  const p = await feeding();
  const [w] = await p.asked("dbgLoad('198.51.100.1')");
  await w.reply({});
  const again = await p.asked(() => p.streams.at(-1).fire('hello', { started: 8, seq: 0 }));
  assert.equal(again.filter((r) => r.path === '/api/watch').length, 1);
});

/* ================= events ================= */

/* 03:04:05 on the server, which is at +03:30: the browser's zone plays no part. */
const SERVER_AT = Date.UTC(2026, 0, 2, 3, 4, 5) / 1000 - 12600;

test('an event of another day has its date', async () => {
  const p = openPage();
  const at = SERVER_AT;
  p.run(`EVENTS = { enabled: true, open: [], notifiers: [], recent: [{ id: 1, severity: 'warning',
    started_at: ${at}, resolved_at: ${at + 60}, fingerprint: 'x', subject: 'x', detail_en: 'x' }] };
    renderEvents()`);
  assert.match(p.$('evHistory').innerHTML, /2026-01-02 03:04:05/);
});

/* ================= one check is one problem ================= */

const words = (en) => ({ en, fa: en });
const DEVIATIONS = {
  id: 1, fingerprint: 'health:unbound', severity: 'warning', kind: 'health', subject: '',
  started_at: 1, detail_en: 'all of it', detail_fa: 'all of it',
  parts: ['forwarders', 'a zone', 'no file', 'the timeout'].map((x) => (
    { short: words('short ' + x), detail: words('long ' + x) })),
};

test('a check with four deviations is one problem with a list in it', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  p.run(`updateEventBadge([${JSON.stringify(DEVIATIONS)}])`);
  assert.equal(p.$('eventsCount').textContent, '1');
  assert.equal(p.run(`headline(${JSON.stringify(DEVIATIONS)})`), 'unbound settings: 4 deviations');
  const row = p.run(`problemRow(${JSON.stringify(DEVIATIONS)}, 'since')`);
  assert.equal(row.match(/<li>long /g).length, 4);
  assert.equal(row.match(/problem-row/g).length, 1);
});

test('a single finding has its short title in the strip and its text below', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const one = JSON.stringify({ ...DEVIATIONS, parts: DEVIATIONS.parts.slice(0, 1) });
  assert.equal(p.run(`headline(${one})`), 'unbound settings: short forwarders');
  assert.match(p.run(`problemRow(${one}, '')`), /<p>long forwarders<\/p>/);
});

/* ================= the tiles of the Health page ================= */

const check = (id, level) => ({
  id, level, ran_at: 1, every_s: 300, summary: words(id + ' in one line'),
  problems: [], details: [], fixes: ['fix ' + id], stopped: [], waiting: false,
});

test('failing checks come first and open, healthy ones closed', async () => {
  const p = openPage();
  const [r] = await p.asked("document.dispatchEvent({ type: 'sd:health' }); loadHealth()");
  await r.reply({ ts: 2, enabled: true, running: false, manual_in: 0, checks: [
    check('services', 'ok'), check('dns', 'warn'), check('unbound', 'ok'), check('timers', 'bad')] });
  const tiles = [...p.$('hcList').innerHTML.matchAll(/data-check="(\w+)" class="lv-\w+" (open)?/g)];
  assert.deepEqual(tiles.map((m) => [m[1], m[2] || 'closed']),
    [['timers', 'open'], ['dns', 'open'], ['services', 'closed'], ['unbound', 'closed']]);
  p.run('HC_OPEN.timers = false; HC_OPEN.services = true; drawHealth()');
  assert.match(p.$('hcList').innerHTML, /data-check="timers" class="lv-bad"  data-row-id/);
  assert.match(p.$('hcList').innerHTML, /data-check="services" class="lv-ok" open data-row-id/);
});

/* ================= where the dashboard listens ================= */

const ACCESS = { listen: '127.0.0.1', port: 9443, scheme: 'http', proxy_trusted: false,
  trusted_proxy: '', allow_ips: [], addresses: [], trial: null };

test('after a restart at the same address nothing has to be opened or kept', () => {
  const p = openPage();
  p.run("LANG = 'en'; location.hostname = '127.0.0.1'");
  const now = (x) => p.run(`whereNow(${JSON.stringify({ ...ACCESS, ...x })}, ${JSON.stringify(ACCESS)})`);
  assert.match(now({ trusted_proxy: '192.0.2.20' }), /comes back by itself/);
  assert.match(now({ listen: '0.0.0.0' }), /comes back by itself/);
  const here = JSON.stringify({ ...ACCESS, listen: '192.0.2.10' });      // through a proxy
  assert.match(p.run(`whereNow(${here}, ${here})`), /comes back by itself/);
  assert.match(now({ port: 9444 }), /href="http:\/\/127\.0\.0\.1:9444\/#settings"/);
  assert.match(now({ listen: '192.0.2.10' }), /href="http:\/\/192\.0\.2\.10:9443\/#settings"/);
});

test('the form shows the list of allowed addresses as it is saved', () => {
  /* Saving sends what it shows, so what it left out would be removed. */
  const p = openPage();
  for (const ips of [['127.0.0.1'], ['127.0.0.1', '::1', '10.0.0.0/8']]) {
    p.run(`SET = ${JSON.stringify({ you: '', access: { ...ACCESS, addresses: [], allow_ips: ips } })}; drawAccess()`);
    assert.deepEqual(p.$('setAllow').value.split(', '), ips);
  }
});

test('no two scripts define the same global', () => {
  /* They share one scope: the later function would win without a word, and a
     second const or let of a name stops the whole script. Every script of the
     folder, so that a new one is looked at too. */
  const files = readdirSync(STATIC).filter((f) => f.endsWith('.js'));
  assert.ok(['app.js', 'common.js', 'logs.js', 'ping.js'].every((f) => files.includes(f)), files.join());
  const where = {};
  for (const f of files) {
    const src = readFileSync(new URL(f, STATIC), 'utf8');
    for (const [, name] of src.matchAll(/^(?:async )?(?:function\*?|class) *(\w+)/gm)) (where[name] ||= []).push(f);
    for (const [, rest] of src.matchAll(/^(?:const|let|var) +(.*)$/gm)) {
      /* `let A = null, B = null;` and `const { a, b } = x;` name two each. */
      const names = /^[{[]/.test(rest) ? rest.slice(1).split(/[}\]]/)[0].split(',').map((x) => x.split(':').pop().split('=')[0].trim())
        : [rest.match(/^[\w$]+/)[0], ...(/[({[`'"]/.test(rest) ? [] : [...rest.matchAll(/, *(\w+)/g)].map((m) => m[1]))];
      names.forEach((name) => (where[name] ||= []).push(f));
    }
  }
  assert.ok(where.applyRole && where.STR && where.REGISTRY, 'they are found');
  assert.deepEqual(Object.entries(where).filter(([, f]) => f.length > 1), []);
});

test('every script of the folder is one that a page loads', () => {
  const pages = new URL('../templates/', STATIC);
  const loaded = readdirSync(pages).flatMap((f) =>
    [...readFileSync(new URL(f, pages), 'utf8').matchAll(/<script src="[^"]*static\/([\w.]+\.js)/g)].map((m) => m[1]));
  const files = readdirSync(STATIC).filter((f) => f.endsWith('.js') && f !== 'sw.js');   // the service worker
  assert.deepEqual([...new Set(loaded)].sort(), files.sort());
});

/* ================= the other answers in the wrong order ================= */

test('the Logs show the last log asked for', async () => {
  const p = openPage();
  p.$('logWhich').value = 'sniproxy';
  const [slow] = await p.asked('loadLog()');
  p.$('logWhich').value = 'dnsdist';
  const [quick] = await p.asked('loadLog()');
  assert.match(quick.path, /^\/api\/logs\/dnsdist\?/);
  await quick.reply('dnsdist journal');
  await slow.reply('sniproxy journal');
  assert.equal(p.$('logOut').textContent, 'dnsdist journal');
});

for (const status of [200, 500]) {
  test(`the registry shows the last filter (${status})`, async () => {
    const p = openPage();
    const seen = (...names) => ({ history_enabled: true, domains: names.map((name) => (
      { name, first_seen: 1, last_seen: 1, times_seen: 1 })) });
    p.$('regFilter').value = 'ab';
    const [slow] = await p.asked('loadRegistry()');
    p.$('regFilter').value = 'abc';
    const [quick] = await p.asked('loadRegistry()');
    await quick.reply(seen('abc.example'));
    await slow.reply(status === 200 ? seen('ab.example', 'xab.example') : { detail: 'busy' }, status);
    assert.equal(p.run("REGISTRY.domains.map((d) => d.name).join()"), 'abc.example');
    assert.doesNotMatch(p.$('regBody').innerHTML, /xab|busy/);
  });
}

test('the audit log shows the last filter', async () => {
  const p = openPage();
  const log = (action) => ({ history_enabled: true, entries: [
    { ts: 1, actor: 'admin', actor_ip: '', action, target: '', outcome: 'ok', detail: '' }] });
  p.$('auAction').value = 'login';
  const [slow] = await p.asked('loadAudit()');
  p.$('auAction').value = 'restore';
  const [quick] = await p.asked('loadAudit()');
  await quick.reply(log('restore'));
  await slow.reply(log('login'));
  assert.equal(p.run('AUDIT.entries[0].action'), 'restore');
});

test('Lookup shows the last name asked for', async () => {
  const p = openPage();
  const answer = (name) => ({ name, verdict: words(name), is_proxied: false, warnings: [], dig: {},
    covering_candidates: [], resolver: '127.0.0.1', matched_suffix: null });
  p.$('lkName').value = 'a.example';
  const [slow] = await p.asked('doLookup()');
  p.$('lkName').value = 'b.example';
  const [quick] = await p.asked('doLookup()');
  await quick.reply(answer('b.example'));
  await slow.reply({ detail: 'timed out' }, 504);
  assert.equal(p.run('LAST_LOOKUP.name'), 'b.example');
  assert.match(p.$('lkOut').innerHTML, /b\.example/);
  assert.doesNotMatch(p.$('lkOut').innerHTML, /timed out/);
});

/* ================= logs and backups, refused ================= */

test('the Logs without a session go to the login page', async () => {
  const p = openPage();
  const [r] = await p.asked('loadLog()');
  await r.reply({ detail: 'not authenticated' }, 401);
  assert.deepEqual(p.visited, ['/login']);
  assert.doesNotMatch(p.$('logOut').textContent, /detail/);
});

test('a log that cannot be read says why, in words', async () => {
  const p = openPage();
  const [r] = await p.asked('loadLog()');
  await r.reply({ detail: 'unknown log' }, 404);
  assert.match(p.$('logErr').innerHTML, /class="alert error">unknown log</);
  assert.equal(p.$('logOut').textContent, '—');
  const [again] = await p.asked('loadLog()');
  await again.reply('a line');
  assert.equal(p.$('logErr').innerHTML, '');
});

test('a backup diff without a session goes to the login page', async () => {
  const p = openPage();
  const [r] = await p.asked("showBackup('domains.txt.1.bak')");
  await r.reply({ detail: 'not authenticated' }, 401);
  assert.deepEqual(p.visited, ['/login']);
});

test('a backup that cannot be compared offers no restore', async () => {
  const p = openPage();
  const [r] = await p.asked("showBackup('domains.txt.1.bak')");
  await r.reply({ detail: 'no such backup' }, 404);
  assert.match(p.$('bkRestore').innerHTML, /class="alert error">no such backup</);
  assert.doesNotMatch(p.$('bkRestore').innerHTML, /bkGo|bkConfirm/);
  assert.equal(p.$('bkDiff').innerHTML, '');
});

test('a backup that can be compared offers its restore', async () => {
  const p = openPage();
  const [r] = await p.asked("showBackup('domains.txt.1.bak')");
  await r.reply('+a.example');
  assert.match(p.$('bkDiff').innerHTML, /<span class="add">\+a\.example<\/span>/);
  /* A preview first, as for every other change. */
  assert.match(p.$('bkRestore').innerHTML, /id="bkPlan"/);
  assert.doesNotMatch(p.$('bkRestore').innerHTML, /bkGo/);
});

/* ================= the debug client ================= */

test('the proxied rows of the watched client are kept, as many as it loads', async () => {
  const p = openPage();
  const WATCHED = '198.51.100.7', TYPED = '198.51.100.9';
  const [watch] = await p.asked(`dbgLoad('${WATCHED}')`);
  const [about] = await p.asked(() => watch.reply({}));
  await about.reply({ proxy_rows: [], permitted_hint: words(''),
    grepq: { client_ip: WATCHED, ts: 1, rows: 0, unproxied: [], proxied: [] } });
  p.$('dbgClient').value = TYPED;            // typed, and not asked for yet
  for (let i = 1; i <= 1000; i++) {
    p.run(`onFeed(${JSON.stringify([{ ...row(i), client_ip: WATCHED }, { ...row(i), client_ip: TYPED }])})`);
  }
  assert.equal(p.$('dbgProxied').rows.length, 300);
  assert.equal(p.run('LAST_CLIENT_ROWS.length'), 300);
  assert.equal(p.run('LAST_CLIENT_ROWS.filter((r) => r.client_ip !== WATCHED).length'), 0);
  p.run("LANG = 'fa'; applyLang()");
  assert.equal(p.$('dbgProxied').rows.length, 300);
  const shown = p.$('dbgProxied').innerHTML;
  assert.ok(shown.indexOf('n1000.example') >= 0 && shown.indexOf('n1000.example') < shown.indexOf('n999.example'));
  assert.doesNotMatch(p.$('dbgProxied').innerHTML, /n700\.example/);
});

/* ================= the Health page ================= */

test('a check that this page does not know yet is shown by its name', async () => {
  const p = openPage();
  const [r] = await p.asked('loadHealth()');
  await r.reply({ ts: 2, enabled: true, running: false, manual_in: 0, checks: [
    check('dns', 'ok'), check('<i>new</i>', 'bad')] });
  assert.match(p.$('hcList').innerHTML, /<span class="name">&lt;i&gt;new&lt;\/i&gt;<\/span>/);
  assert.match(p.$('hcList').innerHTML, /data-check="dns"/);
});

test("how long ago a check ran is the server's time", async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const server = p.run('Date.now() / 1000') + 5 * 3600;       // this clock is wrong
  const [r] = await p.asked('loadHealth()');
  await r.reply({ ts: server, enabled: true, running: false, manual_in: 0, checks: [
    { ...check('dns', 'ok'), ran_at: server - 120 }] });
  // The time it ran, as in every list; how long ago is the server's.
  assert.match(p.$('hcList').innerHTML, /<span class="meta" title="\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} · 2 min ago" data-time="[^"]*">\u2066(\d{4}-\d{2}-\d{2} )?\d{2}:\d{2}:\d{2}\u2069<\/span>/);
});

test("a chart ends at the server's time", () => {
  const p = openPage();
  const server = p.run('Date.now() / 1000') + 2 * 3600;       // this clock is behind
  const data = { hours: 1, bucket_seconds: 300, ts: server,
    series: [{ bucket: server - 60, from_origin: 1, to_origin: 1, conns: 1, problems: 0 }] };
  assert.equal(p.run(`chartBars(${JSON.stringify(data)}, 100).reduce((n, b) => n + b.conns, 0)`), 1);
});

/* ================= words ================= */

test('the change history has the date of another day', () => {
  const p = openPage();
  const at = SERVER_AT;
  p.run(`CHANGES = [{ ts: ${at}, action: 'add', target: 'a.example', ok: true }]; renderChanges()`);
  assert.match(p.$('changeBody').innerHTML, /2026-01-02 03:04:05/);
});

test('a path in a sentence keeps its slashes where they are', () => {
  const p = openPage();
  p.run("LANG = 'fa'");
  p.run(`renderStatus({ domains: { duplicates: 1, invalid: 2, path: '/etc/smartdns/domains.txt' } })`);
  assert.match(p.$('allowBadge').title, /\u2066\/etc\/smartdns\/domains\.txt\u2069/);
  p.run(`BACKUPS = { dir: '/var/backups/smartdns', backups: [] }; renderBackups()`);
  assert.match(p.$('bkMeta').textContent, /\u2066\/var\/backups\/smartdns\u2069/);
});

test('every typed confirmation has a label of its own', () => {
  const p = openPage();
  p.run(`renderPlan({ ok: true, blockers: [], warnings: [], notes: [], target: 'a.example', diff: '',
    backup_dir: '/b', update_script: '/u', restart_units: [], token: 't' })`);
  assert.match(p.$('planBox').innerHTML, /<label for="applyConfirm" class="lbl">/);
  p.run(`UPD = { current: '1.5.1', latest: '1.5.2', newer: true, changes: [] }; drawUpdate()`);
  assert.match(p.$('updOut').innerHTML, /<label for="updConfirm" class="lbl">/);
});

const SETTINGS = { you: '127.0.0.1', access: { ...ACCESS, addresses: ['192.0.2.10'], trial: null },
  identity: { now: {}, auto: {}, copied: [], is_auto: true },
  peer: { enabled: false, host: '', name: 'peer', test: null, ssh_user: 'root', ssh_port: 22,
    has_key: false, min_version: '1' }, health: { enabled: true, role: 'dns' } };

test('a change on trial is said aloud when it appears, and only then', () => {
  const p = openPage();
  const trial = (id) => JSON.stringify({ ...SETTINGS, access: { ...SETTINGS.access,
    trial: { id, by: 'admin', seconds_left: 120, window: 120 } } });
  p.run(`SET = ${trial('x1')}; drawSettings()`);
  assert.match(p.$('trialBanner').innerHTML, /<strong role="alert">/);
  p.run('drawSettings()');
  assert.doesNotMatch(p.$('trialBanner').innerHTML, /role="alert"/);
  p.run(`SET = ${JSON.stringify(SETTINGS)}; drawSettings(); SET = ${trial('x2')}; drawSettings()`);
  assert.match(p.$('trialBanner').innerHTML, /<strong role="alert">/);
});

test('an address to listen on is "only this address"', () => {
  const p = openPage();
  for (const [lang, said] of [['en', 'only this address'], ['fa', 'فقط همین آدرس']]) {
    p.run(`LANG = '${lang}'; SET = ${JSON.stringify(SETTINGS)}; drawAccess()`);
    assert.ok(p.$('setListen').innerHTML.includes(
      `<option value="192.0.2.10">${said} (\u2066192.0.2.10\u2069)</option>`), p.$('setListen').innerHTML);
  }
});

/* ================= v1.5.2 ================= */

test('a page whose server runs another version says so', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  p.streams.at(-1).fire('hello', { started: 7, seq: 0, version: '0' });
  assert.equal(p.$('newBanner').innerHTML, '');
  p.streams.at(-1).fire('hello', { started: 8, seq: 0, version: '1.5.2' });
  assert.match(p.$('newBanner').innerHTML, /A new version was installed — reload the page/);
  assert.equal(p.$('newBanner').className, 'banner note');
});

const onTrial = JSON.stringify({ ...SETTINGS, access: { ...SETTINGS.access,
  trial: { id: 't1', by: 'admin', seconds_left: 120, window: 120 } } });
const ended = (outcome, by) => ({ ...SETTINGS, firewall: null,
  last_trial: { id: 't1', outcome, by, ts: 1 } });

test('a tab hears that another one kept the change', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const [first] = await p.asked('loadSettings()');
  await first.reply(JSON.parse(onTrial));
  const [again] = await p.asked(() => p.streams.at(-1).fire('trial', { id: 't1', outcome: 'kept' }));
  assert.equal(again.path, '/api/settings');
  await again.reply(ended('kept', 'other'));
  assert.match(p.$('setAccessOut').innerHTML, /other kept the new settings/);
  assert.doesNotMatch(p.$('setAccessOut').innerHTML, /old settings are back/);
});

test('when the time is up the page says what the server did', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const [first] = await p.asked('loadSettings()');
  await first.reply(JSON.parse(onTrial));
  p.later(125000);
  const [again] = await p.asked('tickTrial()');
  await again.reply(ended('kept', 'other'));
  assert.match(p.$('setAccessOut').innerHTML, /other kept the new settings/);
  const q = openPage();
  q.run("LANG = 'en'");
  const [one] = await q.asked('loadSettings()');
  await one.reply(JSON.parse(onTrial));
  q.later(125000);
  const [two] = await q.asked('tickTrial()');
  await two.reply(ended('reverted', 'dashboard'));
  assert.match(q.$('setAccessOut').innerHTML, /old settings are back/);
});

test('Settings shows the firewall rules and where it opens', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const fw = { state: 'active', rules: [{ source: '192.0.2.5', port: 9443, proto: 'tcp' }],
    warnings: [], failed: [], urls: [
      { kind: 'local', url: 'http://192.0.2.10:9443', note: { en: 'From the local network.', fa: '' } },
      { kind: 'public', url: 'http://203.0.113.10:9443', note: { en: 'needs a port forward (DNAT)', fa: '' } }] };
  p.run(`SET = ${JSON.stringify({ ...SETTINGS, firewall: fw })}; drawSettings()`);
  const html = p.$('setFirewall').innerHTML;
  assert.match(html, /ufw is on/);
  assert.match(html, /port .*9443.* from .*192\.0\.2\.5/);
  assert.match(html, /href="http:\/\/203\.0\.113\.10:9443".*\n?.*DNAT/);
  p.run(`SET = ${JSON.stringify({ ...SETTINGS, firewall: { ...fw, state: 'inactive', rules: [] } })}; drawSettings()`);
  assert.match(p.$('setFirewall').innerHTML, /ufw is off/);
});

test('duplicate lines are no banner on every page, only a number on the Domain list', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  p.run(`renderStatus({ domains: { duplicates: 40, invalid: 0, path: '/etc/smartdns/domains.txt' } })`);
  assert.equal(p.$('staleBanner').className, 'banner hidden');
  assert.equal(p.$('staleBanner').textContent, '');
  assert.equal(p.$('allowBadge').textContent, '40');
  assert.match(p.$('allowBadge').title, /^40 duplicate and 0 invalid/);
  p.run(`renderStatus({ domains: { duplicates: 0, invalid: 0, path: '/etc/smartdns/domains.txt' } })`);
  assert.equal(p.$('allowBadge').textContent, '');
  assert.equal(p.$('allowBadge').title, '');
});

test('every list shows a time the same way: today the time, before that the date too', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const now = p.run('Date.now() / 1000'), today = now - 60, before = now - 3 * 86400;
  const clock = /^\u2066\d{2}:\d{2}:\d{2}\u2069$/, dated = /^\u2066\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\u2069$/;
  const cells = (html) => [...html.matchAll(/<td title="[^"]*" data-time="[^"]*">([^<]*)<\/td>/g)].map((m) => m[1]);
  const two = (id) => {
    const [a, b] = cells(p.$(id).innerHTML);
    assert.match(a, clock, id); assert.match(b, dated, id);
  };
  p.run(`EVENTS = { enabled: true, open: [], recent: [
    { severity: 'info', started_at: ${today}, resolved_at: ${today}, fingerprint: 'x', subject: 'a', detail_en: '' },
    { severity: 'info', started_at: ${before}, resolved_at: ${before}, fingerprint: 'y', subject: 'b', detail_en: '' }] };
    renderEvents()`);
  two('evHistory');
  p.run(`AUDIT = { history_enabled: true, entries: [
    { ts: ${today}, actor: 'admin', action: 'add', outcome: 'ok', target: 'a.example' },
    { ts: ${before}, actor: 'admin', action: 'add', outcome: 'ok', target: 'b.example' }] }; renderAudit()`);
  two('auBody');
  p.run(`BACKUPS = { dir: '/var/backups/smartdns', backups: [
    { name: 'a', at: ${today}, at_from: 'file', mtime: ${today}, size: 1 },
    { name: 'b', at: ${before}, at_from: 'name', mtime: ${before}, size: 1 }] }; renderBackups()`);
  two('bkBody');
  p.run(`renderUnproxied({ unproxied: [
    { first_seen: ${today}, name: 'a.example', count: 1, qtypes: ['A'] },
    { first_seen: ${before}, name: 'b.example', count: 1, qtypes: ['A'] }] })`);
  two('dbgUnproxied');
  p.run(`REGISTRY = { history_enabled: true, domains: [
    { name: 'a.example', first_seen: ${before}, last_seen: ${today}, times_seen: 2 }] }; renderRegistry()`);
  const [first, last] = cells(p.$('regBody').innerHTML);
  assert.match(first, dated); assert.match(last, clock);
  // In full, and how long ago, on hover.
  assert.match(p.$('auBody').innerHTML, /<td title="2026-12-18 15:29:00 · 60 s ago"/);
});

test('no Health tile is left alone on the last row, at any width', () => {
  /* Laid out in a browser at 1366, 1200, 900 and 375 pixels: these are the
     rules that do it. Twelve tracks; a short last row shares the row. */
  const css = readFileSync(new URL('style.css', STATIC), 'utf8').replace(/\s+/g, ' ');
  assert.match(css, /\.checks \{ display: grid; grid-template-columns: repeat\(12, minmax\(0, 1fr\)\)/);
  const rule = (sel, span) => assert.ok(css.includes(`${sel} { grid-column: span ${span}; }`), `${sel} spans ${span}`);
  const wide = (n) => `.checks:not(:has(> [open])) > :nth-child(${n}n+1)`;
  rule('.checks > *', 3);                                           // four in a row
  rule(`${wide(4)}:last-child`, 12);
  rule(`${wide(4)}:nth-last-child(2) ~ *`, 6);
  rule(`${wide(4)}:nth-last-child(3) ~ *`, 4);
  rule(`${wide(3)}:last-child`, 12);                                // three in a row
  rule(`${wide(3)}:nth-last-child(2) ~ *`, 6);
  rule(`${wide(2)}:last-child`, 12);                                // two in a row
  assert.ok(!/\.checks \{ grid-template-columns: repeat\([234],/.test(css), 'no breakpoint goes back to plain columns');
});

/* ================= the other server: SSH or the signed API ================= */
const PEER = { ...SETTINGS.peer, enabled: true, host: '192.0.2.20', name: 'OTHER-01',
  min_version: '1.3.3', api_min_version: '1.6.0', offer: null, pairing: null };

test('Settings says which way the other server is reached, and how to stop using SSH', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  p.run(`SET = ${JSON.stringify({ ...SETTINGS, peer: { ...PEER, method: 'ssh' } })}; drawSettings()`);
  assert.match(p.$('setPeerHow').innerHTML, /Connects as .*root/);
  assert.match(p.$('setPeerHow').innerHTML, /Pair the two to stop using SSH/);
  assert.equal(p.$('setPeerHost').disabled, false);
  const pairing = { port: 9443, scheme: 'http', hostname: 'dns-a', public_ip: '203.0.113.5',
    since: '1797000000', added_allow: '192.0.2.20' };
  p.run(`SET = ${JSON.stringify({ ...SETTINGS, peer: { ...PEER, method: 'api', pairing } })}; drawSettings()`);
  const how = p.$('setPeerHow').innerHTML;
  assert.match(how, /signed API \(http, port 9443\), not SSH/);
  assert.match(how, /OTHER-01.*dns-a.*203\.0\.113\.5/);
  assert.doesNotMatch(how, /Connects as|stop using SSH/);
  assert.match(how, /id="setUnpair"/);
  assert.match(p.$('setPeerResult').innerHTML, /version 1\.6\.0 or newer/);
  /* The address belongs to the pairing. */
  assert.equal(p.$('setPeerHost').disabled, true);
});

test('a pairing secret is shown once, and only its expiry after that', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  p.run(`SET = ${JSON.stringify({ ...SETTINGS, peer: { ...PEER, method: 'ssh' } })}; drawSettings()`);
  const secret = 'ab'.repeat(32), until = p.run('Date.now() / 1000') + 900;
  const [req] = await p.asked(() => p.$('setPairOffer').dispatchEvent({ type: 'click' }));
  assert.equal(req.path, '/api/settings/peer/offer');
  await req.reply({ secret, until, addresses: ['192.0.2.10'], port: 9443, scheme: 'http' });
  const shown = p.$('setPairOffered').innerHTML;
  assert.match(shown, new RegExp(secret));
  assert.match(shown, /192\.0\.2\.10/);
  assert.match(shown, /9443/);
  /* Read again, the server has the expiry and no secret. */
  p.run(`SET = ${JSON.stringify({ ...SETTINGS, peer: { ...PEER, method: 'ssh', offer: { until: until + 1 } } })}; drawSettings()`);
  assert.doesNotMatch(p.$('setPairOffered').innerHTML, new RegExp(secret));
  assert.match(p.$('setPairOffered').innerHTML, /pairing secret is open until/);
});

test('pairing sends the address, port and secret, and forgets the secret', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  p.run(`SET = ${JSON.stringify({ ...SETTINGS, peer: { ...PEER, method: 'ssh' } })}; drawSettings()`);
  p.$('setPairHost').value = ' 192.0.2.20 ';
  p.$('setPairPort').value = '9443';
  p.$('setPairSecret').value = 'cd'.repeat(32);
  const [req] = await p.asked(() => p.$('setPairGo').dispatchEvent({ type: 'click' }));
  assert.equal(req.path, '/api/settings/peer/pair');
  assert.equal(req.method, 'POST');
  await req.reply({ ...PEER, method: 'api', name: 'OTHER-01',
    pairing: { port: 9443, scheme: 'http', hostname: 'h', public_ip: '', since: '1', added_allow: '' } });
  assert.equal(p.$('setPairSecret').value, '');
  assert.match(p.$('setPairOut').innerHTML, /Paired with .*OTHER-01/);
  assert.match(p.$('setPeerHow').innerHTML, /signed API/);
});

/* ================= making the two lists identical (1.7.0) ================= */

const SYNC = {
  token: 'tok', target: 'OTHER-01', direction: 'push', blockers: [], warnings: [],
  start: ['new.example.com'], stop: ['old.example.com'], other: 2, shrink: false,
  shrink_word: 'shrink',
  counts: { target_lines: 10, target_names: 6, source_lines: 11, source_names: 6 },
  lines: [
    { sign: '@', text: '@ -1,3 +1,3 @@', kind: '' },
    { sign: '+', text: 'new.example.com', kind: 'start' },
    { sign: '-', text: 'old.example.com', kind: 'stop' },
    { sign: '+', text: '# a comment', kind: 'text' },
    { sign: ' ', text: 'same.example.com', kind: '' },
  ],
};

test('the sync preview tells names that change apart from comments', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const [req] = await p.asked(() => p.$('syncOpen').dispatchEvent({ type: 'click' }));
  assert.equal(req.path, '/api/peer/sync/preview');
  await req.reply(SYNC);
  const out = p.$('syncOut').innerHTML;
  assert.match(out, /<span class="add name">\+new\.example\.com<\/span>/);
  assert.match(out, /<span class="del name">-old\.example\.com<\/span>/);
  assert.match(out, /<span class="txt">\+# a comment<\/span>/);
  assert.match(out, /class="pill ok">1 start being proxied on .*OTHER-01/);
  assert.match(out, /class="pill bad">1 stop being proxied on .*OTHER-01/);
  assert.match(out, /class="pill">2 lines change only comments/);
  assert.doesNotMatch(out, /id="syncShrink"/);
});

test('the sync button is off until the other server\'s name is typed, and for a big cut a second word', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  p.run(`renderSync(${JSON.stringify(SYNC)})`);
  assert.equal(p.$('syncGo').disabled, true);
  p.$('syncConfirm').value = 'OTHER-0';
  p.$('syncConfirm').dispatchEvent({ type: 'input' });
  assert.equal(p.$('syncGo').disabled, true);
  p.$('syncConfirm').value = ' OTHER-01 ';
  p.$('syncConfirm').dispatchEvent({ type: 'input' });
  assert.equal(p.$('syncGo').disabled, false);

  const q = openPage();
  q.run("LANG = 'en'");
  q.run(`renderSync(${JSON.stringify({ ...SYNC, shrink: true,
    warnings: [{ en: 'much smaller', fa: 'خیلی کوچک‌تر' }] })})`);
  assert.match(q.$('syncOut').innerHTML, /id="syncShrink"/);
  assert.match(q.$('syncOut').innerHTML, /class="alert warn">much smaller/);
  q.$('syncConfirm').value = 'OTHER-01';
  q.$('syncConfirm').dispatchEvent({ type: 'input' });
  assert.equal(q.$('syncGo').disabled, true);
  q.$('syncShrink').value = 'shrink';
  q.$('syncShrink').dispatchEvent({ type: 'input' });
  assert.equal(q.$('syncGo').disabled, false);
  const [req] = await q.asked(() => q.$('syncGo').dispatchEvent({ type: 'click' }));
  assert.equal(req.path, '/api/peer/sync/apply');
  assert.equal(req.method, 'POST');
});

test('a sync that would empty the file shows why, and no button', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  p.run(`renderSync(${JSON.stringify({ ...SYNC,
    blockers: [{ en: 'A list is never emptied', fa: 'خالی' }] })})`);
  assert.match(p.$('syncOut').innerHTML, /class="alert warn">A list is never emptied/);
  assert.doesNotMatch(p.$('syncOut').innerHTML, /syncGo/);
});

test('"apply to both" refused for differing files is yellow and offers the sync', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  p.$('applyConfirm').value = 'x.example.com';
  const [req] = await p.asked("applyPlan({ token: 't' }, true)");
  assert.equal(req.path, '/api/domains/apply-both');
  await req.reply({ ok: false, refused: true, can_sync: true,
    error: { en: 'Nothing was changed on either server, because the files differ', fa: 'x' } });
  const out = p.$('applyOut').innerHTML;
  assert.match(out, /^<div class="alert warn">Nothing was changed on either server/);
  assert.doesNotMatch(out, /alert error/);
  assert.match(out, /id="openSync"/);
});

/* ================= Compare servers: paired or not ================= */

/** The classes an element is given, for the elements a test looks at. */
const classesOf = (el) => {
  const s = new Set();
  el.classList = {
    add: (c) => s.add(c), remove: (c) => s.delete(c), contains: (c) => s.has(c),
    toggle: (c, on) => ((on ?? !s.has(c)) ? s.add(c) : s.delete(c)),
  };
  return s;
};
const PROBE = { enabled: true, reachable: true, name: 'BRAVO', host: '192.0.2.2',
  message: { en: 'ok', fa: 'ok' }, paste_hint: { en: 'paste', fa: 'paste' } };
const SAME = { in_sync: true, message: { en: 'The two lists are identical', fa: 'x' },
  my_name: 'ALPHA', my_count: 2, their_name: 'BRAVO', their_count: 2,
  same_file: true, only_mine: [], only_theirs: [] };

test('paired servers are compared through the API by themselves, without SSH or paste', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const manual = classesOf(p.$('peerManual')), card = classesOf(p.$('peerApiCard'));
  const [probe] = await p.asked('peerProbe()');
  assert.equal(probe.path, '/api/peer/probe');
  const next = await p.asked(() => probe.reply({ ...PROBE, method: 'api' }));
  assert.deepEqual(next.map((r) => r.path), ['/api/peer/diff']);
  assert.ok(manual.has('hidden'), 'the SSH and paste cards are hidden');
  assert.ok(!card.has('hidden'));
  assert.match(p.$('peerApiMeta').textContent, /signed API, no SSH needed/);
  await next[0].reply(SAME);
  assert.match(p.$('peerOut').innerHTML, /class="alert ok"><strong>The two lists are identical/);
  /* The same names is not the same file, whoever says it: with only a
     comment or a group moved there is something to look at. */
  for (const file of [{ same_file: false }, { same_file: undefined, my_sha256: 'a', their_sha256: 'b' }, { same_file: undefined }]) {
    p.run(`renderPeer(${JSON.stringify({ ...SAME, ...file })})`);
    assert.match(p.$('peerOut').innerHTML, /class="alert info"><strong>The names are the same, but the two files differ/);
    assert.doesNotMatch(p.$('peerOut').innerHTML, /identical/);
  }
  // And again on request, the same way.
  const again = await p.asked('peerCompare()');
  assert.deepEqual(again.map((r) => r.path), ['/api/peer/diff']);
});

test('a paired server that does not answer says so, and offers no SSH instead', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const manual = classesOf(p.$('peerManual'));
  const [probe] = await p.asked('peerProbe()');
  const next = await p.asked(() => probe.reply({ ...PROBE, method: 'api', reachable: false,
    message: { en: 'timed out', fa: 'x' } }));
  assert.deepEqual(next, []);
  assert.ok(manual.has('hidden'));
  assert.equal(p.$('peerApiGo').disabled, true);
  assert.match(p.$('peerApiMeta').textContent, /does not answer: timed out/);
});

test('a server that is not paired keeps SSH and paste, and compares only when asked', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const manual = classesOf(p.$('peerManual')), card = classesOf(p.$('peerApiCard'));
  const [probe] = await p.asked('peerProbe()');
  const next = await p.asked(() => probe.reply({ ...PROBE, method: 'ssh' }));
  assert.deepEqual(next, []);
  assert.ok(!manual.has('hidden'));
  assert.ok(card.has('hidden'));
  assert.equal(p.$('peerFetch').disabled, false);
});

/* ================= 1.9.0 ================= */

test('an old link to the logs opens what it opened before', () => {
  const p = openPage();
  const to = (hash, hasLogs) => p.run(`routeOf(${JSON.stringify(hash)}, ${hasLogs})`);
  assert.equal(to('activity', true), 'logs');
  assert.equal(to('activity/ip/192.0.2.10?r=7d', true), 'logs/ip/192.0.2.10?r=7d');
  assert.equal(to('logs', true), 'logs');
  assert.equal(to('logs', false), 'service-logs');      // the read-only account
  assert.equal(to('service-logs', true), 'service-logs');
  assert.equal(to('settings', true), 'settings');
  /* And the address of the page says the new name, without a step back. */
  p.run("groupOf = () => null; location.hash = '#activity/ip/192.0.2.10?r=7d'; showTab(location.hash.slice(1))");
  assert.equal(p.run('TAB'), 'logs');
  assert.equal(p.run('location.hash'), '#logs/ip/192.0.2.10?r=7d');
});

test('a size always has its unit, also in Persian text', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  assert.deepEqual([...p.run('[0, 1023, 122880, 1468006, 5368709120].map(bytes)')],
    ['0 B', '1023 B', '120 KB', '1.4 MB', '5 GB']);
  p.run("LANG = 'fa'");
  assert.equal(p.run('bytes(122880)'), '\u2066۱۲۰ KB\u2069');
});

/* ================= 1.9.8: rates in megabits, amounts in bytes ================= */

test('a rate is bytes a second x 8 / 1,000,000, in both languages', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const of = (mbit) => p.run(`rate(${mbit * 1e6 / 8})`);
  assert.equal(p.run('rate(125000)'), '1 Mb/s');                 // 125,000 x 8 = a million bits
  assert.deepEqual([0, 0.12, 0.994, 1.25, 48.5, 99.94, 940, 1250].map(of),
    ['0 Mb/s', '0.12 Mb/s', '0.99 Mb/s', '1.3 Mb/s', '48.5 Mb/s', '99.9 Mb/s', '940 Mb/s', '1,250 Mb/s']);
  /* A little is not nothing, and what is not known is no zero. */
  assert.deepEqual([0.001, 0.0049, 0.005].map(of), ['<0.01 Mb/s', '<0.01 Mb/s', '0.01 Mb/s']);
  assert.deepEqual([...p.run('[null, undefined, NaN].map(rate)')], ['—', '—', '—']);
  p.run("LANG = 'fa'");
  assert.deepEqual([0.12, 48.5, 0.001].map(of),
    ['۰٫۱۲ مگابیت بر ثانیه', '۴۸٫۵ مگابیت بر ثانیه', 'کمتر از ۰٫۰۱ مگابیت بر ثانیه']);
  /* An amount stays what it was. */
  assert.equal(p.run('bytes(125000)'), '\u2066۱۲۲ KB\u2069');
});

test('the axis of a rate has round megabits, not converted round bytes', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const marks = (mbit) => [...p.run(`niceRates(${mbit * 1e6 / 8}).map(mbits)`)];
  assert.deepEqual(marks(48.5), ['0', '20', '40', '60']);
  assert.deepEqual(marks(0.1), ['0', '0.05', '0.1']);
  assert.deepEqual(marks(310), ['0', '200', '400']);
});

const NET_ROW = (ts, rx, tx) => ({ ts, net_rx: rx * 1e6 / 8, net_tx: tx * 1e6 / 8 });
const netAnswer = (more) => ({ enabled: true, ts: 1790000000, hours: 6, step: 300, down: [], limits: {},
  series: [NET_ROW(1789999100, 10, 20), NET_ROW(1789999400, 30, 0.2)], now: NET_ROW(1789999960, 48.5, 0.12),
  peaks: { net_rx: { value: 95e6 / 8, ts: 1789990000 }, net_tx: { value: 210e6 / 8, ts: 1789990000 } }, ...more });
const cells = (html) => [...html.matchAll(/<b><bdi>([^<]*)</g)].map((m) => m[1]);
async function netPage(lang, answer, opts) {
  const p = openPage(opts);
  p.run(`LANG = '${lang}'; TAB = 'overview'`);
  const [r] = await p.asked('loadNet()');
  await r.reply(answer);
  return p;
}

test('the network card has what goes in and out now, on average and at its peak', async () => {
  let p = await netPage('en', netAnswer());
  let html = p.$('ovNet').innerHTML;
  assert.deepEqual(cells(html), ['48.5', '20', '95', '0.12', '10.1', '210']);
  assert.match(html, /<td>Mb\/s<\/td><th>Now<\/th><th>Average<\/th><th>7-day peak</);
  assert.match(html, /title="48\.5 Mb\/s"/);
  assert.match(html, /received[^]*sent/);
  p = await netPage('fa', netAnswer());
  html = p.$('ovNet').innerHTML;
  assert.deepEqual(cells(html), ['۴۸٫۵', '۲۰', '۹۵', '۰٫۱۲', '۱۰٫۱', '۲۱۰']);
  assert.match(html, /<td>مگابیت بر ثانیه<\/td><th>الان<\/th><th>میانگین<\/th><th>اوج ۷ روز</);
  assert.doesNotMatch(html, /undefined|NaN|[KMG]B/);
});

test('a network sample that has got old is not "now"', async () => {
  const p = await netPage('en', netAnswer({ now: NET_ROW(1790000000 - 170, 5, 5) }), { dom: true });
  assert.equal(cells(p.$('ovNet').innerHTML)[0], '5');
  p.later(20000);
  p.run('drawNet()');
  const html = p.$('ovNet').innerHTML;
  assert.deepEqual([cells(html)[0], cells(html)[3]], ['—', '—']);
  assert.match(html, /last known/);
  assert.equal(cells(html)[1], '20');
});

test('the network card says why it is empty, and keeps what it had when an answer fails', async () => {
  const p = openPage({ dom: true });
  p.run("LANG = 'en'; TAB = 'overview'; drawNet()");
  assert.match(p.$('ovNet').innerHTML, /state-loading/);
  const [no] = await p.asked('loadNet()');
  await no.reply({ detail: 'the server is restarting' }, 503);
  assert.match(p.$('ovNet').innerHTML, /state-error[^]*restarting/);
  const [yes] = await p.asked('loadNet()');
  await yes.reply(netAnswer());
  const [again] = await p.asked('loadNet()');
  await again.reply({ detail: 'the server is restarting' }, 503);
  assert.equal(cells(p.$('ovNet').innerHTML)[1], '20');
  /* Of another range it would be a wrong chart. */
  const [other] = await p.asked('OV_HOURS = 24; loadNet()');
  assert.equal(other.path, '/api/resources?hours=24&fields=net_rx,net_tx');
  await other.reply({ detail: 'the server is restarting' }, 503);
  assert.match(p.$('ovNet').innerHTML, /state-error/);
  for (const [more, said] of [[{ series: [] }, /first samples/], [{ series: [], enabled: false }, /switched off/i],
    [{ series: [{ ts: 1, net_rx: null, net_tx: null }] }, /Not known/]]) {
    assert.match((await netPage('en', netAnswer(more))).$('ovNet').innerHTML, said);
  }
});

test('one time window for all charts of the Overview, and this browser remembers it', async () => {
  const hour = (h) => Object.assign(new Element(), { dataset: { h: String(h) }, on: false,
    classList: { toggle(c, v) { this.of.on = v; }, add() {}, remove() {}, contains: () => false } });
  const all = [1, 6, 24, 168].map(hour), said = [new Element(), new Element(), new Element()], kept = {};
  all.forEach((b) => { b.classList.of = b; });
  const p = openPage({ all: { '.hour': all, '.win-now': said }, kept });
  p.run("LANG = 'en'; showHours()");
  assert.deepEqual(all.map((b) => b.on), [false, true, false, false]);
  const asked = await p.asked(() => { all[2].listeners.click[0](); });
  assert.deepEqual(all.map((b) => b.on), [false, false, true, false]);
  assert.deepEqual(said.map((el) => el.textContent), ['24h', '24h', '24h']);
  assert.ok(asked.some((r) => r.path.startsWith('/api/resources?hours=24&')));
  assert.ok(asked.some((r) => r.path.startsWith('/api/traffic?hours=24')));
  assert.ok((await p.asked('loadPing()')).some((r) => r.path === '/api/ping?hours=24'));
  /* The next time the page is opened. What is no window is the usual one. */
  assert.equal(openPage({ kept }).run('OV_HOURS'), 24);
  for (const odd of ['336', 'x', 'toString', '']) assert.equal(openPage({ kept: { sd_hours: odd } }).run('OV_HOURS'), 6, odd);
});

test('the window stands once, beside the search box, and only over the Overview', () => {
  const html = readFileSync(new URL('../templates/index.html', STATIC), 'utf8');
  assert.deepEqual([...html.matchAll(/class="hour" data-h="(\d+)"/g)].map((m) => m[1]), ['1', '6', '24', '168']);
  const line = html.slice(html.indexOf('class="topline"'), html.indexOf('id="linkBanner"'));
  assert.ok(line.indexOf('_search.html') < line.indexOf('class="hour"'), line);
  assert.equal((html.match(/win-now/g) || []).length, 3);
  const css = readFileSync(new URL('style.css', STATIC), 'utf8');
  assert.match(css, /\.topline \.hours \{ display: none;/);
  assert.match(css, /body:has\(#tab-overview\.active\) \.topline \.hours \{ display: inline-flex; \}/);
});

test('Health shows the network in megabits, its axis too, and files in bytes', () => {
  const p = openPage();
  const row = { ...NET_ROW(1789999960, 48.5, 0.12), db_bytes: 5 * 1048576 };
  p.run(`RES = ${JSON.stringify(netAnswer({ hours: 3, step: 60, series: [row], now: row }))}`);
  for (const [lang, title, now, peak] of [['en', 'Network speed, Mb/s', '48.5', '95 Mb/s'],
    ['fa', 'سرعت شبکه، مگابیت بر ثانیه', '۴۸٫۵', '۹۵ مگابیت بر ثانیه']]) {
    p.run(`LANG = '${lang}'; drawResources()`);
    const html = p.$('resCharts').innerHTML, net = html.split('<h3>').find((x) => x.startsWith(title));
    assert.ok(net, title);
    assert.ok(net.includes(`<bdi>${now}</bdi>`) && net.includes(`<bdi>${peak}</bdi>`), net);
    assert.doesNotMatch(net, /[KMG]B/);
    assert.match(html, /5 MB|۵ MB/);
    p.run(`const c${lang} = resourceCharts().find((c) => c.lines[0].field === 'net_rx'); drawLines($('net${lang}'), RES, c${lang})`);
    const axis = [...p.$('net' + lang).innerHTML.matchAll(/text-anchor="end">([^<]*)</g)].map((m) => m[1]);
    assert.deepEqual(axis, lang === 'fa' ? ['۰', '۶۰'] : ['0', '60']);
  }
});

test('the card of the network has its unit over the axis, and every mark a number', () => {
  const p = openPage();
  p.run(`LANG = 'en'; NET = ${JSON.stringify(netAnswer())}`);
  p.run("drawLines($('big'), NET, { title: 'x', lines: NET_LINES(), show: rate, ticks: niceRates, tick: mbits, least: 1, height: 210, left: 40, unit: t('net.unit'), linked: true })");
  const html = p.$('big').innerHTML;
  assert.match(html, /<text x="0" y="10">Mb\/s</);
  assert.deepEqual([...html.matchAll(/text-anchor="end">([^<]*)</g)].map((m) => m[1]), ['0', '10', '20', '30']);
});

test('without a target the ping card stays in its place and says what to do', () => {
  const p = openPage();
  const none = "PING = { ts: 1790000000, hours: 6, step: 120, interval: 10, targets: [] }; drawPing()";
  p.run(`LANG = 'en'; ${none}`);
  assert.match(p.$('ovPing').innerHTML, /Nothing is pinged yet[^]*data-go="settings"/);
  const viewer = openPage({ body: { role: 'viewer' } });
  viewer.run(`LANG = 'fa'; ${none}`);
  assert.match(viewer.$('ovPing').innerHTML, /جایی پینگ نمی‌شود/);
  assert.doesNotMatch(viewer.$('ovPing').innerHTML, /<button/);
});

test('the ping card is as high with one target as with three', () => {
  const p = openPage(), css = readFileSync(new URL('style.css', STATIC), 'utf8');
  /* What the page keeps free is what is drawn, less the legend. */
  const room = +css.match(/--lanes: (\d+)px;\n  grid-template-columns/)[1] - 22;
  const high = (n) => n * (p.run(`pingPlotH(${n})`) + 47) + 13;
  for (const n of [1, 2, 3]) assert.ok(high(n) <= room && high(n) > room - 4, `${n}: ${high(n)}`);
  /* Not lower than in 1.14.1, where three had 53 pixels each. */
  assert.ok(p.run('pingPlotH(3)') > 53);
});

test('the lanes grow into the height that the cards beside them need, and not under them', () => {
  const at = (top, bottom) => () => ({ top, bottom });
  const p = openPage(), card = Object.assign(new Element(), { offsetTop: 60, getBoundingClientRect: at(60, 500) });
  p.document.querySelector = (sel) => (sel === '.p-ping' ? card : new Element());
  /* The card beside it is 8 pixels lower: it is still moving in. */
  const beside = (id, top, bottom) => Object.assign(p.$(id), { getBoundingClientRect: at(0, bottom + 8),
    closest: () => ({ offsetTop: top, getBoundingClientRect: at(top + 8, 0) }) });
  p.$('ovPing').getBoundingClientRect = at(100, 100);
  beside('ovComp', 60, 300);
  const room = (top, bottom) => { beside('ovHidden', top, bottom); return p.run('PING_ROOM = pingRoom()'); };
  assert.equal(room(60, 400), 366);                     // what it always has
  assert.equal(room(60, 620), 510);
  assert.equal(room(60, 635), 510, 'a line more moves nothing');
  assert.ok(p.run('pingPlotH(3)') > 100);
  assert.equal(room(60, 2000), 640);
  assert.equal(room(500, 1060), 366, 'under it, not beside it');
});

test('the row has the columns of the rows around it, and ping comes first on a phone', () => {
  const css = readFileSync(new URL('style.css', STATIC), 'utf8');
  const rows = [...css.match(/grid-template-areas:\s*("ping fail[^;]+);/)[1].matchAll(/"([^"]+)"/g)]
    .map((m) => [...new Set(m[1].split(' '))].join(' '));
  assert.deepEqual(rows, ['ping fail comp', 'games', 'chart net', 'feed clients']);
  assert.match(css, /"ping" "fail" "comp" "games" "chart" "net" "feed" "clients"/);
  /* Where three cards do not fit side by side, the ping has the whole width. */
  assert.match(css, /max-width: 1340px\) \{ \.board \{ grid-template-areas: "ping ping ping ping" "fail fail comp comp"/);
});

const pingTarget = (more) => ({ slot: 1, label: 'Tunnel exit', method: 'icmp', port: 443, enabled: true,
  ok_ms: 80, warn_ms: 150, loss_warn: 2, loss_bad: 10, now: 60, series: [],
  state: { level: 'ok', why: '', value: 60 },
  stats: { sent: 100, lost: 0, loss: 0, min: 50, avg: 60, max: 70, p95: 66, jitter: 1.5 }, ...more });

test('the colour of a ping is its zone, and the limit itself still belongs to the better one', () => {
  const p = openPage();
  const zone = (v) => p.run(`pingZone(${JSON.stringify(pingTarget())}, ${v})`);
  assert.deepEqual([80, 80.1, 150, 150.1, null].map(zone), ['ok', 'warn', 'warn', 'bad', 'loss']);
});

test('a lost packet is a red mark as long as its share, and a dead minute is all red', () => {
  const p = openPage();
  const x = pingTarget({ series: [{ ts: 0, sent: 6, lost: 0 }, { ts: 60, sent: 6, lost: 3 }, { ts: 120, sent: 6, lost: 6 }] });
  p.run('PING = { step: 60 }');
  const html = p.run(`pingLoss(${JSON.stringify(x)}, { start: 0, end: 180, plotW: 180, x: (t) => t }, 4, 58)`);
  assert.deepEqual([...html.matchAll(/ height="([\d.]+)"/g)].map((m) => +m[1]), [29, 58]);
});

test('a target without a label or an address is drawn', () => {
  const p = openPage();
  p.run(`LANG = 'en'; PING = { ts: 1790000000, hours: 6, step: 120, interval: 10, targets: [${JSON.stringify(pingTarget({ label: '' }))}] }; drawPing()`);
  const html = p.$('ovPing').innerHTML;
  assert.match(html, /Target 1/);
  assert.doesNotMatch(html, /undefined|null|NaN/);
});

test('the Ping form is sent whole, and its error stays beside it', async () => {
  const p = openPage();
  p.run("LANG = 'en'; SET = { ping: { interval: 10, sources: [], targets: [] } }; drawPingForm()");
  p.run("PING_FORM.rows[0].host = '198.51.100.40'; PING_DIRTY = true");
  const [r] = await p.asked(() => { p.$('pgSave').listeners.click[0](); });
  assert.equal(r.path, '/api/settings/ping');
  assert.equal(r.method, 'POST');
  await r.reply({ detail: { en: 'Target 1: no', fa: 'x' } }, 400);
  assert.match(p.$('pgOut').innerHTML, /Target 1: no/);
  assert.equal(p.run('PING_FORM.rows[0].host'), '198.51.100.40');
});

test('no redundant entry is chosen for the operator', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const html = p.run("redundantHtml([['a.example.com', 'example.com']])");
  assert.match(html, /a\.example\.com.*example\.com/s);
  assert.doesNotMatch(html, /checked/);
});

/* ================= 1.9.1: what a page asks when it opens ================= */

test('opening a page asks neither the other server nor the whole Settings', async () => {
  const p = openPage();
  const paths = p.opening.map((r) => r.path.split('?')[0]);
  assert.ok(paths.includes('/api/status'), paths);
  assert.ok(!paths.includes('/api/peer/probe'), paths);
  assert.ok(!paths.includes('/api/settings'), paths);
  /* The paste hint is the page's own text, in both languages. */
  for (const [lang, said] of [['en', /Run this on the other server/], ['fa', /این را روی سرور دیگر اجرا کن/]]) {
    p.run(`LANG = '${lang}'; applyLang()`);
    assert.match(p.$('peerPasteHint').textContent, said);
    assert.match(p.$('peerPasteHint').textContent, /cat \/etc\/smartdns\/domains\.txt/);
  }
  const status = p.opening.find((r) => r.path === '/api/status');
  assert.deepEqual(await p.asked(() => status.reply({ trial: null })), []);
});

test('a change on trial at the opening of a page loads the Settings for its banner', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const status = p.opening.find((r) => r.path === '/api/status');
  const [settings] = await p.asked(() => status.reply({
    trial: { id: 't1', by: 'admin', seconds_left: 120, window: 120 } }));
  assert.equal(settings.path, '/api/settings');
  await settings.reply(JSON.parse(onTrial));
  assert.equal(p.$('trialBanner').className, 'banner note');
  assert.match(p.$('trialBanner').innerHTML, /trialKeep/);
});

test('the Settings and the other server are asked when their tabs open', async () => {
  const p = openPage();
  const asked = async (code) => (await p.asked(code)).map((r) => r.path.split('?')[0]);
  /* Every script that listens to the opening of a tab hears it. */
  const opened = "document.listeners['sd:tab'].forEach((f) => { try { f({ detail: 'settings' }); } catch (e) {} })";
  assert.ok((await asked(opened)).includes('/api/settings'));
  assert.deepEqual(await asked('TAB_LOADERS.peer()'), ['/api/peer/probe']);
});

/* ================= 1.9.1: ping ================= */

const pingPage = (lang, ...targets) => {
  const p = openPage();
  p.run(`LANG = '${lang}'; PING = { ts: 1790000000, hours: 1, step: 60, interval: 30, targets: ${JSON.stringify(targets)} }; drawPing()`);
  return { p, html: p.$('ovPing').innerHTML };
};
const levelsOf = (html) => ({
  word: [...html.matchAll(/pg-word pg-s-(\w+)/g)].map((m) => m[1]),
  number: [...html.matchAll(/pg-now pg-c-(\w+)/g)].map((m) => m[1]),
});

test('the badge and the big number are the same verdict, in the same colour', () => {
  /* The owner's case: one 353 ms answer among 40 ms ones, and the newest. */
  const ok = pingTarget({ now: 353, now_age: 4, state: { level: 'ok', why: '', value: 40, loss: 0, loss_level: 'ok' } });
  let { html } = pingPage('en', ok);
  assert.deepEqual(levelsOf(html), { word: ['ok'], number: ['ok'] });
  assert.match(html, /Now · 3 min<\/span><b><bdi>40 ms</);
  assert.match(html, /title="[^"]*last three minutes[^"]*"><span>Now ·/, 'over what time, on hover');
  assert.match(html, /title="[^"]*Newest answer: 353 ms, 4 s ago/);
  const slow = pingTarget({ state: { level: 'warn', why: 'slow', value: 120, loss: 0, loss_level: 'ok' } });
  const lossy = pingTarget({ state: { level: 'bad', why: 'loss', value: 16.7, loss: 16.7, loss_level: 'bad' } });
  const waiting = pingTarget({ now: null, now_age: null, state: { level: 'unknown', why: 'waiting', value: null, loss: null, loss_level: 'ok' } });
  ({ html } = pingPage('en', slow, lossy, waiting));
  assert.deepEqual(levelsOf(html), { word: ['warn', 'bad', 'unknown'], number: ['warn', 'bad', 'unknown'] });
  /* One decimal under 10, none above: as every percentage of the page. */
  assert.match(html, /Lost · 15 min<\/span><b><bdi>17%/);
  /* The Lost cell is the judged loss, in the colour of its verdict. */
  assert.match(html, /<div class="pg-c-bad" title="[^"]*15 minutes[^"]*"><span>Lost · 15 min<\/span><b><bdi>17%/);
  assert.match(html, /No packet in the last 5 minutes/);
});

test('a target that has gone silent waits for an answer, it is not normal', () => {
  /* At 60 s, three packets lost are too few for "no answer". */
  const silent = pingTarget({ now: null, now_age: 20, state: { level: 'unknown', why: 'silent', value: null, loss: 20, loss_level: 'ok' } });
  let { html } = pingPage('en', silent);
  assert.deepEqual(levelsOf(html), { word: ['unknown'], number: ['unknown'] });
  assert.match(html, /Waiting for an answer</);
  assert.doesNotMatch(html, /Normal<|first minutes/);
  ({ html } = pingPage('fa', silent));
  assert.match(html, /منتظر جواب</);
});

test('with both servers a target keeps its name whole, the server is beside the address', () => {
  /* The tag stood before the name, and "Tunnel exit" was "Tunnel ...". */
  const { p } = pingPage('en', pingTarget({ host: '198.51.100.40' }));
  p.run(`BOTH_WANT = true; SIDE.ping = { server: 'BRAVO', here: false, hours: OV_HOURS, at: Date.now(), data: { ...PING } }; drawPing()`);
  const html = p.$('ovPing').innerHTML;
  assert.match(html, /<strong><bdi title="Tunnel exit">Tunnel exit<\/bdi><\/strong>/);
  assert.match(html, /<span class="pg-addr"><[^>]*class="tag srv[^>]*>[^]*?BRAVO[^]*?<bdi class="mono">198\.51\.100\.40<\/bdi><\/span>/);
});

test('a target is named by its label, else its address, else its number in the page\'s language', () => {
  const named = pingTarget({ host: '198.51.100.40' });
  const bare = pingTarget({ slot: 2, label: '', host: 'game.example.net', method: 'tcp', port: 443 });
  const hidden = pingTarget({ slot: 3, label: '' });
  const { html } = pingPage('en', named, bare, hidden);
  assert.match(html, /<strong><bdi>Tunnel exit<\/bdi><\/strong>\s*<span class="pg-word.*<\/span>\s*<span class="pg-addr mono">198\.51\.100\.40<\/span>/);
  assert.match(html, /<strong><bdi>game\.example\.net:443<\/bdi><\/strong>\s*<span class="pg-word/);
  assert.match(html, /<strong><bdi>Target 3<\/bdi>/);
  assert.match(pingPage('fa', hidden).html, /<strong><bdi>مقصد ۳<\/bdi>/);
  assert.doesNotMatch(pingPage('fa', hidden).html, /Target/);
  const unreachable = pingTarget({ state: { level: 'warn', why: 'unreachable', value: null, loss: null, loss_level: 'ok' } });
  assert.match(pingPage('en', unreachable).html, /pg-s-warn"[^>]*>.*Unreachable/s);
});

test('the legend says how often, and the line is the median, its top capped and marked', () => {
  const { p } = pingPage('en', pingTarget());
  assert.match(p.$('pgEveryNote').textContent, /every 30 s · judged over 3 min/);
  const x = pingTarget({ series: [{ ts: 0, med: 40, avg: 100, max: 353, min: 39, sent: 6, lost: 0 },
    { ts: 60, med: 41, avg: 41, max: 45, min: 39, sent: 6, lost: 0 }] });
  assert.equal(p.run(`pingTop(${JSON.stringify(x)})`), 100);          // the normal limit and a bit
  const high = pingTarget({ series: [{ ts: 0, med: 353, max: 360 }] });
  assert.equal(p.run(`pingTop(${JSON.stringify(high)})`), 240);       // 1.6 times the warning limit
  p.run('PING.step = 60');
  const ax = '{ start: 0, end: 120, plotW: 120, x: (t) => t }';
  const line = p.run(`pingLine(${JSON.stringify(x)}, ${ax}, (v) => 100 - v, 'pg-ok', '')`);
  assert.match(line, /d="M30\.0 60\.0L90\.0 59\.0"/);                 // 100 - med, not avg
  assert.equal((p.run(`pingOver(${JSON.stringify(x)}, ${ax}, 4, 100)`).match(/pg-over/g) || []).length, 1);
});

/** A field of the Ping form, as the browser hands it to the listener. */
const pingField = (p, slot, k, value, type = 'text') => ({
  dataset: { k }, value, type, checked: value,
  closest: () => Object.assign(p.$('row' + slot), { dataset: { slot: String(slot) } }),
});

test('typing in the Ping form does not draw it again, so the focus and Tab stay', () => {
  const p = openPage();
  p.run("LANG = 'en'; SET = { ping: { interval: 20, sources: [], targets: [] } }; drawPingForm()");
  assert.equal(p.$('pgEvery').value, 20);                          // not a blank select
  p.$('setPing').innerHTML = 'drawn';
  for (const [k, v] of [['host', '198.51.100.40'], ['label', 'Exit'], ['method', 'tcp'], ['port', '443']]) {
    p.$('setPing').listeners.change[0]({ target: pingField(p, 1, k, v) });
  }
  assert.equal(p.$('setPing').innerHTML, 'drawn');
  assert.deepEqual([...p.run('[PING_FORM.rows[0].host, PING_FORM.rows[0].label, PING_FORM.rows[0].method, PING_FORM.rows[0].enabled]')],
    ['198.51.100.40', 'Exit', 'tcp', true]);
  p.$('pgEvery').value = '45';
  p.$('pgEvery').listeners.change[0]();
  assert.equal(p.run('PING_FORM.interval'), 45);
  assert.match(p.$('pgCost').textContent, /1,920 small packets/);
  p.run('drawPingForm()');                                         // another tab saved something
  assert.equal(p.$('setPing').innerHTML, 'drawn');
  p.run('drawPingForm(true)');                                     // another language
  assert.match(p.$('setPing').innerHTML, /value="Exit"/);
});

test('the Overview shows the five worst destinations, and the rest on request', () => {
  const p = openPage();
  p.run("LANG = 'en'; OV = { window_minutes: 15, proxy: { conns: 1000 }, failing: " + JSON.stringify(
    Array.from({ length: 8 }, (_, i) => ({ sni: `s${i}.example.com`, conns: 100, problems: 50 - i }))) + ' }; drawFailing()');
  const body = p.$('ovFailing');
  assert.equal((body.innerHTML.match(/data-row=/g) || []).length, 5);
  assert.match(body.innerHTML, /Show all 8/);
  p.run('OV_FAIL_ALL = true; drawFailing()');
  assert.equal((body.innerHTML.match(/data-row=/g) || []).length, 8);
  assert.match(body.innerHTML, /Show the 5 worst/);
});

test('a healthy component is one line with its detail on hover, a problem keeps its detail', () => {
  const p = openPage();
  p.run(`LANG = 'en'; LAST_STATUS = { dnsdist: { dns_answers: true, console: '127.0.0.1:5199' },
    domains: { count: 13 }, staleness: { stale: true }, history: { enabled: true }, server: { single_server: true } }; drawComponents()`);
  const html = p.$('ovComp').innerHTML;
  assert.match(html, /comp brief lv-ok" data-row-id="DNS \(dnsdist\)" title="127\.0\.0\.1:5199"/);
  assert.doesNotMatch(html, /comp-note"><bdi>127\.0\.0\.1/);
  assert.match(html, /<div class="comp lv-warn" data-row-id="Allow-list">[\s\S]*comp-note[^>]*><bdi>13 suffixes/);
});

test('each zone of a lane has a line at its top, for the colour to be carried at full strength', () => {
  const p = openPage();
  const x = pingTarget({ series: [{ ts: 1789999000, med: 353, avg: 353, max: 360, min: 340, sent: 6, lost: 0 }] });
  p.run(`LANG = 'en'; PING = { ts: 1790000000, hours: 1, step: 60, interval: 10, targets: [] }`);
  const el = p.$('lane');
  el.clientWidth = 600;
  p.run(`drawPingLane($('lane'), ${JSON.stringify(x)}, true)`);
  /* The scale beside it, a band in the colour of each zone, and the times under it. */
  assert.deepEqual([...el.innerHTML.matchAll(/text-anchor="end">([^<]*)</g)].map((m) => m[1]), ['0', '80', '150']);
  assert.equal((el.innerHTML.match(/class="pg-edge pg-e-(ok|warn|bad)"/g) || []).length, 3);
  assert.match(el.innerHTML, />\d\d:\d\d<\/text>/);
  const lines = [...el.innerHTML.matchAll(/<line class="pg-limit ([^"]+)"[^>]*y1="([\d.]+)"/g)].map((m) => [m[1], +m[2]]);
  /* Top 240 (1.6 times the warning limit): green at 80, yellow at 150, orange at the top. */
  assert.deepEqual(lines.map((l) => l[0]), ['pg-l-ok', 'pg-l-warn', 'pg-l-bad pg-ceil']);
  assert.ok(lines[0][1] > lines[1][1] && lines[1][1] > lines[2][1]);
  assert.equal(lines[2][1], 4);
});

/* ================= 1.9.1: the Logs place ================= */

/** logs.js alone, as the logs account's page or the panel's place runs it:
 *  `open(hash, header)` opens the place and answers its header. */
function openLogs(lang = 'en', alone = false) {
  const byId = {}, requests = [], intervals = [], timers = [];
  let now = Date.UTC(2026, 11, 18, 12);                     // 15:30 on the server
  class Clock extends Date {
    constructor(...a) { super(...(a.length ? a : [now])); }
    static now() { return now; }
  }
  const $ = (id) => (byId[id] ||= new Element());
  const document = Object.assign(new Target(), {
    body: new Element(), documentElement: new Element(), hidden: false,
    getElementById: $, querySelector: () => new Element(), querySelectorAll: () => [],
  });
  Object.assign(document.body.dataset, { csrf: 'x', lang, utcOffset: '12600' });
  if (alone) document.body.classList.contains = (c) => c === 'activity-page';
  $('tab-logs').contains = () => true;
  const settle = async () => { for (let i = 0; i < 10; i++) await new Promise(setImmediate); };
  const context = vm.createContext({
    window: new Target(), document, console, URL, URLSearchParams,
    CustomEvent: class { constructor(type, o) { this.type = type; this.detail = o && o.detail; } },
    fetch: (path, opts) => new Promise((resolve) => {
      requests.push({
        path, method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null,
        async reply(body, status = 200) {
          resolve({ status, ok: status < 400, json: async () => body, text: async () => JSON.stringify(body), headers: { get: () => '' } });
          await settle();
        },
      });
    }),
    localStorage: { getItem: () => null, setItem() {} },
    history: { replaceState(a, b, to) { context.location.hash = to; } },
    location: { hash: '', href: '', assign() {} },
    navigator: {}, alert() {}, Date: Clock,
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    setTimeout: (f, ms) => timers.push({ f, ms }), setInterval: (f, ms) => intervals.push({ f, ms }), clearInterval() {}, clearTimeout() {},
  });
  for (const name of ['common.js', 'both.js', 'names.js', 'asked.js', 'motion.js', 'logs.js']) {
    vm.runInContext(readFileSync(new URL(name, STATIC), 'utf8'), context, { filename: name });
  }
  const header = (more) => Object.assign({
    enabled: true, state: 'recording', role: 'operator', interfaces: [], addresses: [], problems: [],
    disk: { used: 0, limit: 0, free: 0, total: 0 }, rate: { hot: 0 }, kept: { hot: 1, archived: 0 },
    policy: { hot_days: 30, keep_days: 183 }, plan: { steady_days: null }, sizes: [],
    today: { basis: 'local', since: '00:00', zone: '+0330' }, now: 0, local_now: '2026-12-18T15:30',
  }, more || {});
  const pending = (path) => requests.find((r) => !r.answered && r.path.startsWith(path) && (r.answered = true));
  const open = async (hash, more) => {
    context.location.hash = '#' + hash;
    document.dispatchEvent({ type: 'sd:tab', detail: hash });
    await settle();
    await pending('/api/activity/header').reply(header(more));
  };
  /* A button with these data-* attributes, inside the element `inside`. */
  const press = async (dataset, inside) => {
    const el = { dataset, id: '', closest: (sel) => (sel.startsWith('button') ? el : sel === inside ? {} : null) };
    $('tab-logs').listeners.click[0]({ target: el, preventDefault() {} });
    await settle();
    return el;
  };
  /* The page asks again after the searches that still run. */
  const poll = async () => { timers.splice(0).filter((x) => x.ms === 400).forEach((x) => x.f()); await settle(); };
  const later = (ms) => { now += ms; };
  return { $, requests, open, header, pending, settle, document, intervals, timers, press, poll, later, run: (code) => vm.runInContext(code, context) };
}

test('"check a complaint, around now" from an address passes the address alone', () => {
  const p = openPage();
  p.$('ipMenu').remove = () => {};
  p.run("document.createElement = () => document.getElementById('madeMenu'); document.body.appendChild = () => {}");
  const btn = p.$('anAddress');
  btn.dataset.ipm = '192.0.2.10';
  btn.getBoundingClientRect = () => ({ left: 0, right: 0, bottom: 0 });
  p.run("ipMenuOpen(document.getElementById('anAddress'))");
  p.$('madeMenu').listeners.click[0]({ target: { closest: () => ({ dataset: { ipgo: 'complaint' } }) } });
  /* No time from this browser's clock: it may be in another time zone. */
  assert.equal(p.run('location.hash'), 'logs/complaint/192.0.2.10');
});

test("a complaint around now is checked at the server's time, read fresh", async () => {
  const L = openLogs();
  await L.open('logs/complaint/192.0.2.10', { local_now: '2026-12-18T09:00' });
  /* The place asks for the server's time again before it looks. */
  await L.pending('/api/activity/header').reply(L.header({ local_now: '2026-12-18T15:31' }));
  const s = L.requests.find((r) => r.path === '/api/activity/search');
  assert.ok(s, 'the complaint was checked');
  assert.equal(s.body.ip, '192.0.2.10');
  assert.equal(s.body.at, '2026-12-18T15:31');
});

test('the logs account sent to the settings gets the search, with what is there before a search', async () => {
  const L = openLogs();
  await L.open('logs/settings', { role: 'logs' });
  assert.ok(L.requests.some((r) => r.path === '/api/activity/now'));
  assert.ok(!L.requests.some((r) => r.path === '/api/activity/settings'));
});

test('a new search, or a new range, stops the one the page no longer waits for', async () => {
  const L = openLogs();
  await L.open('logs');
  await L.pending('/api/activity/now').reply({ ips: [], names: [], rows: [] });
  const submit = async (q) => {
    L.$('lgQ').value = q;
    L.$('lgForm').listeners.submit[0]({ preventDefault() {} });
    await L.settle();
  };
  await submit('192.0.2.10');
  await L.pending('/api/activity/search').reply({ id: 'A', done: false, progress: [0, 3] });
  await submit('192.0.2.11');
  const cancels = () => L.requests.filter((r) => r.method === 'POST' && /\/jobs\/\w+\/cancel$/.test(r.path)).map((r) => r.path);
  assert.deepEqual(cancels(), ['/api/activity/jobs/A/cancel']);
  await L.pending('/api/activity/search').reply({ id: 'B', done: false, progress: [0, 3] });
  L.$('tab-logs').listeners.click[0]({ target: { closest: () => ({ dataset: { lgRange: '7d' }, id: '' }) } });
  await L.settle();
  assert.deepEqual(cancels(), ['/api/activity/jobs/A/cancel', '/api/activity/jobs/B/cancel']);
  /* One that is done is not cancelled. */
  await L.pending('/api/activity/search').reply({ id: 'C', done: true, progress: [1, 1], result: { view: 'ip', totals: {}, heat: { days: [], cells: [] }, names: [] } });
  await submit('192.0.2.12');
  assert.equal(cancels().length, 2);
});

test('the notice about days that may miss rows is shown to the operator, with its date in words', async () => {
  const L = openLogs();
  await L.open('logs', { gap: { date: '2026-12-21', days: 3 } });
  assert.match(L.$('lgProblems').innerHTML, /21 Dec 2026/);
  assert.match(L.$('lgProblems').innerHTML, /data-lg-gap/);
  const F = openLogs('fa');
  await F.open('logs', { gap: { date: '2026-12-21', days: 3 } });
  assert.match(F.$('lgProblems').innerHTML, /۲۱ دسامبر ۲۰۲۶/);
  const V = openLogs();
  await V.open('logs', { role: 'logs', gap: { date: '2026-12-21', days: 3 } });
  assert.doesNotMatch(V.$('lgProblems').innerHTML, /data-lg-gap/);
});

test('the day in the Logs head says from when it counts, with Persian digits in Persian', async () => {
  const label = async (lang, today) => {
    const L = openLogs(lang);
    await L.open('logs', { today });
    return L.$('lgHead').innerHTML;
  };
  /* A zone at a whole or half hour: the server's day, from its midnight. */
  const exact = await label('en', { basis: 'local', early: false, since: '00:00', zone: '+0330' });
  assert.match(exact, /<span>Today<\/span>/);
  /* At a quarter hour: from the half hour in which midnight falls. */
  assert.match(await label('en', { basis: 'local', early: true, since: '23:45', zone: '+0545' }),
    /Today, counted from <span class="mono" dir="ltr">23:45<\/span> yesterday/);
  const fa = await label('fa', { basis: 'local', early: true, since: '23:45', zone: '+0545' });
  assert.match(fa, /۲۳:۴۵/);
  assert.doesNotMatch(fa, /23:45|\+0545/);
  /* A day begun by an older version: the log's day, in words. */
  assert.match(await label('en', { basis: 'log', since: '03:30', zone: '+0330' }),
    /Today since <span class="mono" dir="ltr">03:30<\/span>, when the log's day began/);
  const old = await label('fa', { basis: 'log', since: '03:30', zone: '+0330' });
  assert.match(old, /امروز از <span class="mono" dir="ltr">۰۳:۳۰<\/span>/);
  assert.doesNotMatch(old, /03:30/);
});

/* ================= 1.9.2: one formatter, one look ================= */

/** common.js alone, in a page of `lang` whose server is +03:30. */
function openCommon(lang = 'en', storage) {
  const document = Object.assign(new Target(), { body: new Element(), documentElement: new Element() });
  Object.assign(document.body.dataset, { lang, utcOffset: '12600' });
  const context = vm.createContext({ document, window: {}, navigator: {}, console,
    localStorage: storage || { getItem: () => null, setItem() {} } });
  vm.runInContext(readFileSync(new URL('common.js', STATIC), 'utf8'), context, { filename: 'common.js' });
  /* Plain values of this side, so that they compare. */
  return (code) => {
    const v = vm.runInContext(code, context);
    return v === undefined ? v : JSON.parse(JSON.stringify(v));
  };
}

test('sizes, durations, percentages, counts and times are written one way, in English', () => {
  const run = openCommon('en');
  assert.deepEqual(run("[0, 1023, 122880, 1468006, 5 * 2 ** 30, 12.34 * 2 ** 30, null].map(bytes)"),
    ['0 B', '1023 B', '120 KB', '1.4 MB', '5 GB', '12 GB', '—']);
  assert.deepEqual(run('[45, 600, 9000, 86400, 3 * 86400].map(span)'), ['45 s', '10 min', '2.5 h', '24 h', '3 days']);
  assert.deepEqual(run('[percent(16.66), percent(4.25), pct(0.5), ms(4.24), ms(87.4)]'), ['17%', '4.3%', '50%', '4.2 ms', '87 ms']);
  assert.deepEqual(run('[num(12345), compact(45210), compact(12345678)]'), ['12,345', '45 k', '12.3 M']);
  /* The server's clock, not this machine's: 08:30 UTC is 12:00 there. */
  const ts = Date.UTC(2026, 11, 21, 8, 30, 5) / 1000;
  assert.deepEqual(run(`[clock(${ts}), clock(${ts}, true), serverDay(${ts}), dayMonth(${ts}), dayWords('2026-12-21')]`),
    ['12:00', '12:00:05', '2026-12-21', '21 Dec', '21 Dec 2026']);
});

test('in Persian, counts, sizes, durations and percentages have Persian digits; dates stay Gregorian', () => {
  const run = openCommon('fa');
  assert.equal(run('bytes(1468006)'), '\u2066۱٫۴ MB\u2069');
  assert.equal(run('bytes(5 * 2 ** 30)'), '\u2066۵ GB\u2069');
  assert.deepEqual(run('[span(9000), span(45), percent(16.66), ms(87.4)]'), ['۲٫۵ ساعت', '۴۵ ثانیه', '۱۷٪', '\u2066۸۷ ms\u2069']);
  assert.deepEqual(run('[num(12345), compact(45210), compact(2340000)]'), ['۱۲٬۳۴۵', '۴۵ هزار', '۲٫۳ میلیون']);
  assert.equal(run("dayWords('2026-12-21')"), '۲۱ دسامبر ۲۰۲۶');
  /* A time in a table stays Latin; on an axis, it is given Persian digits. */
  const ts = Date.UTC(2026, 11, 21, 8, 30) / 1000;
  assert.equal(run(`clock(${ts})`), '12:00');
  assert.equal(run(`digits(clock(${ts}))`), '۱۲:۰۰');
});

test('t() puts each value in once: a value that holds a placeholder is left as it is', () => {
  const run = openCommon('en');
  assert.equal(run("translator({ k: ['%a then %b', ''] })('k', { a: '%b', b: 'x' })"), '%b then x');
  assert.equal(run("translator({ k: ['%n of %nn', ''] })('k', { n: 1, nn: 2 })"), '1 of 2');
  assert.equal(run("translator({ k: ['%n%', ''] })('k', { n: '%n' })"), '%n%');
});

test('a browser that refuses storage does not stop the page', () => {
  const refuses = { getItem() { throw new Error('denied'); }, setItem() { throw new Error('denied'); } };
  const run = openCommon('fa', refuses);
  assert.equal(run('LANG'), 'fa');
  assert.equal(run("prefs.set('sd_lang', 'en'); prefs.get('sd_lang')"), null);
});

test('the formatter, esc(), t(), the storage and the clock live in common.js alone', () => {
  const files = readdirSync(STATIC).filter((f) => f.endsWith('.js') && !['common.js', 'theme.js', 'sw.js'].includes(f));
  assert.ok(files.includes('app.js') && files.includes('logs.js'));
  const copies = [];
  for (const f of files) {
    const src = readFileSync(new URL(f, STATIC), 'utf8');
    const own = [
      /function\s+(esc|num|bytes|span|ltr|msg|digits|percent|pct|ms|compact|clock|dateTime|dayWords|translator)\s*\(/,
      /(const|let)\s+(esc|num|bytes|ltr|msg|digits|dateWords|MONTHS|LANG)\s*=/,
      /const\s+t\s*=(?!\s*translator\(STR\))/, /localStorage\./, /toLocale\w*String\(/, /getTimezoneOffset|\.get(Hours|Minutes|Date|Month)\(\)/,
    ];
    for (const re of own) if (re.test(src)) copies.push(`${f}: ${src.match(re)[0]}`);
  }
  assert.deepEqual(copies, []);
  for (const page of ['index.html', 'activity.html']) {
    const html = readFileSync(new URL(`../templates/${page}`, STATIC), 'utf8');
    const scripts = [...html.matchAll(/<script src="[^"]*static\/(\w+)\.js/g)].map((m) => m[1]).filter((s) => s !== 'theme');
    assert.equal(scripts[0], 'common', page);
  }
});

/** Every Persian string of a catalog: the Latin words left in it, besides
 *  names of programs, protocols, files and settings. */
const LATIN_OK = new Set(('API CIDR CNAME CSV DNS HTTP HTTPS ICMP IP PSN Quad9 RESTORE SNI SSH SYN SYN-ACK TCP TLS UDP UTC ' +
  'NONE CODM GCloud Tencent Host sniproxy dnsdist unbound systemd ufw nginx gzip zcat cat smartdns smartdns-dashboard ' +
  'SERVFAIL REFUSED NXDOMAIN TXT NULL ANY handshake ' +
  'BotFather root ss grepq portwatch ms KB MB GB B enabled true health history ping').split(' '));
function latinLeft(src, at) {
  const i = src.indexOf('const STR = {', at);
  const end = src.indexOf('};', src.indexOf(src.slice(src.lastIndexOf('\n', i) + 1, i) + '};', i));
  const STR = vm.runInNewContext('(' + src.slice(src.indexOf('{', i), end + 1) + ')');
  const left = [];
  for (const [k, [, fa]] of Object.entries(STR)) {
    const rest = String(fa)
      .replace(/<code>.*?<\/code>|\u2066.*?\u2069|\[[^\]]*\]|%[a-z]+|<\/?[a-z]+[^>]*>/gi, ' ')
      .replace(/[\w.-]+\.(ini|txt|py|sh|com)\b|\/[\w/.-]+|\w+_\w+|-{1,2}\w+/g, ' ');
    for (const w of rest.match(/[A-Za-z][A-Za-z0-9-]*/g) || []) if (!LATIN_OK.has(w)) left.push(`${k}: ${w}`);
  }
  return left;
}

test('no English is left in the Persian strings', () => {
  for (const f of ['app.js', 'logs.js', 'names.js', 'asked.js']) {
    assert.deepEqual(latinLeft(readFileSync(new URL(f, STATIC), 'utf8'), 0), [], f);
  }
});

test('an arrow in a Persian sentence points the way it reads', () => {
  const p = openPage();
  p.run("LANG = 'fa'");
  for (const key of ['lk.whoAsked', 'audit.again']) assert.doesNotMatch(p.run(`t('${key}')`), /→/, key);
});

test("the audit log's actions and outcomes are words of the page; the log's own on hover", () => {
  const p = openPage();
  p.run("LANG = 'fa'");
  const html = Array.from(p.run("[actionWord('group-disable'), outcomeWord('refused'), actionWord('some-new-thing')]"));
  assert.deepEqual(html, [p.run("t('au.groupOff')"), p.run("t('au.o.refused')"), 'some-new-thing']);
  assert.doesNotMatch(html[0] + html[1], /[A-Za-z]/);
});

test('the clients list, the Traffic chart, the ping lanes and Health are read only while in view', async () => {
  const p = openPage();
  const every = (ms) => p.intervals.filter((i) => i.ms === ms).map((i) => i.f);
  const ran = async (fn) => (await p.asked(fn)).map((r) => r.path.split('?')[0]);
  for (const [ms, tab, path] of [[20000, 'debug', '/api/clients'], [60000, 'overview', '/api/traffic'],
    [15000, 'overview', '/api/ping'], [60000, 'health', '/api/health']]) {
    p.run(`TAB = '${tab}'`);
    p.document.hidden = true;
    assert.ok(!(await ran(() => every(ms).forEach((f) => f()))).includes(path), `${path} while hidden`);
    p.document.hidden = false;
    p.run("TAB = 'audit'");
    assert.ok(!(await ran(() => every(ms).forEach((f) => f()))).includes(path), `${path} in another panel`);
    p.run(`TAB = '${tab}'`);
    assert.ok((await ran(() => every(ms).forEach((f) => f()))).includes(path), `${path} in view`);
  }
  /* Back in view after a while: read once at once. */
  p.later(61000);
  p.run("TAB = 'overview'");
  const back = await ran(() => p.document.dispatchEvent({ type: 'visibilitychange' }));
  assert.ok(back.includes('/api/traffic') && back.includes('/api/ping'), back.join());
});

test('the port watch does not go on asking while the page is hidden, and does when it is back', async () => {
  const p = openPage();
  p.run("TAB = 'ports'");
  const [r] = await p.asked('pollPortwatch()');
  p.document.hidden = true;
  await r.reply({ running: true, available: true, config_enabled: true, rows: [] });
  assert.ok(!p.timers.some((x) => x.ms === 2000), 'no round while hidden');
  p.document.hidden = false;
  const back = await p.asked(() => p.document.dispatchEvent({ type: 'visibilitychange' }));
  assert.deepEqual(back.map((x) => x.path), ['/api/portwatch']);
});

test('Start of the port watch is off until the server has said that it can', async () => {
  const html = readFileSync(new URL('../templates/_panels.html', STATIC), 'utf8');
  assert.match(html, /<button id="pwStart"[^>]*\bdisabled\b/);
  const p = openPage();
  const [r] = await p.asked('pollPortwatch()');
  assert.match(p.$('pwOut').innerHTML, /state-loading/);
  await r.reply({ running: false, available: true, config_enabled: true, rows: [] });
  assert.equal(p.$('pwStart').disabled, false);
});

test('without the history, a new range still draws the ping lanes again', async () => {
  const hour = new Element();
  hour.dataset.h = '24';
  const p = openPage({ body: { history: '' }, all: { '.hour': [hour] } });
  const asked = await p.asked(() => { hour.listeners.click[0](); });
  assert.deepEqual(asked.map((r) => r.path), ['/api/resources?hours=24&fields=net_rx,net_tx', '/api/ping?hours=24']);
});

test("the live debug view follows the client the server watches, not what is typed", () => {
  const p = openPage();
  p.run("WATCHED = '192.0.2.10'");
  p.$('dbgClient').value = '192.0.2.1';                   // being typed
  p.run("onUnproxied({ client_ip: '192.0.2.10', unproxied: [{ ts: 1, sni: 'cdn.example.net', count: 2 }] })");
  assert.match(p.$('dbgUnproxied').innerHTML, /<tr/);
  p.$('dbgUnproxied').innerHTML = '';
  p.$('dbgClient').value = '192.0.2.10';
  p.run("WATCHED = ''");
  p.run("onUnproxied({ client_ip: '192.0.2.10', unproxied: [{ ts: 1, sni: 'cdn.example.net', count: 2 }] })");
  assert.equal(p.$('dbgUnproxied').innerHTML, '', 'nothing is watched');
});

test('an older answer of the Overview does not replace a newer one', async () => {
  const p = openPage();
  const [a] = await p.asked('loadOverview()');
  const [b] = await p.asked('loadOverview()');
  const ov = (which) => ({ which, window_minutes: 15, failing: [],
    server: { level: 'ok', findings: [] }, proxy: { level: 'ok', findings: [], conns: 0, problems: 0 } });
  await b.reply(ov('new'));
  await a.reply(ov('old'));
  assert.equal(p.run('OV.which'), 'new');
});

test('stopping the watch says so when it fails, and is not left waiting', async () => {
  const p = openPage();
  const [r] = await p.asked(() => { p.$('dbgStop').listeners.click[0](); });
  await r.reply({ detail: 'the watch could not be stopped' }, 500);
  assert.match(p.$('dbgMeta').textContent, /could not be stopped/);
});

test('Health and Resources show loading, then the reason when they fail', async () => {
  const p = openPage();
  const asked = await p.asked('loadHealth(); loadResources()');
  assert.match(p.$('hcList').innerHTML, /state-loading/);
  assert.match(p.$('resCharts').innerHTML, /state-loading/);
  for (const r of asked) await r.reply({ detail: 'the server is restarting' }, 503);
  assert.match(p.$('hcList').innerHTML, /state-error[^]*restarting/);
  assert.match(p.$('resCharts').innerHTML, /state-error[^]*restarting/);
});

test('Settings that cannot be read say why instead of staying empty', async () => {
  const p = openPage();
  const [r] = await p.asked('loadSettings()');
  assert.match(p.$('setState').innerHTML, /state-loading/);
  await r.reply({ detail: 'the server is restarting' }, 503);
  assert.match(p.$('setState').innerHTML, /state-error[^]*restarting/);
});

test('the role card is chosen, then saved; its present choice cannot be saved', async () => {
  const p = openPage();
  p.run("SET = { health: { role: 'dns', enabled: true } }; drawRole()");
  assert.equal(p.$('setRoleGo').disabled, true);
  p.run("ROLE_PICK = 'dns'; roleButtons()");
  assert.equal(p.$('setRoleGo').disabled, true, 'the role it has now');
  assert.deepEqual(await p.asked('saveRole(SET.health.role)'), []);
  p.run("ROLE_PICK = 'heavy-only'; roleButtons()");
  assert.equal(p.$('setRoleGo').disabled, false);
  const [r] = await p.asked(() => { p.$('setRoleGo').listeners.click[0](); });
  assert.equal(r.path, '/api/settings/health');
  assert.equal(r.method, 'POST');
});

test('copying works over plain HTTP the older way, or says why it cannot', async () => {
  const p = openPage();
  p.run(`document.createElement = () => ({ select() {}, remove() {}, setAttribute() {} });
    document.body.appendChild = () => {};`);
  p.run('document.execCommand = () => true');
  assert.equal(await p.run("copyText('192.0.2.10')"), true);
  p.run("document.execCommand = () => { throw new Error('no'); }");
  assert.equal(await p.run("copyText('192.0.2.10')"), false);
  assert.match(p.run('copyNo()'), /HTTPS/);
});

test("a domain's timeline: a bar per hour at the server's time, each time named once", async () => {
  const L = openLogs();
  await L.open('logs/domain/cdn.example.net?r=6h');
  /* The log counts by the hour of UTC: at +03:30, 08:00 UTC is 11:30 there. */
  const t0 = Date.UTC(2026, 11, 21, 8, 0) / 1000;
  await L.pending('/api/activity/search').reply({ id: 'D', done: true, progress: [1, 1], result: {
    view: 'domain', domain: 'cdn.example.net', totals: { names: 1, ips: 2, n: 8, ours: 2, upstream: 0, failed: 0 },
    ips: [], names: [], t0, t1: t0 + 6 * 3600, timeline: [[t0, 3], [t0 + 7200, 5]] } });
  const svg = L.$('lgOut').innerHTML.match(/<svg class="lg-tlsvg"[^]*?<\/svg>/)[0];
  const bars = [...svg.matchAll(/<rect class="lg-tl"[^>]*width="([\d.]+)"/g)].map((m) => +m[1]);
  assert.equal(bars.length, 2);
  assert.ok(bars.every((w) => w <= 28), 'a short range is a few bars, not a block');
  const labels = [...svg.matchAll(/class="lg-axis" text-anchor="(?:start|middle)">([^<]+)</g)].map((m) => m[1]);
  assert.ok(labels.includes('11:30'), labels.join());
  assert.ok(!labels.includes('08:00'), 'not UTC');
  assert.equal(new Set(labels).size, labels.length, 'each label once');
});

test('the profile of an address says what the log does not have, like the others', async () => {
  const L = openLogs();
  await L.open('logs/ip/192.0.2.10');
  await L.pending('/api/activity/search').reply({ id: 'P', done: true, progress: [1, 1], result: {
    view: 'ip', ip: '192.0.2.10', totals: {}, heat: { days: [], cells: [] }, names: [],
    notes: [{ en: 'Nothing was recorded <then>', fa: 'x' }] } });
  assert.match(L.$('lgOut').innerHTML, /class="hint">(Nothing was recorded &lt;then&gt;|x)</);
});

test('switching the language after picking a name keeps the address profile', async () => {
  const L = openLogs();
  await L.open('logs/ip/192.0.2.10');
  await L.pending('/api/activity/search').reply({ id: 'P', done: true, progress: [1, 1],
    result: { view: 'ip', ip: '192.0.2.10', totals: {}, heat: { days: [], cells: [] }, names: [] } });
  assert.match(L.$('lgOut').innerHTML, /lg-ipsplit/);
  L.$('tab-logs').listeners.click[0]({ target: { closest: () => ({ dataset: { lgPick: 'cdn.example.net' }, id: '' }) } });
  await L.settle();
  await L.pending('/api/activity/search').reply({ id: 'R', done: true, progress: [1, 1], result: {
    view: 'rows', rows: [{ when: '2026-12-21 12:00:00', ip: '192.0.2.10', kind: 'dns', name: 'cdn.example.net', type: 'A', rcode: 'NOERROR', count: 1 }], total: 1 } });
  L.run("LANG = 'fa'");
  L.document.dispatchEvent({ type: 'sd:redraw' });
  assert.match(L.$('lgOut').innerHTML, /lg-ipsplit/, 'the profile is still there');
  assert.match(L.$('lgOut').innerHTML, /id="lgPicked">[^]*cdn\.example\.net/, 'with the rows of the name under it');
});

test('the Logs head is read every 15 s only while its panel is open and in view, and once on coming back', async () => {
  const L = openLogs();
  let open = true;
  L.$('tab-logs').classList = { add() {}, remove() {}, toggle() {}, contains: (c) => c === 'active' && open };
  await L.open('logs');
  const heads = () => L.requests.filter((r) => r.path === '/api/activity/header').length;
  const tick = async () => { L.intervals.filter((i) => i.ms === 15000).forEach((i) => i.f()); await L.settle(); };
  const before = heads();
  L.document.hidden = true;
  await tick();
  assert.equal(heads(), before, 'not while hidden');
  L.document.hidden = false;
  L.document.dispatchEvent({ type: 'visibilitychange' });
  await L.settle();
  assert.equal(heads(), before + 1, 'once on coming back');
  open = false;
  await tick();
  assert.equal(heads(), before + 1, 'not while another panel is open');
});

/* ================= 1.9.2: a restore goes through a preview ================= */

const restorePlan = (more) => ({
  token: 'tok-1', action: 'restore', target: 'domains.txt.1.bak', ok: true,
  blockers: [], warnings: [], notes: [], diff: '-new.example\n+old.example',
  restart_units: ['sniproxy'], update_script: '/usr/local/bin/update-smartdns.sh',
  backup_dir: '/var/backups/smartdns', ...more,
});

test('a restore shows what it changes and asks for the backup\'s name', async () => {
  const p = openPage();
  const [r] = await p.asked("planRestore('domains.txt.1.bak')");
  assert.equal(r.path, '/api/backups/restore/preview');
  assert.equal(r.method, 'POST');
  await r.reply(restorePlan());
  const html = p.$('bkPlanOut').innerHTML;
  assert.match(html, /<span class="add">\+old\.example<\/span>/);
  assert.match(html, /<code>domains\.txt\.1\.bak<\/code>/);
  assert.match(html, /id="bkGo"/);
});

test('a restore that is refused says why and offers no button', async () => {
  const p = openPage();
  const [r] = await p.asked("planRestore('domains.txt.1.bak')");
  await r.reply(restorePlan({ ok: false, token: '', blockers: [words('would empty the list')] }));
  assert.match(p.$('bkPlanOut').innerHTML, /would empty the list/);
  assert.doesNotMatch(p.$('bkPlanOut').innerHTML, /bkGo/);
});

test('a wrong word keeps the restore ready to try again', async () => {
  const p = openPage();
  const [r] = await p.asked("planRestore('domains.txt.1.bak')");
  await r.reply(restorePlan());
  p.$('bkConfirm').value = 'domains.txt';
  const [apply] = await p.asked(() => p.$('bkGo').dispatchEvent({ type: 'click' }));
  assert.equal(apply.path, '/api/backups/restore');
  await apply.reply({ detail: words("type 'domains.txt.1.bak' exactly to confirm") }, 400);
  assert.match(p.$('bkOut').innerHTML, /class="alert error"/);
  assert.equal(p.$('bkGo').disabled, false);
  const [again] = await p.asked(() => p.$('bkGo').dispatchEvent({ type: 'click' }));
  await again.reply({ ok: true, steps: [{ name: 'backup-current', ok: true, detail: 'x' }], error: null });
  assert.match(p.$('bkOut').innerHTML, /class="alert ok done"/);
});

/* ================= the read-only account's page (1.9.3) ================= */

/** The page of an account, with the controls of the real template that change
 *  something. `more()` is one that is drawn later. */
function openAs(role) {
  const html = readFileSync(new URL('../templates/_panels.html', STATIC), 'utf8');
  const ids = [...html.matchAll(/<(?:button|input|select|textarea)\b[^>]*\bdata-writes\b[^>]*>/g)]
    .map((m) => m[0].match(/\bid="(\w+)"/)[1]);
  assert.ok(ids.length > 20 && ids.includes('addPreview') && ids.includes('setAccessGo'));
  const list = ids.map(() => new Element());
  const p = openPage({ body: { role }, all: { '[data-writes]': list } });
  /* The page finds the same controls by their ids. */
  ids.forEach((id, i) => { list[i] = p.$(id); });
  p.run('applyRole()');
  return { ...p, controls: () => ids.map((id) => [id, p.$(id)]),
    more: () => { const el = new Element(); list.push(el); return el; } };
}

/** What the page is told and draws, one after the other. */
const DRAWN = [
  `SET = ${JSON.stringify({ ...SETTINGS, peer: { ...SETTINGS.peer, enabled: true, host: '192.0.2.2' } })}; drawSettings()`,
  "UPD = { latest: '9.9.9', current: '1.0.0', newer: true, run: null }; drawSettings()",
  "ALLOW = { entries: [{ lineno: 1, suffix: 'b.example.com', comment: '', group: 'games' }], disabled: [{ lineno: 2, suffix: 'a.example.com', comment: '', group: 'games' }], error: '', duplicates: [], invalid: [], redundant: [] }; toggleGroup('games')",
  'renderPortwatch({ running: false, available: true, config_enabled: true, rows: [] })',
  'redrawAll()',
];

test('the read-only account: every control that changes something is off, and says why', () => {
  for (const lang of ['en', 'fa']) {
    const p = openAs('viewer');
    p.run(`LANG = '${lang}'; applyRole()`);
    const why = p.run("t('role.viewerHint')");
    assert.ok(why.length > 20);
    assert.equal(p.$('roleChip').textContent, p.run("t('role.viewer')"));
    assert.equal(p.$('roleChip').className, 'chip warn');
    assert.equal(p.$('roleChip').title, why);
    const off = (when) => {
      for (const [id, el] of p.controls()) assert.deepEqual([el.disabled, el.title], [true, why], `${id} ${when}`);
    };
    off('at the opening');
    for (const code of DRAWN) {
      const drawn = p.more();
      p.run(code);
      off(`after ${code.slice(0, 40)}`);
      if (!code.startsWith('renderPortwatch')) assert.equal(drawn.disabled, true, `drawn by ${code.slice(0, 40)}`);
    }
    /* What is drawn into a list is off from the start. */
    assert.match(p.$('allowBody').innerHTML, /<button class="ghost" data-writes disabled data-en="a\.example\.com"/);
    assert.match(p.$('allowBody').innerHTML, /<button class="ghost" data-writes disabled data-grp="games"/);
    assert.doesNotMatch(p.$('allowBody').innerHTML, /data-export/);
  }
});

test('the read-only account is told on four panels what ••• stands for', () => {
  const panels = ['tab-settings', 'tab-health', 'tab-events', 'tab-audit'];
  const [viewer, operator] = [openAs('viewer'), openAs('operator')];
  for (const id of panels) {
    assert.match(viewer.$(id).innerHTML, /^<p class="hint ro-hint" data-i18n="ro\.hidden">•••/, id);
    assert.doesNotMatch(operator.$(id).innerHTML, /ro-hint/, id);
  }
});

test('the operator: nothing is off for the role, and no chip', () => {
  const p = openAs('operator');
  const on = (id, when) => assert.deepEqual([p.$(id).disabled, p.$(id).title], [false, ''], `${id} ${when}`);
  assert.equal(p.$('roleChip').className, 'chip hidden');
  assert.equal(p.$('roleChip').textContent, '');
  p.controls().forEach(([id]) => on(id, 'at the opening'));
  for (const code of DRAWN) {
    const drawn = p.more();
    p.run(code);
    assert.deepEqual([drawn.disabled, drawn.title], [false, ''], code.slice(0, 40));
  }
  for (const id of ['addPreview', 'pwStart', 'setAllow', 'setPeerHost', 'setPeerTest', 'setPairGo', 'updCheck']) on(id, 'after all is drawn');
  assert.match(p.$('allowBody').innerHTML, /<button class="ghost" data-writes data-en="a\.example\.com"/);
  assert.match(p.$('allowBody').innerHTML, /<button class="ghost" data-writes data-grp="games" data-act="group-disable"/);
  assert.match(p.$('allowBody').innerHTML, /data-export="names" data-of="games"/);
});

/* ================= 1.9.5: when the dashboard was off, and old ping data ================= */

const OFF_AT = 1789999000;      // 14:26 by the server's clock, on the same day as "now" below

const pauseWords = (lang, from, to) => {
  const p = openPage();
  p.run(`LANG = '${lang}'`);
  p.later((from + 3600) * 1000 - p.run('Date.now()'));
  return p.run(`pauseText([${from}, ${to}])`);
};

test('a pause of the dashboard says what it was, for how long, and that nothing was measured', () => {
  const at = Date.UTC(2026, 11, 22, 10, 32, 10) / 1000;           // 14:02:10 on the server
  assert.equal(pauseWords('en', at, at + 6), 'Dashboard restarted 14:02, not measured for 6 s');
  assert.equal(pauseWords('en', at, at + 110), 'Dashboard restarted 14:02 – 14:04, not measured');
  assert.equal(pauseWords('en', at, at + 1080), 'Dashboard was off 14:02 – 14:20, not measured');
  assert.equal(pauseWords('fa', at, at + 6), 'داشبورد ۱۴:۰۲ ری‌استارت شد، ۶ ثانیه اندازه‌گیری نشد');
  assert.equal(pauseWords('fa', at, at + 1080), 'داشبورد ۱۴:۰۲ – ۱۴:۲۰ خاموش بود، اندازه‌گیری نشد');
  /* Over midnight both ends have their day. */
  const late = Date.UTC(2026, 11, 22, 20, 0) / 1000;              // 23:30
  assert.match(pauseWords('en', late, late + 7200), /off (22 Dec, )?23:30 – 23 Dec, 01:30/);
});

test('a pause is never narrower than 3 px, stays inside the chart, and two at one place are one mark', () => {
  const p = openPage();
  const boxes = (down) => JSON.parse(p.run(`JSON.stringify(pauseBoxes(${JSON.stringify(down)}, (ts) => ts / 1000, 50, 650).map((b) => [b.x, b.w, b.text.length]))`));
  assert.deepEqual(boxes([[300000, 300006]]), [[298.503, 3, 1]]);
  assert.deepEqual(boxes([[300000, 340000]]), [[300, 40, 1]]);
  assert.deepEqual(boxes([[300000, 300006], [301000, 301006], [400000, 400006]]).map((b) => b[2]), [2, 1]);
  assert.deepEqual(boxes([[0, 60000], [649999, 650000]]), [[50, 10, 1], [647, 3, 1]]);
  assert.deepEqual(boxes([[0, 10], [700000, 700010]]), []);
  assert.equal(p.run('pauseBoxes(undefined, (x) => x, 0, 1).length'), 0);      // an older server
});

test('a line is not drawn across a pause that took a measurement away', () => {
  const p = openPage();
  const pieces = (ts, step, down, mid) => JSON.parse(p.run(`JSON.stringify(linePieces(${JSON.stringify(ts)}.map((ts) => ({ ts, v: 1 })), 'v', ${step}, ${JSON.stringify(down)}, ${mid}).map((x) => x.length))`));
  /* One minute is missing: without a pause that is no gap, with one it is. */
  assert.deepEqual(pieces([0, 60, 180, 240], 60, [], 30), [4]);
  assert.deepEqual(pieces([0, 60, 180, 240], 60, [[115, 185]], 30), [2, 2]);
  /* Six seconds inside a minute that was measured: marked, and the line goes on. */
  assert.deepEqual(pieces([0, 60, 120], 60, [[70, 76]], 30), [3]);
  /* Most of an hour of a chart of hours. */
  assert.deepEqual(pieces([0, 3600, 7200], 3600, [[2000, 5000]], 1800), [1, 2]);
});

test('all three charts carry the mark, its words for a screen reader, and its key', () => {
  const p = openPage({ dom: true });
  const down = [[OFF_AT, OFF_AT + 300]], ts = 1790000000;
  p.run("LANG = 'en'");
  p.later(ts * 1000 - p.run('Date.now()'));
  const said = /aria-label="[^"]*Dashboard was off [\d:]+ – [\d:]+, not measured"/;
  for (const id of ['lane', 'bars', 'lines']) p.$(id).clientWidth = 600;
  const x = pingTarget({ series: [{ ts: ts - 1200, med: 40, avg: 40, max: 50, min: 30, sent: 6, lost: 0 }] });
  p.run(`PING = { ts: ${ts}, hours: 1, step: 60, interval: 10, targets: [], down: ${JSON.stringify(down)} }; drawPingLane($('lane'), ${JSON.stringify(x)}, true)`);
  p.run(`drawTraffic($('bars'), ${JSON.stringify({ hours: 6, ts, bucket_seconds: 300, down, series: [{ bucket: ts - 5000, from_origin: 9, to_origin: 1, conns: 2, problems: 0 }] })}, 190)`);
  p.run(`drawLines($('lines'), ${JSON.stringify({ hours: 3, ts, step: 60, down, series: [{ ts: ts - 3000, v: 1 }, { ts: ts - 60, v: 2 }] })},
    { title: 'CPU', lines: [{ field: 'v', name: '' }], show: String, ticks: niceNumbers, least: 1 })`);
  for (const id of ['lane', 'bars', 'lines']) {
    const html = p.$(id).innerHTML;
    assert.equal((html.match(/<rect class="pause hatched"/g) || []).length, 1, id);
    assert.match(html, said, id);
    assert.ok(+html.match(/class="pause hatched"[^>]* width="([\d.]+)"/)[1] >= 3, id);
  }
  assert.match(p.$('bars').innerHTML, /sw-pause"><\/i>Dashboard off/);
  p.run(`RES = { ts: ${ts}, hours: 3, step: 60, down: ${JSON.stringify(down)}, series: [], limits: {}, peaks: {} }; drawResources()`);
  assert.match(p.$('resNote').innerHTML, /Dashboard off/);
});

test('the grey of a ping lane has a name in the legend, and where the lane is pointed at', () => {
  const html = readFileSync(new URL('../templates/index.html', STATIC), 'utf8');
  assert.match(html, /pg-k-range"><\/i><span data-i18n="pg\.range">/);
  assert.match(html, /id="pgPauseKey" class="hidden"/);
  const p = openPage();
  const x = pingTarget({ series: [{ ts: 1789999000, med: 60, avg: 61, max: 70, min: 50, p95: 68, jitter: 2, sent: 6, lost: 0 }] });
  p.run("LANG = 'en'; PING = { ts: 1790000000, hours: 1, step: 60, interval: 10, targets: [] }");
  p.run('var told = []; pingHover = (el, ax, series, pauses, say) => series.forEach((s) => told.push(say(s)))');
  p.$('lane').clientWidth = 600;
  p.run(`drawPingLane($('lane'), ${JSON.stringify(x)})`);
  assert.ok(p.run("told[0].some((r) => r[0] === 'pg-k-range' && r[2] === 'fastest – slowest')"));
});

test('without fresh data for 45 s the ping lanes are last known and grey, and recover', async () => {
  const p = openPage();
  const target = pingTarget({ state: { level: 'bad', why: 'loss', value: 16.7, loss: 16.7, loss_level: 'bad' } });
  const answer = { ts: 1790000000, hours: 6, step: 120, interval: 10, targets: [target], down: [] };
  p.run("LANG = 'en'; TAB = 'overview'");
  p.later(1790000000 * 1000 - p.run('Date.now()'));
  const [first] = await p.asked('loadPing()');
  await first.reply(answer);
  const html = () => p.$('ovPing').innerHTML;
  assert.match(html(), /pg-s-bad/);
  p.later(30000);
  const [failed] = await p.asked('loadPing()');
  await failed.reply({}, 500);
  assert.match(html(), /pg-s-bad/);                      // half a minute old is still now
  /* The next request never comes back; the clock of the page notices. */
  const [hangs] = await p.asked('loadPing()');
  p.later(16000);
  p.intervals.filter((i) => i.ms === 5000).forEach((i) => i.f());
  assert.match(html(), /pg-s-unknown[^>]*title="Losing packets"[^>]*>.*last known, \d\d:\d\d/s);
  assert.doesNotMatch(html(), /pg-(s|c)-(bad|warn|ok)/);
  assert.doesNotMatch(html(), /s ago/);
  p.later(86400000);
  p.run('drawPing()');
  assert.match(html(), /last known, \d+ \w+, \d\d:\d\d/);
  await hangs.reply(answer);
  assert.match(html(), /pg-s-bad/);
  assert.doesNotMatch(html(), /last known/);
});

/* ================= 1.9.5: the search and the complaint each remember their own ================= */

const LOG_ROW = (ip, name, when = '2026-12-18 14:20') => ({ when, ip, kind: 'dns', name, type: 'A', rcode: 'NOERROR', proxied: true, count: 1 });
const PROFILE = (ip) => ({ view: 'ip', ip, totals: { first_when: '2026-12-17 09:00', last_when: '2026-12-18 14:20' },
  heat: { days: [], cells: [] }, names_total: 2, names: [
    { name: 'cdn.example.net', site: 'example.net', dns: 1, conn: 0, ours: 1, upstream: 0, failed: 0, first_when: '2026-12-17 09:00', last_when: '2026-12-18 14:20' }] });
const ROWS = (ip, more) => ({ view: 'rows', rows: [LOG_ROW(ip, 'cdn.example.net')], total: 300, prev: null, next: { after: 7, offset: 100 }, ...more });
const COMPLAINT = (ip, from = '2026-12-17 14:10', to = '2026-12-17 14:30') => ({ view: 'complaint', ip, at_when: '2026-12-17 14:20:00',
  from_when: from, to_when: to, window: 600, around: { before: '2026-12-17 13:00', after: '' },
  findings: [{ level: 'bad', code: 'silent', text: { en: 'silent', fa: 'ساکت' }, fix: { en: 'x', fa: 'x' } }],
  totals: { dns: 1, ours: 1, conn: 0, failed: 0 }, dots: [[0, 'dns', true, false]],
  rows: [LOG_ROW(ip, 'other.example.org', '2026-12-17 14:20')], rows_total: 1 });

/** Logs with `ip`'s profile in the search view and `other`'s complaint in its own. */
async function bothViews(order = ['search', 'complaint']) {
  const L = openLogs();
  await L.open('logs');
  await L.pending('/api/activity/now').reply({ ips: [], names: [], rows: [] });
  const asked = async () => { const r = L.pending('/api/activity/search'); assert.ok(r, 'a search was asked for'); return r; };
  const does = {
    search: async (ip = '192.0.2.2') => {
      await L.press({ lgModeBtn: 'search' });
      L.$('lgQ').value = ip;
      L.$('lgForm').listeners.submit[0]({ preventDefault() {} });
      await L.settle();
    },
    complaint: async (ip = '192.0.2.3') => {
      await L.press({ lgModeBtn: 'complaint' });
      L.$('lgCIp').value = ip;
      L.$('lgCAt').value = '2026-12-17T14:20';
      L.$('lgCForm').listeners.submit[0]({ preventDefault() {} });
      await L.settle();
    },
  };
  const done = (result) => ({ id: 'J', done: true, progress: [1, 1], result });
  for (const what of order) {
    await does[what]();
    await (await asked()).reply(done(what === 'search' ? PROFILE('192.0.2.2') : COMPLAINT('192.0.2.3')));
  }
  let copied = null;
  L.run('navigator').clipboard = { writeText: async (s) => { copied = s; } };
  L.run('window').isSecureContext = true;
  const job = (id) => L.requests.findLast((r) => r.path === `/api/activity/jobs/${id}`);
  return { ...L, asked, does, done, job, copied: () => copied, exported: () => L.pending('/api/activity/export') };
}

for (const order of [['search', 'complaint'], ['complaint', 'search'], ['search', 'complaint', 'search']]) {
  test(`every button of a view acts on what that view shows (${order.join(', ')})`, async () => {
    const L = await bothViews(order);
    await L.press({ lgModeBtn: 'search' });
    /* The search view: its profile, a name in it, that name's rows. */
    await L.press({ lgCsv: '' }, '#lgSearchView');
    assert.deepEqual((({ view, ip }) => [view, ip])(L.exported().body), ['ip', '192.0.2.2']);
    await L.press({ lgPick: 'cdn.example.net' });
    const picked = await L.asked();
    assert.deepEqual((({ view, ip, domain }) => [view, ip, domain])(picked.body), ['rows', '192.0.2.2', 'cdn.example.net']);
    await picked.reply(L.done(ROWS('192.0.2.2')));
    await L.press({ lgCopy: '0' }, '#lgPicked');
    assert.match(L.copied(), /^2026-12-18 14:20\t192\.0\.2\.2\tdns\tcdn\.example\.net/);
    await L.press({ lgCsv: '' }, '#lgPicked');
    assert.deepEqual((({ view, ip, domain }) => [view, ip, domain])(L.exported().body), ['rows', '192.0.2.2', 'cdn.example.net']);
    /* The complaint view: the complaint, also with rows picked in the other. */
    await L.press({ lgModeBtn: 'complaint' });
    await L.press({ lgCopy: '0' }, '#lgComplaintView');
    assert.match(L.copied(), /^2026-12-17 14:20\t192\.0\.2\.3\tdns\tother\.example\.org/);
    await L.press({ lgCsv: '' }, '#lgComplaintView');
    assert.deepEqual((({ view, ip, at }) => [view, ip, at])(L.exported().body), ['complaint', '192.0.2.3', '2026-12-17T14:20']);
    /* Back: the next page of the picked rows, a range, a filter. */
    await L.press({ lgModeBtn: 'search' });
    await L.press({ lgPage: 'next' }, '#lgPicked');
    const next = await L.asked();
    assert.deepEqual((({ view, ip, after }) => [view, ip, after])(next.body), ['rows', '192.0.2.2', 7]);
    await next.reply(L.done(ROWS('192.0.2.2')));
    await L.press({ lgRange: '7d' });
    const week = await L.asked();
    assert.deepEqual((({ view, ip, range }) => [view, ip, range])(week.body), ['ip', '192.0.2.2', '7d']);
    await week.reply(L.done(PROFILE('192.0.2.2')));
    await L.press({ lgKind: 'dns' });
    const dns = await L.asked();
    assert.deepEqual([dns.body.view, dns.body.ip, dns.body.filters.kind], ['ip', '192.0.2.2', 'dns']);
  });
}

test('the pages, the archive and the CSV of a search are its own after a complaint', async () => {
  const L = await bothViews();
  await L.does.search('192.0.2.2 cdn.example.net');
  await (await L.asked()).reply(L.done(ROWS('192.0.2.2')));
  await L.does.complaint('192.0.2.4');
  await (await L.asked()).reply(L.done(COMPLAINT('192.0.2.4')));
  await L.press({ lgModeBtn: 'search' });
  await L.press({ lgPage: 'next' }, '#lgSearchView');
  const next = await L.asked();
  assert.deepEqual([next.body.view, next.body.ip, next.body.after], ['rows', '192.0.2.2', 7]);
  await next.reply(L.done(ROWS('192.0.2.2')));
  await L.does.search('cdn.example.net');
  await (await L.asked()).reply(L.done({ view: 'domain', domain: 'cdn.example.net', archived: 2, totals: { names: 0, ips: 0 }, ips: [], names: [], timeline: [] }));
  assert.match(L.$('lgOut').innerHTML, /data-lg-arch/);
  await L.does.complaint('192.0.2.4');
  await (await L.asked()).reply(L.done(COMPLAINT('192.0.2.4')));
  await L.press({ lgModeBtn: 'search' });
  await L.press({ lgArch: '1' }, '#lgSearchView');
  const arch = await L.asked();
  assert.deepEqual([arch.body.view, arch.body.domain, arch.body.archive], ['domain', 'cdn.example.net', true]);
});

test('"seen before" checks the complaint shown at that time, whatever the form says by now', async () => {
  const L = await bothViews();
  L.$('lgCIp').value = '192.0.2.99';
  L.$('lgCSite').value = 'elsewhere.example';
  await L.press({ lgRecheck: '2026-12-17 13:00' }, '#lgComplaintView');
  const r = await L.asked();
  assert.deepEqual([r.body.ip, r.body.at, r.body.site], ['192.0.2.3', '2026-12-17T13:00', '']);
  assert.equal(L.$('lgCIp').value, '192.0.2.3');
});

test('a complaint for another address does not keep the site of the last one', async () => {
  const L = await bothViews();
  L.$('lgCSite').value = 'left.example';
  await L.press({ lgComplain: '192.0.2.2' }, '#lgSearchView');
  assert.deepEqual([L.$('lgCIp').value, L.$('lgCSite').value], ['192.0.2.2', '']);
  L.$('lgCSite').value = 'left.example';
  L.run("location.hash = '#logs/complaint/192.0.2.5/2026-12-17T14:20'");
  L.document.dispatchEvent({ type: 'sd:tab', detail: 'logs/complaint' });
  await L.settle();
  const r = await L.asked();
  assert.deepEqual([r.body.ip, r.body.site], ['192.0.2.5', '']);
});

test('a complaint typed into the search box leaves the search view as it was', async () => {
  const L = await bothViews(['search']);
  L.$('lgQ').value = '192.0.2.3 14:20';
  L.$('lgForm').listeners.submit[0]({ preventDefault() {} });
  await L.settle();
  const c = await L.asked();
  assert.equal(c.body.view, 'complaint');
  await c.reply(L.done(COMPLAINT('192.0.2.3')));
  assert.equal(L.run('location.hash'), '#logs/complaint/192.0.2.3/2026-12-18T14%3A20');
  await L.press({ lgModeBtn: 'search' });
  assert.equal(L.$('lgQ').value, '192.0.2.2');
  assert.match(L.$('lgOut').innerHTML, /192\.0\.2\.2/);
  assert.equal(L.run('location.hash'), '#logs/ip/192.0.2.2', 'the address is of what is shown');
  await L.press({ lgRange: '7d' });
  const r = await L.asked();
  assert.deepEqual([r.body.view, r.body.ip], ['ip', '192.0.2.2']);
});

test('a complaint does not interrupt a search, and each Cancel stops its own', async () => {
  const L = await bothViews([]);
  await L.does.search();
  await (await L.asked()).reply({ id: 'S', done: false, progress: [1, 3] });
  await L.does.complaint();
  await (await L.asked()).reply({ id: 'C', done: false, progress: [0, 0] });
  const cancels = () => L.requests.filter((r) => /\/cancel$/.test(r.path)).map((r) => r.path.split('/').at(-2));
  assert.deepEqual(cancels(), []);
  for (const out of ['lgOut', 'lgCOut']) assert.match(L.$(out).innerHTML, /Searching[^]*data-lg-stop/);
  await L.press({ lgStop: '1' }, '#lgComplaintView');
  assert.deepEqual(cancels(), ['C']);
  await L.press({ lgModeBtn: 'search' });
  await L.press({ lgStop: '1' }, '#lgSearchView');
  assert.deepEqual(cancels(), ['C', 'S']);
  /* Both are asked for until they are done, and each is drawn in its place. */
  await L.poll();
  await L.job('S').reply({ id: 'S', done: true, progress: [3, 3], result: { ...PROFILE('192.0.2.2'), cancelled: true } });
  await L.job('C').reply({ id: 'C', done: true, progress: [1, 1], result: COMPLAINT('192.0.2.3') });
  assert.match(L.$('lgOut').innerHTML, /Cancelled[^]*192\.0\.2\.2/);
  assert.match(L.$('lgCOut').innerHTML, /192\.0\.2\.3/);
  for (const out of ['lgOut', 'lgCOut']) assert.doesNotMatch(L.$(out).innerHTML, /Searching/);
});

test('Cancel pressed before the server has named the search still stops it', async () => {
  const L = await bothViews([]);
  await L.does.search();
  await L.press({ lgStop: '1' }, '#lgSearchView');
  await (await L.asked()).reply({ id: 'S', done: false, progress: [0, 3] });
  assert.ok(L.requests.some((r) => r.path === '/api/activity/jobs/S/cancel'));
});

test('a search that failed stays failed in the other language, and a range tries it again', async () => {
  const L = await bothViews();
  await L.does.search('192.0.2.7');
  await (await L.asked()).reply({ detail: { en: 'the disk is gone', fa: 'دیسک رفته' } }, 500);
  assert.match(L.$('lgOut').innerHTML, /the disk is gone/);
  L.run("LANG = 'fa'");
  L.document.dispatchEvent({ type: 'sd:redraw' });
  assert.match(L.$('lgOut').innerHTML, /دیسک رفته/);
  assert.doesNotMatch(L.$('lgOut').innerHTML, /192\.0\.2\.2/, 'not the result of before');
  assert.match(L.$('lgCOut').innerHTML, /192\.0\.2\.3/, 'the complaint is still there');
  await L.press({ lgRange: 'yesterday' });
  assert.equal((await L.asked()).body.ip, '192.0.2.7');
});

test('a change of language while it searches keeps the search and its Cancel', async () => {
  const L = await bothViews();
  await L.does.search('192.0.2.7');
  await (await L.asked()).reply({ id: 'S', done: false, progress: [1, 3] });
  L.run("LANG = 'fa'");
  L.document.dispatchEvent({ type: 'sd:redraw' });
  assert.match(L.$('lgOut').innerHTML, /در حال جست‌وجو… ۱\/۳[^]*data-lg-stop/);
  await L.press({ lgPick: 'cdn.example.net' });
  assert.equal(L.pending('/api/activity/search'), undefined, 'no names to pick yet');
});

test('Search after a complaint was opened first shows what is there before a search', async () => {
  const L = openLogs();
  await L.open('logs/complaint/192.0.2.3/2026-12-17T14:20');
  await L.pending('/api/activity/search').reply({ id: 'C', done: true, progress: [1, 1], result: COMPLAINT('192.0.2.3') });
  assert.equal(L.pending('/api/activity/now'), undefined);
  await L.press({ lgModeBtn: 'search' });
  assert.match(L.$('lgOut').innerHTML, /state-loading/);
  await L.pending('/api/activity/now').reply({ ips: [], names: [], rows: [LOG_ROW('192.0.2.8', 'cdn.example.net')] });
  assert.match(L.$('lgOut').innerHTML, /Newest rows[^]*192\.0\.2\.8/);
});

test('emptying the box while it searches stops the search', async () => {
  const L = await bothViews([]);
  await L.does.search();
  await (await L.asked()).reply({ id: 'S', done: false, progress: [0, 3] });
  L.$('lgQ').value = '';
  L.$('lgQ').listeners.search[0]({});
  await L.settle();
  assert.ok(L.requests.some((r) => r.path === '/api/activity/jobs/S/cancel'));
  await L.poll();
  assert.equal(L.job('S'), undefined, 'nobody asks for it any more');
});

test('a profile of "today" left open past midnight still leads to the rows of its day', async () => {
  const L = await bothViews();
  await L.press({ lgModeBtn: 'search' });
  L.later(9 * 3600e3);                                       // 00:30 the next day on the server
  await L.press({ lgPick: 'cdn.example.net' });
  const { range, from, to, ip } = (await L.asked()).body;
  assert.deepEqual([range, from, to, ip], ['custom', '2026-12-18T00:00', '2026-12-19T00:00', '192.0.2.2']);
});

/* ================= 1.9.5: one rule for times ================= */

test('a complaint names its day, and both days over midnight', async () => {
  const L = await bothViews();
  const html = L.$('lgCOut').innerHTML;
  assert.match(html, /<h2>What the log says[^]*?2026-12-17 14:10 – 14:30/, 'the heading');
  assert.match(html, /2026-12-17 14:10 – 14:30<\/span> · each mark/, 'the strip');
  assert.match(html, /Last seen before: <button[^>]*>2026-12-17 13:00</);
  assert.match(html, /<span class="lg-min">2026-12-17 14:20<\/span>/, 'its rows');
  await L.does.complaint('192.0.2.3');
  await (await L.asked()).reply(L.done(COMPLAINT('192.0.2.3', '2026-12-17 23:50', '2026-12-18 00:10')));
  assert.match(L.$('lgCOut').innerHTML, /2026-12-17 23:50 – 2026-12-18 00:10<\/span> · each mark/);
});

test('Logs: only the time for today in lists, the date too for older days, rows found in full', async () => {
  const L = openLogs();
  await L.open('logs');
  await L.pending('/api/activity/now').reply({ ips: [], names: [], rows: [
    LOG_ROW('192.0.2.8', 'a.example.net', '2026-12-18 14:20'), LOG_ROW('192.0.2.8', 'b.example.net', '2026-12-17 23:59'),
    { when: '2026-12-18 14:20:05', ip: '192.0.2.8', kind: 'conn', name: 'c.example.net', result: 'ok', down: 1, up: 1, seconds: 1 }] });
  const now = L.$('lgOut').innerHTML;
  assert.match(now, /<span class="lg-min" title="2026-12-18 14:20 · DNS answers are counted by the minute" data-time="2026-12-18 14:20">\u206614:20\u2069</);
  assert.match(now, />\u20662026-12-17 23:59\u2069</);
  assert.match(now, /<span title="2026-12-18 14:20:05" data-time="2026-12-18 14:20:05">\u206614:20:05\u2069</);
  /* First and last seen in a profile; the rows of a search. */
  const P = await bothViews(['search']);
  const cells = [...P.$('lgOut').innerHTML.matchAll(/<td dir="ltr" title="([^"]+)" data-time="[^"]+">([^<]+)</g)].map((m) => [m[1], m[2]]);
  assert.deepEqual(cells, [['2026-12-17 09:00', '\u20662026-12-17 09:00\u2069'], ['2026-12-18 14:20', '\u206614:20\u2069']]);
  await P.does.search('192.0.2.2 cdn.example.net');
  await (await P.asked()).reply(P.done(ROWS('192.0.2.2')));
  assert.match(P.$('lgOut').innerHTML, /<span class="lg-min">2026-12-18 14:20<\/span>/);
});

test('the feeds and the tables under the charts date the rows of another day', async () => {
  const p = openPage();
  p.run("LANG = 'en'; TAB = 'overview'");
  const old = { ...row(1), date: '2026-12-17', time: '23:59:58' }, fresh = { ...row(2), date: '2026-12-18', time: '15:29:58' };
  p.run(`feedRows.push(${JSON.stringify(old)}, ${JSON.stringify(fresh)}); redrawFeed(); drawOvFeed(); renderClientRows(feedRows)`);
  for (const id of ['feedBody', 'ovFeed', 'dbgProxied']) {
    const html = p.$(id).innerHTML;
    assert.match(html, /<td title="2026-12-17 23:59:58" data-time="2026-12-17 23:59:58">\u20662026-12-17 23:59:58\u2069<\/td>/, id);
    assert.match(html, /<td title="2026-12-18 15:29:58" data-time="2026-12-18 15:29:58">\u206615:29:58\u2069<\/td>/, id);
  }
  /* 24 hours cover two days, a week has today in it. */
  const now = p.run('Date.now() / 1000');
  const bars = [{ ts: now - 20 * 3600, conns: 1, from: 1, to: 1, problems: 0 }, { ts: now, conns: 1, from: 1, to: 1, problems: 0 }];
  const table = p.run(`chartTable(${JSON.stringify(bars)})`);
  assert.match(table, />\u20662026-12-17 19:30\u2069</);
  assert.match(table, /<td title="2026-12-18 15:30" data-time="2026-12-18 15:30">\u206615:30\u2069</);
});

test("at the server's midnight what is on the page gets its date, once, and nothing is read", async () => {
  const shown = [new Element(), new Element()];
  shown[0].dataset.time = '2026-12-18 15:29:58';
  shown[1].dataset.time = '2026-12-17 14:20';
  const p = openPage({ all: { '[data-time]': shown } });
  const look = () => p.intervals.filter((i) => i.ms === 30000).forEach((i) => i.f());
  shown[0].textContent = 'as drawn';
  look();
  assert.equal(shown[0].textContent, 'as drawn', 'not on the same day');
  p.later(8.4 * 3600e3);                                     // 23:54
  look();
  assert.equal(shown[0].textContent, 'as drawn');
  p.later(600e3);                                            // 00:04
  assert.deepEqual((await p.asked(look)).map((r) => r.path), []);
  assert.deepEqual(shown.map((e) => e.textContent), ['\u20662026-12-18 15:29:58\u2069', '\u20662026-12-17 14:20\u2069']);
  shown[0].textContent = 'as drawn again';
  look();
  assert.equal(shown[0].textContent, 'as drawn again', 'once');
});

/* ================= 1.9.5: not known yet is not empty ================= */

const DOMAINS = (more) => ({ entries: [], error: '', duplicates: [], invalid: [], redundant: [], ...more });

test('the domain list says it is empty only when the server says so', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const body = () => p.$('allowBody').innerHTML;
  assert.doesNotMatch(body(), /list is empty/);
  const [first] = await p.asked('loadAllow()');
  assert.match(body(), /state-loading/);
  p.run('redrawAll()');
  assert.match(body(), /state-loading/);
  await first.reply({ detail: 'cannot read the list' }, 500);
  assert.match(body(), /state-error[^]*cannot read the list/);
  p.$('allowFilter').value = 'x';
  p.run('renderAllow()');
  assert.match(body(), /cannot read the list/, 'nor that no suffix matches');
  p.$('allowFilter').value = '';
  /* The server answers, but could not read the file. */
  const [bad] = await p.asked('loadAllow()');
  assert.match(body(), /state-loading/, 'trying again');
  await bad.reply(DOMAINS({ error: 'domains.txt: permission denied' }));
  assert.match(body(), /state-error[^]*permission denied/);
  assert.equal(p.$('allowCount').textContent, '');
  const [good] = await p.asked('loadAllow()');
  await good.reply(DOMAINS({ entries: [{ lineno: 1, suffix: 'a.example', comment: '' }] }));
  assert.match(body(), /a\.example/);
  /* Read before and not now: the list stays, with the reason above it. */
  const [again] = await p.asked('loadAllow()');
  await again.reply({ detail: 'gone' }, 500);
  assert.match(body(), /a\.example/);
  assert.match(p.$('allowIssues').innerHTML, /gone/);
  const [none] = await p.asked('loadAllow()');
  await none.reply(DOMAINS());
  assert.match(body(), /The list is empty: nothing goes through this server/);
  assert.doesNotMatch(p.$('allowIssues').innerHTML, /gone/);
});

test('the groups are loading, then unreadable, before they are none', async () => {
  const p = openPage({ dom: true });
  p.run("LANG = 'en'");
  const body = (re) => assert.match(p.$('allowBody').innerHTML, re);
  const [a] = await p.asked('loadAllow()');
  body(/state-loading/);
  await a.reply({ detail: 'no' }, 500);
  body(/state-error/);
  const [b] = await p.asked('loadAllow()');
  await b.reply(DOMAINS({ error: 'permission denied' }));
  body(/state-error[^]*permission denied/);
  assert.equal(p.$('dlBar').classList.contains('hidden'), true);
  const [c] = await p.asked('loadAllow()');
  await c.reply(DOMAINS({ entries: [{ lineno: 1, suffix: 'a.example', comment: '', group: '' }] }));
  assert.equal(p.$('dlSays').textContent, 'No groups defined yet.');
  assert.equal(p.$('dlOff').classList.contains('hidden'), true, 'nothing is switched off');
  assert.doesNotMatch(p.$('allowBody').innerHTML, /dl-g/, 'a list without groups is a flat one');
});

test('the feed says "nothing yet" only after it was read, and names a filter that hides all', async () => {
  const p = openPage();
  p.run("LANG = 'en'; TAB = 'overview'; redrawFeed(); drawOvFeed()");
  for (const id of ['feedBody', 'ovFeed']) assert.match(p.$(id).innerHTML, /state-loading/, id);
  p.streams.at(-1).fire('error');                            // no stream: not loading for ever
  for (const id of ['feedBody', 'ovFeed']) assert.match(p.$(id).innerHTML, /state-error[^]*Cannot reach the dashboard/, id);
  const [r] = await p.asked(() => p.streams.at(-1).fire('hello', { started: 7, seq: 0 }));
  await r.reply({ detail: 'no feed' }, 500);
  for (const id of ['feedBody', 'ovFeed']) assert.match(p.$(id).innerHTML, /state-error[^]*no feed/, id);
  /* A row that the stream brings takes the place of the reason. */
  p.streams.at(-1).fire('feed', [row(3)]);
  assert.match(p.$('feedBody').innerHTML, /n3\.example/);
  assert.doesNotMatch(p.$('feedBody').innerHTML, /no feed/);
  p.$('fSni').value = 'nowhere';
  p.run('redrawFeed()');
  assert.match(p.$('feedBody').innerHTML, /matches these filters/);
  const q = await feeding();
  q.run("LANG = 'en'");
  q.$('fClear').fire('click');
  assert.match(q.$('feedBody').innerHTML, /nothing yet/);
});

test('"A client, live" speaks of no client before one is watched, and does not load for ever', async () => {
  const p = openPage();
  p.run("LANG = 'en'; redrawAll()");
  assert.match(p.$('dbgProxied').innerHTML, /Type an address and press Watch/);
  const [w] = await p.asked("dbgLoad('192.0.2.10')");
  assert.match(p.$('dbgProxied').innerHTML, /state-loading/);
  await w.reply({ detail: 'not now' }, 500);
  assert.match(p.$('dbgProxied').innerHTML, /state-error[^]*not now/);
  const n = await p.asked("dbgLoad('192.0.2.10')");
  assert.equal(n.length, 1);
  await p.asked(() => p.$('dbgStop').fire('click'));
  assert.doesNotMatch(p.$('dbgProxied').innerHTML, /state-loading/);
});

/* ================= 1.9.5: one rule for help ================= */

const TEMPLATES = ['_panels.html', '_logs.html', 'index.html', 'activity.html']
  .map((f) => [f, readFileSync(new URL(`../templates/${f}`, STATIC), 'utf8')]);
const TEXTS = Object.assign({}, ...['app.js', 'logs.js'].map((f) => {
  const src = readFileSync(new URL(f, STATIC), 'utf8'), i = src.indexOf('const STR = {');
  const indent = src.slice(src.lastIndexOf('\n', i) + 1, i);
  return vm.runInNewContext('(' + src.slice(src.indexOf('{', i), src.indexOf(`\n${indent}};`, i) + indent.length + 2) + ')');
}));

test('beside a title or a field stands one short line at most; the rest is behind a "?"', () => {
  let folded = 0;
  for (const [f, html] of TEMPLATES) {
    const buttons = [...html.matchAll(/\{\{ help\('(\w+)'\) \}\}/g)].map((m) => m[1]);
    const texts = [...html.matchAll(/<\w+ class="hint help-text hidden" id="(\w+)"/g)].map((m) => m[1]);
    assert.deepEqual([...buttons].sort(), [...texts].sort(), `${f}: each "?" has its text`);
    assert.equal(new Set(texts).size, texts.length);
    folded += texts.length;
    /* What is visible: a hint, or the line in one. */
    for (const [, key] of html.matchAll(/<p class="hint(?! help-text)[^"]*"[^>]*?>?(?:<span )?[^>]*?data-(?:i18n|i18n-html|lg)="([^"]+)"/g)) {
      for (const text of TEXTS[key]) assert.ok(text.length <= 110, `${f} ${key}: ${text.length} characters`);
    }
  }
  assert.ok(folded >= 16, folded);
  for (const key of ['lg.s.hotShort', 'allow.redHint', 'set.allowHelp', 'pg.everyShort', 'set.pairShort', 'lg.c.intro']) {
    for (const text of TEXTS[key]) assert.ok(text.length <= 110, `${key}: ${text.length}`);
  }
  /* The long ones are folded, in the templates or where they are drawn. */
  const all = TEMPLATES.map((x) => x[1]).join('') ;
  for (const key of ['pg.everyHelp', 'pg.setHelp', 'hc.help', 'set.pairHelp']) {
    assert.match(all, new RegExp(`help-text hidden"[^>]*>?(?:<p )?[^]{0,60}data-i18n="${key.replace('.', '\\.')}"`), key);
  }
  assert.match(readFileSync(new URL('logs.js', STATIC), 'utf8'), /helpText\('lgHotWhy', t\('lg\.s\.hotHint'\)\)/);
});

test('a "?" opens its text by a click, says so, and stays open while the panel is drawn again', async () => {
  const L = openLogs();
  await L.open('logs', { interfaces: ['eth0'], source: 'config' });
  const head = () => L.$('lgHead').innerHTML;
  assert.match(head(), /<button type="button" class="help-q" data-help="lgWhy" aria-controls="lgWhy" aria-expanded="false"[^>]*aria-label="What is this\?"/);
  assert.match(head(), /id="lgWhy" class="hint help-text hidden"/);
  const said = {}, toggled = [];
  L.$('lgWhy').classList = { add() {}, remove() {}, contains: () => false, toggle: (c, on) => toggled.push([c, on]) };
  const b = { dataset: { help: 'lgWhy' }, setAttribute: (k, v) => { said[k] = v; } };
  const click = () => L.document.dispatchEvent({ type: 'click', target: { closest: (sel) => (sel === '[data-help]' ? b : null) } });
  click();
  assert.deepEqual([toggled, said], [[['hidden', false]], { 'aria-expanded': 'true' }]);
  L.intervals.filter((i) => i.ms === 15000).forEach((i) => i.f());
  await L.settle();
  L.document.dispatchEvent({ type: 'sd:redraw' });
  assert.match(head(), /data-help="lgWhy" aria-controls="lgWhy" aria-expanded="true"/);
  assert.match(head(), /id="lgWhy" class="hint help-text"/);
  assert.match(head(), /id="lgDayWhy" class="hint help-text hidden"/, 'the other stays closed');
  click();
  L.document.dispatchEvent({ type: 'sd:redraw' });
  assert.match(head(), /id="lgWhy" class="hint help-text hidden"/);
});

/* ================= the other server's last test (1.9.5) ================= */
const PAIRED = { ...PEER, method: 'api',
  pairing: { port: 9443, scheme: 'http', hostname: 'h', public_ip: '', since: '1', added_allow: '' } };
const tested = (age, more = {}) => ({ ok: true, ssh: false, version: '1.9.4', reason: null,
  ts: Date.UTC(2026, 11, 18, 12) / 1000 - age, age_s: age, ...more });
/** Settings opened as the operator does; returns the requests that came of it. */
async function openPeerCard(p, test, peer = PAIRED) {
  const [req] = (await p.asked("TAB = 'pair'; document.listeners['sd:tab'].forEach((f) => { try { f({ detail: 'pair' }); } catch (e) {} })"))
    .filter((r) => r.path === '/api/settings');
  /* Its version is another card's question. */
  return (await p.asked(() => req.reply({ ...SETTINGS, peer: { ...peer, test } }))).filter((r) => r.path !== '/api/peer/update');
}
const READY = '/api/peer/ready';

test('the card of the other server says when it was tested, and is green for ten minutes', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const text = () => p.$('setPeerResult').innerHTML.replace(/<[^>]*>/g, '');
  assert.deepEqual(await openPeerCard(p, tested(180)), [], 'recent enough: nothing is asked');
  assert.match(p.$('setPeerResult').innerHTML, /alert ok/);
  assert.match(text(), /^Connected, version 1\.9\.4, 3 min ago$/);
  /* Left open: the age goes on, and the green ends. Nothing is asked. */
  p.later(8 * 60000);
  const again = await p.asked(() => p.intervals.forEach((i) => { if (i.ms === 30000) i.f(); }));
  assert.deepEqual(again.filter((r) => r.path === READY), []);
  assert.doesNotMatch(p.$('setPeerResult').innerHTML, /alert ok/);
  assert.match(text(), /version 1\.9\.4, 11 min ago/);
  p.run(`SET.peer.test = ${JSON.stringify(tested(120, { ok: false, version: null, reason: { en: 'refused', fa: 'رد' } }))}; drawPeerForm()`);
  assert.match(text(), /^Could not connect 2 min ago: refused$/);
  /* It did connect: the other one is too old. */
  p.run(`SET.peer.test = ${JSON.stringify(tested(120, { ok: false, version: '1.5.0', reason: { en: 'too old', fa: 'کهنه' } }))}; drawPeerForm()`);
  assert.match(text(), /^Tested 2 min ago: too old$/);
  p.run("LANG = 'fa'; drawPeerForm()");
  assert.match(text(), /۲ دقیقه پیش/);
});

test('the card tests the connection by itself, once, when it is opened and the last test is old', async () => {
  for (const old of [null, tested(601), tested(7200, { ok: false, reason: { en: 'x', fa: 'x' } })]) {
    const p = openPage();
    p.run("LANG = 'en'");
    const [ready, ...more] = await openPeerCard(p, old);
    assert.equal(ready.path, READY);
    assert.equal(more.length, 0, 'one request');
    assert.match(p.$('setPeerResult').innerHTML, /connecting/);
    /* The form is in use meanwhile, and stays as it is. */
    p.$('setPeerName').value = 'being typed';
    p.$('setPeerName').dispatchEvent({ type: 'input' });
    await ready.reply(tested(0));
    assert.equal(p.$('setPeerName').value, 'being typed');
    assert.match(p.$('setPeerResult').innerHTML, /Connected, version 1\.9\.4/);
  }
});

test('nothing is tested by itself where nothing is set, for the read-only account, or elsewhere', async () => {
  let p = openPage();
  assert.deepEqual(await openPeerCard(p, null, { ...PAIRED, enabled: false }), []);
  p = openPage();
  assert.deepEqual(await openPeerCard(p, null, { ...PAIRED, host: '' }), []);
  p = openPage({ body: { role: 'viewer' } });
  p.run("LANG = 'en'");
  assert.deepEqual(await openPeerCard(p, { ok: true, ts: 1, age_s: 7200 },
    PAIRED), []);
  assert.match(p.$('setPeerResult').innerHTML, /alert info.*2 h ago/);
  /* The settings are read for a change on trial while another place is open. */
  p = openPage();
  const [req] = await p.asked('loadSettings()');
  assert.deepEqual(await p.asked(() => req.reply({ ...SETTINGS, peer: { ...PAIRED, test: null } })), []);
});

test('a test that cannot be asked for says so, and is not asked for again at once', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const [ready] = await openPeerCard(p, null);
  await ready.reply({ detail: 'broken' }, 500);
  assert.match(p.$('setPeerResult').innerHTML, /could not be tested.*broken/s);
  p.run("TAB = 'overview'");
  assert.deepEqual((await openPeerCard(p, null)).filter((r) => r.path === READY), []);
});

test('the preview of a restore names the other server', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const [req] = await p.asked("planRestore('domains.txt.1')");
  await req.reply({ ok: true, blockers: [], warnings: [], diff: '', target: 'domains.txt.1', token: 't',
    restart_units: [], peer_reminder: { en: 'BRAVO is not changed', fa: 'x' } });
  assert.match(p.$('bkPlanOut').innerHTML, /alert info">BRAVO is not changed/);
});

test('after a pause the badge, the number and the Lost cell say that too little is measured', () => {
  const held = (next, more) => pingTarget({ state: { level: 'bad', why: 'loss', value: 0, loss: 0, loss_level: 'bad', loss_next: next, ...more } });
  const titles = (lang, x) => [...pingPage(lang, x).html.matchAll(/title="([^"]*)"/g)].map((m) => m[1]);
  let all = titles('en', held('ok'));
  assert.equal(all.length, 3);
  for (const title of all) assert.match(title, /Too little of the last 15 minutes .* whether this is over\./);
  for (const title of titles('en', held('warn'))) assert.match(title, /whether this is still critical\./);
  for (const title of titles('fa', held('ok'))) assert.match(title, /هنوز آن‌قدر اندازه گرفته نشده/);
  /* Slow is what counts, and the loss beside it waits: only its own cell says so. */
  all = titles('en', held('ok', { why: 'slow', value: 200 }));
  assert.deepEqual(all.map((title) => /Too little/.test(title)), [false, false, true]);
  assert.ok(titles('en', held(null)).every((title) => !/Too little/.test(title)));
});

/* 1.9.6, the activity log's small findings */
test('"(no site name)" in a profile asks for the rows without a name, with its filters', async () => {
  const L = await bothViews(['search']);
  await L.press({ lgModeBtn: 'search' });
  await L.press({ lgPick: '(no SNI)' });
  const none = await L.asked();
  assert.deepEqual([none.body.view, none.body.ip, none.body.domain, none.body.filters.no_name], ['rows', '192.0.2.2', '', true]);
  assert.equal(none.body.filters.kind, 'all');
  await none.reply(L.done(ROWS('192.0.2.2')));
  await L.press({ lgCsv: '' }, '#lgPicked');
  assert.equal(L.exported().body.filters.no_name, true, 'the CSV of the same rows');
  /* A name picked after it, and the search itself, are not of those rows. */
  await L.press({ lgPick: 'cdn.example.net' });
  assert.equal((await L.asked()).body.filters.no_name, undefined);
});

test('the head says what was not kept at the limit, and why today begins at midnight UTC', async () => {
  const L = openLogs();
  await L.open('logs', {
    losses: { any: true, kernel_drops: 1, dropped: 2, unwritten: 3, late: 4, not_kept: 66 },
    today: { basis: 'log', why: 'archived', since: '03:30', zone: '+0330' },
  });
  const head = () => L.$('lgHead').innerHTML;
  assert.match(head(), /5 rows over memory or not written, 4 late, 66 while recording was stopped/);
  assert.match(head(), /archived early/);
  assert.doesNotMatch(head(), /older version/);
  const M = openLogs();
  await M.open('logs', { today: { basis: 'log', why: 'old', since: '03:30', zone: '+0330' } });
  assert.match(M.$('lgHead').innerHTML, /begun by an older version/);
  assert.doesNotMatch(M.$('lgHead').innerHTML, /archived early/);
});

/* ================= 1.9.6: why an update failed ================= */

test('the Version card says in one line why an update failed, in both languages', async () => {
  const p = openPage();
  const why = { en: 'version 9.9.9 does not take the config', fa: 'نصب‌کننده می‌گوید: x' };
  const card = async (lang, run, more) => {
    p.run(`LANG = '${lang}'; UPD = null; UPD_WATCHING = false`);
    const [r] = await p.asked('loadUpdate()');
    await r.reply({ current: '1.9.6', latest: '1.9.7', newer: true, changes: [], run, checked_at: 1, ...more });
    return p.$('updOut').innerHTML;
  };
  const run = { version: '1.9.7', from: '1.9.6', result: 'failed', error: why.en, why, updated: 1, log: ['a line'] };
  let html = await card('en', run);
  assert.match(html, /Nothing was changed: 1\.9\.6 is still installed.*version 9\.9\.9 does not take the config/s);
  assert.match(html, /takes a few minutes\. .*some seconds.*helpUpdate.*domain list.*are refused/s);
  assert.doesNotMatch(html, /about a minute/);
  html = await card('fa', run);
  assert.match(html, /چیزی تغییر نکرد.*نصب‌کننده می‌گوید: x/s);
  assert.doesNotMatch(html, /does not take/);
  html = await card('en', { ...run, result: 'rolled-back' });
  assert.match(html, /The version before, 1\.9\.6, is running again/);
  /* As 1.9.5 wrote it. */
  html = await card('fa', { ...run, why: undefined, error: 'the installer failed' });
  assert.match(html, /<bdi>the installer failed<\/bdi>/);
  /* A mistake in config.ini is said above the field to confirm, and does not take it away. */
  html = await card('en', null, { config_problem: { en: 'config.ini does not load', fa: 'x' } });
  assert.match(html, /alert warn"><bdi>config\.ini does not load.*id="updConfirm"/s);
  html = await card('fa', null, { newer: false, error: { en: 'GitHub cannot be reached', fa: 'GitHub در دسترس نیست' } });
  assert.match(html, /<bdi>GitHub در دسترس نیست<\/bdi>/);
});

test('Blocked ports says why it stopped or cannot run in the language of the page', () => {
  const p = openPage();
  p.run("LANG = 'fa'");
  p.run(`renderPortwatch(${JSON.stringify({ running: false, available: false, config_enabled: true, rows: [],
    unavailable_reason: { en: 'tcpdump not installed', fa: 'نصب نیست' }, error: { en: 'capture stopped', fa: 'متوقف شد' } })})`);
  assert.match(p.$('pwOut').innerHTML, /نصب نیست.*متوقف شد/s);
  assert.doesNotMatch(p.$('pwOut').innerHTML, /object Object|tcpdump not installed/);
  /* tcpdump's own words have no translation. */
  p.run(`renderPortwatch(${JSON.stringify({ running: false, available: true, config_enabled: true, rows: [], error: 'eth9: no such device' })})`);
  assert.match(p.$('pwOut').innerHTML, /eth9: no such device/);
});

/* ================= 1.9.6: a time leads to Logs ================= */

/** An open page that knows which days the log has: 1 to 18 December, UTC. */
function knowingDays(opts) {
  const p = openPage(opts);
  p.run("LANG = 'en'; LOG_DAYS = { from: '2026-12-01', days: Array.from({ length: 18 }, (_, i) => `2026-12-${String(i + 1).padStart(2, '0')}`) }");
  return p;
}
const linksOf = (html) => [...html.matchAll(/<a class="to-logs mono" href="([^"]*)" title="([^"]*)" data-time="([^"]*)">/g)]
  .map((m) => [decodeURIComponent(m[1].replace(/&amp;/g, '&')), m[2]]);

test('the history of the events is sorted by their ends, so each row says its end', () => {
  const p = knowingDays();
  const ended = p.run('Date.now() / 1000') - 3600, began = ended - 3 * 86400;
  p.run(`EVENTS = { enabled: true, open: [], recent: [
    { id: 1, severity: 'info', started_at: ${ended}, fingerprint: 'x', subject: 'a', detail_en: '' },
    { id: 2, severity: 'info', started_at: ${began}, resolved_at: ${ended}, fingerprint: 'y', subject: 'b', detail_en: '' }] }; renderEvents()`);
  const [open, over] = p.$('evHistory').innerHTML.split('</tr>');
  assert.doesNotMatch(open, /until/);
  assert.ok(over.includes(`>until ${p.run(`timeSpan(fullTime(${ended}))`)}</span>`), over);
});

test('a time in a list leads to Logs at that moment: a complaint with an address, a slice without', () => {
  const p = knowingDays();
  const row = { seq: 1, date: '2026-12-17', time: '14:20:05', client_ip: '192.0.2.7', sni: 'a.example', origin_ip: '198.51.100.1', duration: 1 };
  for (const cell of [`rowTimeCell(${JSON.stringify(row)})`, `feedRowHtml(${JSON.stringify(row)}, true)`, `dbgProxiedRow(${JSON.stringify(row)}, true)`]) {
    const [[href, title]] = linksOf(p.run(cell));
    assert.equal(href, '#logs/complaint/192.0.2.7/2026-12-17T14:20', cell);
    assert.match(title, /^2026-12-17 14:20:05 · Check .192\.0\.2\.7. around this time in Logs$/, cell);
  }
  const at = p.run('Date.now() / 1000') - 3600;       // 14:30 on the server
  p.run(`EVENTS = { enabled: true, open: [], recent: [{ severity: 'info', started_at: ${at}, fingerprint: 'x', subject: 'a', detail_en: '' }] }; renderEvents()`);
  p.run(`AUDIT = { history_enabled: true, entries: [{ ts: ${at}, actor: 'admin', action: 'add', outcome: 'ok', target: 'a.example' }] }; renderAudit()`);
  p.run(`renderUnproxied({ client_ip: '192.0.2.7', unproxied: [
    { first_seen: ${at - 86400}, client_seen: ${at}, name: 'a.example', count: 1, qtypes: ['A'] },
    { first_seen: ${at}, name: 'b.example', count: 1, qtypes: ['A'] }] })`);
  assert.equal(linksOf(p.$('evHistory').innerHTML)[0][0], '#logs/q/2026-12-18 14:30');
  assert.match(linksOf(p.$('auBody').innerHTML)[0][1], /every address$/);
  /* The time shown is the name's, whoever asked first; Logs opens where this
     client did. Not known: no link, rather than one to nothing. */
  const asked = linksOf(p.$('dbgUnproxied').innerHTML);
  assert.deepEqual(asked.map((l) => l[0]), ['#logs/complaint/192.0.2.7/2026-12-18T14:30']);
  assert.match(asked[0][1], /^2026-12-17 14:30:00/);
  /* The Overview's latest connections are the same rows. */
  p.run(`TAB = 'overview'; feedRows.push(${JSON.stringify(row)}); drawOvFeed()`);
  assert.equal(linksOf(p.$('ovFeed').innerHTML).length, 1);
});

test('no dead link: not for the read-only account, a day the log does not have, or a time without a date', () => {
  const cell = (p, full) => p.run(`timeTd('${full}', { ip: '192.0.2.7' })`);
  const p = knowingDays();
  assert.match(cell(p, '2026-12-01 12:00:00'), /to-logs/);
  assert.doesNotMatch(cell(p, '2026-11-30 12:00:00'), /to-logs/);
  assert.doesNotMatch(cell(p, '14:20:05'), /to-logs/);
  /* The log's days are of UTC: 02:00 here is still the 18th, 05:00 is the 19th. */
  assert.match(cell(p, '2026-12-19 02:00:00'), /to-logs/);
  assert.doesNotMatch(cell(p, '2026-12-19 05:00:00'), /to-logs/);
  p.run('LOG_DAYS = null');
  assert.doesNotMatch(cell(p, '2026-12-17 12:00:00'), /to-logs/);
  assert.doesNotMatch(cell(knowingDays({ body: { role: 'viewer' } }), '2026-12-17 12:00:00'), /to-logs/);
  /* The header names thirty days; of the older ones, all since the first. */
  p.run("LOG_DAYS = { from: '2026-10-01', days: Array.from({ length: 30 }, (_, i) => `2026-12-${String(i + 1).padStart(2, '0')}`) }");
  assert.match(cell(p, '2026-10-15 12:00:00'), /to-logs/);
  assert.doesNotMatch(cell(p, '2026-09-15 12:00:00'), /to-logs/);
});

test('a bar of the traffic table leads to its own stretch of time, if the log can show that much', () => {
  const p = knowingDays();
  const at = (full) => Date.parse(full.replace(' ', 'T') + ':00Z') / 1000 - 12600;
  const bar = (from, to) => linksOf(p.run(`barTimeCell(${at(from)}, ${at(to)})`)).map((l) => l[0])[0];
  assert.equal(bar('2026-12-17 14:20', '2026-12-17 14:40'), '#logs/q/2026-12-17 14:20-14:40');
  assert.equal(bar('2026-12-17 22:00', '2026-12-18 00:00'), '#logs/q/2026-12-17 22:00 – 2026-12-18 00:00');
  assert.equal(bar('2026-12-17 00:00', '2026-12-17 12:00'), undefined, 'longer than a search of every address may be');
  p.run("TRAFFIC = { client_ip: '192.0.2.7' }");
  assert.equal(bar('2026-12-17 14:20', '2026-12-17 14:40'), '#logs/complaint/192.0.2.7/2026-12-17T14:30?w=600');
  assert.equal(bar('2026-12-17 14:00', '2026-12-17 15:00'), '#logs/complaint/192.0.2.7/2026-12-17T14:30?w=1800');
  /* Longer than a complaint check looks: all of the address in just that time. */
  assert.equal(bar('2026-12-17 14:00', '2026-12-17 17:00'), '#logs/ip/192.0.2.7?r=custom&from=2026-12-17T14:00&to=2026-12-17T17:00');
  assert.match(p.run(`barTimeCell(${at('2026-12-17 14:00')}, ${at('2026-12-17 17:00')})`), /Everything of .192\.0\.2\.7. in this bar/);
  /* Whatever the length of a bar, all of it is looked at. */
  for (let min = 5; min <= 720; min += 5) {
    const from = at('2026-12-17 08:05'), to = from + min * 60;
    const href = linksOf(p.run(`barTimeCell(${from}, ${to})`))[0][0];
    const c = /complaint\/[^/]+\/(\S+)\?w=(\d+)$/.exec(href), r = /from=(\S+)&to=(\S+)$/.exec(href);
    const [a, b] = c ? [at(c[1].replace('T', ' ')) - c[2], at(c[1].replace('T', ' ')) + +c[2]] : [at(r[1].replace('T', ' ')), at(r[2].replace('T', ' '))];
    assert.ok(a <= from && b >= to, `${min} min: ${href}`);
  }
  p.run('TRAFFIC = null');
  assert.match(p.run(`chartTable([{ ts: ${at('2026-12-17 14:20')}, end: ${at('2026-12-17 14:40')}, from: 1, to: 1, conns: 1, problems: 0 }])`), /href="#logs\/q\//);
});

test('which days the log has is asked for once, and again when one came or went', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const status = (more) => p.asked(`renderStatus({ activity: ${JSON.stringify({ days_kept: 18, recording: true, ...more })} })`);
  const [h] = await status();
  assert.equal(h.path, '/api/activity/header');
  await h.reply({ kept: { from: '2026-12-01' }, sizes: [{ day: '2026-12-18' }] });
  assert.deepEqual(await status(), []);
  const [failing] = await status({ days_kept: 17 });
  await failing.reply({ detail: 'busy' }, 500);
  assert.equal((await status({ days_kept: 17 })).length, 1, 'a failure is tried again');
  assert.deepEqual(await status({ days_kept: 0 }), [], 'an empty log needs no question');
  assert.equal(p.run('LOG_DAYS'), null);
  const viewer = openPage({ body: { role: 'viewer' } });
  assert.deepEqual(await viewer.asked("renderStatus({ activity: { recording: true } })"), []);
});

/** What the box of Logs makes of a text: the request it sends. */
async function boxAsks(text, more) {
  const L = openLogs();
  await L.open('logs/settings', { role: 'logs', ...more });
  L.$('lgQ').value = text;
  L.$('lgForm').listeners.submit[0]({ preventDefault() {} });
  await L.settle();
  const s = L.requests.find((r) => r.path === '/api/activity/search');
  return s && s.body;
}

test('the search box takes any time as the page shows it', async () => {
  const slice = async (text) => { const b = await boxAsks(text); return b && [b.view, b.from, b.to]; };
  const around = ['slice', '2026-12-17T14:05', '2026-12-17T14:35'];
  for (const text of ['2026-12-17 14:20', '2026-12-17 14:20:05', '\u20662026-12-17 14:20:05\u2069', '\u200e2026-12-17\u00a014:20:05\u200f',
    '۲۰۲۶-۱۲-۱۷ ۱۴:۲۰:۰۵', '٢٠٢٦-١٢-١٧ ١٤:٢٠', '2026-12-17T14:20:05', '2026/12/17 14:20', '17 Dec 2026, 14:20', '17 Dec 14:20', '۱۷ دسامبر، ۱۴:۲۰']) {
    assert.deepEqual(await slice(text), around, text);
  }
  /* The time alone is today's; a day in words without its year is the last one. */
  assert.deepEqual(await slice('\u206614:20:05\u2069'), ['slice', '2026-12-18T14:05', '2026-12-18T14:35']);
  assert.deepEqual(await slice('24 Dec 14:20'), ['slice', '2025-12-24T14:05', '2025-12-24T14:35']);
  assert.deepEqual(await slice('2026-12-17 14:20:05-14:40:10'), ['slice', '2026-12-17T14:20', '2026-12-17T14:40']);
  assert.deepEqual(await slice('2026-12-17 22:00 – 2026-12-18 00:00'), ['slice', '2026-12-17T22:00', '2026-12-18T00:00']);
  assert.deepEqual(await slice('2026-12-17 23:50-00:10'), ['slice', '2026-12-17T23:50', '2026-12-18T00:10']);
  const c = await boxAsks('\u2066192.0.2.10\u2069 \u20662026-12-17 14:20:05\u2069');
  assert.deepEqual([c.view, c.ip, c.at], ['complaint', '192.0.2.10', '2026-12-17T14:20']);
  /* What it did not take stays refused, and a name with digits stays a name. */
  for (const text of ['25:00', '14:61', '12 foo 14:20', '14:20:5']) assert.equal(await boxAsks(text), undefined, text);
  assert.equal((await boxAsks('7.example.com')).domain, '7.example.com');
  assert.equal((await boxAsks('may.example.com 14:20')).domain, 'may.example.com');
  for (const ip of ['2001:db8::7', '::1', '2001:db8:0:0:0:0:0:7']) assert.equal((await boxAsks(ip)).ip, ip);
});

test('a link with a time fills the form of Logs, says what it means, and runs', async () => {
  let L = openLogs();
  await L.open('logs/q/' + encodeURIComponent('2026-12-17 14:20-14:40'));
  assert.equal(L.$('lgQ').value, '2026-12-17 14:20-14:40');
  assert.match(L.$('lgSays').innerHTML, /Everything from .*14:20.* to .*14:40/);
  assert.equal(L.requests.filter((r) => r.path === '/api/activity/search').length, 1);
  L = openLogs();
  await L.open('logs/settings', { role: 'logs' });
  L.$('lgQ').value = '\u20662026-12-17 14:20:05\u2069';
  L.$('lgForm').listeners.submit[0]({ preventDefault() {} });
  assert.equal(decodeURIComponent(L.run('location.hash')), '#logs/q/2026-12-17 14:20:05', 'an address without invisible marks');
  L = openLogs();
  await L.open('logs/complaint/192.0.2.7/2026-12-17T14:20');
  assert.equal(L.$('lgCIp').value, '192.0.2.7');
  assert.equal(L.requests.find((r) => r.path === '/api/activity/search').body.at, '2026-12-17T14:20');
});

test('a range of times in the Persian line is one piece, in its own order', async () => {
  const L = openLogs('fa');
  await L.open('logs/settings', { role: 'logs' });
  L.$('lgQ').value = '192.0.2.10 2026-12-17';
  L.$('lgQ').listeners.input[0]();
  assert.match(L.$('lgSays').innerHTML, /\u20662026-12-17 00:00 – 2026-12-18 00:00\u2069/);
});

/* ================= 1.9.6: one way to ask, one way to say why not ================= */

test('every refusal is a sentence: no empty box, no page of a proxy, no English of the browser', async () => {
  for (const [lang, field, status, none] of [['en', /did not accept.*port/, /error 502/, /did not answer/], ['fa', /نپذیرفت.*port/, /خطای .*502/, /جواب نداد/]]) {
    const p = openPage();
    p.run(`LANG = '${lang}'; var why = null; const ask = () => api('/api/x').catch((e) => { why = e.message; })`);
    const said = async (body, code) => { const [r] = await p.asked('void ask()'); await r.reply(body, code); return p.run('why'); };
    assert.match(await said({ detail: [{ loc: ['body', 'port'], msg: 'Input should be a valid integer', type: 'int' }] }, 422), field);
    assert.match(await said('<html><h1>502 Bad Gateway</h1></html>', 502), status);
    assert.match(await said({ detail: {} }, 502), status);
    assert.match(await said('', 502), status);
    assert.equal(await said({ detail: 'busy' }, 409), 'busy');
    assert.equal(await said({ detail: { en: 'no', fa: 'نه' } }, 400), lang === 'en' ? 'no' : 'نه');
    p.run("fetch = () => Promise.reject(new TypeError('Failed to fetch'))");
    await p.asked('void ask()');
    assert.match(p.run('why'), none);
    assert.doesNotMatch(p.run('why'), /Failed to fetch/);
  }
  for (const f of ['app.js', 'logs.js']) assert.doesNotMatch(readFileSync(new URL(f, STATIC), 'utf8'), /function api\(|\bfetch\(/, f);
});

test('the ordinary answers of the one api(): JSON, text, a file, an ended session', async () => {
  const p = openPage();
  p.run('var got = []');
  for (const opts of ['undefined', '{ plain: true }', '{ raw: true }']) {
    const [r] = await p.asked(`void api('/api/x', ${opts}).then((x) => got.push(x))`);
    await r.reply({ a: 1 });
  }
  assert.equal(p.run('got[0].a'), 1);
  assert.equal(p.run('got[1]'), '{"a":1}');
  assert.equal(p.run('got[2].ok'), true);
});

/* ================= 1.9.6: lists say when they were read ================= */

const LISTS = [
  ['bk', 'backups', 'loadBackups()', { dir: '/b', backups: [] }, 'bkBody'],
  ['ev', 'events', 'loadEvents()', { enabled: true, open: [], recent: [] }, 'evHistory'],
  ['au', 'audit', 'loadAudit()', { history_enabled: true, entries: [] }, 'auBody'],
  ['reg', 'audit', 'loadRegistry()', { history_enabled: true, domains: [] }, 'regBody'],
  ['tr', 'traffic', 'loadTraffic()', { hours: 6, series: [], top_clients: [], top_snis: [], problem_rate: {} }, 'trClients'],
];

for (const [name, tab, load, answer, body] of LISTS) {
  test(`the list ${name} is loading, then says when it was read, and that it could not be read again`, async () => {
    const p = openPage();
    p.run(`LANG = 'en'; TAB = '${tab}'`);
    const [r] = await p.asked(load);
    assert.match(p.$(body).innerHTML, /state-loading/);
    await r.reply(answer);
    assert.doesNotMatch(p.$(body).innerHTML, /state-loading/);
    assert.match(p.$(name + 'At').innerHTML, /^updated <span title="2026-12-18 15:30" data-time="2026-12-18 15:30">/);
    const shown = p.$(body).innerHTML;
    const [again] = await p.asked(load);
    assert.equal(p.$(body).innerHTML, shown, 'no blank while it is read again');
    await again.reply({ detail: 'busy' }, 500);
    assert.equal(p.$(body).innerHTML, shown, 'and what was read stays');
    assert.match(p.$(name + 'At').innerHTML, /updated .*Could not be read again\. busy/);
    /* The language follows. */
    p.run("LANG = 'fa'; redrawAll()");
    assert.match(p.$(name + 'At').innerHTML, /^به‌روزشده/);
  });
}

test('the lists of the open panel are read again when the page comes back after some minutes, and only then', async () => {
  const p = openPage();
  p.run("TAB = 'audit'");
  for (const [load, answer] of [['loadAudit()', LISTS[2][3]], ['loadRegistry()', LISTS[3][3]]]) {
    const [r] = await p.asked(load);
    await r.reply(answer);
  }
  const back = async () => (await p.asked(() => p.document.dispatchEvent({ type: 'visibilitychange' })))
    .map((r) => r.path.split('?')[0]).filter((x) => /audit|registry/.test(x));
  p.later(60000);
  assert.deepEqual(await back(), []);
  p.later(180000);
  p.$('regFilter').value = 'epic';
  p.document.hidden = true;
  assert.deepEqual(await back(), [], 'not on going away');
  p.document.hidden = false;
  assert.deepEqual(await back(), ['/api/audit', '/api/registry']);
  assert.equal(p.$('regFilter').value, 'epic');
  p.run("TAB = 'settings'");
  assert.deepEqual(await back(), [], 'nor of a panel that is not open');
});

test('another range that fails does not leave the old one under its name', async () => {
  const p = openPage();
  p.run("LANG = 'en'; TAB = 'traffic'");
  p.$('trHours').value = '6';
  const rows = (hours) => ({ ...LISTS[4][3], hours, top_clients: [{ client_ip: '192.0.2.77', conns: 1, problems: 0 }] });
  const [r] = await p.asked('loadTraffic()');
  await r.reply(rows(6));
  assert.match(p.$('trClients').innerHTML, /192\.0\.2\.77/);
  p.$('trHours').value = '24';
  const [bad] = await p.asked('loadTraffic()');
  await bad.reply({ detail: 'busy' }, 500);
  assert.doesNotMatch(p.$('trClients').innerHTML, /192\.0\.2\.77/);
  assert.match(p.$('trClients').innerHTML, /state-error/);
  /* The chart on the Overview: the same. */
  const [ok] = await p.asked('OV_HOURS = 6; loadOverviewTraffic()');
  await ok.reply(rows(6));
  assert.match(p.$('ovClients').innerHTML, /192\.0\.2\.77/);
  const [no] = await p.asked('OV_HOURS = 24; loadOverviewTraffic()');
  await no.reply({ detail: 'busy' }, 500);
  assert.match(p.$('ovChart').innerHTML, /state-error.*busy/);
  assert.doesNotMatch(p.$('ovClients').innerHTML, /192\.0\.2\.77/);
  /* The same range again, failing: its data is still its own. */
  const [yes] = await p.asked('loadOverviewTraffic()');
  await yes.reply(rows(24));
  const [later] = await p.asked('loadOverviewTraffic()');
  await later.reply({ detail: 'busy' }, 500);
  assert.match(p.$('ovClients').innerHTML, /192\.0\.2\.77/);
});

/* ================= 1.9.6: small things of the page ================= */

test('a batch of the feed stands newest first, like the rows under it', async () => {
  const p = await feeding();
  p.streams.at(-1).fire('feed', [row(3), row(4), row(5)]);
  const names = [...p.$('feedBody').innerHTML.matchAll(/>(n\d)\.example/g)].map((m) => m[1]);
  assert.deepEqual(names, ['n5', 'n4', 'n3', 'n2', 'n1']);
});

test('the port watch goes on after a round that failed, and not by an answer from before Stop', async () => {
  const p = openPage();
  p.run("TAB = 'ports'");
  const running = { running: true, available: true, config_enabled: true, rows: [] };
  const [r] = await p.asked('pollPortwatch()');
  await r.reply(running);
  const next = () => p.timers.splice(0).filter((x) => x.ms === 2000 || x.ms === 5000).at(-1);
  const [bad] = await p.asked(() => { next().f(); });
  await bad.reply({ detail: 'busy' }, 500);
  assert.match(p.$('pwOut').innerHTML, /state-error/);
  const round = next();
  assert.ok(round, 'another round follows');
  const [good] = await p.asked(() => { round.f(); });
  await good.reply(running);
  assert.doesNotMatch(p.$('pwOut').innerHTML, /state-error/);
  /* Stop while a round is on its way: that one says "running", and is old. */
  const [old] = await p.asked(() => { next().f(); });
  const [stop] = await p.asked(() => p.$('pwStop').dispatchEvent({ type: 'click' }));
  await stop.reply({ ...running, running: false });
  await old.reply(running);
  assert.equal(p.run('LAST_PW.running'), false);
  assert.equal(next(), undefined);
});

test('Enter twice is one apply, and a refused word can be corrected', async () => {
  const p = openPage();
  const plan = { ok: true, blockers: [], warnings: [], notes: [], diff: '', target: 'a.example', token: 't',
    restart_units: ['sniproxy'], update_script: '/u', backup_dir: '/b' };
  p.run(`LAST_PLAN = ${JSON.stringify(plan)}; renderPlan(LAST_PLAN)`);
  const enter = () => p.$('applyConfirm').listeners.keydown.at(-1)({ key: 'Enter' });
  const sent = await p.asked(() => { enter(); enter(); });
  assert.deepEqual(sent.map((r) => r.path), ['/api/domains/apply']);
  /* Another language in between does not offer it again either. */
  p.run("LANG = 'en'; redrawAll()");
  assert.match(p.$('planBox').innerHTML, /id="applyGo" class="danger" disabled/);
  assert.deepEqual(await p.asked(enter), []);
  await sent[0].reply({ detail: 'type it' }, 400);
  assert.equal((await p.asked(enter)).length, 1);
  /* The same for a restore. */
  const [r] = await p.asked("planRestore('domains.txt.1.bak')");
  await r.reply(restorePlan());
  const go = () => p.$('bkConfirm').listeners.keydown.at(-1)({ key: 'Enter' });
  assert.equal((await p.asked(() => { go(); go(); })).length, 1);
});

const LOG_SETTINGS = { enabled: true, interfaces: [], found: { interfaces: ['eth0'] }, disk: { total: 1e12 }, days: [],
  policy: { hot_days: 30, keep_days: 183, max_gb: 50, max_share: 30, at_limit: 'stop' } };
/** The settings of Logs, open and read; `querySelector` finds the choice at the limit. */
async function openLogSettings(more) {
  const L = openLogs();
  L.document.querySelector = () => ({ value: 'stop', dataset: {} });
  await L.open('logs/settings');
  await L.pending('/api/activity/settings').reply({ ...LOG_SETTINGS, ...more });
  return L;
}

test('switching recording off, pressed twice, is one change', async () => {
  const L = await openLogSettings();
  const off = { dataset: {}, id: 'lgOffGo', closest: () => off };
  L.$('tab-logs').listeners.click[0]({ target: off });
  L.$('tab-logs').listeners.click[0]({ target: off });
  await L.settle();
  assert.equal(L.requests.filter((r) => r.path === '/api/activity/switch').length, 1);
});

test('without a service to restart no text speaks of a restart', async () => {
  const p = openPage();
  for (const lang of ['en', 'fa']) {
    p.run(`LANG = '${lang}'`);
    const plan = (units) => `renderPlan({ ok: true, blockers: [], warnings: [], notes: [], diff: '', target: 'a', restart_units: ${JSON.stringify(units)}, update_script: '/u', backup_dir: '/b' })`;
    p.run(plan([]));
    assert.doesNotMatch(p.$('planBox').innerHTML, /<code><\/code>|Apply &amp; restart/, lang);
    assert.match(p.$('planBox').innerHTML, lang === 'en' ? /No service is restarted/ : /هیچ سرویسی ری‌استارت نمی‌شود/);
    p.run(plan(['sniproxy']));
    assert.match(p.$('planBox').innerHTML, /<code>sniproxy<\/code>/);
  }
  p.run("LANG = 'en'");
  const [r] = await p.asked("planRestore('domains.txt.1.bak')");
  await r.reply(restorePlan({ restart_units: [] }));
  const [done] = await p.asked(() => p.$('bkGo').dispatchEvent({ type: 'click' }));
  await done.reply({ ok: true, steps: [] });
  assert.match(p.$('bkOut').innerHTML, /No service was restarted/);
});

test('another language draws an open preview of a restore and of a sync again', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const [r] = await p.asked("planRestore('domains.txt.1.bak')");
  await r.reply(restorePlan());
  p.run(`renderSync({ target: 'BRAVO', start: [], stop: [], other: 0, lines: [], counts: {}, token: 't' })`);
  p.run("LANG = 'fa'; redrawAll(); document.dispatchEvent({ type: 'sd:redraw' })");
  assert.match(p.$('bkPlanOut').innerHTML, /این تغییرها/);
  assert.match(p.$('bkPlanOut').innerHTML, /id="bkConfirm"/);
  assert.match(p.$('syncOut').innerHTML, /برای تأیید/);
});

/** A form that is drawn from HTML, as far as keepTyped() looks. */
class Form extends Element {
  fields = [];
  draw(...defs) {
    this.fields = defs.map((d) => ({ type: 'text', id: '', name: '', defaultValue: '', defaultChecked: false, ...d,
      value: d.defaultValue || '', checked: !!d.defaultChecked }));
  }
  querySelectorAll() { return this.fields; }
}
test('what is typed or chosen in a form stays when it is drawn again; the rest takes its new value', () => {
  const p = openPage();
  const form = new Form();
  const draw = (hot, keep) => form.draw({ id: 'hot', defaultValue: hot }, { id: 'keep', defaultValue: keep },
    { type: 'radio', name: 'at', defaultValue: 'delete', defaultChecked: true }, { type: 'radio', name: 'at', defaultValue: 'stop' });
  draw('30', '183');
  form.fields[0].value = '14';
  form.fields[2].checked = false;
  form.fields[3].checked = true;
  p.document.body.form = form;
  p.document.body.again = () => draw('30', '90');
  p.run('keepTyped(document.body.form, document.body.again)');
  assert.deepEqual(form.fields.map((f) => [f.value, f.checked]), [['14', false], ['90', false], ['delete', false], ['stop', true]]);
});

test('a share that is there is never written as nothing', () => {
  const p = openPage();
  const shares = (lang) => { p.run(`LANG = '${lang}'`); return [0, 1 / 300, 1 / 5000, 0.5, 1].map((x) => p.run(`pct(${x})`)); };
  assert.deepEqual(shares('en'), ['0%', '0.3%', '<0.1%', '50%', '100%']);
  assert.deepEqual(shares('fa'), ['۰٪', '۰٫۳٪', 'کمتر از ۰٫۱٪', '۵۰٪', '۱۰۰٪']);
  p.run(`LANG = 'en'; OV = { window_minutes: 15, proxy: { conns: 300 }, failing: [{ sni: 'a.example', conns: 300, problems: 1 }] }; drawFailing()`);
  assert.match(p.$('ovFailing').innerHTML, /1 of 300 failed.*0\.3%/s);
});

test('Discard in the card of the other server: only for what differs from what is saved', () => {
  const p = openPage();
  const shown = [];
  p.$('setPeerReset').classList = { toggle: (c, on) => shown.push(on), add() {}, remove() {}, contains: () => false };
  p.run(`SET = ${JSON.stringify({ ...SETTINGS, peer: { ...PEER, enabled: true, host: '192.0.2.2', name: 'BRAVO' } })}; drawSettings()`);
  const type = (v) => { p.$('setPeerName').value = v; p.$('setPeerName').dispatchEvent({ type: 'input' }); return shown.at(-1); };
  assert.equal(shown.at(-1), true, 'hidden at first');
  assert.equal(type('X'), false);
  assert.equal(p.$('setPeerTest').disabled, true);
  assert.equal(type('BRAVO'), true, 'typed back: nothing to discard');
  assert.equal(p.$('setPeerTest').disabled, false);
  type('Y');
  p.$('setPeerReset').dispatchEvent({ type: 'click' });
  assert.equal(p.$('setPeerName').value, 'BRAVO');
  assert.equal(shown.at(-1), true);
});

test('the Ping card: a test alone is no change, and Discard brings back what is saved', async () => {
  const p = openPage();
  const shown = [];
  p.$('pgReset').classList = { toggle: (c, on) => shown.push(on), add() {}, remove() {}, contains: () => false };
  p.run(`LANG = 'en'; SET = { ping: { interval: 10, sources: [], targets: [{ slot: 1, host: '198.51.100.40', enabled: true, label: 'x' }] } }; drawPingForm()`);
  assert.equal(shown.at(-1), true);
  const rowEl = Object.assign(new Element(), { dataset: { slot: '1' }, querySelector: () => null });
  const on = (sel, k, value) => ({ target: { dataset: { k }, value, closest: (s) => (s === '.pg-row' ? rowEl : s === sel ? {} : null) } });
  const [t1] = await p.asked(() => { p.$('setPing').listeners.click[0](on('.pg-test')); });
  assert.equal(t1.path, '/api/settings/ping/test');
  assert.equal(p.run('PING_DIRTY'), false);
  await t1.reply({ sent: 4, lost: 0, avg: 20, jitter: 1, ok_ms: 40, warn_ms: 90, address: '198.51.100.40' });
  assert.equal(p.run('PING_TESTS[1].avg'), 20);
  p.$('setPing').listeners.change[0](on('', 'label', 'y'));
  assert.deepEqual([p.run('PING_DIRTY'), shown.at(-1)], [true, false]);
  /* A test of somebody who is not in the form any more is not shown there. */
  const [t2] = await p.asked(() => { p.$('setPing').listeners.click[0](on('.pg-test')); });
  p.$('setPing').listeners.change[0](on('', 'host', '198.51.100.41'));
  await t2.reply({ sent: 4, lost: 0, avg: 30, jitter: 1, ok_ms: 40, warn_ms: 90, address: '198.51.100.40' });
  assert.equal(p.run('PING_TESTS[1]'), undefined);
  p.$('pgReset').dispatchEvent({ type: 'click' });
  assert.deepEqual([p.run('PING_FORM.rows[0].label'), p.run('PING_FORM.rows[0].host'), p.run('PING_DIRTY'), shown.at(-1)],
    ['x', '198.51.100.40', false, true]);
});

test('the keyboard stays on its control when a place is drawn again, and goes with its row', () => {
  const p = openPage();
  const focused = [];
  /* Rows of two controls each, as the feed has. */
  const make = (ids) => {
    const rows = ids.map((id) => {
      const r = { dataset: { rowId: id } };
      r.controls = [0, 1].map((i) => ({ closest: () => r, focus: () => focused.push(`${id}/${i}`) }));
      r.querySelectorAll = () => r.controls;
      return r;
    });
    return { rows, all: rows.flatMap((r) => r.controls) };
  };
  const el = { ...make(['a', 'b']), contains: (x) => el.all.includes(x),
    querySelectorAll: (sel) => (sel === '[data-row-id]' ? el.rows : el.all) };
  p.document.body.el = el;
  /* A browser moves the keyboard to the page when its control goes. */
  const draw = (ids) => { p.document.body.again = () => { Object.assign(el, make(ids)); p.document.activeElement = p.document.body; }; p.run('keepFocus(document.body.el, document.body.again)'); };
  p.document.activeElement = el.rows[0].controls[1];
  draw(['new', 'a', 'b']);
  assert.deepEqual(focused, ['a/1']);
  p.document.activeElement = {};
  draw(['x']);
  assert.deepEqual(focused, ['a/1'], 'elsewhere: nobody is called back');
  /* The row itself, taken out and put back in, has lost it too. */
  p.document.activeElement = el.rows[0].controls[0];
  p.document.body.again = () => { p.document.activeElement = p.document.body; };
  p.run('keepFocus(document.body.el, document.body.again)');
  assert.deepEqual(focused, ['a/1', 'x/0']);
});

test('a chart that was replaced is not watched any more, and an open table stays open', () => {
  const p = openPage({ dom: true });
  p.run(`var watched = 0; ResizeObserver = class { observe() { watched++; } disconnect() { watched--; } };
    var first = $('c1'); drawFitting(first, () => {}); drawFitting(first, () => {});`);
  assert.equal(p.run('watched'), 1);
  p.run("first.remove(); drawFitting($('c2'), () => {})");
  assert.equal(p.run('watched'), 1);
});

test('the rows of Changes are sentences in the language of the page, with their own text on hover', () => {
  const p = openPage();
  const q = 'ip ip=192.0.2.11 domain=* from=2026-12-17 10:00 to=2026-12-18 09:00 kind=dns side=upstream failed-only';
  const cells = (lang, a) => {
    p.run(`LANG = '${lang}'; AUDIT = { history_enabled: true, entries: [${JSON.stringify({ ts: 1, actor: 'admin', outcome: 'ok', target: '', detail: '', ...a })}] }; renderAudit()`);
    return p.$('auBody').innerHTML.replace(/[\u2066-\u2069]/g, '');
  };
  let html = cells('en', { action: 'logs:search', target: q, detail: 'search ' + q });
  assert.match(html, /<td class="wrap phrase" title="ip ip=192\.0\.2\.11 [^"]*failed-only">Everything of 192\.0\.2\.11, 2026-12-17 10:00 to 2026-12-18 09:00, DNS answers only, answered with the site’s own address only, failures only/);
  assert.match(html, /<td class="wrap"><\/td>\s*<\/tr>/, 'said once');
  html = cells('fa', { action: 'logs:search', target: q, detail: 'search ' + q });
  assert.match(html, /همهٔ کارهای 192\.0\.2\.11، از 2026-12-17 10:00 تا 2026-12-18 09:00، فقط جواب‌های DNS/);
  const c = 'complaint ip=192.0.2.11 at=2026-12-17 14:20 +-10 min site=example.com';
  assert.match(cells('fa', { action: 'logs:search', target: c, detail: 'search ' + c }), /شکایت 192\.0\.2\.11 حوالی 2026-12-17 14:20، ±۱۰ دقیقه، example\.com/);
  assert.match(cells('fa', { action: 'login', detail: 'operator' }), /title="operator">به عنوان مدیر</);
  const x = 'ip=192.0.2.11 domain=example.com from=2026-12-17 10:00 to=2026-12-17 11:00 kind=all side=all';
  html = cells('en', { action: 'logs:export', target: x, detail: `CSV export ${x}: 1284 rows (stopped at the limit)` });
  assert.match(html, /Rows of 192\.0\.2\.11 for example\.com, 2026-12-17 10:00 to 11:00/);
  assert.match(html, /CSV export: 1,284 rows, stopped at the limit/);
  assert.match(cells('en', { action: 'logs:export', target: x, detail: `CSV export ${x}: started` }), /The CSV export was started/);
  assert.match(cells('fa', { action: 'logs:now', target: 'today', detail: "today's busiest addresses and names, and the newest rows" }), /امروز[^]*پرکارترین/);
  assert.match(cells('fa', { actor: 'dashboard', action: 'settings:access', outcome: 'reverted', detail: 'not confirmed in time' }), /خود داشبورد[^]*کسی به‌موقع تأیید نکرد/);
  assert.match(cells('en', { actor: 'peer:BRAVO', action: 'mirror:add', target: 'a.example', detail: 'by admin on BRAVO' }), /the other server \(BRAVO\)[^]*Add, on both servers[^]*by admin on BRAVO/);
  assert.match(cells('en', { action: 'probe', outcome: 'None', target: 'a.example' }), /title="None">Not certain</);
  /* What is no form of ours stays as it was written, and is still escaped. */
  html = cells('fa', { action: 'some-new-thing', target: 'allow <b>x</b>', detail: 'free text ip=1' });
  assert.match(html, /<td class="name" title="allow &lt;b&gt;x&lt;\/b&gt;">allow &lt;b&gt;x&lt;\/b&gt;<\/td>/);
  assert.match(html, />free text ip=1</);
  assert.match(cells('en', { action: 'firewall', target: 'allow 9443/tcp from any' }), />Allow 9443\/tcp from any</);
});

test('the forms the server writes its rows in are those this page reads', () => {
  const src = (f) => readFileSync(new URL(`../${f}`, STATIC), 'utf8');
  const p = openPage();
  p.run("LANG = 'en'");
  /* A form that changes there without changing here would fall back to English
     machine text without anybody noticing. */
  for (const [file, piece, example] of [
    ['activity/reads.py', 'f"ip={q.ip}"', 'complaint ip=192.0.2.1 at=2026-12-17 14:20 +-10 min'],
    ['activity/reads.py', 'f"one user\'s addresses={', "complaint one user's addresses=192.0.2.1,192.0.2.2 and 3 more at=2026-12-17 14:20 +-10 min"],
    ['activity/reads.py', 'f"complaint {of} at={search._local(at)} "', 'complaint ip=192.0.2.1 at=2026-12-17 14:20 +-10 min'],
    ['activity/reads.py', 'f"from={search._local(q.t0)} to={search._local(q.t1)} "', 'slice ip=* domain=* from=2026-12-17 14:20 to=2026-12-17 14:50 kind=all side=all, rows from 500'],
    ['activity/views.py', 'f"kind={self.kind} side={self.side}"', 'ip=* domain=a.example from=2026-12-17 14:20 to=2026-12-17 14:50 kind=conn side=ours failed-only'],
    ['activity_routes.py', '"today\'s busiest addresses and names, and the "', "today's busiest addresses and names, and the newest rows"],
    ['settings_api.py', '"on trial until it is confirmed"', 'on trial until it is confirmed'],
    ['state.py', '"not confirmed in time"', 'not confirmed in time'],
    ['app.py', '"unknown user name"', 'unknown user name'],
    ['names_api.py', 'f"{k}: {\'yes\' if v else \'no\'}"', 'viewers: yes, first: no'],
    ['users.py', 'f"new user, role {SAID', 'new user, role viewer'],
    ['users.py', 'f"removed (role {SAID', "removed (role admin); the user's sessions have ended"],
    ['users.py', 'f"a new password; {over}"', "a new password; the user's sessions have ended"],
    ['users.py', 'f"role {SAID', "role viewer -> admin, a new password; the user's sessions have ended"],
    ['activity/control.py', '"how the activity log is kept: "', 'how the activity log is kept: archive_days = 30'],
    ['state.py', '"The dashboard is being updated. Try again in a "', 'The dashboard is being updated. Try again in a minute.'],
    ['pingset.py', 'f"every {interval} s: "', 'every 10 s: Tunnel exit, Upstream DNS (off)'],
  ]) {
    assert.ok(src(file).includes(piece), `${file}: ${piece}`);
    assert.ok(p.run(`auditSaid(${JSON.stringify(example)}, {})`), example);
  }
});

test('the chosen range, filter and language are said to a screen reader, and no field is without a name', () => {
  const p = openPage();
  const said = {}, b = Object.assign(new Element(), { dataset: { h: '24' }, setAttribute: (k, v) => { said[k] = v; } });
  p.document.querySelectorAll = (sel) => (sel === '.hour' ? [b] : []);
  p.run('OV_HOURS = 6; drawOvTraffic()');
  assert.equal(said['aria-pressed'], 'false');
  p.run('OV_HOURS = 24; drawOvTraffic()');
  assert.equal(said['aria-pressed'], 'true');
  const html = ['_panels.html', '_logs.html'].map((f) => readFileSync(new URL(`../templates/${f}`, STATIC), 'utf8')).join('\n');
  assert.equal([...html.matchAll(/data-lg-(?:range|kind|side|win)="/g)].length, [...html.matchAll(/aria-pressed="/g)].length);
  const logs = readFileSync(new URL('logs.js', STATIC), 'utf8');
  for (const [tag, id] of html.matchAll(/<(?:input|select|textarea)\b[^>]*\bid="(\w+)"[^>]*>/g)) {
    if (tag.includes('type="file"') && tag.includes('class="hidden"')) continue;      // a button opens it
    const named = html.includes(`for="${id}"`) || /aria-label|data-i18n-title/.test(tag) || logs.includes(`$('${id}').title = t(`)
      || new RegExp(`<label class="check"><input id="${id}"`).test(html);
    assert.ok(named, id);
  }
});

test('a field has a heading that stays when it is filled in; only a search and a filter may have the grey word alone', () => {
  const html = ['_panels.html', '_logs.html', 'index.html'].map((f) => readFileSync(new URL(`../templates/${f}`, STATIC), 'utf8')).join('\n');
  const inside = [...html.matchAll(/<label\b[^]*?<\/label>/g)].map((m) => m[0]).join('\n');
  const bare = [...html.matchAll(/<(?:input|select|textarea)\b[^>]*?\bid="(\w+)"/g)].map((m) => m[1]).filter((id) => !html.includes(`for="${id}"`) && !inside.includes(`id="${id}"`));
  assert.deepEqual(bare.sort(), ['addGroupNew', 'allowFilter', 'dlToNew', 'gmPlat', 'gsAll', 'gsImport', 'guPlat', 'lgFrom', 'lgQ', 'lgTo', 'logWhich', 'peerPaste', 'regFilter', 'uqPer']);
});

test('words on a tag have a contrast of 4.5 to 1 in both themes', () => {
  const css = readFileSync(new URL('style.css', STATIC), 'utf8');
  const block = (sel) => { const i = css.indexOf(sel); return Object.fromEntries([...css.slice(i, css.indexOf('\n}', i)).matchAll(/--([\w-]+):\s*(#[0-9a-f]{6})/g)].map((m) => [m[1], m[2]])); };
  const dark = block(':root {'), light = { ...dark, ...block('html[data-theme="light"]') };
  const lum = (h) => { const c = [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((m, n) => n - m); return (x + 0.05) / (y + 0.05); };
  for (const [tag, colour] of [['lg-ours', 's2-t'], ['lg-up', 's1-t']]) {
    assert.ok(css.includes(`.tag.${tag} { color: var(--${colour});`), tag);
    for (const theme of [dark, light]) {
      for (const on of ['surface', 'surface-2', 'bad-bg']) assert.ok(ratio(theme[colour], theme[on]) >= 4.5, `${tag} on ${on}: ${ratio(theme[colour], theme[on])}`);
    }
  }
});

test('Logs reads what is there before a search only while the search is in view', async () => {
  const L = openLogs();
  L.$('tab-logs').classList = { add() {}, remove() {}, toggle() {}, contains: (c) => c === 'active' };
  await L.open('logs');
  await L.pending('/api/activity/now').reply({ ips: [], names: [], rows: [] });
  const tick = async () => {
    const n = L.requests.length;
    L.intervals.filter((i) => i.ms === 15000).forEach((i) => i.f());
    await L.settle();
    return L.requests.slice(n).map((r) => r.path);
  };
  assert.deepEqual(await tick(), ['/api/activity/header', '/api/activity/now']);
  for (const mode of ['complaint', 'settings']) {
    await L.press({ lgModeBtn: mode });
    assert.deepEqual(await tick(), ['/api/activity/header'], mode);
  }
});

test('an update is asked about once at a time, however often Settings is opened', async () => {
  const p = openPage();
  const left = new Set();
  p.run('var realClear = clearTimeout; globalThis.CLEARED = []; clearTimeout = (n) => { CLEARED.push(n); }');
  const before = p.timers.length;
  for (let i = 0; i < 4; i++) {
    const [r] = await p.asked('loadUpdate()');
    await r.reply({ current: '1.9.6', latest: '1.9.7', newer: true, changes: [], checked_at: 1,
      run: { version: '1.9.7', from: '1.9.6', running: true, stage: 'watch', log: [], updated: 1 } });
  }
  p.timers.slice(before).forEach((x, i) => { if (x.ms === 1500) left.add(before + i + 1); });
  assert.equal(left.size, 4, 'each answer sets one');
  p.run('CLEARED').forEach((n) => left.delete(n));
  assert.equal(left.size, 1, 'and takes back the one before');
});

/* ================= 1.9.6: when a backup was made, the pair compares itself, the way to the sync ================= */
const plain = (html) => html.replace(/<\/(?:p|div|td)>/g, ' ').replace(/<[^>]*>/g, '').replace(/[\u2066\u2069]/g, '').replace(/\s+/g, ' ').trim();

test('Backups says when each was made, and the date of the list in it where it helps', async () => {
  for (const lang of ['en', 'fa']) {
    const p = openPage();
    p.run(`LANG = '${lang}'`);
    const now = p.run('Date.now() / 1000');
    p.run(`BACKUPS = { dir: '/b', backups: [
      { name: 'domains.txt.20261218-150000', at: ${now - 1740}, at_from: 'name', mtime: ${now - 5 * 86400}, size: 1 },
      { name: 'domains.txt.bak', at: ${now - 6 * 86400}, at_from: 'file', mtime: ${now - 6 * 86400}, size: 1 }] }; renderBackups()`);
    const [first, second] = p.$('bkBody').innerHTML.split('</tr>');
    assert.match(plain(first), /^domains\.txt\.20261218-150000 15:01:00/, 'when it was made, not the list\'s date');
    assert.match(first, /title="2026-12-18 15:01:00 · [^"]*2026-12-13 15:30:00/);
    assert.match(second, /title="2026-12-12 15:30:00 · [^"]*"/);
    /* Open: said in the page, for a phone has no hover. */
    const [diff] = await p.asked("showBackup('domains.txt.20261218-150000')");
    await diff.reply('');
    assert.match(plain(p.$('bkRestore').innerHTML), /15:01:00.*2026-12-13 15:30:00/);
    const [other] = await p.asked("showBackup('domains.txt.bak')");
    await other.reply('');
    assert.match(plain(p.$('bkRestore').innerHTML), lang === 'en' ? /name does not say.*2026-12-12/ : /نامش نمی‌گوید.*2026-12-12/);
  }
});

test('the pair card says when the lists were compared and what came of it', () => {
  const p = openPage();
  const card = (compared, more = {}) => {
    p.run(`SET = ${JSON.stringify({ ...SETTINGS, peer: { ...PAIRED, test: null, compares: true, compared, ...more } })}; drawPeerForm()`);
    return p.$('setPeerCompared').innerHTML;
  };
  const now = p.run('Date.now() / 1000');
  const c = { ts: now - 600, age_s: 600, in_sync: true, same_file: true, only_here: 0, only_there: 0, unknown: false };
  p.run("LANG = 'en'");
  let html = card(c);
  assert.match(plain(html), /^\s*Both servers have the same list\s*last compared: 15:20:00\s*This server compares them by itself about once an hour\. Compare servers$/);
  assert.doesNotMatch(html, /alert/);
  html = card({ ...c, same_file: false });
  assert.match(html, /cmp-row lv-warn/); assert.match(plain(html), /names are the same, but the two files differ/);
  html = card({ ...c, in_sync: false, only_here: 3, only_there: 1 });
  assert.match(html, /cmp-row lv-warn.*href="#peer"/s);
  assert.match(plain(html), /two lists differ\. Names only here: 3; only on the other server: 1/);
  assert.match(plain(card({ ...c, in_sync: false, unknown: true })), /stopped half-way at 15:20:00/);
  /* Later it did not answer: both are said. */
  html = card({ ...c, failed: { ts: now - 60, age_s: 60, reason: { en: 'cannot <reach>', fa: 'نرسید' } } });
  assert.match(plain(html), /have the same list.*The last try, at 15:29:00, did not work: cannot &lt;reach&gt;/s);
  assert.match(plain(card({ ts: null, failed: { ts: now - 60, age_s: 60 } })),
    /not been compared yet.*The last try to compare the lists, at 15:29:00, did not work\. This server/s);
  assert.match(plain(card(null)), /have not been compared yet/);
  assert.match(card(null, { compares: false, method: 'ssh' }), /href="#peer"/);
  assert.equal(card(null, { enabled: false }), '');
  /* What the server did by itself, and when it will again; an answer from
     before a change of the list is no answer. */
  html = plain(card({ ...c, auto: { ts: now - 120, age_s: 120, in_sync: true, same_file: true }, next_at: now + 3480 }));
  assert.match(html, /Last automatic comparison: 15:28:00 \(2 min ago\)/);
  assert.match(html, /the next at about 16:28:00/);
  /* After a restart there is only that one, and its own verdict stands,
     unless a list was written since. */
  const auto = { ts: now - 120, age_s: 120, in_sync: true, same_file: true, only_here: 0, only_there: 0, stale: false };
  html = card({ ts: null, auto, next_at: null });
  assert.match(html, /lv-ok/); assert.match(plain(html), /have the same list\s*Last automatic/); assert.doesNotMatch(html, /last compared/);
  html = card({ ts: null, auto: { ...auto, stale: true }, next_at: null });
  assert.match(plain(html), /changed after the last comparison/); assert.doesNotMatch(html, /lv-ok/);
  assert.match(card({ ...c, ts: now - 30, auto: { ...auto, stale: true } }), /lv-ok/, 'compared by hand since');
  /* One comparison, noted twice within a moment, is one. */
  assert.doesNotMatch(plain(card({ ...c, ts: now - 120.4, auto })), /last compared/);
  assert.doesNotMatch(card({ ...c, auto: { ts: null, failed: { ts: now - 900, age_s: 900, reason: 'x' } } }), /did not work/, 'it worked since');
  assert.match(plain(card({ ...c, auto: { ts: null, failed: { ts: now - 60, age_s: 60, reason: { en: 'no answer', fa: 'x' } } } })), /at 15:29:00, did not work: no answer/);
  p.run("LANG = 'fa'");
  assert.match(plain(card({ ...c, in_sync: false, only_here: 3, only_there: 1 })), /فقط اینجا: ۳؛ فقط روی سرور دیگر: ۱/);
});

test('after a change of this server alone the page offers the sync, if the two differ', async () => {
  const done = { ok: true, can_sync: true, steps: [], error: null };
  const restored = async (answer) => {
    const p = openPage({ body: { peerName: 'BRAVO' } });
    p.run("LANG = 'en'");
    const [r] = await p.asked("planRestore('domains.txt.1.bak')");
    await r.reply(restorePlan());
    const [apply] = await p.asked(() => p.$('bkGo').dispatchEvent({ type: 'click' }));
    const asked = await p.asked(() => apply.reply(answer));
    return [p, asked.find((x) => x.path === '/api/peer/diff')];
  };
  let [p, diff] = await restored({ ...done, can_sync: false });
  assert.equal(diff, undefined, 'nothing to offer');
  [p, diff] = await restored({ ...done, ok: false });
  assert.equal(diff, undefined, 'not after a failure');
  [p, diff] = await restored(done);
  await diff.reply({ in_sync: true, my_sha256: 'a', their_sha256: 'a' });
  assert.match(p.$('bkOutSync').innerHTML, /alert ok">BRAVO&#39;s file is the same/);
  assert.doesNotMatch(p.$('bkOutSync').innerHTML, /<button/);
  for (const [answer, status, says] of [
    [{ in_sync: false, my_sha256: 'a', their_sha256: 'b' }, 200, /BRAVO has another list now/],
    [{ in_sync: true, my_sha256: 'a', their_sha256: 'b' }, 200, /the same names, but its file differs/],
    [{ detail: words('no answer') }, 502, /could not be asked for its list: no answer/]]) {
    [p, diff] = await restored(done);
    await diff.reply(answer, status);
    const html = p.$('bkOutSync').innerHTML;
    assert.match(html, says);
    assert.match(html, /Make the other server the same…<\/button>/);
    /* It opens the dialog with its preview, and writes nothing. */
    const went = await p.asked(() => p.$('bkOutSyncGo').dispatchEvent({ type: 'click' }));
    assert.deepEqual([p.$('syncPush').checked, p.$('syncPull').checked], [true, false]);
    assert.deepEqual(went.filter((r) => r.method === 'POST').map((r) => r.path), ['/api/peer/sync/preview']);
  }
});

test('applying to one server alone offers the sync too, applying to both does not', async () => {
  for (const both of [false, true]) {
    const p = openPage({ body: { peerName: 'BRAVO' } });
    p.run("LANG = 'en'");
    const [apply] = await p.asked(`applyPlan({ token: 't', target: 'a.example' }, ${both})`);
    const steps = { ok: true, steps: [], error: null };
    const asked = await p.asked(() => apply.reply(both ? { ...steps, peer: steps, local: steps } : { ...steps, can_sync: true }));
    assert.equal(asked.some((r) => r.path === '/api/peer/diff'), !both);
  }
});

test('a service whose state is not known is not shown as down', () => {
  const draw = (sv, lang = 'en') => {
    const p = openPage();
    p.run(`LANG = '${lang}'; LAST_STATUS = { dnsdist: { dns_answers: true }, services: [${JSON.stringify(sv)}],
      domains: {}, history: { enabled: true }, server: { single_server: true } }; drawComponents()`);
    return p.$('ovComp').innerHTML.split('<div class="comp').find((h) => h.includes('sniproxy'));
  };
  const sv = { unit: 'sniproxy', state: 'unknown', active_state: 'unknown', sub_state: '', misses: 1, unsure: false, known_at: null };
  let html = draw(sv);
  assert.match(html, /lv-unknown/);
  assert.match(html, /could not be checked/);
  assert.doesNotMatch(html, /lv-bad|unknown\/|>down</);
  html = draw({ ...sv, misses: 4, unsure: true, known_at: 1790000000, answering: true });
  assert.match(html, /lv-warn/);
  assert.match(html, /answering · systemd last answered/);
  assert.match(draw(sv, 'fa'), /وضعیت نامعلوم/);
  assert.match(draw({ ...sv, state: 'down', active_state: 'failed', sub_state: 'failed' }), /lv-bad[\s\S]*failed\/failed/);
});

test('the strip says that the proxy could not be checked, and not that it is degraded', () => {
  const word = (findings) => {
    const p = openPage();
    p.run(`LANG = 'en'; OV = ${JSON.stringify({ window_minutes: 15, failing: [], server: { level: 'ok', findings: [] },
      proxy: { level: 'warn', conns: 5, problems: 0, findings } })}; OV_AT = Date.now() / 1000`);
    return p.run('ovAnswers()[1].word');
  };
  const f = (id, severity = 'warning') => ({ id, severity, subject: 'sniproxy' });
  assert.equal(word([f('service:sniproxy:unknown')]), 'Could not be checked');
  assert.equal(word([f('service:sniproxy:unknown'), f('x', 'info')]), 'Could not be checked');
  assert.equal(word([f('service:sniproxy:unknown'), f('stale:sniproxy')]), 'Degraded');
  assert.equal(word([f('traffic:problem_rate')]), 'Degraded');
});

test('"Test now" says that the port is closed, although that is an answer too', () => {
  const p = openPage();
  const said = (lang, got) => p.run(`LANG = '${lang}'; PING_TESTS[1] = ${JSON.stringify(got)}; pingResultHtml({ slot: 1, host: '198.51.100.40', ok_ms: 80, warn_ms: 150 })`);
  const got = { avg: 42, jitter: 0, sent: 4, lost: 0, address: '198.51.100.40', ok_ms: 80, warn_ms: 150,
    error: { en: 'port 8443 is closed there', fa: 'پورت 8443 آنجا بسته است' } };
  assert.match(said('en', got), /4 of 4 answered[\s\S]*bad-text[\s\S]*port 8443 is closed there/);
  assert.match(said('fa', got), /پورت 8443 آنجا بسته است/);
  assert.doesNotMatch(said('en', { ...got, error: null }), /bad-text/);
  assert.match(said('en', { ...got, avg: null }), /port 8443 is closed there/);
  assert.match(said('en', { avg: null, error: 'HTTP 500' }), /HTTP 500/);
});

test('our own reasons are in the language of the page', () => {
  const x = (error) => pingTarget({ error, state: { level: 'warn', why: 'unreachable', value: null } });
  const why = { en: 'cannot resolve: x', fa: 'آدرس این نام پیدا نشد' };
  assert.match(pingPage('fa', x(why)).html, /title="آدرس این نام پیدا نشد"/);
  assert.match(pingPage('en', x(why)).html, /title="cannot resolve: x"/);
  const p = openPage();
  p.run(`LANG = 'fa'; LAST_STATUS = { dnsdist: { problem: ${JSON.stringify(why)} }, domains: {}, history: {}, server: {} }; drawComponents()`);
  assert.match(p.$('ovComp').innerHTML, /آدرس این نام پیدا نشد/);
  p.run(`renderUnproxied({ error: ${JSON.stringify(why)} })`);
  assert.match(p.$('dbgUnproxied').innerHTML, /آدرس این نام پیدا نشد/);
  p.run(`renderLookup({ name: 'a.example', verdict: 'x', warnings: [], spoofed_now: null, covering_candidates: [],
    dig: { A: { error: ${JSON.stringify(why)}, answers: [] } } })`);
  assert.match(p.$('lkOut').innerHTML, /<dd>نامعلوم<\/dd>/);
  assert.match(p.$('lkOut').innerHTML, /آدرس این نام پیدا نشد<br>/);
});

test('the Overview does not say that the activity log keeps 0 days before it can know', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const note = (keeps_days) => p.run(`ovComponents(${JSON.stringify({ server: {}, services: [], domains: {}, dnsdist: {}, logs: [], history: {},
    activity: { enabled: true, recording: true, problem: '', bytes: 2048, keeps_days } })})`).find((r) => r.goto === 'logs').note;
  assert.match(note(183), /about 183 days kept/);
  for (const none of [null, 0]) assert.doesNotMatch(note(none), /days/);
});

/* ================= 1.9.6: after the review of the page ================= */

const searched = (L) => L.requests.filter((r) => r.path === '/api/activity/search').at(-1).body;

test('a link asks what it says, whatever was chosen in Logs before; its address asks the same again', async () => {
  const L = openLogs();
  await L.open('logs');
  const fresh = L.$('lgFailed');
  await L.press({ lgKind: 'dns' });
  await L.press({ lgSide: 'upstream' });
  fresh.checked = true;
  fresh.listeners.change[0]();
  await L.press({ lgRange: '7d' });
  const follow = async (hash) => {
    L.run(`location.hash = ${JSON.stringify('#' + hash)}`);
    L.document.dispatchEvent({ type: 'sd:tab', detail: hash });
    await L.settle();
    return searched(L);
  };
  const all = { kind: 'all', side: 'all', failed: false };
  let b = await follow('logs/q/' + encodeURIComponent('2026-12-17 14:20'));
  assert.deepEqual([b.view, { ...b.filters }], ['slice', all]);
  assert.equal(fresh.checked, false, 'and the page shows no filter');
  b = await follow('logs/ip/192.0.2.7?r=custom&from=2026-12-17T14:00&to=2026-12-17T17:00');
  assert.deepEqual([b.view, b.range, b.from, b.to], ['ip', 'custom', '2026-12-17T14:00', '2026-12-17T17:00']);
  /* What the address is now, opened anew, is the same question. */
  const again = async (hash) => { const M = openLogs(); await M.open(hash); return searched(M); };
  assert.deepEqual(await again(L.run('location.hash').slice(1)), b);
  await L.press({ lgKind: 'conn' });
  fresh.checked = true;
  fresh.listeners.change[0]();
  await L.settle();
  const filtered = searched(L);
  assert.deepEqual({ ...filtered.filters }, { kind: 'conn', side: 'all', failed: true });
  assert.deepEqual(await again(L.run('location.hash').slice(1)), filtered);
  /* Today is not the range of the last search. */
  b = await follow('logs/domain/example.com');
  assert.equal(b.range, 'today');
  /* Nonsense in an address is no filter and no time. */
  b = await follow('logs/ip/192.0.2.7?r=custom&from=x&kind=evil&side=2');
  assert.deepEqual([b.from, { ...b.filters }], ['', all]);
});

test('the window of a complaint stays in its address', async () => {
  const L = openLogs();
  let win = '600';
  L.document.querySelector = () => ({ dataset: { lgWin: win } });
  const seg = ['300', '600', '1800'].map((w) => ({ getAttribute: () => w, setAttribute() {}, classList: { toggle(c, on) { if (on) win = w; } } }));
  L.$('tab-logs').querySelectorAll = (sel) => (sel === '[data-lg-win]' ? seg : []);
  await L.open('logs/complaint/192.0.2.7/2026-12-17T14:30?w=1800');
  assert.equal(searched(L).window, 1800);
  assert.match(L.run('location.hash'), /\?w=1800$/);
  L.$('lgCSite').value = 'example.com';
  L.$('lgCForm').listeners.submit[0]({ preventDefault() {} });
  await L.settle();
  assert.match(L.run('location.hash'), /\?site=example\.com&w=1800$/);
});

test('"Search again" is the search of the row: its time, filters, window and site', () => {
  const p = openPage();
  const href = (target, action = 'logs:search') => {
    const m = /href="([^"]*)"/.exec(p.run(`auditAgain(${JSON.stringify({ action, target })})`));
    return m && decodeURIComponent(m[1].replace(/&amp;/g, '&'));
  };
  const at = 'from=2026-12-10 10:00 to=2026-12-10 12:00';
  assert.equal(href(`ip ip=192.0.2.7 domain=* ${at} kind=dns side=ours failed-only`),
    '#logs/ip/192.0.2.7?r=custom&from=2026-12-10T10:00&to=2026-12-10T12:00&kind=dns&side=ours&failed=1');
  assert.match(href(`domain ip=* domain=example.com ${at} kind=all side=all with archive`), /^#logs\/domain\/example\.com\?r=custom&from=2026-12-10T10:00/);
  assert.match(href(`rows ip=192.0.2.7 domain=example.com ${at} kind=all side=all, rows from 500`), /^#logs\/q\/192\.0\.2\.7 example\.com\?r=custom/);
  assert.match(href(`slice ip=* domain=* ${at} kind=all side=all`), /^#logs\/q\/2026-12-10 10:00 – 2026-12-10 12:00\?/);
  assert.match(href(`ip=192.0.2.7 domain=* ${at} kind=all side=all`, 'logs:export'), /^#logs\/ip\/192\.0\.2\.7\?/);
  assert.equal(href('complaint ip=192.0.2.7 at=2026-12-10 10:00 +-30 min site=example.com'), '#logs/complaint/192.0.2.7/2026-12-10T10:00?site=example.com&w=1800');
  assert.equal(href(`rows ip=192.0.2.7 domain=* ${at} kind=all side=all without a name`), null, 'no link that asks something else');
});

test('after Save, until the settings are read again, nothing can be sent and nothing breaks', async () => {
  const L = await openLogSettings();
  const fields = [{ type: 'number', id: 'lgHot', value: '14', defaultValue: '30' }];
  L.$('lgSettingsView').querySelectorAll = (sel) => (sel === '[data-writes]' ? fields : []);
  const click = async (id) => { const b = { dataset: {}, id, closest: () => b }; L.$('tab-logs').listeners.click[0]({ target: b }); await L.settle(); };
  const sent = () => L.requests.filter((r) => /switch$/.test(r.path)).map((r) => r.body);
  await click('lgSave');
  await L.pending('/api/activity/settings').reply({ ok: true, restarting: true });
  const view = () => L.$('lgSettingsView').innerHTML;
  assert.match(view(), /role="status">Saved\. The dashboard restarts/);
  assert.match(view(), /id="lgHot"/, 'the form is still there');
  assert.equal(fields[0].disabled, true);
  assert.equal(L.$('lgSave').disabled, true);
  /* A number changed, a language switched, the switch and Save pressed, the place opened again. */
  L.timers.filter((x) => x.ms === 200).forEach((x) => x.f());
  L.run("LANG = 'fa'");
  L.document.dispatchEvent({ type: 'sd:redraw' });
  assert.match(view(), /ذخیره شد/);
  const n = L.requests.length;
  await click('lgSwitch');
  await click('lgOffGo');
  await click('lgSave');
  await L.press({ lgModeBtn: 'settings' });
  assert.deepEqual([sent(), L.requests.length], [[], n]);
  /* It answers again: the form is what the server has. */
  L.timers.filter((x) => x.ms === 2500).at(-1).f();
  await L.settle();
  await L.pending('/api/activity/header').reply(L.header());
  while (L.requests.some((r) => r.path === '/api/activity/header' && !r.answered)) await L.pending('/api/activity/header').reply(L.header());
  await L.pending('/api/activity/settings').reply({ ...LOG_SETTINGS, enabled: false });
  assert.doesNotMatch(view(), /role="status"/);
  await click('lgSwitch');
  assert.deepEqual(sent(), [{ on: true }]);
});

test('a switch without an answer is not known to be made: the settings are read again first', async () => {
  const L = await openLogSettings({ enabled: false });
  const click = async (id) => { const b = { dataset: {}, id, closest: () => b }; L.$('tab-logs').listeners.click[0]({ target: b }); await L.settle(); };
  L.run('fetch = () => Promise.reject(new TypeError("x"))');
  await click('lgSwitch');
  assert.match(L.$('lgSettingsView').innerHTML, /alert warn" role="status">No answer came/);
  assert.doesNotMatch(L.$('lgSettingsView').innerHTML, /Saved\./);
});

test('coming back asks the last question again, not what is half typed', async () => {
  const p = openPage();
  const paths = async (what) => (await p.asked(what)).map((r) => r.path);
  p.run("TAB = 'traffic'");
  p.$('trHours').value = '6';
  p.$('trClient').value = '192.0.2.7';
  const [t] = await p.asked('loadTraffic()');
  await t.reply(LISTS[4][3]);
  p.$('trClient').value = '192.0.';
  p.later(200000);
  const back = () => p.document.dispatchEvent({ type: 'visibilitychange' });
  assert.deepEqual((await paths(back)).filter((x) => /traffic/.test(x)), ['/api/traffic?hours=6&client_ip=192.0.2.7']);
  p.run("TAB = 'audit'");
  p.$('auAction').value = 'login';
  p.$('regFilter').value = 'epic';
  for (const load of ['loadAudit()', 'loadRegistry()']) await p.asked(load);
  p.$('auAction').value = 'log';
  p.$('auWho').value = 'adm';
  p.$('regFilter').value = 'epicg';
  p.later(200000);
  const again = await paths(back);
  assert.ok(again.some((x) => /audit\?limit=300&action=login&who=$/.test(x)), again.join());
  assert.ok(again.some((x) => /registry\?.*contains=epic&/.test(x)), again.join());
  /* The panel opened again: the same. The button: what the fields say. */
  assert.ok((await paths('TAB_LOADERS.audit()')).some((x) => /action=login&who=$/.test(x)));
  assert.match((await paths(() => p.$('auReload').dispatchEvent({ type: 'click' })))[0], /action=log&who=adm$/);
});

test('another range that does not come at once shows loading, not the old one', async () => {
  const p = openPage();
  p.run("LANG = 'en'; TAB = 'traffic'");
  p.$('trHours').value = '6';
  const old = { ...LISTS[4][3], top_clients: [{ client_ip: '192.0.2.77', conns: 1, problems: 0 }] };
  const [r] = await p.asked('loadTraffic()');
  await r.reply(old);
  const slow = () => p.timers.splice(0).filter((x) => x.ms === 300).forEach((x) => x.f());
  /* The same question again: no blink. */
  const [same] = await p.asked('loadTraffic()');
  slow();
  assert.match(p.$('trClients').innerHTML, /192\.0\.2\.77/);
  await same.reply(old);
  p.$('trHours').value = '24';
  const [next] = await p.asked('loadTraffic()');
  assert.match(p.$('trClients').innerHTML, /192\.0\.2\.77/, 'a quick one changes it in place');
  slow();
  assert.match(p.$('trClients').innerHTML, /state-loading/);
  assert.equal(p.$('trAt').innerHTML, '');
  await next.reply(old);
  assert.match(p.$('trClients').innerHTML, /192\.0\.2\.77/);
});

test('a new question that fails is not answered with the one before, in the other language', async () => {
  const p = openPage();
  const fail = async (what) => { for (const r of await p.asked(what)) await r.reply({ detail: 'busy' }, 500); };
  const other = () => { p.run("LANG = LANG === 'fa' ? 'en' : 'fa'; redrawAll()"); };
  const plan = { ok: true, blockers: [], warnings: [], notes: [], diff: '', target: 'first.example', token: 't', restart_units: [] };
  const [a] = await p.asked("preview('add', 'first.example', '')");
  await a.reply(plan);
  await fail("preview('add', 'second.example', '')");
  other();
  assert.doesNotMatch(p.$('planBox').innerHTML, /first\.example/);
  const found = { name: 'first.example', verdict: words('x'), warnings: [], dig: {}, covering_candidates: [] };
  p.$('lkName').value = 'first.example';
  const [l] = await p.asked('doLookup()');
  await l.reply(found);
  assert.match(p.$('lkOut').innerHTML, /first\.example/);
  p.$('lkName').value = 'second.example';
  await fail('doLookup()');
  other();
  assert.doesNotMatch(p.$('lkOut').innerHTML, /first\.example/);
  /* A restore, and the comparison it stands under. */
  const [d] = await p.asked("showBackup('one.bak')");
  await d.reply('-a.example');
  const [r] = await p.asked("planRestore('one.bak')");
  await r.reply(restorePlan({ target: 'one.bak' }));
  await fail("planRestore('one.bak')");
  other();
  assert.doesNotMatch(p.$('bkPlanOut').innerHTML, /bkConfirm/);
  await fail("showBackup('two.bak')");
  other();
  assert.doesNotMatch(p.$('bkRestore').innerHTML, /one\.bak/);
  /* The sync, the test of a name, the comparison of the two, the watched client. */
  p.run("renderSync({ target: 'BRAVO', start: [], stop: [], other: 0, lines: [], counts: {}, token: 't' })");
  await fail('previewSync()');
  other();
  assert.doesNotMatch(p.$('syncOut').innerHTML, /BRAVO/);
  p.run("LAST_PEER = { in_sync: true, message: { en: 'old compare', fa: 'old compare' }, only_mine: [], only_theirs: [] }");
  await fail('peerCompare()');
  other();
  assert.doesNotMatch(p.$('peerOut').innerHTML, /old compare/);
  p.run("LAST_GREPQ = { client_ip: '192.0.2.1', ts: 1, unproxied: [{ first_seen: 1, name: 'old.example', count: 1 }] }");
  await fail("dbgLoad('192.0.2.2')");
  other();
  assert.doesNotMatch(p.$('dbgUnproxied').innerHTML, /old\.example/);
});

test('two previews in the wrong order: the last one asked for is shown', async () => {
  const p = openPage();
  const plan = (target) => ({ ok: true, blockers: [], warnings: [], notes: [], diff: '', target, token: 't', restart_units: [] });
  const [slow] = await p.asked("preview('add', 'first.example', '')");
  const [quick] = await p.asked("preview('add', 'second.example', '')");
  await quick.reply(plan('second.example'));
  await slow.reply(plan('first.example'));
  assert.match(p.$('planBox').innerHTML, /second\.example/);
  /* While one is applied no other takes its place: its result comes there. */
  await p.asked(() => p.$('applyConfirm').listeners.keydown.at(-1)({ key: 'Enter' }));
  assert.deepEqual(await p.asked("preview('add', 'third.example', '')"), []);
});

test('the box finds the time in a hover text of the page, and still refuses a typo', async () => {
  const slice = async (text) => { const b = await boxAsks(text); return b && [b.view, b.from, b.to]; };
  const bar = ['slice', '2026-12-17T22:00', '2026-12-17T23:00'];
  for (const text of ['17 Dec, 22:00 – 23:00 (still filling)', '۱۷ دسامبر، ۲۲:۰۰ – ۲۳:۰۰ (هنوز کامل نشده)', '17 Dec 2026 22:00 – 23:00 · 12 DNS answers · 3 connections',
    'Dashboard was off 17 Dec, 22:00 – 23:00, not measured']) assert.deepEqual(await slice(text), bar, text);
  assert.deepEqual(await slice('2026-12-17 22:15:29 · 2.9 h ago · What the log has around this time, every address'), ['slice', '2026-12-17T22:00', '2026-12-17T22:30']);
  for (const text of ['exmaple 14:20', 'foo bar 14:20', '192.0.2 14:20', 'a_b c_d e_f 14:20']) assert.equal(await slice(text), undefined, text);
});

test('a refusal in the server\'s fixed words is said in Persian where the server sent it', () => {
  const p = openPage();
  const detail = (lang, a) => { p.run(`LANG = '${lang}'`); return p.run(`auditCells(${JSON.stringify({ action: 'add', target: 'x', ...a })})[1]`); };
  const a = { detail: 'plan not found', detail_fa: 'پیدا نشد' };
  assert.match(detail('fa', a), /title="plan not found">پیدا نشد</);
  assert.match(detail('en', a), />plan not found</);
  assert.match(detail('fa', { detail: "type 'a.example' exactly to confirm" }), /کلمهٔ تأیید .a\.example. نبود/);
});

test('rows and a slice of time say what is not in the log yet; a check shows it as a finding', async () => {
  const L = await bothViews(['search']);
  const gap = { en: 'What came after 14:20:05 is not in the log yet.', fa: 'x' };
  await L.press({ lgModeBtn: 'search' });
  await L.does.search('192.0.2.2 cdn.example.net');
  await (await L.asked()).reply(L.done(Object.assign(ROWS('192.0.2.2'), { notes: [gap] })));
  assert.match(L.$('lgOut').innerHTML, /not in the log yet/);
  await L.does.complaint('192.0.2.3');
  await (await L.asked()).reply(L.done(Object.assign(COMPLAINT('192.0.2.3'), {
    findings: [{ level: 'warn', code: 'gap', text: gap, fix: { en: 'look again in a minute', fa: 'x' } }] })));
  assert.match(L.$('lgCOut').innerHTML, /lv-warn[^]*not in the log yet[^]*look again in a minute/);
});

/* ================= 1.9.7: drawn again in place, and what moves ================= */
/* With a real document (tests/dom.mjs), for these are about what stays. */
const real = (tags) => openPage({ dom: true, tags });
const rowsOf = (...ids) => ids.map((i) => `<tr data-row-id="${i}" class="lv-ok"><td><button>${i}</button></td><td class="num">1</td></tr>`).join('');

test('a panel drawn again keeps the elements that did not change, with the keyboard on them', () => {
  const p = real({ box: 'tbody' });
  const box = p.$('box'), draw = (html) => { p.document.body.next = html; return p.run("patch($('box'), document.body.next)"); };
  draw(rowsOf('a', 'b', 'c'));
  const [a, b, c] = box.children;
  b.querySelector('button').focus();
  assert.equal(draw(rowsOf('a', 'b', 'c')), false, 'nothing to do');
  const writes = box.writes;
  draw(rowsOf('new', 'c', 'b').replace('<td class="num">1</td>', '<td class="num">2</td>'));
  assert.equal(box.writes, writes, 'not written as a whole');
  assert.deepEqual(box.children.map((r) => r.dataset.rowId), ['new', 'c', 'b']);
  assert.ok(box.children[1] === c && box.children[2] === b && !a.parentNode);
  assert.ok(p.document.activeElement === b.querySelector('button'));
  assert.equal(box.innerHTML.replace(' fresh', ''), rowsOf('new', 'c', 'b').replace('<td class="num">1</td>', '<td class="num">2</td>'));
  /* The new one slides in, once; those that were there do not. */
  assert.deepEqual(box.children.map((r) => r.classList.contains('fresh')), [true, false, false]);
  p.timers.splice(0).forEach((x) => x.f());
  assert.ok(!box.children[0].classList.contains('fresh'));
  /* A whole new list is not news. */
  draw(rowsOf(...Array.from({ length: 30 }, (_, i) => 'n' + i)));
  assert.equal(box.querySelectorAll('.fresh').length, 0);
  /* After "loading" there is nothing to compare with. */
  draw('<tr><td class="state-cell"></td></tr>');
  draw(rowsOf('a', 'b'));
  assert.equal(box.querySelectorAll('.fresh').length, 0);
});

test('drawn again in place is the same as written anew, also where two rows have the same key', () => {
  /* Two connections of one client to one name in the same second. */
  const p = real({ box: 'tbody' });
  const draw = (html) => { p.document.body.next = html; p.run("patch($('box'), document.body.next)"); };
  const settle = () => p.timers.splice(0).forEach((x) => x.f());
  draw(rowsOf('t1', 't1'));
  const first = p.$('box').children[0];
  for (const ids of [['t2', 't1', 't1'], ['t3', 't2', 't1', 't1'], ['t3', 't1'], ['t1', 't1', 't1']]) {
    draw(rowsOf(...ids)); settle();
    assert.deepEqual(p.$('box').children.map((r) => r.dataset.rowId), ids);
  }
  assert.ok(p.$('box').children[0] === first, 'the first is still the first');
  /* And whatever comes, in any order: rows, other tags, several numbers in one line. */
  let seed = 7;
  const rnd = (n) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
  const part = () => [
    () => `<div data-row-id="k${rnd(4)}">${rnd(30)}</div>`, () => `<p data-row-id="k${rnd(4)}">${rnd(30)}</p>`,
    () => `<div class="lg-nums"><b>${rnd(30)} <i>x${rnd(3)}</i> ${rnd(30)}</b></div>`,
    () => `<span>${rnd(9)}</span>`, () => `text ${rnd(3)}`][rnd(5)]();
  const q = real();
  for (let i = 0; i < 1500; i++) {
    const html = Array.from({ length: 1 + rnd(6) }, part).join('');
    q.document.body.next = html;
    q.run("patch($('box'), document.body.next)");
    const now = q.$('box').textContent;
    q.timers.splice(0).forEach((x) => x.f());
    assert.equal(q.$('box').innerHTML.replace(/ class=""/g, ''), html, `round ${i}`);
    assert.equal(now, q.$('box').textContent, 'and it says so while the digits move');
  }
});

test('a panel drawn again leaves alone what another script draws in it', () => {
  const p = real();
  const draw = (n) => { p.document.body.next = `<div data-row-id="x"><b>${n}</b><div class="plot" data-keep></div></div>`; p.run("patch($('box'), document.body.next)"); };
  draw(1);
  const plot = p.$('box').querySelector('.plot');
  plot.innerHTML = '<svg class="chart"></svg>';
  draw(2);
  assert.ok(p.$('box').querySelector('.plot') === plot && plot.innerHTML === '<svg class="chart"></svg>');
  assert.equal(p.$('box').querySelector('b').textContent, '2');
});

test('a changed number is the new one at once, and only its changed digits move', () => {
  const p = real();
  const draw = (v) => { p.document.body.next = `<div class="lg-nums"><div><b>${v}</b></div></div>`; p.run("patch($('box'), document.body.next)"); };
  const b = () => p.$('box').querySelector('b');
  draw('1,284 ms');
  draw('1,291 ms');
  assert.equal(b().textContent, '1,291 ms');
  assert.deepEqual(b().querySelectorAll('.roll').map((x) => x.textContent), ['9', '1']);
  /* The next number before the last one has settled. */
  draw('1,300 ms');
  assert.equal(b().textContent, '1,300 ms');
  p.timers.splice(0).forEach((x) => x.f());
  assert.equal(b().innerHTML, '1,300 ms', 'plain text again');
  /* Persian digits keep their order: one left-to-right piece. */
  draw('۱۲۳ ثانیه'); p.timers.splice(0).forEach((x) => x.f());
  draw('۱۲۴ ثانیه');
  assert.equal(b().querySelector('.reel').textContent, '۱۲۴');
  assert.deepEqual(b().querySelectorAll('.roll').map((x) => x.textContent), ['۴']);
});

test('nothing moves in a hidden tab, with the button pressed, or where the system asks for less', () => {
  for (const calm of ['document.hidden = true', "document.documentElement.dataset.motion = 'off'", 'LESS_MOTION.matches = true']) {
    const p = real({ box: 'tbody' });
    p.run(calm);
    p.document.body.next = rowsOf('a'); p.run("patch($('box'), document.body.next)");
    p.document.body.next = rowsOf('b', 'a').replace('lv-ok', 'lv-bad'); p.run("patch($('box'), document.body.next)");
    p.run("glow($('box')); beat($('box')); shake($('box')); unfold($('box'), true)");
    assert.doesNotMatch(p.document.body.innerHTML, /fresh|glow|beat|shake|arrive|leave/, calm);
    assert.ok(p.$('box').classList.contains('wrong'), 'the mark of a wrong word is no movement');
    /* What is closed is closed at once. */
    p.run("unfold($('box'), false)");
    assert.ok(p.$('box').classList.contains('hidden'));
    const n = p.timers.length;
    p.run(`drawLines($('chart'), { hours: 3, ts: 1790000000, step: 60, down: [], series: [{ ts: 1789999000, v: 1 }] },
      { title: 'CPU', lines: [{ field: 'v', name: '' }], show: String, ticks: niceNumbers, least: 1 })`);
    assert.equal(p.$('chart').querySelectorAll('.veil').length, 0);
    assert.equal(p.timers.length, n);
  }
});

test('a state that changes glows once in its new colour, and not when it stays', () => {
  const p = real();
  const draw = (lv, n) => { p.document.body.next = `<div class="cell lv-${lv}" data-row-id="x">${n}</div>`; p.run("patch($('box'), document.body.next)"); };
  const cell = () => p.$('box').querySelector('.cell');
  draw('ok', 1); draw('ok', 2);
  assert.ok(!cell().classList.contains('glow'));
  draw('bad', 3);
  assert.ok(cell().classList.contains('lv-bad') && cell().classList.contains('glow'));
  draw('bad', 4);
  assert.ok(cell().classList.contains('glow'), 'a drawing in between does not cut it off');
  p.timers.splice(0).forEach((x) => x.f());
  assert.equal(cell().className, 'cell lv-bad');
});

test('the reduce-motion button is kept in this browser, and gives way to the system', () => {
  const p = real({ motionBtn: 'button' });
  const b = p.$('motionBtn'), kept = [];
  p.run('prefs').set = (k, v) => kept.push([k, v]);
  assert.equal(b.getAttribute('aria-pressed'), 'false');
  assert.ok(b.getAttribute('aria-label'));
  b.fire('click');
  assert.equal(p.document.documentElement.dataset.motion, 'off');
  assert.equal(b.getAttribute('aria-pressed'), 'true');
  b.fire('click');
  assert.deepEqual(kept, [['sd_motion', 'off'], ['sd_motion', 'on']]);
  p.run("LESS_MOTION.matches = true; document.dispatchEvent(new CustomEvent('sd:lang'))");
  assert.ok(b.disabled && b.getAttribute('aria-pressed') === 'true');
});

test('a chart is drawn in once; after that it changes in place, under an open tooltip', () => {
  const p = real();
  const ts = 1790000000, el = p.$('chart');
  const draw = (v) => p.run(`drawLines($('chart'), { hours: 3, ts: ${ts}, step: 60, down: [], series: [{ ts: ${ts - 3000}, v: 1 }, { ts: ${ts - 60}, v: ${v} }] },
    { title: 'CPU', lines: [{ field: 'v', name: '' }], show: String, ticks: niceNumbers, least: 1 })`);
  p.run("LANG = 'en'");
  draw(2);
  const svg = el.querySelector('svg');
  assert.equal(svg.querySelectorAll('.veil').length, 1);
  p.timers.splice(0).forEach((x) => x.f());
  assert.equal(svg.querySelectorAll('.veil').length, 0);
  svg.fire('keydown', { key: 'ArrowLeft' });
  const tip = el.querySelector('.tip');
  assert.ok(!tip.classList.contains('hidden'));
  assert.match(tip.textContent, /2/);
  draw(7);
  assert.ok(el.querySelector('svg') === svg && el.querySelector('.tip') === tip);
  assert.ok(!tip.classList.contains('hidden'), 'still open');
  assert.match(tip.textContent, /7/);
  assert.equal(svg.querySelectorAll('.veil').length, 0);
  assert.equal(svg.handlers.keydown.length, 1, 'listens once');
});

test('a chart that has left the page is forgotten, though nobody points at one', () => {
  const p = real();
  const draw = (id) => p.run(`PING = { ts: 1790000000, hours: 1, step: 60, interval: 10, targets: [], down: [] };
    drawPingLane($('${id}'), ${JSON.stringify(pingTarget({ series: [{ ts: 1789999000, med: 40, avg: 40, max: 50, min: 30, sent: 6, lost: 0 }] }))}, true)`);
  for (let i = 0; i < 20; i++) { draw('c' + i); p.$('c' + i).remove(); }
  assert.ok(p.run('LINKED.size') <= 1, String(p.run('LINKED.size')));
});

test('Problems is drawn again in place; a refused Acknowledge says why', async () => {
  const p = real({ evHistory: 'tbody' });
  p.run("LANG = 'en'; TAB = 'events'");
  const ev = (id, more) => ({ id, fingerprint: 'f' + id, subject: 's' + id, severity: 'warning', started_at: 1, detail_en: 'd', detail_fa: 'd', ...more });
  const got = (open, recent = open) => ({ enabled: true, open, recent, notifiers: [] });
  await (await p.asked('loadEvents()'))[0].reply(got([ev(1), ev(2)]));
  const [one, two] = p.$('evOpen').children;
  const b = two.querySelector('.ev-ack');
  b.focus();
  const [ack] = await p.asked(() => b.fire('click'));
  assert.equal(ack.path, '/api/events/ack');
  const again = await p.asked(() => ack.reply({ detail: 'history is locked' }, 503));
  await again[0].reply(got([ev(1), ev(2)]));
  assert.match(p.$('evOpen').children[1].textContent, /history is locked/);
  assert.ok(p.$('evOpen').children[0] === one && p.$('evOpen').children[1] === two && p.document.activeElement === b);
  /* One of them ends: the list under it is read again, for it is in there now. */
  const read = (await p.asked(`onEvents(${JSON.stringify({ open: [ev(2)], summary: {} })})`)).find((r) => r.path.startsWith('/api/events'));
  await read.reply(got([ev(2)], [ev(2), ev(1, { resolved_at: 50 })]));
  assert.equal(p.$('evHistory').rows.length, 2);
  assert.deepEqual(await p.asked(`onEvents(${JSON.stringify({ open: [ev(2)], summary: {} })})`), [], 'nothing new, nothing asked');
});

test('a wrong word shakes its row, and both ways to apply come back', async () => {
  const p = real({ applyConfirm: 'input' });
  const plan = { ok: true, blockers: [], warnings: [], notes: [], diff: '', target: 'a.example', token: 't', both: true,
    restart_units: ['sniproxy'], update_script: '/u', backup_dir: '/b' };
  p.run("LANG = 'en'");
  const [ready] = await p.asked(`LAST_PLAN = ${JSON.stringify(plan)}; renderPlan(LAST_PLAN)`);
  await ready.reply({ ok: true });
  p.$('applyConfirm').value = 'a.exmple';
  const [sent] = await p.asked('applyPlan(LAST_PLAN, true)');
  assert.ok(p.$('applyGo').disabled && p.$('applyBoth').disabled);
  const next = await p.asked(() => sent.reply({ detail: 'type the name' }, 400));
  assert.ok(!p.$('applyGo').disabled, 'this server alone is possible again');
  assert.deepEqual(next.map((r) => r.path), ['/api/peer/ready'], 'and the other is asked whether it still answers');
  await next[0].reply({ ok: true });
  assert.ok(!p.$('applyBoth').disabled);
  const row = p.$('applyConfirm').closest('.confirm-row, .toolbar');
  assert.ok(row.classList.contains('wrong') && row.classList.contains('shake'));
  p.$('applyConfirm').fire('input');
  assert.ok(!row.classList.contains('wrong'));
});

test('the way of a sync cannot be changed while it is being written', async () => {
  const p = real({ syncConfirm: 'input' });
  p.run("SYNC_PLAN = { token: 't', target: 'BRAVO', direction: 'push', diff: '', ok: true, blockers: [], warnings: [] }");
  ['syncGo', 'syncResult', 'syncPush', 'syncPull'].forEach((id) => p.$(id));
  const [sent] = await p.asked('applySync()');
  assert.ok(p.$('syncPush').disabled && p.$('syncPull').disabled);
  p.run("openSync('pull')");
  assert.ok(p.run('SYNC_PLAN') !== null, 'nor from a link to it');
  await sent.reply({ ok: true, steps: [] });
  assert.ok(!p.$('syncPush').disabled && !p.$('syncPull').disabled);
  assert.match(p.$('syncResult').innerHTML, /alert ok done/);
});

test('saving the other server leaves what is typed in the other cards', async () => {
  const p = openPage();
  p.run(`SET = ${JSON.stringify({ ...SETTINGS, peer: { ...SETTINGS.peer, enabled: true, host: '192.0.2.2' } })}; ACCESS_DIRTY = true`);
  p.$('setPort').value = '9999';
  Object.assign(p.$('setPeerOn'), { checked: true });
  p.$('setPeerName').value = 'BRAVO';
  const [save] = await p.asked(() => p.$('setPeerSave').dispatchEvent({ type: 'click' }));
  assert.equal(save.path, '/api/settings/peer');
  const next = await p.asked(() => save.reply({}));      // a reload of the page would throw here
  assert.deepEqual(next.map((r) => r.path), ['/api/settings']);
  await next[0].reply({ ...SETTINGS, peer: { ...SETTINGS.peer, enabled: true, host: '192.0.2.2', name: 'BRAVO' } });
  assert.equal(p.$('setPort').value, '9999');
  assert.match(p.$('setPeerResult').innerHTML, /alert ok done/);
  assert.match(p.$('peerProbe').textContent, /BRAVO$/);
});

test('every movement is of transform or opacity, ends by itself, and can be switched off', () => {
  const css = readFileSync(new URL('style.css', STATIC), 'utf8');
  const frames = [...css.matchAll(/@keyframes ([\w-]+) \{((?:[^{}]*\{[^{}]*\})+)\s*\}/g)];
  assert.ok(frames.length >= 10);
  for (const [, name, body] of frames) {
    for (const [, props] of body.matchAll(/\{([^{}]*)\}/g)) {
      props.split(';').map((x) => x.split(':')[0].trim()).filter(Boolean)
        .forEach((k) => assert.ok(['transform', 'opacity'].includes(k), `${name}: ${k}`));
    }
  }
  assert.doesNotMatch(css, /infinite/);
  for (const [, what] of css.matchAll(/transition:\s*([^;}]+)/g)) {
    if (/none/.test(what)) continue;
    what.split(/,(?![^(]*\))/).forEach((x) => assert.match(x.trim(), /^(transform|opacity|visibility)\b/, what));
  }
  const off = /animation: none !important; transition: none !important;/;
  assert.match(css.split('@media (prefers-reduced-motion: reduce)').pop(), off);
  const button = css.slice(css.lastIndexOf('\n/*', css.lastIndexOf('html[data-motion="off"]')));
  assert.match(button, off);
  for (const what of ['*', '*::before', '*::after']) assert.ok(button.includes(`html[data-motion="off"] ${what}${what === '*::after' ? ' {' : ','}`), what);
  /* Nothing after "::" counts inside :is(), :not(), :where() or :has(): the browser drops it without a word. */
  assert.doesNotMatch(css.replace(/\/\*[^]*?\*\//g, ''), /:(?:is|not|where|has)\([^)]*::/);
  /* What is wrong is readable from its first moment. */
  assert.match(css, /\.problem-row\.fresh \{ animation: settle/);
  assert.match(css, /\.panel\.enter :has\(\.problem-row, \.alert\.error\) \{ animation: none; \}/);
  assert.doesNotMatch(frames.find((x) => x[1] === 'settle')[0], /opacity/);
});

test('what a screen reader hears has a name: groups, tabs, meters and charts', () => {
  for (const f of ['_logs.html', '_panels.html', 'index.html', 'activity.html']) {
    const html = readFileSync(new URL('../templates/' + f, STATIC), 'utf8');
    for (const [tag] of html.matchAll(/<[^>]*role="(?:group|tablist|tabpanel)"[^>]*>/g)) {
      assert.match(tag, /aria-label|data-lg-label|data-i18n-(?:label|title)/, `${f}: ${tag}`);
    }
  }
  const logs = readFileSync(new URL('logs.js', STATIC), 'utf8');
  for (const [tag] of logs.matchAll(/<svg[^>]*role="(?:img|meter)"[\s\S]*?>/g)) assert.match(tag, /aria-label/, tag);
  assert.match(logs, /id="lgShare"[^>]*aria-label/);
});

test('the watch of blocked ports keeps its place and its rows, round after round', async () => {
  const p = real();
  p.run("LANG = 'en'; TAB = 'ports'");
  const row = (dport, unanswered) => ({ client_ip: '192.0.2.9', dst_ip: '198.51.100.4', dport, unanswered, answered: 0, verdict: 'closed' });
  const got = (...rows) => ({ running: true, available: true, config_enabled: true, rows });
  await (await p.asked('pollPortwatch()'))[0].reply(got(row(3074, 1), row(5223, 1)));
  const box = p.$('pwOut'), table = box.querySelector('table'), writes = box.writes;
  await (await p.asked('pollPortwatch()'))[0].reply(got(row(3074, 8), row(5223, 1)));
  assert.ok(box.querySelector('table') === table, 'the same table, so what is scrolled stays where it is');
  assert.equal(box.writes, writes, 'and nothing was written anew');
  assert.deepEqual(table.querySelectorAll('td').slice(0, 4).map((c) => c.textContent), ['192.0.2.9', '198.51.100.4', '3074', '8']);
});

test('the menu of an address: closed by Escape or by going on, and the keyboard is back where it was', () => {
  const p = real();
  p.run("LANG = 'en'");
  const cell = p.$('cell');
  cell.className = 'panel active';
  cell.innerHTML = '<button data-ipm="192.0.2.9">192.0.2.9</button><button>next</button>';
  const [b, next] = cell.children;
  const open = () => { p.document.body.now = b; p.run('ipMenuOpen(document.body.now)'); return p.document.body.querySelector('#ipMenu'); };
  const menu = open();
  assert.ok(menu.contains(p.document.activeElement));
  p.document.activeElement.fire('keydown', { key: 'Escape' });
  assert.ok(!menu.isConnected && p.document.activeElement === b);
  /* Drawn again meanwhile: the button with the same address. */
  const second = open();
  cell.innerHTML = '<button data-ipm="192.0.2.8">192.0.2.8</button><button data-ipm="192.0.2.9">192.0.2.9</button>';
  p.document.activeElement.fire('keydown', { key: 'Escape' });
  assert.ok(!second.isConnected && p.document.activeElement === cell.children[1]);
  /* Tab leaves it: nothing stays open behind the keyboard. */
  cell.append(b, next);
  const third = open();
  p.document.activeElement.fire('focusout', { relatedTarget: next });
  assert.ok(!third.isConnected);
});

test('giving the keyboard back after a refresh never scrolls the page', () => {
  /* Only where the operator pressed something is a field shown and entered. */
  const pressed = { 'app.js': 5, 'names.js': 3, 'logs.js': 1, 'settings.js': 1, 'systems.js': 1 };
  for (const f of ['app', 'common', 'domains', 'health', 'logs', 'motion', 'names', 'ping', 'overview', 'settings', 'systems', 'pair', 'same', 'telegram']) {
    const text = readFileSync(new URL(`../src/smartdns_dash/static/${f}.js`, import.meta.url), 'utf8');
    const plain = (text.match(/\.focus\(\)/g) || []).length;
    assert.equal(plain, pressed[f + '.js'] || 0, `${f}.js: a focus() without preventScroll`);
  }
});

test('an allow-list without the paired server is saved only after that was said', async () => {
  const p = openPage();
  p.run(`LANG = 'en'; SET = ${JSON.stringify(SETTINGS)}; drawSettings()`);
  const note = { en: 'BRAVO is <not> on this list.', fa: 'x' };
  const press = () => p.asked(() => p.$('setAccessGo').dispatchEvent({ type: 'click' }));
  const edit = () => { p.$('setAllow').value = '198.51.100.7'; p.$('setAllow').dispatchEvent({ type: 'input' }); };
  edit();
  const [first] = await press();
  assert.equal(first.path, '/api/settings/access/preview');
  assert.deepEqual(await p.asked(() => first.reply({ locks_out: null, peer_note: note })), [], 'nothing is sent yet');
  assert.match(p.$('setAccessOut').innerHTML, /BRAVO is &lt;not&gt; on this list\. Nothing is saved yet/);
  assert.ok(!p.$('setAccessGo').disabled);
  const [again] = await press();
  const [apply] = await p.asked(() => again.reply({ locks_out: null, peer_note: note }));
  assert.equal(apply.path, '/api/settings/access/apply');
  await apply.reply({ detail: 'no' }, 400);
  /* Another edit is another question. */
  edit();
  assert.doesNotMatch(p.$('setAccessOut').innerHTML, /BRAVO/);
  const [third] = await press();
  assert.deepEqual(await p.asked(() => third.reply({ locks_out: null, peer_note: note })), []);
  /* Without a pair, or with it on the list, one press is enough. */
  edit();
  const [plainOne] = await press();
  assert.equal((await p.asked(() => plainOne.reply({ locks_out: null })))[0].path, '/api/settings/access/apply');
});

test('saving the other server sends one request, and its result stays beside the test of the connection', async () => {
  const p = openPage();
  const paired = { ...SETTINGS, peer: { ...SETTINGS.peer, enabled: true, host: '192.0.2.12', name: 'BRAVO', test: null } };
  p.run(`LANG = 'en'; TAB = 'pair'; SET = ${JSON.stringify(SETTINGS)}; drawSettings()`);
  p.$('setPeerOn').checked = true; p.$('setPeerHost').value = '192.0.2.12'; p.$('setPeerName').value = 'BRAVO';
  const press = () => p.$('setPeerSave').dispatchEvent({ type: 'click' });
  const sent = await p.asked(press);
  assert.deepEqual(sent.map((r) => r.path), ['/api/settings/peer']);
  assert.ok(p.$('setPeerSave').disabled, 'no second one while it runs');
  const [again] = await p.asked(() => sent[0].reply({ ok: true }));
  assert.equal(again.path, '/api/settings');
  const after = await p.asked(() => again.reply(paired));
  assert.ok(!p.$('setPeerSave').disabled);
  assert.match(p.$('setPeerResult').innerHTML, /Saved/);
  const ready = after.find((r) => r.path === '/api/peer/ready');
  if (ready) await ready.reply({ ok: true, version: '1.9.7', ts: Date.now() / 1000, age_s: 0, method: 'ssh', ssh: true });
  assert.match(p.$('setPeerResult').innerHTML, /Saved/);
  p.run('peerEdited()'); p.run('drawPeerResult()');
  assert.doesNotMatch(p.$('setPeerResult').innerHTML, /Saved/);
});

/* ================= 1.10.0: users, tokens, other systems ================= */
const USERS = { users: [{ name: 'admin', role: 'operator', you: true, disabled: false, last_login: 1790000000 },
  { name: 'sara', role: 'viewer', you: false, disabled: false, last_login: null },
  { name: 'noc', role: 'logs', you: false, disabled: true, last_login: null }],
trouble: '', min_password: { operator: 8, viewer: 8, logs: 12 } };
const TOKENS = { fingerprint: 'ab'.repeat(32), https: true, days: 365, trouble: '',
  scopes: ['monitor', 'alerts', 'traffic', 'logs', 'domains:read'],
  tokens: [{ id: '0a1b2c3d', name: 'central', scopes: ['monitor'], from: ['192.0.2.50'], created: 1, expires: 1999999999,
    expired: false, by: 'admin', last_used: null, last_from: null }] };
const REFS = [{ id: 'r1', name: 'DNS-A', url: 'https://203.0.113.80:9443', pin: '', auto: true,
  last: { ts: 1790000000, in_sync: false, same_file: false, only_here: 2, only_there: 1, other_lines: 0, failed: null } }];
const press = (p, box, sel, data) => p.asked(() => p.$(box).dispatchEvent({ type: 'click',
  target: { closest: (q) => (q.includes(sel) ? { dataset: data } : null) } }));

test('each part of Settings asks only for its own', async () => {
  const p = openPage();
  const paths = async (tab) => (await p.asked(`openedSystems('${tab}')`)).map((r) => r.path);
  assert.deepEqual(await paths('users'), ['/api/settings/users', '/api/settings/tokens']);
  assert.deepEqual(await paths('systems'), ['/api/references', '/api/settings/names']);
  assert.deepEqual(await paths('alerts'), ['/api/settings/webhook']);
  assert.deepEqual(await paths('pair'), ['/api/settings/neighbour']);
  assert.deepEqual(await paths('peer'), ['/api/references']);
  assert.deepEqual(await paths('settings'), []);
});

test('one cannot shut oneself out in the list of users, and a name is only text', () => {
  const p = openPage();
  const evil = { ...USERS.users[1], name: '<img src=x>' };
  p.run(`LANG = 'en'; SY.users = ${JSON.stringify({ ...USERS, users: [...USERS.users, evil] })}; drawUsers()`);
  const html = p.$('usList').innerHTML;
  const rows = html.split('<tr data-row-id=').slice(1);
  assert.equal((rows[0].match(/ disabled>/g) || []).length, 3, 'role, disable and remove');
  assert.match(rows[0], /data-us="password" data-n="admin">/);
  assert.equal((rows[1].match(/ disabled>/g) || []).length, 0);
  assert.match(rows[2], /data-us="enable"/);
  assert.doesNotMatch(html, /<img/);
});

test('removing a user asks first, and sends nothing before the answer', async () => {
  const p = openPage();
  p.run(`LANG = 'en'; SY.users = ${JSON.stringify(USERS)}; drawUsers()`);
  assert.deepEqual(await press(p, 'usList', 'data-us', { us: 'remove', n: 'sara' }), []);
  assert.match(p.run('SY_ASK.html()'), /sara/);
  assert.equal(p.run('SY_ASK.danger'), true);
  const [r] = await p.asked("void SY_ASK.go('')");
  assert.equal(r.path, '/api/settings/users/remove');
  await r.reply({ ...USERS, users: USERS.users.slice(0, 1) });
  assert.doesNotMatch(p.$('usList').innerHTML, /sara/);
  assert.match(p.$('usOut').innerHTML, /sara/);
});

test('a token and a secret are shown once, and are gone when the place is left', () => {
  const p = openPage();
  p.run(`LANG = 'en'; TAB = 'users'; sayOnce('tk', 'x', () => 'x', 'sd1_secret'); TAB = 'alerts'; sayOnce('wh', 'y', () => 'y', 'whsecret')`);
  assert.match(p.$('tkOut').innerHTML, /sd1_secret/);
  p.run("openedSystems('overview')");
  assert.doesNotMatch(p.$('tkOut').innerHTML + p.$('whOut').innerHTML, /secret/);
  assert.equal(p.run('SY_SAID.tk'), null);
});

test('the role logs asks for a new password, another role does not', () => {
  const p = openPage();
  p.run(`LANG = 'en'; SY.users = { users: [], min_password: { operator: 8, viewer: 8, logs: 12 } }; userAsk('role', 'ann', 'logs')`);
  assert.match(p.run('SY_ASK.html()'), /needs a new password\. The password has at least 12 .*type="password"/s);
  p.run("userAsk('role', 'ann', 'viewer')");
  assert.doesNotMatch(p.run('SY_ASK.html()'), /password/);
});

test('the tokens say when they end and what they read, and the fingerprint is there for the other side', () => {
  const p = openPage();
  const soon = { ...TOKENS.tokens[0], id: 'x', name: 'portal', expires: 1 };
  p.run(`LANG = 'en'; SY.tokens = ${JSON.stringify({ ...TOKENS, tokens: [...TOKENS.tokens, { ...soon, expired: true }] })}; drawTokens()`);
  assert.match(p.$('tkList').innerHTML, /central/);
  assert.match(p.$('tkList').innerHTML, /expired/);
  assert.match(p.$('tkHow').innerHTML, /(ab){32}/);
  assert.doesNotMatch(p.$('tkHow').innerHTML, /plain HTTP/);
  p.run('SY.tokens.https = false; drawTokens()');
  assert.match(p.$('tkHow').innerHTML, /plain HTTP/);
});

test('a comparison with a reference server says its own sentence and shows the other lines', async () => {
  const p = openPage();
  p.run(`LANG = 'en'; TAB = 'peer'; SY.refs = ${JSON.stringify(REFS)}; drawRefs()`);
  assert.match(p.$('prLast').innerHTML, /names only here: 2, only there: 1/);
  const [r] = await p.asked("void compareRef('r1')");
  assert.equal(r.path, '/api/references/diff?id=r1');
  assert.equal(p.$('prGo').disabled, true, 'not twice at once');
  await r.reply({ id: 'r1', in_sync: true, same_file: false, message: { en: 'The same names.', fa: 'x' },
    my_name: 'A', their_name: 'DNS-A', my_count: 1, their_count: 1, only_mine: [], only_theirs: [],
    other_count: 3, other_lines: [{ name: 'a.example', here: 'a.example # <b>', there: 'a.example', group_here: 'g', group_there: null }] });
  const html = p.$('refOut').innerHTML;
  assert.equal(p.$('prGo').disabled, false);
  assert.match(html, /The same names\./);
  assert.match(html, /a\.example # &lt;b&gt; {2}<i>@g<\/i>/);
  assert.match(html, /And 2 more/);
  assert.equal(p.$('peerOut').innerHTML, '', 'the pair is somewhere else');
});

test('a card of the webhook that is typed in is not drawn over', () => {
  const p = openPage();
  p.$('whUrl').value = 'https://half';
  p.run(`LANG = 'en'; SY.hook = { set: true, url: 'https://c.example/h', pin: '', last_ok: null, waiting: 3, since: 5,
    failed: { at: 5, why: { en: 'no <answer>', fa: 'x' } } }; drawHook()`);
  assert.equal(p.$('whUrl').value, 'https://half');
  assert.match(p.$('whNow').innerHTML, /no &lt;answer&gt;/);
});

/* ================= 1.10.1 ================= */
const systemsPage = (tab = 'users') => {
  const p = real({ usRole: 'select', whUrl: 'input', whPin: 'input' });
  p.$('usRole').innerHTML = '<option value="viewer"></option>';
  p.$('usRole').value = 'viewer';
  p.run(`LANG = 'en'; TAB = '${tab}'; SY.users = ${JSON.stringify(USERS)}; SY.tokens = ${JSON.stringify(TOKENS)};
    SY.hook = { set: true, url: 'https://c.example/h', pin: '', last_ok: null, waiting: 0 }; SY.refs = ${JSON.stringify(REFS)}`);
  p.run('drawUsers(); drawTokens(); drawHook(); drawRefs()');
  return p;
};
const click = (p, box, sel) => p.asked(() => { const b = p.$(box).querySelector(sel); b.focus(); b.fire('click'); });

test('a list and a box that somebody has used show what the server says next', () => {
  const p = systemsPage();
  const option = (role) => p.$('usList').querySelectorAll('tr').find((r) => r.dataset.rowId === 'sara').querySelector(`[value="${role}"]`);
  const viewer = option('viewer');
  p.run("SY.users.users[1].role = 'operator'; drawUsers()");
  assert.ok(option('viewer') === viewer, 'drawn in place');
  assert.equal(option('operator').selected, true);
  const box = p.$('rfList').querySelector('input');
  box.checked = true;
  p.run('SY.refs[0].auto = false; drawRefs()');
  assert.ok(p.$('rfList').querySelector('input') === box);
  assert.equal(box.checked, false);
  p.run('SY.refs[0].auto = true; drawRefs()');
  assert.equal(box.checked, true);
});

test('the box of a row that went does not become the one of the next row', () => {
  const p = systemsPage('systems');
  p.run("SY.refs = [SY.refs[0], { ...SY.refs[0], id: 'r2', name: 'DNS-B', auto: false }]; drawRefs()");
  const [, second] = p.$('rfList').querySelectorAll('input');
  p.run('SY.refs = SY.refs.slice(1); drawRefs()');
  assert.ok(p.$('rfList').querySelector('input') === second);
});

test('what was typed for one question is not in the next one', async () => {
  const p = systemsPage();
  const field = () => p.$('usAsk').querySelector('input');
  await click(p, 'usList', '[data-us="password"]');
  field().value = 'for admin';
  /* The same question, drawn again in another language: it stays. */
  p.run("LANG = 'fa'; drawSystems(); LANG = 'en'; drawSystems()");
  assert.equal(field().value, 'for admin');
  await p.asked(() => p.$('usList').querySelectorAll('[data-us="password"]')[1].fire('click'));
  assert.match(p.$('usAsk').innerHTML, /sara/);
  assert.equal(field().value, '');
});

test('a token that is shown once stays until it is closed, whatever else is done', async () => {
  const p = systemsPage();
  p.run("sayOnce('tk', 'one', () => 'The token of one.', 'sd1_one'); sayOnce('tk', 'two', () => 'The token of two.', 'sd1_two')");
  await click(p, 'tkList', '[data-tk]');
  assert.match(p.$('tkAsk').innerHTML, /central/);
  assert.match(p.$('tkOut').innerHTML, /sd1_one[^]*sd1_two/);
  const [r] = await p.asked(() => p.$('tkAsk').querySelector('form').fire('submit'));
  assert.equal(r.path, '/api/settings/tokens/revoke');
  await r.reply({ ...TOKENS, tokens: [] });
  assert.match(p.$('tkOut').innerHTML, /sd1_one[^]*sd1_two[^]*central/);
  await click(p, 'tkOut', '[data-once="one"]');
  assert.doesNotMatch(p.$('tkOut').innerHTML, /sd1_one/);
  assert.match(p.$('tkOut').innerHTML, /sd1_two/);
  p.run("openedSystems('overview')");
  assert.doesNotMatch(p.$('tkOut').innerHTML, /sd1_/);
  assert.equal(p.run('SY_ONCE.tk.size'), 0);
});

test('a secret that comes after the place was left is not put into the page', async () => {
  const p = systemsPage();
  p.run("TAB = 'users'");
  p.$('tkName').value = 'late'; p.$('tkFrom').value = '192.0.2.50'; p.$('tkDays').value = '30';
  const [made] = await p.asked(() => p.$('tkForm').fire('submit'));
  assert.equal(made.path, '/api/settings/tokens/add');
  p.run("TAB = 'overview'; openedSystems('overview')");
  await made.reply({ ...TOKENS, token: 'sd1_late' });
  const all = () => p.document.body.innerHTML;
  assert.doesNotMatch(all(), /sd1_late/);
  p.run("TAB = 'users'; openedSystems('users')");
  assert.doesNotMatch(all(), /sd1_late/);
  assert.match(p.$('tkOut').innerHTML, /late[^]*Revoke it and make another one/);
  p.run("TAB = 'alerts'; openedSystems('alerts')");
  await click(p, 'whNow', '[data-wh="secret"]');
  const [fresh] = await p.asked(() => p.$('whAsk').querySelector('form').fire('submit'));
  p.run("TAB = 'users'; openedSystems('users')");
  await fresh.reply({ set: true, url: 'https://c.example/h', pin: '', last_ok: null, waiting: 0, secret: 'whlate' });
  p.run("TAB = 'alerts'; openedSystems('alerts')");
  assert.doesNotMatch(all(), /whlate/);
  assert.match(p.$('whOut').innerHTML, /not shown/);
});

test('the answer to one question leaves another one, and whoever types elsewhere, alone', async () => {
  const p = systemsPage();
  const submit = async (box) => (await p.asked(() => p.$(box).querySelector('form').fire('submit')))[0];
  await click(p, 'usList', '[data-us="password"]');
  const first = await submit('usAsk');
  await click(p, 'tkList', '[data-tk]');
  const second = await submit('tkAsk');
  const form = p.$('tkAsk').querySelector('form');
  await first.reply(USERS);
  assert.ok(p.$('tkAsk').querySelector('form') === form, 'not drawn again');
  assert.equal(p.$('tkAsk').querySelector('[data-ask="yes"]').disabled, true, 'not sent twice');
  assert.equal(await submit('tkAsk'), undefined);
  p.$('tkName').focus();
  await second.reply({ ...TOKENS, tokens: [] });
  assert.ok(p.document.activeElement === p.$('tkName'));
  assert.equal(p.$('tkAsk').innerHTML, '');
});

test('a token is extended by the number of days that is in the box', async () => {
  const p = systemsPage();
  p.run("LANG = 'en'");
  /* What is no number of days is not a year: the server refuses it. */
  for (const [typed, days] of [['30', 30], [null, 365], ['0', 0], ['', 0]]) {
    await click(p, 'tkList', '[data-tk-more]');
    assert.match(p.$('tkAsk').innerHTML, /central[^]*required/);
    assert.equal(p.$('tkAsk').querySelector('input').value, '365');
    if (typed !== null) p.$('tkAsk').querySelector('input').value = typed;
    const [r] = await p.asked(() => p.$('tkAsk').querySelector('form').fire('submit'));
    assert.equal(r.path, '/api/settings/tokens/extend');
    assert.deepEqual(JSON.parse(r.body), { name: 'central', days });
    await r.reply(TOKENS);
    assert.equal(p.$('tkAsk').innerHTML, '');
    assert.match(p.$('tkOut').innerHTML, /good until/);
  }
});

test('a webhook that would tell of nothing says why', () => {
  const p = systemsPage();
  p.run(`SY.hook = { set: true, url: 'https://c.example/h', pin: '', last_ok: null, waiting: 0, failed: null,
    blind: { en: 'The history is switched off', fa: 'تاریخچه خاموش است' } }; drawHook()`);
  assert.match(p.$('whNow').innerHTML, /alert error[^]*The history is switched off/);
  p.run('SY.hook = { ...SY.hook, blind: null }; drawHook()');
  assert.doesNotMatch(p.$('whNow').innerHTML, /alert error/);
});

test('a token that is revoked, or a webhook that is removed, takes its secret away', async () => {
  const p = systemsPage();
  p.run("sayOnce('tk', 'central', () => 'x', 'sd1_central'); TAB = 'alerts'; sayOnce('wh', 'webhook', () => 'y', 'whsecret')");
  await click(p, 'tkList', '[data-tk]');
  const [r] = await p.asked(() => p.$('tkAsk').querySelector('form').fire('submit'));
  await r.reply({ ...TOKENS, tokens: [] });
  assert.doesNotMatch(p.$('tkOut').innerHTML, /sd1_central/);
  await click(p, 'whNow', '[data-wh="remove"]');
  const [h] = await p.asked(() => p.$('whAsk').querySelector('form').fire('submit'));
  await h.reply({ set: false });
  assert.doesNotMatch(p.$('whOut').innerHTML, /whsecret/);
});

test('after a question the keyboard is where it was asked from, or at the answer', async () => {
  const p = systemsPage();
  const at = () => p.document.activeElement;
  await click(p, 'usList', '[data-us="password"]');
  const from = p.$('usList').querySelector('[data-us="password"]');
  assert.ok(at() === p.$('usAsk').querySelector('input'));
  await click(p, 'usAsk', '[data-ask="no"]');
  assert.ok(at() === from, 'Cancel');
  /* Refused: the question is still there, and so is the keyboard. */
  await click(p, 'usList', '[data-us="password"]');
  const submit = async () => (await p.asked(() => p.$('usAsk').querySelector('form').fire('submit')))[0];
  await (await submit()).reply({ detail: 'too short' }, 400);
  assert.ok(at() === p.$('usAsk').querySelector('input'));
  await (await submit()).reply(USERS);
  assert.ok(at() === from, 'done, and the row is still there');
  /* The row went with it. */
  const sara = p.$('usList').querySelectorAll('[data-us="remove"]')[1];
  sara.focus(); sara.fire('click');
  await (await submit()).reply({ ...USERS, users: [USERS.users[0]] });
  assert.ok(at() === p.$('usOut'));
});

test('without the settings the card of the other server says why, and does not look switched off', async () => {
  const p = real({ setPeerCard: 'div' });
  const [r] = await p.asked("SET = null; void loadSettings()");
  assert.ok(p.$('setPeerCard').classList.contains('unread'));
  assert.match(p.$('setPeerState').innerHTML, /state-loading/);
  await r.reply({ detail: 'the server is restarting' }, 503);
  assert.match(p.$('setPeerState').innerHTML, /state-error[^]*restarting/);
  assert.ok(p.$('setPeerCard').classList.contains('unread'));
  const css = readFileSync(new URL('style.css', STATIC), 'utf8');
  assert.match(css, /#setPeerCard\.unread > :not\(h2, #setPeerState\) \{ display: none; \}/);
  const html = readFileSync(new URL('../templates/_panels.html', STATIC), 'utf8');
  assert.match(html, /<div class="card" id="setPeerCard">\s*<h2[^>]*>The other server<\/h2>\s*<div id="setPeerState"><\/div>/);
});

test('the help of "this dashboard" has the commands for a full server', () => {
  const p = openPage();
  for (const lang of ['en', 'fa']) {
    const html = p.run(`LANG = '${lang}'; CHECKS.dashboard.help()`);
    assert.match(html, /<code class="cmd" dir="ltr">systemctl set-property --runtime smartdns-dashboard\.service CPUWeight=20<\/code>/);
    assert.match(html, /<code class="cmd" dir="ltr">cd \S+ &amp;&amp; echo 0 &gt; cpu\.idle &amp;&amp; echo 20 &gt; cpu\.weight<\/code>/);
  }
});

/* ================= 1.10.3: under a problem, and planned work ================= */

const PROBLEM = (id, more) => ({ id, fingerprint: 'service:x:down', subject: 'x', kind: 'service', severity: 'critical',
  started_at: 1790000000 + id, detail_en: 'x is down', detail_fa: 'd', ...more });
const NOTE = (id, of, text = 'the <b>cable</b>') => ({ id, started_at: 1790000000 + of, ts: 1790000100, author: 'ann', text });
async function problems(p, open, recent = open, more = {}) {
  p.run("LANG = 'en'; TAB = 'events'");
  await (await p.asked('loadEvents()'))[0].reply({ enabled: true, open, recent, notifiers: [], notes: {}, planned: null, ...more });
}
const on = (p, type, e) => p.document.dispatchEvent({ type, ...e });
const pbButton = (p, key) => [...p.$('evOpen').querySelectorAll('button')].find((b) => `${b.dataset.pb}:${b.dataset.of}` === key);

test('what was written about a problem is there when it returns, and is text', async () => {
  const p = real({ evHistory: 'tbody' });
  await problems(p, [PROBLEM(2)], [PROBLEM(2), PROBLEM(1, { resolved_at: 1790000050 })], { notes: { 'service:x:down': [NOTE(9, 1)] } });
  const html = p.$('evOpen').innerHTML;
  assert.match(html, /the &lt;b&gt;cable/);
  assert.match(html, /an earlier time/);
  assert.doesNotMatch(p.$('evHistory').innerHTML, /cable/, 'the history says only how many');
  assert.match(p.$('evHistory').innerHTML, /Notes \(1\)/);
  assert.doesNotMatch(p.$('evHistory').innerHTML, /data-of="2"/, 'what is open has its buttons once, above');
});

test('the hour before is asked for once it is opened, and says who did what', async () => {
  const p = real({ evHistory: 'tbody' });
  await problems(p, [PROBLEM(2)]);
  const b = { target: pbButton(p, 'before:2') };
  const [r] = await p.asked(() => on(p, 'click', b));
  assert.equal(r.path, '/api/events/before?id=2');
  await r.reply({ id: 2, from: 1789996402, until: 1790000002, changes_known: false, more: false,
    changes: [{ ts: 1790000000, actor: 'ann', action: 'add', target: 'a<b>.example', outcome: 'applied', detail: '' },
      { ts: 1789999000, actor: 'cli/root', action: 'update', target: '', outcome: 'failed', detail: 'no <space>' }],
    starts: [{ unit: 'dnsdist', started_at: 1789998000 }], off: [[1789997000, 1789997100]],
    problems: [PROBLEM(0, { started_at: 1789999500, resolved_at: 1789999600 })],
    ping: [{ label: 'gate', from: 1789999200, until: 1789999260, lost: 3, sent: 6 }] });
  const html = p.$('evOpen').innerHTML;
  const at = (text) => { assert.ok(html.includes(text), `${text} in ${html}`); return html.indexOf(text); };
  const order = [at('a&lt;b&gt;.example'), at(': ended'), at(': began'), at('3 of 6'), at('no &lt;space&gt;'), at('dnsdist'), at('This dashboard was off')];
  assert.deepEqual(order, [...order].sort((a, b) => a - b), 'the last one first');
  at('are not kept any more');
  assert.deepEqual(await p.asked('renderEvents()'), [], 'asked once');
  on(p, 'click', { target: pbButton(p, 'before:2') });
  assert.doesNotMatch(p.$('evOpen').innerHTML, /dnsdist/);
});

test('a refusal of the hour before is said, and nothing else is lost', async () => {
  const p = real({ evHistory: 'tbody' });
  await problems(p, [PROBLEM(2)]);
  const [r] = await p.asked(() => on(p, 'click', { target: pbButton(p, 'before:2') }));
  await r.reply({ detail: 'history is locked' }, 503);
  assert.match(p.$('evOpen').innerHTML, /history is locked/);
});

test('a note that is being typed outlives a redraw and a refusal, and is gone once saved', async () => {
  const p = real({ evHistory: 'tbody' });
  await problems(p, [PROBLEM(2)]);
  on(p, 'click', { target: pbButton(p, 'notes:2') });
  const field = p.$('note2');
  field.value = 'I look at it';
  on(p, 'input', { target: field });
  p.run('renderEvents()');
  assert.equal(p.$('note2').value, 'I look at it');
  const form = p.$('evOpen').querySelector('form');
  const save = () => p.asked(() => on(p, 'submit', { target: form, preventDefault() {} }));
  const [no] = await save();
  assert.deepEqual([no.path, JSON.parse(no.body)], ['/api/events/note', { id: 2, text: 'I look at it' }]);
  let [read] = await p.asked(() => no.reply({ detail: 'the disk is full' }, 500));
  await read.reply({ enabled: true, open: [PROBLEM(2)], recent: [], notes: {} });
  assert.match(p.$('evOpen').innerHTML, /the disk is full/);
  assert.equal(p.$('note2').value, 'I look at it');
  const [yes] = await save();
  [read] = await p.asked(() => yes.reply({ ok: true, id: 5 }));
  await read.reply({ enabled: true, open: [PROBLEM(2)], recent: [], notes: { 'service:x:down': [NOTE(5, 2, 'I look at it')] } });
  assert.equal(p.$('note2').value, '');
  assert.match(p.$('evOpen').innerHTML, /note-text">I look at it/);
});

test('what is typed while a note is being saved is the next note', async () => {
  const p = real({ evHistory: 'tbody' });
  await problems(p, [PROBLEM(2)]);
  on(p, 'click', { target: pbButton(p, 'notes:2') });
  const type = (text) => { p.$('note2').value = text; on(p, 'input', { target: p.$('note2') }); };
  type('first');
  const [saving] = await p.asked(() => on(p, 'submit', { target: p.$('evOpen').querySelector('form'), preventDefault() {} }));
  type('second');
  const [read] = await p.asked(() => saving.reply({ ok: true, id: 5 }));
  await read.reply({ enabled: true, open: [PROBLEM(2)], recent: [], notes: {} });
  assert.equal(p.$('note2').value, 'second');
});

test('a problem that gets another id keeps what is open and typed under it; a refusal speaks both languages', async () => {
  const p = real({ evHistory: 'tbody' });
  await problems(p, [PROBLEM(2)]);
  on(p, 'click', { target: pbButton(p, 'notes:2') });
  p.$('note2').value = 'half a';
  on(p, 'input', { target: p.$('note2') });
  const [no] = await p.asked(() => on(p, 'submit', { target: p.$('evOpen').querySelector('form'), preventDefault() {} }));
  const [read] = await p.asked(() => no.reply({ detail: { en: 'disk is full', fa: 'دیسک پر است' } }, 500));
  await read.reply({ enabled: true, open: [{ ...PROBLEM(2), id: 77 }], recent: [], notes: {} });
  assert.equal(p.$('note77').value, 'half a');
  assert.match(p.$('evOpen').innerHTML, /disk is full/);
  p.run("LANG = 'fa'; renderEvents()");
  assert.match(p.$('evOpen').innerHTML, /دیسک پر است/);
});

test('when it is not known what happened, it is not said that nothing did', async () => {
  const p = real({ evHistory: 'tbody' });
  await problems(p, [PROBLEM(2)]);
  const [r] = await p.asked(() => on(p, 'click', { target: pbButton(p, 'before:2') }));
  await r.reply({ id: 2, from: 1, until: 2, changes_known: false, more: false, changes: [], starts: [], off: [], problems: [], ping: [] });
  assert.match(p.$('evOpen').innerHTML, /not kept any more/);
  assert.doesNotMatch(p.$('evOpen').innerHTML, /nothing was changed/);
});

test('another reason for planned work leaves its end as it is', async () => {
  const p = real({ plannedForm: 'form' });
  const work = { started: 1790000000, until: 1790014400, reason: 'typo', by: 'ann' };
  p.run(`LANG = 'en'; renderStatus(${JSON.stringify({ ts: 1790003600, server: {}, planned: work })})`);
  p.$('plannedOpen').dataset.planned = 'open';
  on(p, 'click', { target: p.$('plannedOpen') });
  assert.equal(p.$('plannedMinutes').value, '0');
  p.$('plannedReason').value = 'no typo';
  p.$('plannedForm').fire('input', {});
  const [r] = await p.asked(() => p.$('plannedForm').fire('submit', { preventDefault() {} }));
  assert.deepEqual(JSON.parse(r.body), { minutes: 0, reason: 'no typo' });
});

test('a note is removed after a second click, and the read-only account has no button for it', async () => {
  const p = real({ evHistory: 'tbody' });
  const notes = { notes: { 'service:x:down': [NOTE(9, 2)] } };
  await problems(p, [PROBLEM(2)], [], notes);
  const button = (name) => [...p.$('evOpen').querySelectorAll('button')].find((b) => b.dataset[name]);
  assert.deepEqual(await p.asked(() => on(p, 'click', { target: button('noteAsk') })), []);
  const [r] = await p.asked(() => on(p, 'click', { target: button('noteDrop') }));
  assert.deepEqual([r.path, JSON.parse(r.body)], ['/api/events/note/remove', { id: 9 }]);
  const v = openPage({ dom: true, tags: { evHistory: 'tbody' }, body: { role: 'viewer' } });
  await problems(v, [PROBLEM(2)], [], notes);
  on(v, 'click', { target: pbButton(v, 'notes:2') });
  assert.match(v.$('evOpen').innerHTML, /cable/);
  assert.doesNotMatch(v.$('evOpen').innerHTML, /data-note-ask|<form/);
});

test('planned work is on every place until it is over, and can be ended there', async () => {
  const p = real();
  const status = (planned) => p.run(`LANG = 'en'; renderStatus(${JSON.stringify({ ts: 1, server: {}, planned })})`);
  status(null);
  assert.match(p.$('plannedBanner').className, /hidden/);
  status({ started: 1790000000, until: 1790001800, reason: 'a <new> kernel', by: 'ann' });
  assert.doesNotMatch(p.$('plannedBanner').className, /hidden/);
  const html = p.$('plannedBanner').innerHTML;
  assert.match(html, /a &lt;new&gt; kernel/);
  assert.match(html, /ann/);
  const end = p.$('plannedBanner').querySelector('button');
  const [r] = await p.asked(() => on(p, 'click', { target: end }));
  assert.equal(r.path, '/api/planned/end');
  await r.reply({ planned: null });
  assert.match(p.$('plannedBanner').className, /hidden/);
});

test('planned work is begun with a time and a reason; a refusal keeps what was typed', async () => {
  const p = real({ plannedForm: 'form' });
  p.run("LANG = 'en'; drawPlanned()");
  p.$('plannedOpen').dataset.planned = 'open';
  on(p, 'click', { target: p.$('plannedOpen') });
  p.$('plannedReason').value = 'restart';
  p.$('plannedMinutes').value = '60';
  p.$('plannedForm').fire('input', {});
  p.run(`renderStatus({ ts: 2, server: {}, planned: null })`);
  assert.equal(p.$('plannedReason').value, 'restart');
  const go = () => p.asked(() => p.$('plannedForm').fire('submit', { preventDefault() {} }));
  const [no] = await go();
  assert.deepEqual([no.path, JSON.parse(no.body)], ['/api/planned', { minutes: 60, reason: 'restart' }]);
  await no.reply({ detail: 'the disk is full' }, 400);
  assert.match(p.$('plannedForm').innerHTML, /the disk is full/);
  assert.equal(p.$('plannedReason').value, 'restart');
  const [yes] = await go();
  await yes.reply({ planned: { started: 1790000000, until: 1790003600, reason: 'restart', by: 'ann' } });
  assert.equal(p.$('plannedForm').innerHTML, '');
  assert.match(p.$('plannedBanner').innerHTML, /restart/);
});

test("the logs account's page says planned work too, and the panel's Logs leaves it to its banner", async () => {
  const planned = { until: 1790001800, reason: 'a <new> kernel' };
  const p = openLogs('en', true);
  await p.open('logs', { role: 'logs', planned });
  assert.match(p.$('plannedBanner').innerHTML, /Planned work until .*: <bdi>a &lt;new&gt; kernel/);
  assert.doesNotMatch(p.$('plannedBanner').className, /hidden/);
  const panel = openLogs();
  await panel.open('logs', { planned });
  assert.equal(panel.$('plannedBanner').innerHTML, '');
});

test('nothing is asked for that a later script draws before all of them are there', async () => {
  const p = real();
  const events = (list) => list.filter((r) => r.path.startsWith('/api/events')).length;
  assert.equal(events(p.opening), 0, 'the events wait for the last script');
  assert.equal(events(await p.asked("window.fire('DOMContentLoaded')")), 1);
});

/* ================= 1.10.4: the domain list in its groups, files, a backup now ================= */

const entry = (lineno, suffix, group = '', comment = '') => ({ lineno, suffix, group, comment });
const GROUPED = DOMAINS({
  entries: [entry(2, 'b.example', 'sky-raiders'), entry(3, 'a.example', 'sky-raiders', 'Sign-in <x>'), entry(6, 'loose.example'),
    entry(8, 'c.example', 'two', 'for ALPHA players'), entry(11, 'raiders.example', 'sky-raiders', 'chat @group sky-raiders')],
  disabled: [entry(9, 'voice.example', 'two', 'breaks'), entry(13, 'gone.example', 'old-one')],
});
/** Domains, open, with the list in it. */
async function domainsPage(lang = 'en', opts = {}) {
  const p = openPage({ dom: true, tags: { addDomain: 'input', addGroup: 'select', addGroupNew: 'input', addNote: 'input',
    allowFilter: 'input', dlBackupNote: 'input', bkNowNote: 'input', bkBody: 'tbody', ...opts.more }, ...opts });
  p.$('dlViews').innerHTML = '<button data-view="groups"></button><button data-view="flat"></button>';
  p.$('dlCopies').innerHTML = '<button data-export="file"></button><button data-export="names"></button>';
  p.run(`LANG = '${lang}'; TAB = 'allow'`);
  const [r] = await p.asked('loadAllow()');
  await r.reply(opts.list || GROUPED);
  const box = p.$('allowBody');
  return { ...p, box,
    heads: () => box.querySelectorAll('.dl-h').map((h) => plain(h.innerHTML)),
    names: () => box.querySelectorAll('.dl-names li bdi').map((x) => x.textContent),
    open: () => box.querySelectorAll('.dl-g').filter((g) => g.classList.contains('open')).map((g) => g.dataset.group),
    marks: () => box.querySelectorAll('mark').map((m) => m.textContent),
    head: (name) => box.querySelector(`[data-fold="${name}"]`),
    find(text) { p.$('allowFilter').value = text; p.$('allowFilter').fire('input'); } };
}

test('the list stands in its groups: folded, each once, with its count, and first what is in none', async () => {
  for (const [lang, heads, says] of [
    ['en', ['No group 1', 'old one off 1', 'sky raiders 3', 'two 1 off 1'], 'Groups: 3, without a group: 1'],
    ['fa', ['بدون گروه ۱', 'old one خاموش ۱', 'sky raiders ۳', 'two ۱ خاموش ۱'], 'گروه‌ها: ۳، بدون گروه: ۱']]) {
    const p = await domainsPage(lang);
    assert.deepEqual(p.heads(), heads);
    assert.equal(p.$('dlSays').textContent, says);
    assert.deepEqual([p.open(), p.names()], [[], []], 'folded, and nothing drawn for it');
    assert.ok(p.box.querySelector('.dl-g').classList.contains('none'));
    /* One opens: its names from both places, in order, with their notes. */
    p.head('sky-raiders').click();
    assert.deepEqual([p.open(), p.names()], [['sky-raiders'], ['a.example', 'b.example', 'raiders.example']]);
    assert.equal(p.head('sky-raiders').getAttribute('aria-expanded'), 'true');
    assert.deepEqual(p.box.querySelectorAll('.dl-note').map((n) => n.textContent), ['Sign-in <x>', 'chat'], 'without the marker');
    /* The name is shown with spaces; what is stored is said, and sent. */
    assert.match(plain(p.box.querySelector('.dl-tools').innerHTML), /sky-raiders/);
    p.head('sky-raiders').click();
    assert.deepEqual(p.open(), []);
  }
});

test('the other language draws the groups and the choice of a group again, as they are open', async () => {
  const p = await domainsPage('en');
  p.head('two').click();
  p.$('addGroup').value = 'two';
  p.run("LANG = 'fa'; applyLang()");
  assert.deepEqual([p.heads()[0], p.open(), p.$('addGroup').value], ['بدون گروه ۱', ['two'], 'two']);
  assert.match(p.$('addGroup').textContent, /بدون گروه/);
});

test('all groups open and close at once', async () => {
  const p = await domainsPage();
  assert.equal(p.$('dlAll').textContent, 'Open all');
  p.$('dlAll').click();
  assert.equal(p.open().length, 4);
  assert.equal(p.names().length, 7);
  assert.equal(p.$('dlAll').textContent, 'Close all');
  p.$('dlAll').click();
  assert.deepEqual(p.open(), []);
  p.head('two').click();
  assert.equal(p.$('dlAll').textContent, 'Open all', 'one of them is not all');
});

test('one search over names, groups and comments opens only what fits, and marks it', async () => {
  const p = await domainsPage();
  p.head('two').click();
  p.find('RAIDERS');                      // a group's name, and a name in it
  assert.deepEqual([p.open(), p.names().length], [['sky-raiders'], 3], 'a group that fits is shown whole');
  assert.deepEqual(p.marks(), ['raiders', 'raiders']);
  p.find('sky raid');                     // as it is shown
  assert.deepEqual([p.open(), p.marks()], [['sky-raiders'], ['sky raid']]);
  p.find('sky-raid');                     // as it is stored
  assert.deepEqual([p.open(), p.marks()], [['sky-raiders'], ['sky raid']]);
  p.find('alpha');                        // a comment
  assert.deepEqual([p.heads(), p.names(), p.marks()], [['two 1 off 1'], ['c.example'], ['ALPHA']]);
  p.find('example');
  assert.deepEqual(p.open(), ['', 'old-one', 'sky-raiders', 'two']);
  assert.equal(p.$('dlSays').textContent, '7 of 7 names');
  p.head('two').click();                  // one that is not wanted closes
  assert.deepEqual(p.open(), ['', 'old-one', 'sky-raiders']);
  p.find('exampl');
  assert.equal(p.open().length, 4, 'another search opens what fits it');
  p.find('<X>');
  assert.match(p.box.innerHTML, /Sign-in <mark>&lt;x&gt;<\/mark>/);
  p.find('<b>');
  assert.match(plain(p.box.innerHTML), /^Nothing on the list has this/);
  p.find('');
  assert.deepEqual([p.open(), p.marks()], [['two'], []], 'as it was before the search');
});

test('a Persian comment is found whichever keyboard wrote it', async () => {
  const p = await domainsPage('fa', { list: DOMAINS({ entries: [entry(1, 'a.example', 'one', 'برای كاربران ايراني'), entry(2, 'b.example', 'two')] }) });
  p.find('کاربران ایرانی');
  assert.deepEqual([p.names(), p.marks()], [['a.example'], ['كاربران ايراني']]);
});

test('the flat list is one press away, and the browser remembers it', async () => {
  const kept = {};
  const p = await domainsPage('en', { kept });
  const [groups, flat] = p.$('dlViews').children;
  assert.deepEqual([groups.getAttribute('aria-pressed'), flat.getAttribute('aria-pressed')], ['true', 'false']);
  flat.click();
  assert.equal(kept.sd_domains_view, 'flat');
  assert.deepEqual([groups.getAttribute('aria-pressed'), flat.getAttribute('aria-pressed')], ['false', 'true']);
  const rows = (q) => q.box.querySelectorAll('tbody tr').map((tr) => plain(tr.innerHTML.replace(/<button[^]*$/, '')));
  /* In the order of the file, and only what is active. */
  assert.deepEqual(rows(p), ['2 b.example sky raiders', '3 a.example sky raiders Sign-in &lt;x&gt;', '6 loose.example',
    '8 c.example two for ALPHA players', '11 raiders.example sky raiders chat']);
  const again = await domainsPage('en', { kept });
  assert.equal(rows(again).length, 5);
  again.$('dlViews').children[0].click();
  assert.equal(kept.sd_domains_view, 'groups');
  assert.equal(again.heads().length, 4);
});

test('only what is switched off, with its way back', async () => {
  const p = await domainsPage();
  assert.equal(p.$('dlOff').textContent, 'Only switched off (2)');
  p.$('dlOff').click();
  assert.equal(p.$('dlOff').getAttribute('aria-pressed'), 'true');
  assert.deepEqual(p.heads(), ['old one off 1', 'two 1 off 1']);
  p.$('dlAll').click();
  assert.deepEqual(p.names(), ['gone.example', 'voice.example']);
  const [r] = await p.asked(() => p.box.querySelector('[data-en="voice.example"]').click());
  assert.deepEqual([r.path, JSON.parse(r.body)], ['/api/domains/preview', { action: 'enable', domain: 'voice.example', comment: '' }]);
});

test('a whole group is switched through the guarded preview, by its stored name', async () => {
  const p = await domainsPage();
  p.$('dlAll').click();
  const press = async (sel) => { const [r] = await p.asked(() => p.box.querySelector(sel).click()); await r.reply({ detail: 'x' }, 400); return [r.path, JSON.parse(r.body)]; };
  assert.deepEqual(await press('[data-grp="sky-raiders"]'), ['/api/domains/preview',
    { action: 'group-disable', domain: 'sky-raiders', comment: 'disabled from dashboard' }]);
  assert.deepEqual((await press('[data-grp="old-one"]'))[1].action, 'group-enable');
  assert.deepEqual((await press('[data-dis="b.example"]'))[1], { action: 'disable', domain: 'b.example', comment: 'disabled from dashboard' });
  assert.ok(!p.box.querySelector('[data-grp=""]'), 'what is in no group is switched one by one');
});

test('a new name is given a group: none, one of the list, or a new one', async () => {
  const p = await domainsPage();
  const options = p.$('addGroup').children.map((o) => o.getAttribute('value'));
  assert.deepEqual(options, ['', '+', 'old-one', 'sky-raiders', 'two']);
  assert.match(p.$('addGroup').textContent, /sky raiders/);
  p.$('addDomain').value = ' new.example ';
  p.$('addNote').value = 'why';
  const press = async () => (await p.asked(() => p.$('addPreview').click())).map((r) => { void r.reply({ detail: 'x' }, 400); return JSON.parse(r.body); });
  assert.deepEqual(await press(), [{ action: 'add', domain: 'new.example', comment: 'why', group: '' }]);
  p.$('addGroup').value = 'sky-raiders';
  assert.equal((await press())[0].group, 'sky-raiders');
  p.$('addGroup').value = '+';
  p.$('addGroup').fire('change');
  assert.equal(p.$('addGroupNew').classList.contains('hidden'), false);
  assert.deepEqual(await press(), [], 'a new group has a name');
  p.$('addGroupNew').value = ' Night Shift ';
  assert.equal((await press())[0].group, 'Night Shift');
  /* A list that is read again takes the choice away only with the group. */
  p.$('addGroup').value = 'two';
  p.run('drawGroupChoice()');
  assert.equal(p.$('addGroup').value, 'two');
  const [r] = await p.asked('loadAllow()');
  await r.reply(DOMAINS({ entries: [entry(1, 'a.example', 'one')] }));
  assert.equal(p.$('addGroup').value, '');
});

test('an answer of a group\'s export is said in that group, though the list was drawn again', async () => {
  const p = await domainsPage();
  p.head('two').click();
  const [r] = await p.asked(() => p.box.querySelector('[data-of="two"]').click());
  p.head('sky-raiders').click();
  await r.reply({ detail: 'cannot be read' }, 500);
  const said = () => p.box.querySelectorAll('.dl-g').filter((g) => /cannot be read/.test(g.innerHTML)).map((g) => g.dataset.group);
  assert.deepEqual(said(), ['two']);
  p.head('sky-raiders').click();
  assert.deepEqual(said(), ['two'], 'and stays there');
});

test('a chosen group outlives a list that could not be read once', async () => {
  const p = await domainsPage();
  p.$('addGroup').value = 'two';
  for (const answer of [DOMAINS({ error: 'perm' }), GROUPED]) {
    const [r] = await p.asked('loadAllow()');
    await r.reply(answer);
    assert.equal(p.$('addGroup').value, 'two');
  }
});

test('a group of hyphens has a name too', async () => {
  const p = await domainsPage('en', { list: DOMAINS({ entries: [entry(1, 'a.example', '--')] }) });
  assert.deepEqual(p.heads(), ['-- 1']);
});

test('Enter in the fields asks for the preview, but not for the read-only account', async () => {
  for (const [role, asks] of [['operator', 1], ['viewer', 0]]) {
    const p = await domainsPage('en', { body: { role } });
    p.$('addPreview').disabled = role === 'viewer';          // applyRole: it has data-writes
    p.$('addDomain').value = 'new.example';
    for (const id of ['addDomain', 'addNote']) {
      const asked = await p.asked(() => p.$(id).fire('keydown', { key: 'Enter' }));
      assert.equal(asked.length, asks, `${role} ${id}`);
      for (const r of asked) await r.reply({ detail: 'x' }, 400);
    }
  }
});

test('the list, a group and a backup are saved under the name the server gave', async () => {
  const p = await domainsPage();
  p.head('two').click();
  const saved = [];
  p.document.addEventListener('click', (e) => { if (e.target.download) saved.push([e.target.download, e.target.href]); });
  const press = async (el, name) => {
    const [r] = await p.asked(() => el.click());
    assert.equal(el.disabled, true);
    await r.reply('text', 200, { 'Content-Disposition': `attachment; filename="${name}"` });
    assert.equal(el.disabled, false);
    return [r.method, r.path, JSON.parse(r.body)];
  };
  const [file, names] = p.$('dlCopies').children;
  assert.deepEqual(await press(file, 'domains-x-2026-12-26.txt'), ['POST', '/api/domains/export', { what: 'file', group: '' }]);
  assert.match(plain(p.$('dlCopiesOut').innerHTML), /^Saved as domains-x-2026-12-26\.txt$/);
  assert.deepEqual((await press(names, 'a.txt'))[2], { what: 'names', group: '' });
  assert.deepEqual((await press(p.box.querySelector('[data-export]'), 'b.txt'))[2], { what: 'names', group: 'two' });
  assert.match(plain(p.box.querySelector('.dl-said').innerHTML), /b\.txt/, 'said where it was pressed');
  p.run("BACKUPS = { dir: '/b', backups: [{ name: 'domains.txt.1.manual', at: 1, at_from: 'name', mtime: 1, size: 1, manual: true, note: '<i>why</i>' }, { name: 'domains.txt.0', at: 0, at_from: 'name', mtime: 1, size: 1, manual: false, note: '' }] }; renderBackups()");
  const rows = p.$('bkBody').children.map((tr) => tr.innerHTML);
  assert.match(plain(rows[0]), /^domains\.txt\.1\.manual ?manual &lt;i&gt;why&lt;\/i&gt; /);
  assert.doesNotMatch(rows[1], /class="tag|bk-note/);
  assert.deepEqual(await press(p.$('bkBody').querySelector('[data-bkget="domains.txt.0"]'), 'domains.txt.0'),
    ['POST', '/api/backups/download', { name: 'domains.txt.0' }]);
  assert.deepEqual(saved.map((x) => x[0]), ['domains-x-2026-12-26.txt', 'a.txt', 'b.txt', 'domains.txt.0']);
  assert.equal(saved[0][1], 'blob:text');
  /* A refusal is said, and nothing is saved. */
  const [no] = await p.asked(() => file.click());
  await no.reply({ detail: { en: 'cannot <read>', fa: 'x' } }, 500);
  assert.match(p.$('dlCopiesOut').innerHTML, /alert error">cannot &lt;read&gt;/);
  assert.deepEqual([saved.length, file.disabled], [4, false]);
});

test('"Back up now" stands in Domains and in Backups, and says what came of it', async () => {
  const p = await domainsPage();
  for (const [go, note, out, tab] of [['dlBackup', 'dlBackupNote', 'dlCopiesOut', 'allow'], ['bkNow', 'bkNowNote', 'bkNowOut', 'backups']]) {
    p.run(`TAB = '${tab}'`);
    p.$(note).value = 'before it';
    const [r] = await p.asked(() => p.$(go).click());
    assert.deepEqual([r.method, r.path, JSON.parse(r.body)], ['POST', '/api/backups/make', { note: 'before it' }]);
    assert.deepEqual(await p.asked(() => p.$(go).click()), [], 'one press is one backup');
    const read = await p.asked(() => r.reply({ ok: true, name: 'domains.txt.7.manual', note: 'before it', warning: null }));
    assert.deepEqual(read.map((x) => x.path), tab === 'backups' ? ['/api/backups'] : []);
    assert.match(plain(p.$(out).innerHTML), /Backup made: domains\.txt\.7\.manual/);
    assert.deepEqual([p.$(note).value, p.$(go).disabled], ['', false]);
    p.$(note).value = 'again';
    const [no] = await p.asked(() => p.$(go).click());
    await no.reply({ detail: 'busy' }, 409);
    assert.match(p.$(out).innerHTML, /alert error">busy/);
    assert.equal(p.$(note).value, 'again', 'a note is not lost with a refusal');
  }
});

test('the read-only account sees the groups, and no way to take anything out', async () => {
  const p = await domainsPage('en', { body: { role: 'viewer' } });
  p.$('dlAll').click();
  assert.equal(p.names().length, 7);
  assert.ok(!p.box.querySelector('[data-export]'));
  for (const b of p.box.querySelectorAll('.dl-in button')) assert.ok(b.hasAttribute('disabled'), b.outerHTML);
  p.run("BACKUPS = { dir: '/b', backups: [{ name: 'domains.txt.1.manual', at: 1, at_from: 'name', mtime: 1, size: 1, manual: true, note: 'why' }] }; renderBackups()");
  assert.match(plain(p.$('bkBody').innerHTML), /manual/);
  assert.ok(!p.$('bkBody').querySelector('[data-bkget]'));
});

test('the audit log says the exports and the backups in words', () => {
  const p = openPage();
  for (const [lang, ...said] of [['en', 'the whole file, 2 KB', 'active names: 12'], ['fa', /^کل فایل، ۲/, 'نام‌های فعال: ۱۲']]) {
    p.run(`LANG = '${lang}'`);
    const say = (x) => p.run(`auditSaid(${JSON.stringify(x)}, {})`).replace(/[\u2066\u2069\u00a0]/g, (c) => (c === '\u00a0' ? ' ' : ''));
    const whole = say(`the whole file, 2048 bytes, sha256 ${'ab'.repeat(32)}`);
    if (typeof said[0] === 'string') assert.equal(whole, said[0]); else assert.match(whole, said[0]);
    assert.equal(say('active names: 12'), said[1]);
  }
});

/* ================= 1.11.0: moving names, and a write without a restart ================= */

const PICK = { dlPick: 'button', dlTo: 'select', dlToNew: 'input', dlMoveGo: 'button' };
const PLAN_MOVE = (more) => ({ token: 't', action: 'move', target: 'two', ok: true, blockers: [], warnings: [], notes: [], diff: '', created: 1,
  names_same: true, restart_units: ['sniproxy'], update_script: '/u.sh', backup_dir: '/b', ...more });

test('names are ticked in any group, and go to the server as one move', async () => {
  const p = await domainsPage('en', { more: PICK });
  assert.deepEqual([p.$('dlPick').textContent, p.box.querySelectorAll('[data-pick]').length], ['Move names…', 0]);
  p.$('dlPick').click();
  assert.equal(p.$('dlPick').textContent, 'Stop choosing');
  const tick = (box, on = true) => { box.checked = on; box.fire('change'); };
  const box = (n) => p.box.querySelector(`[data-pick="${n}"]`);
  p.head('two').click();
  assert.ok(!p.box.querySelector('.dl-in button'), 'no other button in a group meanwhile');
  tick(box('voice.example'));                        // switched off: goes too
  p.head('sky-raiders').click();
  const all = p.box.querySelectorAll('.dl-g').find((g) => g.dataset.group === 'sky-raiders').querySelector('[data-pickall]');
  tick(all);
  tick(box('a.example'), false);
  assert.equal(all.checked, false, 'no longer all of them');
  assert.equal(p.$('dlPicked').textContent, '3 chosen');
  assert.equal(p.$('dlMoveGo').disabled, true, 'not without a place to go');
  /* A search, a closed group and the other view keep what is chosen. */
  p.find('raiders'); p.find('');
  p.$('dlViews').children[1].click();
  assert.deepEqual(p.box.querySelectorAll('[data-pick]').filter((b) => b.checked || b.hasAttribute('checked')).map((b) => b.dataset.pick),
    ['b.example', 'raiders.example']);
  p.$('dlTo').value = 'two'; p.$('dlTo').fire('change');
  const [r] = await p.asked(() => p.$('dlMoveGo').click());
  const sent = JSON.parse(r.body);
  assert.deepEqual([r.path, sent.action, sent.group, sent.names.sort()],
    ['/api/domains/preview', 'move', 'two', ['b.example', 'raiders.example', 'voice.example']]);
});

test('a new group needs its name, and out of a group is said as such', async () => {
  const p = await domainsPage('fa', { more: PICK });
  p.$('dlPick').click(); p.head('two').click();
  const b = p.box.querySelector('[data-pick="c.example"]'); b.checked = true; b.fire('change');
  const go = async () => { const got = await p.asked(() => p.$('dlMoveGo').click()); return got.map((r) => JSON.parse(r.body).group); };
  p.$('dlTo').value = '+'; p.$('dlTo').fire('change');
  assert.equal(p.$('dlToNew').classList.contains('hidden'), false);
  assert.deepEqual(await go(), [], 'nothing typed');
  p.$('dlToNew').value = 'fresh';
  assert.deepEqual(await go(), ['fresh']);
  p.$('dlTo').value = '!'; p.$('dlTo').fire('change');
  assert.deepEqual([await go(), p.$('dlToNew').classList.contains('hidden')], [[''], true]);
});

test('a name that left the list is no longer chosen, and a move that worked clears the choice', async () => {
  const p = await domainsPage('en', { more: PICK });
  p.$('dlPick').click();
  p.run("DL.picked.add('gone.for.good'); DL.picked.add('c.example'); drawAllow()");
  assert.equal(p.$('dlPicked').textContent, '1 chosen');
  p.run(`LAST_PLAN = ${JSON.stringify(PLAN_MOVE())}; renderPlan(LAST_PLAN)`);
  p.$('applyConfirm').value = 'two';
  const [r] = await p.asked('applyPlan(LAST_PLAN)');
  await r.reply({ ok: true, names_same: true, steps: [], backup: '/b/x', error: null });
  assert.equal(p.run('DL.picked.size'), 0);
  assert.match(plain(p.$('applyOut').innerHTML), /^Applied\. The active names did not change, so nothing was restarted\./);
  p.$('dlPick').click();
  assert.ok(p.$('dlMove').classList.contains('hidden'));
});

test('"Add here" opens the form for a new name with that group chosen', async () => {
  const p = await domainsPage();
  p.head('two').click();
  p.$('addDomain').scrollIntoView = () => {};
  p.box.querySelector('[data-here="two"]').click();
  assert.equal(p.$('addGroup').value, 'two');
  p.$('addDomain').value = 'new.example';
  const [r] = await p.asked('previewAdd()');
  assert.deepEqual(JSON.parse(r.body), { action: 'add', domain: 'new.example', comment: '', group: 'two' });
  p.head('').click();
  assert.ok(!p.box.querySelector('[data-here=""]'));
});

test('the preview says whether anything restarts, as the server has worked it out', () => {
  for (const [lang, none, does, btnNo, btn] of [
    ['en', /does not run and nothing is restarted/, /then restart sniproxy/, 'Apply', 'Apply &amp; restart'],
    ['fa', /اجرا نمی‌شود و چیزی ری‌استارت نمی‌شود/, /ری‌استارت می‌کند/, 'اعمال', null]]) {
    const p = openPage();
    p.run(`LANG = '${lang}'`);
    const shown = (more) => { p.run(`renderPlan(${JSON.stringify(PLAN_MOVE(more))})`); return plain(p.$('planBox').innerHTML); };
    const button = () => plain(/id="applyGo"[^>]*>([^<]*)</.exec(p.$('planBox').innerHTML)[1]);
    assert.match(shown(), none); assert.equal(button(), btnNo);
    /* A move that would change the names after all is told as what it is. */
    const text = shown({ names_same: false });
    assert.match(text, does); assert.doesNotMatch(text, none);
    if (btn) assert.equal(button(), btn); else assert.notEqual(button(), btnNo);
    /* The whole list, to the other server. */
    const sync = (more) => { p.run(`renderSync(${JSON.stringify({ target: 'BRAVO', start: [], stop: [], other: 1, lines: [], counts: {}, token: 't', ...more })})`); return plain(p.$('syncOut').innerHTML); };
    const same = sync({ names_same: true }), other = sync({ names_same: false }), old = sync({ names_same: true, restarts_always: true, their_version: '1.10.4' });
    assert.match(same, lang === 'en' ? /nothing is restarted/ : /چیزی ری‌استارت نمی‌شود/);
    assert.match(other, lang === 'en' ? /restarts its services/ : /سرویس‌ها را ری‌استارت می‌کند/);
    assert.match(old, /1\.10\.4/); assert.doesNotMatch(same, /1\.11\.0/);
  }
});

test('for both servers, an older other one is said to restart all the same', async () => {
  const p = real({ applyConfirm: 'input' });
  p.run("LANG = 'en'");
  const said = async (more, ready) => {
    const [r] = await p.asked(`LAST_PLAN = ${JSON.stringify(PLAN_MOVE({ both: true, ...more }))}; renderPlan(LAST_PLAN)`);
    await r.reply({ ok: true, version: '1.10.4', ...ready });
    assert.equal(p.$('applyBoth').disabled, false);
    return p.$('bothWhy').classList.contains('hidden') ? '' : p.$('bothWhy').textContent;
  };
  assert.match(await said({}, { restarts_always: true }), /runs version 1\.10\.4\. .*restarts its services with every change/);
  assert.equal(await said({}, { restarts_always: false }), '');
  assert.equal(await said({ names_same: false }, { restarts_always: true }), '', 'both restart, as the preview says');
});

test('a restored backup with the same names says that nothing was restarted', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  for (const [same, says] of [[true, /did not change, so nothing was restarted/], [false, /restarted/]]) {
    const [r] = await p.asked("planRestore('domains.txt.1.bak')");
    await r.reply(restorePlan({ names_same: same }));
    p.$('bkConfirm').value = 'domains.txt.1.bak';
    const [apply] = await p.asked(() => p.$('bkGo').dispatchEvent({ type: 'click' }));
    await apply.reply({ ok: true, names_same: same, steps: [], error: null });
    assert.match(p.$('bkOut').innerHTML, says);
    if (!same) assert.doesNotMatch(p.$('bkOut').innerHTML, /nothing was restarted/);
  }
});

/* ================= 1.12.0: activate again, rename or merge, undo, suggestions ================= */

const NEEDS = { needed: true, units: ['dnsdist'], services: [{ unit: 'sniproxy', runs: 'this' }, { unit: 'dnsdist', runs: 'down' }],
  message: { en: 'Not running: dnsdist.', fa: 'کار نمی‌کند: dnsdist.' } };
const statusWith = (activate, more) => `renderStatus(${JSON.stringify({ server: {}, services: [], domains: {}, staleness: {}, activate, ...more })})`;

test('"Activate again" is there only when it is needed, on every page, and keeps the keyboard', async () => {
  const p = openPage({ dom: true, tags: { applyConfirm: 'input' } });
  p.run("LANG = 'en'; TAB = 'overview'");
  for (const no of [undefined, { needed: false, units: [], services: [], message: null }]) {
    p.run(statusWith(no));
    assert.ok(p.$('staleBanner').classList.contains('hidden'));
    assert.ok(!p.$('staleBanner').querySelector('#actOpen'));
  }
  p.run(statusWith(NEEDS));
  assert.ok(!p.$('staleBanner').classList.contains('hidden'));
  const b = p.$('staleBanner').querySelector('#actOpen');
  assert.match(plain(p.$('staleBanner').innerHTML), /not in effect everywhere\. Not running: dnsdist\. Activate again…/);
  b.focus();
  p.run(statusWith(NEEDS));
  assert.ok(p.$('staleBanner').querySelector('#actOpen') === b && p.document.activeElement === b, 'the next status does not take it away');
  p.$('planBox').scrollIntoView = () => {};
  const sent = await p.asked(() => { b.onclick(); });
  const r = sent.find((x) => x.path === '/api/domains/preview');
  assert.deepEqual(JSON.parse(r.body), { action: 'activate', domain: '', comment: '' });
  assert.equal(p.run('TAB'), 'allow');
  p.run(statusWith({ ...NEEDS, needed: false }));
  assert.ok(p.$('staleBanner').classList.contains('hidden'));
});

test('the read-only account is told, without a button', () => {
  const p = openPage({ dom: true, body: { role: 'viewer' } });
  p.run("LANG = 'en'");
  p.run(statusWith(NEEDS));
  assert.match(plain(p.$('staleBanner').innerHTML), /Not running: dnsdist\.$/);
  assert.ok(!p.$('staleBanner').querySelector('button'));
});

test('the preview of activating does not speak of writing, and the answer says who runs what', async () => {
  for (const [lang, go, done, bad] of [['en', 'Activate again', /^Activated\. On the disk\. Runs\./, /^Not activated everywhere\. It broke\. On the disk/],
    ['fa', 'فعال‌سازی دوباره', /^فعال شد\./, /^همه‌جا فعال نشد\./]]) {
    const p = real({ applyConfirm: 'input' });
    p.run(`LANG = '${lang}'`);
    const plan = { ...PLAN_MOVE(), action: 'activate', target: 'activate-again', names_same: false, restart_units: ['dnsdist'] };
    const said = [{ en: 'On the disk.', fa: 'روی دیسک.' }, { en: 'Runs.', fa: 'کار می‌کند.' }];
    for (const [answer, want] of [[{ ok: true, error: null }, done], [{ ok: false, error: { en: 'It broke.', fa: 'خراب شد.' } }, bad]]) {
      p.run(`LAST_PLAN = ${JSON.stringify(plan)}; renderPlan(LAST_PLAN)`);
      assert.equal(p.$('applyGo').textContent, go);
      assert.doesNotMatch(p.$('planBox').innerHTML, /write the file|فایل را می‌نویسد/);
      p.$('applyConfirm').value = 'activate-again';
      const [r] = await p.asked('applyPlan(LAST_PLAN)');
      assert.equal(r.path, '/api/domains/apply');
      p.run(statusWith(NEEDS));
      const [asks] = (await p.asked(() => r.reply({ ...answer, steps: [], said, plan }))).filter((x) => x.path === '/api/status');
      assert.match(plain(p.$('applyOut').innerHTML), want);
      /* The message at the top does not wait for the next status by itself. */
      await asks.reply({ server: {}, services: [], domains: {}, staleness: {}, activate: { ...NEEDS, needed: !answer.ok } });
      assert.equal(p.$('staleBanner').classList.contains('hidden'), answer.ok);
    }
  }
});

test('a group is renamed from the group itself, and a name that is there is called a merge', async () => {
  const p = await domainsPage('en', { more: PICK });
  p.head('two').click();
  const inside = (sel) => p.box.querySelector(sel);
  inside('[data-rename="two"]').click();
  const field = () => inside('#dlRename'), says = () => p.$('dlRenameSays').textContent;
  assert.ok(p.document.activeElement === field());
  const type = (v) => { field().value = v; field().fire('input'); };
  assert.deepEqual(await p.asked(() => inside('[data-renamego]').click()), [], 'nothing typed');
  type('TWO');
  assert.match(says(), /its name already/);
  assert.deepEqual(await p.asked(() => inside('[data-renamego]').click()), []);
  type('Sky Raiders');
  assert.match(says().replace(/[\u2066\u2069]/g, ''), /^sky raiders is there already: this makes one group of the two, 2 \+ 3 names\.$/);
  type('fresh');
  assert.match(says(), /Type a new name/);
  /* A list read again in the meantime does not take what is typed. */
  p.run('drawAllow()');
  assert.equal(field().value, 'fresh');
  p.$('planBox').scrollIntoView = () => {};
  const [r] = await p.asked(() => inside('[data-renamego]').click());
  assert.deepEqual(JSON.parse(r.body), { action: 'group-rename', domain: 'two', comment: '', group: 'fresh' });
  /* Once it is done the form is gone and the group stays open under its new name. */
  p.run("listChanged({ action: 'group-rename', target: 'fresh', renames: 'two' })");
  assert.equal(p.run('DL.rename'), null);
  assert.deepEqual(p.run('[...DL.open]').join(), 'fresh');
  inside('[data-rename="two"]') || p.head('two').click();
});

const LAST = { can: true, why: null, diff: '+x.example\n', names_same: false, change: { ts: 1785781800, by: 'ann', action: 'add', target: 'x.example', of: '', both: true, backup: 'b' } };

test('the last change stands with who, when and what, and "Undo" asks for a preview', async () => {
  const p = openPage({ dom: true });
  p.run("LANG = 'en'; TAB = 'allow'");
  const show = (d) => { p.run(`LAST_CHANGE = ${JSON.stringify(d)}; renderLast()`); return plain(p.$('lastBody').innerHTML); };
  assert.match(show(LAST), /^Add x\.example .* by \u2066?ann\u2069? · on both servers/);
  assert.ok(!p.$('lastCard').classList.contains('hidden'));
  p.$('planBox').scrollIntoView = () => {};
  const [r] = await p.asked(() => { p.$('lastBody').querySelector('#undoGo').onclick(); });
  assert.deepEqual(JSON.parse(r.body), { action: 'undo', domain: '', comment: '' });
  /* One that cannot be: why, and where to go. */
  const no = show({ ...LAST, can: false, diff: '', why: { en: 'Edited since.', fa: '-' }, change: { ...LAST.change, action: 'undo', of: 'group-rename', both: false } });
  assert.match(no, /^Undo the last change: Rename or merge a group x\.example/);
  assert.match(no, /It cannot be undone: Edited since\. Open Backups$/);
  assert.ok(!p.$('lastBody').querySelector('#undoGo'));
  p.$('lastBody').querySelector('#undoBackups').onclick();
  assert.equal(p.run('TAB'), 'backups');
  show({ change: null, can: false, why: null, diff: '' });
  assert.ok(p.$('lastCard').classList.contains('hidden'));
});

test('what is typed by somebody else is text in the last change', () => {
  const p = openPage({ dom: true });
  p.run(`LAST_CHANGE = ${JSON.stringify({ ...LAST, can: false, why: { en: '<b>w</b>', fa: '<b>w</b>' }, diff: '+<i>d</i>', change: { ...LAST.change, by: '<img a>', target: '<img b>', action: '<img c>' } })}; renderLast()`);
  assert.doesNotMatch(p.$('lastBody').innerHTML, /<img|<b>w|<i>/);
});

const HINTS = { error: null, without: 6, shared: 2, groups: [
  { group: 'sky-raiders', names: [{ suffix: 'n1.example', off: false, why: [{ en: 'near a', fa: 'نزدیک a' }] }, { suffix: 'n2.example', off: true, why: [{ en: 'near b', fa: '-' }, { en: 'and c', fa: '-' }] }] },
  { group: 'two', names: [{ suffix: 'n3.example', off: false, why: [{ en: 'near d', fa: '-' }] }] }] };

test('suggested groups: reasons, nothing ticked, and only the ticked go to the move step', async () => {
  const p = await domainsPage('en', { more: PICK });
  p.head('').click();
  const at = (sel) => p.box.querySelector(sel);
  const [r] = await p.asked(() => at('[data-suggest]').click());
  assert.equal(r.path, '/api/domains/suggestions');
  await r.reply(HINTS);
  const boxes = () => p.box.querySelectorAll('[data-hint]');
  assert.deepEqual(boxes().map((b) => [b.dataset.hint, b.checked, b.hasAttribute('checked')]),
    [['n1.example', false, false], ['n2.example', false, false], ['n3.example', false, false]]);
  assert.deepEqual(p.box.querySelectorAll('.dl-why').map((x) => x.textContent), ['near a', 'near b, and c', 'near d']);
  assert.match(plain(at('.dl-sub').innerHTML), /Without a clear hint: 1\. On hosts that many services share, so never suggested: 2\.$/);
  assert.ok(p.box.querySelectorAll('[data-hintgo]').every((b) => b.hasAttribute('disabled')));
  const tick = (n, on = true) => { const b = at(`[data-hint="${n}"]`); b.checked = on; b.fire('change'); };
  tick('n3.example'); tick('n3.example', false);
  assert.equal(at('[data-hintgo="two"]').disabled, true, 'none ticked any more');
  tick('n2.example'); tick('n3.example');
  assert.deepEqual(p.box.querySelectorAll('[data-hintgo]').map((b) => [b.disabled, b.textContent]), [[false, 'Preview moving 1…'], [false, 'Preview moving 1…']]);
  p.$('planBox').scrollIntoView = () => {};
  const [m] = await p.asked(() => at('[data-hintgo="sky-raiders"]').click());
  assert.deepEqual(JSON.parse(m.body), { action: 'move', domain: '', comment: '', names: ['n2.example'], group: 'sky-raiders' });
  /* The list was read again, for whatever reason: what is gone is no longer
     ticked, the rest is. */
  const [list] = await p.asked('loadAllow()');
  const [again] = (await p.asked(() => list.reply(p.run('ALLOW')))).filter((x) => x.path === '/api/domains/suggestions');
  await again.reply({ ...HINTS, groups: [HINTS.groups[1]] });
  assert.deepEqual(p.run('[...DL.hints.ticked].join()'), 'n3.example');
  at('[data-suggest]').click();
  assert.equal(p.box.querySelectorAll('[data-hint]').length, 0);
});

test('no suggestion, and a list that cannot be read, are said', async () => {
  const p = await domainsPage('en');
  p.head('').click();
  const [r] = await p.asked(() => p.box.querySelector('[data-suggest]').click());
  await r.reply({ error: null, without: 3, shared: 0, groups: [] });
  assert.match(plain(p.box.querySelector('.dl-sub').innerHTML), /^Nothing in the list says clearly enough/);
  p.box.querySelector('[data-suggest]').click();
  const [b] = await p.asked(() => p.box.querySelector('[data-suggest]').click());
  await b.reply({ detail: 'no way' }, 500);
  assert.match(plain(p.box.querySelector('.dl-sub').innerHTML), /no way/);
});

test('the read-only account has none of the four', async () => {
  const p = await domainsPage('en', { body: { role: 'viewer' } });
  p.$('dlAll').click();
  assert.ok(!p.box.querySelector('[data-rename], [data-suggest]'));
  assert.deepEqual(await p.asked('loadLast()'), []);
});

test('the history says the new actions in words, in both languages', () => {
  const p = openPage();
  const same = ' | The active names did not change: nothing was restarted.';
  for (const [lang, ...want] of [['en', 'Rename or merge a group', 'a renamed to b', 'a merged into b', 'undone: Add, by ann@DNS-B'],
    ['fa', 'تغییر نام یا ادغام گروه', 'a شد b', 'a در b ادغام شد', 'برگردانده شد: افزودن، توسط ann@DNS-B']]) {
    p.run(`LANG = '${lang}'`);
    const say = (x) => p.run(`auditSaid(${JSON.stringify(x)}, {})`).replace(/[\u2066\u2069]/g, '');
    assert.deepEqual([p.run("actionWord('mirror:group-rename')").includes(want[0]), say('group a renamed to b' + same), say('group a merged into b'), say('undone: add by ann@DNS-B')],
      [true, ...want.slice(1)]);
    assert.equal(say('undone: add by ann | systemctl failed'), '', 'what went wrong is shown as it is');
    for (const a of ['undo', 'activate']) assert.notEqual(p.run(`actionWord('${a}')`), a);
  }
});

test('a rename that is done leaves the form of another group as it is', async () => {
  const p = await domainsPage('en');
  p.head('two').click();
  p.box.querySelector('[data-rename="two"]').click();
  p.box.querySelector('#dlRename').value = 'fresh';
  p.box.querySelector('#dlRename').fire('input');
  p.$('planBox').scrollIntoView = () => {};
  const [r] = await p.asked(() => p.box.querySelector('[data-renamego]').click());
  await r.reply({ ...PLAN_MOVE(), action: 'group-rename', target: 'fresh' });
  assert.equal(p.run('LAST_PLAN.renames'), 'two');
  p.run("DL.open.add('sky-raiders'); DL.rename = { group: 'sky-raiders', to: 'half typ' }; listChanged(LAST_PLAN)");
  assert.equal(p.run('DL.rename.to'), 'half typ');
  assert.equal(p.run('[...DL.open].sort().join()'), 'fresh,sky-raiders');
});

/* ================= 1.13.0: fewer false warnings ================= */

const FINDING = (severity, id = 'health:server') => ({ id, severity, subject: 'x', short: { en: 'full', fa: 'پر' }, detail: { en: 'd', fa: 'd' }, parts: [] });

test('only what is failing is called failing', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const title = (...findings) => {
    p.run(`OV = ${JSON.stringify({ failing: [], window_minutes: 15, server: { level: 'warn', findings }, proxy: { level: 'ok', findings: [], conns: 9, problems: 0 } })}; OV_ERROR = ''; drawProblems()`);
    assert.equal(p.run('ovAnswers()[2].label'), p.$('ovNowTitle').textContent);
    return p.$('ovNowTitle').textContent;
  };
  assert.equal(title(FINDING('warning')), 'Attention');
  assert.equal(title(FINDING('warning'), FINDING('critical', 'service:dnsdist:down')), 'Failing now');
  assert.equal(title(), 'Failing now');
  p.run("LANG = 'fa'");
  assert.equal(title(FINDING('warning')), 'نیاز به بررسی');
});

test('a change that somebody is just making shows on the Domain list only', async () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const draw = (tab, settling, act) => {
    p.run(`TAB = '${tab}'; renderStatus(${JSON.stringify({ ts: 1, server: {}, domains: {}, staleness: { stale: true, settling, message: { en: 'old one', fa: 'x' } },
      activate: { needed: act, message: { en: 'who runs what', fa: 'x' } } })})`);
    return p.$('staleBanner').className;
  };
  for (const act of [true, false]) {
    assert.equal(draw('overview', true, act), 'banner hidden');
    assert.equal(draw('allow', true, act), 'banner');
    assert.equal(draw('overview', false, act), 'banner');
  }
  const list = () => p.run('ovComponents(LAST_STATUS)').find((r) => r.name === p.run("t('ov.list')")).level;
  draw('overview', true, true);
  assert.equal(list(), 'ok');
  draw('overview', false, true);
  assert.equal(list(), 'warn');
});

test('an event says how bad it was, when that is not what it says now', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const worst = [{ key: 'a', of: 'loss', value: 26.7, said: { en: 'Target <1>: 26.7% lost', fa: 'x' }, at: 1790000000 }];
  const html = (more) => p.run(`worstHtml(${JSON.stringify({ worst, parts: [], ...more })})`);
  const now = (value) => [{ key: 'a', peak: { of: 'loss', value } }];
  assert.match(html({ parts: now(1.1) }), /At its worst: <bdi>Target &lt;1&gt;: 26\.7% lost<\/bdi>/);
  assert.equal(html({ parts: now(26.7) }), '');
  assert.match(html({ parts: now(26.7), resolved_at: 1790000900 }), /26\.7%/);
  assert.equal(html({ worst: [] }), '');
  assert.equal(p.run('worstHtml({})'), '');           // from a program before 1.12.1
});

/* ================= user names beside addresses ================= */
/* 2026-12-18 12:00 UTC: 15:30 on the server. */
const AT = Date.UTC(2026, 11, 18, 12) / 1000;
const HOW = { ok: AT, now: AT, old: false, loading: false };
const had = (user, start, end = null, shared = false) => ({ user, start, end, shared });
/** A page that knows names, with `html` in its open panel. */
function namesPage(html, how = HOW) {
  const p = openPage({ dom: true });
  p.run("LANG = 'en'");
  const cell = p.$('cell');
  cell.className = 'panel active';
  p.run(`setNames(${JSON.stringify(how)})`);
  p.document.body.html = html;
  cell.innerHTML = p.run(html);
  /* What waits is asked now; returns the questions to /api/names. */
  const ask = async () => (await p.asked(() => { p.timers.splice(0).filter((x) => x.ms === 300 || String(x.f).includes('whoFill')).forEach((x) => x.f()); }))
    .filter((r) => r.path.startsWith('/api/names/'));
  return { ...p, cell, ask, asksOf: (r) => JSON.parse(r.body).asks };
}

test('a row before a change shows the old user, and after it the new one, to the second', async () => {
  const p = namesPage(`who('192.0.2.9', ${AT - 4061}) + who('192.0.2.9', ${AT - 4060}) + who('192.0.2.7', ${AT - 4060})`);
  const [r, ...more] = await p.ask();
  assert.equal(more.length, 0, 'one question for all of them');
  assert.deepEqual(p.asksOf(r), [['192.0.2.9', AT - 4061, AT - 4061], ['192.0.2.9', AT - 4060, AT - 4060], ['192.0.2.7', AT - 4060, AT - 4060]]);
  await r.reply({ names: HOW, who: [
    { sure: true, more: false, had: [had('ali', AT - 9999, AT - 4060)] }, { sure: true, more: false, had: [had('sara', AT - 4060)] },
    { sure: false, more: false, had: [] }] });
  assert.deepEqual(p.cell.children.map((c) => c.textContent), ['ali', 'sara', '']);
  assert.deepEqual(await p.ask(), [], 'what is known is not asked again');
});

test('a time with several users shows them all with their times, and an unclear one says so', async () => {
  const p = namesPage(`who('192.0.2.9', -21600, NOW) + who('192.0.2.8', ${AT - 60})`);
  const [r] = await p.ask();
  assert.deepEqual(p.asksOf(r)[0], ['192.0.2.9', AT - 21600, AT]);
  await r.reply({ names: HOW, who: [
    { sure: false, more: false, had: [had('ali', AT - 90000, AT - 3600), had('sara', AT - 3600, AT - 1800), had('reza', AT - 1800)] },
    { sure: false, more: false, had: [had('ali', AT - 90000, null, true), had('sara', AT - 3600, null, true)] }] });
  const [span, point] = p.cell.children;
  assert.match(span.textContent.replace(/[\u2066-\u2069]/g, ''), /^ali until 14:30, sara 14:30 – 15:00 \+1$/);
  assert.match(span.children[0].title, /changed hands.*\n.*ali.*\n.*sara.*\n.*reza/s);
  assert.match(point.textContent, /^\? ali, sara$/);
});

test('a name is text, whatever is in it', async () => {
  const evil = '<img src=x onerror=alert(1)>"\'&';
  const p = namesPage(`who('192.0.2.9', ${AT}) + whoList('192.0.2.9', ${AT - 60}, ${AT})`);
  const [r] = await p.ask();
  const one = { sure: true, more: false, had: [had(evil, AT - 9000)] };
  await r.reply({ names: HOW, who: [one, one] });
  assert.equal(p.cell.querySelectorAll('img').length, 0);
  assert.ok(p.cell.children.every((c) => c.textContent.includes(evil)));
  const picks = p.run(`userPicks({ users: [${JSON.stringify(evil)}], more: false }, 'data-tr-user')`);
  assert.doesNotMatch(picks, /<img/);
});

test('after the next fetch only what reaches to now is asked again; older rows stay', async () => {
  const p = namesPage(`who('192.0.2.9', ${AT - 4000}) + who('192.0.2.9', NOW)`);
  const [r] = await p.ask();
  const one = { sure: true, more: false, had: [had('ali', AT - 9000)] };
  await r.reply({ names: HOW, who: [one, one] });
  p.later(60000);
  const again = async () => (await p.asked(`setNames(${JSON.stringify({ ...HOW, ok: AT + 60, now: AT + 60 })})`)).filter((x) => x.path === '/api/names/at');
  const [n] = await again();
  assert.deepEqual(p.asksOf(n), [['192.0.2.9', AT + 60, AT + 60]]);
  await n.reply({ names: { ...HOW, ok: AT + 60, now: AT + 60 }, who: [{ sure: true, more: false, had: [had('sara', AT + 30)] }] });
  assert.deepEqual(p.cell.children.map((c) => c.textContent), ['ali', 'sara']);
});

test('names from long ago say how old they are, but not beside a row from before that', async () => {
  const how = { ...HOW, ok: AT - 1500, old: true };
  const p = namesPage(`who('192.0.2.9', ${AT - 4000}) + who('192.0.2.9', NOW)`, how);
  const [r] = await p.ask();
  const one = { sure: true, more: false, had: [had('ali', AT - 9000)] };
  await r.reply({ names: how, who: [one, one] });
  assert.deepEqual(p.cell.children.map((c) => c.textContent), ['ali', 'ali25 min old']);
});

test('without names nothing is asked and nothing is shown, also when they go', async () => {
  const p = openPage({ dom: true });
  const cell = p.$('cell');
  cell.className = 'panel active';
  const before = p.timers.length;
  cell.innerHTML = p.run("who('192.0.2.9', NOW)");
  assert.equal(p.timers.length, before);
  assert.ok(!p.timers.some((x) => String(x.f).includes('whoFill')));
  assert.equal(cell.textContent, '');
  const q = namesPage(`who('192.0.2.9', ${AT})`);
  const [r] = await q.ask();
  await r.reply({ names: HOW, who: [{ sure: true, more: false, had: [had('ali', AT - 9000)] }] });
  q.run('setNames(null)');
  assert.equal(q.cell.textContent, '');
  assert.equal(q.run('WHO.size'), 0);
});

test('a live list does not ask again for each new row of an address that is known', async () => {
  const p = namesPage(`who('192.0.2.9', ${AT + 5}) + who('192.0.2.7', ${AT + 5}) + who('192.0.2.5', ${AT + 5}) + who('192.0.2.9', ${AT - 4000})`);
  p.run(`whoNow = () => ${AT + 6}`);
  const [r] = await p.ask();
  const live = [AT - 594, AT + 6];
  /* Of just now: with the last ten minutes, once. An old row: by itself. */
  assert.deepEqual(p.asksOf(r), [['192.0.2.9', AT + 5, AT + 5], ['192.0.2.9', ...live], ['192.0.2.7', AT + 5, AT + 5], ['192.0.2.7', ...live],
    ['192.0.2.5', AT + 5, AT + 5], ['192.0.2.5', ...live], ['192.0.2.9', AT - 4000, AT - 4000]]);
  const ali = { sure: true, more: false, had: [had('ali', AT - 9000)] }, none = { sure: false, more: false, had: [] };
  const sara = { sure: true, more: false, had: [had('sara', AT - 99)] };
  await r.reply({ names: HOW, who: [ali, ali, none, none, sara, { sure: false, more: false, had: [had('omid', AT - 900, AT - 99), had('sara', AT - 99)] }, ali] });
  const draw = (...rows) => { p.cell.innerHTML = p.run(rows.map(([ip, t]) => `who('${ip}', ${t})`).join(' + ')); };
  const shown = () => p.cell.children.map((c) => c.textContent);
  draw(['192.0.2.9', AT + 9], ['192.0.2.9', AT - 500], ['192.0.2.7', AT - 500], ['192.0.2.5', AT + 9]);
  assert.deepEqual(shown(), ['ali', 'ali', '', 'sara']);
  assert.deepEqual(await p.ask(), []);
  /* Before what was said for certain it is asked. */
  draw(['192.0.2.9', AT - 595], ['192.0.2.5', AT - 98], ['192.0.2.5', AT - 100]);
  assert.deepEqual(shown(), ['', '', '']);
  /* And not sooner than three seconds after the last time. */
  p.run('whoLook()');
  const wait = p.timers.filter((x) => String(x.f).includes('whoFill')).map((x) => x.ms);
  assert.ok(wait.length === 1 && wait[0] > 2000 && wait[0] <= 3000, String(wait));
  const [more] = await p.asked(() => { p.run('whoFill()'); });
  assert.deepEqual(p.asksOf(more), [['192.0.2.9', AT - 595, AT - 595], ['192.0.2.5', AT - 98, AT - 98], ['192.0.2.5', AT - 100, AT - 100]]);
  /* After another fetch nothing of before counts for a new row. */
  await more.reply({ names: { ...HOW, ok: AT + 60 }, who: [none, none, none] });
  p.run(`whoNow = () => ${AT + 71}`);
  draw(['192.0.2.9', AT + 70]);
  assert.deepEqual(shown(), ['']);
  const [again] = await p.asked(() => { p.run('whoFill()'); });
  assert.deepEqual(p.asksOf(again)[0], ['192.0.2.9', AT + 70, AT + 70]);
});

test('a row in the live list keeps its name until the next answer is there', async () => {
  const p = namesPage(`who('192.0.2.9', ${AT - 5})`);
  p.run(`whoNow = () => ${AT}`);
  const ali = { sure: true, more: false, had: [had('ali', AT - 9000)] };
  await (await p.ask())[0].reply({ names: HOW, who: [ali, ali] });
  p.cell.innerHTML = p.run(`who('192.0.2.9', ${AT + 1})`);
  const shown = () => p.cell.children.map((c) => c.textContent);
  assert.deepEqual(shown(), ['ali']);
  p.run(`setNames(${JSON.stringify({ ...HOW, ok: AT + 60 })})`);
  assert.deepEqual(shown(), ['ali']);
});

test('beside a user who is named already stands only what speaks against it', async () => {
  const said = async (one, how = HOW) => {
    const p = namesPage(`whoDoubt('192.0.2.9')`, how);
    await (await p.ask())[0].reply({ names: how, who: [one] });
    assert.equal(p.cell.children.length, 1);
    return p.cell.children[0].textContent;
  };
  const sara = had('sara', AT - 900);
  assert.equal(await said({ sure: true, more: false, had: [sara] }), '');
  assert.equal(await said({ sure: false, more: false, had: [{ ...sara, shared: true }, had('omid', AT - 800, null, true)] }), '? sara, omid');
  assert.match(await said({ sure: true, more: false, had: [sara] }, { ...HOW, ok: AT - 7200, old: true }), /^sara.*old$/);
});

test('what is no address is not asked about', async () => {
  const p = namesPage(`who('?', ${AT}) + who('NONE', ${AT}) + who('2001:db8::7', ${AT - 4000})`);
  const [r] = await p.ask();
  assert.deepEqual(p.asksOf(r), [['2001:db8::7', AT - 4000, AT - 4000]]);
});

test('the lists of today are of the log\'s day, which is in UTC', async () => {
  const L = openLogs();
  await L.open('logs', { names: HOW });
  await L.pending('/api/activity/now').reply({ ips: [{ ip: '192.0.2.9', n: 3 }], names: [], rows: [LOG_ROW('192.0.2.8', 'cdn.example.net')] });
  const html = L.$('lgOut').innerHTML;
  assert.ok(html.includes(`data-who="192.0.2.9 ${Date.UTC(2026, 11, 18) / 1000} now"`), html.slice(0, 1500));
});

test('the check for the user names has a title and a help text', () => {
  const p = openPage();
  for (const lang of ['en', 'fa']) {
    p.run(`LANG = '${lang}'`);
    assert.ok(p.run('CHECKS.names.name()').length > 3 && p.run('CHECKS.names.help()').length > 40);
  }
});

test('a page that stays open hears of the next fetch, but asks nothing without names or out of view', async () => {
  const p = namesPage(`who('192.0.2.9', NOW)`, { ...HOW, loading: true });
  const tick = () => p.asked(() => { p.intervals.filter((x) => x.ms === 60000).forEach((x) => x.f()); });
  const [r] = await tick();
  assert.deepEqual([r.path, p.asksOf(r)], ['/api/names/at', []]);
  const [n] = await p.asked(() => { r.reply({ names: HOW, who: [] }); });
  assert.deepEqual(p.asksOf(n), [['192.0.2.9', AT, AT]], 'the names have come: now they are asked for');
  await n.reply({ names: HOW, who: [{ sure: true, more: false, had: [had('ali', AT - 9)] }] });
  p.document.hidden = true;
  assert.deepEqual(await tick(), []);
  p.document.hidden = false;
  p.run('setNames(null)');
  assert.deepEqual(await tick(), []);
});

test('only the open panel is asked for, and while the names still come in nothing is', async () => {
  const p = namesPage(`who('192.0.2.9', ${AT})`);
  p.cell.className = 'panel';
  assert.deepEqual(await p.ask(), []);
  const q = namesPage(`who('192.0.2.9', ${AT})`, { ...HOW, loading: true });
  assert.deepEqual(await q.ask(), []);
  const h = namesPage(`who('192.0.2.9', ${AT})`);
  h.document.hidden = true;
  assert.deepEqual(await h.ask(), [], 'nobody looks');
});

test('the server not answering for the names takes nothing from the page', async () => {
  const p = namesPage(`'192.0.2.9' + who('192.0.2.9', ${AT})`);
  const [r] = await p.ask();
  await r.reply({ detail: 'no' }, 500);
  assert.equal(p.cell.textContent, '192.0.2.9');
  assert.deepEqual(await p.ask(), [], 'and is not asked again at once');
});

test('a connection belongs to whoever had the address when it began', () => {
  const p = openPage();
  assert.equal(p.run('beganAt({ ts: 1000.5, duration: 600 })'), 400);
  p.run(`setNames(${JSON.stringify(HOW)})`);
  const row = p.run(`feedRowHtml({ ts: ${AT}, time: '2026-12-18 15:30:00', duration: 600, client_ip: '192.0.2.9', sni: 'a.example.com', origin_ip: '' })`);
  assert.ok(row.includes(`data-who="192.0.2.9 ${AT - 600} ${AT - 600}"`), row);
});

test('By client takes a user, too: asked in the body, and of several names one is chosen', async () => {
  const p = openPage();
  p.run(`LANG = 'en'; setNames(${JSON.stringify(HOW)})`);
  p.$('trHours').value = '6';
  p.$('trClient').value = 'sara';
  const [r] = await p.asked('loadTraffic()');
  assert.equal(r.path, '/api/names/traffic');
  assert.deepEqual(JSON.parse(r.body), { user: 'sara', hours: 6 });
  await r.reply({ users: ['sara-1', 'sara-2'], more: false, user: '', spans: [], hours: 6, ts: AT, series: [], down: [], top_clients: [], top_snis: [], problem_rate: { conns: 0, problems: 0, rate: 0 }, bucket_seconds: 300 });
  assert.match(p.$('trWho').innerHTML, /data-tr-user="sara-1".*data-tr-user="sara-2"/s);
  p.$('trClient').value = '192.0.2.9';
  const [ip] = await p.asked('loadTraffic()');
  assert.equal(ip.path, '/api/traffic?hours=6&client_ip=192.0.2.9');
  /* Where there are no names, it is an address that is none: the server says so. */
  p.run('setNames(null)');
  p.$('trClient').value = 'sara';
  assert.match((await p.asked('loadTraffic()'))[0].path, /^\/api\/traffic\?/);
});

test('a user is watched at the address of now, and only from when it was theirs', async () => {
  const p = openPage();
  p.run(`LANG = 'en'; setNames(${JSON.stringify(HOW)})`);
  const [r] = await p.asked("dbgAsk('sara')");
  assert.deepEqual([r.path, JSON.parse(r.body)], ['/api/names/find', { user: 'sara', days: 14 }]);
  const spans = [{ ip: '192.0.2.9', start: AT - 60, end: null }, { ip: '192.0.2.7', start: AT - 9000, end: AT - 60 }];
  const found = (x, list) => p.asked(() => { x.reply({ users: ['sara'], more: false, user: 'sara', spans_more: false, spans: list }); });
  const [watch] = await found(r, spans);
  assert.deepEqual([watch.path, JSON.parse(watch.body)], ['/api/watch', { client_ip: '192.0.2.9' }]);
  const [rows] = await p.asked(() => { watch.reply({}); });
  assert.equal(p.run('WATCHED'), '192.0.2.9');
  assert.equal(rows.path, '/api/client/192.0.2.9');
  assert.equal(p.run(`isTheirs({ ts: ${AT}, duration: 90 })`), false);
  assert.equal(p.run(`isTheirs({ ts: ${AT}, duration: 60 })`), true);
  assert.match(p.$('dbgWho').innerHTML, /192\.0\.2\.7/);
  /* Beside the address of now stands who has it: with "?" and the age, as anywhere. */
  assert.match(p.$('dbgWho').innerHTML, /data-who="192\.0\.2\.9 now now"/);
  /* The line was away for a while: still sara, still from then. */
  const hello = (started) => p.asked(() => p.streams.at(-1).fire('hello', { started, seq: 0 }));
  await hello(7);
  const back = (await hello(8)).find((x) => x.path === '/api/watch');
  assert.deepEqual([JSON.parse(back.body), p.run('WATCH_FROM'), p.run('DBG_USER.user')], [{ client_ip: '192.0.2.9' }, AT - 60, 'sara']);
  await back.reply({});
  /* It goes to somebody else: what comes in now is not sara's. */
  const [look] = await p.asked(`setNames(${JSON.stringify({ ...HOW, ok: AT + 60 })})`);
  assert.equal(look.path, '/api/names/find');
  const [again] = await found(look, [{ ...spans[0], end: AT + 20 }, spans[1]]);
  const [off] = await found(again, [{ ...spans[0], end: AT + 20 }, spans[1]]);
  assert.deepEqual([off.path, JSON.parse(off.body)], ['/api/watch', { client_ip: '' }]);
  assert.equal(p.run('WATCHED'), '');
  assert.match(p.$('dbgWho').innerHTML, /has no address now/);
  /* Afterwards an address: all of its rows again. */
  await p.asked("dbgAsk('192.0.2.7')");
  assert.equal(p.run('WATCH_FROM'), 0);
});

test('the search box knows a user: by "user:", or a single word where there are names', async () => {
  const kind = async (text, names = HOW) => { const b = await boxAsks(text, { names }); return b && [b.view, b.user]; };
  assert.equal(await kind('user:sara', null), undefined);
  assert.equal(await kind('sara_92', null), undefined);
  assert.deepEqual(await kind('user:sara'), ['user', 'sara']);
  assert.deepEqual(await kind('User: ali reza'), ['user', 'ali reza']);
  assert.deepEqual(await kind('کاربر: مهدی'), ['user', 'مهدی']);
  assert.deepEqual(await kind('sara_92'), ['user', 'sara_92']);
  assert.equal((await kind('192.0.2.9'))[0], 'ip');
  assert.equal((await kind('example.com'))[0], 'domain');
});

test('Logs: the rows, the profile and the user view each say whose they are', async () => {
  const L = openLogs();
  await L.open('logs/user/sara', { names: HOW });
  await L.settle();
  const req = L.requests.find((r) => r.path === '/api/activity/search');
  assert.deepEqual([req.body.view, req.body.user], ['user', 'sara']);
  const rows = [{ t: AT - 60, when: '2026-12-18 15:29', ip: '192.0.2.9', kind: 'dns', name: 'a.example.com', type: 'A', rcode: 'NOERROR', count: 1, proxied: true },
    { t: AT - 30, when: '2026-12-18 15:29:30', ip: '192.0.2.9', kind: 'conn', name: 'a.example.com', result: 'ok', down: 1, up: 1, seconds: 1 }];
  await req.reply({ id: 'J', done: true, progress: [1, 1], result: { view: 'user', user: 'sara<b>', spans_more: false, spans: [{ ip: '192.0.2.9', start: AT - 90, end: null }], t0: AT - 3600, t1: AT + 60,
    rows, total: 2, offset: 0, from: '2026-12-18 14:30', to: '2026-12-18 15:31', notes: [] } });
  const html = L.$('lgOut').innerHTML;
  assert.ok(html.includes('sara&lt;b&gt;') && !html.includes('sara<b>'));
  /* An answer is written by the minute: whoever had it in that minute. */
  assert.ok(html.includes(`data-who="192.0.2.9 ${AT - 60} ${AT - 1}"`), html.slice(0, 3000));
  assert.ok(html.includes(`data-who="192.0.2.9 ${AT - 30} ${AT - 30}"`));
});

test('Settings: the token is sent and never shown, and switching off asks first and offers to delete', async () => {
  const p = openPage({ dom: true });
  p.run("LANG = 'en'; TAB = 'systems'");
  const view = { set: true, stored: true, kind: 'ip-assignments-v1', url: 'https://panel.example.com', pin: '', on: true, viewers: true,
    by: 'admin', created: AT, ok: AT, behind: false, failed: null, list: null, apart: 0, skipped: null, trimmed: null, trouble: null, ips: 3, bytes: 4096 };
  p.run(`SY.names = ${JSON.stringify(view)}; drawNames()`);
  p.$('nmUrl').value = 'https://panel.example.com';
  p.$('nmToken').value = 'secret-token';
  const [r] = await p.asked(() => { p.$('nmForm').fire('submit'); });
  assert.deepEqual(JSON.parse(r.body), { url: 'https://panel.example.com', token: 'secret-token', pin: '' });
  await r.reply({ ...view, steps: [{ what: 'health', ok: true, said: { en: 'It answers.', fa: '.' } }] });
  assert.equal(p.$('nmToken').value, '');
  assert.match(p.$('nmOut').textContent, /It answers/);
  assert.doesNotMatch(p.$('nmCard') ? p.$('nmCard').innerHTML : p.$('nmNow').innerHTML + p.$('nmOut').innerHTML, /secret-token/);
  const box = p.$('nmNow').querySelector('[data-nm-box="on"]');
  box.checked = false;
  assert.deepEqual(await p.asked(() => { box.fire('change'); }), [], 'not before the answer');
  const [off] = (await p.asked(() => { p.$('nmAsk').querySelector('form').fire('submit'); })).filter((x) => x.path !== '/api/status');
  assert.deepEqual([off.path, JSON.parse(off.body)], ['/api/settings/names/switch', { on: false }]);
  await off.reply({ ...view, on: false });
  p.timers.splice(0).forEach((x) => x.f());
  assert.match(p.$('nmAsk').textContent, /Delete the stored names too/);
  const [gone] = await p.asked(() => { p.$('nmAsk').querySelector('form').fire('submit'); });
  assert.equal(gone.path, '/api/settings/names/forget');
  await gone.reply({ ...view, on: false, stored: false });
  /* Taking the address and the token away asks first, and offers the same. */
  p.run(`SY.names = ${JSON.stringify(view)}; drawNames()`);
  const button = p.$('nmNow').querySelector('[data-nm="remove"]');
  assert.deepEqual(await p.asked(() => { button.click(); }), []);
  const [away] = (await p.asked(() => { p.$('nmAsk').querySelector('form').fire('submit'); })).filter((x) => x.path !== '/api/status');
  assert.deepEqual([away.path, JSON.parse(away.body)], ['/api/settings/names/remove', {}]);
  await away.reply({ set: false, stored: true, ok: AT, behind: false, failed: null, list: null, ips: 3, bytes: 4096 });
  p.timers.splice(0).forEach((x) => x.f());
  assert.match(p.$('nmAsk').textContent, /Delete the stored names too/);
});

test('every step that a test of the user names can say has a name of its own', () => {
  const server = readFileSync(new URL('../src/smartdns_dash/ipnames/adapter.py', import.meta.url), 'utf8');
  const kinds = new Set([...server.matchAll(/(?:Trouble|say)\(\s*"(\w+)"/g)].map((m) => m[1]));
  for (const k of ['health', 'clock', 'token', 'denied', 'shape', 'answer', 'down', 'cursor']) assert.ok(kinds.has(k), k);
  const p = openPage({ dom: true });
  for (const k of [...kinds, 'changes', 'current']) {
    const said = p.run(`nameSteps([{ what: '${k}', ok: true, said: { en: 'x', fa: 'x' } }])`);
    assert.doesNotMatch(said, /nm\.s|undefined/, k);
  }
});

test("the menu of an address leads to its user's rows, once that is certain", async () => {
  const p = namesPage(`who('192.0.2.9', NOW)`);
  const [r] = await p.ask();
  p.cell.innerHTML = '<button data-ipm="192.0.2.9">192.0.2.9</button>';
  p.run("ipMenuOpen(document.querySelector('[data-ipm]'))");
  const item = () => p.document.body.querySelector('[data-ipgo="user"]');
  assert.ok(item().classList.contains('hidden'));
  await r.reply({ names: HOW, who: [{ sure: true, more: false, had: [had('sara', AT - 60)] }] });
  assert.ok(!item().classList.contains('hidden'));
  item().click();
  assert.equal(p.run('location.hash'), '#logs/user/sara?r=7d');
  /* Known from another place of the page: there at once, and nothing is asked. */
  const q = namesPage(`who('192.0.2.9', -21600, NOW)`);
  await (await q.ask())[0].reply({ names: HOW, who: [{ sure: true, more: false, had: [had('sara', AT - 90000)] }] });
  q.cell.innerHTML = '<button data-ipm="192.0.2.9">192.0.2.9</button>';
  q.run("ipMenuOpen(document.querySelector('[data-ipm]'))");
  assert.ok(!q.document.body.querySelector('[data-ipgo="user"]').classList.contains('hidden'));
  assert.deepEqual(await q.ask(), []);
  /* Two at once: whose rows would it lead to? */
  const two = namesPage(`who('192.0.2.9', NOW)`);
  await (await two.ask())[0].reply({ names: HOW, who: [{ sure: false, more: false, had: [had('sara', AT - 90, null, true), had('omid', AT - 80, null, true)] }] });
  two.cell.innerHTML = '<button data-ipm="192.0.2.9">192.0.2.9</button>';
  two.run("ipMenuOpen(document.querySelector('[data-ipm]'))");
  assert.ok(two.document.body.querySelector('[data-ipgo="user"]').classList.contains('hidden'));
});

/* ================= users in place of addresses ================= */

const FIRST = { ...HOW, first: true };
const ONE = (user, start = AT - 90000, end = null) => ({ sure: true, more: false, had: [had(user, start, end)] });
const NOBODY = { sure: false, more: false, had: [] };
const PLAIN = (s) => String(s).replace(/[\u2066-\u2069]/g, '').replace(/\s+/g, ' ').trim();
const SPENT = (more) => ({ hours: 6, ts: AT, bucket_seconds: 300, series: [], down: [], top_snis: [], problem_rate: { conns: 9, problems: 1, rate: 0.1 }, ...more });
const USED = (conns, more) => ({ conns, problems: 0, from_origin: conns * 100, to_origin: 0, ...more });

test('users first: the name of that time is the text, and its address is in the menu and on hover', async () => {
  const p = namesPage(`whoCell('192.0.2.9', ${AT - 4061}) + whoCell('192.0.2.9', ${AT - 4060}) + whoCell('192.0.2.7', ${AT})`, FIRST);
  const [r] = await p.ask();
  /* Until it is known, and where nobody is: the address, as an address. */
  assert.deepEqual(p.cell.children.map((c) => PLAIN(c.textContent)), ['192.0.2.9', '192.0.2.9', '192.0.2.7']);
  await r.reply({ names: FIRST, called: { sara: 'Blue house' }, who: [ONE('ali', AT - 9999, AT - 4060), ONE('sara', AT - 4060), NOBODY] });
  assert.deepEqual(p.cell.children.map((c) => PLAIN(c.textContent)), ['ali', 'sara Blue house', '192.0.2.7']);
  const [ali, , none] = p.cell.children.map((c) => c.querySelector('[data-ipm]'));
  assert.deepEqual([ali.dataset.ipm, ali.dataset.ipmUser], ['192.0.2.9', 'ali']);
  assert.match(PLAIN(ali.title), /^192\.0\.2\.9 ali/);
  assert.ok(ali.className.includes('who-u') && !ali.className.includes('mono'));
  assert.ok(none.className.includes('mono') && !none.className.includes('who-u') && none.dataset.ipmUser === undefined);
});

test('users first: what is not certain stays an address with "?", and both names are in the detail', async () => {
  const p = namesPage(`whoCell('192.0.2.9', ${AT - 60}, ${AT - 1})`, FIRST);
  const [r] = await p.ask();
  await r.reply({ names: FIRST, who: [{ sure: false, more: false, had: [had('ali', AT - 90000, AT - 30), had('sara', AT - 30)] }] });
  assert.equal(PLAIN(p.cell.textContent), '192.0.2.9 ?');
  assert.match(p.cell.children[0].children[0].title, /ali[\s\S]*sara/);
  p.run("ipMenuOpen(document.querySelector('[data-ipm]'))");
  const menu = PLAIN(p.document.body.querySelector('#ipMenu').textContent);
  assert.ok(menu.includes('192.0.2.9') && menu.includes('ali') && menu.includes('sara'), menu);
  assert.ok(p.document.body.querySelector('[data-ipgo="user"]').classList.contains('hidden'));
});

test('users first: a name is text there too, and so is what else one is called', async () => {
  const evil = '<img src=x onerror=alert(1)>"\'&';
  const p = namesPage(`whoCell('192.0.2.9', ${AT}) + whoTitle('sara')`, FIRST);
  await (await p.ask())[0].reply({ names: FIRST, called: { [evil]: evil, sara: evil }, who: [ONE(evil)] });
  assert.equal(p.cell.querySelectorAll('img').length, 0);
  assert.equal(p.cell.textContent.split(evil).length - 1, 3, 'the name, and both second names, also in a title drawn before');
  p.run("ipMenuOpen(document.querySelector('[data-ipm]'))");
  assert.equal(p.document.body.querySelector('#ipMenu').querySelectorAll('img').length, 0);
});

test('users first: old names carry their age, and names that are deleted leave the addresses', async () => {
  const how = { ...FIRST, ok: AT - 1500, old: true };
  const p = namesPage(`whoCell('192.0.2.9', NOW)`, how);
  await (await p.ask())[0].reply({ names: how, who: [ONE('ali')] });
  assert.equal(PLAIN(p.cell.textContent), 'ali 25 min old');
  const [again] = await p.asked(() => { p.run("LAST_ASKED.tr = { hours: '6', ip: '' }; TRAFFIC = null; setNames(null)"); });
  assert.equal(PLAIN(p.cell.textContent), '192.0.2.9');
  assert.equal(p.cell.querySelector('[data-ipm]').dataset.ipmUser, undefined);
  assert.match(again.path, /^\/api\/traffic\?hours=6/, 'and the list is one of addresses again');
});

test('users first: the menu is of the user, with the address of that row', async () => {
  const p = namesPage(`whoCell('192.0.2.9', ${AT})`, FIRST);
  await (await p.ask())[0].reply({ names: FIRST, who: [ONE('sara')] });
  const open = () => { p.run("ipMenuOpen(document.querySelector('[data-ipm]'))"); return p.document.body.querySelector('#ipMenu'); };
  const keys = () => open().querySelectorAll('[data-ipgo]').map((b) => b.dataset.ipgo);
  assert.deepEqual(keys(), ['user', 'complaint', 'watch', 'profile', 'copy']);
  assert.match(PLAIN(open().textContent), /^sara 192\.0\.2\.9 since/);
  const go = (k) => { open().querySelector(`[data-ipgo="${k}"]`).click(); return p.run('location.hash'); };
  assert.equal(go('user'), '#logs/user/sara?r=7d');
  assert.equal(go('complaint'), 'logs/complaint/user%3Asara');
  assert.equal(go('profile'), 'logs/ip/192.0.2.9?r=7d');
  let watch = '';
  p.document.addEventListener('sd:logs-go', (e) => { watch = e.detail.watch; });
  go('watch');
  assert.equal(watch, 'sara');
  /* A viewer has no Logs: whose it is, and the address to copy. */
  p.document.body.dataset.role = 'viewer';
  assert.deepEqual(keys(), ['copy']);
});

test('users first: lists count users, and their rows come to what the addresses do', async () => {
  const p = openPage({ dom: true });
  p.run(`LANG = 'en'; setNames(${JSON.stringify(FIRST)})`);
  p.$('trHours').value = '6';
  p.$('trClient').value = '';
  const [r] = await p.asked('loadTraffic()');
  assert.deepEqual([r.path, r.method, JSON.parse(r.body)], ['/api/names/clients', 'POST', { hours: 6, client_ip: '' }]);
  await r.reply({ names: FIRST, traffic: SPENT({
    top_users: [
      USED(50, { user: 'sara', shown: 'Blue house', ips: 2, of: [USED(40, { client_ip: '192.0.2.9', spans: [[AT - 9000, AT - 60]] }), USED(10, { client_ip: '192.0.2.8', spans: [[AT - 60, null]] })] }),
      USED(20, { user: 'ali', ips: 1, of: [USED(20, { client_ip: '192.0.2.9', spans: [[AT - 60, null]] })] }),
      USED(9, { client_ip: '192.0.2.7' })],
    unsure: USED(3, { ips: 1, of: [USED(3, { client_ip: '192.0.2.9' })], unsure: true }), rest: USED(2, { rows: 4 }) }) });
  const box = p.$('trClients'), rows = () => box.querySelectorAll('tr');
  const shown = () => rows().filter((x) => !x.classList.contains('hidden')).map((x) => PLAIN(x.children[0].textContent));
  assert.deepEqual(shown(), ['sara Blue house 2 IP', 'ali', '192.0.2.7', 'Not certain ? 1 IP', '4 others']);
  const main = rows().filter((x) => !x.classList.contains('who-sub')).map((x) => Number(x.children[1].textContent));
  assert.deepEqual(main, [50, 20, 9, 3, 2]);
  /* Opened: each address with its time and its share; and it stays open. */
  box.querySelector('[data-who-open]').click();
  assert.deepEqual(shown().slice(0, 3).map((x) => x.replace(/ (?:since )?\d\d.*$/, '')), ['sara Blue house 2 IP', '192.0.2.9', '192.0.2.8']);
  assert.match(shown()[1], /80% of it .*– /);
  assert.equal(box.querySelector('[data-who-open]').getAttribute('aria-expanded'), 'true');
  p.run('renderTraffic()');
  assert.equal(shown().length, 7);
  /* One address for all of it: nothing to open, and it is in the menu. */
  const ali = box.querySelectorAll('[data-ipm-user]').find((b) => b.dataset.ipmUser === 'ali');
  p.run('ipMenuOpen').call(null, ali);
  assert.match(PLAIN(p.document.body.querySelector('#ipMenu').textContent), /^ali 192\.0\.2\.9 since/);
});

test('off, the same lists are asked for and drawn as before', async () => {
  for (const names of [HOW, null]) {
    const p = openPage({ dom: true });
    p.run(`LANG = 'en'; setNames(${JSON.stringify(names)})`);
    p.$('trHours').value = '6';
    const [r] = await p.asked('loadTraffic()');
    assert.deepEqual([r.path, r.method], ['/api/traffic?hours=6', 'GET']);
    await r.reply(SPENT({ top_clients: [USED(9, { client_ip: '192.0.2.7' })] }));
    const html = p.$('trClients').innerHTML;
    assert.ok(html.includes('data-ipm="192.0.2.7"') && !/who-cell|who-one|who-fold|data-ipm-user|data-called/.test(html), html);
    const [ov] = await p.asked('loadOverviewTraffic()');
    assert.match(ov.path, /^\/api\/traffic\?hours=\d+$/);
    p.run('applyLang()');
    assert.equal(p.run("t('tab.traffic')"), 'By client');
    /* Typing in a field for an address asks nobody. */
    p.$('dbgClient').value = 'sar';
    p.$('dbgClient').focus();
    p.$('dbgClient').fire('input');
    assert.deepEqual(await p.asked(() => { p.timers.splice(0).filter((x) => x.ms === 250).forEach((x) => x.f()); }), []);
  }
});

test('users first: switched while a list is on its way, the list is of the other kind', async () => {
  const p = openPage({ dom: true });
  p.run("LANG = 'en'");
  p.$('trHours').value = '6';
  const [first] = await p.asked('loadTraffic()');
  assert.match(first.path, /^\/api\/traffic/);
  const list = (await p.asked(`setNames(${JSON.stringify(FIRST)})`)).find((x) => x.path === '/api/names/clients');
  await first.reply(SPENT({ top_clients: [USED(9, { client_ip: '192.0.2.7' })] }));
  await list.reply({ names: FIRST, traffic: SPENT({ top_users: [USED(9, { user: 'sara', ips: 1, of: [USED(9, { client_ip: '192.0.2.7', spans: [[AT - 60, null]] })] })], unsure: null, rest: USED(0, { rows: 0 }) }) });
  assert.match(PLAIN(p.$('trClients').textContent), /^sara/);
  /* And off meanwhile, on the server: what it says counts, and the addresses come. */
  const [ask] = await p.asked('loadTraffic()');
  const back = (await p.asked(() => { ask.reply({ names: HOW, traffic: null }); })).filter((x) => x.path.startsWith('/api/traffic'));
  assert.ok(back.length >= 1);
  assert.equal(p.run('whoFirst()'), false);
});

test('users first: titles and labels follow the switch, and the page title with them', async () => {
  const p = openPage({ dom: true });
  p.run("LANG = 'en'");
  p.$('cell').innerHTML = '<h2 data-i18n="traffic.topClients" data-i18n-user="traffic.topUsers"></h2>';
  const title = () => { p.run('applyLang()'); return p.$('cell').textContent; };
  assert.equal(title(), 'Top clients');
  p.run(`setNames(${JSON.stringify(FIRST)})`);
  assert.equal(title(), 'Top users');
  p.run('setNames(null)');
  assert.equal(p.$('cell').textContent, 'Top clients');
});

test('users first: the live list is filtered by user, over a change of the address, to the second', async () => {
  const p = openPage({ dom: true });
  p.run(`LANG = 'en'; setNames(${JSON.stringify(FIRST)})`);
  p.$('fClient').value = 'sara';
  const [r] = (await p.asked('feedUser()')).filter((x) => x.path === '/api/names/find');
  const row = (ip, ts, duration = 0) => p.run(`feedMatches(${JSON.stringify({ client_ip: ip, ts, duration, sni: 'a.example.com' })})`);
  assert.equal(row('192.0.2.9', AT), false, 'nothing of anybody before it is known whose');
  await r.reply({ users: ['sara'], more: false, user: 'sara', spans_more: false, spans: [{ ip: '192.0.2.8', start: AT - 60, end: null }, { ip: '192.0.2.9', start: AT - 9000, end: AT - 60 }] });
  assert.deepEqual([row('192.0.2.9', AT - 61), row('192.0.2.9', AT - 60), row('192.0.2.8', AT - 61), row('192.0.2.8', AT - 60), row('192.0.2.8', AT, 61)],
    [true, false, false, true, false]);
  p.$('fClient').value = '192.0.2.9';
  assert.equal(row('192.0.2.9', AT), true, 'an address still works');
});

test('users first: a followed user is followed to the next address, also after a time without one', async () => {
  const p = openPage({ dom: true });
  const kept = {};
  p.run(`LANG = 'en'; setNames(${JSON.stringify(FIRST)})`);
  p.run('(box) => { globalThis.sessionStorage = { getItem: (k) => box[k] || null, setItem(k, v) { box[k] = v; }, removeItem(k) { delete box[k]; } }; }')(kept);
  const find = async (code) => (await p.asked(code)).find((x) => x.path === '/api/names/find');
  const say = (r, spans) => p.asked(() => { r.reply({ users: ['sara'], more: false, user: 'sara', spans_more: false, spans }); });
  const at = (n) => `setNames(${JSON.stringify({ ...FIRST, ok: AT + n, now: AT + n })})`;
  const a = { ip: '192.0.2.9', start: AT - 9000, end: null }, gone = { ...a, end: AT - 30 };
  const [watch] = await say(await find("dbgAsk('sara')"), [a]);
  const [rows] = await p.asked(() => { watch.reply({}); });
  await rows.reply({ proxy_rows: [AT - 40, AT - 20].map((ts) => ({ ts, time: '', duration: 0, client_ip: '192.0.2.9', sni: `s${AT - ts}.example.com` })), grepq: {}, permitted_hint: { en: '', fa: '' } });
  assert.deepEqual([p.$('dbgClient').value, kept.sd_watched], ['sara', 'sara'], 'the field keeps the user, not the address');
  const shown = () => p.run('(LAST_CLIENT_ROWS || []).map((r) => r.sni).join()');
  assert.equal(shown(), 's20.example.com,s40.example.com');
  /* It went to somebody else 30 seconds ago: that one's row goes, at once. */
  const [off] = await say((await say(await find(at(60)), [gone])).find((x) => x.path === '/api/names/find'), [gone]);
  assert.deepEqual(JSON.parse(off.body), { client_ip: '' });
  assert.equal(shown(), 's40.example.com');
  await off.reply({});
  /* Still none after the next fetch; then a new one. */
  assert.deepEqual(await say(await find(at(120)), [gone]), []);
  const b = { ip: '192.0.2.8', start: AT + 130, end: null };
  const next = (await say((await say(await find(at(180)), [b, gone])).find((x) => x.path === '/api/names/find'), [b, gone])).find((x) => x.path === '/api/watch');
  assert.deepEqual(JSON.parse(next.body), { client_ip: '192.0.2.8' });
  const [more] = await p.asked(() => { next.reply({}); });
  await more.reply({ proxy_rows: [{ ts: AT + 129, time: '', duration: 0, client_ip: '192.0.2.8', sni: 'other.example.com' }, { ts: AT + 131, time: '', duration: 0, client_ip: '192.0.2.8', sni: 'new.example.com' }], grepq: {}, permitted_hint: { en: '', fa: '' } });
  assert.equal(shown(), 'new.example.com,s40.example.com', 'both addresses, and nobody else');
  /* Stopped: neither now nor after a reload. */
  await p.asked(() => { p.$('dbgStop').click(); });
  assert.equal(kept.sd_watched, undefined);
  assert.deepEqual((await p.asked(at(240))).filter((x) => x.path === '/api/names/find'), []);
});

test('users first: part of a name is enough, chosen by mouse or keyboard, and a late answer opens nothing', async () => {
  const p = openPage({ dom: true });
  p.run(`LANG = 'en'; setNames(${JSON.stringify(FIRST)}); window.innerWidth = 1000; window.scrollY = 0`);
  const f = p.$('trClient');
  const chosen = [];
  p.run('suggest')(f, (u) => chosen.push(u));
  const type = async (text) => {
    f.value = text;
    f.focus();
    f.fire('input');
    return (await p.asked(() => { p.timers.splice(0).filter((x) => x.ms === 250).slice(-1).forEach((x) => x.f()); })).filter((x) => x.path === '/api/names/find');
  };
  const list = () => p.document.body.querySelector('.who-pick');
  assert.deepEqual(await type('s'), [], 'one letter is everybody');
  assert.deepEqual(await type('192.0.2'), [], 'the beginning of an address');
  const [old] = await type('sa');
  const [r] = await type('۰۹');
  assert.equal(JSON.parse(r.body).user, '۰۹');
  await old.reply({ users: ['nobody-1', 'nobody-2'], shown: {}, more: false });
  assert.equal(list(), null);
  await r.reply({ users: ['sara-09', 'omid-09'], shown: { 'omid-09': 'Blue house' }, more: true });
  assert.deepEqual(list().querySelectorAll('[role="option"]').map((o) => PLAIN(o.textContent)), ['sara-09', 'omid-09 Blue house']);
  const key = (k) => f.fire('keydown', { key: k });
  key('ArrowDown'); key('ArrowDown');
  assert.equal(list().querySelector('[aria-selected="true"]').dataset.user, 'omid-09');
  key('Enter');
  assert.deepEqual([chosen.at(-1), f.value, list()], ['omid-09', 'omid-09', null]);
  const [again] = await type('sar');
  await again.reply({ users: ['sara-09', 'sara-10'], shown: {}, more: false });
  key('Escape');
  assert.equal(list(), null);
  const [third] = await type('sara');
  await third.reply({ users: ['sara-09', 'sara-10'], shown: {}, more: false });
  list().querySelectorAll('[role="option"]')[1].click();
  assert.equal(chosen.at(-1), 'sara-10');
});

test('Settings: users first can be ticked once names have come, and is sent by itself', async () => {
  const p = openPage({ dom: true });
  p.run("LANG = 'en'; TAB = 'systems'");
  const view = { set: true, stored: true, kind: 'ip-assignments-v1', url: 'https://panel.example.com', pin: '', on: true, viewers: true, first: false, came: false,
    by: 'admin', created: AT, ok: 0, behind: false, failed: null, list: null, apart: 0, skipped: null, trimmed: null, trouble: null, ips: 0, bytes: 0 };
  const box = (more) => { p.run(`SY.names = ${JSON.stringify({ ...view, ...more })}; drawNames()`); return p.$('nmNow').querySelector('[data-nm-box="first"]'); };
  assert.ok(box().hasAttribute('disabled'));
  assert.match(p.$('nmNow').textContent, /once/i);
  const b = box({ came: true, ok: AT });
  assert.ok(!b.hasAttribute('disabled') && !b.checked);
  b.checked = true;
  const [r] = await p.asked(() => { b.fire('change'); });
  assert.deepEqual([r.path, JSON.parse(r.body)], ['/api/settings/names/switch', { first: true }]);
  /* On, it can be switched off whatever has come. */
  assert.ok(!box({ first: true }).hasAttribute('disabled'));
});

/* ---- Logs ---- */

test('users first: the search box takes a user of any words, with a day, a time or a name beside it', async () => {
  const kind = async (text, names = FIRST) => {
    const b = await boxAsks(text, { names });
    return b && [b.view, b.user || b.ip || b.domain, b.at || (b.view === 'user' && b.domain) || ''];
  };
  assert.deepEqual(await kind('sara'), ['user', 'sara', '']);
  assert.deepEqual(await kind('Blue house'), ['user', 'Blue house', '']);
  assert.deepEqual(await kind('مغازهٔ سر کوچه'), ['user', 'مغازهٔ سر کوچه', '']);
  assert.deepEqual(await kind('user: 2'), ['user', '2', '']);
  assert.deepEqual(await kind('sara cdn.example.net'), ['user', 'sara', 'cdn.example.net']);
  assert.deepEqual(await kind('sara 2026-12-17 14:20'), ['complaint', 'sara', '2026-12-17T14:20']);
  /* What was understood before still is. */
  assert.deepEqual(await kind('192.0.2.9'), ['ip', '192.0.2.9', '']);
  assert.deepEqual(await kind('example.com'), ['domain', 'example.com', '']);
  assert.deepEqual(await kind('192.0.2.9 2026-12-17 14:20'), ['complaint', '192.0.2.9', '2026-12-17T14:20']);
  /* Off: two words that are no address and no name are refused, as before. */
  assert.equal(await kind('Blue house', HOW), undefined);
});

const USER_VIEW = (more) => ({ view: 'user', user: 'sara', spans_more: false, t0: AT - 90000, t1: AT + 60,
  spans: [{ ip: '192.0.2.8', start: AT - 60, end: null }, { ip: '192.0.2.9', start: AT - 9000, end: AT - 60 }],
  rows: [{ ...LOG_ROW('192.0.2.9', 'cdn.example.net'), t: AT - 120 }], total: 300, offset: 0, prev: null, next: { after: 7, offset: 100 },
  from: '2026-12-17 14:30', to: '2026-12-18 15:31', notes: [], profile: { ...PROFILE('x'), totals: { ...PROFILE('x').totals, dns: 7, conn: 5, ours: 6, down: 0, up: 0, names: 1, failed: 1, conn_failed: 1, no_sni: 0 } }, ...more });

test('users first: the page of a user is the profile over all addresses, and keeps it over the pages', async () => {
  const L = openLogs();
  await L.open('logs/user/sara?r=7d', { names: FIRST });
  const r = L.pending('/api/activity/search');
  assert.deepEqual([r.body.view, r.body.user, L.$('lgQ').value], ['user', 'sara', 'sara']);
  assert.ok(!r.path.includes('sara'), 'the name is in the body');
  await r.reply({ id: 'J', done: true, progress: [1, 1], result: USER_VIEW() });
  const html = () => L.$('lgOut').innerHTML;
  for (const piece of ['data-called="sara"', 'data-ipm="192.0.2.8"', 'data-ipm="192.0.2.9"', 'lg-names', 'data-lg-complain="user:sara"', 'data-lg-watch="sara"', 'data-who-cell="own"']) {
    assert.ok(html().includes(piece), piece);
  }
  await L.press({ lgPage: 'next' }, '#lgOut');
  const next = L.pending('/api/activity/search');
  assert.deepEqual([next.body.user, next.body.after], ['sara', 7]);
  await next.reply({ id: 'K', done: true, progress: [1, 1], result: USER_VIEW({ profile: null, offset: 100, next: null }) });
  assert.ok(html().includes('lg-names'), 'the profile came with the first page');
  /* One of the names: the rows of the user, not of an address, from the first on. */
  await L.press({ lgPick: 'cdn.example.net' }, '#lgOut');
  const pick = L.pending('/api/activity/search');
  assert.deepEqual([pick.body.view, pick.body.user, pick.body.domain, pick.body.ip, pick.body.after, pick.body.offset], ['user', 'sara', 'cdn.example.net', undefined, undefined, undefined]);
});

test('users first: a complaint is about a user, by the form, by a link and by the button', async () => {
  const L = openLogs();
  await L.open('logs/complaint/user%3Asara/2026-12-17T14%3A20', { names: FIRST });
  await L.settle();
  const r = L.pending('/api/activity/search');
  assert.deepEqual([r.body.view, r.body.user, r.body.ip, r.body.at, L.$('lgCIp').value], ['complaint', 'sara', undefined, '2026-12-17T14:20', 'sara']);
  await r.reply({ id: 'J', done: true, progress: [1, 1], result: { ...COMPLAINT(''), user: 'sara', ips: ['192.0.2.9', '192.0.2.8'], t0: AT - 9000, t1: AT } });
  const html = L.$('lgCOut').innerHTML;
  for (const piece of ['data-called="sara"', 'data-ipm="192.0.2.8"', 'data-lg-user="sara"', 'data-lg-watch="sara"']) assert.ok(html.includes(piece), piece);
  assert.equal(L.run('location.hash'), '#logs/complaint/user%3Asara/2026-12-17T14%3A20');
  L.$('lgCIp').value = 'omid';
  L.$('lgCForm').listeners.submit[0]({ preventDefault() {} });
  await L.settle();
  assert.equal(L.pending('/api/activity/search').body.user, 'omid');
  /* Off, the same text is an address that is none: the server says so. */
  const M = openLogs();
  await M.open('logs', { names: HOW });
  M.$('lgCIp').value = 'omid';
  M.$('lgCForm').listeners.submit[0]({ preventDefault() {} });
  await M.settle();
  const body = M.requests.filter((x) => x.path === '/api/activity/search').at(-1).body;
  assert.deepEqual([body.ip, body.user], ['omid', undefined]);
});

test('users first: the lists of the Logs count users, too', async () => {
  const L = openLogs();
  await L.open('logs', { names: FIRST });
  const sara = { user: 'sara', n: 7, ips: 2, of: [{ ip: '192.0.2.9', n: 4 }, { ip: '192.0.2.8', n: 3 }] };
  const more = { unsure: { unsure: true, n: 2, ips: 1, of: [{ ip: '192.0.2.5', n: 2 }] }, rest: { rows: 3, n: 5 } };
  await L.pending('/api/activity/now').reply({ ips: [{ ip: '192.0.2.9', n: 4 }], names: [], rows: [{ ...LOG_ROW('192.0.2.9', 'cdn.example.net'), t: AT - 60 }], top_users: [sara, { ip: '192.0.2.7', n: 1 }], ...more });
  const html = L.$('lgOut').innerHTML;
  for (const piece of ['data-ipm-user="sara"', 'data-who-of="now u sara"', 'who-rest', 'data-ipm="192.0.2.5"', `data-who="192.0.2.9 ${AT - 60} ${AT - 1}" data-who-cell="user"`]) assert.ok(html.includes(piece), piece);
  assert.ok(!html.includes('data-lg-ip='), 'and every address has its menu');
  L.$('lgQ').value = 'cdn.example.net';
  L.$('lgForm').listeners.submit[0]({ preventDefault() {} });
  await L.settle();
  const e = { first: AT - 60, last: AT, first_when: 'x', last_when: 'y', hours: 1, ours: 1, upstream: 0, failed: 0 };
  await L.pending('/api/activity/search').reply({ id: 'J', done: true, progress: [1, 1], result: { view: 'domain', domain: 'cdn.example.net', totals: { dns: 1, conn: 0, ours: 1, upstream: 0 }, timeline: [], names: [], names_total: 0,
    ips: [], ips_total: 3, users_total: 9, top_users: [{ ...sara, ...e }], unsure: { ...more.unsure, ...e }, rest: more.rest, t0: AT - 9000, t1: AT, notes: [] } });
  const dom = L.$('lgOut').innerHTML;
  for (const piece of ['data-ipm-user="sara"', 'data-who-of="dom u sara"', 'who-rest', '<span class="meta">9</span>']) assert.ok(dom.includes(piece), piece);
});

test('users first: a copied row says who it was, and who is unclear', async () => {
  const L = openLogs();
  await L.open('logs/user/sara?r=7d', { names: FIRST });
  await L.pending('/api/activity/search').reply({ id: 'J', done: true, progress: [1, 1], result: USER_VIEW({ rows: [{ ...LOG_ROW('192.0.2.9', 'cdn.example.net'), t: AT - 120 }] }) });
  const copied = [];
  L.run('(f) => { copyText = f; }')((text) => { copied.push(text); return Promise.resolve(true); });
  const key = `192.0.2.9 ${AT - 120} ${AT - 61}`;
  L.run('(k, g) => whoStore(WHO, k, g)')(key, { ...ONE('sara'), ok: AT, t0: AT - 120, t1: AT - 61 });
  await L.press({ lgCopy: '0' }, '#lgOut');
  L.run('(k, g) => whoStore(WHO, k, g)')(key, { sure: false, more: false, had: [had('sara', 1, AT - 90), had('omid', AT - 90)], ok: AT, t0: AT - 120, t1: AT - 61 });
  await L.press({ lgCopy: '0' }, '#lgOut');
  assert.deepEqual(copied.map((c) => c.split(/\t| {2,}/)[1]), ['sara', 'sara | omid ?']);
});

/* ---- found by a review before the release ---- */

test('users first: a row that is nobody\'s for certain leads to nobody\'s page, whoever has the address now', async () => {
  const p = namesPage(`who('192.0.2.9', NOW) + whoCell('192.0.2.9', ${AT - 9000}) + whoCell('192.0.2.9', ${AT - 60}, ${AT - 1})`, FIRST);
  const [r] = await p.ask();
  const both = { sure: false, more: false, had: [had('ali', AT - 90000, AT - 30), had('omid', AT - 30, AT - 20)] };
  await r.reply({ names: FIRST, who: [ONE('sara', AT - 20), NOBODY, both] });
  for (const b of p.cell.querySelectorAll('[data-who-cell] [data-ipm]')) {
    p.run('ipMenuOpen').call(null, b);
    assert.ok(p.document.body.querySelector('[data-ipgo="user"]').classList.contains('hidden'), PLAIN(p.document.body.querySelector('#ipMenu').textContent));
  }
});

test('users first: names that are gone are not asked for by the page itself, and do not come back late', async () => {
  const p = namesPage(`whoCell('192.0.2.9', ${AT})`, FIRST);
  const [late] = await p.ask();
  p.$('trClient').value = 'sara';
  const asked = (await p.asked("LAST_ASKED.tr = { hours: '6', ip: 'sara' }; TRAFFIC = null; setNames(null)")).filter((x) => /traffic|names/.test(x.path));
  assert.deepEqual(asked.map((x) => x.path), ['/api/traffic?hours=6']);
  assert.equal(p.$('trClient').value, '');
  await late.reply({ names: FIRST, called: { sara: 'Blue house' }, who: [ONE('sara')] });
  assert.equal(p.run('NAMES'), null);
  assert.equal(PLAIN(p.cell.textContent), '192.0.2.9');
  /* The same for what an older answer says of the switch. */
  p.run(`setNames(${JSON.stringify({ ...FIRST, first: false, now: AT + 5 })})`);
  p.run(`setNames(${JSON.stringify(FIRST)})`);
  assert.equal(p.run('whoFirst()'), false);
});

test('users first: a second name that was taken away goes from the page with the next answer', async () => {
  const p = namesPage(`whoCell('192.0.2.9', ${AT}) + whoTitle('sara')`, FIRST);
  await (await p.ask())[0].reply({ names: FIRST, called: { sara: 'Blue house' }, who: [ONE('sara')] });
  assert.equal(PLAIN(p.cell.textContent).split('Blue house').length, 3);
  const [r] = await p.asked("findUser('sar', 7)");
  await r.reply({ users: ['sara', 'sarina'], shown: { sarina: 'Office' }, more: false });
  assert.ok(!p.cell.textContent.includes('Blue house'), p.cell.textContent);
});

test('users first: following goes on over a time in which the names are still coming in', async () => {
  const p = openPage({ dom: true });
  p.run(`LANG = 'en'; setNames(${JSON.stringify(FIRST)})`);
  const [r] = (await p.asked("dbgAsk('sara')")).filter((x) => x.path === '/api/names/find');
  const [watch] = await p.asked(() => { r.reply({ users: ['sara'], more: false, user: 'sara', spans_more: false, spans: [{ ip: '192.0.2.9', start: AT - 9000, end: null }] }); });
  await watch.reply({});
  const asked = await p.asked(`setNames(${JSON.stringify({ ...HOW, loading: true, ok: AT + 60, now: AT + 60 })})`);
  assert.deepEqual(asked.filter((x) => /names\/find|watch/.test(x.path)), []);
  assert.equal(p.run('WATCHED'), '192.0.2.9');
  /* What goes into the note of a new line in the list is the address, however the user is shown. */
  p.run("renderUnproxied({ unproxied: [{ name: 'new.example.com', count: 1, client_seen: 9e9, qtypes: [] }], proxied: [] })");
  p.$('dbgUnproxied').querySelector('[data-add]').onclick();
  assert.match(p.$('addNote').value, /192\.0\.2\.9$/);
});

test('users first: a user of the recent ones is followed, and "user:" may stand before one of digits', async () => {
  const p = openPage({ dom: true });
  p.run(`LANG = 'en'; setNames(${JSON.stringify(FIRST)})`);
  p.run('(k, g) => whoStore(WHO, k, g)')('192.0.2.9 now now', { ...ONE('sara'), ok: AT, t0: AT, t1: AT });
  const sel = p.$('dbgKnown');
  sel.value = '192.0.2.9';
  const [r] = await p.asked(() => { sel.fire('change'); });
  assert.deepEqual([r.path, JSON.parse(r.body).user], ['/api/names/find', 'sara']);
  const [ten] = await p.asked("dbgAsk('user:10.5')");
  assert.deepEqual([ten.path, JSON.parse(ten.body).user], ['/api/names/find', '10.5']);
});

test('users first: typing in the filter of the live list asks once, when it stops', async () => {
  const p = openPage({ dom: true });
  p.run(`LANG = 'en'; setNames(${JSON.stringify(FIRST)})`);
  const f = p.$('fClient');
  const asked = await p.asked(() => {
    for (const text of ['s', 'sa', 'sar', 'sara']) { f.value = text; f.fire('input'); }
    p.timers.splice(0).filter((x) => x.ms === 250).forEach((x) => x.f());
  });
  assert.deepEqual(asked.filter((x) => x.path === '/api/names/find' && JSON.parse(x.body).days === 14).length, 1);
});

test('users first: the time of a row leads to the complaint of its user, not of the address', async () => {
  const p = openPage({ dom: true });
  p.run(`LANG = 'en'; setNames(${JSON.stringify(FIRST)})`);
  const cell = p.$('cell');
  const row = (who) => `<table><tr><td><a class="to-logs" href="#logs/complaint/192.0.2.9/2026-12-17T14%3A20">14:20</a></td><td><span data-who-cell="user"><button data-ipm="192.0.2.9"${who}>x</button></span></td></tr></table>`;
  const go = (html) => {
    cell.innerHTML = html;
    p.run("location.hash = ''");
    cell.querySelector('a').click();
    return p.run('location.hash');
  };
  assert.equal(go(row(' data-ipm-user="sara"')), '#logs/complaint/user%3Asara/2026-12-17T14%3A20');
  assert.equal(go(row('')), '', 'an address is the link itself');
});

test('users first: a name with a dot is offered though it reads as a domain', async () => {
  const L = openLogs();
  await L.open('logs', { names: FIRST });
  const box = L.$('lgQ');
  L.run('(b) => { document.activeElement = b; }')(box);
  const offered = async (text) => {
    box.value = text;
    let made = 0;
    L.run('(f) => { document.createElement = f; }')(() => { made++; throw new Error('opened'); });
    L.timers.splice(0);
    box.listeners.input.forEach((f) => f({}));
    L.timers.splice(0).filter((x) => x.ms === 250).forEach((x) => x.f().catch(() => {}));
    await L.settle();
    const r = L.pending('/api/names/find');
    if (!r) return null;
    await r.reply({ users: [text], shown: {}, more: false });
    return made;
  };
  assert.equal(await offered('ali.reza'), 1);
  assert.equal(await offered('sara'), 0, 'typed in full, and Enter searches it');
});

test('users first: three plain words with a time are a user of three words', async () => {
  const at = async (text, names = FIRST) => { const b = await boxAsks(text, { names }); return b && [b.view, b.user || '']; };
  assert.deepEqual(await at('Blue corner house 2026-12-17 14:20'), ['complaint', 'Blue corner house']);
  /* The page's own hover texts are still times. */
  assert.deepEqual(await at('2026-12-21 22:36:29 · 2.9 h ago · What the log has around'), ['slice', '']);
  assert.deepEqual(await at('Dashboard was off 2026-12-17 14:20', HOW), ['slice', '']);
});

test('users first: in the Logs a user goes with the names, and a switch elsewhere searches nothing', async () => {
  const L = openLogs();
  await L.open('logs/user/sara?r=7d', { names: FIRST });
  await L.pending('/api/activity/search').reply({ id: 'J', done: true, progress: [1, 1], result: USER_VIEW() });
  assert.ok(L.$('lgOut').innerHTML.includes('sara'));
  L.run('setNames')(null);
  await L.settle();
  assert.ok(!L.$('lgOut').innerHTML.includes('sara') && L.$('lgQ').value === '');
  const C = openLogs();
  await C.open('logs/complaint/user%3Asara/2026-12-17T14%3A20', { names: FIRST });
  await C.settle();
  await C.pending('/api/activity/search').reply({ id: 'J', done: true, progress: [1, 1], result: { ...COMPLAINT(''), user: 'sara', ips: ['192.0.2.9'], t0: AT - 9000, t1: AT } });
  C.run('setNames')(null);
  await C.settle();
  assert.ok(!C.$('lgCOut').innerHTML.includes('sara') && C.$('lgCIp').value === '');
  /* Another panel is open: nothing is searched, and the address stays that of the other. */
  const M = openLogs();
  await M.open('logs/domain/example.com?r=30d', { names: FIRST });
  await M.pending('/api/activity/search').reply({ id: 'J', done: true, progress: [1, 1], result: USER_VIEW({ view: 'user' }) });
  const n = M.requests.length;
  M.run("location.hash = '#systems'");
  M.run('setNames')({ ...FIRST, first: false });
  await M.settle();
  assert.deepEqual([M.requests.slice(n).filter((x) => x.path === '/api/activity/search').length, M.run('location.hash')], [0, '#systems']);
});

/* ================= 1.14.1: what a real server showed ================= */

test('a Persian sentence that begins with a Latin word is laid out right to left', () => {
  const p = openPage(), css = readFileSync(new URL('style.css', STATIC), 'utf8');
  p.run(`LANG = 'fa'; EVENTS = { enabled: true, open: [], notifiers: [], recent: [{ id: 1, severity: 'warning', kind: 'x', started_at: 1,
    resolved_at: 60, fingerprint: 'x', subject: 'x', detail_en: 'unbound has', detail_fa: 'unbound از بررسی قبلی' }] }; renderEvents()`);
  assert.match(p.$('evHistory').innerHTML, /<td class="wrap phrase">unbound از بررسی/);
  assert.match(css, /table\.t td\.phrase, \.kv dd\.phrase \{ unicode-bidi: isolate; \}/);
  /* No cell of our own words is left to its first letter. */
  for (const f of ['app.js', 'logs.js', 'overview.js', 'health.js', 'settings.js', 'systems.js', 'problems.js', 'ping.js']) {
    const bad = [...readFileSync(new URL(f, STATIC), 'utf8').matchAll(/<(?:td|dd)(?: class="([^"]*)")?>\$\{esc\(msg\(/g)].filter((m) => !/\bphrase\b/.test(m[1] || ''));
    assert.deepEqual(bad.map((m) => m[0]), [], f);
  }
});

test('a connection that was opened and never used is no failure in the rows', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const row = (r) => p.run(`feedRowHtml(${JSON.stringify({ ts: AT, source: 'https', client_ip: '192.0.2.9', sni: '', no_sni: true, origin_ip: '', origin_port: null,
    origin_failed: true, from_origin: 0, to_origin: 0, duration: 7931, ...r })})`);
  const unused = row({ unused: true, problem: false }), failed = row({ unused: false, problem: true });
  assert.doesNotMatch(unused, /tag bad|class="problem"/);
  assert.match(unused, />opened, never used</);
  assert.match(failed, /class="problem"/);
  assert.match(failed, /tag bad/);
});

test('an inferred name has its own small sign, and is not carried on to the next rows', async () => {
  const p = namesPage(`who('192.0.2.9', ${AT - 40}) + whoCell('192.0.2.9', ${AT - 40})`, { ...HOW, first: true });
  const [r] = await p.ask();
  await r.reply({ names: { ...HOW, first: true }, called: {}, who: r && p.asksOf(r).map(() => (
    { sure: true, inferred: true, more: false, had: [had('ali', AT - 9000, AT - 50), had('ali', AT - 20)] })) });
  for (const c of p.cell.children) {
    assert.match(c.textContent, /ali.*≈/);
    assert.doesNotMatch(c.textContent, /\?/);
  }
  assert.equal(p.run("WHO_LAST.has('192.0.2.9')"), false);
});

test('a finding with many names shows the first few, and no name can not be probed', () => {
  const src = readFileSync(new URL('logs.js', STATIC), 'utf8');
  assert.match(src, /STANDALONE \|\| n\.name === NO_SNI \? ''/);
  assert.match(src, /<details class="lg-fmore">/);
  assert.match(readFileSync(new URL('style.css', STATIC), 'utf8'), /\.lg-finding > div \{ flex: 1 1 0; min-width: 0;/);
});

/* ================= 1.15.0: the new first page ================= */

const tile = (group, level, more) => ({ group, conns: 40, problems: level === 'ok' ? 0 : 20, users: 7, failed_users: level === 'ok' ? 0 : 6, level, ...more });
const firstPage = (more) => ({
  ts: 1797580800, server: { level: 'ok', services: [] }, proxy: { level: 'ok', conns: 1900, problems: 38, rate: 0.02 },
  findings: [], services: [], threshold: 0.25, window_minutes: 15, failing: [], failing_more: 0, failing_least: 5, hidden: [],
  now: { users: { n: 1204, what: 'addresses', dns: true, of: 3100, change: 200 }, conns: { n: 1900, failed: 38, change: -100 },
    dns: { n: 5400, of: 'answers', cached: 0.81, change: 0 }, net: { n: 12500000, peak: 50000000 } },
  games: { tiles: [], least: 20, groups: 62, by_user: false, since: null }, names: null, ...more,
});
/** The first page as `role` has it, with this answer to its question. */
function firstOf(more, role = 'operator', lang = 'en') {
  const p = openPage({ body: { role } });
  p.run(`LANG = '${lang}'; TAB = 'overview'; OV = ${JSON.stringify(firstPage(more))}; OV_AT = Date.now() / 1000; drawNumbers(); drawGames(); drawFailing(); drawHidden()`);
  return p;
}

test('the four numbers say what is counted and lead to the page that explains them', () => {
  const p = firstOf();
  const html = p.$('nums').innerHTML;
  assert.deepEqual([...html.matchAll(/data-go="(\w+)"/g)].map((m) => m[1]), ['traffic', 'feed', 'health', 'health']);
  for (const part of ['Active IPs now', '1,204', '▲ 20%', 'of 3,100 IPs', '1,900', '▼ 5%', '2% failed', '5,400', '81% from cache', '100 <span', '7d peak: 400']) assert.ok(html.includes(part), part);
  assert.match(html, /title="Client addresses with a connection or a DNS answer in the last 5 minutes\./);
  const users = firstOf({ now: { users: { n: 12, what: 'users', dns: false, of: 40, change: null }, conns: { n: 0, failed: 0, change: null }, dns: null, net: null } });
  const said = users.$('nums').innerHTML;
  assert.match(said, /Active users now/);
  assert.match(said, /Only connections are counted now/);
  assert.doesNotMatch(said, /[▲▼]|NaN|undefined|null/);
  assert.equal([...said.matchAll(/<b><span>—/g)].length, 2, 'what is not known is a dash');
});

test('before the first answer, and without one, the page has its places and no false number', () => {
  const p = openPage();
  p.run("LANG = 'en'; OV = null; drawNumbers(); drawGames(); drawHidden()");
  assert.equal([...p.$('nums').innerHTML.matchAll(/class="num-card"/g)].length, 4);
  assert.equal([...p.$('nums').innerHTML.matchAll(/<b><span>/g)].length, 4);
  assert.doesNotMatch(p.$('nums').innerHTML, /<b><span>0/);
});

test('with no traffic at all the first page says so', () => {
  const p = firstOf({ now: { users: { n: 0, what: 'addresses', dns: true, of: null, change: null }, conns: { n: 0, failed: 0, change: null },
    dns: { n: 0, of: 'answers', cached: null, change: null }, net: null } });
  assert.match(p.$('ovGames').innerHTML, /No connection in the last 15 minutes/);
  assert.doesNotMatch(p.$('nums').innerHTML, />[^<]*failed|NaN/);
  const fa = firstOf({}, 'operator', 'fa');
  assert.match(fa.$('ovGames').innerHTML, /اتصالی نبود/);
});

test('a tile of a game has the colour the server says, and opens with one request', async () => {
  const p = firstOf({ games: { tiles: [tile('shooter', 'bad'), tile('racer', 'warn', { failed_users: 1 }), tile('', 'ok')], least: 20, groups: 2, by_user: false, since: null } });
  const html = p.$('ovGames').innerHTML;
  assert.deepEqual([...html.matchAll(/class="game lv-(\w+)"/g)].map((m) => m[1]), ['bad', 'warn', 'ok']);
  assert.match(html, /without a group/);
  assert.match(html, /40 connections · 7 IPs/);
  const press = { target: { closest: (sel) => (sel === '[data-game]' ? { dataset: { game: 'shooter' } } : null) } };
  const got = await p.asked(() => p.$('ovGames').listeners.click[0](press));
  assert.deepEqual(got.map((r) => r.path), ['/api/games?group=shooter']);
  await got[0].reply({ group: 'shooter', ts: 1797580800, hours: 6, bucket_seconds: 300, names: [{ sni: 'play.shooter.example', conns: 40, problems: 20, clients: 6 }], names_more: 0,
    clients: [{ client_ip: '192.0.2.9', problems: 4 }], clients_more: 3, series: [], down: [] });
  const open = p.$('ovGame').innerHTML;
  assert.match(open, /play\.shooter\.example/);
  assert.match(open, /192\.0\.2\.9/);
  assert.match(open, /and 3 more/);
});

test('the names of groups are text, and never markup', () => {
  const p = firstOf({ games: { tiles: [tile('<img src=x>', 'ok')], least: 20, groups: 1, by_user: false, since: null } });
  assert.doesNotMatch(p.$('ovGames').innerHTML, /<img/);
  assert.doesNotMatch(p.run("inGroup('a', '<b>')"), /<b>/);
  assert.equal(p.run("inGroup('a.example', '')"), 'a.example');
});

test('only an admin can hide a destination; what is hidden is said to everybody', async () => {
  const more = { failing: [{ sni: 'dead.example', conns: 59, problems: 59, clients: 9 }, { sni: '(none)', conns: 9, problems: 9, clients: 2 }],
    hidden: [{ sni: 'gone.example', by: 'ada', at: 1797500000, conns: 30, problems: 0, works: true }] };
  const p = firstOf(more);
  const html = p.$('ovFailing').innerHTML;
  assert.deepEqual([...html.matchAll(/data-hide="([^"]+)"/g)].map((m) => m[1]), ['dead.example'], 'not what has no name');
  assert.match(html, /59 of 59 failed · 9 clients/);
  assert.match(p.$('ovHidden').innerHTML, /1 known destination hidden/);
  p.run('OV_HIDDEN = true; drawHidden()');
  assert.match(p.$('ovHidden').innerHTML, /works again/);
  assert.match(p.$('ovHidden').innerHTML, /data-unhide="gone\.example"/);
  const got = await p.asked("ovHide('dead.example', true)");
  assert.deepEqual([got[0].method, got[0].path, JSON.parse(got[0].body)], ['POST', '/api/destinations/hide', { name: 'dead.example' }]);
  for (const role of ['viewer', 'support']) {
    const other = firstOf(more, role);
    other.run('OV_HIDDEN = true; drawHidden()');
    assert.doesNotMatch(other.$('ovFailing').innerHTML + other.$('ovHidden').innerHTML, /data-(un)?hide/, role);
    assert.match(other.$('ovHidden').innerHTML, /gone\.example/);
  }
});

test('a page left open asks for the first page no more than 1.14.1 did', () => {
  const p = openPage();
  const js = ['overview.js', 'games.js', 'search.js'].map((f) => readFileSync(new URL(f, STATIC), 'utf8'));
  assert.doesNotMatch(js[1] + js[2], /setInterval|poll\(/, 'the games and the search box ask by themselves');
  assert.ok(p.opening.length <= 8);
  assert.ok(!p.opening.some((r) => /games|destinations|names\/find/.test(r.path)));
});

/* ---- the search box ---- */
test('what a text is by its looks', () => {
  const p = openPage();
  const kind = (s) => JSON.parse(p.run(`JSON.stringify(findKind(${JSON.stringify(s)}))`));
  for (const [text, is] of [['192.0.2.7', { ip: '192.0.2.7' }], ['۱۹۲.۰.۲.۷', { ip: '192.0.2.7' }], ['192.0.2.700', {}], ['2001:DB8::1', { ip: '2001:db8::1' }],
    ['Play.Example.com', { domain: 'play.example.com' }], ['https://play.example.com:443/x?y=1', { domain: 'play.example.com' }], ['ada', {}], ['12:30', {}], ['a..b', {}]]) assert.deepEqual(kind(text), is, text);
});

/** A page whose search box is typed into: `type` says what was asked for. */
function finder(role = 'operator', names = true) {
  const p = openPage({ body: { role }, opts: {} });
  const el = p.$('findQ');
  p.run(`LANG = 'en'; NAMES = ${names ? '{ now: 1797580800 }' : 'null'}`);
  const key = (k) => el.listeners.keydown[0]({ key: k, preventDefault() {}, stopPropagation() {} });
  const type = async (text) => {
    el.value = text;
    const before = p.timers.length;
    return p.asked(async () => {
      el.listeners.input[0]();
      for (const t of p.timers.slice(before)) { assert.ok(t.ms >= 200, 'a pause first'); t.f(); }
    });
  };
  return { ...p, type, key, hash: () => p.run('location.hash'), list: () => p.$('findList').innerHTML };
}

test('users are asked for from two characters on, in the body, and Enter opens the page', async () => {
  const f = finder();
  assert.equal((await f.type('a')).length, 0);
  const [r] = await f.type('ada');
  assert.deepEqual([r.method, r.path], ['POST', '/api/names/find']);
  assert.equal(JSON.parse(r.body).user, 'ada');
  await r.reply({ user: '', users: ['adam', 'adamant'], more: false, spans: [] });
  assert.match(f.list(), /adam/);
  /* Two users, and neither is called just that: Enter takes no guess. */
  await f.key('Enter');
  assert.equal(f.hash(), '');
  assert.match(f.list(), /choose one/);
  await f.key('ArrowDown');
  await f.key('Enter');
  assert.equal(f.hash(), '#logs/user/adam?r=7d');
});

test('an address and a domain are opened without asking for a user', async () => {
  const f = finder();
  assert.equal((await f.type('192.0.2.7')).length, 0);
  await f.key('Enter');
  assert.equal(f.hash(), '#logs/ip/192.0.2.7?r=7d');
  const g = finder('support', false);
  assert.equal((await g.type('play.example.com')).length, 0, 'no names: nobody to ask for');
  await g.key('Enter');
  assert.equal(g.hash(), '#logs/domain/play.example.com?r=7d');
});

test('a viewer without names is asked for nobody and stays outside Logs', async () => {
  const f = finder('viewer', false);
  assert.equal((await f.type('ada')).length, 0);
  assert.doesNotMatch(f.$('findQ').placeholder, /user/);
  let told = null;
  f.document.dispatchEvent = (e) => { told = e; };
  await f.type('192.0.2.7');
  await f.key('Enter');
  assert.deepEqual([told.type, { ...told.detail }], ['sd:logs-go', { watch: '192.0.2.7' }]);
  assert.equal(f.hash(), '');
});

/* ---- support ---- */
test('support has the Logs and none of the buttons that change something', () => {
  const run = (role, code) => openPage({ body: { role } }).run(code);
  for (const [role, readonly, logs] of [['operator', false, true], ['support', true, true], ['viewer', true, false]]) {
    assert.equal(run(role, 'READONLY'), readonly, role);
    assert.equal(run(role, 'SEES_LOGS'), logs, role);
  }
});

/* ---- only this user, or everybody? ---- */
const compareOf = (mine, others, verdict) => ({ mine: { conns: mine[0], failed: mine[1] }, others: others && { conns: others[0], failed: others[1], clients: 9 }, verdict });

test('a complaint says at once whether it is only this user', async () => {
  const said = async (compare, more) => {
    const L = openLogs();
    L.run("LANG = 'en'");
    await L.open('logs/complaint/192.0.2.10', { local_now: '2026-12-18T09:00' });
    await L.pending('/api/activity/header').reply(L.header({ local_now: '2026-12-18T15:31' }));
    await L.pending('/api/activity/search').reply({ id: 'J', done: true, progress: [1, 1], result: { ...COMPLAINT('192.0.2.10'), compare, ...more } });
    const all = Object.values(['lgOut', 'lgComplaintOut', 'lgCOut'].map((id) => L.$(id).innerHTML)).join(' ');
    return all.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');
  };
  assert.match(await said(compareOf([40, 24], [1900, 38], 'only')), /Only this [^:]*This address: 60% of 40 failed\. Everybody else: 2% of 1,900\./);
  assert.match(await said(compareOf([40, 24], [1900, 800], 'all')), /Everybody/);
  assert.match(await said(compareOf([4, 4], [1900, 38], 'few')), /Too few connections to say/);
  assert.doesNotMatch(await said(compareOf([0, 0], null, 'few')), /NaN|undefined/);
  /* And the games of this one user, with their colour. */
  const games = await said(compareOf([40, 24], [1900, 38], 'only'), { games: [{ group: 'shooter', conns: 40, problems: 24, level: 'bad' }] });
  assert.match(games, /shooter/);
  /* Both before what the log says in detail. */
  assert.ok(games.indexOf('60% of 40') < games.indexOf('shooter') && games.indexOf('shooter') < games.indexOf('What the log says'), games);
});

/* ================= 1.16.0: queries, unusual use, groups, tests of the games, missing names ================= */
const T0 = 1797580800;                              // 2026-12-18 11:30 at the server
const inWords = (html) => html.replace(/<[^>]+>/g, ' ').replace(/[\u2066-\u2069]/g, '').replace(/\s+/g, ' ');
const asker = (who, n, more) => ({ ...who, n, day: n, day_at: T0 - 3600, hour: 90, hour_at: T0 - 3600, minute: 12, minute_at: T0 - 3000, failed: 0, nx: 0, ...more });
const useOf = (rows, more) => ({
  hours: 24, t0: T0 - 86400, ts: T0, enabled: true, since: T0 - 9 * 86400, rows, found: rows.length, unsure: 0, by_user: false, big: 20, notes: [],
  spread: { of: rows.length, minute: { median: 4, p95: 61, p99: 70, most: 700 }, hour: { median: 90, p95: 95, p99: 99, most: 900 }, day: { median: 1, p95: 2, p99: 3, most: 4 } }, ...more,
});
const hit = (sel, dataset, more) => ({ preventDefault() {}, target: { closest: (s) => (s.includes(sel) ? { dataset, ...more } : null) } });

test('queries: a row for each with its busiest minute, the spread, and an order that the server makes', async () => {
  const p = openPage({ body: { role: 'operator' } });
  p.run("TAB = 'usage'; LANG = 'en'");
  const [r] = await p.asked('loadUsage()');
  assert.deepEqual([r.path, JSON.parse(r.body)], ['/api/usage/table', { hours: 24, sort: 'n', down: true, q: '' }]);
  await r.reply(useOf([asker({ client_ip: '192.0.2.7' }, 1200, { minute: 700, minute_at: T0, failed: 12, nx: 600 }), asker({ client_ip: '192.0.2.8' }, 40)], { found: 900, unsure: 33 }));
  const body = inWords(p.$('uqBody').innerHTML);
  assert.match(body, /192\.0\.2\.7 .*1,200 90 700 12 1% 600 50%/);
  assert.match(body, /192\.0\.2\.8 .*40 90 12 0 0/);
  assert.match(body, /33/);
  assert.match(p.$('uqCount').textContent, /900 addresses · the first 2 are shown/);
  const spread = inWords(p.$('uqSpread').innerHTML);
  assert.match(spread, /the busiest minute 4 61 70 700/);
  assert.doesNotMatch(spread, /busiest day/, 'one day has no busiest day');
  const [again] = await p.asked(() => { p.$('uqHead').listeners.click[0](hit('uq-sort', { uqSort: 'minute' })); });
  assert.deepEqual(JSON.parse(again.body), { hours: 24, sort: 'minute', down: true, q: '' });
  const [back] = await p.asked(() => { p.$('uqHead').listeners.click[0](hit('uq-sort', { uqSort: 'minute' })); });
  assert.equal(JSON.parse(back.body).down, false);
});

test('"what if" counts, says of how many, and never that anything is limited', async () => {
  const p = openPage({ body: { role: 'support' } });
  p.run("TAB = 'usage'; LANG = 'en'");
  p.$('uqPer').value = 'minute';
  p.$('uqLimit').value = '300';
  const [r] = await p.asked(() => { p.$('uqIf').listeners.submit[0]({ preventDefault() {} }); });
  assert.deepEqual([r.path, JSON.parse(r.body)], ['/api/usage/what-if', { per: 'minute', limit: 300 }]);
  await r.reply({ per: 'minute', limit: 300, of: 812, over: 3, times: 41, queries: 9000, t0: T0 - 7 * 86400, ts: T0, since: T0 - 30 * 86400, who: [{ client_ip: '192.0.2.7', times: 38, most: 700, most_at: T0 - 60, above: 8000 }] });
  assert.match(inWords(p.$('uqWhat').innerHTML), /3 of 812 would have been over 300 queries a minute, in 41 minutes together\. .*192\.0\.2\.7 .*38 700 .*and 2 more/);
  for (const [hint] of [TEXTS['uq.whatIfHint']]) assert.match(hint, /only counts.*limits nothing/);
  const [no] = await p.asked(() => { p.$('uqIf').listeners.submit[0]({ preventDefault() {} }); });
  await no.reply({ detail: 'a minute is kept from 20 queries on' }, 400);
  assert.match(p.$('uqWhat').innerHTML, /a minute is kept from 20 queries on/);
  assert.doesNotMatch(p.$('uqWhat').innerHTML, /812/, 'the old answer does not stand under the new question');
});

test("one user's queries over time stand beside the rest", () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const hours = [1, 2, 0].map((n, i) => ({ at: T0 - 3600 - i * 3600, n: 100 * n, failed: 0, nx: 0, minute: 0, of: 500, median: 40, p95: 150 }));
  const html = p.run(`askedHtml(${JSON.stringify({ t0: T0 - 21600, t1: T0, hours, n: 300, failed: 3, nx: 0, minute: 44, minute_at: T0 - 7000, hour: 200, hour_at: T0 - 9000, ips: 1, enabled: true, since: 1 })}, 600)`);
  assert.equal([...html.matchAll(/class="s1"/g)].length, 2, 'an hour without a query has no bar');
  assert.equal([...html.matchAll(/class="asked-m2"/g)].length, 3, 'but the others are shown in it');
  assert.match(html, /100 queries\. Of 500 others: half up to 40, 95% up to 150/);
  assert.match(inWords(html), /1% failed/);
  assert.match(inWords(html), /Not counted: DNS over TCP/);
  assert.doesNotMatch(html, /NaN|undefined/);
  assert.match(p.run(`askedHtml(${JSON.stringify({ t0: 0, t1: 1, hours: [], n: 0, enabled: false, since: null })}, 600)`), /switched off/);
});

const LIMITS = { minutes: 5, end_share: 50, flood: 600, flood_times: 10, nx_share: 50, nx_names: 50, long_names: 30, long_length: 40, txt: 100, any: 20, large_bytes: 1000, large_times: 60 };
const odd = (ip, kind, most, more) => ({ client_ip: ip, kind, since: T0 - 1500, last: T0, most, now: most, ...more });
const unusual = (more) => ({
  ts: T0, enabled: true, recording: true, at: T0 - 20, fresh: true, on: [odd('192.0.2.7', 'flood', { rate: 758, limit: 600, others: 11 }), odd('192.0.2.9', 'nx', { rate: 90, limit: 50, share: 97, asked: 92, domain: '<b>.example' })],
  ended: [], known: [{ client_ip: '192.0.2.30', by: 'ada', at: T0 - 86400, now: ['large'] }], limits: LIMITS, ...more,
});

test('unusual use: the evidence in numbers, and only an admin can leave an address alone', async () => {
  for (const role of ['operator', 'support', 'viewer']) {
    const p = openPage({ body: { role } });
    p.run("TAB = 'unusual'; LANG = 'en'");
    const asked = await p.asked('loadUnusual()');
    assert.deepEqual(asked.map((r) => r.path), ['/api/unusual'], 'without names nobody is unknown');
    await asked[0].reply(unusual());
    const html = p.$('uuNow').innerHTML;
    assert.match(inWords(html), /A flood 192\.0\.2\.7 .*758 queries a minute \(limit 600\); 95 of 100 addresses ask 11 or fewer/);
    assert.match(inWords(html), /90 different names a minute that do not exist \(limit 50\), 97% of its queries, under &lt;b&gt;\.example/);
    assert.equal(/data-uu-know/.test(html), role === 'operator', role);
    assert.equal(/data-uu-forget/.test(p.$('uuKnown').innerHTML), role === 'operator', role);
    assert.match(inWords(p.$('uuKnown').innerHTML), /192\.0\.2\.30 .*by ada, .*now: Queries for large answers/);
    assert.match(inWords(p.$('uuLimits').innerHTML), /600 queries a minute or more, and 10 times what 95 of 100 addresses stay under, for 5 minutes/);
  }
  const p = openPage({ body: { role: 'operator' } });
  p.run("TAB = 'unusual'; LANG = 'en'; UU = " + JSON.stringify(unusual({ on: [], fresh: false, at: null })) + '; drawUnusual()');
  assert.doesNotMatch(p.$('uuNow').innerHTML, /Nothing unusual/, 'a recorder that has not looked does not say that all is well');
  const [r] = await p.asked(() => { p.$('tab-unusual').listeners.click[0](hit('uu-know', { uuKnow: '192.0.2.7' })); });
  assert.deepEqual([r.path, JSON.parse(r.body)], ['/api/unusual/known', { client_ip: '192.0.2.7' }]);
});

test('"Needs attention" has one line for unusual use, and it leads to the list', () => {
  const p = openPage({ body: { role: 'operator' } });
  const f = { id: 'usage:unusual', severity: 'warning', subject: '', short: { en: '3 addresses', fa: '۳ آدرس' }, detail: { en: '3 addresses have unusual use.', fa: 'x' } };
  p.run(`LANG = 'en'; OV = ${JSON.stringify({ proxy: { findings: [] }, server: { findings: [f] }, findings: [] })}; ovLost = () => false; drawProblems()`);
  const html = p.$('ovProblems').innerHTML;
  assert.match(inWords(html), /Unusual use: 3 addresses/);
  assert.equal([...html.matchAll(/data-ov-unusual/g)].length, 1);
});

test('what is no problem of this server is not named under its state', () => {
  const p = openPage({ body: { role: 'operator' } });
  const f = (id, subject = '') => ({ id, severity: 'warning', subject });
  const sub = (...ids) => p.run(`LANG = 'en'; OV = ${JSON.stringify({ proxy: { level: 'ok', findings: [], rate: 0, conns: 0, problems: 0 }, server: { level: 'warn', findings: ids.map((i) => f(i)) }, findings: [] })}; ovAnswers()[0].sub`);
  assert.equal(sub('usage:unusual', 'health:games', 'health:ping', 'health:timers'), sub('health:timers'));
  assert.notEqual(sub('health:timers'), '');
});

const groupUse = (groups, more) => ({
  hours: 24, bucket_seconds: 1800, ts: T0, down: [], users: true, kinds: { shooter: 'game', shop: 'download' },
  groups: groups.map(([group, n, play = 0, download = 0]) => ({ group, from_origin: n, to_origin: 0, conns: 5, play, download })),
  limits: { download_mb: 1, play_mb: 0.25 }, downloads: [], downloads_more: 0,
  total: { from_origin: groups.reduce((a, g) => a + g[1], 0), to_origin: 0, conns: 5 * groups.length },
  series: Object.fromEntries(groups.slice(0, 5).map(([g, n]) => [g, [[T0 - 7200, n]]])),
  rest: groups.length > 5 ? [[T0 - 7200, groups.slice(5).reduce((a, g) => a + g[1], 0)]] : [], ...more,
});

test('by group: the shares of games and downloads, users after it, and a colour stays with its group', async () => {
  const p = openPage({ body: { role: 'operator' } });
  p.run("TAB = 'groups'; LANG = 'en'");
  const [r] = await p.asked('loadGroups()');
  assert.equal(r.path, '/api/groups/use?hours=24');
  const [users] = await p.asked(() => r.reply(groupUse([['shooter', 600, 150, 420], ['shop', 300], ['a', 40], ['', 30], ['b', 20], ['c', 10]])));
  assert.match(inWords(p.$('guKinds').innerHTML), /≈ 15% playing 150 B ≈ 42% game downloads 420 B ≈ 3% games, unclear which 30 B 30% downloads and updates .*7% not said yet .*3% without a group/);
  assert.equal(users.path, '/api/groups/users?hours=24');
  await users.reply({ groups: { shooter: 71 }, all: 90, unsure: 0, hours: 24, by_user: true });
  assert.match(inWords(p.$('guBody').innerHTML), /shooter 60% 25% play · 70% download 600 B 0 B 5 71/);
  assert.match(p.$('guChart').innerHTML, /the others/);
  assert.match(p.$('guChart').innerHTML, /<path class="gu-c0"/, 'and they are drawn');
  const colours = () => JSON.parse(p.run('JSON.stringify([...GU_COLOUR])'));
  assert.deepEqual(colours(), [['shooter', 1], ['shop', 2], ['a', 3], ['', 4], ['b', 5]]);
  p.$('guHours').value = '6';
  const [six] = await p.asked(() => { p.$('guHours').listeners.change[0](); });
  await six.reply(groupUse([['shop', 700], ['c', 600], ['shooter', 5], ['a', 4], ['', 3], ['b', 2]], { hours: 6, users: false }));
  const now = Object.fromEntries(colours());
  assert.deepEqual([now.shooter, now.shop, now.a, now[''], now.c], [1, 2, 3, 4, 5], 'the new one takes the free colour');
  const select = { dataset: { guKind: 'c' }, value: 'other' };
  const [kind] = await p.asked(() => { p.$('guBody').listeners.change[0]({ target: select }); });
  assert.deepEqual([kind.path, JSON.parse(kind.body)], ['/api/groups/kind', { group: 'c', kind: 'other' }]);
  await kind.reply({ detail: 'no such group' }, 400);
  assert.equal(select.value, '', 'what was refused does not stay chosen');
  assert.match(p.$('guNote').innerHTML, /no such group/);
  const viewer = openPage({ body: { role: 'viewer' } });
  viewer.run(`LANG = 'en'; GU.got = ${JSON.stringify(groupUse([['shooter', 600]]))}; guColours(); drawGroups()`);
  assert.doesNotMatch(viewer.$('guBody').innerHTML, /<select/);
});

const gameTest = (id, group, state, more) => ({ id, label: `Test ${id}`, sni: `${id}.example`, port: 443, kind: 'tls', group, listed: true, state, since: state === 'down' ? T0 - 5100 : null,
  ts: T0, failed: state === 'down' ? 'far' : '', place: state === 'down' ? 'destination' : '', why: null, ms: state === 'ok' ? 180.4 : null, steps: null, ...more });

test('the first page has the games first, what is something else after them, and the tests on the tiles', () => {
  const tests = [gameTest('t1', 'racer', 'ok'), gameTest('t2', 'silent', 'down'), gameTest('t3', 'racer', 'ok', { ms: 20 })];
  const p = firstOf({ games: { tiles: [tile('shop', 'warn', { kind: 'download' }), tile('racer', 'ok', { kind: 'game' }), tile('os', 'bad', { kind: 'other' }), tile('puzzle', 'ok', { kind: '' })],
    tests, least: 20, groups: 5, by_user: true, since: null } });
  p.later(T0 * 1000 - p.run('Date.now()'));
  p.run('drawGames()');
  const html = p.$('ovGames').innerHTML;
  assert.deepEqual([...html.matchAll(/data-game="(\w+)"/g)].map((m) => m[1]), ['os', 'silent', 'racer', 'puzzle', 'shop'],
    'in trouble first, whatever it is; a tested group without a connection is there');
  assert.match(inWords(html), /test OK, 180 ms/, 'the slowest of its tests');
  assert.match(inWords(html), /silent – no traffic test fails since 10:05/);
  assert.match(inWords(html), /shop 50% 40 connections · 7 users downloads/);
});

test('an opened group shows how long each step of its tests took, and which run failed', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  const data = { group: 'racer', ts: T0, hours: 6, bucket_seconds: 300, down: [], series: [],
    tests: [gameTest('t1', 'racer', 'down', { series: [{ ts: T0 - 900, failed: 0, dns: 2, proxy: 1, far: 90 }, { ts: T0 - 600, failed: 3, dns: 2, proxy: 1, far: null }] })] };
  assert.match(inWords(p.run(`gtOpened(${JSON.stringify(data.tests)})`)), /Test t1 t1\.example:443 fails since .* It fails at the destination/);
  p.run(`gtChart($('one'), ${JSON.stringify(data.tests[0])}, ${JSON.stringify(data)}, 640)`);
  const html = p.$('one').innerHTML;
  assert.equal([...html.matchAll(/<path class="gu-c3"/g)].length, 1);
  assert.equal([...html.matchAll(/<path class="sbad"/g)].length, 1);
  assert.match(inWords(html), /DNS proxy destination failed/);
});

test('Settings: a test is tried before it is added, and removed only after a question', async () => {
  const p = openPage({ body: { role: 'operator' } });
  p.run("LANG = 'en'; TAB = 'settings'; CHOICE = ['racer']");
  const [list] = await p.asked('loadTests()');
  await list.reply({ ts: T0, minutes: 5, most: 12, tests: [gameTest('t1', 'racer', 'ok')] });
  assert.match(inWords(p.$('gtEvery').textContent), /Every 5 minutes, .* 1 of 12 are set/);
  Object.entries({ gtLabel: 'Login', gtName: 'login.racer.example', gtPort: '443', gtKind: 'tls' }).forEach(([id, v]) => { p.$(id).value = v; });
  const [once] = await p.asked(() => { p.$('gtTry').listeners.click[0](); });
  assert.deepEqual([once.path, JSON.parse(once.body)], ['/api/tests/try', { label: 'Login', name: 'login.racer.example', port: 443, kind: 'tls' }]);
  await once.reply({ ok: false, failed: 'proxy', place: 'proxy', why: { en: 'refused', fa: 'رد شد' }, group: 'racer', steps: { dns: 3, proxy: null, far: null } });
  assert.match(inWords(p.$('gtOut').innerHTML), /It fails at the proxy of this server \(refused\) DNS: 3 ms/);
  const click = (d) => p.asked(() => { p.$('gtList').listeners.click[0]({ target: { closest: () => ({ dataset: d }) } }); });
  assert.deepEqual(await click({ gtGone: 't1' }), [], 'it only asks');
  assert.match(p.$('gtList').innerHTML, /data-gt-yes="t1"/);
  const [gone] = await click({ gtYes: 't1' });
  assert.deepEqual([gone.path, JSON.parse(gone.body)], ['/api/tests/remove', { id: 't1' }]);
});

const missing = (more) => ({
  ts: T0, recording: true, at: T0 - 9000, days: 7, by_user: true, found: 2, not_this: [{ name: 'ads.racer.example', by: 'ada', at: T0 }],
  names: [{ name: 'api.racer.example', users: 25, asked: 400, days: 7, groups: ['racer'], under: 'racer.example', beside: 2, why: { en: 'both names under racer.example', fa: 'x' }, address: false }],
  broader: [{ name: 'racer.example', group: 'racer', covers: ['api.racer.example', 'cdn.racer.example'], root: true }], ...more,
});

test('a name that may be missing goes into the ordinary form with its preview, and nothing else adds it', async () => {
  const p = openPage({ body: { role: 'operator' } });
  p.run("LANG = 'en'; TAB = 'missing'; CHOICE = ['racer']; showTab = (x) => { TAB = x; }");
  const [r] = await p.asked('loadMissing()');
  await r.reply(missing());
  const text = inWords(p.$('mmBody').innerHTML);
  assert.match(text, /For a whole site: be careful Such an entry covers the whole site .* racer\.example for 2 of these names racer api\.racer\.example cdn\.racer\.example/);
  assert.match(text, /api\.racer\.example 25 400 7 of 7 racer both names under racer\.example gets no address/);
  const click = (d, more) => p.asked(() => { p.$('tab-missing').listeners.click[0]({ target: { closest: () => ({ dataset: d, ...more }) } }); });
  const asked = await click({ mmAdd: 'api.racer.example', mmGroup: 'racer' });
  assert.deepEqual([p.$('addDomain').value, p.$('addGroup').value, p.run('TAB')], ['api.racer.example', 'racer', 'allow']);
  assert.deepEqual(asked.map((x) => x.path), ['/api/domains/preview'], 'a preview, and no more');
  assert.equal(JSON.parse(asked[0].body).group, 'racer');
  const [no] = await click({ mmNo: 'api.racer.example' });
  assert.deepEqual([no.path, JSON.parse(no.body)], ['/api/missing/not-this', { name: 'api.racer.example' }]);
  assert.match(p.$('mmNot').innerHTML, /data-mm-back="ads\.racer\.example"/);
  for (const role of ['viewer', 'support']) {
    const v = openPage({ body: { role } });
    v.run(`LANG = 'en'; MM = ${JSON.stringify(missing())}; drawMissing()`);
    assert.doesNotMatch(v.$('mmBody').innerHTML + v.$('mmNot').innerHTML, /<button/, role);
  }
});

/* ================= 1.17.0: groups that say more ================= */
const SAID_OF = (groups, more) => ({ v: 'v1', all: Object.keys(groups), platforms: ['playstation', 'xbox', 'pc', 'mobile', 'nintendo'], most: 12, kinds: [],
  offered: [{ id: 'ai', en: 'AI tools', fa: 'ابزار هوش مصنوعی', colour: 2 }],
  groups: Object.fromEntries(Object.entries(groups).map(([g, it]) => [g, { kind: '', pin: false, platforms: [], en: '', fa: '', ...it }])), ...more });
const say = (p, groups, more) => p.run(`takeSaid(${JSON.stringify(SAID_OF(groups, more))})`);
const tilesOf = (p) => [...p.$('ovGames').innerHTML.matchAll(/data-game="([^"]*)"/g)].map((m) => m[1]);

test('an important group is first on the Overview and there without traffic, too; "show more" hides neither it nor what is in trouble', () => {
  const p = firstOf({ games: { tiles: [tile('os', 'bad', { kind: 'other' }), ...'abcdefghijklmnop'.split('').map((g) => tile(g, 'ok', { kind: 'game' }))],
    least: 20, clients: 2, groups: 30, by_user: true, since: null } });
  say(p, { silent: { pin: true, kind: 'game', en: 'Silent Hills', fa: 'تپه‌ها' }, n: { pin: true } });
  const html = p.$('ovGames').innerHTML;
  assert.deepEqual(tilesOf(p).slice(0, 4), ['n', 'silent', 'os', 'a'], 'pinned, then what is in trouble, then the games');
  assert.match(inWords(html), /Silent Hills silent .*no traffic/);
  assert.equal([...html.matchAll(/href="#i-pin"/g)].length, 2);
  /* All of them are pinned: none is behind "show more". */
  say(p, Object.fromEntries('abcdefghijklmnop'.split('').concat('silent').map((g) => [g, { pin: true }])));
  assert.equal(tilesOf(p).filter((g) => g !== 'os').length, 17);
});

test('the tiles by platform: what is in trouble elsewhere is said', () => {
  const p = firstOf({ games: { tiles: [tile('os', 'bad'), tile('racer', 'ok'), tile('puzzle', 'ok')], least: 20, clients: 2, groups: 3, by_user: true, since: null } });
  const box = p.$('gmPlat'), hidden = [];
  box.classList.toggle = (c, on) => hidden.push(on);
  p.run('drawGames()');
  say(p, { racer: { platforms: ['pc', 'xbox'] }, puzzle: { platforms: ['mobile'] }, os: {} });
  assert.deepEqual([hidden[0], hidden.at(-1)], [true, false], 'only there if a group has a platform');
  assert.deepEqual([...p.$('gmPlat').innerHTML.matchAll(/value="(\w*)"/g)].map((m) => m[1]), ['', 'xbox', 'pc', 'mobile']);
  p.$('gmPlat').value = 'pc';
  p.$('gmPlat').listeners.change[0]();
  assert.deepEqual(tilesOf(p), ['racer']);
  assert.match(inWords(p.$('ovGames').innerHTML), /One group in trouble is not of this platform.*PC/);
});

test('one user who fails turns no tile amber, and the tile says that it is only one', () => {
  const p = firstOf({ games: { tiles: [tile('racer', 'one', { failed_users: 1 })], least: 20, clients: 2, groups: 1, by_user: true, since: null } });
  const html = p.$('ovGames').innerHTML;
  assert.match(html, /lv-one/);
  assert.doesNotMatch(html, /lv-warn|i-warn/);
  assert.match(inWords(html), /only one user has failures/);
});

test('destinations where only one client failed are counted in one line, and an empty list says why', () => {
  const row = { sni: 'a.example', conns: 90, problems: 20, clients: 4 };
  const p = firstOf({ failing: [row], failing_alone: 6, failing_clients: 2 });
  assert.equal(p.$('ovAlone').textContent, 'Left out: 6 where only one client failed.');
  assert.match(inWords(p.$('ovFailing').innerHTML), /20 of 90 failed · 4 clients/);
  const none = firstOf({ failing: [], failing_alone: 1, failing_clients: 2 });
  assert.match(inWords(none.$('ovFailing').innerHTML), /No destination failed for 2 clients or more/);
  assert.equal(firstOf({ failing: [row], failing_alone: 0, failing_clients: 2 }).$('ovAlone').textContent, '');
  const early = firstOf({ failing: [{ ...row, clients: 1 }], failing_alone: 0, failing_clients: 2 });
  assert.match(inWords(early.$('ovFailing').innerHTML), /20 of 90 failed · of whom is not known/, 'from before the start: not "1 client"');
});

test('"(null)" is no name of a site', () => {
  const p = firstOf({ failing: [{ sni: '(null)', conns: 90, problems: 90, clients: 4 }], failing_alone: 0, failing_clients: 2 });
  const html = p.$('ovFailing').innerHTML;
  assert.match(inWords(html), /client sent no name/);
  assert.doesNotMatch(html, /data-hide=/);
  assert.equal(p.run("[ '', '(none)', '(null)', 'null.example' ].map(isNoName).join()"), 'true,true,true,false');
});

test('a group has its name for people in both languages, beside the one of the list', () => {
  const p = openPage();
  say(p, { racer: { en: 'Racer <X>', fa: 'مسابقه' }, puzzle: { en: 'Puzzle' }, plain: {} });
  p.run("LANG = 'fa'");
  assert.match(p.run("groupName('racer')"), /مسابقه<\/bdi> <small class="grp-id"><bdi>racer/);
  assert.match(p.run("groupName('puzzle')"), /Puzzle/, 'the other language rather than none');
  p.run("LANG = 'en'");
  assert.match(p.run("groupName('racer')"), /Racer &lt;X&gt;/);
  assert.equal(p.run("groupName('plain')"), '<bdi>plain</bdi>');
  assert.match(p.run("groupName('constructor')"), /^<bdi>constructor<\/bdi>$/);
});

test('what the admins say is read again when the overview tells of another version', async () => {
  const p = firstOf({ server: { level: 'ok', services: [], findings: [] }, proxy: { level: 'ok', conns: 1, problems: 0, rate: 0, findings: [] } });
  say(p, { racer: {} });
  p.run("OV.games.said = 'v1'");
  assert.equal((await p.asked("document.dispatchEvent(new CustomEvent('sd:overview'))")).filter((r) => r.path === '/api/groups/said').length, 0);
  p.run("OV.games.said = 'v2'");
  const [r] = (await p.asked("document.dispatchEvent(new CustomEvent('sd:overview'))")).filter((x) => x.path === '/api/groups/said');
  await r.reply(SAID_OF({ racer: { en: 'Racer X' } }, { v: 'v2' }));
  assert.equal(p.run("groupCalled('racer') || saidOf('racer').en"), 'Racer X');
});

test('by group: an own kind has its own share, and only games are told apart', () => {
  const p = openPage({ body: { role: 'operator' } });
  p.run("TAB = 'groups'; LANG = 'en'");
  say(p, { shooter: { kind: 'game' }, films: { kind: 'own-1' } }, { kinds: [{ id: 'own-1', en: 'Streaming', fa: 'پخش', colour: 4 }] });
  p.run(`GU.got = ${JSON.stringify(groupUse([['films', 600, 0, 600], ['shooter', 400, 200, 200]], { kinds: { shooter: 'game', films: 'own-1' } }))}; guColours(); drawGroups()`);
  assert.match(inWords(p.$('guKinds').innerHTML), /≈ 20% playing 200 B ≈ 20% game downloads 200 B 60% Streaming 600 B/);
  assert.match(inWords(p.$('guBody').innerHTML), /films 60% – /);
  assert.match(inWords(p.$('guBody').innerHTML), /shooter 40% 50% play · 50% download/);
  /* The kind is gone: "not said yet", and not a word of its id. */
  say(p, { shooter: { kind: 'game' }, films: {} });
  assert.match(inWords(p.$('guKinds').innerHTML), /60% not said yet/);
  assert.doesNotMatch(p.$('guBody').innerHTML, /own-1/);
});

const oneGroup = (hours, more) => ({ group: 'shooter', hours, users: [], user_hours: hours, users_more: 0, by_user: false, unsure: null, names_more: 0,
  names: [{ sni: 'dl.shooter.example', conns: 9, problems: 0, from_origin: 900, to_origin: 0, part: 'download', by_name: false, said: null },
    { sni: 'cdn.shooter.example', conns: 9, problems: 0, from_origin: 90, to_origin: 0, part: 'download', by_name: true, said: null },
    { sni: 'eu.shooter.example', conns: 9, problems: 0, from_origin: 9, to_origin: 0, part: 'play', by_name: false, said: { part: 'play', by: 'ada', at: T0 } }], ...more });

test('an opened group: an admin overrules a name, others see how it was sorted, and old numbers do not stand under a new window', async () => {
  const p = openPage({ body: { role: 'operator' } });
  p.run(`TAB = 'groups'; LANG = 'en'; GU.got = ${JSON.stringify(groupUse([['shooter', 600]]))}; guColours()`);
  const [first] = await p.asked("openGroup('shooter')");
  await first.reply(oneGroup(24));
  const html = p.$('guOne').innerHTML;
  assert.match(inWords(html), /cdn\.shooter\.example estimated: download .*from the name/);
  assert.match(inWords(html), /eu\.shooter\.example .*by ada/);
  const box = { dataset: { guPart: 'dl.shooter.example' }, value: 'play' };
  const [put] = await p.asked(() => { p.$('guOne').listeners.change[0]({ target: box }); });
  assert.deepEqual([put.path, JSON.parse(put.body)], ['/api/groups/part', { name: 'dl.shooter.example', part: 'play' }]);
  /* Another window while the group is read: that answer is of the one before. */
  const late = (await p.asked("openGroup('shooter')")).find((r) => r.path.startsWith('/api/groups/open'));
  p.$('guHours').value = '6';
  await p.asked(() => { p.$('guHours').listeners.change[0](); });
  await late.reply(oneGroup(24));
  assert.equal(p.run('GU.one'), null, 'not kept for the new window');
  p.timers.forEach((x) => x.ms === 300 && x.f());
  assert.doesNotMatch(p.$('guOne').innerHTML, /dl\.shooter\.example/);
  const viewer = openPage({ body: { role: 'viewer' } });
  viewer.run(`TAB = 'groups'; LANG = 'en'; GU.got = ${JSON.stringify(groupUse([['shooter', 600]]))}; guColours(); GU.open = 'shooter'; GU.one = ${JSON.stringify(oneGroup(24))}; drawGroups()`);
  assert.doesNotMatch(viewer.$('guOne').innerHTML, /<select/);
  assert.match(inWords(viewer.$('guOne').innerHTML), /dl\.shooter\.example download/);
});

test('the biggest downloads: names, their groups, data and users, and nothing that acts on them', () => {
  const p = openPage({ body: { role: 'operator' } });
  p.run("TAB = 'groups'; LANG = 'en'");
  const down = (sni, group) => ({ sni, group, conns: 5, problems: 0, from_origin: 300, to_origin: 0 });
  p.run(`GU.got = ${JSON.stringify(groupUse([['shooter', 600]], { downloads: [down('dl.shooter.example', 'shooter'), down('big.example', '')], downloads_more: 4 }))}; GU.users = { hours: 24, by_user: true, groups: {}, names: { 'dl.shooter.example': 12 }, unsure: 0, all: 20 }; guColours(); drawGroups()`);
  const html = p.$('guDowns').innerHTML;
  assert.match(inWords(html), /dl\.shooter\.example shooter 300 B 50% 5 12 big\.example without a group 300 B 50% 5 0 .*4 more/);
  assert.deepEqual([...html.matchAll(/<button[^>]*data-([\w-]+)/g)].map((m) => m[1]), ['gu-open']);
});

const setPage = async (role, groups, more) => {
  const p = openPage({ body: { role } });
  p.run("LANG = 'en'; TAB = 'groupset'");
  const [said, names] = await p.asked('loadGroupSet()');
  assert.deepEqual([said.path, names.path], ['/api/groups/said', '/api/groups/names']);
  await names.reply({ names: [{ sni: 'dl.shooter.example', group: 'shooter', part: 'download', by: role === 'operator' ? 'ada' : '', at: T0 }], most: 500 });
  await said.reply(SAID_OF(groups, more));
  return { ...p, press: (d) => p.asked(() => { p.$('tab-groupset').listeners.click[0]({ target: { closest: () => ({ dataset: d }) } }); }),
    choose: (target) => p.asked(() => { p.$('tab-groupset').listeners.change[0]({ target }); }) };
};
const sent = (r) => [r.path, JSON.parse(r.body)];

test('Settings, Groups: one row for each group, and each change is one request of its own', async () => {
  const p = await setPage('operator', { shooter: { kind: 'game', platforms: ['pc'], en: 'Shooter Two' }, films: {} });
  assert.match(inWords(p.$('gsBody').innerHTML), /shooter .*Shooter Two/);
  const answer = async ([r]) => {
    const [said, names] = await p.asked(() => r.reply({ ok: true }));
    /* Until the list is there again a second press sends nothing. */
    assert.deepEqual(await p.press({ gsPin: 'films' }), []);
    await names.reply({ names: [], most: 500 });
    await said.reply(SAID_OF({ shooter: { kind: 'game', platforms: ['pc'] }, films: {} }));
    return sent(r);
  };
  assert.deepEqual(await answer(await p.choose({ dataset: { gsKind: 'films' }, value: 'other' })), ['/api/groups/say', { groups: ['films'], kind: 'other' }]);
  assert.deepEqual(await answer(await p.press({ gsPlat: 'pc', of: 'shooter' })), ['/api/groups/say', { groups: ['shooter'], drop: ['pc'] }]);
  assert.deepEqual(await answer(await p.press({ gsPlat: 'xbox', of: 'shooter' })), ['/api/groups/say', { groups: ['shooter'], add: ['xbox'] }]);
  assert.deepEqual(await answer(await p.press({ gsPin: 'films' })), ['/api/groups/say', { groups: ['films'], pin: true }]);
  assert.deepEqual(await answer(await p.press({ gsUnname: 'dl.shooter.example' })), ['/api/groups/part', { name: 'dl.shooter.example', part: '' }]);
});

test('Settings, Groups: several at once, those that are chosen', async () => {
  const p = await setPage('operator', { shooter: {}, films: {}, shop: {} });
  assert.equal(p.$('gsMany').innerHTML, '');
  await p.choose({ dataset: { gsPick: 'shooter' }, checked: true });
  await p.choose({ dataset: { gsPick: 'shop' }, checked: true });
  assert.match(inWords(p.$('gsMany').innerHTML), /2 chosen/);
  const [r] = await p.choose({ dataset: {}, id: 'gsManyPlat', value: 'add xbox' });
  assert.deepEqual(sent(r), ['/api/groups/say', { groups: ['shooter', 'shop'], add: ['xbox'] }]);
  await r.reply({ detail: 'no such group' }, 404);
  assert.match(p.$('gsSaid').innerHTML, /no such group/);
});

test('Settings, Groups: a kind is removed after a question that says how many groups it has', async () => {
  const p = await setPage('operator', { films: { kind: 'own-1' }, series: { kind: 'own-1' } }, { kinds: [{ id: 'own-1', en: 'Streaming', fa: 'پخش', colour: 4 }] });
  assert.deepEqual(await p.press({ gsKindgone: 'own-1' }), [], 'it only asks');
  assert.match(inWords(p.$('gsKinds').innerHTML), /2 groups of this kind will be “not said yet” again/);
  const [r] = await p.press({ gsGone: 'own-1' });
  assert.deepEqual(sent(r), ['/api/groups/kinds/remove', { id: 'own-1' }]);
  const full = await setPage('operator', {}, { most: 1, kinds: [{ id: 'own-1', en: 'Streaming', fa: 'پخش', colour: 4 }] });
  assert.doesNotMatch(full.$('gsKinds').innerHTML, /data-gs-newkind/);
});

test('Settings, Groups: on real elements, "Remove" asks and stays asking, and "Cancel" takes the question back', async () => {
  const p = openPage({ dom: true, tags: { gsBody: 'tbody', gsFind: 'input', gsAll: 'input', gsImport: 'input' }, body: { role: 'operator' } });
  p.run("LANG = 'en'; TAB = 'groupset'");
  const [said, names] = await p.asked('loadGroupSet()');
  await names.reply({ names: [], most: 500 });
  await said.reply(SAID_OF({ films: { kind: 'own-1' } }, { kinds: [{ id: 'own-1', en: 'Streaming', fa: 'پخش', colour: 4 }] }));
  const box = p.$('gsKinds');
  p.$('tab-groupset').append(box);
  const press = (sel) => p.asked(() => { box.querySelector(sel).click(); });
  assert.deepEqual(await press('[data-gs-kindgone="own-1"]'), []);
  assert.ok(box.querySelector('[data-gs-gone="own-1"]'), 'the question stands');
  await press('[data-gs-keep]');
  assert.ok(!box.querySelector('[data-gs-gone]'));
  assert.deepEqual(await press('[data-gs-kindedit="own-1"]'), []);
  assert.ok(box.querySelector('.gs-kind-form'), 'and so does the form');
});

test('Settings, Groups: an import shows what would change and what is left out, and keeps exactly that', async () => {
  const p = await setPage('operator', { shooter: {} });
  const it = { kind: '', pin: false, platforms: [], en: '', fa: '' };
  const [look] = await p.asked("gsReadFile({ size: 30, text: async () => 'the file' })");
  assert.deepEqual(sent(look), ['/api/groups/import/preview', { text: 'the file' }]);
  await look.reply({ stamp: 's1', kinds: [{ id: 'own-1', was: null, now: { en: 'Films <1>', fa: 'فیلم', colour: 3 } }],
    groups: [{ id: 'shooter', was: it, now: { ...it, kind: 'own-1', pin: true, platforms: ['pc'] } }], names: [{ id: 'dl.shooter.example', was: '', now: 'play' }],
    left_out: { groups: ['elsewhere'], names: ['x.elsewhere.example'] } });
  const html = p.$('gsFile').innerHTML, text = inWords(html);
  assert.match(text, /Would change: 3\. Nothing is kept yet/);
  assert.match(html, /Films &lt;1&gt;/);
  assert.match(text, /shooter : what it is not said yet → Films &lt;1&gt; · Mark as important · platforms – → PC/i);
  assert.match(text, /dl\.shooter\.example : as estimated → always play/);
  assert.match(text, /\(2\): elsewhere x\.elsewhere\.example/);
  const [r] = await p.press({ gsTake: '' });
  assert.deepEqual(sent(r), ['/api/groups/import', { text: 'the file', stamp: 's1' }]);
  /* What was shown is not what would be done now: it is shown again. */
  const [said, names] = await p.asked(() => r.reply({ detail: 'Something was changed meanwhile.' }, 409));
  assert.match(p.$('gsSaid').innerHTML, /changed meanwhile/);
  await names.reply({ names: [], most: 500 });
  const [again] = await p.asked(() => said.reply(SAID_OF({ shooter: {} })));
  assert.deepEqual(sent(again), ['/api/groups/import/preview', { text: 'the file' }]);
});

test('Settings, Groups: viewer and support see all of it, and nothing that changes it', async () => {
  for (const role of ['viewer', 'support']) {
    const p = await setPage(role, { shooter: { kind: 'game', platforms: ['pc'], pin: true, en: 'Shooter Two' } }, { kinds: [{ id: 'own-1', en: 'Streaming', fa: 'پخش', colour: 4 }] });
    const html = ['gsBody', 'gsKinds', 'gsNames'].map((id) => p.$(id).innerHTML).join('');
    assert.match(inWords(html), /shooter Shooter Two games PC important/);
    assert.match(inWords(html), /Streaming .*dl\.shooter\.example always download/);
    assert.doesNotMatch(html, /<(?:button|select|input|form)/, role);
    assert.doesNotMatch(html, /by ada/);
  }
});

test('a group fits a search by each of its three names', () => {
  const p = openPage();
  say(p, { 'sky-raiders': { en: 'Raiders of the Sky', fa: 'یورش کهکشانی' } });
  for (const [text, yes] of [['sky raid', 1], ['SKY-R', 1], ['of the sky', 1], ['كهكشاني', 1], ['other', 0]]) {
    assert.equal(p.run(`groupFits('sky-raiders', ${JSON.stringify(text)})`), !!yes, text);
  }
});

/* ================= 1.17.1 ================= */

const NAMES_KEPT = missing({ apart: true,
  names: [{ name: 'api.racer.example', users: 12, others: 5, asked: 400, days: 7, groups: ['racer'], under: 'racer.example', beside: 2, why: { en: 'w', fa: 'x' }, address: null }],
  broader: [{ name: 'eu.shop.example', group: 'shop', covers: Array.from({ length: 30 }, (_, i) => `n${i}.eu.shop.example`), root: false },
    { name: 'racer.example', group: 'racer', covers: ['api.racer.example', 'cdn.racer.example'], root: true }] });

test('Maybe missing: the list first, then one line for each broader entry, and whole sites last with their warning in sight', () => {
  const p = openPage({ body: { role: 'operator' } });
  p.run(`LANG = 'en'; MM = ${JSON.stringify(NAMES_KEPT)}; drawMissing()`);
  const html = p.$('mmBody').innerHTML, at = (x) => { const i = html.indexOf(x); assert.ok(i >= 0, x); return i; };
  const order = ['<table', '</table>', 'data-mm-broad="eu.shop.example"', p.run("esc(t('mm.siteHead'))"), p.run("esc(t('mm.coversSite'))"), 'data-mm-broad="racer.example"'].map(at);
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
  assert.doesNotMatch(html, /<details[^>]* open/, 'closed until somebody opens one');
  /* The line says entry, how many and the group; the warning is in no fold. */
  assert.match(inWords(html.match(/<summary>[^]*?<\/summary>/)[0]), /eu\.shop\.example for 30 of these names shop/);
  assert.doesNotMatch(html.replace(/<details[^]*?<\/details>/g, ''), /n7\.eu\.shop/);
  assert.match(html.replace(/<details[^]*?<\/details>/g, ''), /covers the whole site/);
  /* One that is open stays open when the page is drawn again. */
  const fold = { dataset: { mmBroad: 'eu.shop.example' }, open: true };
  p.$('tab-missing').listeners.toggle[0]({ target: fold });
  p.run('drawMissing()');
  assert.match(p.$('mmBody').innerHTML, /data-mm-broad="eu\.shop\.example" open/);
  p.$('tab-missing').listeners.toggle[0]({ target: { ...fold, open: false } });
  p.run('drawMissing()');
  assert.doesNotMatch(p.$('mmBody').innerHTML, /<details[^>]* open/);
});

test('names one after the other are pieces of their own, never one line joined with commas', () => {
  const p = openPage();
  const html = p.run("nameList(['a.example', 'b<i>.example'])");
  assert.deepEqual([...html.matchAll(/<li><bdi class="mono" dir="ltr">([^]*?)<\/bdi><\/li>/g)].map((m) => m[1]), ['a.example', 'b&lt;i&gt;.example']);
  assert.doesNotMatch(html, /[,،]/);
  const css = readFileSync(new URL('style.css', STATIC), 'utf8');
  assert.match(css, /\.name-list \{ display: flex; flex-wrap: wrap;/);
  for (const f of ['missing.js', 'groupset.js']) assert.doesNotMatch(readFileSync(new URL(f, STATIC), 'utf8'), /bdi>`\)\.join\(LIST_COMMA/, f);
});

test('users and addresses that nobody is known for are two numbers', () => {
  const p = openPage({ body: { role: 'viewer' } });
  p.run(`LANG = 'en'; MM = ${JSON.stringify(NAMES_KEPT)}; drawMissing()`);
  assert.match(inWords(p.$('mmBody').innerHTML), /name users .*api\.racer\.example 12 \+ ?5 /);
  /* What was looked at before the update is one number for both. */
  p.run(`MM = ${JSON.stringify({ ...NAMES_KEPT, apart: false })}; drawMissing()`);
  assert.ok(p.$('mmBody').innerHTML.includes(p.run("esc(t('mm.either'))")));
  const g = openPage({ body: { role: 'viewer' } });
  g.run(`TAB = 'groups'; LANG = 'en'; GU.got = ${JSON.stringify(groupUse([['shooter', 600]]))}; GU.users = { hours: 24, by_user: true, groups: { shooter: 12 }, names: {}, unsure: 0, all: 12, others: { groups: { shooter: 5 }, names: {}, all: 5 } }; guColours(); drawGroups()`);
  assert.match(inWords(g.$('guBody').innerHTML), /12 \+ ?5/);
});

test('a name that no client sent is called that, wherever names are listed', () => {
  const p = openPage();
  p.run(`LANG = 'en'; REGISTRY = { history_enabled: true, domains: [{ name: '(null)', first_seen: ${T0}, last_seen: ${T0}, times_seen: 2 }] }; renderRegistry()`);
  assert.doesNotMatch(p.$('regBody').innerHTML, />\(null\)</);
  assert.match(inWords(p.$('regBody').innerHTML), /client sent no name/);
  /* And no part can be chosen for it: it is no name. */
  const g = openPage({ body: { role: 'operator' } });
  const row = { sni: '(none)', group: '', conns: 5, problems: 0, from_origin: 300, to_origin: 0 };
  g.run(`TAB = 'groups'; LANG = 'en'; GU.got = ${JSON.stringify(groupUse([['', 600]], { downloads: [row], downloads_more: 0 }))}; guColours(); GU.open = ''; GU.one = ${JSON.stringify({ ...oneGroup(24), group: '', names: [{ ...row, part: '', said: null }] })}; drawGroups()`);
  assert.match(inWords(g.$('guOne').innerHTML), /client sent no name/);
  assert.doesNotMatch(g.$('guOne').innerHTML, /<select/);
});

/** An element that is `room` wide with text that needs `needs`. */
const cutBox = (text, { room = 100, needs = 100, title = '', ellipsis = true, parent = null } = {}) => {
  const el = { dataset: {}, title, textContent: text, innerText: text, clientWidth: room, scrollWidth: needs, parentElement: parent, ellipsis,
    removeAttribute(a) { assert.equal(a, 'title'); el.title = ''; },
    contains: (x) => { for (let y = x; y; y = y.parentElement) if (y === el) return true; return false; },
    closest: (sel) => { assert.equal(sel, '[title]'); for (let y = el; y; y = y.parentElement) if (y.title) return y; return null; } };
  return el;
};

test('a text that has no room is whole in its hover text, wherever it stands, and gone from there when it fits', () => {
  const p = openPage();
  p.run('getComputedStyle = (el) => ({ textOverflow: el.ellipsis ? "ellipsis" : "clip" })');
  const over = (el) => p.document.listeners.mouseover.forEach((f) => f({ target: el }));
  const plain = cutBox('a-long-name.example', { needs: 180 });
  over(plain);
  assert.equal(plain.title, 'a-long-name.example');
  plain.scrollWidth = 100;
  over(plain);
  assert.equal(plain.title, '', 'it fits by now');
  /* What the page says there anyway stays, under it. */
  const cell = cutBox('user one 198.51.100.7', { needs: 300 }), name = cutBox('user one', { title: 'since 10:05', parent: cell, ellipsis: false });
  over(name);
  assert.equal(name.title, 'user one 198.51.100.7\nsince 10:05');
  over(name);
  assert.equal(name.title, 'user one 198.51.100.7\nsince 10:05', 'and not twice');
  /* One that says it already is left alone, and so is one that is not cut. */
  const said = cutBox('192.0.2.1', { needs: 180, title: 'address 192.0.2.1' }), fits = cutBox('ok');
  over(said); over(fits);
  assert.deepEqual([said.title, fits.title], ['address 192.0.2.1', '']);
  /* A choice in a narrow column says what is chosen now. */
  const choice = Object.assign(cutBox('all of them'), { tagName: 'SELECT', selectedOptions: [{ textContent: 'downloads and updates' }] });
  over(choice);
  assert.equal(choice.title, 'downloads and updates');
  choice.selectedOptions = [{ textContent: 'games' }];
  over(choice);
  assert.equal(choice.title, 'games');
});

test('whatever is cut in the page shows that it is, so its hover text finds it', () => {
  /* The rule of the hover text looks for the three dots. */
  const css = readFileSync(new URL('style.css', STATIC), 'utf8').replace(/\/\*[^]*?\*\//g, '');
  const bad = [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].filter(([, , b]) => /overflow: hidden/.test(b) && /white-space: nowrap/.test(b) && !/text-overflow: ellipsis/.test(b)).map(([, sel]) => sel.trim());
  assert.deepEqual(bad.filter((s) => s !== '.sr' && s !== '.charts .now'), []);
});

test('low windows: icon and text stay together, the change is whole or away, and the small controls are always there', () => {
  const css = readFileSync(new URL('style.css', STATIC), 'utf8');
  assert.match(css, /\.num-card b \{ display: flex; flex-wrap: wrap; [^}]*height: 1\.35em; \}/);
  assert.match(css, /\.side-foot \{ order: 2; [^}]*position: sticky; bottom: 0;[^}]*background: var\(--bg\)/);
  assert.match(css, /\.left \{ padding-bottom: 0; \}/, 'the foot stands at the very end, over nothing');
  assert.match(css, /table\.t td\[dir="ltr"\] \{ text-align: right; \}/);
  /* 15 characters: in a row of its own, over all of the columns. */
  assert.match(css, /\.pg-who \.pg-addr \{ grid-column: 1 \/ -1; \}/);
  const p = firstOf();
  const card = p.$('nums').innerHTML.match(/<button[^]*?<\/button>/)[0];
  assert.match(card, /<b><span>1,204<\/span><i class="num-change"/);
  assert.match(card, /title="[^"]*\n[^"]*1,00\d/, 'without room for it, the title says the change');
});

test('in a window of 821 to 1100 px a name that may be missing is a card, with its buttons in reach', () => {
  const css = readFileSync(new URL('style.css', STATIC), 'utf8');
  const from = css.indexOf('/* A name is a card:'), part = css.slice(from, css.indexOf('/* =====', from));
  assert.match(part, /^[^\n]*\n@media \(max-width: 1100px\) \{\n {2}\.mm-t thead \{ display: none; \}/);
  assert.match(part, /td\.mm-do \{ display: flex;/);
});

test('the second lines of the three boxes are short, and whole in the hover text', () => {
  const p = openPage();
  for (const lang of ['fa', 'en']) {
    p.run(`LANG = '${lang}'`);
    for (const [short, full] of [['ov.serverOkSub', 'ov.serverOkFull'], ['ov.nothingSub', 'ov.nothingFull'], ['ov.idleSub', 'ov.idleFull'], ['ov.rateSub', 'ov.rateFull']]) {
      const [a, b] = [short, full].map((k) => inWords(p.run(`t('${k}', { p: 12, c: 45678, m: 15, s: '0.1%' })`)));
      assert.ok(a.length <= 32, `${lang} ${short}: ${a.length} ${a}`);
      assert.ok(b.length > a.length, `${lang} ${full}`);
    }
  }
});

test('a refused change shows what is kept, and what is done to several can be chosen again', async () => {
  const p = await setPage('operator', { shooter: { kind: 'game' }, films: {} });
  const row = { dataset: { gsKind: 'shooter' }, value: 'other' };
  p.$('gsBody').querySelectorAll = (sel) => (sel === '[data-gs-kind]' ? [row] : []);
  const [r] = await p.choose(row);
  const [said, names] = await p.asked(() => r.reply({ detail: 'no' }, 400));
  await names.reply({ names: [], most: 500 });
  await said.reply(SAID_OF({ shooter: { kind: 'game' }, films: {} }));
  assert.equal(row.value, 'game');
  await p.choose({ dataset: { gsPick: 'films' }, checked: true });
  const many = { dataset: {}, id: 'gsManyKind', value: 'game' };
  await p.choose(many);
  assert.equal(many.value, '-');
});

test('a tile says that only one has failures if it is one', () => {
  const p = firstOf({ games: { tiles: [tile('racer', 'one', { failed_users: 1 }), tile('shop', 'one', { failed_users: 3 })], clients: 5, least: 20, groups: 2, by_user: true, since: null } });
  const text = inWords(p.$('ovGames').innerHTML);
  assert.match(text, /racer .*only one user has failures.* shop .*only 3 users have failures/);
});

/* ================= 1.18.0 and 1.19.0: Telegram and the neighbour ================= */
const NO_NAME = '<img src=x>';
const HOME = '-1001234567890';
const TG = { set: true, on: true, chat: HOME, topic: 2, critical: 3, kinds: { games: { chat: '', topic: 4 } }, lang: 'fa', delay_min: 3,
  how: { lang: '', zone: 'Asia/Tehran', link: '', quiet: { on: false, from: '23:00', to: '07:00' }, grades: {} },
  groups: [{ id: 'services', name: { en: 'Services', fa: 'سرویس‌ها' }, kinds: [
    { id: 'service_down', name: { en: 'A service is not running', fa: 'x' }, default: 3, grade: 3 },
    { id: 'console', name: { en: 'The console', fa: 'x' }, default: 2, grade: 0 }] },
  { id: 'games', name: { en: 'Games', fa: 'بازی‌ها' }, kinds: [{ id: 'game_red', name: { en: 'A game', fa: 'x' }, default: 2, grade: 2 }] }],
  rows: [{ id: 'critical', chat: HOME, topic: 3, test: null }, { id: 'default', chat: HOME, topic: 2, test: { ok: true, at: 1790000000, why: null } },
    { id: 'services', chat: HOME, topic: 2, test: { ok: true, at: 1790000000, why: null } },
    { id: 'games', chat: HOME, topic: 4, test: { ok: false, at: 1790000000, why: { en: 'no such <topic>', fa: 'x' } } }],
  missing: [{ id: 'services', name: { en: 'Services', fa: 'سرویس‌ها' } }],
  last_ok: 1790000000, waiting: 0, why: null, since: null, gone: 0, moved: {}, refused: [], blind: null };
const NEAR = { set: true, host: '10.20.0.2', port: 9443, name: NO_NAME, state: 'ok', by: 'ping', ok_at: 1790000000, every_s: 60, paired: true, talks: true,
  peer: 'BRAVO', peer_host: '10.20.0.2', peer_port: 9443, older: false, error: null, way: null, heard: 1790000000, other: { down: null, tells: true }, same_exit: false };
const telegramPage = (tg = TG, near = NEAR) => {
  const inputs = ['tgToken', 'tgChat', 'tgZone', 'tgLink', 'tgQuiet', 'tgFrom', 'tgTo', 'tgFind', 'tgOnlyOwn', 'nbHost', 'nbPort', 'nbName'];
  const p = real({ ...Object.fromEntries(inputs.map((id) => [id, 'input'])), tgLang: 'select', tgRows: 'tbody', tgGrades: 'tbody' });
  p.$('tgForm').append(...['tgToken', 'tgChat', 'tgRows', 'tgGrades', 'tgFind', 'tgOnlyOwn', 'tgLang', 'tgZone', 'tgLink', 'tgQuiet', 'tgFrom', 'tgTo'].map((id) => p.$(id)));
  p.$('tgLang').innerHTML = '<option value=""></option><option value="fa"></option><option value="en"></option>';
  p.run(`LANG = 'en'; TAB = 'alerts'; SY.tg = ${JSON.stringify(tg)}; SY.near = ${JSON.stringify(near)}; drawTelegram(); drawNear(); fillNear()`);
  return p;
};
const topicOf = (p, row, of = 'topic') => p.$('tgRows').querySelector(`input[data-row="${row}"][data-of="${of}"]`);
const typeIn = (el, v) => { el.value = v; el.fire('input'); };

test('a pair without a neighbour and without alerts says so, and one click sets the neighbour', () => {
  const offers = { neighbour: { host: '10.20.0.2', port: 9443, name: NO_NAME }, alerts: true };
  const page = (o) => {
    const p = telegramPage(TG, { ...NEAR, set: false });
    const el = p.document.createElement('div');
    el.id = 'of1';
    el.setAttribute('data-offers', '');
    p.$('tgForm').append(el);
    p.run(`OFFERS = ${JSON.stringify(o)}; OFFER_NO = ''; drawOffers()`);
    return p;
  };
  const html = (p) => p.document.querySelectorAll('[data-offers]')[0].innerHTML;
  const p = page(offers), said = html(p);
  assert.ok(!said.includes(NO_NAME) && said.includes('10.20.0.2:9443'));
  assert.match(said, /data-offer-near/);
  assert.match(said, /No alerts are sent anywhere yet/);
  assert.match(said, /href="#alerts"/);
  assert.match(said, /data-offer-no="neighbour"[^]*data-offer-no="alerts"/);
  /* Without a private address there is no click that would only be refused. */
  const q = html(page({ neighbour: { name: 'BRAVO', why: { en: 'x', fa: 'x' } }, alerts: false }));
  assert.ok(!q.includes('data-offer-near') && q.includes('href="#pair"') && !q.includes('No alerts'));
  assert.equal(html(page({ neighbour: null, alerts: false })), '');
});

test('the card of Telegram says how it goes, and what an admin has to do', () => {
  const p = telegramPage();
  assert.doesNotMatch(p.$('tgNow').innerHTML, /class="alert/);
  const bad = telegramPage({ ...TG, waiting: 7, since: 1790000000, why: { en: 'not <reached>', fa: 'x' }, gone: 1, moved: { [HOME]: '-1009' } });
  const html = bad.$('tgNow').innerHTML;
  assert.match(html, /since [^]*not &lt;reached&gt;/);
  assert.match(html, /go to the group without a topic/);
  assert.match(html, /data-tg-chat="-1009"/);
  const off = telegramPage({ set: false, how: TG.how, groups: TG.groups, lang: 'fa', delay_min: 3 });
  assert.match(off.$('tgNow').innerHTML, /Not set up/);
  assert.ok(off.$('tgBot').open && off.$('tgGroup').open, 'the first steps are open');
  assert.ok(off.$('tgSet').disabled && off.$('tgMake').disabled && off.$('tgTest').disabled);
});

test('the summary has one row for each topic, and says of a group only that it has one of its own', () => {
  const rows = telegramPage().$('tgNow').querySelectorAll('tr').map((r) => inWords(r.innerHTML).trim());
  assert.equal(rows.length, 3);
  assert.match(rows[1], /topic 2.*All other alerts.*✓/);
  assert.doesNotMatch(rows[1], /Services/);
  assert.match(rows[2], /topic 4.*Games.*✕.*no such &lt;topic&gt;/);
});

test('the new ID of a group is taken only after a question', async () => {
  const p = telegramPage({ ...TG, moved: { [HOME]: '-1009' } });
  assert.deepEqual(await click(p, 'tgNow', '[data-tg-chat]'), []);
  const [r] = await p.asked(() => p.$('tgAsk').querySelector('form').fire('submit'));
  assert.equal(r.path, '/api/settings/telegram/set');
  assert.deepEqual(JSON.parse(r.body), { chat: '-1009' });
  await r.reply({ ...TG, chat: '-1009' });
  assert.equal(p.$('tgChat').value, '-1009');
  assert.ok(p.$('tgSet').disabled, 'nothing is left to save');
});

test('one Save sends all that was changed and only that, and the token does not stay in its field', async () => {
  const p = telegramPage();
  assert.ok(p.$('tgSet').disabled);
  typeIn(p.$('tgToken'), 'made-up');
  typeIn(topicOf(p, 'default'), '77');
  typeIn(p.$('tgZone'), 'Europe/Berlin');
  p.run('drawTelegram()');
  assert.equal(topicOf(p, 'default').value, '77', 'a poll leaves it');
  assert.match(p.$('tgDirty').textContent, /Bot.*Topics.*What is sent/);
  assert.ok(p.$('tgTest').disabled, 'a test is of what is saved');
  const [r] = await p.asked(() => p.$('tgSet').fire('click'));
  assert.equal(r.path, '/api/settings/telegram/set');
  assert.deepEqual(JSON.parse(r.body), { token: 'made-up', topic: '77', how: { zone: 'Europe/Berlin' } });
  await r.reply({ ...TG, topic: 77, how: { ...TG.how, zone: 'Europe/Berlin' } });
  assert.equal(p.$('tgToken').value, '');
  assert.ok(p.$('tgSet').disabled && !p.$('tgTest').disabled);
});

test('what the other server saves meanwhile is not taken for a change of this form', () => {
  const p = telegramPage();
  typeIn(p.$('tgZone'), 'Europe/Berlin');
  p.run(`SY.tg = ${JSON.stringify({ ...TG, topic: 9, kinds: { games: { chat: '-100555', topic: 6 } }, how: { ...TG.how, lang: 'en', zone: 'Asia/Dubai' } })}; drawTelegram()`);
  assert.deepEqual([topicOf(p, 'default').value, topicOf(p, 'games').value, topicOf(p, 'games', 'chat').value, p.$('tgLang').value], ['9', '6', '-100555', 'en']);
  assert.equal(p.$('tgZone').value, 'Europe/Berlin', 'what is typed stays');
  assert.equal(JSON.stringify(p.run('tgChanged().body')), '{"how":{"zone":"Europe/Berlin"}}');
  p.$('tgUndo').fire('click');
  assert.equal(p.$('tgZone').value, 'Asia/Dubai');
  assert.ok(p.$('tgSet').disabled);
});

test('a token that was typed does not wait for whoever comes next', () => {
  const p = telegramPage();
  typeIn(p.$('tgToken'), 'made-up');
  p.document.dispatchEvent({ type: 'sd:tab', detail: 'overview' });
  assert.equal(p.$('tgToken').value, '');
});

test('a link to a message is read in every form Telegram gives it', () => {
  const p = telegramPage();
  const read = (link, alone = false) => JSON.stringify(p.run(`readLink(${JSON.stringify(link)}, ${alone})`));
  const S = 'https:' + '//';
  const both = JSON.stringify({ chat: HOME, topic: '5' }), group = JSON.stringify({ chat: HOME, topic: '' });
  for (const link of [`${S}t.me/c/1234567890/5/27`, 't.me/c/1234567890/5/27', ` ${S}t.me/c/1234567890/5/27?single `, `${S}t.me/c/1234567890/27?thread=5`,
    `${S}telegram.me/c/1234567890/5/27`, 'tg://privatepost?channel=1234567890&post=27&thread=5', `${S}web.telegram.org/a/#-1001234567890_5`,
    `${S}t.me/c/۱۲۳۴۵۶۷۸۹۰/۵/۲۷`]) assert.equal(read(link), both, link);
  for (const link of [`${S}t.me/c/1234567890`, `${S}t.me/c/1234567890/27`, `${S}web.telegram.org/k/#-1001234567890`]) assert.equal(read(link), group, link);
  assert.equal(read(`${S}t.me/c/1234567890/5`, true), both, 'in the field of a topic the only number is the topic');
  assert.equal(read(`${S}t.me/made_up_group/5/27`), '{"chat":"@made_up_group","topic":"5"}');
  assert.equal(read('tg://resolve?domain=made_up_group&post=27&thread=5'), '{"chat":"@made_up_group","topic":"5"}');
  for (const link of [`${S}t.me/+AbCdEf`, `${S}t.me/joinchat/AbCdEf`]) assert.equal(read(link), '{"invite":true}');
  for (const text of ['', '5', HOME, '@made_up_group', `${S}example.com/c/1/2/3`, `${S}t.me/`, 'tg://settings']) assert.equal(read(text), 'null', text);
});

test('a pasted link fills in the group and the topic, and never writes one group over another unasked', () => {
  const link = (id, rest) => `https:${'//'}t.me/c/${id}/${rest}`;
  const p = telegramPage({ ...TG, set: false, chat: undefined, topic: undefined, critical: undefined, kinds: undefined, rows: undefined, missing: undefined });
  typeIn(p.$('tgChat'), link(1234567890, '5/27'));
  assert.deepEqual([p.$('tgChat').value, topicOf(p, 'default').value], [HOME, '5']);
  typeIn(topicOf(p, 'games'), link(1234567890, '8/30'));
  assert.deepEqual([topicOf(p, 'games').value, topicOf(p, 'games', 'chat').value], ['8', '']);
  typeIn(topicOf(p, 'services'), link(555, '3/4'));
  assert.deepEqual([p.$('tgChat').value, topicOf(p, 'services').value, topicOf(p, 'services', 'chat').value], [HOME, '3', '-100555']);
  assert.ok(p.$('tgTopics').classList.contains('show-other'), 'the other group is to be seen');
  typeIn(topicOf(p, 'critical'), link(555, '3/4'));
  assert.equal(topicOf(p, 'critical').value, '', 'this row has no group of its own');
  assert.match(p.$('tgTopicSays').textContent, /-100555/);
  typeIn(p.$('tgChat'), `https:${'//'}t.me/+AbCdEf`);
  assert.match(p.$('tgChatSays').textContent, /invitation/i);
});

test('the grades are a table of three choices, marked where they differ, and sent with the one Save', async () => {
  const p = telegramPage();
  const box = p.$('tgGrades'), radio = (k, n) => box.querySelector(`input[data-tg-grade="${k}"][value="${n}"]`);
  assert.ok(radio('service_down', 3).hasAttribute('checked'));
  assert.match(inWords(box.innerHTML), /The console default: Warning/);
  radio('console', 2).fire('change');
  assert.doesNotMatch(inWords(box.innerHTML), /default:/);
  /* A whole group at once. */
  box.querySelector('[data-tg-all="games"][data-grade="3"]').fire('click');
  assert.ok(radio('game_red', 3).hasAttribute('checked'));
  const [r] = await p.asked(() => p.$('tgSet').fire('click'));
  assert.equal(r.path, '/api/settings/telegram/how');
  assert.deepEqual(JSON.parse(r.body), { grades: { console: null, game_red: 3 } });
});

test('the grades can be filtered, and go back to the defaults', () => {
  const p = telegramPage();
  const names = () => p.$('tgGrades').querySelectorAll('tr').filter((r) => /^k-/.test(r.dataset.rowId)).map((r) => r.dataset.rowId.slice(2));
  typeIn(p.$('tgFind'), 'GAME');
  assert.deepEqual(names(), ['game_red']);
  typeIn(p.$('tgFind'), 'nothing like this');
  assert.match(p.$('tgGrades').textContent, /No kind/i);
  typeIn(p.$('tgFind'), '');
  p.$('tgOnlyOwn').checked = true;
  p.$('tgOnlyOwn').fire('change');
  assert.deepEqual(names(), ['console']);
  p.$('tgReset').fire('click');
  assert.deepEqual(names(), []);
  assert.ok(p.$('tgReset').disabled);
  assert.equal(JSON.stringify(p.run('tgChanged().body')), '{"how":{"grades":{"console":null}}}');
});

test('a test says for each place what became of it, and one row can be tested alone', async () => {
  const p = telegramPage();
  const [r] = await p.asked(() => p.$('tgTest').fire('click'));
  assert.deepEqual(JSON.parse(r.body), {});
  assert.deepEqual(await p.asked(() => p.$('tgTest').fire('click')), [], 'one at a time');
  assert.ok(p.$('tgTest').disabled);
  await r.reply({ ...TG, tested: [
    { groups: ['games'], default: false, critical: false, ok: false, why: { en: 'no such <topic>', fa: 'x' }, chat: HOME, topic: 4, moved: '' },
    { groups: [], default: true, critical: false, ok: true, why: null, chat: HOME, topic: 2, moved: '' }] });
  assert.match(inWords(p.$('tgOut').innerHTML), /1 of 2 test messages arrived.*✕ Games.*no such/s);
  assert.doesNotMatch(p.$('tgOut').innerHTML, /<topic>/);
  assert.match(p.$('tgRows').querySelector('[data-tg-said="games"]').textContent, /no such <topic>/);
  const [one] = await click(p, 'tgRows', '[data-tg-test="games"]');
  assert.deepEqual([one.path, JSON.parse(one.body)], ['/api/settings/telegram/test', { row: 'games' }]);
});

test('the topics are made only after a question that lists them, and fill in their IDs', async () => {
  const p = telegramPage();
  p.run("SA = { paired: true, parts: [{ id: 'telegram', on: false }] }");
  assert.match(p.$('tgMake').textContent, /1/);
  assert.deepEqual(await p.asked(() => p.$('tgMake').fire('click')), []);
  const ask = p.$('tgAsk').innerHTML;
  assert.match(ask, /<li>سرویس‌ها<\/li>/, 'in the language of the messages');
  assert.match(ask, /Same on both servers/, 'the other server would make them once more');
  const [r] = await p.asked(() => p.$('tgAsk').querySelector('form').fire('submit'));
  assert.deepEqual([r.path, JSON.parse(r.body)], ['/api/settings/telegram/topics', { rows: ['services'] }]);
  await r.reply({ ...TG, kinds: { ...TG.kinds, services: { chat: '', topic: 31 } }, missing: [], made: [{ id: 'services', name: 'سرویس‌ها', ok: true, topic: 31, why: null }] });
  assert.equal(topicOf(p, 'services').value, '31');
  assert.ok(p.$('tgMake').disabled);
  assert.match(inWords(p.$('tgOut').innerHTML), /✓ .*topic 31/);
});

test('how a message looks is asked with what is chosen, before it is saved, and only where it is seen', async () => {
  const p = telegramPage();
  p.$('tgZone').value = 'Asia/Dubai';
  assert.deepEqual(await p.asked(() => p.$('tgZone').fire('change')), []);
  p.$('tgWhat').open = true;
  const [r] = await p.asked(() => p.$('tgZone').fire('change'));
  assert.deepEqual([r.method, r.path], ['GET', '/api/settings/telegram/preview?lang=&zone=Asia%2FDubai&link=']);
  await r.reply({ messages: ['one <b>', 'two'] });
  assert.match(p.$('tgLooks').innerHTML, /one &lt;b&gt;/);
  assert.deepEqual(await p.asked(() => p.$('tgZone').fire('change')), [], 'the same is not asked twice');
});

test('the neighbour: what it is, whether its way out is open, and what this cannot do', () => {
  const p = telegramPage();
  assert.ok(!p.$('nbNow').innerHTML.includes(NO_NAME));
  assert.match(inWords(p.$('nbNow').innerHTML), /answers.*BRAVO ?: ?open.*share one tunnel/s);
  const q = telegramPage(TG, { ...NEAR, state: 'down', other: { down: 1790000000, tells: true }, same_exit: true });
  assert.match(inWords(q.$('nbNow').innerHTML), /does not answer.*down since.*same address/s);
  /* One that is paired is offered, not set. */
  const r = telegramPage(TG, { ...NEAR, set: false, name: undefined, host: undefined, port: undefined, state: null });
  assert.deepEqual([r.$('nbHost').value, String(r.$('nbPort').value), r.$('nbName').value], ['10.20.0.2', '9443', 'BRAVO']);
});

/* ================= 1.19.0: the lists of the two, one after the other ================= */
const pairPage = (tags) => { const p = real({ syncPush: 'input', syncPull: 'input', syncConfirm: 'input', ...tags }); p.run("LANG = 'en'; TAB = 'allow'"); return p; };
const TWO_LISTS = { name: 'BRAVO', here: 'ALPHA', paired: true, job: null, now: 1790000000,
  compared: { ts: 1789999000, in_sync: false, same_file: false, only_here: 3, only_there: 1, regrouped: 2, failed: null } };
const noteOf = (p, d) => { p.run(`PAIR_LIST = ${JSON.stringify(d)}; drawPairNote()`); return inWords(p.$('pairNote').innerHTML).trim(); };
const JOB = { id: 'j1', running: true, ok: null, ended: null, error: null, result: null, steps: [
  { id: 'there', title: { en: 'BRAVO restarts', fa: 'x' }, state: 'done', note: null, until: null },
  { id: 'wait-here', title: { en: 'Waiting', fa: 'x' }, state: 'now', note: null, until: 1790000120 },
  { id: 'here', title: { en: 'This <server>', fa: 'x' }, state: 'waits', note: null, until: null }] };

test('the line over the list says how the two differ, is quiet if they do not, and says what it does not know', () => {
  const p = pairPage();
  assert.match(noteOf(p, TWO_LISTS), /BRAVO differ.*only here: 3.*only there: 1.*in another group: 2.*Make them the same…/s);
  assert.match(p.$('pairNote').innerHTML, /alert warn/);
  const same = { ...TWO_LISTS, compared: { ts: 1789999000, in_sync: true, same_file: true, only_here: 0, only_there: 0, regrouped: 0 } };
  assert.match(noteOf(p, same), /^✓ The same list as on BRAVO ?\. Last look:/);
  assert.doesNotMatch(p.$('pairNote').innerHTML, /class="alert|<button/);
  assert.match(noteOf(p, { ...same, compared: { ...same.compared, stale: true } }), /not known.*Make them the same/s);
  assert.match(noteOf(p, { ...TWO_LISTS, compared: { ts: null, failed: null, auto: { ts: null, failed: null } } }), /not known/);
  /* What the last look by itself found counts after a restart too. */
  assert.match(noteOf(p, { ...TWO_LISTS, compared: { ts: null, auto: TWO_LISTS.compared } }), /only here: 3/);
  assert.equal(noteOf(p, { name: '', paired: false, compared: null, job: null, now: 1 }), '', 'one server alone: nothing');
});

test('the steps of a change over both are shown while it runs, with what is left of a wait', () => {
  const p = pairPage();
  assert.match(noteOf(p, { ...TWO_LISTS, job: JOB }), /✓ BRAVO restarts ● Waiting another 2 min.*○ This &lt;server&gt;/);
  const over = { ...JOB, running: false, ok: false, ended: 1789999990, error: { en: 'DNS <failed>', fa: 'x' } };
  assert.match(noteOf(p, { ...TWO_LISTS, job: over }), /DNS &lt;failed&gt;/);
  assert.doesNotMatch(noteOf(p, { ...TWO_LISTS, job: { ...over, ended: 1789990000 } }), /DNS/, 'not for ever');
});

test('the button opens the dialog with a preview of one way, and the other way is previewed when it is chosen', async () => {
  const p = pairPage();
  noteOf(p, TWO_LISTS);
  const [push] = await click(p, 'pairNote', '#pairSame');
  assert.deepEqual([push.path, JSON.parse(push.body)], ['/api/peer/sync/preview', { direction: 'push' }]);
  await push.reply(SYNC);
  assert.ok(p.$('syncGo').disabled);
  p.$('syncPush').checked = false; p.$('syncPull').checked = true;
  const [pull] = await p.asked(() => p.$('syncPull').fire('change'));
  assert.deepEqual(JSON.parse(pull.body), { direction: 'pull' });
  assert.doesNotMatch(p.$('syncOut').innerHTML, /syncGo/, 'the preview of the first way is gone at once');
});

test('a change that takes minutes is followed to its end, over a server that is away for a moment', async () => {
  const p = pairPage();
  p.run(`renderSync(${JSON.stringify(SYNC)})`);
  p.$('syncConfirm').value = 'OTHER-01';
  const [sent] = await p.asked('void applySync()');
  await sent.reply({ running: true, job: JOB });
  const next = async () => (await p.asked(() => p.timers.splice(0).filter((x) => x.ms === 2000).forEach((x) => x.f()))).find((r) => r.path === '/api/pair/job');
  assert.match(p.$('syncResult').innerHTML, /BRAVO restarts/);
  await (await next()).reply({ detail: 'restarting' }, 502);
  await (await next()).reply({ job: { ...JOB, running: false, ok: true, result: { ok: true, steps: [], dns: { en: 'DNS <answers>', fa: 'x' } } }, now: 1790000200 });
  assert.match(p.$('syncResult').innerHTML, /OTHER-01<\/bdi> has the same list now[^]*DNS &lt;answers&gt;/);
  assert.ok(!p.$('syncPush').disabled);
});

test('a change that nobody knows the end of is not called done', async () => {
  const p = pairPage();
  p.run(`renderSync(${JSON.stringify(SYNC)})`);
  const [sent] = await p.asked('void applySync()');
  await sent.reply({ running: true, job: JOB });
  const [r] = (await p.asked(() => p.timers.splice(0).filter((x) => x.ms === 2000).forEach((x) => x.f()))).filter((x) => x.path === '/api/pair/job');
  await r.reply({ job: null, now: 1790000200 });
  assert.match(p.$('syncResult').innerHTML, /alert warn/);
  assert.doesNotMatch(p.$('syncResult').innerHTML, /alert ok|has the same list/);
});

/* ================= 1.19.0: the same on both ================= */
const partOf = (id, more) => ({ id, title: { en: `Part ${id}`, fa: id }, on: false, things: 1, apart: [], unsent: 0, state: 'off', trouble: null, last: null, ...more });
const SAME_CARD = { paired: true, peer: 'BRAVO', here: 'ALPHA', parts: ['groups', 'accounts', 'limits'].map((id) => partOf(id)), left_out: [], limits: [{ key: 'limits/log_days', name: { en: 'Days of the log', fa: 'x' } }],
  ok_at: null, error: null, older: false, not_now: null, never: { en: 'ping targets', fa: 'x' }, min_version: '1.19.0', clocks: 0, allow: { here: ['192.0.2.7'], there: [] }, replaced: [] };
const LOOK = { token: 'tk', parts: [
  { id: 'groups', title: { en: 'Part groups', fa: 'x' }, here: 2, there: 0, same: 0, rows: [
    { key: 'shooter', name: { en: 'group <shooter>', fa: 'x' }, here: { en: 'game', fa: 'x' }, there: null, both: { en: 'game', fa: 'x' }, secret: false }] },
  { id: 'accounts', title: { en: 'Part accounts', fa: 'x' }, here: 3, there: 3, same: 3, rows: [] }] };
const samePage = (more) => { const p = real(); p.run(`LANG = 'en'; TAB = 'pair'; SA = ${JSON.stringify({ ...SAME_CARD, ...more })}; drawSame()`); return p; };

test('the card says for each part what it holds, how it is, and what never goes over', () => {
  const p = samePage({ parts: [partOf('groups', { on: true, state: 'differs', apart: [{ key: 'groups/x', name: { en: 'group <x>', fa: 'x' }, why: null, held: true }] }),
    partOf('accounts', { on: true, state: 'waiting' }), partOf('limits', { on: true, state: 'same', last: { at: 1790000000, by: 'sara', on: 'BRAVO' } })] });
  const rows = p.$('saList').querySelectorAll('tr').slice(1).map((r) => inWords(r.innerHTML));
  assert.match(rows[0], /kinds, pins.*1 different.*/);
  assert.match(rows[0], /group &lt;x&gt;/);
  assert.match(rows[1], /waiting for the other server/);
  assert.match(rows[2], /the same.*sara · BRAVO/);
  assert.match(p.$('saMore').innerHTML, /ping targets/);
  assert.match(p.$('saMore').innerHTML, /192\.0\.2\.7/);
  assert.match(inWords(samePage({ paired: false, parts: [] }).$('saState').innerHTML), /Pair them first/);
  assert.match(samePage({ older: true }).$('saState').innerHTML, /1\.19\.0/);
});

test('a tick changes nothing before somebody has seen what comes out and has chosen', async () => {
  const p = samePage();
  const box = p.$('saList').querySelector('[data-sa-part="groups"]');
  box.checked = true;
  const [look] = await p.asked(() => { p.$('saCard').append(p.$('saList'), p.$('saLook'), p.$('saMore')); box.fire('change'); });
  assert.deepEqual([look.path, JSON.parse(look.body)], ['/api/same/look', { parts: ['groups'] }]);
  assert.equal(box.checked, false, 'the card says what is');
  await look.reply(LOOK);
  const how = (w) => p.$('saLook').querySelector(`input[data-sa-how="groups"][value="${w}"]`);
  /* On a phone each row is a card: every column says there what it is. */
  assert.match(p.$('saLook').innerHTML, /<table class="t cards sa-look">/);
  for (const row of p.$('saLook').innerHTML.match(/<tr><td class="name">[^]*?<\/tr>/g)) assert.equal(row.match(/<td data-l="[^"]+">/g).length, 3);
  assert.ok(how('both').hasAttribute('checked'), 'nothing is taken away from either');
  assert.doesNotMatch(p.$('saLook').innerHTML, /<shooter>|alert warn/);
  how('there').fire('change');
  assert.match(inWords(p.$('saLook').innerHTML), /1 .*(removed|gone|lost)/i);
  const [r] = await click(p, 'saLook', '[data-sa="go"]');
  assert.deepEqual([r.path, JSON.parse(r.body)], ['/api/same/choose', { token: 'tk', how: { groups: 'there', accounts: 'both' }, skip: [] }]);
  assert.ok(p.$('saLook').querySelector('[data-sa="go"]').hasAttribute('disabled'), 'not twice');
  await r.reply({ same: { ...SAME_CARD, parts: SAME_CARD.parts.map((x) => (x.id === 'groups' ? { ...x, on: true, state: 'same' } : x)) } });
  assert.equal(p.$('saLook').innerHTML, '');
  assert.ok(p.$('saList').querySelector('[data-sa-part="groups"]').hasAttribute('checked'));
});

test('a part is switched off after a question, and what was replaced can be put back', async () => {
  const p = samePage({ parts: [partOf('groups', { on: true, state: 'same' })],
    replaced: [{ id: 'r1', ts: 1790000000, part: { en: 'Groups', fa: 'x' }, name: { en: 'shooter', fa: 'x' }, why: 'later', was: { en: 'a <game>', fa: 'x' }, by: 'sara', on: 'ALPHA', new_by: 'omid', new_on: 'BRAVO' }] });
  p.$('saCard').append(p.$('saList'), p.$('saMore'));
  assert.match(inWords(p.$('saMore').innerHTML), /a &lt;game&gt;.*sara.*ALPHA.*omid.*BRAVO/);
  const [back] = await click(p, 'saMore', '[data-sa="back"]');
  assert.deepEqual([back.path, JSON.parse(back.body)], ['/api/same/put-back', { id: 'r1' }]);
  const box = p.$('saList').querySelector('[data-sa-part="groups"]');
  box.checked = false;
  assert.deepEqual(await p.asked(() => box.fire('change')), []);
  const [off] = await p.asked(() => p.$('saAsk').querySelector('form').fire('submit'));
  assert.deepEqual([off.path, JSON.parse(off.body)], ['/api/same/off', { part: 'groups' }]);
});

test('this server can stay out of it, and the box says what is, also when that fails', async () => {
  const p = samePage({ accepts: true });
  p.$('saCard').append(p.$('saList'));
  const box = () => p.$('saList').querySelector('#saAccept');
  assert.ok(box().hasAttribute('checked'));
  const flip = () => p.asked(() => { box().checked = false; box().fire('change'); });
  const [bad] = await flip();
  assert.deepEqual([bad.path, JSON.parse(bad.body)], ['/api/settings/peer/same', { accept: false }]);
  await bad.reply({ detail: { en: 'The file <x> cannot be written', fa: 'x' } }, 409);
  assert.equal(box().checked, true);
  assert.match(p.$('saOut').innerHTML, /alert error[^]*&lt;x&gt;/);
  const [ok] = await flip();
  await ok.reply({ ...SAME_CARD, accepts: false, not_now: { en: 'ALPHA does not let <it>', fa: 'x' } });
  assert.ok(!box().hasAttribute('checked'));
  assert.match(p.$('saState').innerHTML, /ALPHA does not let &lt;it&gt;/);
});

test('a fold that is open stays open when the card is drawn again', () => {
  const p = samePage();
  p.$('saMore').querySelector('details[data-row-id="allow"]').open = true;
  p.run("SA.allow.there = ['192.0.2.8']; drawSame()");
  assert.match(p.$('saMore').innerHTML, /192\.0\.2\.8/);
  assert.equal(p.$('saMore').querySelector('details[data-row-id="allow"]').open, true);
});

/* ================= 1.19.0: the other dashboard's version ================= */
const updatePage = (d) => {
  const p = real();
  p.run(`LANG = 'en'; TAB = 'pair'; SET = ${JSON.stringify({ ...SETTINGS, peer: { ...PAIRED, name: 'BRAVO' } })}; PU = ${JSON.stringify({ here: '1.19.0', there: '1.18.0', older: true, can: true, why: null, pending: false, run: null, accepts_here: true, ...d })}; drawPeerUpdate()`);
  return p;
};
test('the other dashboard is updated to the version that runs here, after a question', async () => {
  const p = updatePage();
  assert.match(inWords(p.$('puBox').innerHTML), /Update BRAVO to 1\.19\.0/);
  assert.deepEqual(await click(p, 'puBox', '#puGo'), []);
  const [r, more] = await p.asked(() => p.$('puAsk').querySelector('form').fire('submit'));
  assert.equal(more, undefined);
  assert.deepEqual([r.path, JSON.parse(r.body)], ['/api/peer/update', { version: '1.19.0' }]);
  await r.reply({ run: { version: '1.19.0', running: true, stage: 'download', result: null } });
  assert.doesNotMatch(p.$('puBox').innerHTML, /id="puGo"/, 'not twice');
  assert.match(p.$('puBox').innerHTML, /alert info/);
});

test('one that is as new, or does not accept it, has no button and says why', () => {
  assert.doesNotMatch(updatePage({ there: '1.19.0', older: false, can: false }).$('puBox').innerHTML, /puGo/);
  const p = updatePage({ can: false, why: { en: 'BRAVO does <not>', fa: 'x' } });
  assert.doesNotMatch(p.$('puBox').innerHTML, /id="puGo"/);
  assert.match(p.$('puBox').innerHTML, /does &lt;not&gt;/);
});

/* ================= 1.20.0: what the review of 1.19.0 found ================= */
test('only the rows of the topics that were changed are saved', () => {
  const p = telegramPage();
  typeIn(topicOf(p, 'services'), '77');
  assert.equal(JSON.stringify(p.run('tgChanged().body')), '{"kinds":{"services":{"topic":"77","chat":""}}}');
});

test('what is typed while Telegram is saved or topics are made is kept', async () => {
  const p = telegramPage();
  typeIn(p.$('tgZone'), 'Europe/Berlin');
  const [r] = await p.asked(() => p.$('tgSet').fire('click'));
  typeIn(p.$('tgZone'), 'Asia/Dubai');
  typeIn(topicOf(p, 'services'), '8');
  await r.reply({ ...TG, how: { ...TG.how, zone: 'Europe/Berlin' } });
  assert.deepEqual([p.$('tgZone').value, topicOf(p, 'services').value], ['Asia/Dubai', '8']);
  assert.match(p.$('tgDirty').textContent, /Not saved yet/);
  p.$('tgUndo').fire('click');
  assert.equal(p.$('tgZone').value, 'Europe/Berlin');

  p.$('tgMake').fire('click');
  const [m] = await p.asked(() => p.$('tgAsk').querySelector('form').fire('submit'));
  assert.equal(m.path, '/api/settings/telegram/topics');
  typeIn(p.$('tgLink'), 'https:' + '//dns.example.com');
  assert.ok(p.$('tgSet').disabled && p.$('tgTest').disabled, 'one thing at a time');
  assert.deepEqual(await p.asked(() => p.$('tgSet').fire('click')), []);
  await m.reply({ ...TG, kinds: { ...TG.kinds, services: { chat: '', topic: 12 } }, missing: [], made: [{ row: 'services', name: 'Services', ok: true, topic: 12, why: null }] });
  assert.equal(topicOf(p, 'services').value, '12');
  assert.equal(p.$('tgLink').value, 'https:' + '//dns.example.com');
  assert.ok(!p.$('tgSet').disabled);
});

test('an answer from before a save is not shown over it', async () => {
  const p = telegramPage();
  const [old] = await p.asked('loadTelegram()');
  typeIn(topicOf(p, 'default'), '77');
  const [r] = await p.asked(() => p.$('tgSet').fire('click'));
  await r.reply({ ...TG, topic: 77 });
  await old.reply(TG);
  assert.equal(topicOf(p, 'default').value, '77');

  const s = samePage({ parts: [partOf('groups', { on: true, state: 'same' })] });
  const [was] = await s.asked('loadSame()');
  const [off] = await s.asked("sameDo('off', { part: 'groups' }, () => 'x')");
  await off.reply({ same: { ...SAME_CARD, parts: [partOf('groups', { on: false, state: 'off' })] } });
  await was.reply({ ...SAME_CARD, parts: [partOf('groups', { on: true, state: 'same' })] });
  assert.equal(s.run('SA.parts[0].on'), false);
});

test('"all" in the table of grades is all that it shows', () => {
  const p = telegramPage();
  typeIn(p.$('tgFind'), 'console');
  const all = p.$('tgGrades').querySelector('[data-tg-all="services"][data-grade="1"]');
  assert.match(all.getAttribute('title'), /the 1 shown here/);
  all.fire('click');
  assert.equal(JSON.stringify(p.run('tgChanged().body')), '{"how":{"grades":{"console":1}}}');
});

test('the form of Telegram waits for what is saved', async () => {
  const p = telegramPage();
  p.run('SY.tg = null; TG_FILLED = null');
  typeIn(p.$('tgZone'), 'Asia/Dubai');
  typeIn(p.$('tgFind'), 'x');
  for (const id of ['tgTest', 'tgMake', 'tgSet', 'tgUndo', 'tgReset']) assert.deepEqual(await p.asked(() => p.$(id).fire('click')), [], id);
  assert.equal(p.run('TG_BUSY'), false);
});

test('a link by name is not said to be of another group than a number', () => {
  const p = telegramPage(), topic = topicOf(p, 'critical'), link = (g) => `https:${'//'}t.me/${g}/7/12`;
  typeIn(topic, link('made_up_group'));
  assert.equal(topic.value, '7');
  assert.match(p.$('tgTopicSays').textContent, /If that is the group/);
  typeIn(topic, link('c/999999999'));
  assert.equal(topic.value, '');
  assert.match(p.$('tgTopicSays').textContent, /another group/);
});

test('the version of the other dashboard is asked for again if it could not be read', async () => {
  const p = samePage();
  p.run("SET = { peer: { method: 'api', name: 'BRAVO' } }");
  const [r] = await p.asked('loadPeerUpdate()');
  const before = p.timers.length;
  await r.reply({ detail: 'no luck' }, 500);
  assert.match(p.$('puBox').innerHTML, /no luck/);
  assert.equal(p.timers.length, before + 1);
});

test('what the other server has not taken yet is said on the card', () => {
  const p = samePage({ parts: [partOf('accounts', { on: true, state: 'differs', away: [{ key: 'accounts/user/x', name: { en: 'user <x>', fa: 'x' }, why: { en: 'BRAVO has not taken it yet', fa: 'x' } }] })] });
  assert.match(p.$('saList').innerHTML, /user &lt;x&gt;[^]*BRAVO has not taken it yet/);
});

/* ================= both servers in one view (1.20.0) ================= */

const PAIR = { paired: true, here: 'ALPHA', there: 'BRAVO', can: true, looking: false, version: '1.20.0', min_version: '1.20.0', clocks: 0,
  how: { name: 'BRAVO', ok_at: Date.UTC(2026, 11, 18, 12) / 1000 - 8, since: null, why: null, updating: false, list_same: true, same: 5, parts: 6 } };
const saidOf = (state, more) => ({ both: { state, q: {}, own: true, here: 'ALPHA', there: 'BRAVO', why: null, code: '', since: null, ok_at: null, again: null,
  ahead: 0, lists: true, names: true, disputed: 0, progress: { here: null, there: null }, ...more } });
const OFF = { en: 'It cannot be reached: <refused>', fa: 'x' };
/** A page of ALPHA, paired with BRAVO. `both`: what was chosen the last time. */
async function pairOfPages(both = true, opts = {}) {
  const kept = both ? { sd_both: '1' } : {}, p = openPage({ dom: true, kept, ...opts });
  p.kept = kept;
  p.run("LANG = 'en'");
  const first = p.opening.find((r) => r.path === '/api/both');
  await first.reply({ ...PAIR, ...opts.pair });
  p.line = () => p.$('bothLine');
  p.says = () => p.line().textContent.replace(/\s+/g, ' ').trim();
  p.press = (what) => p.asked(() => p.line().querySelector(`[data-bo-do="${what}"]`).fire('click'));
  /* As a page asks: `got` holds everything that it was given to show. */
  p.run('var got = []; var ask = (slot, name, q, more) => void bothRead(slot, name, q, { tab: BOTH_TAB, soon: (x) => got.push(x), ...more }).then((x) => got.push(x), (e) => got.push({ error: e.message }))');
  p.got = () => JSON.parse(p.run('JSON.stringify(got.map((x) => x.n ?? x.error))'));
  p.tick = () => p.asked(() => p.timers.splice(0).forEach((x) => x.f()));
  return p;
}

test('"This server" asks for nothing of both but whether there is a pair', async () => {
  const p = await pairOfPages(false);
  assert.deepEqual(p.opening.filter((r) => /both/.test(r.path)).map((r) => [r.method, r.path]), [['GET', '/api/both']]);
  for (const tab of ['feed', 'traffic', 'usage', 'groups', 'unusual', 'events', 'debug', 'overview']) {
    const asked = await p.asked(`showTab('${tab}')`);
    assert.deepEqual(asked.filter((r) => /both/.test(r.path)), [], tab);
  }
  assert.equal(p.says(), '');
  assert.ok(!p.document.body.classList.contains('shows-both'));
  assert.equal(p.run("srvTag({}) + srvCell({ seq: 1 }) + srvFold({}, 'x') + srvRows({}, 'x', () => 'y') + bySaid({}, () => 'y')"), '');
});

test('the choice is there for a pair that can, and stays what it was', async () => {
  const p = await pairOfPages(false);
  const seg = p.$('bothSeg');
  assert.ok(!seg.classList.contains('hidden'));
  assert.match(seg.innerHTML, /title="Only [^"]*ALPHA/);
  assert.match(seg.innerHTML, /title="[^"]*ALPHA[^"]* and [^"]*BRAVO/);
  const asked = await p.asked(() => seg.querySelector('[data-bo="1"]').fire('click'));
  assert.equal(p.kept.sd_both, '1');
  assert.ok(asked.some((r) => r.path === '/api/both/first' && r.method === 'POST'));
  assert.ok(!asked.some((r) => r.path === '/api/overview'));
  /* Back again: this server's own routes. */
  const back = await p.asked(() => seg.querySelector('[data-bo="0"]').fire('click'));
  assert.equal(p.kept.sd_both, '0');
  assert.ok(back.some((r) => r.path === '/api/overview'));
  assert.ok(!back.some((r) => r.path.startsWith('/api/both/') && !r.path.endsWith('/stop')));

  for (const pair of [{ paired: false, can: false, there: '', how: null }, { can: false, version: '1.19.0' }]) {
    const q = await pairOfPages(false, { pair });
    assert.ok(q.$('bothSeg').classList.contains('hidden'), JSON.stringify(pair));
  }
});

test('a link that says "both" shows both', () => {
  const p = openPage();
  assert.equal(p.run('bothOn()'), false);
  assert.equal(p.run("/[?&]both\\b/.test('?both')"), true);
  assert.match(readFileSync(new URL('both.js', STATIC), 'utf8'), /if \(\/\[\?&\]both\\b\/\.test\(String\(location\.search \|\| ''\)\)\) BOTH_WANT = true;/);
});

test("this server's part is shown at once, and it says that the other's is missing", async () => {
  const p = await pairOfPages();
  const [r] = await p.asked("ask('x', 'traffic', { hours: 6 })");
  assert.deepEqual([r.method, r.path, JSON.parse(r.body)], ['POST', '/api/both/traffic', { q: { hours: 6 }, wait: false, press: false }]);
  await r.reply({ n: 1, ...saidOf('coming', { q: { hours: 6, users: true } }) });
  assert.deepEqual(p.got(), [1]);
  assert.match(p.says(), /BRAVO is still coming\. Shown so far: only ALPHA\./);
  assert.doesNotMatch(p.says(), /ALPHA \+ BRAVO/);
  /* The rest is asked for with the question as it was understood. */
  const [w] = await p.tick();
  assert.deepEqual(JSON.parse(w.body), { q: { hours: 6, users: true }, wait: true, press: false });
  await w.reply({ n: 3, ...saidOf('both') });
  assert.deepEqual(p.got(), [1, 3]);
  assert.match(p.says(), /Both servers ALPHA \+ BRAVO/);
  assert.ok(p.line().className.includes('both-ok'));
});

test('a sum that is there does not go down to a half while it is asked for again', async () => {
  const p = await pairOfPages();
  await (await p.asked("ask('x', 'feed', {}, { poll: true })"))[0].reply({ n: 3, ...saidOf('both') });
  const [r] = await p.asked("ask('x', 'feed', {}, { poll: true })");
  await r.reply({ n: 1, ...saidOf('coming') });
  assert.deepEqual(p.got(), [3]);
  assert.match(p.says(), /ALPHA \+ BRAVO/);
  /* But once the other is gone the half is shown, and said to be one. */
  await (await p.tick())[0].reply({ n: 1, ...saidOf('missing', { why: OFF, code: 'off', since: 1797595200, again: 20 }) });
  assert.deepEqual(p.got(), [3, 1]);
  assert.match(p.says(), /BRAVO is missing: It cannot be reached: <refused>\. Since \S+\. Shown is only ALPHA\./);
  assert.doesNotMatch(p.line().innerHTML, /<refused>/);
  assert.ok(p.line().className.includes('both-warn'));
  const again = await p.press('again');
  assert.deepEqual([again[0].method, again[0].path], ['POST', '/api/both-again']);
});

test('what is dear for the other server is asked only after a yes, and that once', async () => {
  const p = await pairOfPages();
  const [r] = await p.asked("ask('x', 'traffic', { hours: 168 })");
  await r.reply({ n: 1, ...saidOf('press', { q: { hours: 168 } }) });
  assert.deepEqual(p.got(), [1]);
  assert.match(p.says(), /Shown is only ALPHA\. For this BRAVO has to read a lot\. It can take a while\. Ask BRAVO too/);
  await p.press('press');
  const [yes] = await p.asked("ask('x', 'traffic', { hours: 168 })");
  assert.equal(JSON.parse(yes.body).press, true);
  await yes.reply({ n: 3, ...saidOf('both') });
  /* The yes was for that range. */
  const [other] = await p.asked("ask('x', 'traffic', { hours: 336 })");
  assert.equal(JSON.parse(other.body).press, false);
});

test('what takes long can be cancelled, on both servers, and what is there stays', async () => {
  const p = await pairOfPages();
  const [r] = await p.asked("ask('x', 'logs', { view: 'ip' })");
  await r.reply({ n: 1, ...saidOf('coming', { q: { view: 'ip', t0: 5 }, progress: { here: null, there: [2, 7] } }) });
  assert.equal(p.line().querySelector('[data-bo-do="stop"]'), null);
  p.later(4000);
  const [w] = await p.tick();
  assert.match(p.says(), /2 of 7/);
  const [stop] = await p.press('stop');
  assert.deepEqual([stop.path, JSON.parse(stop.body)], ['/api/both/logs/stop', { q: { view: 'ip', t0: 5 } }]);
  await w.reply({ n: 1, ...saidOf('missing', { code: 'gone', why: OFF }) });
  assert.deepEqual(p.got(), [1, 1]);
  assert.match(p.says(), /You cancelled BRAVO\. Shown is only ALPHA\./);
});

test('another question for the same place gives up the one before', async () => {
  const p = await pairOfPages();
  const [slow] = await p.asked("ask('x', 'traffic', { hours: 6 })");
  await slow.reply({ n: 1, ...saidOf('coming', { q: { hours: 6 } }) });
  const [w] = await p.tick();
  const asked = await p.asked("ask('x', 'traffic', { hours: 24 })");
  assert.deepEqual(asked.map((x) => x.path), ['/api/both/traffic/stop', '/api/both/traffic']);
  await asked[1].reply({ n: 24, ...saidOf('both') });
  await w.reply({ n: 6, ...saidOf('both') });
  assert.deepEqual(p.got(), [1, 24]);
});

test('a page that shows one server says so, whatever was chosen', async () => {
  const p = await pairOfPages();
  p.$('tab-health');
  p.run("bothTab('health', 'Health')");
  assert.equal(p.says(), 'Health: only this server ALPHA');
  assert.ok(p.line().className.includes('both-only'));
  p.run("bothTab('traffic')");
  assert.match(p.says(), /ALPHA \+ BRAVO/);
});

test('nothing is asked for a panel that nobody looks at', async () => {
  const p = await pairOfPages();
  p.run("bothTab('usage')");
  assert.deepEqual(await p.asked("ask('y', 'traffic', { hours: 6 }, { tab: 'traffic' })"), []);
  const [r] = await p.asked("bothTab('traffic')");
  assert.equal(r.path, '/api/both/traffic');
});

test('what else is to be known of a sum: clocks, lists, names', async () => {
  const p = await pairOfPages(true, { body: { role: 'operator' } });
  await (await p.asked("ask('x', 'traffic', {})"))[0].reply({ n: 3, ...saidOf('both', { ahead: 300, lists: false, names: false, disputed: 2 }) });
  assert.match(p.says(), /The clock of BRAVO is 5 min ahead/);
  assert.match(p.says(), /domain lists or their groups are not the same/);
  assert.match(p.line().innerHTML, /href="#peer"/);
  assert.match(p.says(), /BRAVO does not say the names/);
  assert.match(p.says(), /For 2 addresses the two servers name different users: not certain/);
});

test('the name of a server is text, wherever it stands', async () => {
  const name = '<img src=x>';
  const p = await pairOfPages(true, { pair: { there: name, how: { ...PAIR.how, name } } });
  await (await p.asked("ask('x', 'traffic', {})"))[0].reply({ n: 1, ...saidOf('missing', { why: OFF, there: name }) });
  const by = JSON.stringify({ by: [{ server: 'ALPHA', here: true, n: 1 }, { server: name, here: false, n: 2 }] });
  const html = p.line().innerHTML + p.$('bothSeg').innerHTML + p.run('pairLine()')
    + p.run(`srvTag({ server: ${JSON.stringify(name)} }) + srvTags(${by}) + srvFold(${by}, 'k') + srvRows(${by}, 'k', (x) => x.n) + esc(bySaid(${by}, (x) => x.n))`);
  assert.doesNotMatch(html, /<img/);
  assert.match(html, /&lt;img/);
});

test('a row of both opens to the share of each server', () => {
  const p = openPage();
  p.run("LANG = 'en'; BOTH = { here: 'ALPHA' }");
  const by = "{ by: [{ server: 'ALPHA', here: true, n: 1 }, { server: 'BRAVO', here: false, n: 2 }] }";
  assert.match(p.run(`srvFold(${by}, 'k')`), /data-who-open="k srv" aria-expanded="false"[^>]*>2 servers</);
  const rows = p.run(`srvRows(${by}, 'k', (x) => '<td>' + x.n + '</td>')`);
  assert.match(rows, /class="who-sub srv-sub hidden" data-who-of="k srv"[^]*ALPHA[^]*<td>1<[^]*BRAVO[^]*<td>2</);
  /* Only one of them has any: its name, and nothing to open. */
  const one = "{ by: [{ server: 'BRAVO', here: false, n: 2 }] }";
  assert.match(p.run(`srvFold(${one}, 'k')`), /^ <span class="tag srv"><bdi>BRAVO/);
  assert.equal(p.run(`srvRows(${one}, 'k', () => 'x')`), '');
});

test('in both the live rows are one list by time, each with its server', async () => {
  const p = await pairOfPages();
  p.run("bothTab('feed'); TAB = 'feed'; feedRows.push({ seq: 1, ts: 100, time: 'a', client_ip: '192.0.2.1', sni: 'a.example', source: 'https' }, { seq: 2, ts: 300, time: 'c', client_ip: '192.0.2.1', sni: 'c.example', source: 'https' })");
  const [r] = await p.asked('loadThere()');
  assert.equal(r.path, '/api/both/feed');
  await r.reply({ rows: [{ seq: 1, ts: 200, server: 'BRAVO', here: false, time: 'x', client_ip: '192.0.2.2', sni: 'b.example', source: 'https' },
    { seq: 1, ts: 100, server: 'ALPHA', here: true, time: 'a', client_ip: '192.0.2.1', sni: 'a.example', source: 'https' }], seq: 0, total: 0, ...saidOf('both') });
  assert.equal(p.run('feedAll().map((r) => r.sni).join()'), 'a.example,b.example,c.example');
  const rows = p.$('feedBody').innerHTML;
  assert.ok(rows.indexOf('c.example') < rows.indexOf('b.example') && rows.indexOf('b.example') < rows.indexOf('a.example'));
  assert.match(rows, /<td class="srv-td"><span class="tag srv"><bdi>BRAVO/);
  /* The same rows again are not there twice; emptied is empty. */
  const [again] = await p.asked('loadThere()');
  await again.reply({ rows: [{ seq: 1, ts: 200, server: 'BRAVO', here: false, time: 'x', client_ip: '192.0.2.2', sni: 'b.example' }], ...saidOf('both') });
  assert.equal(p.run('feedAll().length'), 3);
  await p.asked(() => p.$('fClear').fire('click'));
  assert.equal(p.run('feedAll().length'), 0);
});

test("a problem of the other server is acknowledged there, and the badge counts this one's", async () => {
  const p = await pairOfPages();
  const event = (id, here, more) => ({ id, here, server: here ? 'ALPHA' : 'BRAVO', severity: 'critical', fingerprint: `health:${id}`, subject: 's', started_at: 1797595200, detail: 'd', ...more });
  p.run(`EVENTS = ${JSON.stringify({ enabled: true, open: [event(1, true), event(2, false)], events: [event(1, true), event(2, false)],
    planned_by: [{ server: 'ALPHA', here: true, planned: null }, { server: 'BRAVO', here: false, planned: { until: 1797598800, reason: '<b>move' } }] })}; renderEvents()`);
  const open = p.$('evOpen');
  assert.equal(open.querySelectorAll('.problem-row').length, 2);
  assert.equal(open.querySelectorAll('button').filter((b) => b.textContent === 'Acknowledge').length, 1);
  assert.match(open.innerHTML, /BRAVO[^]*Planned work until[^]*&lt;b&gt;move/);
  p.run('updateEventBadge(EVENTS.open)');
  assert.equal(p.$('eventsCount').textContent, '1');
  assert.match(p.$('eventsBtn').title, /Only \S*ALPHA/);
});

test('a search of the logs of both: own rows at once, the next page and the file by the question as it was understood', async () => {
  const L = openLogs();
  L.run("BOTH_WANT = true; BOTH_TAB = 'logs'");
  await L.requests.find((r) => r.path === '/api/both').reply(PAIR);
  await L.open('logs/ip/192.0.2.10');
  const posts = (path) => L.requests.filter((r) => r.path === path);
  const res = (rows, more) => ({ view: 'rows', rows, rows_total: 900, total: 900, offset: 0, notes: [], warnings: [], days: [], archived: [], missing: [], summary: [], next: { offset: 500, after: 'k' }, prev: null, ...more });
  const row = (server, name) => ({ t: 1797595200, when: '2026-12-18 12:00', ip: '192.0.2.10', kind: 'dns', name, type: 'A', rcode: 'NOERROR', proxied: true, count: 1, server });
  const q = { view: 'ip', ip: '192.0.2.10', t0: 1, t1: 2, offset: 0 };
  assert.equal(posts('/api/activity/search').length, 0);
  await posts('/api/both/logs')[0].reply({ ...res([row('ALPHA', 'one.example')]), ...saidOf('coming', { q }) });
  assert.match(L.$('lgOut').innerHTML, /one\.example/);
  L.timers.splice(0).forEach((x) => x.f());
  await L.settle();
  assert.deepEqual(posts('/api/both/logs')[1].body, { q, wait: true, press: false });
  await posts('/api/both/logs')[1].reply({ ...res([row('ALPHA', 'one.example'), row('BRAVO', 'two.example')]), ...saidOf('both', { q }) });
  assert.match(L.$('lgOut').innerHTML, /<th>server<\/th>[^]*two\.example/);
  assert.match(L.$('lgOut').innerHTML, /<td class="srv-td"><span class="tag srv"><bdi>BRAVO/);
  await L.press({ lgPage: 'next' }, '#lgOut');
  assert.deepEqual(posts('/api/both/logs')[2].body.q, { ...q, offset: 500, after: 'k' });
  await posts('/api/both/logs')[2].reply({ ...res([row('BRAVO', 'three.example')], { offset: 500 }), ...saidOf('both', { q: { ...q, offset: 500 } }) });
  await L.press({ lgCsv: '' }, '#lgOut');
  assert.deepEqual(posts('/api/both/logs-export')[0].body, { q: { ...q, offset: 500 }, wait: false, press: true });
});

test('with both a name goes over in the body, never in a path', async () => {
  const p = await pairOfPages();
  const asked = await p.asked("NAMES = NAMES || {}; void askTraffic(24, 'user:made-up', { slot: 'tr', tab: BOTH_TAB, soon: () => {} }).catch(() => {}); void findUser('made-up', 14).catch(() => {}); void whoAsk([['192.0.2.1', 1, 2]]).catch(() => {})");
  assert.ok(asked.length >= 2);
  for (const r of asked) {
    assert.doesNotMatch(r.path, /made-up|192\.0\.2/);
    assert.equal(r.method, 'POST');
  }
});

test('the first page says how the other server is, for whatever is chosen', async () => {
  const p = await pairOfPages(false);
  p.run("OV_ERROR = ''; drawComponents()");
  assert.match(p.$('ovPair').textContent, /BRAVO answered 8 s ago · version \S*1\.20\.0\S* · settings not the same in 1 parts · domain list the same/);
  assert.match(p.$('ovPair').innerHTML, /href="#pair"[^]*href="#peer"/);
  p.run(`BOTH = ${JSON.stringify({ ...PAIR, can: false, version: '1.19.0', how: { ...PAIR.how, why: OFF } })}; drawComponents()`);
  assert.match(p.$('ovPair').textContent, /does not answer: It cannot be reached: <refused> · version \S*1\.19\.0\S* \(both in one view needs/);
  /* It answers, and does not want to be shown: that is not "does not answer". */
  p.run(`BOTH = ${JSON.stringify({ ...PAIR, how: { ...PAIR.how, why: OFF, closed: true } })}; drawComponents()`);
  assert.match(p.$('ovPair').textContent, /BRAVO does not let its data be shown here · version/);
});

test('numbers of both: added, or beside each other, and how each came about', async () => {
  const p = await pairOfPages();
  const by = (a, b) => [{ server: 'ALPHA', here: true, n: a }, { server: 'BRAVO', here: false, n: b }];
  p.run(`OV_ERROR = ''; OV_AT = Date.now() / 1000; OV = { now: { users: { n: 9, what: 'addresses', change: null, by: ${JSON.stringify(by(6, 7))} }, conns: { n: 30, failed: 3, change: 0, by: ${JSON.stringify(by(10, 20))} },
    dns: { n: 500, about: true, cached: null, change: null, by: ${JSON.stringify(by(200, 300))} }, net: { n: null, peak: null, by: ${JSON.stringify(by(2e6, 5e6))} } } }; drawNumbers()`);
  const cards = p.$('nums').innerHTML;
  assert.match(cards, /a user who is on both counted once[^"]*ALPHA\S* 6, \S*BRAVO\S* 7/i);
  assert.match(p.$('nums').textContent, /≈ 500/);
  /* The two speeds: a line for each server, with its name whole in the title. */
  assert.match(cards, /num-of"><span><bdi>ALPHA<\/bdi><\/span> <em>16<\/em><\/span><span class="num-of"><span><bdi>BRAVO<\/bdi><\/span> <em>40</);
  assert.doesNotMatch(cards, / \| /);
  assert.match(cards, /Of two moments, so they are not added up/);
  /* One of the two alone is never shown as if it were the sum. */
  p.run(`OV.now.dns = { n: 200, about: true, missing: true, cached: null, change: null, by: ${JSON.stringify(by(200, null))} }; drawNumbers()`);
  assert.match(p.$('nums').innerHTML, /only \S*ALPHA/);
});

test('the same trouble on both is one problem, with both beside it', async () => {
  const p = await pairOfPages();
  const f = (server, detail, severity = 'warning') => ({ server, severity, subject: 'disk', short: null, parts: [], detail: { en: detail, fa: detail } });
  const first = (...by) => p.run(`LANG = 'en'; OV_ERROR = ''; OV_AT = Date.now() / 1000; OV = ${JSON.stringify({ failing: [], window_minutes: 15,
    server: { level: 'warn', findings: [{ id: 'disk', ...by[0], by }], by: [] }, proxy: { level: 'ok', findings: [], conns: 9, problems: 0 } })}; drawProblems(); ovAnswers()[2]`);
  const a = first(f('ALPHA', 'The disk is at 91%.'), f('BRAVO', 'The disk is at 91%.'));
  assert.equal(a.word, p.run("t('ov.problem1')"));
  assert.equal(a.srv, 'both');
  const row = () => p.$('ovProblems').innerHTML;
  assert.equal(row().split('problem-row').length, 2);
  assert.match(row(), /ALPHA<\/bdi><\/span> <span class="tag srv"><bdi>BRAVO/);
  assert.equal(row().split('The disk is at 91%.').length, 2);      // said once
  first(f('ALPHA', 'The disk is at 91%.'), f('BRAVO', 'The disk is at 99%.'));
  assert.match(row(), /ALPHA<\/bdi><\/span> <p>The disk is at 91%[^]*BRAVO<\/bdi><\/span> <p>The disk is at 99%/);
});

test('what only the other server has is changed there', async () => {
  const p = samePage({ shows: true });
  const box = p.$('saShows');
  assert.ok(box.checked || /id="saShows" checked/.test(p.$('saList').innerHTML));
  p.run("GT = { tests: [], every: 300, max: 12 }; GT_BOTH = { tests: [{ id: 'z', here: false, server: 'BRAVO', label: 'there', sni: 'a.example', port: 443, kind: 'tls', state: 'ok', ms: 5, by: [] }] }; drawTests()");
  assert.match(p.$('gtList').innerHTML, /BRAVO[^]*there/);
  assert.doesNotMatch(p.$('gtList').innerHTML, /data-gt-remove|data-gt-del/);
});

test('words that speak of this server speak of both, and of this one again', async () => {
  const p = await pairOfPages();
  p.document.body.innerHTML += '<h2 id="w" data-i18n="gu.downs" data-bo-word="downs"></h2>';
  p.run('drawBoth()');
  assert.equal(p.$('w').textContent, 'Biggest downloads through both servers');
  p.run('BOTH_WANT = false; drawBoth()');
  assert.equal(p.$('w').textContent, 'Biggest downloads through this server');
});

test('what the other server answers changes at once what is said of the pair', async () => {
  const p = await pairOfPages();
  p.later(6000);
  const [r] = await p.asked("ask('x', 'traffic', {})");
  const more = await p.asked(() => r.reply({ n: 1, ...saidOf('missing', { why: OFF }) }));
  assert.deepEqual(more.map((x) => x.path), ['/api/both']);
});

test('after an error a half is not called the sum, and "Try again" can be pressed again', async () => {
  const p = await pairOfPages();
  const [r] = await p.asked("ask('x', 'traffic', { hours: 6 })");
  assert.match(p.says(), /asked, nothing here yet/);
  await r.reply({ n: 1, ...saidOf('coming') });
  const [w] = await p.tick();
  await w.reply({ detail: 'made-up trouble' }, 503);
  assert.match(p.says(), /BRAVO is missing: made-up trouble\. Shown is only ALPHA\./);
  assert.doesNotMatch(p.says(), /ALPHA \+ BRAVO/);
  assert.deepEqual(p.got(), [1, 1]);
  const button = () => p.line().querySelector('[data-bo-do="again"]');
  const [again] = await p.press('again');
  assert.equal(button().disabled, true);
  await again.reply({ ok: true });
  assert.ok(!button().disabled);
});

test('what comes by another way is a half too when the other one cannot be asked', async () => {
  const p = await pairOfPages();
  p.run("bothTab('feed'); TAB = 'feed'");
  const [r] = await p.asked('loadThere()');
  await r.reply({ detail: 'made-up trouble' }, 502);
  assert.match(p.says(), /BRAVO is missing: made-up trouble/);
});

test('an older sum stays only where the page still shows it', async () => {
  const p = await pairOfPages();
  await (await p.asked("ask('x', 'logs', { a: 1 })"))[0].reply({ n: 3, ...saidOf('both') });
  /* The page has cleared its place: this server's part is worth showing. */
  const [r] = await p.asked("ask('x', 'logs', { a: 1 })");
  await r.reply({ n: 1, ...saidOf('coming') });
  assert.deepEqual(p.got(), [3, 1]);
  assert.match(p.says(), /still coming/);
});

test('a sum is not called a half, nor the other way round', async () => {
  const p = await pairOfPages(), ask = "ask('x', 'traffic', { hours: 168 }, { poll: true })";
  await (await p.asked(ask))[0].reply({ n: 3, ...saidOf('both') });
  await (await p.asked(ask))[0].reply({ n: 1, ...saidOf('missing', { why: OFF, code: 'off' }) });
  /* After the half the sum of before does not come back by itself. */
  await (await p.asked(ask))[0].reply({ n: 2, ...saidOf('press') });
  assert.deepEqual(p.got(), [3, 1, 2]);
  assert.match(p.says(), /Shown is only ALPHA\. For this BRAVO has to read a lot/);

  /* Cancelled while the sum of before is still there. */
  const q = await pairOfPages();
  await (await q.asked("ask('x', 'traffic', {}, { press: true, poll: true })"))[0].reply({ n: 3, ...saidOf('both') });
  await (await q.asked("ask('x', 'traffic', {}, { press: true, poll: true })"))[0].reply({ n: 1, ...saidOf('coming') });
  const [w] = await q.tick();
  await q.asked('bothStop(BOTH_SLOTS.get("x"))');
  await w.reply({ n: 1, ...saidOf('missing', { why: OFF, code: 'gone' }) });
  assert.deepEqual(q.got(), [3, 3]);
  assert.match(q.says(), /ALPHA \+ BRAVO/);
  assert.doesNotMatch(q.says(), /cancelled/);
});

test('what somebody has pressed for can be cancelled, also where it is asked by itself', async () => {
  const p = await pairOfPages();
  const [r] = await p.asked("ask('x', 'traffic', { hours: 168 }, { poll: true, press: true })");
  await r.reply({ n: 1, ...saidOf('coming') });
  p.later(4000);
  await p.tick();
  assert.ok(p.line().querySelector('[data-bo-do="stop"]'));
});

test('another choice ends a file that is on its way, and says so', async () => {
  const p = await pairOfPages();
  const [r] = await p.asked("var ended = null; bothFile('csv', 'usage-export', {}, 'x.csv').then((x) => { ended = 'done'; }, (e) => { ended = e.message; })");
  p.run('bothClear()');
  await r.reply({ rows: 3, ...saidOf('both') });
  assert.equal(p.run('ended'), 'You cancelled it.');
});

test("an answer of the choice before is not shown under the new one", async () => {
  const p = await pairOfPages(false);
  const [r] = await p.asked("showTab('usage'); loadUsage()").then((all) => all.filter((x) => x.path === '/api/usage/table').slice(-1));
  await p.asked("showTab('feed')");
  await p.asked('bothChoose(true)');
  await r.reply({ rows: [], recording: true });
  assert.equal(p.run('UQ.got'), null);
  /* Names: the answer of one server is not kept as that of both. */
  const [n] = await p.asked("NAMES = { ok: 5, loading: false }; BOTH_WANT = false; var named = null; whoAsk(['192.0.2.1 1 2']).then((x) => { named = x; })");
  p.run('BOTH_WANT = true');
  await n.reply({ names: { ok: 5 }, called: {}, who: [{ sure: true, had: [{ user: 'one', start: 1, end: null }] }] });
  assert.equal(p.run('named'), true);
  assert.equal(p.run('WHO.size'), 0);
});

test("with both the badge has this server's problems from the start, and again after another choice", async () => {
  const p = await pairOfPages();
  assert.ok(p.opening.length);
  const [r] = await p.asked('EVENTS = null; loadOwnEvents()');
  assert.equal(r.path, '/api/events?limit=200');
  await r.reply({ enabled: true, open: [{ id: 1, fingerprint: 'health:x', severity: 'warning', subject: 's', started_at: 1797595200, detail: 'd' }], events: [] });
  assert.equal(p.$('eventsCount').textContent, '1');
  const asked = await p.asked('bothChoose(false)');
  assert.ok(asked.some((x) => x.path === '/api/events?limit=200'));
  assert.equal(p.run('EVENTS'), null);
});

test('an older one is asked for its version once, not after every answer', async () => {
  const p = await pairOfPages();
  let n = 0;
  for (let i = 0; i < 4; i++) {
    const [r] = await p.asked("ask('x', 'feed', {}, { poll: true })");
    const more = await p.asked(() => r.reply({ n: 1, ...saidOf('missing', { why: OFF, code: 'older', again: 60 }) }));
    for (const x of more.filter((x) => x.path === '/api/both')) { n++; await x.reply({ ...PAIR, can: false, version: '1.19.0' }); }
  }
  assert.equal(n, 1);
});

test('more than one chart of queries can be asked for at the same time', async () => {
  const p = await pairOfPages();
  p.run("bothTab('usage')");
  p.$('uqBody').innerHTML = ['a', 'b'].map((u) => `<div data-asked="{&quot;user&quot;:&quot;${u}&quot;,&quot;hours&quot;:24}"></div>`).join('');
  const two = await p.asked("askedFill($('uqBody'))");
  assert.deepEqual(two.map((r) => [r.path, JSON.parse(r.body).q.user]), [['/api/both/usage-one', 'a'], ['/api/both/usage-one', 'b']]);
  /* A box of a panel that is not open waits for it. */
  assert.deepEqual((await p.asked("bothTab('logs'); $('uqBody').querySelectorAll('[data-asked]').forEach((el) => { el.askedOf = ''; }); askedFill(document)"))
    .filter((r) => r.path === '/api/both/usage-one'), []);
  const back = await p.asked("bothTab('usage')");
  assert.equal(back.filter((r) => r.path === '/api/both/usage-one').length, 2);
});

test('the busiest minute of both is said to be at least this, in the table and for one user', async () => {
  const p = await pairOfPages();
  const one = { t0: T0 - 21600, t1: T0, hours: [], n: 300, failed: 3, nx: 0, minute: 44, minute_at: T0 - 7000, hour: 200, hour_at: T0 - 9000, ips: 1, enabled: true, since: 1 };
  for (const [state, there] of [['both', true], ['missing', false]]) {
    p.run(`UQ.got = ${JSON.stringify({ ...useOf([asker({ client_ip: '192.0.2.7' }, 1200)]), both: { state } })}; drawUsage()`);
    assert.equal(/“at least”/.test(p.$('uqSpread').innerHTML), there, state);
    assert.equal(/“at least”/.test(p.run(`askedHtml(${JSON.stringify({ ...one, both: { state } })}, 600)`)), there, state);
  }
  p.run(`UQ.got = ${JSON.stringify(useOf([asker({ client_ip: '192.0.2.7' }, 1200)]))}; drawUsage()`);
  assert.doesNotMatch(p.$('uqSpread').innerHTML, /“at least”/, 'one server knows its own');
  assert.doesNotMatch(p.run(`askedHtml(${JSON.stringify(one)}, 600)`), /“at least”/);
});

test('a long name gives way in the row of a sum, the button of the shares stays', () => {
  const p = openPage();
  p.run("LANG = 'en'; BOTH = { here: 'ALPHA' }");
  const by = "{ by: [{ server: 'ALPHA', n: 1 }, { server: 'BRAVO', n: 2 }] }";
  assert.match(p.run(`srvFirst(${by}, '<i>x</i>', 'k')`), /^<td class="who-td"><div><i>x<\/i> <button [^>]*srv-fold" dir="ltr"[^]*<\/button><\/div><\/td>$/);
  /* Of one server: as it was. */
  assert.equal(p.run("srvFirst({}, '<i>x</i>', 'k')"), '<td><i>x</i></td>');
  p.run("LANG = 'fa'");
  assert.match(p.run(`srvFold(${by}, 'k')`), /srv-fold" dir="rtl"/);
});

test('the heading of the pings says from where, and the names of the servers are not cut by a unit', async () => {
  const p = await pairOfPages();
  p.document.body.innerHTML += '<i id="w" data-i18n="pg.sub" data-bo-word="pings"></i>';
  p.run('drawBoth()');
  assert.equal(p.$('w').textContent, 'ping from each server');
  p.run("OV_ERROR = ''; OV_AT = Date.now() / 1000; OV = { now: { net: { n: null, by: [{ server: 'ALPHA', n: 29.4e6 }, { server: 'BRAVO', n: 37.6e6 }] } } }");
  const net = p.run('ovNumbers()').at(-1);
  assert.equal(net[1], 'Network · Mb/s');
  assert.ok(!net[2].includes('Mb/s') && net[2].includes('BRAVO'));
  p.run('BOTH_WANT = false; drawBoth()');
  assert.equal(p.$('w').textContent, 'ping from this server');
});

test('the speeds of both keep their numbers after a change from one server', async () => {
  const p = await pairOfPages(false);
  p.document.body.innerHTML += '<div id="ovNet"></div>';
  const net = (n) => ({ ts: 1000, hours: 6, enabled: true, now: { ts: 1000, net_rx: n, net_tx: n }, peaks: {}, series: [{ ts: 900, net_rx: n, net_tx: n }] });
  p.run(`showTab('overview'); NET = ${JSON.stringify(net(2e6))}; NET_AT = Date.now(); NET_ERROR = ''; drawNet()`);
  const plot = p.$('ovNet').querySelector('.nt-plot');
  assert.ok(plot);
  p.run(`BOTH_WANT = true; SIDE.net = { server: 'BRAVO', here: false, hours: OV_HOURS, at: Date.now(), data: ${JSON.stringify(net(5e6))} }; drawNet()`);
  const boxes = [...p.$('ovNet').querySelectorAll('.nt-one')];
  assert.equal(boxes.length, 2);
  /* The chart of before draws itself again into what was its place. */
  assert.ok(!boxes.includes(plot), 'the place of the old chart is not the box of a server');
  assert.ok(boxes.every((b) => b.querySelector('table.nt')));
});

/* ================= 1.20.1 ================= */

test('"Start capture" and its help are of the capture, and not of planned work', () => {
  const p = openPage();
  p.run("LANG = 'en'");
  assert.equal(p.run("t('pw.start')"), 'Start capture');
  assert.match(p.run("t('pw.help')"), /SYN/);
  assert.equal(p.run("t('pw.begin')"), 'Begin');
});

test('the name of the other server is a name, and no tags, while it is looked at', async () => {
  const p = samePage();
  const box = p.$('saList').querySelector('[data-sa-part="groups"]');
  box.checked = true;
  await p.asked(() => { p.$('saCard').append(p.$('saList'), p.$('saLook'), p.$('saMore')); box.fire('change'); });
  assert.doesNotMatch(p.$('saLook').innerHTML, /&lt;bdi/);
  assert.match(p.$('saLook').innerHTML, /state-loading/);
});

const typedBy = (el, text) => { typeIn(el, ''); for (const c of text) typeIn(el, el.value + c); el.fire('change'); };
test('a Telegram link that is typed by hand is read when it is there', () => {
  const p = telegramPage(), el = p.$('tgChat');
  typedBy(el, 't.me/mygroup');
  assert.equal(el.value, '@mygroup');
  const q = telegramPage(), topic = topicOf(q, 'default');
  typedBy(topic, 't.me/c/1234567890/42');
  assert.deepEqual([topic.value, q.$('tgChat').value], ['42', HOME]);
  /* A pasted one at once, as before. */
  typeIn(topic, '');
  typeIn(topic, 'https://t.me/c/1234567890/43');
  assert.equal(topic.value, '43');
});

for (const role of ['viewer', 'support', 'operator']) {
  test(`"make them the same" is offered to those who can: ${role}`, () => {
    const p = openPage({ body: { role } });
    assert.equal(/#peer/.test(p.run("bothNotes([{ said: { lists: false } }]).join('')")), role === 'operator');
  });
}

test('a part that was refused does not stand there as chosen', async () => {
  const p = real();
  const one = { group: 'shooter', hours: 24, names: [{ sni: 'dl.shooter.example', part: 'play', from_origin: 1, to_origin: 1, conns: 1 }], names_more: 0, users: null, user_hours: 24 };
  p.run(`LANG = 'en'; TAB = 'groups'; GU.hours = 24; GU.open = 'shooter'; GU.one = ${JSON.stringify(one)}; drawGroupOne(); GU.got = null; drawGroups = () => drawGroupOne()`);
  const box = p.$('guOne').querySelector('[data-gu-part]');
  box.value = 'download';
  const [r] = await p.asked(() => box.fire('change'));
  await r.reply({ detail: 'no' }, 409);
  assert.equal(p.$('guOne').querySelector('[data-gu-part]').value, '');
});

test('that the other server could not be asked is said after the change', async () => {
  const p = openPage();
  p.run("LANG = 'en'; LAST_PLAN = { token: 'x', action: 'add', target: 'a.example' }");
  const [r] = await p.asked('void applyPlan(LAST_PLAN, false)');
  assert.equal(r.path, '/api/domains/apply');
  await r.reply({ ok: true, steps: [], not_asked: { en: 'BRAVO could not be asked', fa: 'x' } });
  assert.match(p.$('applyOut').innerHTML, /BRAVO could not be asked/);
});

test('the first answer about the pair waits for the scripts that it is told to', async () => {
  const p = real();
  p.document.readyState = 'loading';
  p.run("BOTH = null; var told = 0; document.addEventListener('sd:pair', () => { told++; })");
  const [r] = await p.asked('void loadBoth()');
  await r.reply({ paired: true, here: 'ALPHA', there: 'BRAVO' });
  assert.equal(p.run('told'), 0);
  p.document.readyState = 'interactive';
  p.document.dispatchEvent({ type: 'DOMContentLoaded' });
  for (let i = 0; i < 10; i++) await new Promise(setImmediate);
  assert.equal(p.run('told'), 1);
});
