/* The page's own scripts, run with a pretend page.
 *
 *   node --test tests/frontend.test.mjs
 *
 * Every element exists and does nothing, no request leaves, and no timer runs.
 * Tested here is what goes wrong with the timing of answers: that cannot be
 * seen by reading the HTML, and hardly by clicking around.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const STATIC = new URL('../src/smartdns_dash/static/', import.meta.url);

class Target {
  listeners = {};
  addEventListener(name, fn) { (this.listeners[name] ||= []).push(fn); }
  dispatchEvent(e) { (this.listeners[e.type] || []).forEach((fn) => fn(e)); }
  fire(type, data) {
    this.dispatchEvent({ type, target: this, data: JSON.stringify(data) });
  }
}

class Element extends Target {
  value = ''; innerHTML = ''; textContent = ''; className = ''; title = '';
  checked = false; disabled = false; clientWidth = 800;
  dataset = {}; style = {}; options = []; rows = [];
  classList = { add() {}, remove() {}, toggle() {}, contains: () => false };
  setAttribute() {}
  removeAttribute() {}
  insertAdjacentHTML() {}
  focus() {}
  closest() { return null; }
  querySelector() { return new Element(); }
  querySelectorAll() { return []; }
}

/** A freshly loaded page. `run` evaluates an expression in it, `asked` does
 *  something and returns the requests that came of it. */
function openPage() {
  const byId = {}, requests = [], streams = [], visited = [];
  const $ = (id) => (byId[id] ||= new Element());
  const document = Object.assign(new Target(), {
    body: new Element(),
    documentElement: new Element(),
    currentScript: { src: 'http://127.0.0.1/static/app.js?v=0' },
    hidden: false,
    getElementById: $,
    querySelector: () => new Element(),
    querySelectorAll: () => [],
  });
  Object.assign(document.body.dataset, { csrf: 'x', history: '1', alerts: '1' });

  const context = vm.createContext(Object.assign({ window: new Target() }, {
    document, console, URL,
    CustomEvent: class {
      constructor(type, o) { this.type = type; this.detail = o.detail; }
    },
    EventSource: class extends Target {
      constructor() { super(); streams.push(this); }
      close() {}
    },
    ResizeObserver: class { observe() {} disconnect() {} },
    fetch: (path) => new Promise((resolve) => {
      requests.push({
        path,
        async reply(body, status = 200) {
          resolve({ status, ok: status < 400, text: async () => JSON.stringify(body) });
          await settle();
        },
      });
    }),
    localStorage: { getItem: () => null, setItem() {} },
    location: { hash: '', assign: (to) => visited.push(to) },
    navigator: {},
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    setTimeout: () => 0, setInterval: () => 0, clearTimeout() {}, clearInterval() {},
    requestAnimationFrame: () => 0, scrollTo() {},
  }));
  for (const name of ['app.js', 'chart.js', 'overview.js', 'health.js', 'settings.js']) {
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
  return { $, run, asked, streams, visited, opening: [...requests] };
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

test('a stream that the server ends is opened again at once', async () => {
  const p = await feeding();
  p.run('let link = []; document.addEventListener("sd:link", (e) => link.push(e.detail))');
  const n = p.streams.length;
  p.streams.at(-1).fire('again', {});
  assert.equal(p.streams.length, n + 1);
  assert.equal(p.run('link.length'), 0);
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

test('an event of another day has its date', async () => {
  const p = openPage();
  const at = new Date(2026, 0, 2, 3, 4, 5).getTime() / 1000;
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
  assert.match(p.$('hcList').innerHTML, /data-check="timers" class="lv-bad" >/);
  assert.match(p.$('hcList').innerHTML, /data-check="services" class="lv-ok" open>/);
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

test('no script replaces a function of another one', () => {
  /* They share one scope, so the later one would win without a word. */
  const names = ['app.js', 'chart.js', 'overview.js', 'health.js', 'settings.js'].flatMap((f) =>
    [...readFileSync(new URL(f, STATIC), 'utf8').matchAll(/^(?:async )?function (\w+)/gm)].map((m) => m[1]));
  assert.deepEqual(names.filter((n, i) => names.indexOf(n) !== i), []);
});
