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
  fire(type) { this.dispatchEvent({ type, target: this }); }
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
  for (const name of ['app.js', 'chart.js', 'overview.js']) {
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
  return { $, run, asked, streams, visited };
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
