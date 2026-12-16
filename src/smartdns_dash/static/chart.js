/* The traffic chart. Plain SVG rather than a chart library: the CSP forbids
 * external scripts and the box may have no outbound HTTP at all.
 *
 * Two plots over one time axis: bytes on top, the share of failed connections
 * underneath. They have different units, so they never share a scale. Time runs
 * left to right in both languages, like the logs.
 */
'use strict';

const CHART_STEPS = [1, 2, 3, 6, 12, 24, 36, 72, 144, 288];

/** Merge buckets until every bar has room, and keep the empty ones: a gap in
 *  the traffic is information. */
function chartBars(data, slots) {
  const step = data.bucket_seconds || 300;
  const off = new Date().getTimezoneOffset() * 60;
  const now = Date.now() / 1000;
  const n = Math.ceil((data.hours * 3600) / step) + 1;
  const k = CHART_STEPS.find((x) => n / x <= slots) || Math.ceil(n / slots);
  const w = k * step;
  const floor = (ts) => Math.floor((ts - off) / w) * w + off;
  const bars = [];
  const at = new Map();
  for (let ts = floor(now - data.hours * 3600); ts <= now; ts += w) {
    const bar = { ts, end: ts + w, from: 0, to: 0, conns: 0, problems: 0, open: ts + w > now };
    at.set(ts, bar);
    bars.push(bar);
  }
  data.series.forEach((p) => {
    const bar = at.get(floor(p.bucket));
    if (!bar) return;
    bar.from += p.from_origin || 0;
    bar.to += p.to_origin || 0;
    bar.conns += p.conns || 0;
    bar.problems += p.problems || 0;
  });
  return bars;
}

function niceBytes(max) {
  const unit = Math.pow(1024, Math.max(0, Math.floor(Math.log(Math.max(1, max)) / Math.log(1024))));
  const raw = max / unit / 3;
  const mag = Math.pow(10, Math.floor(Math.log10(raw || 1)));
  const step = [1, 2, 2.5, 5, 10].map((x) => x * mag).find((x) => x >= raw) * unit;
  const ticks = [];
  for (let v = 0; v < max + step; v += step) ticks.push(v);
  return ticks;
}

/** Label at round times: the smallest of these that leaves room. */
const LABEL_STEPS = [5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 10080].map((m) => m * 60);

function chartTime(ts, hours) {
  const d = new Date(ts * 1000);
  if (hours > 48) {
    return d.toLocaleDateString(LANG === 'fa' ? 'fa-IR' : 'en-GB', { day: 'numeric', month: 'short' });
  }
  return d.toTimeString().slice(0, 5);
}

/** A bar with a rounded data end, square where it stands on the baseline. */
function barPath(x, y, w, h, round) {
  const r = round ? Math.min(4, w / 2, h) : 0;
  return `M${x} ${y + h}V${y + r}Q${x} ${y} ${x + r} ${y}H${x + w - r}` +
    `Q${x + w} ${y} ${x + w} ${y + r}V${y + h}Z`;
}

/** Draw into `el`, and again whenever its width changes. */
function drawTraffic(el, data, height, withTable) {
  el.chart = { data, height, withTable };
  if (!el.chartWatch) {
    el.chartWatch = new ResizeObserver(() => {
      if (el.chart && Math.abs(el.clientWidth - el.chartWidth) > 4) renderChart(el);
    });
    el.chartWatch.observe(el);
  }
  renderChart(el);
}

function renderChart(el) {
  const { data, height, withTable } = el.chart;
  const width = el.clientWidth;
  el.chartWidth = width;
  if (!width) return;                   // hidden; the observer calls back
  if (!(data.series || []).length) {
    el.innerHTML = `<div class="empty">${esc(t('traffic.empty'))}</div>`;
    return;
  }
  const left = 52, right = 6, top = 10, strip = 26, axis = 20, gap = 16;
  const plotW = width - left - right;
  const plotH = height - top - strip - axis - gap;
  const bars = chartBars(data, Math.floor(plotW / 8));
  const slot = plotW / bars.length;
  const bw = Math.min(24, Math.max(2, slot - 2));
  const ticks = niceBytes(Math.max(1, ...bars.map((b) => b.from + b.to)));
  const yMax = ticks[ticks.length - 1];
  const share = (b) => (b.conns ? b.problems / b.conns : 0);
  const shareMax = Math.max(0.1, ...bars.map(share));
  const base = top + plotH;
  const sBase = base + gap + strip;

  const out = [];
  ticks.forEach((v) => {
    const y = base - (v / yMax) * plotH;
    out.push(`<line class="${v ? 'grid' : 'axis'}" x1="${left}" x2="${width - right}" y1="${y}" y2="${y}"/>`);
    out.push(`<text x="${left - 8}" y="${y + 4}" text-anchor="end">${v ? bytes(v).replace('.0', '') : '0'}</text>`);
  });
  out.push(`<line class="axis" x1="${left}" x2="${width - right}" y1="${sBase}" y2="${sBase}"/>`);
  out.push(`<text x="${left - 8}" y="${sBase - strip + 9}" text-anchor="end">${Math.round(shareMax * 100)}%</text>`);

  const secs = bars[0].end - bars[0].ts;
  const every = LABEL_STEPS.find((x) => x >= secs && (x / secs) * slot >= 62) || 10080 * 60;
  const off = new Date().getTimezoneOffset() * 60;
  const limit = OV ? OV.threshold : 0.25;
  bars.forEach((b, i) => {
    const x = left + i * slot + (slot - bw) / 2;
    const fromH = (b.from / yMax) * plotH;
    const toH = (b.to / yMax) * plotH;
    const split = toH >= 4 && fromH >= 4 ? 2 : 0;
    const part = [];
    if (fromH > 0) part.push(`<path class="s1" d="${barPath(x, base - fromH, bw, fromH, toH < 1)}"/>`);
    if (toH >= 1) part.push(`<path class="s2" d="${barPath(x, base - fromH - toH, bw, toH - split, true)}"/>`);
    const sh = (share(b) / shareMax) * strip;
    if (sh > 0) part.push(`<path class="sbad${share(b) < limit ? ' usual' : ''}" d="${barPath(x, sBase - sh, bw, sh, true)}"/>`);
    out.push(`<g class="bar${b.open ? ' open' : ''}">${part.join('')}</g>`);
    if ((b.ts - off) % every === 0 && left + i * slot < width - 34) {
      out.push(`<text x="${left + i * slot}" y="${height - 4}">${esc(chartTime(b.ts, data.hours))}</text>`);
    }
  });

  const label = t('traffic.chartTitle');
  el.innerHTML = `<div class="chart-box" dir="ltr">
      <svg class="chart" width="${width}" height="${height}" role="img" tabindex="0"
           aria-label="${esc(label)}">
        <rect class="cursor hidden" y="${top}" height="${sBase - top}" width="${slot}"/>${out.join('')}</svg>
      <div class="tip hidden" role="status"></div></div>
    <div class="legend">
      <span><i class="sw sw-from"></i>${esc(t('traffic.fromOrigin'))}</span>
      <span><i class="sw sw-to"></i>${esc(t('traffic.toOrigin'))}</span>
      <span><i class="sw sw-bad"></i>${esc(t('ov.failShare'))}</span>
    </div>${withTable ? chartTable(bars, data.hours) : ''}`;
  chartHover(el, bars, { left, slot, width, hours: data.hours });
}

function chartTable(bars, hours) {
  return `<details><summary>${esc(t('ch.table'))}</summary><div class="scroll short"><table class="t">
    <thead><tr><th>${esc(t('col.time'))}</th>
      <th class="num">${esc(t('traffic.fromOrigin'))}</th><th class="num">${esc(t('traffic.toOrigin'))}</th>
      <th class="num">${esc(t('col.conns'))}</th><th class="num">${esc(t('col.problems'))}</th></tr></thead>
    <tbody>${bars.filter((b) => b.conns).reverse().map((b) => `<tr>
      <td>${esc((hours > 24 ? chartTime(b.ts, 99) + ' ' : '') + chartTime(b.ts, 1))}</td>
      <td class="num">${bytes(b.from)}</td><td class="num">${bytes(b.to)}</td>
      <td class="num">${b.conns}</td><td class="num">${b.problems}</td></tr>`).join('')}</tbody>
  </table></div></details>`;
}

function chartHover(el, bars, g) {
  const svg = el.querySelector('svg.chart');
  const tip = el.querySelector('.tip');
  const cursor = el.querySelector('.cursor');
  let cur = -1;

  function show(i) {
    cur = Math.max(0, Math.min(bars.length - 1, i));
    const b = bars[cur];
    cursor.setAttribute('x', g.left + cur * g.slot);
    cursor.classList.remove('hidden');
    tip.textContent = '';
    tip.dir = LANG === 'fa' ? 'rtl' : 'ltr';
    const row = (key, value, name) => {
      const d = document.createElement('div');
      if (key) {
        const k = document.createElement('i');
        k.className = 'key ' + key;
        d.append(k);
      }
      const v = document.createElement('strong');
      v.textContent = value;
      d.append(v, ' ' + name);
      tip.append(d);
    };
    const when = document.createElement('div');
    when.className = 'when';
    when.textContent = (g.hours > 24 ? chartTime(b.ts, 99) + '، '.replace('،', LANG === 'fa' ? '،' : ',') : '') +
      `${chartTime(b.ts, 1)} – ${chartTime(b.end, 1)}` + (b.open ? ` (${t('ov.partial')})` : '');
    tip.append(when);
    row('sw-from', bytes(b.from), t('traffic.fromOrigin'));
    row('sw-to', bytes(b.to), t('traffic.toOrigin'));
    row('', num(b.conns), t('col.conns'));
    row('sw-bad', b.conns ? pct(b.problems / b.conns) : '-', t('ov.failRate'));
    tip.classList.remove('hidden');
    const x = g.left + (cur + 0.5) * g.slot;
    const w = tip.offsetWidth;
    tip.style.left = Math.max(0, Math.min(g.width - w, x < g.width / 2 ? x + 14 : x - w - 14)) + 'px';
  }
  function hide() {
    cur = -1;
    tip.classList.add('hidden');
    cursor.classList.add('hidden');
  }
  const pick = (e) => {
    const x = e.clientX - svg.getBoundingClientRect().left - g.left;
    if (x < 0) hide(); else show(Math.floor(x / g.slot));
  };
  svg.addEventListener('pointermove', pick);
  svg.addEventListener('pointerdown', pick);
  svg.addEventListener('pointerleave', hide);
  svg.addEventListener('blur', hide);
  svg.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { hide(); return; }
    const d = e.key === 'ArrowLeft' ? -1 : e.key === 'ArrowRight' ? 1 : 0;
    if (!d) return;
    e.preventDefault();
    show(cur < 0 ? bars.length - 1 : cur + d);
  });
}
