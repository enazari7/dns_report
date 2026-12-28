/* The charts. Plain SVG rather than a chart library: the CSP forbids external
 * scripts and the box may have no outbound HTTP at all. Time runs left to right
 * in both languages, like the logs.
 *
 * Traffic: two plots over one time axis, bytes on top and the share of failed
 * connections underneath. They have different units, so they never share a
 * scale. Resources: one small line chart per unit, for the same reason.
 */
'use strict';

const CHART_STEPS = [1, 2, 3, 6, 12, 24, 36, 72, 144, 288];

/** Merge buckets until every bar has room, and keep the empty ones: a gap in
 *  the traffic is information. */
function chartBars(data, slots) {
  const step = data.bucket_seconds || 300;
  const off = -SERVER_TZ;                        // bars start at the server's round times
  const now = data.ts || Date.now() / 1000;      // the server's clock: the browser's may be wrong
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

/** The server's time on an axis: its day (Gregorian) on a chart of days. */
function chartTime(ts, hours) {
  return hours > 48 ? dayMonth(ts) : digits(clock(ts));
}

/** A bar with a rounded data end, square where it stands on the baseline. */
function barPath(x, y, w, h, round) {
  const r = round ? Math.min(4, w / 2, h) : 0;
  return `M${x} ${y + h}V${y + r}Q${x} ${y} ${x + r} ${y}H${x + w - r}` +
    `Q${x + w} ${y} ${x + w} ${y + r}V${y + h}Z`;
}

/* When the dashboard itself was off (`down` of the server's answers, a list
 * of [from, to]): one look and one sentence in every chart. It is no outage:
 * nothing is known about that time. */

/** Above this many seconds it was off, and not only started again. After a
 *  crash the end is known to a minute or so, and systemd waits five seconds. */
const PAUSE_RESTART_S = 120;

function pauseText([from, to]) {
  const day = serverDay(from) === serverDay(Date.now() / 1000) ? 1 : 99;
  const w = chartWhen(from, day), end = chartWhen(to, serverDay(from) === serverDay(to) ? 1 : 99);
  if (to - from > PAUSE_RESTART_S) return t('ch.wasOff', { w: `${w} – ${end}` });
  return clock(from) === clock(to) ? t('ch.restartedFor', { w, d: span(to - from) })
    : t('ch.restarted', { w: `${w} – ${end}` });
}

/** Where to mark them between `left` and `right`, never narrower than 3 px;
 *  what would lie on top of each other is one mark: [{ x, w, text }]. */
function pauseBoxes(down, x, left, right) {
  const boxes = [];
  (down || []).forEach((p) => {
    const a = Math.max(left, x(p[0])), b = Math.min(right, x(p[1]));
    if (b < left || a > right) return;
    const w = Math.max(3, b - a);
    const at = Math.max(left, Math.min(right - w, (a + b - w) / 2));
    const last = boxes[boxes.length - 1];
    if (last && at <= last.x + last.w) {
      last.w = Math.max(last.w, at + w - last.x);
      last.text.push(pauseText(p));
    } else boxes.push({ x: at, w, text: [pauseText(p)] });
  });
  return boxes;
}

const pauseMarks = (boxes, top, height) => boxes.map((b) =>
  `<rect class="pause hatched" fill="url(#hatch)" x="${b.x.toFixed(1)}" y="${top}" width="${b.w.toFixed(1)}" height="${height}"/>`).join('');

/** The newest three, and how many more there are. */
function pauseLines(text) {
  return text.length > 3 ? [...text.slice(-3).reverse(), t('ch.pausesMore', { n: text.length - 3 })] : [...text].reverse();
}

/** The name of a chart for a screen reader, with its pauses. */
function chartLabel(name, boxes) {
  return esc([name, ...pauseLines(boxes.flatMap((b) => b.text))].join('. '));
}

const pauseKey = () => `<span><i class="sw sw-pause"></i>${esc(t('ch.pause'))}</span>`;

/** Draw into `el`, and again whenever its width changes. */
function drawFitting(el, render) {
  /* A chart that has been replaced is not watched any more. */
  drawFitting.watched = (drawFitting.watched || []).filter((old) => {
    if (old.isConnected !== false) return true;
    old.chartWatch.disconnect();
    old.chartWatch = null;
    return false;
  });
  el.chartRender = () => {
    el.chartWidth = el.clientWidth;
    if (el.chartWidth) render(el.chartWidth);       // else hidden; the observer calls back
  };
  if (!el.chartWatch) {
    drawFitting.watched.push(el);
    el.chartWatch = new ResizeObserver(() => {
      if (Math.abs(el.clientWidth - el.chartWidth) > 4) el.chartRender();
    });
    el.chartWatch.observe(el);
  }
  el.chartRender();
}

/** The frame of a chart. Drawn again, the svg, its cursor and its tooltip are
 *  the ones that were there, and only what is in them is new: the pointer, the
 *  keyboard and the open tooltip stay where they are.
 *  `c`: { width, height, label, top, h, cursor, inside, under }; `cursor` is
 *  its width, 1 for a line; `under` what stands below the chart, as HTML. */
function chartFrame(el, c) {
  const svg = el.chartSvg;
  if (svg && svg.isConnected && el.contains(svg)) {
    svg.setAttribute('width', c.width);
    svg.setAttribute('height', c.height);
    svg.setAttribute('aria-label', c.label);
    const mark = svg.querySelector('.cursor');
    mark.setAttribute('y', c.top);
    mark.setAttribute('height', c.h);
    mark.setAttribute('width', c.cursor);
    svg.querySelector('.drawn').innerHTML = c.inside;
    patch(el.lastElementChild, c.under || '');
    return;
  }
  const mark = `<rect class="cursor${c.cursor === 1 ? ' line-cursor' : ''} hidden" y="${c.top}" height="${c.h}" width="${c.cursor}"/>`;
  el.innerHTML = `<div class="chart-box" dir="ltr">
      <svg class="chart" width="${c.width}" height="${c.height}" role="img" tabindex="0" aria-label="${c.label}">
        ${c.cursor === 1 ? '' : mark}<g class="drawn">${c.inside}</g>${c.cursor === 1 ? mark : ''}</svg>
      <div class="tip hidden" role="status"></div></div><div class="chart-under">${c.under || ''}</div>`;
  el.chartSvg = el.querySelector('svg.chart');
  drawIn(el, c);
}

/** The first time a chart is seen, it is drawn from left to right, or its
 *  bars grow. Never again: from then on it changes in place. */
function drawIn(el, c) {
  if (el.chartSeen) return;
  el.chartSeen = true;
  if (calm()) return;
  const svg = el.chartSvg, bars = [...svg.querySelectorAll('.bar')];
  if (bars.length) {
    bars.forEach((b, i) => b.querySelectorAll('path').forEach((p) => {
      p.style.animationDelay = `${Math.round((i / bars.length) * 260)}ms`;
    }));
    once(svg, 'bars-in', 900);
    return;
  }
  const from = +(svg.querySelector('.axis') || svg).getAttribute('x1') + 1;
  const veil = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
  Object.entries({ class: 'veil', x: from, y: 0, width: Math.max(0, c.width - from + 2), height: c.top + c.h - 1 })
    .forEach(([k, v]) => veil.setAttribute(k, v));
  svg.append(veil);
  setTimeout(() => veil.remove(), 800);
}

function drawTraffic(el, data, height, withTable) {
  drawFitting(el, (width) => renderBars(el, data, height, withTable, width));
}

function renderBars(el, data, height, withTable, width) {
  if (!(data.series || []).length) {
    el.innerHTML = stateHtml('empty', t('traffic.empty'));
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
    out.push(`<text x="${left - 8}" y="${y + 4}" text-anchor="end">${v ? bytes(v).replace('.0', '') : num(0)}</text>`);
  });
  out.push(`<line class="axis" x1="${left}" x2="${width - right}" y1="${sBase}" y2="${sBase}"/>`);
  out.push(`<text x="${left - 8}" y="${sBase - strip + 9}" text-anchor="end">${percent(Math.round(shareMax * 100))}</text>`);

  const secs = bars[0].end - bars[0].ts;
  const pauses = pauseBoxes(data.down, (ts) => left + ((ts - bars[0].ts) / secs) * slot, left, width - right);
  const every = LABEL_STEPS.find((x) => x >= secs && (x / secs) * slot >= 62) || 10080 * 60;
  const off = -SERVER_TZ;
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

  const table = withTable && el.querySelector('details');
  chartFrame(el, {
    width, height, label: chartLabel(t('traffic.chartTitle'), pauses), top, h: sBase - top, cursor: slot,
    inside: out.join('') + pauseMarks(pauses, top, sBase - top),
    under: `<div class="legend">
      <span><i class="sw sw-from"></i>${esc(t('traffic.fromOrigin'))}</span>
      <span><i class="sw sw-to"></i>${esc(t('traffic.toOrigin'))}</span>
      <span><i class="sw sw-bad"></i>${esc(t('ov.failShare'))}</span>${pauses.length ? pauseKey() : ''}
    </div>${withTable ? chartTable(bars, !!(table && table.open)) : ''}`,
  });
  chartHover(el, {
    count: bars.length, width, pauses, down: data.down, span: (i) => [bars[i].ts, bars[i].end],
    pick: (x) => (x < left ? -1 : Math.floor((x - left) / slot)),
    at: (i) => left + (i + 0.5) * slot,
    cursor: (i) => left + i * slot,
    time: (i) => (bars[i].ts + bars[i].end) / 2,
    find: (ts) => {
      const i = bars.findIndex((b) => ts >= b.ts && ts < b.end);
      return i < 0 ? null : left + i * slot;
    },
    tip: (i) => {
      const b = bars[i];
      return [chartWhen(b.ts, data.hours) + ` – ${chartTime(b.end, 1)}` + (b.open ? ` (${t('ov.partial')})` : ''),
        ['sw-from', bytes(b.from), t('traffic.fromOrigin')],
        ['sw-to', bytes(b.to), t('traffic.toOrigin')],
        ['', num(b.conns), t('col.conns')],
        ['sw-bad', b.conns ? pct(b.problems / b.conns) : '-', t('ov.failRate')]];
    },
  });
}

/** A moment, with the day if the chart has more than one. */
function chartWhen(ts, hours) {
  return (hours > 24 ? chartTime(ts, 99) + (LANG === 'fa' ? '، ' : ', ') : '') + chartTime(ts, 1);
}

/** The same moment in a table: a time like in every other list, to the minute. */
function tableWhen(ts) {
  const full = fullTime(ts, false);
  return `<td${timeAttrs(full)}>${esc(shortTime(full))}</td>`;
}

function chartTable(bars, open) {
  return `<details${open ? ' open' : ''}><summary>${esc(t('ch.table'))}</summary><div class="scroll short"><table class="t">
    <thead><tr><th>${esc(t('col.time'))}</th>
      <th class="num">${esc(t('traffic.fromOrigin'))}</th><th class="num">${esc(t('traffic.toOrigin'))}</th>
      <th class="num">${esc(t('col.conns'))}</th><th class="num">${esc(t('col.problems'))}</th></tr></thead>
    <tbody>${bars.filter((b) => b.conns).reverse().map((b) => `<tr>
      ${barTimeCell(b.ts, b.end)}
      <td class="num">${bytes(b.from)}</td><td class="num">${bytes(b.to)}</td>
      <td class="num">${num(b.conns)}</td><td class="num">${num(b.problems)}</td></tr>`).join('')}</tbody>
  </table></div></details>`;
}

/* Charts over the same time: the pointer in one marks that time in the others.
 * element -> { cursor, find(ts) -> x or null } */
const LINKED = new Map();
function linkCharts(el, cursor, find) {
  /* What was replaced meanwhile goes: nobody may ever point at a chart. */
  LINKED.forEach((c, old) => { if (!c.cursor.isConnected) LINKED.delete(old); });
  LINKED.set(el, { cursor, find });
}
function markTime(from, ts) {
  LINKED.forEach((c, el) => {
    if (el === from || !c.cursor.isConnected) return;
    const x = ts == null ? null : c.find(ts);
    c.cursor.classList.toggle('hidden', x == null);
    if (x != null) c.cursor.setAttribute('x', x);
  });
}

/** What lies under the pointer, or the arrow keys. `g` says where things are:
 *  pick(x) -> index, at(index) -> x, and tip(index) -> [when, ...rows].
 *  time(index) and find(time) link it to the others over the same time.
 *  `pauses` (the marks) are places of their own, and a point whose span(index)
 *  has a pause of `down` in it says so too.
 *
 *  Called again after each drawing: the chart listens once (`el.hover`), and
 *  an open tooltip goes on, at the same place, with the new numbers. */
function chartHover(el, g) {
  const svg = el.chartSvg || el.querySelector('svg.chart');
  const cursor = svg.querySelector('.cursor');
  if (g.time) linkCharts(el, cursor, g.find);
  /* Points and marks, from left to right: what the arrow keys go through. */
  const stops = Array.from({ length: g.count }, (_, i) => ({ i, x: g.at(i) }))
    .concat((g.pauses || []).map((box) => ({ box, x: box.x + box.w / 2 })))
    .sort((a, b) => a.x - b.x);
  if (el.hover && el.hover.svg === svg) {
    const was = el.hover.stops[el.hover.cur];
    Object.assign(el.hover, { g, stops });
    if (!was) return;
    /* The nearest place of the same kind to where it was. */
    let to = -1;
    stops.forEach((s, n) => {
      if (!s.box === !was.box && (to < 0 || Math.abs(s.x - was.x) < Math.abs(stops[to].x - was.x))) to = n;
    });
    if (to < 0) hoverHide(el); else hoverShow(el, to);
    return;
  }
  el.hover = { svg, cursor, tip: el.querySelector('.tip'), g, stops, cur: -1 };
  const pick = (e) => {
    const h = el.hover, px = e.clientX - svg.getBoundingClientRect().left;
    const near = e.pointerType === 'touch' ? 8 : 2;         // a finger is wider than a mark
    const on = h.stops.findIndex((s) => s.box && px >= s.box.x - near && px <= s.box.x + s.box.w + near);
    const i = on < 0 ? h.g.pick(px) : 0;
    const n = on < 0 ? h.stops.findIndex((s) => s.i === i) : on;
    if (i < 0 || n < 0) hoverHide(el); else hoverShow(el, n);
  };
  svg.addEventListener('pointermove', pick);
  svg.addEventListener('pointerdown', pick);
  svg.addEventListener('pointerleave', () => hoverHide(el));
  svg.addEventListener('blur', () => hoverHide(el));
  svg.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { hoverHide(el); return; }
    const d = e.key === 'ArrowLeft' ? -1 : e.key === 'ArrowRight' ? 1 : 0;
    if (!d) return;
    e.preventDefault();
    hoverShow(el, el.hover.cur < 0 ? el.hover.stops.length - 1 : el.hover.cur + d);
  });
}

function hoverHide(el) {
  const h = el.hover;
  h.cur = -1;
  if (h.g.time) markTime(el, null);
  h.tip.classList.add('hidden');
  h.cursor.classList.add('hidden');
}

function hoverShow(el, n) {
  const h = el.hover, { g, tip, cursor } = h;
  if (!h.stops.length) return;
  h.cur = Math.max(0, Math.min(h.stops.length - 1, n));
  const { i, box, x } = h.stops[h.cur];
  const add = (cls, ...bits) => {
    const d = document.createElement('div');
    if (cls) d.className = cls;
    d.append(...bits);
    tip.append(d);
  };
  const say = (text) => add('pause-note', text);
  tip.textContent = '';
  tip.dir = LANG === 'fa' ? 'rtl' : 'ltr';
  cursor.classList.toggle('hidden', !!box);
  if (g.time) markTime(el, box ? null : g.time(i));
  if (box) pauseLines(box.text).forEach(say);
  else {
    const [time, ...rows] = g.tip(i);
    cursor.setAttribute('x', g.cursor(i));
    add('when', time);
    rows.forEach(([key, value, name]) => {
      const k = document.createElement('i'), v = document.createElement('strong');
      k.className = 'key ' + key;
      v.textContent = value;
      add('', ...(key ? [k] : []), v, ' ' + name);
    });
    if (g.span) {
      const [from, to] = g.span(i);
      pauseLines((g.down || []).filter((p) => p[0] < to && p[1] > from).map(pauseText)).forEach(say);
    }
  }
  tip.classList.remove('hidden');
  const w = tip.offsetWidth;
  tip.style.left = Math.max(0, Math.min(g.width - w, x < g.width / 2 ? x + 14 : x - w - 14)) + 'px';
}

/* ================= lines ================= */

/** 0 and up to four round numbers above it, the last one not below `max`. */
function niceNumbers(max) {
  const raw = max / 3, mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 2.5, 5, 10].map((x) => x * mag).find((x) => x >= raw);
  const ticks = [0];
  while (ticks[ticks.length - 1] < max) ticks.push(+((ticks.length) * step).toPrecision(6));
  return ticks;
}

/** Is there a pause between two neighbours that a line must not hide? One
 *  that took a point away, or most of the way between them; one of a few
 *  seconds inside a point is marked, and the line goes on. */
function pauseBetween(from, to, step, down) {
  const off = (down || []).reduce((sum, p) => sum + Math.max(0, Math.min(to, p[1]) - Math.max(from, p[0])), 0);
  return off > 0 && (to - from > 1.5 * step || off >= step / 2);
}

/** Where a line must not go on: no value, no sample for a while, or a pause
 *  of the dashboard. `mid`: how long after its `ts` a row is drawn. */
function linePieces(rows, field, step, down, mid = 0) {
  const pieces = [];
  let last = null;
  rows.forEach((r) => {
    if (r[field] == null) { last = null; return; }
    if (last === null || r.ts - last > 2.5 * step
      || pauseBetween(last + mid, r.ts + mid, step, down)) pieces.push([]);
    pieces[pieces.length - 1].push(r);
    last = r.ts;
  });
  return pieces;
}

/** Round megabits a second, for values in bytes a second. */
const niceRates = (max) => niceNumbers(max / MBIT).map((v) => v * MBIT);

/** One small chart. `c`: { title, lines: [{ field, name }], show, ticks, least },
 *  at most two lines, all of the same unit. `data`: from GET /api/resources.
 *  Also `tick`, how a value is written at the axis; and for a chart of a card
 *  of its own `height`, `left` and the `unit` over the axis, and `linked` to the others over that time. */
function drawLines(el, data, c) {
  drawFitting(el, (width) => {
    const { height = 72, left = 34, right = 4 } = c, top = c.unit ? 22 : 6, axis = 15, tall = height > 100;
    const tick = c.tick || ((v) => c.show(v).replace('.0', ''));
    const rows = data.series, plotW = width - left - right, base = height - axis;
    const end = Math.max(data.ts, rows[rows.length - 1].ts), start = end - data.hours * 3600;
    const values = rows.flatMap((r) => c.lines.map((l) => r[l.field] || 0));
    const ticks = c.ticks(Math.max(c.least, ...values)), yMax = ticks[ticks.length - 1];
    const x = (ts) => left + Math.max(0, (ts - start) / (end - start)) * plotW;
    const y = (v) => base - (v / yMax) * (base - top);
    /* A small one has room for two labels: nothing, and the top. */
    const out = ticks.map((v, i) => `<line class="${v ? 'grid' : 'axis'}" x1="${left}" x2="${width - right}" y1="${y(v)}" y2="${y(v)}"/>`
      + (tall || i === 0 || i === ticks.length - 1
        ? `<text x="${left - 5}" y="${y(v) + 4}" text-anchor="end">${esc(i ? tick(v) : num(0))}</text>` : ''));
    if (c.unit) out.push(`<text x="0" y="10">${esc(c.unit)}</text>`);
    const every = LABEL_STEPS.find((s) => (s / (end - start)) * plotW >= (tall ? 62 : 46)) || 604800;
    const off = -SERVER_TZ;
    for (let ts = Math.ceil((start - off) / every) * every + off; ts < end; ts += every) {
      if (x(ts) < width - 34) out.push(`<text x="${x(ts)}" y="${height - 1}">${esc(chartTime(ts, data.hours))}</text>`);
    }
    const pauses = pauseBoxes(data.down, x, left, width - right);
    c.lines.forEach((l, i) => linePieces(rows, l.field, data.step, data.down).forEach((piece) => {
      const points = piece.map((r) => `${x(r.ts).toFixed(1)} ${y(r[l.field]).toFixed(1)}`);
      /* A single sample would be a line without a length. */
      out.push(`<path class="line l${i + 1}" d="M${points.length > 1 ? points.join('L') : points[0] + 'h1'}"/>`);
    }));
    chartFrame(el, { width, height, label: chartLabel(c.title, pauses), top, h: base - top, cursor: 1,
      inside: out.join('') + pauseMarks(pauses, top, base - top) });
    chartHover(el, {
      count: rows.length, width, pauses, down: data.down, span: (i) => [rows[i].ts - data.step / 2, rows[i].ts + data.step / 2],
      pick: (px) => (px < left ? -1 : nearest(rows, start + ((px - left) / plotW) * (end - start))),
      at: (i) => x(rows[i].ts), cursor: (i) => x(rows[i].ts),
      ...(c.linked ? { time: (i) => rows[i].ts, find: (ts) => (ts < start || ts > end ? null : x(ts)) } : {}),
      tip: (i) => [chartWhen(rows[i].ts, data.hours), ...c.lines.map((l, n) =>
        [n ? 'sw-to' : 'sw-from', rows[i][l.field] == null ? '-' : c.show(rows[i][l.field]), l.name])],
    });
  });
}

function nearest(rows, ts) {
  let best = 0;
  rows.forEach((r, i) => { if (Math.abs(r.ts - ts) < Math.abs(rows[best].ts - ts)) best = i; });
  return best;
}
