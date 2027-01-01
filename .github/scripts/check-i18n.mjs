/* Verify the translation catalogs.
 *
 * A missing key renders as the raw key name in the UI, which looks broken and
 * is easy to miss in review. This check is cheap and catches it every build.
 *
 * Two catalogs: the dashboard's (app.js, used by every template and script
 * but the Logs place's) and the Logs place's (logs.js, with _logs.html, which
 * the operator's page includes, and activity.html, the logs account's page,
 * which loads none of the dashboard's scripts).
 */
import { readFileSync, readdirSync } from 'node:fs';

const T = 'src/smartdns_dash/templates';
const S = 'src/smartdns_dash/static';
const LOGS = { html: ['activity.html', '_logs.html'], js: 'logs.js' };
const read = (dir, names) => names.map((f) => readFileSync(`${dir}/${f}`, 'utf8')).join('\n');
const list = (dir, ext) => readdirSync(dir).filter((f) => f.endsWith(ext));

const twice = [];
function catalog(file) {
  const js = readFileSync(`${S}/${file}`, 'utf8');
  const start = js.indexOf('const STR = {');
  // It ends where a line with its own indent closes it (logs.js is in an IIFE).
  const indent = js.slice(js.lastIndexOf('\n', start) + 1, start);
  const end = js.indexOf('\n' + indent + '};', start) + indent.length;
  if (start < 0 || end < 0) {
    console.error(`could not locate the STR catalog in ${file}`);
    process.exit(1);
  }
  // Of two with one name the last one counts, for both places.
  const seen = new Set();
  for (const [, key] of js.slice(start, end).matchAll(/^\s*'([^'\n]+)':\s/gm)) {
    if (seen.has(key)) twice.push(`${file}: ${key} is there twice`);
    seen.add(key);
  }
  // Evaluate just the catalog literal.
  return eval('(' + js.slice(start + 'const STR = '.length, end + 2) + ')');
}

function check(name, STR, html, scripts) {
  // Keys referenced from the markup and from t() calls in the script,
  // including either side of t(cond ? 'a' : 'b').
  const used = new Set([
    ...html.matchAll(/data-i18n(?:-html|-ph|-title|-label|-user)?="([^"]+)"/g),
    ...html.matchAll(/data-lg(?:-ph|-label|-user)?="([^"]+)"/g),
    ...scripts.matchAll(/\bt\('([^']+)'/g),
    ...scripts.matchAll(/\bt\([^()']*\? '([^']+)' : '[^']+'/g),
    ...scripts.matchAll(/\bt\([^()']*\? '[^']+' : '([^']+)'/g),
  ].map((m) => m[1]));
  const problems = [];
  for (const key of used) {
    if (!(key in STR)) problems.push(`missing key: ${key}`);
  }
  for (const key of Object.keys(STR)) {
    if (!used.has(key)) problems.push(`unused key: ${key}`);
    const v = STR[key];
    if (!Array.isArray(v) || v.length !== 2) {
      problems.push(`${key}: expected [en, fa]`);
    } else {
      if (!v[0]) problems.push(`${key}: empty English string`);
      if (!v[1]) problems.push(`${key}: empty Persian string`);
    }
  }
  console.log(`${name}: catalog entries: ${Object.keys(STR).length}, referenced keys: ${used.size}`);
  return problems.map((p) => `${name}: ${p}`);
}

const catalogs = { app: catalog('app.js'), logs: catalog(LOGS.js) };
const problems = [
  ...twice,
  ...check('dashboard', catalogs.app,
    read(T, list(T, '.html').filter((f) => !LOGS.html.includes(f))),
    read(S, list(S, '.js').filter((f) => f !== LOGS.js))),
  ...check('logs', catalogs.logs, read(T, LOGS.html), read(S, [LOGS.js])),
];

if (problems.length) {
  console.error('\nproblems:');
  for (const p of problems) console.error('  ' + p);
  process.exit(1);
}
console.log('translation catalogs are complete');
