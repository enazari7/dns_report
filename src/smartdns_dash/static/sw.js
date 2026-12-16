/* Service worker: shell caching only.
 *
 * Deliberately minimal. Every panel in this dashboard shows live state, and a
 * stale cached answer would be worse than an error message - "sniproxy is
 * running" from ten minutes ago is a lie, not a convenience. So API responses
 * are never cached; only the static files are, and even those only as a
 * fallback for a request that failed on a bad connection.
 */
/* Registered as sw.js?v=<version>, so each release starts a fresh cache and
   drops the previous one. */
const CACHE = 'smartdns-shell-' + (new URL(self.location).searchParams.get('v') || 'dev');

self.addEventListener('install', () => self.skipWaiting());

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  const isShell = /\.(css|js|svg|woff2|webmanifest)$/.test(url.pathname);

  /* Anything that is not a static asset - the page itself, every /api/ route,
     the SSE stream - goes straight to the network, always. */
  if (e.request.method !== 'GET' || !isShell) return;

  e.respondWith(
    fetch(e.request)
      .then((resp) => {
        if (resp && resp.ok) {
          const copy = resp.clone();
          caches.open(CACHE).then((c) => c.put(e.request, copy)).catch(() => {});
        }
        return resp;
      })
      .catch(() => caches.match(e.request))
  );
});
