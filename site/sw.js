// Red Pill service worker: network first, cached copy when offline.
const C = "redpill-v6";
self.addEventListener("install", e => { self.skipWaiting(); e.waitUntil(caches.open(C).then(c => c.addAll(["./", "index.html", "about.html", "heatmap.html", "graph.html", "entity.html", "matrix.html", "sources.html", "exposure.html", "rp-graph.js", "rp-attack.js", "rp-graph.css", "world.json", "icon-192.png"]))); });
self.addEventListener("activate", e => e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== C).map(x => caches.delete(x)))).then(() => self.clients.claim())));
self.addEventListener("fetch", e => {
  if (e.request.method !== "GET" || new URL(e.request.url).origin !== location.origin) return;
  // Always revalidate with the server (cheap 304s): otherwise the browser HTTP cache can serve
  // a page up to 10 minutes old after a deploy. A navigate request can't be re-initialised, so fetch by URL.
  e.respondWith(fetch(e.request.url, { cache: "no-cache", credentials: "same-origin" }).then(r => { const copy = r.clone(); caches.open(C).then(c => c.put(e.request, copy)); return r; })
    .catch(() => caches.match(e.request)));
});
