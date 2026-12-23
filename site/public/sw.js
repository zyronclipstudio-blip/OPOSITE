// OPOSITE service worker.
//
// The website is a download and information portal. Caching its static
// shell lets the page reopen offline after the first successful visit.
// Security tools run in the local desktop app, not in this service worker.

const CACHE_NAME = "oposite-shell-v4";
const SHELL_FILES = ["/", "/manifest.json", "/icon-192.png", "/icon-512.png", "/favicon.png"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_FILES)).catch(() => {})
  );
  // Wait until existing tabs close so a version change cannot interrupt an active task.
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((names) =>
      Promise.all(names.filter((n) => n.startsWith("oposite-shell-") && n !== CACHE_NAME).map((n) => caches.delete(n)))
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);

  // Never cache API calls to the backend - those must always be live.
  if (url.pathname.startsWith("/api/") || event.request.method !== "GET") {
    return;
  }

  // Shell files: try the network first so updates show up quickly,
  // fall back to the cached copy if offline.
  event.respondWith(
    fetch(event.request)
      .then((response) => {
        const copy = response.clone();
        caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy)).catch(() => {});
        return response;
      })
      .catch(() => caches.match(event.request))
  );
});
