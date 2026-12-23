// OPOSITE service worker.
//
// This does NOT make scanning work offline - that always needs the
// Railway backend, which needs real internet access, same as every
// other bug-bounty tool out there. What this DOES do: let the static
// shell (the page itself, fonts, icons) load instantly on a repeat
// visit, and let the browser treat this as a real installable app
// ("Add to Home Screen") instead of just a bookmark.

const CACHE_NAME = "oposite-shell-v3";
const SHELL_FILES = ["/", "/app/", "/manifest.json", "/icon-192.png", "/icon-512.png", "/favicon.png"];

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
