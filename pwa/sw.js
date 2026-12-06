/* Senior Scam Shield Service Worker
 * Precaches all app assets for 100% offline analysis.
 * Zero external requests, zero analytics, zero telemetry.
 */

const CACHE_NAME = "senior-scam-shield-v1";
const PRECACHE_ASSETS = [
  "./",
  "./index.html",
  "./styles.css",
  "./engine.js",
  "./app.js",
  "./manifest.webmanifest",
  "./icons/icon.svg",
  "./icons/icon-192.png",
  "./icons/icon-512.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE_ASSETS))
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((key) => key !== CACHE_NAME)
          .map((oldKey) => caches.delete(oldKey))
      )
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;
  const requestUrl = new URL(event.request.url);
  if (requestUrl.origin !== self.location.origin) return;

  // Serve cached index.html for share_target navigations (?title=&text=&url=)
  if (event.request.mode === "navigate") {
    event.respondWith(
      caches
        .match("./index.html", { ignoreSearch: true })
        .then((cached) => cached || fetch(event.request))
    );
    return;
  }

  event.respondWith(
    caches
      .match(event.request, { ignoreSearch: true })
      .then((cached) => cached || fetch(event.request))
  );
});
