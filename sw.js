const CACHE_NAME = "fox-voice-chat-v36";
const ASSETS = [
  "/Fox-voice-chat-room/",
  "/Fox-voice-chat-room/index.html",
  "/Fox-voice-chat-room/jackpot_hero.html",
  "/Fox-voice-chat-room/privacy-policy.html",
  "/Fox-voice-chat-room/manifest.webmanifest",
  "/Fox-voice-chat-room/icon-192.png",
  "/Fox-voice-chat-room/icon-512.png"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(ASSETS))
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  if (!event.request.url.startsWith("http")) return;
  event.respondWith(
    fetch(event.request)
      .then((res) => {
        const copy = res.clone();
        caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
        return res;
      })
      .catch(() => caches.match(event.request))
  );
});
