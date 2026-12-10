const CACHE_NAME = "fox-voice-chat-v2";
const ASSETS = [
  "/Fox-voice-chat-room/",
  "/Fox-voice-chat-room/index.html",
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
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  event.respondWith(
    caches.match(event.request).then((cached) => cached || fetch(event.request))
  );
});
