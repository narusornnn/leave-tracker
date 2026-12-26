// สถิติการลา — service worker: lets the app install on PC/phone and open its shell offline.
// Only same-origin GET requests are cached; database (Supabase) calls always go to the network.
const CACHE = 'leave-v1.19.0';
const SHELL = ['/', '/manifest.webmanifest', '/icon.svg', '/icon-192.png', '/icon-512.png', '/icon-180.png'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const r = e.request, u = new URL(r.url);
  if (r.method !== 'GET' || u.origin !== location.origin) return;
  // network first, so a new version shows as soon as it is online; fall back to cache offline
  e.respondWith(fetch(r).then(res => {
    if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put(r.mode === 'navigate' ? '/' : r, copy)); }
    return res;
  }).catch(() => caches.match(r.mode === 'navigate' ? '/' : r)));
});
