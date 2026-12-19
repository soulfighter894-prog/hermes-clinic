const CACHE_NAME="hermes-pages-v59";
const BASE=new URL("./",self.registration.scope);
const CORE_ASSETS=["","app.css?v=27","app.js?v=57","manifest.webmanifest","icon.svg","icons.svg","apple-touch-icon.png","favicon.png","images/hero-care.svg","images/laser-care.svg","images/rf-care.svg","images/body-care.svg","images/icon-laser.svg","images/icon-rf.svg","images/icon-body.svg"].map(path=>new URL(path,BASE).href);
self.addEventListener("install",event=>event.waitUntil(caches.open(CACHE_NAME).then(cache=>cache.addAll(CORE_ASSETS)).catch(()=>{}).then(()=>self.skipWaiting())));
self.addEventListener("activate",event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(key=>key!==CACHE_NAME).map(key=>caches.delete(key)))).then(()=>self.clients.claim())));
self.addEventListener("fetch",event=>{
 const request=event.request,url=new URL(request.url);
 if(request.method!=="GET"||url.origin!==self.location.origin||!url.pathname.startsWith(new URL("./",self.registration.scope).pathname))return;
 event.respondWith(fetch(request).then(response=>{if(response.ok){const copy=response.clone();caches.open(CACHE_NAME).then(cache=>cache.put(request,copy));}return response;}).catch(()=>caches.match(request).then(hit=>hit||caches.match(new URL("./",self.registration.scope).href))));
});