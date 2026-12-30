const base=new URL(self.registration.scope);
const enc=new TextEncoder();
let key=null, waiting=[];
self.addEventListener('install',e=>e.waitUntil(self.skipWaiting()));
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('message',e=>{
  if(e.data?.kind!=='key'||!Array.isArray(e.data.key)||e.data.key.length!==32)return;
  e.waitUntil((async()=>{try{key=await crypto.subtle.importKey('raw',new Uint8Array(e.data.key),'AES-GCM',false,['decrypt']);waiting.splice(0).forEach(f=>f(key));e.ports[0]?.postMessage('ok')}catch{e.ports[0]?.postMessage('bad')}})());
});
async function getKey(){
 if(key)return key;
 const cs=await self.clients.matchAll({type:'window',includeUncontrolled:true});
 for(const c of cs)if(new URL(c.url).pathname===base.pathname||new URL(c.url).pathname===base.pathname+'index.html')c.postMessage({kind:'need-key'});
 if(key)return key;
 return new Promise((resolve,reject)=>{const callback=k=>resolve(k);waiting.push(callback);setTimeout(()=>{waiting=waiting.filter(w=>w!==callback);reject(Error('key unavailable'))},4000)});
}
const mime={html:'text/html; charset=utf-8',js:'text/javascript; charset=utf-8',css:'text/css; charset=utf-8',json:'application/json',webp:'image/webp',png:'image/png',jpg:'image/jpeg',jpeg:'image/jpeg',gif:'image/gif',svg:'image/svg+xml',mp4:'video/mp4',m4a:'audio/mp4',mp3:'audio/mpeg',wav:'audio/wav',webm:'video/webm',ogg:'audio/ogg',woff2:'font/woff2',woff:'font/woff',txt:'text/plain'};
function blocked(){return new Response('<!doctype html><title>Invitation required</title><meta name="robots" content="noindex,nofollow"><p>Open the original invitation link. ♡</p>',{status:403,headers:{'Content-Type':'text/html','X-Robots-Tag':'noindex, nofollow','Cache-Control':'no-store'}})}
self.addEventListener('fetch',e=>{
 const url=new URL(e.request.url),prefix=base.pathname+'_gift/';
 if(url.origin!==base.origin||!url.pathname.startsWith(prefix))return;
 e.respondWith((async()=>{try{
 const path=decodeURIComponent(url.pathname.slice(prefix.length))||'index.html';
 if(path.includes('..')||path.startsWith('/'))return blocked();
 const k=await getKey();
 const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(path))),x=>x.toString(16).padStart(2,'0')).join('');
 const response=await fetch(new URL(hash+'.bin?v=15',base),{cache:'no-store'});
 if(!response.ok)return new Response('Not found',{status:404});
 const dat=new Uint8Array(await response.arrayBuffer());
 const clear=await crypto.subtle.decrypt({name:'AES-GCM',iv:dat.slice(0,12),additionalData:enc.encode(path)},k,dat.slice(12));
 const headers=new Headers({'Content-Type':mime[path.split('.').pop().toLowerCase()]||'application/octet-stream','Cache-Control':'no-store','X-Robots-Tag':'noindex, nofollow, noarchive','Accept-Ranges':'bytes','Referrer-Policy':'no-referrer'});
 const range=e.request.headers.get('range');
 if(range){const m=/^bytes=(\d*)-(\d*)$/.exec(range);if(!m)return new Response(null,{status:416,headers:{'Content-Range':'bytes */'+clear.byteLength}});const n=clear.byteLength;let start=m[1]?Number(m[1]):Math.max(0,n-Number(m[2]));let end=m[1]&&m[2]?Math.min(Number(m[2]),n-1):n-1;if(start>=n||end<start)return new Response(null,{status:416,headers:{'Content-Range':'bytes */'+n}});headers.set('Content-Range',`bytes ${start}-${end}/${n}`);headers.set('Content-Length',String(end-start+1));return new Response(clear.slice(start,end+1),{status:206,headers})}
 headers.set('Content-Length',String(clear.byteLength));return new Response(e.request.method==='HEAD'?null:clear,{headers});
 }catch{return blocked()}})());
});
