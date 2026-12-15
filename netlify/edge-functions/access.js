// Password-only access gate; secrets stay in runtime environment variables.
const enc = new TextEncoder();
const COOKIE = "__Host-speck_session", TTL = 12*60*60;
const base = {"Cache-Control":"private, no-store","CDN-Cache-Control":"no-store","Netlify-CDN-Cache-Control":"no-store","X-Robots-Tag":"noindex, nofollow","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff"};
const hex = x => Array.from(new Uint8Array(x),b=>b.toString(16).padStart(2,"0")).join("");
async function equal(a,b){
 const [x,y]=await Promise.all([a,b].map(s=>crypto.subtle.digest("SHA-256",enc.encode(s))));
 const u=new Uint8Array(x),v=new Uint8Array(y);let d=0;for(let i=0;i<u.length;i++)d|=u[i]^v[i];return d===0;
}
async function signature(secret,password,origin,expiry,nonce){
 const key=await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 return hex(await crypto.subtle.sign("HMAC",key,enc.encode(JSON.stringify(["speck-v2",origin,password,expiry,nonce]))));
}
function plain(status,body,extra={}){return new Response(body,{status,headers:{...base,"Content-Type":"text/plain; charset=utf-8",...extra}});}
function login(status=401,wrong=false){
 const html='<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Private workspace</title><style>html{color-scheme:dark;font:16px system-ui;background:#0b1220;color:#e5edf5}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;box-sizing:border-box}main{width:min(100%,360px);padding:28px;background:#132135;border:1px solid #344861;border-radius:14px;box-sizing:border-box}h1{font-size:25px;margin-top:0}label{display:block;margin-bottom:8px}input,button{box-sizing:border-box;width:100%;font:inherit;padding:12px;border-radius:7px}input{background:#0b1220;color:white;border:1px solid #657e98}button{margin-top:14px;border:0;background:#b9d9ef;color:#142238;font-weight:600;cursor:pointer}p{color:#fac4bd}</style></head><body><main><h1>Private workspace</h1>'+(wrong?'<p role="alert">Incorrect password</p>':'')+'<form method="post" action="/__speck/login"><label for="pw">Password</label><input id="pw" name="password" type="password" autocomplete="current-password" required autofocus maxlength="256"><button type="submit">Enter</button></form></main></body></html>';
 return new Response(html,{status,headers:{...base,"Content-Type":"text/html; charset=utf-8","X-Frame-Options":"DENY","Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}});
}
async function form(request){
 if(!/^application\/x-www-form-urlencoded(?:;|$)/i.test(request.headers.get("content-type")||"")||!request.body)return null;
 const reader=request.body.getReader();let size=0;const chunks=[];
 try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>4096){await reader.cancel();return null;}chunks.push(value);}}
 finally{reader.releaseLock();}
 const bytes=new Uint8Array(size);let offset=0;for(const c of chunks){bytes.set(c,offset);offset+=c.length;}
 const fields=new URLSearchParams(new TextDecoder().decode(bytes));return fields.getAll("password").length===1?fields.get("password"):null;
}
function redirect(cookie){return new Response(null,{status:303,headers:{...base,Location:"/","Set-Cookie":cookie}});}
const cookieFlags="; Path=/; Secure; HttpOnly; SameSite=Lax";
export default async (request,context)=>{
 try{
  const password=Netlify.env.get("SPECK_SITE_PASSWORD"),secret=Netlify.env.get("SPECK_SESSION_SECRET");
  if(!password||password.length<8||password.length>256||!secret||secret.length<32||secret===password)return plain(503,"Access not configured.");
  const url=new URL(request.url),now=Math.floor(Date.now()/1000);
  if(url.protocol!=="https:")return plain(403,"HTTPS required.");
  if(url.pathname==="/__speck/login"){
   if(request.method==="GET"||request.method==="HEAD")return login(200);
   if(request.method!=="POST")return plain(405,"Method not allowed.",{Allow:"GET, HEAD, POST"});
   if(request.headers.get("origin")!==url.origin)return plain(403,"Invalid origin.");
   const supplied=await form(request);
   if(!supplied||supplied.length>256||!await equal(supplied,password))return login(401,true);
   const expiry=now+TTL,nonce=hex(crypto.getRandomValues(new Uint8Array(16)));
   const sig=await signature(secret,password,url.origin,expiry,nonce);
   return redirect(COOKIE+"="+expiry+"."+nonce+"."+sig+"; Max-Age="+TTL+cookieFlags);
  }
  if(url.pathname==="/__speck/logout"){
   if(request.method!=="POST"||request.headers.get("origin")!==url.origin)return plain(405,"Use a same-site POST to sign out.");
   return redirect(COOKIE+"=; Max-Age=0"+cookieFlags);
  }
  const token=(request.headers.get("cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(COOKIE+"="))?.slice(COOKIE.length+1)||"";
  const parts=/^(\d{10})\.([a-f0-9]{32})\.([a-f0-9]{64})$/.exec(token);
  if(!parts||Number(parts[1])<=now||Number(parts[1])>now+TTL||!await equal(parts[3],await signature(secret,password,url.origin,Number(parts[1]),parts[2])))return login();
  const next=await context.next();const headers=new Headers(next.headers);for(const [k,v] of Object.entries(base))headers.set(k,v);
  return new Response(next.body,{status:next.status,statusText:next.statusText,headers});
 }catch{return plain(503,"Access temporarily unavailable.");}
};
export const config={path:"/*",onError:"fail"};
