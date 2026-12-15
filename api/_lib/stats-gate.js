// All dashboard responses go through this guard, including direct API routes.
import {createHmac,createHash,randomBytes,scrypt,timingSafeEqual} from 'node:crypto';
import {promisify} from 'node:util';
import {getReport} from './report.mjs';
import {loginPage,dashboard} from './stats-view.js';

const origin='https://vercelcom.com',cookieName='__Host-adstats', lifetime=8*3600;
const kdf=promisify(scrypt);
const digest=s=>createHash('sha256').update(s).digest('hex');
const html='text/html; charset=utf-8';
const defaultHeaders={
 'cache-control':'private, no-store, max-age=0, must-revalidate','vercel-cdn-cache-control':'no-store','cdn-cache-control':'no-store',
 'pragma':'no-cache','x-content-type-options':'nosniff','x-frame-options':'DENY','x-robots-tag':'noindex, nofollow, noarchive',
 'referrer-policy':'same-origin','cross-origin-resource-policy':'same-origin','vary':'Cookie, Host'
};
const send=(status,body=null,headers={})=>new Response(body,{status,headers:{...defaultHeaders,...headers}});
const page=(status,body,nonce,extra={})=>send(status,body,{'content-type':html,
 'content-security-policy':"default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; connect-src 'self'; style-src 'nonce-"+nonce+"'; script-src 'nonce-"+nonce+"'; object-src 'none'",...extra});
function signIn(status=200,message='',extra={}){
 const nonce=randomBytes(18).toString('base64');
 return page(status,loginPage.replace('<!--NOTICE-->',message).replace('<style>','<style nonce="'+nonce+'">'),nonce,extra);
}
function redirect(value,seconds){
 return send(303,null,{location:origin+'/stats','set-cookie':cookieName+'='+value+'; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age='+seconds});
}
function allowed(req){
 const u=new URL(req.url),h=req.headers,proto=h.get('x-forwarded-proto');
 return u.hostname==='vercelcom.com'&&!u.port&&!u.username&&!u.password&&
   ['vercelcom.com','vercelcom.com:443'].includes((h.get('host')||'').toLowerCase())&&
   (!proto||proto==='https')&&(u.protocol==='https:'||u.protocol==='http:'&&proto==='https');
}
async function body(req){
 if(req.headers.get('content-encoding')||Number(req.headers.get('content-length')||0)>2048||!req.body)return null;
 const parts=[];
 let length=0;
 for await(const p of req.body){if((length+=p.byteLength)>2048)return null;parts.push(p)}
 return Buffer.concat(parts).toString('utf8');
}
function settings(text){
 const cfg=JSON.parse(text);
 if(!/^[a-f0-9]{32}$/.test(cfg.salt)||!/^[a-f0-9]{64}$/.test(cfg.proof)||!/^[a-f0-9]{64}$/.test(cfg.key)||!Array.isArray(cfg.names))throw Error();
 return cfg;
}
function cookie(req,cfg){
 const matches=(req.headers.get('cookie')||'').split(';').map(s=>s.trim()).filter(s=>s.startsWith(cookieName+'='));
 if(matches.length!==1)return null;
 const value=matches[0].slice(cookieName.length+1);
 if(!/^[A-Za-z0-9_-]{43}$/.test(value))return null;
 return 's'+createHmac('sha256',cfg.key).update(value).digest('hex');
}
const validSession=async (db,key)=>!!key&&(await db.read(
 'SELECT 1 FROM public.ad_dashboard_access WHERE fingerprint=$1 AND expires_at>clock_timestamp()',[key])).length===1;
async function authenticate(req,db,cfg,password){
 if(!password||password.length>128)return signIn(401,'密码不正确，请重试。');
 const address=(req.headers.get('x-vercel-forwarded-for')||req.headers.get('x-real-ip')||'unknown').split(',')[0].trim().slice(0,64);
 const key='r'+createHmac('sha256',cfg.key).update(address).digest('hex');
 const quota=await db.write(
  "INSERT INTO public.ad_dashboard_access AS a(fingerprint,attempts,expires_at) VALUES($1,1,now()+interval '10 minutes') "+
  "ON CONFLICT (fingerprint) DO UPDATE SET attempts=CASE WHEN a.expires_at<=now() THEN 1 ELSE a.attempts+1 END, "+
  "expires_at=CASE WHEN a.expires_at<=now() THEN now()+interval '10 minutes' ELSE a.expires_at END "+
  "WHERE a.expires_at<=now() OR a.attempts<8 RETURNING attempts",[key]);
 if(!quota.length)return signIn(429,'尝试次数过多，请稍后重试。',{'retry-after':'600'});
 const computed=await kdf(password,Buffer.from(cfg.salt,'hex'),32,{N:32768,r:8,p:3,maxmem:64*1024*1024});
 if(!timingSafeEqual(computed,Buffer.from(cfg.proof,'hex')))return signIn(401,'密码不正确，请重试。');
 const token=randomBytes(32).toString('base64url');
 const hash='s'+createHmac('sha256',cfg.key).update(token).digest('hex');
 await db.write("WITH cleanup AS (DELETE FROM public.ad_dashboard_access WHERE fingerprint=$1 OR expires_at<=now()) "+
   "INSERT INTO public.ad_dashboard_access(fingerprint,attempts,expires_at) VALUES($2,0,now()+interval '8 hours')",[key,hash]);
 return redirect(token,lifetime);
}
export async function serve(req,db,config){
 try{
  if(!allowed(req))return send(404);
  const get=req.method==='GET'||req.method==='HEAD';
  const h=req.headers;
  if(!get&&req.method!=='POST')return send(405);
  if(!get&&(h.get('origin')!==origin||(h.has('sec-fetch-site')&&h.get('sec-fetch-site')!=='same-origin')))return send(403);
  if(!db||!config)return send(503);
  const cfg=settings(config),key=cookie(req,cfg);
  if(get){
   if(!await validSession(db,key))return signIn();
   const nonce=randomBytes(18).toString('base64');
   return page(200,dashboard.replaceAll('__CSP_NONCE__',nonce),nonce);
  }
  const type=(h.get('content-type')||'').split(';')[0].trim().toLowerCase();
  if(type==='application/x-www-form-urlencoded'){
   const text=await body(req);
   if(text===null)return send(400);
   const form=new URLSearchParams(text);
   if(form.get('action')==='logout'){
     if(key)await db.write('DELETE FROM public.ad_dashboard_access WHERE fingerprint=$1',[key]);
     return redirect('',0);
   }
   return await authenticate(req,db,cfg,form.get('password'));
  }
  if(!await validSession(db,key))return send(401);
  if(type!=='application/json'||h.get('x-stats-view')!=='1')return send(403);
  const raw=await body(req);
  let args;
  try{args=JSON.parse(raw)}catch{return send(400)}
  if(!args||!['today','yesterday','7d','30d'].includes(args.range))return send(400);
  const f=args.filters??{};
  if(typeof f!=='object'||Array.isArray(f)||Object.keys(f).some(k=>!['zone','slot','city','host','source'].includes(k)))return send(400);
  let data;
  try{data=await getReport(db.read,args.range,f)}catch(e){if(e instanceof TypeError)return send(400);throw e}
  const names=new Map(cfg.names.map(n=>[digest(n),n]));
  for(const h of data.hosts)h.label=names.get(h.name)??'未匹配域名';
  for(const r of data.recent)r.hostLabel=names.get(r.host)??'未匹配域名';
  return send(200,JSON.stringify(data),{'content-type':'application/json; charset=utf-8'});
 }catch{return send(503,'服务暂时不可用，请稍后重试。',{'content-type':'text/plain; charset=utf-8'})}
}
