import { neon } from '@neondatabase/serverless';
import { serve } from './_lib/stats-gate.js';

async function handle(request) {
 const url=process.env.DATABASE_URL, config=process.env.STATS_ACCESS_V1;
 if(!url||!config)return serve(request,null,null);
 try{
  const sql=neon(url);
  const run=async(text,params,readOnly)=>{
   const [rows]=await sql.transaction([sql.query(text,params)],{readOnly,fetchOptions:{signal:AbortSignal.timeout(9000)}});
   return rows;
  };
  return await serve(request,{read:(q,p)=>run(q,p,true),write:(q,p)=>run(q,p,false)},config);
 }catch{return serve(request,null,null)}
}
export async function GET(request){return handle(request)}
export async function POST(request){return handle(request)}

