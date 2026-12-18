import {createClient} from "@supabase/supabase-js";
import {config} from "../config.mjs";
import {verifiedClaims} from "../session-policy.mjs";
const origin="chrome-extension://mnekihlggpfiknbcbkaipagpknebonnn";
export default async function handler(req,res){
 res.setHeader("Cache-Control","no-store");
 res.setHeader("Vary","Origin");
 res.setHeader("X-Content-Type-Options","nosniff");
 if(req.headers.origin!==origin)return res.status(403).json({authenticated:false});
 res.setHeader("Access-Control-Allow-Origin",origin);
 res.setHeader("Access-Control-Allow-Headers","Authorization");
 res.setHeader("Access-Control-Allow-Methods","POST");
 if(req.method==="OPTIONS")return res.status(204).end();
 if(req.method!=="POST")return res.status(405).json({authenticated:false});
 const auth=req.headers.authorization;
 if(typeof auth!=="string"||auth.length>8192||!/^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(auth))return res.status(401).json({authenticated:false});
 try{
  const token=auth.slice(7);
  const client=createClient(config.authUrl,config.publishableKey,{auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false}});
  const {data,error}=await client.auth.getClaims(token);
  if(error||!verifiedClaims(data?.claims))return res.status(401).json({authenticated:false});
  const user=await client.auth.getUser(token);
  if(user.error||!user.data?.user||user.data.user.id!==data.claims.sub||user.data.user.is_anonymous===true)return res.status(401).json({authenticated:false});
  return res.status(200).json({authenticated:true,environment:"staging",scan_enabled:false,execution_enabled:false});
 }catch{return res.status(503).json({authenticated:false});}
}
