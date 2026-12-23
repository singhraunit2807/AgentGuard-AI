import { createClient } from '@supabase/supabase-js';
let clientPromise;
async function client(){
 if(!clientPromise){
  clientPromise=(async()=>{
   const response=await fetch('/auth/config',{cache:'no-store',credentials:'same-origin',redirect:'error'});
   if(!response.ok)throw Error('Authentication service unavailable.');
   const cfg=await response.json();
   return createClient(cfg.url,cfg.key,{auth:{flowType:'pkce',persistSession:true,autoRefreshToken:false,detectSessionInUrl:false}});
  })().catch(err=>{clientPromise=undefined;throw err;});
 }
 return clientPromise;
}
export async function getScanToken(){
 const auth=await client();
 const {data,error}=await auth.auth.getSession();
 if(error)throw error;
 return data.session?.access_token||null;
}

export async function signOutWorkspace(){
 const auth=await client();
 const {error}=await auth.auth.signOut({scope:'local'});
 if(error)throw error;
}
