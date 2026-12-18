import {config} from "./config.mjs";
export function verifiedClaims(claims,now=Math.floor(Date.now()/1000)){
 if(!claims||claims.iss!==config.authUrl+"/auth/v1"||claims.client_id!==config.clientId||claims.role!=="authenticated"||claims.is_anonymous===true) return false;
 if(!(claims.aud==="authenticated"||Array.isArray(claims.aud)&&claims.aud.length===1&&claims.aud[0]==="authenticated"))return false;
 if(typeof claims.sub!=="string"||!/^[a-f0-9-]{36}$/i.test(claims.sub)||typeof claims.exp!=="number"||claims.exp<=now)return false;
 if(typeof claims.iat!=="number"||claims.iat>now+30||typeof claims.session_id!=="string"||!claims.session_id)return false;
 return true;
}
