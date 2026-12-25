// Encrypted local history prototype: local-first, metadata only.
// AES-256-GCM + PBKDF2-HMAC-SHA256 (600k, OWASP), fresh 96-bit IV per seal,
// 16-byte salt, non-extractable key, AAD binds envelope header.
// Never store secret values: reject secret-like keys/values before sealing.
const enc=new TextEncoder(),dec=new TextDecoder();
const b64=b=>btoa(String.fromCharCode(...b));
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const SECRET_KEY=/token|secret|password|credential|private.?key|api.?key/i;
const SECRET_VAL=/^(gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|-----BEGIN)/;
export function assertMetadataOnly(v,path='$'){
  if(typeof v==='string'&&SECRET_VAL.test(v))throw new TypeError(`Secret-like value at ${path}`);
  if(Array.isArray(v))v.forEach((x,i)=>assertMetadataOnly(x,`${path}[${i}]`));
  else if(v&&typeof v==='object')for(const[k,x]of Object.entries(v)){
    if(SECRET_KEY.test(k))throw new TypeError(`Secret-like key at ${path}.${k}`);
    assertMetadataOnly(x,`${path}.${k}`);
  }
  return v;
}
async function derive(pass,salt,iterations){
  const km=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations,hash:'SHA-256'},km,
    {name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
export async function sealHistory(passphrase,history,{iterations=600_000}={}){
  if(!passphrase||passphrase.length<8)throw new TypeError('Passphrase too short');
  assertMetadataOnly(history);
  const salt=crypto.getRandomValues(new Uint8Array(16));
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const header={format:'scopemosaic-history',version:1,kdf:'PBKDF2-HMAC-SHA256',iterations,cipher:'AES-256-GCM'};
  const key=await derive(passphrase,salt,iterations);
  const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(JSON.stringify(header))},
    key,enc.encode(JSON.stringify(history)));
  return {...header,salt:b64(salt),iv:b64(iv),ciphertext:b64(new Uint8Array(ct))};
}
export async function openHistory(passphrase,envelope){
  const {salt,iv,ciphertext,...header}=envelope;
  if(header.format!=='scopemosaic-history'||header.version!==1)throw new TypeError('Unknown envelope');
  const key=await derive(passphrase,unb64(salt),header.iterations);
  const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(iv),
    additionalData:enc.encode(JSON.stringify(header))},key,unb64(ciphertext));
  return assertMetadataOnly(JSON.parse(dec.decode(pt)));
}
