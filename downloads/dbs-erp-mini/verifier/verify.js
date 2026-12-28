"use strict";
const URL_INDEX="https://dominos-dbs.com/downloads/dbs-erp-mini/user-releases/latest.json";
const VERSION="0.9.0", PRODUCT="DBS - ERP_mini", META=16*1024*1024, MAX=1024*1024*1024;
const PROD=Object.freeze({release:"MCowBQYDK2VwAyEAS1ZOWfL+ckDC8D/A2K+wc4RX853jOP/MLZ7kULX3bLw=",releasePin:"732cec485fd07a08a761d84da2549a42b52dc96fb84996d3dcdd3b04580e3619",activation:"MCowBQYDK2VwAyEA2EBi9S3HiBkRtoOD6394VXW7jukBmZ3xhbT4cU2Dnik=",activationPin:"24b4e9fc711c548a592db780e042f224722671c563eabfc46f302f25ff41a514"});
const enc=new TextEncoder(), dec=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});
function requireIt(b,m){if(!b)throw Error(m)}
const hex=s=>typeof s==="string"&&/^[0-9a-f]{64}$/.test(s);
const dict=o=>o!==null&&typeof o==="object"&&!Array.isArray(o);
const exact=(o,keys)=>dict(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
function canonical(v,depth=0){requireIt(depth<=20,"JSON trop profond");if(dict(v))return "{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canonical(v[k],depth+1)).join(",")+"}";if(Array.isArray(v))return "["+v.map(x=>canonical(x,depth+1)).join(",")+"]";return JSON.stringify(v)}
const digest=async b=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",b))).map(n=>n.toString(16).padStart(2,"0")).join("");
function b64(s){requireIt(typeof s==="string"&&/^[A-Za-z0-9+/]+={0,2}$/.test(s),"Base64 invalide");const v=atob(s);requireIt(btoa(v)===s,"Base64 non canonique");return Uint8Array.from(v,c=>c.charCodeAt(0))}
async function pinned(spki,pin){requireIt(hex(pin),"Empreinte de cle invalide");const k=await crypto.subtle.importKey("spki",b64(spki),{name:"Ed25519"},true,["verify"]);requireIt(await digest(await crypto.subtle.exportKey("raw",k))===pin,"Cle publique incorrecte");return k}
function timestamp(s){requireIt(typeof s==="string"&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s)&&s.slice(0,4)!=="0000","Date invalide");let t=Date.parse(s);requireIt(Number.isFinite(t)&&new Date(t).toISOString()===s.replace("Z",".000Z"),"Date non canonique");return t}
function version(v){requireIt(typeof v==="string"&&/^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/.test(v),"Version non canonique");return v.split(".").reduce((a,x)=>a*1000+Number(x),0)}
function descriptor(o,name,max=MAX){requireIt(exact(o,["name","size","sha256"])&&o.name===name&&Number.isSafeInteger(o.size)&&o.size>0&&o.size<=max&&hex(o.sha256),"Actif invalide : "+name)}
function pair(o,target,src){requireIt(exact(o,["manifest","archive"]),"Actifs incomplets");let n=target;if(src!==undefined){requireIt(version(src)<version(target),"Delta invalide");n=src+"-"+target}descriptor(o.manifest,"manifest-"+n+".json",META);descriptor(o.archive,"DBS-ERP_mini-user-"+n+".zip")}
async function verify(raw,approved,file,trust=PROD,now=Date.now()){
 requireIt(hex(approved),"Empreinte independante manquante");requireIt(raw instanceof Uint8Array&&raw.byteLength>0&&raw.byteLength<=META,"Index trop grand ou absent");
 requireIt(await digest(raw)===approved,"Index different de l'empreinte autorisee");
 requireIt(trust.releasePin!==trust.activationPin&&!["7daa7dada517192b269b0e1219950f44ee1da51875493d59e4b33e41e64b6c45","ce90a4ecf8afb7a8b1ef1fc43538eb7e545e60e1e382ece4e9f52cdf04aead21"].includes(trust.releasePin),"Cles non distinctes ou QA");
 const key=await pinned(trust.release,trust.releasePin);await pinned(trust.activation,trust.activationPin);
 const s=dec.decode(raw);const doc=JSON.parse(s);
 requireIt(canonical(doc)===s,"JSON non canonique (ou champs doubles)");
 requireIt(exact(doc,["payload","signature"])&&dict(doc.payload),"Enveloppe invalide");
 const sig=b64(doc.signature);requireIt(sig.byteLength===64&&await crypto.subtle.verify("Ed25519",key,sig,enc.encode(canonical(doc.payload))),"Signature Ed25519 non valide");
 const p=doc.payload;
 requireIt(exact(p,["product","channel","format","version","issued_at","expires_at","release_notes","installer","full","deltas"]),"Index incomplet");
 requireIt(p.product===PRODUCT&&p.channel==="dbs-mini-user-stable"&&p.format==="dbs-mini-user-index-v1"&&p.version===VERSION,"Produit, canal ou version incorrecte");
 let i=timestamp(p.issued_at),e=timestamp(p.expires_at);requireIt(i<=now&&now<e&&i<e&&e-i<=31*86400000,"Index expire, futur ou periode invalide");
 requireIt(Array.isArray(p.release_notes)&&p.release_notes.length>=1&&p.release_notes.length<=32&&p.release_notes.every(n=>typeof n==="string"&&Array.from(n).length<=500&&n.trim().length>0&&!/\p{C}/u.test(n)),"Notes de version invalides");
 descriptor(p.installer,"DBS-ERP_mini-user-Setup-"+VERSION+".exe");pair(p.full,VERSION);
 requireIt(dict(p.deltas)&&Object.keys(p.deltas).length<=128,"Deltas invalides");for(const [src,d] of Object.entries(p.deltas))pair(d,VERSION,src);
 requireIt(file&&file.name===p.installer.name&&file.size===p.installer.size,"Nom ou taille du Setup incorrect");
 const bytes=await file.arrayBuffer();requireIt(bytes.byteLength===p.installer.size&&await digest(bytes)===p.installer.sha256,"Empreinte du Setup incorrecte");
 return {format:"dbs-mini-native-first-verifier-v1",product:PRODUCT,setup_sha256:p.installer.sha256,version:VERSION,index_sha256:approved,release_pin:trust.releasePin,activation_pin:trust.activationPin};
}
async function fetchIndex(){
 const ctrl=new AbortController();const timer=setTimeout(()=>ctrl.abort(),30000);
 try{const r=await fetch(URL_INDEX,{method:"GET",redirect:"error",credentials:"omit",cache:"no-store",referrerPolicy:"no-referrer",signal:ctrl.signal});
 requireIt(r.status===200&&r.url===URL_INDEX&&!r.redirected&&r.body,"Origine ou reponse refusee");
 const len=r.headers.get("content-length");requireIt(len===null||(/^\d+$/.test(len)&&Number(len)<=META),"Index trop grand");
 const read=r.body.getReader();let total=0,chunks=[];try{while(true){const {done,value}=await read.read();if(done)break;total+=value.length;requireIt(total<=META,"Index trop grand");chunks.push(value)}}finally{await read.cancel().catch(()=>{})}
 const out=new Uint8Array(total);let pos=0;for(const c of chunks){out.set(c,pos);pos+=c.length}return out;
 }finally{clearTimeout(timer)}
}
if(typeof module!=="undefined")module.exports={verify,canonical,digest,PROD,pinned,fetchIndex,URL_INDEX};
