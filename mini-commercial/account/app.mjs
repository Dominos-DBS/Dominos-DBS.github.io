import {permittedConfig,takeLink,verifySession,validPassword,setOwnerPassword} from './flow.mjs';
const status=document.getElementById('status'),form=document.getElementById('password-form'),pass=document.getElementById('password'),repeat=document.getElementById('repeat'),button=document.getElementById('submit');
const msg=s=>status.textContent=s;
const closed='Ce lien n’est plus utilisable. Demandez un nouveau lien à DBS.';
const config=window.DBS_ACCOUNT_CONFIG;
let link=takeLink(location.hash,location.search);
// Remove credentials immediately; no storage, console, analytics, or navigation with token.
history.replaceState(null,'',location.pathname);
if(!permittedConfig(config,location)||!link){link=null;msg(closed);}else{
 const client=window.supabase.createClient(config.project,config.publishableKey,{auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false}});
 const auth=client.auth;
 let valid=false;
 try{valid=await verifySession(auth,link,config.allowedSubjectHash);}finally{link=null;}
 if(!valid){msg(closed);}else{
  msg('Adresse e-mail vérifiée. Choisissez votre mot de passe.');form.hidden=false;
  form.addEventListener('submit',async e=>{e.preventDefault();if(button.disabled)return;const a=pass.value,b=repeat.value;if(!validPassword(a,b)){msg('Les mots de passe doivent correspondre et contenir au moins 12 caractères.');return;}button.disabled=true;pass.value='';repeat.value='';msg('Enregistrement sécurisé…');const ok=await setOwnerPassword(auth,config.allowedSubjectHash,a);if(ok){form.hidden=true;msg('Votre mot de passe a été enregistré. Vous pouvez revenir dans DBS Mini et activer les services en ligne.');try{await auth.signOut({scope:'local'});}catch{/* no secret or diagnostic output */}}else{form.hidden=true;msg('Impossible de terminer cette opération. Demandez un nouveau lien à DBS.');}button.disabled=false;});
 }
}
