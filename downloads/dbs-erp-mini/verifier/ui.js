"use strict";
const $=id=>document.getElementById(id);
let result=null,busy=false;
const status=(msg,kind="")=>{$("status").textContent=msg;$("status").className=kind};
function state(){result=null;$("save").disabled=true;$("check").disabled=busy||!hex($("approval").value.trim())||!$("setup").files.length}
$("approval").addEventListener("input",state);$("setup").addEventListener("change",state);
$("check").addEventListener("click",async()=>{
 busy=true;state();$("approval").disabled=$("setup").disabled=true;status("Verification locale en cours...");
 try{const approved=$("approval").value.trim();result=await verify(await fetchIndex(),approved,$("setup").files[0]);status("Setup authentifie : signature, cle, taille et empreinte correspondent. Enregistrez le recu dans le meme dossier que le Setup.","ok")}
 catch(e){result=null;status("Verification refusee : "+e.message+". Ne lancez pas le fichier.","bad")}
 finally{busy=false;$("approval").disabled=$("setup").disabled=false;$("check").disabled=false;$("save").disabled=!result}
});
$("save").addEventListener("click",()=>{if(!result)return;const blob=new Blob([canonical(result)],{type:"application/json"});const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download="setup-receipt.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);status("Recu genere. Verifiez que son nom est exactement setup-receipt.json et placez-le a cote du Setup. Respectez les alertes Windows et Kaspersky.","ok")});
state();
