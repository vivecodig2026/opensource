"use strict";
const count=17, size=9850368, expected="95f18e8c3ca4a2c42a8e6ccfa00845abc2786e2a2b3eedc742f30f614fa70446", name="OmniWord_Desktop_PRO_Windows_x64.exe";
const button=document.getElementById("start"), save=document.getElementById("save"), progress=document.getElementById("progress"), status=document.getElementById("status");
let objectURL=null;
button.addEventListener("click",async()=>{
 button.disabled=true;save.hidden=true;progress.hidden=false;progress.value=0;
 if(objectURL){URL.revokeObjectURL(objectURL);objectURL=null;}
 try{
  if(!window.crypto?.subtle)throw new Error("Abre el sitio mediante HTTPS para verificar la descarga.");
  const parts=new Array(count);let done=0,next=0;
  const worker=async()=>{while(next<count){const n=next++;const r=await fetch("downloads/omniword-desktop-pro-3.0/part-"+String(n).padStart(2,"0")+".txt");if(!r.ok)throw new Error("No se pudo obtener la parte "+(n+1));const raw=atob((await r.text()).trim());const bytes=Uint8Array.from(raw,c=>c.charCodeAt(0));parts[n]=bytes;progress.value=++done;status.textContent="Descargando: "+done+" de "+count+" partes";}};
  await Promise.all(Array.from({length:4},worker));
  const bytes=new Uint8Array(size);let offset=0;for(const part of parts){if(offset+part.length>size)throw new Error("Tamaño incorrecto.");bytes.set(part,offset);offset+=part.length;}
  if(offset!==size||bytes[0]!==77||bytes[1]!==90)throw new Error("Archivo incompleto.");
  status.textContent="Verificando integridad…";
  const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),b=>b.toString(16).padStart(2,"0")).join("");
  if(digest!==expected)throw new Error("La huella SHA-256 no coincide. No se guardará el archivo.");
  objectURL=URL.createObjectURL(new Blob([bytes],{type:"application/octet-stream"}));save.href=objectURL;save.download=name;save.hidden=false;status.textContent="Archivo verificado. Pulsa Guardar archivo EXE.";button.textContent="Preparar nuevamente";button.disabled=false;
 }catch(e){status.textContent="No se pudo preparar la descarga: "+e.message+". Intenta de nuevo.";button.disabled=false;}
});
window.addEventListener("pagehide",()=>{if(objectURL)URL.revokeObjectURL(objectURL);});