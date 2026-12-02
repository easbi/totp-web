/* TOTP Vault — no external scripts, secrets and PIN backup stay out of the DOM after processing. */
'use strict';
const $ = (selector, parent=document) => parent.querySelector(selector);
const $$ = (selector, parent=document) => Array.from(parent.querySelectorAll(selector));
const sleep = ms => new Promise(resolve => setTimeout(resolve,ms));
function readableCode(code){ return code.length===8 ? code.slice(0,4)+' '+code.slice(4) : code.slice(0,3)+' '+code.slice(3); }
function textOf(el, value){if(el)el.textContent=value;}
async function safeCopy(value,button){
  try {await navigator.clipboard.writeText(value);const old=button.textContent;button.textContent='Tersalin ✓';setTimeout(()=>button.textContent=old,1600);} 
  catch(e){alert('Gagal menyalin. Salin manual dari layar.');}
}
$$('[data-confirm]').forEach(form=>form.addEventListener('submit', event=>{if(!confirm(form.dataset.confirm))event.preventDefault();}));
$$('[data-copy-target]').forEach(btn=>btn.addEventListener('click',()=>{const node=document.getElementById(btn.dataset.copyTarget);if(node)safeCopy(node.value,btn);}));
// Share via WhatsApp is optional and only offered immediately after creation.
// Never persist the plaintext link or PIN in localStorage or the database.
const whatsappButton=$('#share-whatsapp');
if(whatsappButton)whatsappButton.addEventListener('click',()=>{
  const link=$('#generated-link')?.value||'';
  const pin=$('#generated-pin')?.value||'';
  if(!link||!pin){alert('Link/PIN sudah tidak tersedia. Buat link baru untuk membagikan.');return;}
  const recipient=whatsappButton.dataset.recipient?.trim();
  const account=whatsappButton.dataset.account||'TOTP';
  const expiry=whatsappButton.dataset.expiry||'';
  const message=['Akses TOTP sementara',`Akun: ${account}`,...(recipient?[`Untuk: ${recipient}`]:[]),`Link: ${link}`,`PIN: ${pin}`,`Berlaku hingga: ${expiry}`,'Jangan teruskan pesan ini kepada orang lain.'].join('\n');
  // The WhatsApp URL includes sensitive link+PIN: it is opened only on explicit click.
  window.open('https://wa.me/?text='+encodeURIComponent(message),'_blank','noopener,noreferrer');
});
$$('[data-copy-otp]').forEach(btn=>btn.addEventListener('click',()=>{const panel=btn.closest('.otp-card,.otp-panel');const code=panel?.dataset.rawCode;if(code)safeCopy(code,btn);}));

// Fetch OTPs server-side. Never store secret keys in browser localStorage or page HTML.
function liveCodes(container,url,shared=false){
  let offset=0,lastFetch=0,busy=false,firstLoad=true;
  const cards=shared?[container]:$$('[data-account-id]',container);
  function updateClock(){
    const ts=Math.floor(Date.now()/1000)+offset;
    const exp=parseInt(container.dataset.expiresAt||'0',10);
    if(shared && exp>0 && ts>=exp){
      textOf($('[data-otp-code]',container),'Akses berakhir');
      const btn=$('[data-copy-otp]',container);if(btn)btn.disabled=true;
      container.dataset.rawCode='';return;
    }
    cards.forEach(card=>{
      const period=parseInt(card.dataset.period||container.dataset.period||'30',10);
      const remain=period-(ts%period);
      textOf($('[data-otp-seconds]',card),String(remain).padStart(2,'0'));
      const p=$('[data-otp-progress]',card);if(p)p.style.width=((remain/period)*100)+'%';
      const ring=$('[data-ring]',card);if(ring)ring.style.setProperty('--progress',String(remain/period*360)+'deg');
    });
    const elapsed=Date.now()-lastFetch;
    if(!busy && (firstLoad || elapsed>(shared?5000:8000))) fetchCodes();
  }
  async function fetchCodes(){
    if(busy)return;
    busy=true;lastFetch=Date.now();
    try {
      const response=await fetch(url,{credentials:'same-origin',cache:'no-store',headers:{'Accept':'application/json'}});
      const data=await response.json();
      if(!response.ok||!data.ok)throw new Error(data.error||'Akses gagal');
      offset=data.server_time-Math.floor(Date.now()/1000);
      if(shared){
        container.dataset.expiresAt=data.expires_at;
        container.dataset.period=data.period;
        container.dataset.rawCode=data.code;
        textOf($('[data-otp-code]',container),readableCode(data.code));
        const btn=$('[data-copy-otp]',container);if(btn)btn.disabled=false;
      } else {
        for(const item of data.items){
          const card=$(`[data-account-id="${item.id}"]`,container);
          if(!card)continue;
          card.dataset.period=item.period;card.dataset.rawCode=item.code;
          textOf($('[data-otp-code]',card),readableCode(item.code));
          const btn=$('[data-copy-otp]',card);if(btn)btn.disabled=false;
        }
      }
    }catch(error){
      if(shared){textOf($('[data-otp-code]',container),'Tidak tersedia');container.dataset.rawCode='';const btn=$('[data-copy-otp]',container);if(btn)btn.disabled=true;}
      else if(firstLoad){cards.forEach(card=>textOf($('[data-otp-code]',card),'Gagal memuat'));}
    }finally{busy=false;firstLoad=false;}
  }
  fetchCodes();updateClock();setInterval(updateClock,1000);
}
const adminGrid=$('[data-admin-codes]');if(adminGrid)liveCodes(adminGrid,adminGrid.dataset.adminCodes);
const sharePanel=$('[data-code-endpoint]');if(sharePanel)liveCodes(sharePanel,sharePanel.dataset.codeEndpoint,true);
const searchInput=$('#search-account');if(searchInput)searchInput.addEventListener('input',()=>{
  const term=searchInput.value.trim().toLowerCase();$$('[data-account-name]').forEach(card=>{card.hidden=!card.dataset.accountName.includes(term);});
});

// QR scanned entirely locally; no image uploaded to application or third-party service.
const qrFile=$('#qr-file');
const cameraStart=$('#start-camera'),cameraStop=$('#stop-camera'),cameraVideo=$('#qr-camera');
let cameraStream=null,scanTimer=null;
function applyQrText(text){
 const status=$('#qr-status');
 if(text.startsWith('otpauth://totp/') && $('#otpauth-uri')){$('#otpauth-uri').value=text;textOf(status,'QR TOTP dibaca. Klik Simpan akun.');}
 else if(text.startsWith('otpauth-migration://') && $('#migration-url')){$('#migration-url').value=text;textOf(status,'QR migrasi Google Authenticator dibaca. Klik Impor URL Migration.');}
 else throw new Error('QR bukan TOTP yang kompatibel.');
}
function stopCamera(){if(scanTimer)clearInterval(scanTimer);scanTimer=null;cameraStream?.getTracks().forEach(track=>track.stop());cameraStream=null;if(cameraVideo){cameraVideo.srcObject=null;cameraVideo.hidden=true;}if(cameraStop)cameraStop.hidden=true;if(cameraStart)cameraStart.hidden=false;}
if(cameraStop)cameraStop.addEventListener('click',stopCamera);
if(cameraStart)cameraStart.addEventListener('click',async()=>{
 const status=$('#qr-status');
 if(!('BarcodeDetector' in window)||!navigator.mediaDevices?.getUserMedia){textOf(status,'Kamera QR tidak tersedia pada browser. Gunakan upload QR atau tempel URI.');return;}
 try{
   cameraStream=await navigator.mediaDevices.getUserMedia({video:{facingMode:'environment'},audio:false});
   cameraVideo.srcObject=cameraStream;cameraVideo.hidden=false;cameraStart.hidden=true;cameraStop.hidden=false;
   const detector=new BarcodeDetector({formats:['qr_code']});
   scanTimer=setInterval(async()=>{
     if(cameraVideo.readyState<2)return;
     try{const results=await detector.detect(cameraVideo);if(results.length){stopCamera();applyQrText(results[0].rawValue);}}
     catch(error){textOf(status,error.message);}
   },700);
   textOf(status,'Arahkan kamera ke QR TOTP. Gambar diproses di perangkat.');
 }catch(error){stopCamera();textOf(status,'Kamera tidak dapat diaktifkan: '+error.message);}
});
document.addEventListener('visibilitychange',()=>{if(document.hidden)stopCamera();});
if(qrFile)qrFile.addEventListener('change',async()=>{
 const file=qrFile.files?.[0];if(!file)return;
 const status=$('#qr-status');
 if(!('BarcodeDetector' in window)){textOf(status,'Browser tidak mendukung scan QR lokal. Gunakan Chrome versi terbaru atau tempel URI otpauth secara manual.');return;}
 try{
  const detector=new BarcodeDetector({formats:['qr_code']});
  const bitmap=await createImageBitmap(file);
  const results=await detector.detect(bitmap);bitmap.close?.();
  if(!results.length)throw new Error('QR tidak ditemukan.');
  applyQrText(results[0].rawValue);
 }catch(error){textOf(status,'Gagal membaca QR: '+error.message);}
});

const importBox=$('.import-form');
if(importBox){
 const importBtn=$('#import-backup'),exportBtn=$('#export-backup'),migrationBtn=$('#import-migration'),feedback=$('#import-feedback');
 const enc=new TextEncoder(),dec=new TextDecoder();
 function putFeedback(message,isError=false){feedback.textContent=message;feedback.className='helper '+(isError?'error-text':'');}
 function byteArray(v){if(!Array.isArray(v)||v.length>2000000||v.some(n=>!Number.isInteger(n)||n<0||n>255))throw new Error('Format bytes JSON tidak benar.');return new Uint8Array(v);}
 async function keyFromPassword(pass,salt){
  if(!crypto.subtle)throw new Error('Web Crypto API memerlukan HTTPS.');
  const base=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:100000},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 }
 async function upload(accounts){
  if(!Array.isArray(accounts)||!accounts.length)throw new Error('Tidak ada akun dalam data impor.');
  if(accounts.length>200)throw new Error('Maksimal 200 akun per impor.');
  const response=await fetch(importBox.dataset.bulkUrl,{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-CSRF-Token':importBox.dataset.csrf},body:JSON.stringify({accounts})});
  const data=await response.json();if(!data.ok)throw new Error(data.error||'Gagal mengimpor akun.');
  putFeedback('Berhasil mengimpor '+data.imported+' akun. Memuat ulang...');setTimeout(()=>location.reload(),1000);
 }
 if(importBtn)importBtn.addEventListener('click',async()=>{
  const file=$('#backup-file').files?.[0],pass=$('#backup-pin').value;
  if(!file)return putFeedback('Pilih file JSON backup terlebih dahulu.',true);
  if(file.size>550000)return putFeedback('File terlalu besar (maksimum 550 KB).',true);
  importBtn.disabled=true;putFeedback('Membaca backup di browser...');
  try{
   const backup=JSON.parse(await file.text());let accounts;
   if(backup.encrypted===true){
    if(!pass)throw new Error('Masukkan PIN/password backup.');
    const salt=byteArray(backup.salt),iv=byteArray(backup.iv),bytes=byteArray(backup.data);
    if(salt.length!==16||iv.length!==12)throw new Error('Parameter enkripsi tidak sesuai.');
    const key=await keyFromPassword(pass,salt);
    let plaintext;
    try{plaintext=await crypto.subtle.decrypt({name:'AES-GCM',iv},key,bytes);}catch(error){throw new Error('PIN backup salah atau data rusak.');}
    accounts=JSON.parse(dec.decode(plaintext));
   }else if(Array.isArray(backup)){accounts=backup;}
   else throw new Error('Format backup tidak dikenal.');
   if(!Array.isArray(accounts))throw new Error('Data akun tidak valid.');
   await upload(accounts);
  }catch(error){putFeedback(error.message,true);}finally{importBtn.disabled=false;$('#backup-pin').value='';}
 });
 if(exportBtn)exportBtn.addEventListener('click',async()=>{
  const pass=$('#export-pass').value;
  if(pass.length<12)return putFeedback('Password backup wajib minimal 12 karakter.',true);
  exportBtn.disabled=true;putFeedback('Membuat backup terenkripsi di browser...');
  try{
   const response=await fetch(importBox.dataset.exportUrl,{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'X-CSRF-Token':importBox.dataset.csrf}});
   const data=await response.json();if(!data.ok)throw new Error(data.error||'Gagal membaca akun.');
   const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
   const key=await keyFromPassword(pass,salt);
   const ciphertext=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,enc.encode(JSON.stringify(data.accounts))));
   const obj={encrypted:true,salt:Array.from(salt),iv:Array.from(iv),data:Array.from(ciphertext)};
   const blob=new Blob([JSON.stringify(obj,null,2)],{type:'application/json'});
   const url=URL.createObjectURL(blob),link=document.createElement('a');link.href=url;link.download='totp_vault_backup_'+new Date().toISOString().slice(0,10)+'.json';document.body.appendChild(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
   putFeedback('Backup selesai. Simpan file dan password di tempat yang terpisah.');
  }catch(error){putFeedback(error.message,true);}finally{exportBtn.disabled=false;$('#export-pass').value='';}
 });
 // Minimal, dependency-free parser for Google Authenticator protobuf migration URIs.
 function decodeVarint(bytes,pos){let value=0,mul=1;for(let n=0;n<10;n++){if(pos.i>=bytes.length)throw new Error('Protobuf terpotong.');const b=bytes[pos.i++];value+=(b&0x7f)*mul;if(!(b&0x80))return value;mul*=128;}throw new Error('Protobuf tidak valid.');}
 function fields(bytes){let pos={i:0},out={};while(pos.i<bytes.length){const tag=decodeVarint(bytes,pos),num=Math.floor(tag/8),wire=tag&7;let value;
   if(num===0)throw new Error('Protobuf field tidak valid.');
   if(wire===0)value=decodeVarint(bytes,pos);
   else if(wire===2){const len=decodeVarint(bytes,pos);if(len>bytes.length-pos.i||len<0)throw new Error('Protobuf data tidak valid.');value=bytes.slice(pos.i,pos.i+len);pos.i+=len;}
   else if(wire===1||wire===5){const len=wire===1?8:4;if(pos.i+len>bytes.length)throw new Error('Protobuf terpotong.');pos.i+=len;continue;}
   else throw new Error('Protobuf wire type tidak didukung.');
   if(!out[num])out[num]=[];out[num].push(value);
 }return out;}
 function toBase32(bytes){const chars='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let bits=0,val=0,out='';for(const b of bytes){val=(val<<8)|b;bits+=8;while(bits>=5){bits-=5;out+=chars[(val>>bits)&31];}val&=(1<<bits)-1;}if(bits)out+=chars[(val<<(5-bits))&31];return out;}
 function fromB64(str){str=str.replace(/ /g,'+').replace(/-/g,'+').replace(/_/g,'/');while(str.length%4)str+='=';const bin=atob(str);return Uint8Array.from(bin,c=>c.charCodeAt(0));}
 function parseGoogleMigration(raw){
  const url=new URL(raw.trim());if(url.protocol!=='otpauth-migration:'||url.hostname!=='offline')throw new Error('Format URL migrasi tidak dikenal.');
  const data=url.searchParams.get('data');if(!data)throw new Error('URL tidak memiliki parameter data.');
  const outer=fields(fromB64(data));if(!outer[1])throw new Error('Tidak ada akun pada URL migrasi.');
  const accounts=[],skipped=[];
  for(const bytes of outer[1]){
   const a=fields(bytes),str=(id)=>a[id]?.[0] instanceof Uint8Array?dec.decode(a[id][0]):'',num=(id)=>Number(a[id]?.[0]??0);
   const type=num(6),algo=num(4),digits=num(5);
   if(type!==2 || ![0,1,2,3].includes(algo) || ![0,1,2].includes(digits) || !(a[1]?.[0] instanceof Uint8Array)){skipped.push(str(2)||'akun');continue;}
   accounts.push({name:str(2)||str(3)||'Imported',issuer:str(3),secret:toBase32(a[1][0]),algorithm:({0:'SHA1',1:'SHA1',2:'SHA256',3:'SHA512'})[algo],digits:digits===2?8:6,period:30});
  }
  return {accounts,skipped};
 }
 if(migrationBtn)migrationBtn.addEventListener('click',async()=>{
  const text=$('#migration-url').value.trim();if(!text)return putFeedback('Tempel URL Google Authenticator Migration terlebih dahulu.',true);
  migrationBtn.disabled=true;
  try{const result=parseGoogleMigration(text);if(!result.accounts.length)throw new Error('Tidak ada akun TOTP yang didukung di URL tersebut.');
   putFeedback(`Mengimpor ${result.accounts.length} akun (${result.skipped.length} dilewati)...`);await upload(result.accounts);
  }catch(error){putFeedback(error.message,true);}finally{migrationBtn.disabled=false;}
 });
}
