import {readFileSync} from 'node:fs';
import {webcrypto} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import assert from 'node:assert/strict';
const handlers={};let payload;
const els={
 '.import-form':{dataset:{bulkUrl:'https://example.test/api/accounts/bulk',exportUrl:'https://example.test/api/accounts/export',csrf:'fake-test-csrf'}},
 '#import-backup':{disabled:false,addEventListener:(name,cb)=>handlers['backup-'+name]=cb},
 '#import-migration':{disabled:false,addEventListener:(name,cb)=>handlers['migration-'+name]=cb},
 '#export-backup':{disabled:false,addEventListener:(name,cb)=>handlers['export-'+name]=cb},
 '#import-feedback':{textContent:'',className:''},
 '#migration-url':{value:''},
 '#backup-pin':{value:''},
 '#backup-file':{files:[]},
 '#export-pass':{value:''},
};
const document={querySelector:(k)=>els[k]??null,querySelectorAll:()=>[],addEventListener:()=>{}};
const context={document,window:{},navigator:{},fetch:async (url,options)=>{payload=JSON.parse(options.body);return {ok:true,json:async()=>({ok:true,imported:payload.accounts.length})};},
 URL,TextEncoder,TextDecoder,Uint8Array,Blob,crypto:webcrypto,atob,location:{reload:()=>{}},setTimeout:()=>{},clearInterval:()=>{},console};
runInNewContext(readFileSync(new URL('../public/assets/app.js',import.meta.url),'utf8'),context);
const varint=n=>{let x=n,out=[];while(x>127){out.push((x&127)|128);x>>>=7;}out.push(x);return out;};
const tag=(n,w)=>varint(n*8+w);
const str=(id,v)=>[...tag(id,2),...varint(Buffer.byteLength(v)),...Buffer.from(v)];
const bytes=(id,arr)=>[...tag(id,2),...varint(arr.length),...arr];
const integer=(id,n)=>[...tag(id,0),...varint(n)];
const entry=[...bytes(1,Buffer.from('12345678901234567890')),...str(2,'admin@example.test'),...str(3,'TestApp'),...integer(4,1),...integer(5,1),...integer(6,2)];
const outer=Buffer.from(bytes(1,entry));
els['#migration-url'].value='otpauth-migration://offline?data='+encodeURIComponent(outer.toString('base64'));
await handlers['migration-click']();
assert.equal(payload.accounts.length,1);
assert.equal(payload.accounts[0].name,'admin@example.test');
assert.equal(payload.accounts[0].secret,'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
assert.equal(payload.accounts[0].digits,6);
console.log('OK google-authenticator migration protobuf parse');
// Legacy format: encrypted true + salt/iv/data arrays using PBKDF2 100k SHA-256, AES-256-GCM.
const pin='123456';
const salt=webcrypto.getRandomValues(new Uint8Array(16));const iv=webcrypto.getRandomValues(new Uint8Array(12));
const material=await webcrypto.subtle.importKey('raw',new TextEncoder().encode(pin),'PBKDF2',false,['deriveKey']);
const key=await webcrypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:100000},material,{name:'AES-GCM',length:256},false,['encrypt']);
const accounts=[{name:'Legacy',issuer:'GitHub',secret:'JBSWY3DPEHPK3PXP'}];
const data=new Uint8Array(await webcrypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify(accounts))));
const encryptedBackup={encrypted:true,salt:Array.from(salt),iv:Array.from(iv),data:Array.from(data)};
els['#backup-pin'].value=pin;
els['#backup-file'].files=[{size:JSON.stringify(encryptedBackup).length,text:async()=>JSON.stringify(encryptedBackup)}];
await handlers['backup-click']();
assert.equal(payload.accounts[0].name,'Legacy');
assert.equal(payload.accounts[0].secret,'JBSWY3DPEHPK3PXP');
assert.equal(els['#backup-pin'].value,'');
console.log('OK decrypt encrypted legacy extension backup in browser');
