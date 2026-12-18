// SPDX-License-Identifier: Apache-2.0
// Draft offline sidecar; NOT world.evr native wire format, host approval or authority.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
const contract=JSON.parse(fs.readFileSync(new URL('./contract.json',import.meta.url),'utf8'));
const check=(ok,msg)=>{if(!ok)throw Error(msg)};
const validString=s=>typeof s==='string'&&s.length<=65536&&/^[\x20-\x7e]*$/.test(s);
const hex=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const id=x=>typeof x==='string'&&/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(x);
const role=x=>['code','input','protocol','result','environment','history','metadata'].includes(x);
const safeName=x=>typeof x==='string'&&x.length<=240&&x.split('/').every(y=>/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}$/.test(y)&&!y.endsWith('.')&&!/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(y))&&x.toLowerCase()!=='manifest.json';
export const sha=b=>createHash('sha256').update(b).digest('hex');
export function canonical(x,depth=0){
 check(depth<=32,'depth');
 if(x===null||typeof x==='boolean')return JSON.stringify(x);
 if(typeof x==='string'){check(validString(x),'ASCII string required');return JSON.stringify(x)}
 if(typeof x==='number'){check(Number.isSafeInteger(x)&&!Object.is(x,-0),'integer required');return JSON.stringify(x)}
 check(x!==null&&typeof x==='object','unsupported type');
 if(Array.isArray(x)){
  check(Object.getPrototypeOf(x)===Array.prototype&&Reflect.ownKeys(x).length===x.length+1,'array shape');
  return '['+Array.from({length:x.length},(_,i)=>{const d=Object.getOwnPropertyDescriptor(x,String(i));check(d&&'value'in d&&d.enumerable,'array item');return canonical(d.value,depth+1)}).join(',')+']';
 }
 check(Object.getPrototypeOf(x)===Object.prototype,'plain object');
 const keys=Reflect.ownKeys(x);check(keys.every(k=>validString(k)),'bad key');
 return '{'+keys.sort().map(k=>{const d=Object.getOwnPropertyDescriptor(x,k);check(d.enumerable&&'value'in d,'property');return JSON.stringify(k)+':'+canonical(d.value,depth+1)}).join(',')+'}';
}
export const commitment=(domain,obj)=>sha(Buffer.from(canonical([domain,obj]),'ascii'));
export function readCanonical(b){check(Buffer.isBuffer(b)&&b.length<=16*1024*1024,'JSON bytes');let v=JSON.parse(b.toString('utf8'));check(Buffer.from(canonical(v),'ascii').equals(b),'noncanonical JSON');return v}
function exact(o,keys){check(o&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k)),'schema fields')}
function inventory(dir,rel=''){
 const out=[];
 check(fs.lstatSync(dir).isDirectory()&&!fs.lstatSync(dir).isSymbolicLink(),'directory required');
 for(const name of fs.readdirSync(dir)){
  const r=rel?rel+'/'+name:name,p=path.join(dir,name),s=fs.lstatSync(p);
  check(!s.isSymbolicLink(),'symlink refused');
  if(s.isDirectory()){check(safeName(r),'directory name');const nested=inventory(p,r);check(nested.length>0,'empty directory');out.push(...nested)}
  else {check(s.isFile()&&s.nlink===1&&(r==='manifest.json'||safeName(r)),'unsafe file');out.push(r)}
 }
 return out;
}
export function validateManifest(m){
 exact(m,['version','standards','module_revision','profile','modules','world','artifacts']);
 check(m.version===contract.version&&m.standards===contract.standards&&m.module_revision===contract.module_revision&&Object.hasOwn(contract.profiles,m.profile),'unsupported profile');
 check(canonical(m.modules)===canonical(contract.profiles[m.profile])&&id(m.world),'module scope');
 check(Array.isArray(m.artifacts)&&m.artifacts.length>0&&m.artifacts.length<=4096,'artifact count');
 let last='',total=0;const lower=new Set(),roles=new Set();
 for(const a of m.artifacts){exact(a,['path','role','bytes','sha256']);check(safeName(a.path)&&a.path>last&&!lower.has(a.path.toLowerCase())&&role(a.role)&&Number.isSafeInteger(a.bytes)&&a.bytes>=0&&a.bytes<=64*1024*1024&&hex(a.sha256),'artifact descriptor');last=a.path;total+=a.bytes;lower.add(a.path.toLowerCase());roles.add(a.role)}
 check(total<=256*1024*1024&&roles.has('protocol')&&roles.has('result')&&(m.profile==='game'?roles.has('history'):roles.has('code')&&roles.has('environment')),'required roles/size');
 return m;
}
export function verifyBundle(dir,expectedManifestSha256){
 check(hex(expectedManifestSha256),'external manifest pin required');
 const entries=inventory(dir).sort();check(entries.includes('manifest.json')&&entries.length<=4097,'manifest missing or too many files');
 check(fs.statSync(path.join(dir,'manifest.json')).size<=16*1024*1024,'manifest size');
 const prefixes=new Map();for(const file of entries){const parts=file.split('/');for(let i=1;i<=parts.length;i++){const p=parts.slice(0,i).join('/'),k=p.toLowerCase();check(!prefixes.has(k)||prefixes.get(k)===p,'case alias');prefixes.set(k,p)}}
 const bytes=fs.readFileSync(path.join(dir,'manifest.json'));check(sha(bytes)===expectedManifestSha256,'manifest pin mismatch');
 const m=validateManifest(readCanonical(bytes));check(canonical(entries)===canonical(['manifest.json',...m.artifacts.map(x=>x.path)].sort()),'extra/missing file');
 for(const a of m.artifacts){const p=path.join(dir,a.path),s=fs.statSync(p);check(s.size===a.bytes&&sha(fs.readFileSync(p))===a.sha256,'artifact mismatch '+a.path)}
 return {status:'ARTIFACT_INTEGRITY_ONLY',profile:m.profile,world:m.world,manifestSha256:expectedManifestSha256,artifacts:m.artifacts.length,nativeReplay:'NOT_RUN',scientificValidity:'NOT_ASSERTED',effects:0};
}
export function createManifest(world,profile,artifacts){
 check(Object.hasOwn(contract.profiles,profile),'profile');
 return validateManifest({version:contract.version,standards:contract.standards,module_revision:contract.module_revision,profile,modules:[...contract.profiles[profile]],world,artifacts:[...artifacts].sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0)});
}
// Adapter event chain for existing engines. Caller supplies observations; not proof of gameplay.
export function gameRecord(world,initial,events){
 check(id(world)&&Array.isArray(events)&&events.length<=100000,'game scope');
 let state=initial,head=commitment('evr-portable/game-genesis',[world,initial]);const rows=[],seen=new Set();
 for(const [i,e] of events.entries()){
  exact(e,['id','input','after']);check(id(e.id)&&!seen.has(e.id),'event identity');seen.add(e.id);
  const body={seq:i+1,id:e.id,before:commitment('evr-portable/state',state),input:e.input,after:e.after,previous:head};head=commitment('evr-portable/game-event',body);rows.push({...body,commitment:head});state=e.after;
 }
 return {version:'evr-portable/game-history/1',world,initial,rows,head};
}
export function verifyGameHistory(history,expectedHead,transition){
 exact(history,['version','world','initial','rows','head']);check(history.version==='evr-portable/game-history/1'&&hex(expectedHead)&&history.head===expectedHead&&Array.isArray(history.rows),'game head pin');
 const regenerated=gameRecord(history.world,history.initial,history.rows.map(r=>({id:r.id,input:r.input,after:r.after})));
 check(canonical(regenerated)===canonical(history),'invalid game chain');
 if(transition!==undefined){check(typeof transition==='function','transition required');let state=history.initial;for(const row of history.rows){state=transition(state,row.input);check(canonical(state)===canonical(row.after),'game transition mismatch')}}
 return {status:transition?'CALLER_RULE_REPLAY_MATCH':'RECORDED_HISTORY_ONLY',head:history.head,events:history.rows.length,nativeReplay:'NOT_RUN',effects:0};
}
if(process.argv[1]&&fileURLToPath(import.meta.url)===path.resolve(process.argv[1])){
 try{check(process.argv.length===4,'usage: node portable.mjs BUNDLE EXPECTED_MANIFEST_SHA256');console.log(JSON.stringify(verifyBundle(process.argv[2],process.argv[3])))}catch(e){console.error(e.message);process.exitCode=1}
}
