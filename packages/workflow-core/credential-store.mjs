import fs from 'node:fs/promises';
import path from 'node:path';
import {createHash,randomUUID} from 'node:crypto';
import {createWindowsCredentialVault} from './windows-native.mjs';

const providers=new Set(['openrouter','gemini','groq']);
function fail(code,message){return Object.assign(new Error(message),{code});}
function provider(id){if(!providers.has(id))throw fail('credential-provider','Choose OpenRouter, Gemini or Groq.');}
const validId=id=>typeof id==='string'&&/^[a-f\d-]{36}$/.test(id);

/** Connection aliases are public. resolve() is server-internal and must never be serialized. */
export class CredentialStore{
 #stateDir;#vault;#namespace;#keys;#session=new Map();#queue=Promise.resolve();#closed=false;
 constructor({stateDir,vault}={}){
  if(!stateDir)throw fail('credential-state-directory','A private state directory is required.');
  this.#stateDir=path.resolve(stateDir);this.#vault=vault??createWindowsCredentialVault({stateDir:this.#stateDir});
  this.#namespace=createHash('sha256').update(this.#stateDir.toLowerCase()).digest('hex').slice(0,24);
 }
 #target(id){return`ui-design-studio:${this.#namespace}:${id}`;}
 #serial(action){const result=this.#queue.then(async()=>{if(this.#closed)throw fail('credential-store-closed','This connection session has ended.');await this.#load();return action();});this.#queue=result.catch(()=>{});return result;}
 async #load(){
  if(this.#keys)return;
  let text;try{text=await fs.readFile(path.join(this.#stateDir,'credentials.json'),'utf8');}catch(error){if(error.code==='ENOENT'){this.#keys=[];return;}throw fail('credential-metadata-read','Saved connection aliases could not be read.');}
  try{
   if(Buffer.byteLength(text)>65536)throw Error();const data=JSON.parse(text);
   if(data.version!==1||!Array.isArray(data.keys)||data.keys.length>24)throw Error();
   const ids=new Set();this.#keys=data.keys.map(key=>{
    if(!validId(key.id)||ids.has(key.id)||!providers.has(key.providerId)||key.remember!==true||typeof key.fallback!=='boolean'||typeof key.label!=='string'||key.label.length>80||/[\u0000-\u001f]/.test(key.label)||typeof key.createdAt!=='string'||!Number.isFinite(Date.parse(key.createdAt)))throw Error();ids.add(key.id);
    return{id:key.id,providerId:key.providerId,label:key.label,remember:true,fallback:key.fallback,createdAt:key.createdAt};
   });
  }catch{this.#keys=undefined;throw fail('credential-metadata-invalid','Saved connection aliases are unreadable. Preserve credentials.json and repair it before saving another connection.');}
 }
 async #persist(keys){
  await fs.mkdir(this.#stateDir,{recursive:true,mode:0o700});
  const temporary=path.join(this.#stateDir,`credentials-${randomUUID()}.tmp`);
  try{await fs.writeFile(temporary,JSON.stringify({version:1,keys:keys.filter(key=>key.remember)},null,2),{mode:0o600,flag:'wx'});await fs.rename(temporary,path.join(this.#stateDir,'credentials.json'));}
  catch{throw fail('credential-metadata-write','The connection alias could not be saved.');}finally{await fs.rm(temporary,{force:true}).catch(()=>{});}
 }
 async #status(){try{const status=await this.#vault.status();return{available:status?.available===true,kind:typeof status?.kind==='string'&&/^[a-z-]{1,40}$/.test(status.kind)?status.kind:'unavailable'};}catch{return{available:false,kind:'unavailable'};}}
 put({providerId,apiKey,label='',remember=false,fallback=false}={}){return this.#serial(async()=>{
  provider(providerId);
  if(typeof apiKey!=='string'||!apiKey.trim()||Buffer.byteLength(apiKey)>4096||/[\u0000-\u0020\u007f]/.test(apiKey))throw fail('credential-key-invalid','Enter a valid provider API key without spaces.');
  if(typeof remember!=='boolean'||typeof fallback!=='boolean')throw fail('credential-options','Connection storage and backup options must be explicit.');
  if(typeof label!=='string'||label.length>80||/[\u0000-\u001f]/.test(label)||label.includes(apiKey)||/\b(?:sk-or-|AIza|gsk_)[A-Za-z\d_-]{12,}/.test(label))throw fail('credential-label','Use a short connection alias without a key.');
  if(this.#keys.filter(key=>key.providerId===providerId).length>=12)throw fail('credential-key-limit','Remove an unused connection before adding another.');
  const metadata={id:randomUUID(),providerId,label:label.trim()||(fallback?'Backup key':'Primary key'),remember,fallback,createdAt:new Date().toISOString()};
  if(remember){
   if(!(await this.#status()).available)throw fail('credential-storage-unavailable','Secure storage is unavailable. Use a session-only key or repair Windows credential storage.');
   try{await this.#vault.put(this.#target(metadata.id),apiKey);}catch{throw fail('credential-save-failed','Windows could not securely save this key. The connection was not added.');}
   try{await this.#persist([...this.#keys,metadata]);}catch(error){await this.#vault.remove(this.#target(metadata.id)).catch(()=>{});throw error;}
  }else this.#session.set(metadata.id,Buffer.from(apiKey,'utf8'));
  this.#keys.push(metadata);return{...metadata};
 });}
 list(){return this.#serial(async()=>({keys:this.#keys.map(key=>({...key})),secureStorage:await this.#status()}));}
 remove(id){return this.#serial(async()=>{
  const key=this.#keys.find(item=>item.id===id);if(!key)throw fail('credential-not-found','This connection was not found.');
  if(key.remember){try{await this.#vault.remove(this.#target(id));}catch{throw fail('credential-remove-failed','Windows could not remove this key. Try again.');}await this.#persist(this.#keys.filter(item=>item.id!==id));}
  const secret=this.#session.get(id);secret?.fill(0);this.#session.delete(id);this.#keys=this.#keys.filter(item=>item.id!==id);return{removed:true,id};
 });}
 resolve({providerId,keyId,allowFallback=false}={}){return this.#serial(async()=>{
  provider(providerId);if(typeof allowFallback!=='boolean')throw fail('credential-options','Backup-key consent must be explicit.');
  const candidates=this.#keys.filter(key=>key.providerId===providerId);
  const primary=keyId?candidates.find(key=>key.id===keyId):candidates.find(key=>!key.fallback);
  if(!primary)throw fail('credential-not-found','Add or select a connection for this provider in Settings.');
  const selected=[primary,...(allowFallback?candidates.filter(key=>key.fallback&&key.id!==primary.id):[])];
  const resolved=[];
  for(const key of selected){
   let apiKey;try{apiKey=key.remember?await this.#vault.get(this.#target(key.id)):this.#session.get(key.id)?.toString('utf8');}catch{throw fail('credential-read-failed','Windows could not read the selected key. Reconnect it in Settings.');}
   if(typeof apiKey!=='string'||!apiKey)throw fail('credential-not-found','The selected key is no longer available. Reconnect it in Settings.');
   resolved.push({id:key.id,label:key.label,apiKey});
  }
  return resolved;
 });}
 async close(){this.#closed=true;await this.#queue;for(const secret of this.#session.values())secret.fill(0);this.#session.clear();this.#keys=[];}
}

const accountProviders=new Set(['google','github','gitlab','oauth-secret-google','oauth-secret-github','oauth-secret-gitlab','oauth-refresh-google','oauth-refresh-github','oauth-refresh-gitlab','connector-figma','oauth-secret-figma','connector-slack-webhook']);
function accountProvider(id){if(!accountProviders.has(id))throw fail('account-provider','Choose Google, GitHub or GitLab.');}

/** Isolated secret store for Account/Repo auth tokens (never mixed with AI model BYOK keys). */
export class AccountSecretStore{
 #stateDir;#vault;#namespace;#session=new Map();#queue=Promise.resolve();#closed=false;
 constructor({stateDir,vault}={}){
  if(!stateDir)throw fail('account-state-directory','A private state directory is required.');
  this.#stateDir=path.resolve(stateDir);this.#vault=vault??createWindowsCredentialVault({stateDir:this.#stateDir});
  this.#namespace=createHash('sha256').update('account-auth:'+this.#stateDir.toLowerCase()).digest('hex').slice(0,24);
 }
 #target(providerId){return`ui-design-studio-account:${this.#namespace}:${providerId}`;}
 #serial(action){const result=this.#queue.then(async()=>{if(this.#closed)throw fail('account-store-closed','This account session has ended.');return action();});this.#queue=result.catch(()=>{});return result;}
 async #status(){try{const status=await this.#vault.status();return{available:status?.available===true,kind:typeof status?.kind==='string'&&/^[a-z-]{1,40}$/.test(status.kind)?status.kind:'unavailable'};}catch{return{available:false,kind:'unavailable'};}}
 status(){return this.#serial(()=>this.#status());}
 put({providerId,token,remember=false}={}){return this.#serial(async()=>{
  accountProvider(providerId);
  if(typeof token!=='string'||!token.trim()||Buffer.byteLength(token)>8192||/[\u0000-\u001f\u007f]/.test(token))throw fail('account-token-invalid','Enter a valid access token without control characters.');
  if(typeof remember!=='boolean')throw fail('account-options','Account token storage preference must be explicit.');
  const clean=token.trim();
  if(remember){
   if(!(await this.#status()).available)throw fail('account-storage-unavailable','Secure OS storage is unavailable. Sign in for this session only.');
   try{await this.#vault.put(this.#target(providerId),clean);}catch{throw fail('account-save-failed','OS credential storage could not save this session token.');}
   const old=this.#session.get(providerId);old?.fill(0);this.#session.delete(providerId);
  }else{
   const old=this.#session.get(providerId);old?.fill(0);
   this.#session.set(providerId,Buffer.from(clean,'utf8'));
  }
  return{saved:true,remember};
 });}
 resolve({providerId,remember=false}={}){return this.#serial(async()=>{
  accountProvider(providerId);
  if(remember){
   let token;try{token=await this.#vault.get(this.#target(providerId));}catch{throw fail('account-read-failed','OS credential storage could not read the saved account token.');}
   if(typeof token!=='string'||!token)return null;
   return token;
  }
  return this.#session.get(providerId)?.toString('utf8')??null;
 });}
 remove({providerId,remember=false}={}){return this.#serial(async()=>{
  accountProvider(providerId);
  const old=this.#session.get(providerId);old?.fill(0);this.#session.delete(providerId);
  if(remember){try{await this.#vault.remove(this.#target(providerId));}catch{/* Ignore missing vault entries on cleanup. */}}
  return{removed:true};
 });}
 async close(){this.#closed=true;await this.#queue;for(const secret of this.#session.values())secret.fill(0);this.#session.clear();}
}
