import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {fileURLToPath} from 'node:url';
import {createHash,randomUUID} from 'node:crypto';
import {execFile,spawn} from 'node:child_process';
import {promisify} from 'node:util';

const execute=promisify(execFile),builds=new Map();
let defaultDirectory;
async function nativeDirectory(stateDir){
 if(stateDir)return path.join(path.resolve(stateDir),'native');
 return defaultDirectory??=fs.mkdtemp(path.join(os.tmpdir(),'ui-studio-native-'));
}
export function nativeError(code,stage,message,nativeCode){
 const error=Object.assign(new Error(message),{code,stage});
 if(typeof nativeCode==='string'&&/^(?:0x[\da-f]{8}|\d{1,10})$/i.test(nativeCode))error.nativeCode=nativeCode;
 return error;
}
/** Compile fixed first-party sources, never uploaded/project code or shell commands. */
export async function ensureWindowsHelper({kind,stateDir,signal}={}){
 if(process.platform!=='win32')throw nativeError('native-platform','platform','This native integration requires Windows.');
 if(!['folder-picker','credential-vault'].includes(kind))throw nativeError('native-helper-kind','compile','Unknown native helper.');
 const source=fileURLToPath(new URL(`../../scripts/studio-${kind}.cs`,import.meta.url));
 const sourceBytes=await fs.readFile(source);
 const digest=createHash('sha256').update(sourceBytes).update('compiler-v1').digest('hex').slice(0,24);
 const directory=await nativeDirectory(stateDir);await fs.mkdir(directory,{recursive:true,mode:0o700});
 const executable=path.join(directory,`studio-${kind}-${digest}.exe`);
 const task=builds.get(executable);if(task)return task;
 const build=(async()=>{
  try{await fs.access(executable);return executable;}catch{}
  const temporary=path.join(directory,`compile-${randomUUID()}.exe`);
  try{
   const compiler=path.join(process.env.SystemRoot??'C:\\Windows','Microsoft.NET',process.arch==='ia32'?'Framework':'Framework64','v4.0.30319','csc.exe');
   await execute(compiler,['/nologo',kind==='folder-picker'?'/target:winexe':'/target:exe',`/out:${temporary}`,'/reference:System.Windows.Forms.dll','/reference:System.Drawing.dll','/reference:System.Web.Extensions.dll',source],{windowsHide:true,timeout:30000,maxBuffer:16384,signal});
   await fs.rename(temporary,executable);return executable;
  }catch(error){
   if(error.name==='AbortError')throw error;
   throw nativeError('native-helper-compile','compile','The Windows helper could not be prepared. Check the local Windows .NET runtime.');
  }finally{await fs.rm(temporary,{force:true}).catch(()=>{});}
 })();builds.set(executable,build);
 try{return await build;}finally{builds.delete(executable);}
}

export function parseNativeFolderResult(text){
 let result;
 try{if(typeof text!=='string'||Buffer.byteLength(text)>16384)throw Error();result=JSON.parse(text.replace(/^\uFEFF/,''));}catch{throw nativeError('native-picker-result-invalid','result','The folder window returned an unreadable result. Try again.');}
 if(result?.error){
  const stage=['initialize','show','selection','result'].includes(result.error.stage)?result.error.stage:'show';
  throw nativeError(`native-picker-${stage}`,stage,`Windows could not complete folder selection (${stage}). Try again or paste the folder path.`,result.error.code);
 }
 if(result?.cancelled===true&&result.path===null)return{path:null,cancelled:true};
 if(result?.cancelled===false&&typeof result.path==='string'&&result.path.length<=32767&&path.win32.isAbsolute(result.path)&&!/[\u0000-\u001f]/.test(result.path))return{path:result.path,cancelled:false};
 throw nativeError('native-picker-result-invalid','result','The folder window returned an invalid folder. Try again.');
}
function normalizePickedPosixPath(raw){
 const trimmed=String(raw??'').trim();
 if(!trimmed)return null;
 const cleaned=trimmed.length>1?trimmed.replace(/\/+$/,''):trimmed;
 if(!cleaned||cleaned.length>32767||!path.posix.isAbsolute(cleaned)||/[\u0000-\u001f]/.test(cleaned))return null;
 return cleaned;
}
function isDisplayUnavailableError(error){
 const msg=`${error?.stderr??''} ${error?.message??''}`.toLowerCase();
 return msg.includes('cannot open display')||msg.includes('no display')||msg.includes('wayland')&&msg.includes('failed')||msg.includes('unable to open display')||msg.includes('could not connect to any x display');
}
async function selectMacOsFolder({startDir,signal,runCommand}){
 const args=startDir
  ?['-e','on run argv','-e','POSIX path of (choose folder with prompt "Select a project folder" default location (POSIX file (item 1 of argv)))','-e','end run','--',startDir]
  :['-e','POSIX path of (choose folder with prompt "Select a project folder")'];
 try{
  const {stdout}=await runCommand('osascript',args,{timeout:300000,maxBuffer:16384,encoding:'utf8',signal});
  const chosen=normalizePickedPosixPath(stdout);
  if(!chosen)throw nativeError('native-picker-result-invalid','result','The folder window returned an invalid folder. Try again.');
  return{path:chosen,cancelled:false};
 }catch(error){
  if(error.name==='AbortError')return{path:null,cancelled:true};
  if(error.code==='ENOENT'){
   return{path:null,cancelled:false,fallbackRequired:true,reason:'No native folder picker is available on this system. Paste your project folder path below.'};
  }
  const stderr=String(error.stderr??error.message??'');
  if(error.code===1&&(stderr.includes('-128')||/user canceled/i.test(stderr))){
   return{path:null,cancelled:true};
  }
  if(error.killed||error.code==='ETIMEDOUT')throw nativeError('native-picker-timeout','launch','The folder window timed out. Try again or paste the project path.');
  if(error.code?.startsWith('native-'))throw error;
  return{path:null,cancelled:false,fallbackRequired:true,reason:'Could not open the macOS folder picker. Paste your project folder path below.'};
 }
}
async function selectLinuxFolder({startDir,signal,runCommand}){
 const zenityArgs=['--file-selection','--directory','--title=Select a project folder'];
 if(startDir)zenityArgs.push(`--filename=${startDir.endsWith('/')?startDir:`${startDir}/`}`);
 try{
  const {stdout}=await runCommand('zenity',zenityArgs,{timeout:300000,maxBuffer:16384,encoding:'utf8',signal});
  const chosen=normalizePickedPosixPath(stdout);
  if(!chosen)return{path:null,cancelled:true};
  return{path:chosen,cancelled:false};
 }catch(error){
  if(error.name==='AbortError')return{path:null,cancelled:true};
  if(error.code===1||error.code===5){
   if(!isDisplayUnavailableError(error))return{path:null,cancelled:true};
  }else if(error.killed||error.code==='ETIMEDOUT'){
   throw nativeError('native-picker-timeout','launch','The folder window timed out. Try again or paste the project path.');
  }else if(error.code!=='ENOENT'&&!isDisplayUnavailableError(error)){
   // Fall through to kdialog fallback
  }
 }
 const kdialogArgs=['--getexistingdirectory',startDir||os.homedir(),'--title','Select a project folder'];
 try{
  const {stdout}=await runCommand('kdialog',kdialogArgs,{timeout:300000,maxBuffer:16384,encoding:'utf8',signal});
  const chosen=normalizePickedPosixPath(stdout);
  if(!chosen)return{path:null,cancelled:true};
  return{path:chosen,cancelled:false};
 }catch(error){
  if(error.name==='AbortError')return{path:null,cancelled:true};
  if(error.code===1&&!isDisplayUnavailableError(error))return{path:null,cancelled:true};
  if(error.killed||error.code==='ETIMEDOUT'){
   throw nativeError('native-picker-timeout','launch','The folder window timed out. Try again or paste the project path.');
  }
  return{
   path:null,
   cancelled:false,
   fallbackRequired:true,
   reason:'No graphical folder picker (zenity or kdialog) is available on this host. Paste your project folder path below.',
  };
 }
}
let choosing=false;
export async function selectNativeFolder({initialPath='',stateDir,signal,platform=process.platform,runCommand=execute}={}){
 if(signal?.aborted)return{path:null,cancelled:true};
 if(choosing)throw nativeError('native-picker-busy','launch','A folder chooser is already open.');
 choosing=true;let requestDirectory,stage='compile';
 try{
  let startDir='';
  const trimmed=typeof initialPath==='string'?initialPath.trim():'';
  if(trimmed){
   try{
    const candidate=path.resolve(trimmed);
    const st=await fs.stat(candidate);
    if(st.isDirectory())startDir=candidate;
   }catch{}
  }
  if(platform==='darwin'){
   stage='launch';
   return await selectMacOsFolder({startDir,signal,runCommand});
  }
  if(platform!=='win32'){
   stage='launch';
   return await selectLinuxFolder({startDir,signal,runCommand});
  }
  const executable=await ensureWindowsHelper({kind:'folder-picker',stateDir,signal});
  const directory=await nativeDirectory(stateDir);
  requestDirectory=await fs.mkdtemp(path.join(directory,'picker-'));
  const resultFile=path.join(requestDirectory,'result.json');stage='launch';
  await runCommand(executable,[resultFile,startDir],{windowsHide:false,timeout:300000,maxBuffer:16384,encoding:'utf8',signal});
  stage='result';return parseNativeFolderResult(await fs.readFile(resultFile,'utf8'));
 }catch(error){
  if(error.name==='AbortError')return{path:null,cancelled:true};
  if(error.code?.startsWith('native-'))throw error;
  if(error.killed||error.code==='ETIMEDOUT')throw nativeError('native-picker-timeout',stage,'The folder window timed out. Try again or paste the project path.');
  throw nativeError(`native-picker-${stage}`,stage,`Could not complete the folder window (${stage}). Try again or paste the project path.`);
 }finally{choosing=false;if(requestDirectory)await fs.rm(requestDirectory,{recursive:true,force:true}).catch(()=>{});}
}

/** The only secret transport is anonymous stdin/stdout pipes; no key in args/files. */
export function createWindowsCredentialVault({stateDir}={}){
 async function request(payload){
  const executable=await ensureWindowsHelper({kind:'credential-vault',stateDir});
  return new Promise((resolve,reject)=>{
   let output='',settled=false;
   const child=spawn(executable,[],{windowsHide:true,stdio:['pipe','pipe','ignore']});
   const finish=(error,result)=>{if(settled)return;settled=true;clearTimeout(timer);output='';error?reject(error):resolve(result);};
   const failure=()=>nativeError('native-vault-failed','vault','Windows credential storage could not complete this operation.');
   const timer=setTimeout(()=>{child.kill();finish(failure());},15000);timer.unref();
   child.on('error',()=>finish(failure()));child.stdin.on('error',()=>{});
   child.stdout.setEncoding('utf8');child.stdout.on('data',chunk=>{output+=chunk;if(output.length>32768){child.kill();finish(failure());}});
   child.on('close',code=>{if(settled)return;try{const result=JSON.parse(output);if(code!==0||result.ok!==true)throw Error();finish(null,result);}catch{finish(failure());}});
   child.stdin.end(JSON.stringify(payload));
  });
 }
 let statusCache=null,statusInflight=null;
 const STATUS_TTL_MS=300000;
 return{
  async status(){
   if(process.platform!=='win32')return{available:false,kind:'unavailable'};
   if(statusCache&&Date.now()-statusCache.at<STATUS_TTL_MS)return statusCache.value;
   if(statusInflight)return statusInflight;
   statusInflight=(async()=>{
    try{
     await request({operation:'status'});
     const value={available:true,kind:'windows-credential-manager'};
     statusCache={at:Date.now(),value};
     return value;
    }catch{
     const value={available:false,kind:'windows-credential-manager'};
     statusCache={at:Date.now(),value};
     return value;
    }finally{statusInflight=null;}
   })();
   return statusInflight;
  },
  async put(id,apiKey){await request({operation:'put',id,apiKey});},
  async get(id){const result=await request({operation:'get',id});if(result.apiKey!==null&&typeof result.apiKey!=='string')throw nativeError('native-vault-failed','vault','Windows credential storage returned an invalid result.');return result.apiKey;},
  async remove(id){await request({operation:'remove',id});}
 };
}
