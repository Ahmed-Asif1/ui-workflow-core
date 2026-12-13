/** Explicit operator-authored project instructions. No transcripts or inferred secrets. */
import fs from 'node:fs/promises';
import path from 'node:path';
import {randomUUID} from 'node:crypto';
import {Ledger} from './ledger.mjs';
import { sha256 } from './index.mjs';
import { hasPossibleSecret } from './sensitive-content.mjs';
import {immutableFile,readBounded} from './run-files.mjs';

async function identity(project){const root=await fs.realpath(path.resolve(project));if(!(await fs.stat(root)).isDirectory())throw new Error('Project memory needs an existing folder');return{root,id:sha256(process.platform==='win32'?root.toLowerCase():root)};}
function row(ledger,id,version){return version===undefined?ledger.db.prepare('SELECT * FROM project_memory WHERE project_id=? ORDER BY version DESC LIMIT 1').get(id):ledger.db.prepare('SELECT * FROM project_memory WHERE project_id=? AND version=?').get(id,version);}
async function value(record,root){if(!record)return{project:root,version:0,content:'',sha256:null,path:null};const bytes=await readBounded(record.file_path,8192);if(sha256(bytes)!==record.content_hash)throw new Error('Saved project memory changed on disk; restore or save a new version');return{project:root,version:record.version,content:bytes.toString('utf8'),sha256:record.content_hash,path:record.file_path,createdAt:record.created_at};}
export async function getProjectMemory({stateDir,project,version}){
 const selected=await identity(project),ledger=await Ledger.open(stateDir);try{return await value(row(ledger,selected.id,version),selected.root);}finally{ledger.close();}
}
export async function saveProjectMemory({stateDir,project,content,expectedVersion}){
 if(typeof content!=='string'||!content.trim()||Buffer.byteLength(content)>8192||content.includes('\0')||hasPossibleSecret(content))throw new Error('Project memory must be nonempty, at most 8 KiB and contain no detected credentials');
 if(!Number.isSafeInteger(expectedVersion)||expectedVersion<0)throw new Error('Supply the project memory version you edited');
 const selected=await identity(project),ledger=await Ledger.open(stateDir),hash=sha256(Buffer.from(content));
 try{
  const current=row(ledger,selected.id);if(current?.content_hash===hash)return value(current,selected.root);
  if((current?.version??0)!==expectedVersion)throw new Error('Project memory changed in another editor; reload its version before saving');
  const next=expectedVersion+1,file=path.join(ledger.stateDir,'project-memory',`${selected.id}-${next}-${randomUUID()}.md`);await immutableFile(file,Buffer.from(content),ledger.stateDir);
  ledger.transaction(()=>{if((row(ledger,selected.id)?.version??0)!==expectedVersion)throw new Error('Project memory version changed before publication; reload it');ledger.db.prepare('INSERT INTO project_memory VALUES(?,?,?,?,?,?)').run(selected.id,selected.root,next,hash,file,Date.now());});
  return await value(row(ledger,selected.id,next),selected.root);
 }finally{ledger.close();}
}
