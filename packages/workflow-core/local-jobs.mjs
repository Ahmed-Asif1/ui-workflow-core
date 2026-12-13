/** Single-machine durable dispatch of typed runner operations. No shell tasks. */
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {randomUUID} from 'node:crypto';
import {Ledger} from './ledger.mjs';
import {normalizeSpec,prepareRun} from './run-spec.mjs';
import {startRun,resumeRun,cancelRun} from './runner.mjs';
import {sha256} from './index.mjs';
import {readBounded} from './run-files.mjs';

const IDLE_POLL_MIN_MS = 300;
const IDLE_POLL_MAX_MS = 2500;
const HEARTBEAT_REFRESH_MS = 5000;
const activeDispatchers = new Map();

function registerDispatcher(stateDir, dispatcher) {
  const key = path.resolve(stateDir);
  let set = activeDispatchers.get(key);
  if (!set) {
    set = new Set();
    activeDispatchers.set(key, set);
  }
  set.add(dispatcher);
}

function unregisterDispatcher(stateDir, dispatcher) {
  const key = path.resolve(stateDir);
  const set = activeDispatchers.get(key);
  if (!set) return;
  set.delete(dispatcher);
  if (set.size === 0) activeDispatchers.delete(key);
}

function wakeDispatchers(stateDir) {
  const set = activeDispatchers.get(path.resolve(stateDir));
  if (!set) return;
  for (const dispatcher of set) dispatcher.wake();
}

function alive(pid,hostname){if(hostname!==os.hostname())return true;try{process.kill(pid,0);return true;}catch(error){return error.code!=='ESRCH';}}
function jobRow(ledger,id){const row=ledger.db.prepare('SELECT * FROM local_jobs WHERE id=?').get(id);if(!row)throw new Error('Unknown local job');return row;}
function createPresenter(ledger){
  const runStmt=ledger.db.prepare('SELECT status FROM runs WHERE id=?');
  const stageStmt=ledger.db.prepare('SELECT stage,status FROM stages WHERE run_id=? ORDER BY id DESC LIMIT 1');
  const attemptsStmt=ledger.db.prepare('SELECT attempt,status,started_at AS startedAt,finished_at AS finishedAt,error FROM local_job_attempts WHERE job_id=? ORDER BY attempt');
  return(row)=>{const run=runStmt.get(row.run_id),stage=stageStmt.get(row.run_id);return{id:row.id,idempotencyKey:row.idempotency_key,kind:row.kind,runId:row.run_id,runAvailable:!!run,runStatus:run?.status??null,currentStage:stage?.stage??null,stageStatus:stage?.status??null,status:row.status,attempts:row.attempts,cancellationRequested:!!row.cancel_requested,error:row.error,createdAt:row.created_at,updatedAt:row.updated_at,history:attemptsStmt.all(row.id).map(r=>({...r}))};};
}
function present(ledger,row){return createPresenter(ledger)(row);}
export async function enqueueJob({stateDir,kind,idempotencyKey,payload}){
 if(!['start','resume'].includes(kind)||!/^[a-zA-Z0-9:_-]{1,120}$/.test(idempotencyKey??''))throw new Error('A typed start/resume job and valid idempotency key are required');
 let normalized,runId;
 if(kind==='start'){normalized={spec:normalizeSpec(payload.spec),...(payload.expectedInputHash?{expectedInputHash:payload.expectedInputHash}:{})};runId=sha256(normalized.spec.requestKey).slice(0,24);}
 else{if(!/^[a-f0-9]{24}$/.test(payload?.runId??''))throw new Error('Resume job needs an existing run ID');runId=payload.runId;normalized={runId};if(payload.response){normalized.response=await fs.realpath(path.resolve(payload.response));normalized.responseSha256=sha256(await readBounded(normalized.response,512*1024));}}
 const json=JSON.stringify(normalized);if(Buffer.byteLength(json)>1024*1024)throw new Error('Job payload exceeds budget');const hash=sha256(json),ledger=await Ledger.open(stateDir);
 let record;
 try{record=ledger.transaction(()=>{const old=ledger.db.prepare('SELECT * FROM local_jobs WHERE idempotency_key=?').get(idempotencyKey);if(old){if(old.payload_hash!==hash||old.kind!==kind)throw new Error('Idempotency key already has a different job payload');return present(ledger,old);}const id=randomUUID(),now=Date.now();ledger.db.prepare('INSERT INTO local_jobs(id,idempotency_key,payload_hash,kind,payload_json,run_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)').run(id,idempotencyKey,hash,kind,json,runId,now,now);return present(ledger,jobRow(ledger,id));});}finally{ledger.close();}
 wakeDispatchers(stateDir);
 return record;
}
export async function getJob({stateDir,jobId}){
 const ledger=await Ledger.open(stateDir);
 try{
  const row=jobRow(ledger,jobId);
  if(row.kind==='draft-check')throw Error('Use the draft check inspection operation');
  return present(ledger,row);
 }finally{ledger.close();}
}

function draftRecord(row, includeReport = false, includeClientId = false) {
  const { binding, report, proposal } = JSON.parse(row.payload_json);
  const { id, status, attempts, updated_at: updatedAt } = row;
  return {
    id, status, attempts, updatedAt,
    runId: row.run_id,
    proposalHash: binding.proposalHash,
    ...(includeClientId ? { clientId: binding.clientId } : {}),
    ...(row.error && ['failed', 'interrupted'].includes(status) ? { reason: row.error } : {}),
    ...(includeReport && status === 'completed' ? { report, proposal } : {}),
  };
}

export async function enqueueDraftJob({stateDir, key, binding, proposal, payloadIdentity, reserve, signal}) {
  const idempotencyKey = 'draft:' + sha256(JSON.stringify([binding.clientId, binding.grantId, key]));
  const json = JSON.stringify({binding, proposal});
  if (Buffer.byteLength(json) > 4 * 1024 * 1024) throw Error('Job payload exceeds budget');
  const { proposalHash, ...scope } = binding;
  const hash = sha256(JSON.stringify([scope, payloadIdentity ?? proposal]));
  const ledger = await Ledger.open(stateDir);
  let record;
  try {
    record = ledger.transaction(() => {
      signal?.throwIfAborted();
      const old = ledger.db.prepare('SELECT * FROM local_jobs WHERE idempotency_key=?').get(idempotencyKey);
      if (old) {
        if (old.kind !== 'draft-check' || old.payload_hash !== hash)
          throw Error('Idempotency key already has a different job payload');
        return draftRecord(old);
      }
      reserve();
      const id = randomUUID(), now = Date.now();
      ledger.db.prepare('INSERT INTO local_jobs(id,idempotency_key,payload_hash,kind,payload_json,run_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)')
        .run(id,idempotencyKey,hash,'draft-check',json,binding.runId,now,now);
      return draftRecord(jobRow(ledger,id));
    });
  } finally { ledger.close(); }
  wakeDispatchers(stateDir);
  return record;
}

export async function readDraftJobs({stateDir, runId, jobId, scope, includeReport = false, includeClientId = false}) {
  if (includeReport && !scope) throw Error('Draft evidence requires an attached client scope');
  const ledger = await Ledger.open(stateDir);
  try {
    const rows = jobId
      ? ledger.db.prepare("SELECT * FROM local_jobs WHERE kind='draft-check' AND run_id=? AND id=?").all(runId,jobId)
      : ledger.db.prepare("SELECT * FROM local_jobs WHERE kind='draft-check' AND run_id=? ORDER BY created_at DESC,id DESC").all(runId);
    const jobs = rows.filter(row => matchesDraftScope(row, scope))
      .map(row => draftRecord(row, includeReport, includeClientId && !scope));
    if (jobId && !jobs.length) throw Error('Draft check job unavailable for this scope');
    return jobId ? jobs[0] : { jobs };
  } finally { ledger.close(); }
}

function matchesDraftScope(row, scope) {
  if (!scope) return true; // Authenticated Studio owner.
  const { binding } = JSON.parse(row.payload_json);
  return Object.entries(scope).every(([key,value]) => binding[key] === value);
}
export async function queryJobs({stateDir,status,query='',limit=50}){
 if(status&&!['queued','running','cancelling','completed','failed','cancelled'].includes(status))throw new Error('Unknown job state');if(typeof query!=='string'||query.length>200||!Number.isSafeInteger(limit)||limit<1||limit>100)throw new Error('Invalid job query');
 const ledger=await Ledger.open(stateDir);try{const clauses=["kind IN ('start','resume')"],args=[];if(status){clauses.push('status=?');args.push(status);}if(query){clauses.push("(idempotency_key LIKE ? ESCAPE '\\' OR run_id LIKE ? ESCAPE '\\' OR kind LIKE ? ESCAPE '\\')");const q='%'+query.replace(/[\\%_]/g,c=>'\\'+c)+'%';args.push(q,q,q);}args.push(limit);const formatJob=createPresenter(ledger);return{jobs:ledger.db.prepare(`SELECT * FROM local_jobs WHERE ${clauses.join(' AND ')} ORDER BY created_at DESC,id DESC LIMIT ?`).all(...args).map(row=>formatJob(row)),limit};}finally{ledger.close();}
}
export async function cancelJob({stateDir,jobId}){
 const ledger=await Ledger.open(stateDir);let result;
 try{result=ledger.transaction(()=>{const row=jobRow(ledger,jobId);if(row.kind==='draft-check')throw Error('Use the draft check cancellation operation');if(row.status==='completed')throw new Error('Completed jobs cannot be cancelled; inspect their run');ledger.db.prepare("UPDATE local_jobs SET cancel_requested=1,status=CASE WHEN status='running' THEN 'cancelling' ELSE 'cancelled' END,updated_at=? WHERE id=?").run(Date.now(),jobId);return present(ledger,jobRow(ledger,jobId));});}finally{ledger.close();}
 if(result.runAvailable){try{await cancelRun({stateDir,runId:result.runId});}catch(error){if(!/accepted|rejected|invalidated/.test(error.message))throw error;}}
 return getJob({stateDir,jobId});
}

export class LocalDispatcher{
 constructor(stateDir){this.stateDir=stateDir;this.token=randomUUID();this.running=null;this.stopped=false;this.timer=null;this.started=false;this.idleDelayMs=IDLE_POLL_MIN_MS;this.lastHeartbeatAt=0;this.wakeRequested=false;}
 #scheduleNext(delayMs){
  if(this.stopped||!this.started)return;
  if(this.timer)clearTimeout(this.timer);
  this.timer=setTimeout(()=>{
   this.timer=null;
   this.tick().then((worked)=>{
    if(this.stopped||!this.started)return;
    if(worked||this.wakeRequested){
     this.wakeRequested=false;
     this.idleDelayMs=IDLE_POLL_MIN_MS;
     this.#scheduleNext(worked?0:IDLE_POLL_MIN_MS);
    }else{
     this.idleDelayMs=Math.min(IDLE_POLL_MAX_MS,Math.round(this.idleDelayMs*2));
     this.#scheduleNext(this.idleDelayMs);
    }
   }).catch((error)=>{
    this.lastError=error.message;
    this.idleDelayMs=Math.min(IDLE_POLL_MAX_MS,Math.round(this.idleDelayMs*2));
    this.#scheduleNext(this.idleDelayMs);
   });
  },delayMs);
  this.timer.unref();
 }
 start(){
  if(!this.started){
   this.started=true;
   this.idleDelayMs=IDLE_POLL_MIN_MS;
   registerDispatcher(this.stateDir,this);
   this.#scheduleNext(0);
  }
  return this;
 }
 wake(){
  if(this.stopped||!this.started)return;
  this.idleDelayMs=IDLE_POLL_MIN_MS;
  if(this.running){this.wakeRequested=true;return;}
  this.#scheduleNext(0);
 }
 async claimNext(){
  const ledger=await Ledger.open(this.stateDir);
  try{
   const now=Date.now();
   // Fast read-only idle check when we already own the dispatcher and our heartbeat is fresh:
   // avoids taking a SQLite BEGIN IMMEDIATE write lock every poll cycle while idle.
   if(now-this.lastHeartbeatAt<HEARTBEAT_REFRESH_MS){
    const currentOwner=ledger.db.prepare('SELECT token,heartbeat_at FROM dispatcher_ownership WHERE id=1').get();
    if(currentOwner&&currentOwner.token===this.token){
     const queued=ledger.db.prepare("SELECT 1 FROM local_jobs WHERE status='queued' AND cancel_requested=0 AND (kind!='draft-check' OR ?) LIMIT 1").get(Boolean(this.runDraft)?1:0);
     if(!queued)return null;
    }
   }
   return ledger.transaction(()=>{
    const owner=ledger.db.prepare('SELECT * FROM dispatcher_ownership WHERE id=1').get();
    if(owner&&owner.token!==this.token&&alive(owner.pid,owner.hostname))return null;
    if(!owner||owner.token!==this.token){
     ledger.db.prepare("UPDATE local_job_attempts SET status=CASE WHEN job_id IN (SELECT id FROM local_jobs WHERE cancel_requested=1) THEN 'cancelled' ELSE 'interrupted' END,finished_at=?,error='Dispatcher ended before publication' WHERE status='running'").run(Date.now());
     ledger.db.prepare("UPDATE local_jobs SET status=CASE WHEN cancel_requested=1 THEN 'cancelled' WHEN kind='draft-check' THEN 'interrupted' WHEN attempts>=3 THEN 'failed' ELSE 'queued' END,owner_token=NULL,error='Recovered after dispatcher interruption',updated_at=? WHERE owner_token IS NOT NULL AND status IN ('running','cancelling','cancelled')").run(Date.now());
    }
    const txNow=Date.now();
    ledger.db.prepare('INSERT OR REPLACE INTO dispatcher_ownership VALUES(1,?,?,?,?)').run(this.token,process.pid,os.hostname(),txNow);
    this.lastHeartbeatAt=txNow;
    const engine=ledger.db.prepare('SELECT * FROM ownership WHERE id=1').get();if(engine&&alive(engine.pid,engine.hostname))return null;
    const next=ledger.db.prepare("SELECT * FROM local_jobs WHERE status='queued' AND cancel_requested=0 AND (kind!='draft-check' OR ?) ORDER BY created_at,id LIMIT 1").get(Boolean(this.runDraft) ? 1 : 0);if(!next)return null;
    const attempt=next.attempts+1;if(attempt>3){ledger.db.prepare("UPDATE local_jobs SET status='failed',error='Job attempt limit reached' WHERE id=?").run(next.id);return null;}
    ledger.db.prepare("UPDATE local_jobs SET status='running',attempts=?,owner_token=?,updated_at=?,error=NULL WHERE id=?").run(attempt,this.token,txNow,next.id);ledger.db.prepare("INSERT INTO local_job_attempts(job_id,attempt,status,started_at) VALUES(?,?,'running',?)").run(next.id,attempt,txNow);
    return {...next,attempts:attempt,payload:JSON.parse(next.payload_json)};
   });
  }finally{ledger.close();}
 }
 async tick(){if(this.stopped||this.running)return null;const work=this.executeOne();this.running=work;try{return await work;}finally{this.running=null;}}
 async executeOne(){
  const job=await this.claimNext();if(!job)return null;let error=null,result=null;
  if(job.kind==='draft-check')return this.executeDraft(job);
  try{
   if((await getJob({stateDir:this.stateDir,jobId:job.id})).cancellationRequested)throw new Error('Job cancelled');
   if(job.kind==='start'){
    if(job.payload.expectedInputHash&&(await prepareRun(job.payload.spec,{stateDir:this.stateDir})).inputHash!==job.payload.expectedInputHash)throw new Error('Project or context changed while queued; check it again');
    result=await startRun({stateDir:this.stateDir,spec:job.payload.spec});
   }else{
    if(job.payload.response&&sha256(await readBounded(job.payload.response,512*1024))!==job.payload.responseSha256)throw new Error('Queued response changed on disk');
    result=await resumeRun({stateDir:this.stateDir,runId:job.run_id,response:job.payload.response});
   }
  }catch(cause){error=String(cause.message).slice(0,3000);}
  const cancelled=(await getJob({stateDir:this.stateDir,jobId:job.id})).cancellationRequested;
  if(cancelled&&result){try{await cancelRun({stateDir:this.stateDir,runId:job.run_id});}catch{}}
  const ledger=await Ledger.open(this.stateDir);
  try{ledger.transaction(()=>{const status=jobRow(ledger,job.id).cancel_requested?'cancelled':error?'failed':'completed';ledger.db.prepare('UPDATE local_jobs SET status=?,error=?,owner_token=NULL,updated_at=? WHERE id=? AND owner_token=?').run(status,error,Date.now(),job.id,this.token);ledger.db.prepare('UPDATE local_job_attempts SET status=?,error=?,finished_at=? WHERE job_id=? AND attempt=?').run(status,error,Date.now(),job.id,job.attempts);});const published=present(ledger,jobRow(ledger,job.id));if(published.status==='cancelled'&&!cancelled&&result){try{await cancelRun({stateDir:this.stateDir,runId:job.run_id});}catch{}}return published;}finally{ledger.close();}
 }

 async executeDraft(job) {
   const controller = new AbortController();
   this.activeDraft = { id: job.id, controller };
   let outcome, error = null;
   try {
     if (this.stopped) controller.abort();
     const current = await readDraftJobs({stateDir:this.stateDir,runId:job.run_id,jobId:job.id});
     if (current.status !== 'cancelled') outcome = await this.runDraft(job.payload,controller.signal);
   } catch {
     error = 'Trusted draft check did not finish. Inspect access and Studio activity before starting new work.';
   }
   try {
     const ledger = await Ledger.open(this.stateDir);
     try {
       try { await outcome?.authorize(); } catch { error = 'Draft check access ended before publication.'; }
       return ledger.transaction(() => {
         const row = jobRow(ledger,job.id);
         const status = row.cancel_requested ? 'cancelled' : this.stopped ? 'interrupted' : outcome?.report && !error ? 'completed' : 'failed';
         const payload = JSON.stringify({
           binding: job.payload.binding,
           ...(status==='completed' ? {report:outcome.report,proposal:job.payload.proposal} : {}),
         });
         const now = Date.now();
         ledger.db.prepare('UPDATE local_jobs SET status=?,payload_json=?,error=?,owner_token=NULL,updated_at=? WHERE id=? AND owner_token=?')
           .run(status,payload,error,now,job.id,this.token);
         ledger.db.prepare('UPDATE local_job_attempts SET status=?,error=?,finished_at=? WHERE job_id=? AND attempt=?')
           .run(status,error,now,job.id,job.attempts);
         return draftRecord(jobRow(ledger,job.id));
       });
     } finally { ledger.close(); }
   } finally { this.activeDraft = null; }
 }

 async cancelDraft({runId, jobId, scope, signal}) {
   const ledger = await Ledger.open(this.stateDir);
   try {
     return ledger.transaction(() => {
       signal?.throwIfAborted();
       const row = ledger.db.prepare("SELECT * FROM local_jobs WHERE id=? AND kind='draft-check' AND run_id=?").get(jobId,runId);
       if (!row || !matchesDraftScope(row,scope)) throw Error('Draft check job unavailable for this scope');
       if (['queued','running'].includes(row.status)) {
         ledger.db.prepare("UPDATE local_jobs SET status='cancelled',cancel_requested=1,updated_at=? WHERE id=?").run(Date.now(),jobId);
         if (this.activeDraft?.id === jobId) this.activeDraft.controller.abort();
       }
       return draftRecord(jobRow(ledger,jobId));
     });
   } finally { ledger.close(); }
 }

 async close(){this.stopped=true;this.started=false;unregisterDispatcher(this.stateDir,this);if(this.timer){clearTimeout(this.timer);this.timer=null;}this.activeDraft?.controller.abort();await this.running;const ledger=await Ledger.open(this.stateDir);try{ledger.transaction(()=>{ledger.db.prepare("UPDATE local_job_attempts SET status='interrupted',finished_at=? WHERE status='running' AND job_id IN (SELECT id FROM local_jobs WHERE owner_token=?)").run(Date.now(),this.token);ledger.db.prepare("UPDATE local_jobs SET status=CASE WHEN cancel_requested=1 THEN 'cancelled' WHEN kind='draft-check' THEN 'interrupted' ELSE 'queued' END,owner_token=NULL WHERE owner_token=?").run(this.token);ledger.db.prepare('DELETE FROM dispatcher_ownership WHERE token=?').run(this.token);});}finally{ledger.close();}}
}
