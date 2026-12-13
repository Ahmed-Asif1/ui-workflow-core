/** One orchestration owner; resumable static review stages, no provider or code execution. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { Ledger } from './ledger.mjs';
import { normalizeSpec, prepareRun } from './run-spec.mjs';
import { physicalPath, privateDirectory, readBounded, readJson, jsonArtifact, immutableFile, treeArtifact, verifyArtifact } from './run-files.mjs';
import { sha256, isWithin, mockProposal, validateProposal, createReview, hasPossibleSecret } from './index.mjs';
import { validateReactProposal, createReactReview } from './react-vite.mjs';
import { checkReactProject } from './declared-checks.mjs';
import { inspectReactProject } from './react-vite.mjs';

const terminal = new Set(['accepted','rejected','invalidated','cancelled']);
const capabilities = Object.freeze({ adapter: 'static-public-v1', provider: 'unavailable', browserExecution: 'unavailable', functionalExecution: 'unavailable', designReview: 'manual', applyToOriginal: 'unavailable', hostileCodeIsolation: 'unavailable' });
const message = error => String(error.message ?? error).slice(0, 3000);
function checks(ledger, run, proposal) {
  const invalid = run.status === 'invalidated';
  const review = ledger.stageArtifact(run.id, 'review');
  const changed = proposal?.changes?.map(c => c.path) ?? [];
  const identity = ledger.revision(run.id)?.id ?? null;
  const common = { revisionId: identity, changedFiles: changed };
  const plan = {
    structural: { ...common, status: invalid ? 'invalidated' : review ? 'passed' : 'not-run', origin: 'engine-contract-validation' },
    browser: { ...common, status: invalid ? 'invalidated' : 'not-run', reason: 'Check layout, console and local asset loading for changed UI', capability: 'external-only' },
    functional: { ...common, status: invalid ? 'invalidated' : 'not-run', reason: changed.some(f => /\.(?:html|m?js)$/.test(f)) ? 'Changed markup or scripts; exercise changed flows and mustPreserve behaviors' : 'Style change; check preserved controls and interactions', mustPreserve: run.spec.mustPreserve, capability: 'external-only' },
    design: { ...common, status: invalid ? 'invalidated' : 'not-reviewed', reason: 'Human visual judgment required for changed UI', capability: 'manual' },
  };
  if(run.spec.adapter==='react-vite-v1')plan.build={...common,status:invalid?'invalidated':'not-run',reason:'Explicit trusted-project approval is required for declared type/build checks'};
  for (const e of ledger.evidence(run.id)) if (e.valid && e.revisionId === identity) plan[e.kind] = { ...plan[e.kind], status: e.outcome, origin: e.kind==='build'?'declared-local-check':'operator-import', artifactId: e.artifactId, note: e.note };
  return plan;
}
async function snapshot(ledger, id, { integrity = 'checked' } = {}) {
  const run = ledger.getRun(id), artifacts = ledger.artifacts(id), revision = ledger.revision(id);
  const latest = role => artifacts.filter(a => a.role === role).at(-1);
  const packet = latest('packet'), proposalArtifact = latest('proposal');
  let proposal;
  try { if (proposalArtifact) proposal = await readJson(proposalArtifact.path); } catch { /* corruption is reported by freshness validation */ }
  return { version: 1, id, requestKey: run.request_key, status: run.status, mode: run.spec.mode,
    error: run.error, cancellationRequested: !!run.cancel_requested, inputHash: run.input_hash,
    runDirectory: path.join(ledger.stateDir, 'runs', id), requestPath: packet ? path.join(packet.path, 'request.json') : null,
    proposalPath: proposalArtifact?.path ?? null, reviewDirectory: latest('review')?.path ?? null,
    exportDirectory: latest('export')?.path ?? null, revisionId: revision?.id ?? null,
    acceptance: revision ? { decision: revision.decision, reason: revision.reason, valid: revision.valid } : null,
    stages: ['packet','proposal','review','export'].map(stage => ({ stage, status: ledger.attempts(id).filter(a => a.stage === stage).at(-1)?.status ?? 'not-run' })),
    attempts: ledger.attempts(id), checks: checks(ledger, run, proposal), evidence: ledger.evidence(id), artifacts,
    events: ledger.events(id), capabilities: { ...capabilities, adapter: run.spec.adapter, newFiles: run.spec.adapter === 'react-vite-v1' || run.spec.allowStaticCreate === true, sourcePreview: run.spec.adapter === 'react-vite-v1' ? 'unavailable-requires-reviewed-build' : 'external-only' }, integrity,
    nextAction: run.status === 'waiting-external-response' ? 'Inspect private request.json; share only authorized content and selected attachments manually; resume with --response FILE' : run.status === 'awaiting-human-review' ? 'Inspect review/export and record external checks; accept or reject the exact revision explicitly' : null,
  };
}
async function freshness(ledger, id) {
  const run = ledger.getRun(id);
  if (!run.input_hash) return null;
  try {
    const prepared = await prepareRun(run.spec, { stateDir: ledger.stateDir });
    if (prepared.inputHash !== run.input_hash) throw new Error('Source, guidance, references or tools changed; stale run requires a new requestKey');
    for (const artifact of ledger.artifacts(id).filter(a => a.valid)) {
      if (!await verifyArtifact(artifact, ledger.stateDir)) throw new Error(`Artifact changed or missing: ${artifact.role}; retained evidence is stale`);
    }
    return prepared;
  } catch (error) {
    ledger.invalidate(id, message(error));
    throw error;
  }
}
function checkpoint(ledger, id) {
  ledger.authorize?.();
  ledger.heartbeat();
  if (ledger.getRun(id).cancel_requested) { ledger.setStatus(id,'cancelled','Cancellation requested; committed and partial artifacts retained'); throw new Error('Run is cancelled'); }
}
async function stage(ledger, id, name, operation) {
  checkpoint(ledger,id);
  const old = ledger.stageArtifact(id, name);
  if (old) return old;
  const run = ledger.getRun(id);
  if (ledger.attempts(id).filter(a => a.stage === name).length >= run.spec.limits.maxAttempts) {
    const error = new Error(`Retry limit reached for ${name}; inspect retained attempts and create a new requestKey`);
    ledger.setStatus(id,'failed',error.message); throw error;
  }
  const attempt = ledger.beginAttempt(id, name, run.input_hash || run.spec_hash);
  const directory = path.join(ledger.stateDir, 'runs', id, `${name}-${attempt.attempt}-${randomUUID()}`);
  try {
    await privateDirectory(ledger.stateDir,path.dirname(directory));
    const record = await operation(directory, attempt);
    checkpoint(ledger,id);
    const artifactId = ledger.completeAttempt(id, attempt, name, record);
    return { id: artifactId, ...record };
  } catch (error) { ledger.failAttempt(id,attempt,new Error(message(error))); throw error; }
}
function patch(request, proposal) {
  return proposal.changes.map(c => {
    const original = request.files.find(f => f.path === c.path);
    if (c.encoding === 'base64') return `Binary asset ${c.path}: see the exact bytes and hash in project/ and manifest.json; not represented by this text patch.\n`;
    const before = original?.content ?? '';
    if (!original && c.content === '') return `diff --git a/${c.path} b/${c.path}\nnew file mode 100644\nindex 0000000..e69de29\n`;
    function lines(value, prefix) { const split = value.split('\n'); if (split.at(-1) === '') split.pop(); return split.map((s,i) => prefix+s+(i === split.length-1 && !value.endsWith('\n') ? '\n\\ No newline at end of file' : '')).join('\n'); }
    const count = value => value ? value.split('\n').length - (value.endsWith('\n') ? 1 : 0) : 0;
    const body=[lines(before,'-'),lines(c.content,'+')].filter(Boolean).join('\n');
    return `--- ${original ? `a/${c.path}` : '/dev/null'}\n+++ b/${c.path}\n@@ -${count(before) ? 1 : 0},${count(before)} +${count(c.content) ? 1 : 0},${count(c.content)} @@\n${body}\n`;
  }).join('\n');
}
async function drive(ledger, id, response) {
  let run = ledger.getRun(id);
  const react = run.spec.adapter === 'react-vite-v1', contentFolder = react ? 'project' : 'public';
  if (run.cancel_requested || run.status === 'cancelled') throw new Error('Run is cancelled; artifacts retained');
  if (run.status === 'invalidated') throw new Error('Run is stale/invalidated; create a new requestKey');
  let prepared = await freshness(ledger,id);
  if (terminal.has(run.status)) {
    if(response) throw new Error('Cannot import a response after a terminal decision; create a new requestKey');
    return snapshot(ledger,id);
  }
  const packet = await stage(ledger,id,'packet',async directory => {
    prepared = await prepareRun(run.spec,{ stateDir:ledger.stateDir });
    await privateDirectory(ledger.stateDir,directory);
    await jsonArtifact(path.join(directory,'request.json'),prepared.request,ledger.stateDir);
    for (const attachment of prepared.attachments) await immutableFile(path.join(directory,attachment.pointer),attachment.bytes,ledger.stateDir);
    const artifact = await treeArtifact(directory);
    // This identity is also checked on retries after a crash before artifact commit.
    ledger.db.prepare('UPDATE runs SET input_hash=? WHERE id=?').run(prepared.inputHash,id);
    return artifact;
  });
  const request = await readJson(path.join(packet.path,'request.json'));
  checkpoint(ledger,id);
  run = ledger.getRun(id);
  let proposalRecord = ledger.stageArtifact(id,'proposal');
  if (proposalRecord && response) {
    const existing = await readJson(proposalRecord.path), supplied = await readJson(response);
    if (sha256(JSON.stringify(existing)) !== sha256(JSON.stringify(supplied))) throw new Error('A proposal is already recorded; use a new requestKey for another revision');
  }
  if (!proposalRecord && run.spec.mode === 'manual' && !response) {
    if (run.status !== 'failed') ledger.setStatus(id,'waiting-external-response');
    return snapshot(ledger,id);
  }
  proposalRecord = await stage(ledger,id,'proposal',async directory => {
    let proposal;
    if (run.spec.mode === 'mock') {
      if (response) throw new Error('Mock mode does not accept manual responses');
      proposal = mockProposal(request);
    } else {
      const bytes = await readBounded(response,512*1024);
      // Retain even rejected input in the private attempt, never the public export.
      await immutableFile(path.join(directory,'response-input.json'),bytes,ledger.stateDir);
      try { proposal = JSON.parse(bytes.toString('utf8')); } catch { throw new Error('Proposal response is not valid JSON'); }
    }
    (react ? validateReactProposal : validateProposal)(proposal,request);
    if (hasPossibleSecret(proposal.summary)) throw new Error('Proposal summary may contain a credential');
    return jsonArtifact(path.join(directory,'proposal.json'),proposal,ledger.stateDir);
  });
  const proposal = await readJson(proposalRecord.path);
  const review = await stage(ledger,id,'review',async directory => {
    await (react ? createReactReview : createReview)({project:run.spec.project,request,proposal,out:directory});
    await immutableFile(path.join(directory,'changes.patch'),Buffer.from(patch(request,proposal)),ledger.stateDir);
    const findings = { version:1,requestId:request.requestId,mode:run.spec.mode,changedFiles:proposal.changes.map(c=>c.path),mustPreserve:run.spec.mustPreserve,structural:'passed',browser:'not-run',functional:'not-run',design:'not-reviewed',preservation:'not-verified',referenceImages:request.images.map(i=>({id:i.id,delivery:i.delivery})),notes:['Schema/source integrity validation only; no browser, functional or design verdict was produced','Reference assets are inspiration inputs with declared rights; no production reuse inferred'] };
    await jsonArtifact(path.join(directory,'findings.json'),findings,ledger.stateDir);
    return treeArtifact(directory);
  });
  const revisionId = sha256(`${id}:${review.sha256}:${proposalRecord.sha256}`);
  ledger.db.prepare('INSERT OR IGNORE INTO revisions(id,run_id,review_artifact) VALUES(?,?,?)').run(revisionId,id,review.id);
  const exported = await stage(ledger,id,'export',async directory => {
    await fs.mkdir(directory,{mode:0o700});
    await fs.cp(path.join(review.path,contentFolder),path.join(directory,contentFolder),{recursive:true,errorOnExist:true,force:false});
    await immutableFile(path.join(directory,'changes.patch'),await fs.readFile(path.join(review.path,'changes.patch')),ledger.stateDir);
    const publicManifest = (await treeArtifact(path.join(directory,contentFolder))).manifest;
    await jsonArtifact(path.join(directory,'manifest.json'),{version:1,adapter:run.spec.adapter,contentFolder,patchComplete:!proposal.changes.some(c=>c.encoding==='base64'),revisionId,requestId:request.requestId,mode:run.spec.mode,files:publicManifest,checks:{structural:'passed',...(react?{build:'not-run'}:{}),browser:'not-run',functional:'not-run',design:'not-reviewed'},acceptance:'not-recorded-at-export'},ledger.stateDir);
    await immutableFile(path.join(directory,'DELIVERY.md'),Buffer.from(`# ${react ? 'React/Vite source' : 'Static'} review export\n\nRevision: ${revisionId}\nMode: ${run.spec.mode}. No live AI call was made by this engine.\n\n${contentFolder}/ contains the complete supported ${react ? 'source project (not a built website)' : 'website content'}. changes.patch and manifest.json describe this exact revision. Binary assets travel in the project tree; consult patchComplete before using the text patch alone. Original source files were preserved. Only structural validation ran; build, browser, preserved behavior and design review remain external. Acceptance is recorded separately in the private ledger and is not implied by this export.\n\nInspect imported code before previewing. This folder is not an execution sandbox. Applying to originals is unavailable; retain the original and this review when making an explicit manual transfer.\n`),ledger.stateDir);
    return treeArtifact(directory);
  });
  ledger.db.prepare('UPDATE revisions SET export_artifact=? WHERE id=?').run(exported.id,revisionId);
  await freshness(ledger,id);
  checkpoint(ledger,id);
  ledger.setStatus(id,'awaiting-human-review');
  return snapshot(ledger,id);
}

async function withOwner(stateDir, operation, authorize) {
  const ledger = await Ledger.open(stateDir);
  try { ledger.claim(); ledger.authorize=authorize;authorize?.();return await operation(ledger); }
  finally { ledger.close(); }
}
export async function startRun({ spec: input, stateDir, baseDir }) {
  const spec = normalizeSpec(input,baseDir);
  const project = await fs.realpath(spec.project), state = await physicalPath(stateDir);
  if (isWithin(project,state) || isWithin(state,project)) throw new Error('Private state must be separate from the source project');
  return withOwner(state,async ledger => {
    const specHash = sha256(JSON.stringify(spec)), id = sha256(spec.requestKey).slice(0,24);
    ledger.createRun({id,requestKey:spec.requestKey,specHash,inputHash:'',spec});
    try { await privateDirectory(state,path.join(state,'runs',id)); return await drive(ledger,id); }
    catch(error) { if(!['failed','invalidated','cancelled'].includes(ledger.getRun(id).status)) ledger.setStatus(id,'failed',message(error)); error.runId=id; throw error; }
  });
}
export async function resumeRun({ stateDir, runId, response, authorize }) { return withOwner(stateDir, ledger=>drive(ledger,runId,response),authorize); }

export async function checkRevision({stateDir,runId,revisionId,approved,signal}) {
 if(approved!==true)throw new Error('Explicit approval of trusted local build checks is required');
 return withOwner(stateDir,async ledger=>{
  await currentRevision(ledger,runId,revisionId);const run=ledger.getRun(runId);
  if(run.spec.adapter!=='react-vite-v1'||run.status!=='awaiting-human-review')throw new Error('Build checks require a current undecided React/Vite revision');
  const exported=ledger.stageArtifact(runId,'export'),project=path.join(exported.path,'project');
  const inventory=await inspectReactProject(project,{editablePaths:[],createPaths:[]});
  const fingerprint=sha256(JSON.stringify(inventory.files.map(f=>[f.path,f.sha256]))),controller=new AbortController();
  if(ledger.attempts(runId).filter(a=>a.stage==='checks').length>=run.spec.limits.maxAttempts)throw new Error('Declared check attempt limit reached; create a new revision');
  const attempt=ledger.beginAttempt(runId,'checks',run.input_hash);
  const timer=setInterval(()=>{ledger.heartbeat();if(ledger.getRun(runId).cancel_requested)controller.abort();},100);
  let report;
  try{report=await checkReactProject({project,dependencyProject:run.spec.project,stateDir:ledger.stateDir,expectedFingerprint:fingerprint,approved:true,signal:signal?AbortSignal.any([controller.signal,signal]):controller.signal});}catch(error){ledger.failAttempt(runId,attempt,error);if(!ledger.getRun(runId).cancel_requested)ledger.setStatus(runId,'awaiting-human-review');throw error;}finally{clearInterval(timer);}
  await freshness(ledger,runId);checkpoint(ledger,runId);
  const file=await readBounded(report.reportPath),artifact=await immutableFile(path.join(ledger.stateDir,'runs',runId,`build-${randomUUID()}.json`),file,ledger.stateDir);
  ledger.transaction(()=>{checkpoint(ledger,runId);const artifactId=ledger.addArtifact(runId,attempt.id,'build-report',artifact);ledger.db.prepare("UPDATE stages SET status='passed',finished_at=? WHERE id=?").run(Date.now(),attempt.id);ledger.event(runId,'stage-passed','checks: committed report');if(report.built)ledger.addArtifact(runId,attempt.id,'build-output',report.built);ledger.setStatus(runId,'awaiting-human-review');eligibleRevision(ledger,runId,revisionId);ledger.db.prepare('INSERT INTO evidence(id,run_id,revision_id,kind,outcome,note,artifact_id,created_at) VALUES(?,?,?,?,?,?,?,?)').run(randomUUID(),runId,revisionId,'build',report.status,'Reviewed TypeScript and Vite checks in a separate trusted-local copy. No browser or design verdict.',artifactId,Date.now());});
  return snapshot(ledger,runId);
 });
}
export async function listRuns({stateDir}) {
  const ledger=await Ledger.open(stateDir);
  try { return {version:1,runs:ledger.db.prepare('SELECT id,request_key AS requestKey,status,error,updated_at AS updatedAt FROM runs ORDER BY created_at DESC').all().map(r=>({...r}))}; }
  finally {ledger.close();}
}
export async function statusRun({ stateDir, runId }) {
  const ledger = await Ledger.open(stateDir);
  try {
    try { ledger.claim(); } catch (e) { if (/owner.*busy/i.test(e.message)) return await snapshot(ledger,runId,{integrity:'deferred-while-owner-active'}); throw e; }
    const run = ledger.getRun(runId);
    if (!['invalidated','cancelled'].includes(run.status)) { try { await freshness(ledger,runId); } catch { /* durable reason available in snapshot */ } }
    return await snapshot(ledger,runId);
  } finally { ledger.close(); }
}
export async function cancelRun({ stateDir, runId }) {
  const ledger = await Ledger.open(stateDir);
  try { ledger.cancel(runId); return await snapshot(ledger,runId,{integrity:'not-rechecked-on-cancellation'}); } finally { ledger.close(); }
}
function eligibleRevision(ledger,runId,revisionId) {
  const run=ledger.getRun(runId),revision=ledger.revision(runId);
  if(run.cancel_requested) throw new Error('Run is cancelled');
  if (!revision || !revision.valid || revision.id!==revisionId || !['awaiting-human-review','accepted','rejected'].includes(run.status)) throw new Error('Revision is not current and reviewable');
  return revision;
}
async function currentRevision(ledger,runId,revisionId) {
  await freshness(ledger,runId);
  return eligibleRevision(ledger,runId,revisionId);
}
export async function decideRun({ stateDir,runId,revisionId,decision,reason }) {
  if (!['accepted','rejected'].includes(decision) || typeof reason!=='string' || !reason.trim() || reason.length>2000 || hasPossibleSecret(reason)) throw new Error('Decision requires accepted/rejected and a bounded reason without detected credentials');
  return withOwner(stateDir,async ledger=>{
    const revision=await currentRevision(ledger,runId,revisionId);
    if (revision.decision && (revision.decision!==decision || revision.reason!==reason)) throw new Error('Decision already recorded; create a new run for a new review');
    ledger.transaction(()=>{
      eligibleRevision(ledger,runId,revisionId);
      ledger.db.prepare('UPDATE revisions SET decision=?,reason=?,decided_at=? WHERE id=?').run(decision,reason,Date.now(),revisionId);
      ledger.setStatus(runId,decision);
    });
    return snapshot(ledger,runId);
  });
}
export async function recordEvidence({stateDir,runId,revisionId,kind,outcome,report,note}) {
  if (!['browser','functional','design'].includes(kind) || !['passed','failed'].includes(outcome) || typeof note!=='string' || !note.trim() || note.length>2000 || hasPossibleSecret(note)) throw new Error('Evidence requires browser/functional/design, passed/failed and a bounded note');
  return withOwner(stateDir,async ledger=>{
    const revision=await currentRevision(ledger,runId,revisionId);
    if (revision.decision) throw new Error('Record checks before the human decision; accepted/rejected evidence is immutable');
    const bytes=await readBounded(report,2*1024*1024);
    if (hasPossibleSecret(bytes.toString('utf8'))) throw new Error('Evidence report may contain credentials');
    const artifact=await immutableFile(path.join(ledger.stateDir,'runs',runId,`evidence-${randomUUID()}.report`),bytes,ledger.stateDir);
    ledger.transaction(()=>{
      if(eligibleRevision(ledger,runId,revisionId).decision) throw new Error('Decision already recorded; external evidence is immutable');
      const artifactId=ledger.addArtifact(runId,null,`evidence-${kind}`,artifact);
      ledger.db.prepare('INSERT INTO evidence(id,run_id,revision_id,kind,outcome,note,artifact_id,created_at) VALUES(?,?,?,?,?,?,?,?)').run(randomUUID(),runId,revisionId,kind,outcome,note,artifactId,Date.now());
      ledger.event(runId,'operator-evidence',`${kind}: ${outcome}; report ${artifactId}`);
    });
    return snapshot(ledger,runId);
  });
}
