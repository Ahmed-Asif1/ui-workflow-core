/** Trusted, bounded draft checks; never changes original project or ledger. */
import fs from 'node:fs/promises';
import {readdirSync,writeFileSync} from 'node:fs';
import path from 'node:path';
import {Ledger} from './ledger.mjs';
import {buildAuditedFiles,grantedSnapshot} from './mcp-feedback.mjs';
import {normalizeProposalInput,canonicalJsonValue} from './proposal-input.mjs';
import {createReactReview,inspectReactProject} from './react-vite.mjs';
import {checkReactProject} from './declared-checks.mjs';
import {sha256,createReview} from './index.mjs';
import {captureDraft} from './draft-preview.mjs';
import {sourceDiagnostics} from './safe-diagnostics.mjs';
import {auditUiQualityAndSecurity} from './ui-quality-security.mjs';
import {privateDirectory,readJson,jsonArtifact} from './run-files.mjs';
import {assertDirectProposal} from './reviewed-apply.mjs';

export function publicDraftReport(report,reused){return {...report,screenshots:(report.screenshots??[]).map(({name,sha256,mimeType,bytes})=>({name,sha256,mimeType,bytes})),reused};}

export async function prepareDraftCheck(args){
 const c=await grantedSnapshot(args,'check_proposal');
 let rawProposal=args.proposal;
 if(rawProposal===undefined&&args.useLastValidated===true){
  const cached=await readJson(path.join(args.stateDir,'mcp-inputs',`last-validated-${c.grant.runId}.json`)).catch(()=>null);
  if(cached&&cached.runId===c.grant.runId&&cached.requestId===c.request.requestId&&cached.proposal)rawProposal=cached.proposal;
  else throw Error('No cached validated proposal matches this run and requestId. Run validate_proposal first or pass proposal directly.');
 }
 const {proposal}=normalizeProposalInput(rawProposal,c.request);
 assertDirectProposal(c.grant,proposal);
 const proposalHash=sha256(JSON.stringify(canonicalJsonValue(proposal)));
 let workspace;try{workspace=await readJson(path.join(args.stateDir,'workspace-runs',c.grant.runId+'.json'));}catch{throw Error('Prior Studio project trust is required for draft checks');}
 if(workspace.runId!==c.grant.runId||workspace.trustProject!==true||workspace.sourceFingerprint!==c.request.sourceFingerprint||!['react-vite-v1','static-public-v1'].includes(workspace.adapter)||workspace.adapter!==c.request.adapter)throw Error('Prior Studio project trust for this run is required for draft checks');
 const spec=JSON.parse(c.row.spec_json);if(path.resolve(workspace.project)!==path.resolve(spec.project))throw Error('Trusted project identity changed');
 const directory=await privateDirectory(args.stateDir,path.join(args.stateDir,'draft-checks',c.grant.runId));
 const budgetDirectory=c.grant.directEditScope?await privateDirectory(args.stateDir,path.join(args.stateDir,'direct-edit',c.grant.directEditScope,'draft-allowance')):directory;
 return {c,proposal,proposalHash,workspace,directory,budgetDirectory};
}

// Both entry points reserve the existing run-wide budget under the ledger write lock.
export function reserveDraftCheck({budgetDirectory,proposalHash,c}){
 const entries=readdirSync(budgetDirectory);
 if(entries.includes(proposalHash+'.used'))throw Error('This draft check was already reserved; inspect its existing result or job.');
 if(entries.filter(n=>/^[a-f0-9]{64}\.used$/.test(n)).length>=(c.grant.limits?.maxDraftChecks??12))throw Error('Draft check limit reached for this run');
 writeFileSync(path.join(budgetDirectory,proposalHash+'.used'),'',{flag:'wx',mode:0o600});
}

export async function checkGrantedProposal(args){
 const prepared=await prepareDraftCheck(args),{c,proposalHash,directory}=prepared;
 const reportFile=path.join(directory,proposalHash+'.json');
 try{const report=await readJson(reportFile);await c.authorize();return publicDraftReport(report,true);}catch(error){if(error.code!=='ENOENT')throw error;}
 const lock=path.join(directory,'lock');try{await fs.mkdir(lock);}catch(error){if(error.code==='EEXIST')throw Error('A draft check is already in progress');throw error;}
 try{
  try{const report=await readJson(reportFile);await c.authorize();return publicDraftReport(report,true);}catch(error){if(error.code!=='ENOENT')throw error;}
  const ledger=await Ledger.open(args.stateDir);
  try{await c.authorize();ledger.transaction(()=>reserveDraftCheck(prepared));}finally{ledger.close();}
  const report=await executeDraftCheck(prepared,{stateDir:args.stateDir,signal:args.signal});
  await c.authorize();
  await jsonArtifact(reportFile,report,args.stateDir);return publicDraftReport(report,false);
 }finally{await fs.rmdir(lock);}
}

export async function executeDraftCheck({c,proposal,proposalHash,workspace,directory},{stateDir,signal,guard}){
  const totalStart=Date.now();
  const authorize=async()=>{await guard?.();await c.authorize();};
  const stage=path.join(directory,proposalHash);await authorize();
  const react=workspace.adapter==='react-vite-v1';
  await (react?createReactReview:createReview)({project:workspace.project,request:c.request,proposal,out:stage});
  let checked={status:'not-needed',results:[]},previewRoot=path.join(stage,'public');
  let buildMs=0,layoutMs=0;
  if(react){
   const project=path.join(stage,'project'),inventory=await inspectReactProject(project,{editablePaths:[],createPaths:[]});
   const fingerprint=sha256(JSON.stringify(inventory.files.map(f=>[f.path,f.sha256])));
   await authorize();
   const buildStart=Date.now();
   checked=await checkReactProject({project,dependencyProject:workspace.project,stateDir,expectedFingerprint:fingerprint,approved:true,signal});
   buildMs=Date.now()-buildStart;
   previewRoot=checked.status==='passed'?checked.built?.path:null;
  }
  let layout={status:'unavailable',reason:checked.preview?.reason,...(checked.preview?.remediation?{remediation:checked.preview.remediation}:{})};
  if(previewRoot){
   await authorize();
   const layoutStart=Date.now();
   layout=await captureDraft({root:previewRoot,stateDir,runId:c.grant.runId,mustPreserve:c.request.mustPreserve??[],brief:c.request.brief,allowLocalData:c.request.projectMetadata?.framework?.startsWith('nextjs-'),signal});
   layoutMs=Date.now()-layoutStart;
   if(layout.reportPath)layout.screenshots=(await readJson(layout.reportPath)).screenshots??[];
  }
  const checks=(checked.results??[]).slice(0,10).map(r=>({name:['typecheck','build'].includes(r.name)?r.name:'check',status:['passed','failed','not-run'].includes(r.status)?r.status:'unknown',exitCode:Number.isInteger(r.exitCode)?r.exitCode:null,reason:['cancelled','timeout','output-limit','skipped-after-typecheck-failure'].includes(r.reason)?r.reason:null,durationMs:Number.isFinite(r.durationMs)?r.durationMs:null,diagnosticCodes:[...new Set([...String(r.output??'').matchAll(/\berror TS(\d{3,6})\b/g)].map(m=>'TS'+m[1]))].slice(0,20)}));
  const allowedPaths=new Set([...c.request.files.map(f=>f.path),...proposal.changes.map(f=>f.path)]);
  const buildFindings=[];
  for(const [index,r] of (checked.results??[]).slice(0,10).entries()){
   checks[index].diagnostics=sourceDiagnostics(r.output,allowedPaths);
   checks[index].locations=[...String(r.output??'').matchAll(/^([^\r\n(]+)\((\d{1,6}),(\d{1,6})\): error TS(\d{3,6})/gm)].map(m=>({path:m[1].replaceAll('\\','/'),line:Number(m[2]),column:Number(m[3]),code:'TS'+m[4]})).filter(d=>allowedPaths.has(d.path)).slice(0,20);
   if(checks[index].status==='failed'){
    if(checks[index].locations.length){
     for(const loc of checks[index].locations.slice(0,8)){
      buildFindings.push({
       id:'BUILD-TS',
       code:checks[index].name==='typecheck'?'TYPECHECK_FAILED':'BUILD_CHECK_FAILED',
       severity:'high',
       category:'build',
       path:loc.path,
       line:loc.line,
       message:`${checks[index].name} error ${loc.code} at ${loc.path}:${loc.line}:${loc.column}.`,
       action:`Fix TypeScript error ${loc.code} in ${loc.path}:${loc.line} before re-running draft checks.`,
      });
     }
    }else{
     const firstDiag=checks[index].diagnostics?.[0];
     buildFindings.push({
      id:'BUILD-FAIL',
      code:checks[index].name==='typecheck'?'TYPECHECK_FAILED':'BUILD_CHECK_FAILED',
      severity:'high',
      category:'build',
      path:firstDiag?.path??null,
      line:firstDiag?.line??null,
      message:firstDiag?.message?`${checks[index].name} failed: ${firstDiag.message}`:`${checks[index].name} failed (exit ${checks[index].exitCode??'unknown'}).`,
      action:`Resolve the ${checks[index].name} failure before requesting browser preview.`,
     });
    }
   }
  }
  const auditStart=Date.now();
  const securityAndCraftAudit=await auditUiQualityAndSecurity({
   files:buildAuditedFiles(c.request.files,proposal),
   stack:react?'react-vite':'static-public-v1',
   framework:c.request.projectMetadata?.framework??(react?'react-vite':'static-html'),
   detectedModules:c.request.projectMetadata?.detectedModules??null,
   layoutReport:layout,
   buildFindings,
   mustPreserve:c.request.mustPreserve??[],
  });
  const auditMs=Date.now()-auditStart;
  await authorize();
  return {
   runId:c.grant.runId,requestId:c.request.requestId,inputHash:c.grant.inputHash,proposalHash,status:checked.status,checks,
   timingMs:{buildMs,layoutMs,auditMs,totalMs:Date.now()-totalStart,browserSkipped:!previewRoot},
   layout:{status:layout.status,...(layout.reason?{reason:layout.reason}:{}),...(layout.remediation?{remediation:layout.remediation}:{}),states:layout.states??[],...(layout.responsiveWidths?.length?{responsiveWidths:layout.responsiveWidths}:{}),accessibility:layout.accessibility??null,renderedContrast:layout.renderedContrast??null,interaction:layout.interaction??null,preservation:layout.preservation??null,motion:layout.motion??null,designChecks:layout.designChecks??[],darkModeTested:Boolean(layout.darkModeTested),reducedMotionTested:Boolean(layout.reducedMotionTested)},
   screenshots:layout.screenshots??[],
   securityAndCraftAudit:{status:securityAndCraftAudit.status,score:securityAndCraftAudit.score,scoreBasis:securityAndCraftAudit.scoreBasis,designReview:securityAndCraftAudit.designReview,security:securityAndCraftAudit.security,craft:securityAndCraftAudit.craft},
   ...(securityAndCraftAudit.repairHints.length?{repairHints:securityAndCraftAudit.repairHints}:{}),...(securityAndCraftAudit.libraryRecipes?.length?{libraryRecipes:securityAndCraftAudit.libraryRecipes}:{}),
   limitations:['Check preservation.status for behavior requiring manual review. Motion measures startup samples; verify interaction-triggered animation separately. Review screenshots against the design brief.','Diagnostics include bounded messages for granted source files; raw logs and external paths are withheld.'],
  };
}
