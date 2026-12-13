/** Model assertions retained separately from canonical engine verdicts. */
import path from 'node:path';
import {readJson,jsonArtifact} from './run-files.mjs';
import {sha256} from './index.mjs';
const location=(stateDir,runId,proposal)=>{if(!/^[a-f0-9]{24}$/.test(runId))throw Error('Invalid notes run');return path.join(stateDir,'model-notes',runId+'-'+sha256(JSON.stringify(proposal))+'.json');};
export async function saveModelNotes({stateDir,runId,proposal,notes}){const file=location(stateDir,runId,proposal),value={requestId:proposal.requestId,proposalHash:sha256(JSON.stringify(proposal)),notes};try{await jsonArtifact(file,value,stateDir);}catch(error){if(error.code!=='EEXIST')throw error;if(JSON.stringify(await readJson(file))!==JSON.stringify(value))throw Error('Model notes already recorded; conflicting retry');}}
export async function readModelNotes({stateDir,runId,proposal}){if(!proposal)return null;try{const value=await readJson(location(stateDir,runId,proposal));if(value.proposalHash!==sha256(JSON.stringify(proposal))||value.requestId!==proposal.requestId)throw Error('Model notes identity mismatch');return value.notes;}catch(error){if(error.code==='ENOENT')return null;throw error;}}
