/** The authenticated local API uses the same typed, grant-scoped operations as MCP. */
import { z } from 'zod';
import { draftJobTools, mcpToolInputSchema } from './mcp-tool-contract.mjs';
import { workflowToolForMcp } from './workflow-tool-contract.mjs';
import { workspaceToolNames, executeWorkspaceTool } from './workspace-tools.mjs';
import {
  getGrantedContext,
  getGrantedMap,
  readGrantedFile,
  readGrantedImage,
  submitGrantedRevision,
  grantedStatus,
  grantedRunResult,
} from './workflow-grants.mjs';
import {
  validateGrantedProposal,
  getGrantedWorkflow,
  getGrantedCheckResults,
  auditGrantedQuality,
  verifyGrantedUiChange,
  checkGrantedContrast,
  readCheckScreenshot,
  listGrantedSkills,
  getGrantedSkillGuidance,
  runGrantedVisualDiff,
  saveGrantedVisualBaseline,
} from './mcp-feedback.mjs';
import { getReviewFeedback } from './review-feedback.mjs';
import { checkGrantedProposal } from './evidence-feedback.mjs';

const operations = {
  get_run_context: getGrantedContext,
  get_project_map: getGrantedMap,
  read_granted_file: readGrantedFile,
  read_granted_image: async (args) => ({ image: await readGrantedImage(args) }),
  submit_revision: async (args) => grantedRunResult(await submitGrantedRevision(args)),
  get_run_status: grantedStatus,
  validate_proposal: validateGrantedProposal,
  get_workflow: getGrantedWorkflow,
  get_check_results: getGrantedCheckResults,
  audit_ui_quality: auditGrantedQuality,
  verify_ui_change: verifyGrantedUiChange,
  check_color_contrast: checkGrantedContrast,
  read_check_screenshot: async (args) => ({ image: await readCheckScreenshot(args) }),
  get_review_feedback: getReviewFeedback,
  check_proposal: checkGrantedProposal,
  list_skills: listGrantedSkills,
  get_skill_guidance: getGrantedSkillGuidance,
  visual_diff: runGrantedVisualDiff,
  save_baseline: saveGrantedVisualBaseline,
};
export function localWorkflowTools() {
  return [...Object.keys(operations), ...workspaceToolNames].map((name) => ({
    name,
    description: workflowToolForMcp(name).description,
    inputSchema: z.toJSONSchema(z.object(mcpToolInputSchema(name)).strict()),
  }));
}

export function attachedWorkflowTools() {
  return [
    ...localWorkflowTools(),
    ...Object.entries(draftJobTools).map(([name, description]) => ({
      name,
      description,
      inputSchema: z.toJSONSchema(z.object(mcpToolInputSchema(name)).strict()),
    })),
  ];
}
function normalizeRunIdInput(input) {
  if (
    !input ||
    typeof input !== 'object' ||
    Array.isArray(input) ||
    !Object.hasOwn(input, 'grantId')
  )
    return input;
  const { grantId, ...rest } = input;
  return rest.runId !== undefined ? rest : { ...rest, runId: grantId };
}
export async function dispatchWorkflowTool(
  name,
  input,
  { stateDir, signal, studioAttached = false, availableTools },
) {
  workflowToolForMcp(name);
  const args = {
    ...z.object(mcpToolInputSchema(name)).strict().parse(normalizeRunIdInput(input)),
    stateDir,
    signal,
  };
  return workspaceToolNames.includes(name)
    ? executeWorkspaceTool(name, args)
    : operations[name]({ ...args, studioAttached, availableTools, capabilityDiscovery: true });
}
