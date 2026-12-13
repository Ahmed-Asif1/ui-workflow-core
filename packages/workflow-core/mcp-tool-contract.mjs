/** MCP adds run-access/envelope fields and retains its existing narrower wire bounds. */
import { z } from 'zod';
import { proposalToolNames, workflowToolForMcp } from './workflow-tool-contract.mjs';
import { WORKFLOW_CAPABILITIES } from './workflow-modules.mjs';

const hash = () => z.string().regex(/^[a-f0-9]{64}$/);
const jobId = z.string().uuid();
const runId = () =>
  z
    .string()
    .regex(
      /^(?:[a-f0-9]{24}|latest)$/,
      'Expected a 24-hex Studio runId (or "latest"), or omit runId to use the latest active run.',
    )
    .optional()
    .describe(
      'The 24-hex Studio runId from the copied task prompt, or omit to use the latest active run.',
    );

export const draftJobTools = Object.freeze({
  start_draft_check:
    'When to call: to run a build and browser preview check in the background while continuing work. Returns: jobId to poll with get_draft_check.',
  get_draft_check:
    'When to call: to check progress or read results of a background draft check (omit jobId to list jobs). Returns: compact job status and check summary.',
  cancel_draft_check:
    'When to call: to stop an obsolete queued or running background draft check. Returns: cancellation status.',
});

export function mcpToolInputSchema(name) {
  const targetRunId = runId();
  if (name === 'start_draft_check')
    return {
      runId: targetRunId,
      key: z.string().regex(/^[a-zA-Z0-9:_-]{1,120}$/),
      proposal: z.record(z.string(), z.unknown()),
    };
  if (name === 'get_draft_check') return { runId: targetRunId, jobId: jobId.optional() };
  if (name === 'cancel_draft_check') return { runId: targetRunId, jobId };
  const tool = workflowToolForMcp(name);
  if (proposalToolNames.includes(tool.name)) {
    // MCP is run-scoped at runtime; Auto pins identity in its advertised schema.
    if (tool.name === 'validate_proposal') {
      return { runId: targetRunId, proposal: z.record(z.string(), z.unknown()) };
    }
    return {
      runId: targetRunId,
      proposal: z
        .record(z.string(), z.unknown())
        .optional()
        .describe(
          'Proposal object, or omit with useLastValidated:true to reuse the last validated proposal for this run.',
        ),
      useLastValidated: z
        .boolean()
        .optional()
        .describe(
          'Reuse the last validated proposal cached for this runId without resending the full JSON payload.',
        ),
    };
  }
  const fields = { ...z.fromJSONSchema(tool.parameters).shape };
  if (name === 'get_project_map') {
    fields.query = z.string().max(100).optional();
    fields.limit = z.number().int().min(1).max(100).optional();
  } else if (name === 'read_granted_file') {
    fields.path = fields.path.max(200);
    fields.sha256 = hash().optional();
  } else if (name === 'read_granted_image') {
    fields.imageId = fields.imageId.max(80);
    fields.region = fields.region
      .unwrap()
      .extend({
        x: z.number().int().min(0),
        y: z.number().int().min(0),
        width: z.number().int().positive(),
        height: z.number().int().positive(),
      })
      .optional();
  } else if (name === 'read_check_screenshot') {
    fields.revisionId = hash().optional();
    fields.proposalHash = hash().optional();
    fields.jobId = jobId.optional();
    fields.sha256 = hash();
  } else if (name === 'get_review_feedback') {
    fields.path = z.string().max(200).optional();
  } else if (name === 'get_check_results') {
    fields.revisionId = hash();
  } else if (name === 'get_workflow') {
    fields.capability = z
      .enum(Object.keys(WORKFLOW_CAPABILITIES))
      .optional()
      .describe(
        'Show the scoped entry point for one workflow. Omit to list workflow capabilities.',
      );
    fields.compact = z
      .boolean()
      .optional()
      .describe(
        'Return a compact token-saving workflow summary with active modules and editPolicy.',
      );
  } else if (name === 'check_color_contrast') {
    const hex = z.string().regex(/^#[a-fA-F0-9]{6}$/);
    fields.foreground = hex.optional();
    fields.background = hex.optional();
    fields.largeText = z.boolean().optional();
    fields.pairs = z
      .array(
        z
          .object({
            foreground: hex,
            background: hex,
            label: z.string().max(80).optional(),
          })
          .strict(),
      )
      .min(1)
      .max(20)
      .optional();
  } else if (name === 'verify_ui_change') {
    fields.project = z
      .string()
      .max(400)
      .optional()
      .describe('Project directory path (defaults to the active Studio run project or cwd).');
    fields.changedOnly = z
      .boolean()
      .optional()
      .describe('Scope static checks to Git-changed files only (default true).');
    fields.baseRef = z
      .string()
      .max(120)
      .optional()
      .describe('Optional Git base ref (for example "main" or "HEAD") for changedOnly scoping.');
    fields.url = z
      .string()
      .max(500)
      .optional()
      .describe('Optional local dev server URL to capture live browser health and layout.');
    fields.render = z
      .enum(['auto', 'always', 'never'])
      .optional()
      .describe(
        '"auto" (default) captures live browser checks if a local dev server is running; "never" runs static-only.',
      );
    fields.includeDirs = z.array(z.string().max(200)).max(16).optional();
    fields.maxIssues = z
      .number()
      .int()
      .min(1)
      .max(15)
      .optional()
      .describe(
        'Maximum number of top issues to return (default 8) to keep responses token-compact.',
      );
  } else if (name === 'audit_ui_quality') {
    fields.proposal = z.record(z.string(), z.unknown()).optional();
    fields.includeDirs = z.array(z.string().max(200)).max(16).optional();
    fields.compact = z
      .boolean()
      .optional()
      .describe(
        'Return compact score, counts, and prioritized file:line repairHints to save tokens.',
      );
    fields.maxIssues = z
      .number()
      .int()
      .min(1)
      .max(25)
      .optional()
      .describe('Optional cap on findings returned per bucket to reduce token usage.');
  } else if (name === 'list_skills') {
    fields.query = z.string().max(100).optional();
    fields.includeDisabled = z.boolean().optional();
  } else if (name === 'get_skill_guidance') {
    fields.id = z.string().regex(/^[a-z0-9][a-z0-9._-]{0,79}$/i);
    fields.kind = z.enum(['skill', 'design-guide']).optional();
    fields.detail = z
      .enum(['efficient', 'detailed'])
      .optional()
      .describe(
        'For design-guide lookups, choose "efficient" (concise short guide, default) or "detailed" (full design guide).',
      );
    fields.reference = z.string().max(160).optional();
    fields.maxBytes = z.number().int().min(1024).max(131072).optional();
  } else if (name === 'visual_diff') {
    fields.project = z.string().max(400).optional();
    fields.baseRef = z.string().max(120).optional();
    fields.baselineName = z.string().max(48).optional();
    fields.url = z.string().max(500).optional();
    fields.baseUrl = z.string().max(500).optional();
    fields.routes = z.array(z.string().max(120)).max(8).optional();
    fields.render = z.boolean().optional();
    fields.newOnly = z.boolean().optional();
    fields.maskSelectors = z.array(z.string().max(140)).max(16).optional();
    fields.deterministic = z.boolean().optional();
  } else if (name === 'save_baseline') {
    fields.project = z.string().max(400).optional();
    fields.action = z.enum(['save', 'list']).optional();
    fields.name = z.string().max(48).optional();
    fields.url = z.string().max(500).optional();
    fields.routes = z.array(z.string().max(120)).max(8).optional();
    fields.render = z.boolean().optional();
    fields.maskSelectors = z.array(z.string().max(140)).max(16).optional();
    fields.deterministic = z.boolean().optional();
  }
  return { runId: targetRunId, ...fields };
}

export function projectClientToolInputSchema(name, { reviewedFollowUp = false } = {}) {
  const fields = mcpToolInputSchema(name);
  if (name === 'get_run_status' && reviewedFollowUp)
    fields.openFollowUp = z
      .object({
        revisionId: hash(),
        instruction: z.string().trim().min(1).max(4000),
      })
      .strict()
      .optional()
      .describe(
        'Open a reviewed continuation for the explicit parent runId and staged revisionId. Supply the user’s follow-up instruction. Use nextRunId to get fresh context.',
      );
  return fields;
}
