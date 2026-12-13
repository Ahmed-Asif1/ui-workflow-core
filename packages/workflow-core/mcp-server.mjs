#!/usr/bin/env node
/** stdio service adapter: the external client owns its model. Never use stdout for logs. */
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Transform } from 'node:stream';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { readBounded } from './run-files.mjs';
import { hasPossibleSecret } from './sensitive-content.mjs';
import { safeDiagnosticMessage } from './safe-diagnostics.mjs';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  ListToolsRequestSchema,
  RootsListChangedNotificationSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { mcpToolInputSchema, projectClientToolInputSchema } from './mcp-tool-contract.mjs';
import { workflowToolAnnotations, workflowToolForMcp } from './workflow-tool-contract.mjs';
import { BRAND } from './brand.mjs';

const workspaceToolNames = [
  'list_project_files',
  'search_project',
  'read_file_range',
  'save_task_plan',
  'request_capability',
];
let grantModulesPromise = null;
function formatMissingDepError(error) {
  if (error?.code === 'ERR_MODULE_NOT_FOUND') {
    return Error(
      `Missing optional workflow runtime dependency (${error.message.split('\n')[0]}). Run ui-workflow-mcp inside a UI Design Tools hub checkout or install hub peer dependencies for full run-ledger tools.`,
    );
  }
  return error instanceof Error ? error : Error(String(error));
}
async function loadGrantModules() {
  if (!grantModulesPromise) {
    grantModulesPromise = Promise.all([
      import('./workflow-grants.mjs'),
      import('./mcp-feedback.mjs'),
      import('./evidence-feedback.mjs'),
      import('./review-feedback.mjs'),
      import('./workspace-tools.mjs'),
    ])
      .then(([grants, feedback, evidence, review, workspace]) => ({
        ...grants,
        ...feedback,
        ...evidence,
        ...review,
        ...workspace,
      }))
      .catch((error) => {
        grantModulesPromise = null;
        throw formatMissingDepError(error);
      });
  }
  return grantModulesPromise;
}
const STUDIO_MCP_ICON_SVG = `data:image/svg+xml;base64,${Buffer.from(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#111318"/><rect x="4" y="4" width="56" height="56" rx="11" fill="none" stroke="#c80909" stroke-width="2.5"/><path d="M18 22h28M18 32h19M18 42h24" stroke="#f8fafc" stroke-width="4.5" stroke-linecap="round"/><circle cx="44" cy="32" r="5" fill="#c80909"/></svg>',
  'utf8',
).toString('base64')}`;

const PKG_VERSION = (() => {
  try {
    const pkgPath = fileURLToPath(new URL('./package.json', import.meta.url));
    return JSON.parse(readFileSync(pkgPath, 'utf8')).version || '0.0.0';
  } catch {
    return '0.0.0';
  }
})();

function isUnsafeWorkspaceDir(dir) {
  if (!dir || typeof dir !== 'string') return true;
  const resolved = path.resolve(dir);
  const parsed = path.parse(resolved);
  if (resolved === parsed.root) return true;
  const home = os.homedir();
  if (home && resolved.toLowerCase() === path.resolve(home).toLowerCase()) return true;
  if (process.platform === 'win32') {
    const norm = resolved.replace(/\//g, '\\').toLowerCase();
    if (
      norm === 'c:\\windows' ||
      norm.startsWith('c:\\windows\\system32') ||
      norm.startsWith('c:\\windows\\syswow64')
    ) {
      return true;
    }
  }
  return false;
}

export function resolveRootUriToPath(uri) {
  if (typeof uri !== 'string' || !uri.startsWith('file://')) return null;
  try {
    const localPath = path.resolve(fileURLToPath(uri));
    if (!existsSync(localPath)) return null;
    if (!statSync(localPath).isDirectory()) return null;
    return localPath;
  } catch {
    return null;
  }
}

function attachClientRootTracker(mcpServer) {
  let cachedRoot = null;
  let fetched = false;
  let inflight = null;

  async function refreshRoot({ logHint = false } = {}) {
    if (inflight) return inflight;
    inflight = (async () => {
      try {
        const caps = mcpServer.server.getClientCapabilities?.();
        if (!caps?.roots) {
          fetched = true;
          cachedRoot = null;
          return null;
        }
        const result = await mcpServer.server.listRoots();
        const roots = Array.isArray(result?.roots) ? result.roots : [];
        const validPaths = roots.map((r) => resolveRootUriToPath(r?.uri)).filter(Boolean);
        const preferred = validPaths.find((p) => !isUnsafeWorkspaceDir(p)) ?? validPaths[0] ?? null;
        cachedRoot = preferred;
        fetched = true;
        if (logHint && preferred) {
          console.error(
            `UI Design Studio MCP: auto-detected workspace root from client -> ${preferred}`,
          );
        }
        return preferred;
      } catch {
        fetched = true;
        cachedRoot = null;
        return null;
      } finally {
        inflight = null;
      }
    })();
    return inflight;
  }

  mcpServer.server.setNotificationHandler(RootsListChangedNotificationSchema, async () => {
    fetched = false;
    cachedRoot = null;
    await refreshRoot({ logHint: false });
  });

  const prevOnInitialized = mcpServer.server.oninitialized;
  mcpServer.server.oninitialized = () => {
    if (typeof prevOnInitialized === 'function') prevOnInitialized();
    void refreshRoot({ logHint: true }).then((detected) => {
      if (!detected && isUnsafeWorkspaceDir(process.cwd())) {
        console.error(
          `UI Design Studio MCP: cwd is "${process.cwd()}" and no client workspace root was reported; pass an explicit "project" path to tools.`,
        );
      }
    });
  };

  return async function getClientRoot() {
    if (fetched) return cachedRoot;
    return refreshRoot({ logHint: false });
  };
}

const studioServerIdentity = (name) => ({
  name,
  title: BRAND.productTitle,
  description: BRAND.tagline,
  version: PKG_VERSION,
  icons: [{ src: STUDIO_MCP_ICON_SVG, mimeType: 'image/svg+xml', sizes: ['any'] }],
});

export const COMPACT_MCP_TOOLS = Object.freeze([
  'verify_ui_change',
  'audit',
  'diff',
  'fix_plan',
  'baseline',
  'project_rules',
]);

function registerCompactTools(server, stateDir, getClientRoot) {
  const wrap = (operation) => async (input, extra) => {
    try {
      const clientRoot = await getClientRoot();
      const result = await operation({ ...input, stateDir, clientRoot, signal: extra.signal });
      return {
        structuredContent: result,
        content: [{ type: 'text', text: JSON.stringify(result) }],
      };
    } catch (error) {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: hasPossibleSecret(String(error.message ?? ''))
              ? 'Tool failed; diagnostic omitted because it may contain a credential.'
              : String(error.message).slice(0, 3000),
          },
        ],
      };
    }
  };

  server.registerTool(
    'verify_ui_change',
    {
      description:
        'When to call: after any UI, CSS, or component edit for single-call self-healing verification (diff-aware static checks + auto-detected live browser capture). Returns: compact verdict, mustFix/shouldReview/polish counts, capped topIssues with file:line/fixHint, and exact nextAction.',
      inputSchema: {
        project: z.string().max(400).optional().describe('Project folder path (defaults to cwd).'),
        changedOnly: z
          .boolean()
          .optional()
          .describe('Check Git-changed files only (default true).'),
        baseRef: z.string().max(120).optional().describe('Optional Git base ref (e.g. main).'),
        url: z.string().max(500).optional().describe('Optional local dev server URL.'),
        render: z.enum(['auto', 'always', 'never']).optional(),
        includeDirs: z.array(z.string().max(200)).max(16).optional(),
        maxIssues: z.number().int().min(1).max(15).optional(),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    wrap(async (args) => {
      const { verifyUiChange } = await import('./ui-quality-security.mjs');
      const renderMode = args.render === 'never' ? false : args.render === 'always' ? true : 'auto';
      return verifyUiChange({
        projectDir: path.resolve(args.project || args.clientRoot || process.cwd()),
        changedOnly: args.changedOnly !== false,
        baseRef: args.baseRef ?? null,
        url: args.url ?? null,
        render: renderMode,
        includeDirs: args.includeDirs ?? [],
        maxIssues: args.maxIssues ?? 8,
        stateDir: args.stateDir,
      });
    }),
  );

  server.registerTool(
    'audit',
    {
      description:
        'When to call: for a full-project UI accessibility, contrast, layout, and frontend security scan. Returns: compact score, counts, and prioritized repairHints.',
      inputSchema: {
        project: z
          .string()
          .max(400)
          .optional()
          .describe(
            'Absolute or relative path to the project folder (defaults to MCP workspace root or cwd).',
          ),
        includeDirs: z.array(z.string().max(200)).max(16).optional(),
        compact: z.boolean().optional(),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    wrap(async (args) => {
      const { auditUiQualityAndSecurity, formatCompactAuditReport } =
        await import('./ui-quality-security.mjs');
      const report = await auditUiQualityAndSecurity({
        projectDir: path.resolve(args.project || args.clientRoot || process.cwd()),
        includeDirs: args.includeDirs ?? [],
      });
      return args.compact === false ? report : formatCompactAuditReport(report);
    }),
  );

  server.registerTool(
    'diff',
    {
      description:
        'When to call: before opening a PR to compare before/after screenshots and newly introduced issues against a Git branch, baseline, or preview URL. Returns: compact delta summary, PR proof Markdown, and AI fix prompt.',
      inputSchema: {
        project: z.string().max(400).optional(),
        baseRef: z.string().max(120).optional(),
        baselineName: z.string().max(48).optional(),
        url: z.string().max(500).optional(),
        baseUrl: z.string().max(500).optional(),
        routes: z.array(z.string().max(120)).max(8).optional(),
        render: z.boolean().optional(),
        newOnly: z.boolean().optional(),
        maskSelectors: z.array(z.string().max(140)).max(16).optional(),
        deterministic: z.boolean().optional(),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    wrap(async (args) => {
      const { runVisualDiff } = await import('./visual-baseline.mjs');
      const hasUrlPair = Boolean(args.url && args.baseUrl);
      const result = await runVisualDiff({
        projectDir: hasUrlPair
          ? null
          : path.resolve(args.project || args.clientRoot || process.cwd()),
        baseRef: args.baseRef ?? null,
        baselineName: args.baselineName ?? null,
        url: args.url ?? null,
        baseUrl: args.baseUrl ?? null,
        routes: args.routes ?? null,
        render: Boolean(args.render || args.url),
        newOnly: args.newOnly !== false,
        maskSelectors: args.maskSelectors ?? [],
        deterministic: Boolean(args.deterministic),
        stateDir: args.stateDir,
      });
      return {
        mode: result.mode,
        newOnly: result.newOnly,
        passed: result.passed,
        comparisonLabel: result.comparisonLabel,
        routes: result.routes,
        delta: result.delta,
        visualDiff: result.visualDiff,
        aiFixPrompt: result.aiFixPrompt,
        prProofMarkdown: result.prProofMarkdown,
      };
    }),
  );

  server.registerTool(
    'fix_plan',
    {
      description:
        'When to call: to build a concise prioritized fix checklist and AI fix prompt for current or newly introduced UI issues. Returns: prioritized hints and ready-to-paste fixPrompt.',
      inputSchema: {
        project: z
          .string()
          .max(400)
          .optional()
          .describe(
            'Absolute or relative path to the project folder (defaults to MCP workspace root or cwd).',
          ),
        baseRef: z.string().max(120).optional(),
        baselineName: z.string().max(48).optional(),
        includeDirs: z.array(z.string().max(200)).max(16).optional(),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    wrap(async (args) => {
      const projectDir = path.resolve(args.project || args.clientRoot || process.cwd());
      if (args.baseRef || args.baselineName) {
        const { runVisualDiff } = await import('./visual-baseline.mjs');
        const diff = await runVisualDiff({
          projectDir,
          baseRef: args.baseRef ?? null,
          baselineName: args.baselineName ?? null,
          includeDirs: args.includeDirs ?? [],
          render: false,
          newOnly: true,
          stateDir: args.stateDir,
        });
        return {
          mode: 'diff',
          passed: diff.passed,
          newIssuesCount: diff.delta.introducedCount,
          newIssues: diff.delta.introduced,
          fixPrompt: diff.aiFixPrompt,
        };
      }
      const { auditUiQualityAndSecurity, formatCompactAuditReport } =
        await import('./ui-quality-security.mjs');
      const report = await auditUiQualityAndSecurity({
        projectDir,
        includeDirs: args.includeDirs ?? [],
      });
      const compact = formatCompactAuditReport(report);
      const lines = [
        `Fix the UI quality and security issues in ${path.basename(projectDir)} (score ${report.score}/100):`,
        ...(compact.repairHints ?? []).slice(0, 12).map((h) => {
          const loc = h.path ? `${h.path}${h.line ? `:${h.line}` : ''}` : 'project';
          return `- [${h.severity}] ${h.code} (${loc}): ${h.hint}`;
        }),
      ];
      return {
        mode: 'audit',
        score: report.score,
        status: report.status,
        repairHints: compact.repairHints ?? [],
        fixPrompt: lines.join('\n'),
      };
    }),
  );

  server.registerTool(
    'baseline',
    {
      description:
        'When to call: before a UI refactor to save a local visual baseline, or with action:"list" to view saved baselines. Returns: saved baseline metadata.',
      inputSchema: {
        project: z
          .string()
          .max(400)
          .optional()
          .describe(
            'Absolute or relative path to the project folder (defaults to MCP workspace root or cwd).',
          ),
        action: z.enum(['save', 'list']).optional(),
        name: z.string().max(48).optional(),
        url: z.string().max(500).optional(),
        routes: z.array(z.string().max(120)).max(8).optional(),
        render: z.boolean().optional(),
        maskSelectors: z.array(z.string().max(140)).max(16).optional(),
        deterministic: z.boolean().optional(),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    wrap(async (args) => {
      const { listVisualBaselines, saveVisualBaseline } = await import('./visual-baseline.mjs');
      const projectDir = path.resolve(args.project || args.clientRoot || process.cwd());
      if (args.action === 'list') {
        return { project: projectDir, baselines: await listVisualBaselines({ projectDir }) };
      }
      return saveVisualBaseline({
        projectDir,
        name: args.name ?? null,
        url: args.url ?? null,
        routes: args.routes ?? null,
        render: args.render !== false,
        maskSelectors: args.maskSelectors ?? [],
        deterministic: Boolean(args.deterministic),
        stateDir: args.stateDir,
      });
    }),
  );

  server.registerTool(
    'project_rules',
    {
      description:
        'When to call: to read or update .ui-workflow.json rules (routes, ignoreRules, maskSelectors, designGuide, mustPreserve). Returns: validated project rules JSON.',
      inputSchema: {
        project: z
          .string()
          .max(400)
          .optional()
          .describe(
            'Absolute or relative path to the project folder (defaults to MCP workspace root or cwd).',
          ),
        action: z.enum(['read', 'write']).optional(),
        rules: z.record(z.string(), z.unknown()).optional(),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    wrap(async (args) => {
      const { readProjectRules, writeProjectRules } = await import('./project-rules.mjs');
      const projectDir = path.resolve(args.project || args.clientRoot || process.cwd());
      if (args.action === 'write') {
        if (!args.rules) throw new Error('Pass a rules object when action is "write".');
        return writeProjectRules(projectDir, args.rules, { approved: true });
      }
      return readProjectRules(projectDir);
    }),
  );
}

export function createWorkflowMcp(stateDir, { videoEnabled = false, profile = 'full' } = {}) {
  const normalizedProfile =
    String(profile || 'full').toLowerCase() === 'compact' ? 'compact' : 'full';
  if (normalizedProfile === 'compact') {
    const compactServer = new McpServer(studioServerIdentity(BRAND.mcpServerName), {
      instructions: `${BRAND.productTitle} compact MCP profile (6 daily tools): workspace root is auto-detected from MCP client roots (or cwd; pass "project" to override). After any UI edit call verify_ui_change first for a single-call diff-aware check; use audit for full scans, diff for PR visual comparisons, fix_plan for fix prompts, baseline for snapshots, and project_rules for .ui-workflow.json.`,
    });
    const getClientRoot = attachClientRootTracker(compactServer);
    registerCompactTools(compactServer, stateDir, getClientRoot);
    return compactServer;
  }
  const standaloneInstructions = `${BRAND.productTitle} MCP server. Workspace root is auto-detected from MCP client roots (or cwd; pass "project" to override). After any UI/CSS/component edit, call verify_ui_change for a fast single-call token-compact verification (fixes mustFix items until verdict.status === "passed"). For Studio runs start with get_run_context({runId, compact:true}); use visual_diff, save_baseline, check_color_contrast, list_skills, and get_skill_guidance directly anytime.`;
  const server = new McpServer(studioServerIdentity(BRAND.mcpServerName), {
    instructions: standaloneInstructions,
  });
  const getClientRoot = attachClientRootTracker(server);
  const rootAwareTools = new Set([
    'verify_ui_change',
    'list_skills',
    'get_skill_guidance',
    'visual_diff',
    'save_baseline',
  ]);
  const register = (name, description, operation) =>
    server.registerTool(
      name,
      {
        description,
        inputSchema: mcpToolInputSchema(name),
        ...(workflowToolAnnotations(name) ? { annotations: workflowToolAnnotations(name) } : {}),
      },
      async (input, extra) => {
        try {
          const clientRoot = rootAwareTools.has(name) ? await getClientRoot() : null;
          const result = await operation({
            ...input,
            stateDir,
            ...(rootAwareTools.has(name) && clientRoot ? { clientRoot } : {}),
            signal: extra.signal,
          });
          return {
            structuredContent: result,
            content: [{ type: 'text', text: JSON.stringify(result) }],
          };
        } catch (error) {
          return {
            isError: true,
            content: [
              {
                type: 'text',
                text: hasPossibleSecret(String(error.message ?? ''))
                  ? 'Tool failed; diagnostic omitted because it may contain a credential.'
                  : String(error.message).slice(0, 3000),
              },
            ],
          };
        }
      },
    );
  for (const name of workspaceToolNames)
    register(name, workflowToolForMcp(name).description, async (args) =>
      (await loadGrantModules()).executeWorkspaceTool(name, args),
    );
  register('get_project_map', workflowToolForMcp('get_project_map').description, async (args) =>
    (await loadGrantModules()).getGrantedMap(args),
  );
  register('get_run_context', workflowToolForMcp('get_run_context').description, async (args) =>
    (await loadGrantModules()).getGrantedContext(args),
  );
  register('read_granted_file', workflowToolForMcp('read_granted_file').description, async (args) =>
    (await loadGrantModules()).readGrantedFile(args),
  );
  server.registerTool(
    'read_granted_image',
    {
      description: workflowToolForMcp('read_granted_image').description,
      inputSchema: mcpToolInputSchema('read_granted_image'),
      ...(workflowToolAnnotations('read_granted_image')
        ? { annotations: workflowToolAnnotations('read_granted_image') }
        : {}),
    },
    async (input, extra) => {
      try {
        const { readGrantedImage } = await loadGrantModules();
        return {
          content: [
            {
              type: 'image',
              ...(await readGrantedImage({ ...input, stateDir, signal: extra.signal })),
            },
          ],
        };
      } catch (error) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: hasPossibleSecret(String(error.message ?? ''))
                ? 'Tool failed; diagnostic omitted because it may contain a credential.'
                : String(error.message).slice(0, 3000),
            },
          ],
        };
      }
    },
  );
  register('submit_revision', workflowToolForMcp('submit_revision').description, async (input) => {
    const { submitGrantedRevision, grantedRunResult } = await loadGrantModules();
    return grantedRunResult(await submitGrantedRevision(input));
  });
  register('get_run_status', workflowToolForMcp('get_run_status').description, async (args) =>
    (await loadGrantModules()).grantedStatus(args),
  );
  register('validate_proposal', workflowToolForMcp('validate_proposal').description, async (args) =>
    (await loadGrantModules()).validateGrantedProposal(args),
  );
  register('get_workflow', workflowToolForMcp('get_workflow').description, async (args) =>
    (await loadGrantModules()).getGrantedWorkflow({
      ...args,
      videoEnabled,
      capabilityDiscovery: true,
    }),
  );
  register('get_check_results', workflowToolForMcp('get_check_results').description, async (args) =>
    (await loadGrantModules()).getGrantedCheckResults(args),
  );
  register('check_proposal', workflowToolForMcp('check_proposal').description, async (input) => {
    const { checkGrantedProposal } = await loadGrantModules();
    try {
      return await checkGrantedProposal(input);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error ?? '');
      return {
        status: 'unavailable',
        reason:
          detail && !/[\\/]/.test(detail)
            ? safeDiagnosticMessage(detail).slice(0, 300)
            : 'Draft check unavailable, invalid, or not approved for this run.',
      };
    }
  });
  register(
    'get_review_feedback',
    workflowToolForMcp('get_review_feedback').description,
    async (args) => (await loadGrantModules()).getReviewFeedback(args),
  );
  server.registerTool(
    'read_check_screenshot',
    {
      description: workflowToolForMcp('read_check_screenshot').description,
      inputSchema: mcpToolInputSchema('read_check_screenshot'),
      ...(workflowToolAnnotations('read_check_screenshot')
        ? { annotations: workflowToolAnnotations('read_check_screenshot') }
        : {}),
    },
    async (input, extra) => {
      try {
        const { readCheckScreenshot } = await loadGrantModules();
        return {
          content: [
            {
              type: 'image',
              ...(await readCheckScreenshot({ ...input, stateDir, signal: extra.signal })),
            },
          ],
        };
      } catch (error) {
        if (
          error instanceof Error &&
          error.message.includes('Missing optional workflow runtime dependency')
        ) {
          return { isError: true, content: [{ type: 'text', text: error.message }] };
        }
        return {
          isError: true,
          content: [
            { type: 'text', text: 'Screenshot unavailable for this revision and identity.' },
          ],
        };
      }
    },
  );
  register('audit_ui_quality', workflowToolForMcp('audit_ui_quality').description, async (args) =>
    (await loadGrantModules()).auditGrantedQuality(args),
  );
  register('verify_ui_change', workflowToolForMcp('verify_ui_change').description, async (args) =>
    (await loadGrantModules()).verifyGrantedUiChange(args),
  );
  register(
    'check_color_contrast',
    workflowToolForMcp('check_color_contrast').description,
    async (args) => (await loadGrantModules()).checkGrantedContrast(args),
  );
  register('list_skills', workflowToolForMcp('list_skills').description, async (args) =>
    (await loadGrantModules()).listGrantedSkills(args),
  );
  register(
    'get_skill_guidance',
    workflowToolForMcp('get_skill_guidance').description,
    async (args) => (await loadGrantModules()).getGrantedSkillGuidance(args),
  );
  register('visual_diff', workflowToolForMcp('visual_diff').description, async (args) =>
    (await loadGrantModules()).runGrantedVisualDiff(args),
  );
  register('save_baseline', workflowToolForMcp('save_baseline').description, async (args) =>
    (await loadGrantModules()).saveGrantedVisualBaseline(args),
  );
  return server;
}
/** Transport-only adapter. All execution and authorization stay with the existing owner. */
export async function createAttachedWorkflowMcp(stateDir, credentials) {
  let callStudioOwner;
  try {
    ({ callStudioOwner } = await import('./studio-client-rpc.mjs'));
  } catch (error) {
    throw formatMissingDepError(error);
  }
  const {
    tools,
    projectScoped,
    reviewedFollowUp,
    serverName = 'ui-design-workflow',
  } = await callStudioOwner({
    stateDir,
    credentials,
    operation: 'list_tools',
  });
  const instructions = [
    `Studio MCP server (${serverName}). Use the 24-hex runId from Studio in get_run_context({runId, compact:true}); use paths for selected source and get_workflow for guidance and workflow capabilities.`,
    'Use check_color_contrast for palette changes. Validate with validate_proposal, or check_proposal when approved rendered checks are needed; it also validates. Submit the same proposal.',
    ...(reviewedFollowUp
      ? [
          'When the user asks for another reviewed revision, follow nextAction from submit_revision or get_run_status. Run get_run_context on the returned nextRunId and read the prior proposal with get_review_feedback. Include the changes you want to keep when you submit.',
        ]
      : []),
    ...(projectScoped
      ? [
          'For live editing, follow the submit result’s nextAction. get_run_status with openNextBatch:true returns the next run ID after publication checks pass.',
        ]
      : []),
  ].join(' ');
  const server = new McpServer(studioServerIdentity(serverName), { instructions });
  for (const tool of tools) {
    server.registerTool(
      tool.name,
      {
        description: tool.description,
        inputSchema: z
          .object(
            projectScoped
              ? projectClientToolInputSchema(tool.name, { reviewedFollowUp })
              : mcpToolInputSchema(tool.name),
          )
          .strict(),
        ...(workflowToolAnnotations(tool.name)
          ? { annotations: workflowToolAnnotations(tool.name) }
          : {}),
      },
      async (input, extra) => {
        // Explicit recovery uses standard MCP metadata without widening canonical tool schemas.
        const requestId = extra._meta?.['ui-design-workflow/requestId'] ?? randomUUID();
        const _meta = { 'ui-design-workflow/requestId': requestId };
        try {
          const result = await callStudioOwner({
            stateDir,
            credentials,
            operation: tool.name,
            input,
            requestId,
            signal: extra.signal,
          });
          if (result.image) return { _meta, content: [{ type: 'image', ...result.image }] };
          return {
            _meta,
            structuredContent: result,
            content: [{ type: 'text', text: JSON.stringify(result) }],
          };
        } catch (e) {
          return {
            _meta,
            isError: true,
            content: [
              {
                type: 'text',
                text: hasPossibleSecret(String(e.message ?? ''))
                  ? 'Tool failed; diagnostic omitted because it may contain a credential.'
                  : String(e.message).slice(0, 3000),
              },
            ],
          };
        }
      },
    );
  }
  server.server.setRequestHandler(ListToolsRequestSchema, async () => {
    const current = await callStudioOwner({ stateDir, credentials, operation: 'list_tools' });
    return {
      tools: current.tools.map((tool) => ({
        ...tool,
        ...(workflowToolAnnotations(tool.name)
          ? { annotations: workflowToolAnnotations(tool.name) }
          : {}),
      })),
    };
  });
  return server;
}
function isCliEntrypoint() {
  if (!process.argv[1]) return false;
  const selfFile = fileURLToPath(import.meta.url);
  try {
    return realpathSync(path.resolve(process.argv[1])) === realpathSync(selfFile);
  } catch {
    return path.resolve(process.argv[1]) === selfFile;
  }
}
const CLI_HELP = [
  'Usage:',
  '  ui-workflow-mcp --standalone <stateDir> [--profile full|compact]',
  '  ui-workflow-mcp --attach <stateDir>       Attach stdio MCP proxy to a running Studio owner (requires STUDIO_CLIENT_FILE)',
  '  ui-workflow-mcp --auto <stateDir> [--profile full|compact]',
  '  ui-workflow-mcp <stateDir>                Shorthand for --standalone <stateDir>',
  '',
  'Options:',
  '  --profile full|compact   full (default): all 24 tools; compact: 6 daily tools (verify_ui_change, audit, diff, fix_plan, baseline, project_rules)',
  '  -h, --help               Show this help message and exit',
  '  -v, --version            Show @ui-workflow/core version and exit',
  '',
  'Environment (optional):',
  '  UI_WORKFLOW_MCP_PROFILE  Default MCP profile ("full" or "compact")',
  '  STUDIO_CLIENT_FILE       Absolute path to private enrollment JSON generated by Studio (--attach mode)',
  '  PPTX_WORKSPACE           Register PowerPoint workspace helper tools',
  '  VIDEO_WORKSPACE          Register video rendering helper tools',
].join('\n');
export async function runCli(args) {
  if (args.includes('--help') || args.includes('-h')) {
    console.log(CLI_HELP);
    return;
  }
  if (args.includes('--version') || args.includes('-v')) {
    const pkgPath = fileURLToPath(new URL('./package.json', import.meta.url));
    const pkg = JSON.parse((await readBounded(pkgPath, 16384)).toString('utf8'));
    console.log(`${pkg.name} ${pkg.version}`);
    return;
  }
  let profile = (process.env.UI_WORKFLOW_MCP_PROFILE || 'full').trim().toLowerCase();
  const positionalArgs = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--profile' && args[i + 1]) {
      profile = String(args[++i]).trim().toLowerCase();
    } else if (a.startsWith('--profile=')) {
      profile = a.slice('--profile='.length).trim().toLowerCase();
    } else {
      positionalArgs.push(a);
    }
  }
  if (!['full', 'compact'].includes(profile)) {
    console.error(`Invalid --profile "${profile}". Use "full" or "compact".\n\n${CLI_HELP}`);
    process.exitCode = 1;
    return;
  }
  const hasFlag = positionalArgs[0]?.startsWith('--') || positionalArgs[0]?.startsWith('-');
  const mode = hasFlag ? positionalArgs[0] : '--standalone';
  if (!['--attach', '--standalone', '--auto'].includes(mode)) {
    console.error(
      `Unknown option "${positionalArgs[0]}". Use --auto <stateDir>, --attach <stateDir>, or --standalone <stateDir>.\n\n${CLI_HELP}`,
    );
    process.exitCode = 1;
    return;
  }
  const rawStateArg = hasFlag ? positionalArgs[1] : positionalArgs[0];
  const inHubCheckout =
    existsSync(path.resolve('work/ui-design-studio')) ||
    existsSync(path.resolve('packages/workflow-core/package.json'));
  const defaultStateDir = inHubCheckout
    ? path.resolve('work/ui-design-studio/.private')
    : path.join(os.homedir(), '.ui-workflow', 'state');
  const stateDir = path.resolve(rawStateArg ?? defaultStateDir);
  let server = null;

  async function tryAttach(file) {
    if (!file || !path.isAbsolute(file))
      throw Error(
        'Attached mode requires an absolute STUDIO_CLIENT_FILE pointing to the private enrollment JSON generated by Studio -> Connect a client.',
      );
    let credentials;
    try {
      credentials = JSON.parse((await readBounded(file, 16384)).toString('utf8'));
    } catch (readError) {
      if (readError?.code === 'ENOENT')
        throw Error(
          `Client credential file not found at ${file} (it may have been revoked or moved). Open Studio -> Settings -> Connect a client, generate a fresh config, and reload your MCP client.`,
        );
      throw Error(
        `Client credential file at ${file} must contain bounded, valid private enrollment JSON.`,
      );
    }
    return createAttachedWorkflowMcp(stateDir, credentials);
  }

  async function createStandaloneServer() {
    const standalone = createWorkflowMcp(stateDir, {
      videoEnabled: Boolean(process.env.VIDEO_WORKSPACE),
      profile,
    });
    if (profile === 'full' && process.env.PPTX_WORKSPACE) {
      const { registerPptxTools } = await import('./pptx-mcp.mjs');
      await registerPptxTools(standalone, process.env.PPTX_WORKSPACE);
    }
    if (profile === 'full' && process.env.VIDEO_WORKSPACE) {
      const { registerVideoTools } = await import('./video-mcp.mjs');
      await registerVideoTools(standalone, process.env.VIDEO_WORKSPACE);
    }
    return standalone;
  }

  let effectiveMode = mode;
  let attachFile = process.env.STUDIO_CLIENT_FILE?.trim() || '';
  if (mode === '--auto') {
    const { readDesktopExtensionMode } = await import('./mcpb-bundle.mjs');
    const saved = await readDesktopExtensionMode(stateDir);
    if (!attachFile && saved.mode === 'standalone') {
      effectiveMode = '--standalone';
    } else if (!attachFile && saved.mode === 'attach') {
      effectiveMode = '--attach';
      attachFile = saved.credentialFile;
    } else {
      attachFile = attachFile || saved.credentialFile;
      if (attachFile && path.isAbsolute(attachFile) && existsSync(attachFile)) {
        try {
          server = await tryAttach(attachFile);
          console.error(
            'UI Design Studio: attached to running Studio (live editing and background draft checks active).',
          );
        } catch {
          console.error(
            'UI Design Studio: Studio is not running or enrollment is inactive; starting in standalone mode (reviewed revisions active).',
          );
          server = await createStandaloneServer();
        }
      } else {
        server = await createStandaloneServer();
      }
    }
  }
  if (!server && effectiveMode === '--attach') {
    try {
      server = await tryAttach(attachFile);
    } catch (attachError) {
      const detail = attachError instanceof Error ? attachError.message : String(attachError);
      const isStudioOffline =
        process.env.STUDIO_REQUIRE_ATTACH !== '1' &&
        attachError?.code !== 'STUDIO_AUTHORITY_INCOMPATIBLE' &&
        !detail.includes('different engine or protocol') &&
        !detail.includes('STUDIO_CLIENT_FILE') &&
        !detail.includes('credential file') &&
        !detail.includes('Missing optional workflow runtime dependency') &&
        /(?:No active Studio owner|ECONNREFUSED|Could not reach Studio)/i.test(detail);
      if (isStudioOffline) {
        console.error(
          'UI Design Studio: Studio is not running; starting in standalone mode (all 24 tools, skills, audits, and diffs active). Start Studio anytime for live editing.',
        );
        server = await createStandaloneServer();
      } else {
        const hint =
          attachError?.code === 'STUDIO_AUTHORITY_INCOMPATIBLE' ||
          detail.includes('different engine or protocol')
            ? `Studio was updated while an older Studio process was still running (${detail}). Recovery: run \`npm run studio -- --restart\` and reload this MCP server.`
            : detail.includes('STUDIO_CLIENT_FILE') ||
                detail.includes('credential file') ||
                detail.includes('Missing optional workflow runtime dependency')
              ? detail
              : `Could not attach to Studio owner for state folder ${stateDir} (${detail}). Recovery: start or restart Studio (\`npm run studio\` or \`npm run studio -- --restart\`), verify this client enrollment is active, and reload your MCP server.`;
        console.error(hint);
        process.exitCode = 1;
      }
    }
  } else if (!server) {
    server = await createStandaloneServer();
  }
  if (server) {
    let length = 0;
    const bounded = new Transform({
      transform(chunk, encoding, callback) {
        for (const byte of chunk) {
          length = byte === 10 ? 0 : length + 1;
          if (length > 4 * 1024 * 1024) {
            callback(new Error('MCP request exceeds 4 MiB'));
            return;
          }
        }
        callback(null, chunk);
      },
    });
    bounded.on('error', (error) => {
      console.error(error.message);
      process.exitCode = 1;
      process.stdin.destroy();
    });
    // Closing the transport aborts in-flight SDK handlers when the local client exits.
    let closed = false;
    const close = () => {
      if (closed) return;
      closed = true;
      void server.close().catch((error) => console.error(error.message));
    };
    bounded.once('end', close);
    bounded.once('close', close);
    await server.connect(new StdioServerTransport(bounded, process.stdout));
    process.stdin.pipe(bounded);
  }
}
if (isCliEntrypoint()) {
  await runCli(process.argv.slice(2));
}
