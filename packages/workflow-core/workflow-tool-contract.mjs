/** Shared advertised tool contracts. Canonical validation and grant authorization remain runtime authorities. */
const object = { type: 'object', properties: {}, additionalProperties: false };
const proposalSchema = {
  type: 'object',
  properties: {
    version: { type: 'string' },
    requestId: { type: 'string' },
    summary: { type: 'string' },
    assumptions: { type: 'array', items: { type: 'string' } },
    uncertainties: { type: 'array', items: { type: 'string' } },
    checksNotRun: { type: 'array', items: { type: 'string' } },
    changes: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          operation: { type: 'string', enum: ['replace', 'create'] },
          path: { type: 'string' },
          beforeSha256: { anyOf: [{ type: 'string' }, { type: 'null' }] },
          encoding: { type: 'string', enum: ['utf8', 'base64'] },
          content: { type: 'string' },
          edits: {
            type: 'array',
            items: {
              type: 'object',
              properties: { old_str: { type: 'string' }, new_str: { type: 'string' } },
              required: ['old_str', 'new_str'],
              additionalProperties: false,
            },
          },
        },
        required: ['path'],
      },
    },
  },
  required: ['version', 'requestId', 'summary', 'changes'],
};
export const workflowTools = Object.freeze([
  {
    name: 'list_project_files',
    description:
      'When to call: to browse available files in a Studio run without loading file bodies. Returns: compact list of project paths, SHA-256 hashes, and edit permissions.',
    parameters: {
      type: 'object',
      properties: {
        prefix: { type: 'string', maxLength: 200 },
        offset: { type: 'integer', minimum: 0 },
        limit: { type: 'integer', minimum: 1, maximum: 200 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'search_project',
    description:
      'When to call: to locate symbols, CSS classes, or text across the project before reading files. Returns: matching file paths, line numbers, and short line snippets.',
    parameters: {
      type: 'object',
      properties: {
        query: { type: 'string', minLength: 1, maxLength: 200 },
        caseSensitive: { type: 'boolean' },
        prefix: { type: 'string', maxLength: 200 },
        limit: { type: 'integer', minimum: 1, maximum: 100 },
      },
      required: ['query'],
      additionalProperties: false,
    },
  },
  {
    name: 'read_file_range',
    description:
      'When to call: to inspect a targeted line slice of a file instead of reading the whole file. Returns: bounded lines and the original file SHA-256 hash.',
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', maxLength: 200 },
        startLine: { type: 'integer', minimum: 1 },
        endLine: { type: 'integer', minimum: 1 },
      },
      required: ['path', 'startLine', 'endLine'],
      additionalProperties: false,
    },
  },
  {
    name: 'save_task_plan',
    description:
      'When to call: at the start or milestones of a multi-step Studio UI edit to share progress. Returns: saved step checklist status.',
    parameters: {
      type: 'object',
      properties: {
        steps: {
          type: 'array',
          minItems: 1,
          maxItems: 30,
          items: {
            type: 'object',
            properties: {
              text: { type: 'string', minLength: 1, maxLength: 300 },
              status: { type: 'string', enum: ['pending', 'in-progress', 'completed'] },
            },
            required: ['text', 'status'],
            additionalProperties: false,
          },
        },
      },
      required: ['steps'],
      additionalProperties: false,
    },
  },
  {
    name: 'request_capability',
    description:
      'When to call: only when the current Studio run grant blocks a needed file path, build check, or reference image. Returns: recorded user-approval request status.',
    parameters: {
      type: 'object',
      properties: {
        capability: {
          type: 'string',
          enum: ['read-path', 'editable-path', 'create-path', 'trusted-checks', 'reference-image'],
        },
        reason: { type: 'string', minLength: 1, maxLength: 1000 },
        paths: { type: 'array', maxItems: 30, items: { type: 'string', maxLength: 200 } },
      },
      required: ['capability', 'reason'],
      additionalProperties: false,
    },
  },
  {
    name: 'get_project_context',
    description:
      'When to call: first step of a Studio run (use compact:true or paths:[...] to save tokens). Returns: task brief, must-preserve rules, allowed file paths, and hashes.',
    parameters: {
      type: 'object',
      properties: {
        compact: { type: 'boolean' },
        includeContent: { type: 'boolean' },
        paths: { type: 'array', maxItems: 64, items: { type: 'string', maxLength: 200 } },
        openNextBatch: { type: 'boolean' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_workflow',
    description:
      'When to call: to inspect active design guidelines, project memory, and capabilities (pass compact:true). Returns: concise workflow rules and policy.',
    parameters: object,
  },
  {
    name: 'get_project_map',
    description:
      'When to call: to understand component/file import dependencies without running code. Returns: compact import graph of project files.',
    parameters: object,
  },
  {
    name: 'read_file',
    description:
      'When to call: when you need the full text of one granted file (prefer read_file_range for large files). Returns: file content and SHA-256 hash.',
    parameters: {
      type: 'object',
      properties: { path: { type: 'string' } },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'validate_proposal',
    description:
      'When to call: before check_proposal or submit_revision to verify hashes, paths, and syntax without saving. Returns: validation pass/fail and compact repairHints.',
    parameters: proposalSchema,
  },
  {
    name: 'read_granted_image',
    description:
      'When to call: to view an attached design reference image (pass region to crop and save tokens). Returns: image content.',
    parameters: {
      type: 'object',
      properties: {
        imageId: { type: 'string' },
        region: {
          type: 'object',
          properties: {
            x: { type: 'integer' },
            y: { type: 'integer' },
            width: { type: 'integer' },
            height: { type: 'integer' },
          },
          required: ['x', 'y', 'width', 'height'],
          additionalProperties: false,
        },
      },
      required: ['imageId'],
      additionalProperties: false,
    },
  },
  {
    name: 'read_check_screenshot',
    description:
      'When to call: to visually inspect a desktop, mobile, dark-mode, or motion screenshot from a draft check. Returns: PNG image.',
    parameters: {
      type: 'object',
      properties: {
        revisionId: { type: 'string' },
        proposalHash: { type: 'string' },
        name: { type: 'string', enum: ['desktop', 'mobile', 'desktop-dark', 'desktop-motion'] },
        sha256: { type: 'string' },
      },
      required: ['name', 'sha256'],
      additionalProperties: false,
    },
  },
  {
    name: 'get_run_status',
    description:
      'When to call: to check Studio run status, draft results, or open the next live-edit batch (openNextBatch:true). Returns: compact run state and nextAction.',
    parameters: {
      type: 'object',
      properties: { openNextBatch: { type: 'boolean' } },
      additionalProperties: false,
    },
  },
  {
    name: 'get_review_feedback',
    description:
      'When to call: when continuing a reviewed Studio revision to read user comments and prior diffs. Returns: compact review notes and changed paths.',
    parameters: {
      type: 'object',
      properties: { path: { type: 'string' } },
      additionalProperties: false,
    },
  },
  {
    name: 'get_check_results',
    description:
      'When to call: to inspect saved build, layout, contrast, and accessibility results for a revisionId. Returns: structured check status and issue counts.',
    parameters: {
      type: 'object',
      properties: { revisionId: { type: 'string' } },
      required: ['revisionId'],
      additionalProperties: false,
    },
  },
  {
    name: 'check_proposal',
    description:
      'When to call: to build and test a Studio proposal in a private preview (desktop, mobile, dark mode, contrast) before submitting. Returns: build/layout check summary and screenshot hashes.',
    parameters: proposalSchema,
  },
  {
    name: 'verify_ui_change',
    description:
      'When to call: after any UI, CSS, or component edit for fast single-call self-healing verification (runs diff-aware static checks + auto-detects any running local dev server). Returns: compact verdict, mustFix/shouldReview/polish counts, capped topIssues with file:line/fixHint, and exact nextAction.',
    parameters: {
      type: 'object',
      properties: {
        project: { type: 'string', maxLength: 400 },
        changedOnly: { type: 'boolean' },
        baseRef: { type: 'string', maxLength: 120 },
        url: { type: 'string', maxLength: 500 },
        render: { type: 'string', enum: ['auto', 'always', 'never'] },
        includeDirs: { type: 'array', maxItems: 16, items: { type: 'string', maxLength: 200 } },
        maxIssues: { type: 'integer', minimum: 1, maximum: 15 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'audit_ui_quality',
    description:
      'When to call: to run a detailed security, accessibility, contrast, and layout scan on a Studio run or draft proposal (pass compact:true to save tokens). Returns: categorized findings and prioritized repairHints.',
    parameters: {
      type: 'object',
      properties: {
        proposal: { type: 'object', additionalProperties: true },
        includeDirs: { type: 'array', maxItems: 16, items: { type: 'string', maxLength: 200 } },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'check_color_contrast',
    description:
      'When to call: before changing text or surface colors to verify WCAG AA contrast (works without an active run). Returns: exact contrast ratios and passing color suggestions.',
    parameters: {
      type: 'object',
      properties: {
        foreground: { type: 'string' },
        background: { type: 'string' },
        largeText: { type: 'boolean' },
        pairs: {
          type: 'array',
          maxItems: 20,
          items: {
            type: 'object',
            properties: {
              foreground: { type: 'string', maxLength: 20 },
              background: { type: 'string', maxLength: 20 },
              label: { type: 'string', maxLength: 80 },
            },
            required: ['foreground', 'background'],
            additionalProperties: false,
          },
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'submit_revision',
    description:
      'When to call: once edits are validated and ready for human review/apply in Studio (or live-edit publication). Returns: revisionId, status, and nextAction.',
    parameters: proposalSchema,
  },
  {
    name: 'list_skills',
    description:
      'When to call: to search installed UI skills and design guides by keyword without loading full text. Returns: compact list of matching skill IDs and triggers.',
    parameters: {
      type: 'object',
      properties: {
        query: { type: 'string', maxLength: 100 },
        includeDisabled: { type: 'boolean' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'get_skill_guidance',
    description:
      'When to call: to load one specific UI skill or design guide by ID (use detail:"efficient" by default). Returns: bounded skill instructions.',
    parameters: {
      type: 'object',
      properties: {
        id: { type: 'string', maxLength: 80 },
        kind: { type: 'string', enum: ['skill', 'design-guide'] },
        detail: { type: 'string', enum: ['efficient', 'detailed'] },
        reference: { type: 'string', maxLength: 160 },
        maxBytes: { type: 'integer', minimum: 1024, maximum: 131072 },
      },
      required: ['id'],
      additionalProperties: false,
    },
  },
  {
    name: 'visual_diff',
    description:
      'When to call: before opening a PR to compare before/after screenshots and newly introduced issues against a Git branch, baseline, or preview URL. Returns: compact delta summary, PR proof Markdown, and AI fix prompt.',
    parameters: {
      type: 'object',
      properties: {
        project: { type: 'string', maxLength: 400 },
        baseRef: { type: 'string', maxLength: 120 },
        baselineName: { type: 'string', maxLength: 48 },
        url: { type: 'string', maxLength: 500 },
        baseUrl: { type: 'string', maxLength: 500 },
        routes: { type: 'array', maxItems: 8, items: { type: 'string', maxLength: 120 } },
        render: { type: 'boolean' },
        newOnly: { type: 'boolean' },
        maskSelectors: { type: 'array', maxItems: 16, items: { type: 'string', maxLength: 140 } },
        deterministic: { type: 'boolean' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'save_baseline',
    description:
      'When to call: to snapshot the current UI as a local baseline before a redesign, or pass action:"list" to view saved baselines. Returns: saved baseline metadata and paths.',
    parameters: {
      type: 'object',
      properties: {
        project: { type: 'string', maxLength: 400 },
        action: { type: 'string', enum: ['save', 'list'] },
        name: { type: 'string', maxLength: 48 },
        url: { type: 'string', maxLength: 500 },
        routes: { type: 'array', maxItems: 8, items: { type: 'string', maxLength: 120 } },
        render: { type: 'boolean' },
        maskSelectors: { type: 'array', maxItems: 16, items: { type: 'string', maxLength: 140 } },
        deterministic: { type: 'boolean' },
      },
      additionalProperties: false,
    },
  },
]);
/** Pin the model-facing contract to the same immutable request the validator uses. */
export function workflowToolsForRequest(request) {
  const staticCreate = request.projectPolicy?.allowStaticCreate === true;
  return workflowTools.map((tool) => {
    if (!proposalToolNames.includes(tool.name)) return tool;
    const parameters = structuredClone(tool.parameters),
      change = parameters.properties.changes.items;
    parameters.additionalProperties = false;
    parameters.properties.version.enum = [request.version];
    parameters.properties.requestId.enum = [request.requestId];
    parameters.properties.requestId.description =
      'Echo this exact request ID; sourceFingerprint is not a request ID.';
    parameters.properties.changes.minItems = 1;
    parameters.properties.changes.maxItems = 30;
    change.additionalProperties = false;
    change.required =
      request.version === '2.0'
        ? ['operation', 'path', 'beforeSha256', 'encoding']
        : ['path', 'beforeSha256'];
    change.anyOf = [{ required: ['content'] }, { required: ['edits'] }];
    change.properties.path.description = staticCreate
      ? 'Use an exact existing text path for replace, or a new public HTML, CSS, JS or MJS path for create. Paths are project-relative.'
      : 'Use an exact permitted project-relative path from the request. Never use an absolute path.';
    change.properties.beforeSha256.description =
      'For replace, copy the original SHA-256 from the file read. For create, use null. Never hash the new content here.';
    change.properties.encoding.description = staticCreate
      ? 'Set encoding to utf8 and include complete content for each new file.'
      : 'Required for React changes: utf8 for source text, base64 only for permitted assets.';
    if (staticCreate) {
      change.properties.operation.description =
        'Set operation to create for new files; replace is optional for existing text files.';
      change.properties.encoding.enum = ['utf8'];
    }
    return { ...tool, parameters };
  });
}

/** Transport aliases are names only; permissions still come from each saved grant. */
const mcpAliases = Object.freeze({
  get_run_context: 'get_project_context',
  read_granted_file: 'read_file',
});
export function workflowToolForMcp(name) {
  const tool = workflowTools.find((tool) => tool.name === (mcpAliases[name] ?? name));
  if (!tool || name === 'get_project_context' || name === 'read_file')
    throw Error('Unknown MCP workflow tool');
  return tool;
}
export const proposalToolNames = Object.freeze([
  'submit_revision',
  'validate_proposal',
  'check_proposal',
]);
export function workflowToolAnnotations(name) {
  if (name === 'get_draft_check') {
    return {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    };
  }
  if (name === 'cancel_draft_check') {
    return {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    };
  }
  if (name === 'start_draft_check') {
    return {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    };
  }
  workflowToolForMcp(name);
  if (
    [
      'list_project_files',
      'search_project',
      'read_file_range',
      'get_project_map',
      'get_run_context',
      'read_granted_file',
      'read_granted_image',
      'validate_proposal',
      'get_workflow',
      'get_check_results',
      'audit_ui_quality',
      'verify_ui_change',
      'check_color_contrast',
      'read_check_screenshot',
      'get_review_feedback',
      'list_skills',
      'get_skill_guidance',
      'visual_diff',
    ].includes(name)
  ) {
    return {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    };
  }
  if (['save_task_plan', 'save_baseline'].includes(name)) {
    return {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    };
  }
  return {
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
  };
}
