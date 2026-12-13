/** Owner-only enrollment, private client configuration and durable request identities. */
import fs from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { projectClientServerName } from './client-integrations.mjs';
import { randomUUID, randomBytes, createHash, timingSafeEqual } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { readJson } from './run-files.mjs';
import { canonicalJsonValue as canonical, normalizeProposalInput } from './proposal-input.mjs';
import {
  dispatchWorkflowTool,
  attachedWorkflowTools,
  localWorkflowTools,
} from './workflow-dispatch.mjs';
import { draftJobTools, projectClientToolInputSchema } from './mcp-tool-contract.mjs';
import { dispatchDraftJob, runDraftJob } from './draft-check-jobs.mjs';
import { grantedSnapshot, readStoredRunAccess, resolveTargetRunId } from './mcp-feedback.mjs';
import { readFeedbackState } from './feedback-read.mjs';
import { statusRun } from './runner.mjs';
import { sameProjectPath } from './index.mjs';
import { grantedRunResult } from './workflow-grants.mjs';
import { assertDirectGrantActive, directGrantRevoked } from './reviewed-apply.mjs';

const digest = (value) => createHash('sha256').update(value).digest('hex');
const liveBatchAction = (runId) => ({
  tool: 'get_run_status',
  arguments: { runId, openNextBatch: true },
});
const reviewedFollowUpAction = (runId, revisionId) => ({
  tool: 'get_run_status',
  arguments: { runId, openFollowUp: { revisionId } },
  instruction:
    'To prepare another reviewed revision, add the user’s instruction in openFollowUp.instruction.',
});
const denied = (detail = '') =>
  Error(
    'Client capability denied; check enrollment, profile, runs and expiry in Studio.' +
      (detail ? ' ' + detail : ''),
  );
const profiles = {
  'design-edit': attachedWorkflowTools().map((t) => t.name),
  'design-review': localWorkflowTools()
    .map((t) => t.name)
    .filter(
      (n) =>
        ![
          'submit_revision',
          'check_proposal',
          'save_task_plan',
          'request_capability',
          'save_baseline',
        ].includes(n),
    ),
};
const hexRunId = z.string().regex(/^[a-f0-9]{24}$/);
const enrollment = z
  .object({
    clientName: z.string().trim().min(1).max(80),
    profile: z.enum(['design-edit', 'design-review']),
    runIds: z.array(hexRunId).max(20).optional(),
    grantIds: z.array(hexRunId).max(20).optional(),
    ttlMinutes: z.number().int().min(1).max(43200),
    allowAllActiveRuns: z.boolean().optional(),
    allowAllActiveGrants: z.boolean().optional(),
  })
  .strict()
  .refine(
    (val) =>
      val.allowAllActiveRuns === true ||
      val.allowAllActiveGrants === true ||
      (val.runIds?.length ?? 0) + (val.grantIds?.length ?? 0) >= 1,
    {
      message: 'Specify at least one runId or enable allowAllActiveRuns.',
    },
  );
export async function createStudioClients({
  stateDir,
  dispatcher,
  onLiveSubmission,
  onNextLiveBatch,
  onReviewedFollowUp,
  onToolEvent = null,
  onValidatedDraft = null,
}) {
  const emitToolEvent = (runId, event) => {
    if (typeof onToolEvent !== 'function' || !runId) return;
    try {
      onToolEvent(runId, event);
    } catch {}
  };
  const emitValidatedFromMcp = async (runId, rawProposal, signal) => {
    if (typeof onValidatedDraft !== 'function' || !runId) return;
    try {
      const snapshot = await grantedSnapshot(
        { stateDir, runId, signal },
        'validate_proposal',
      ).catch(() => null);
      const request = snapshot?.request;
      if (!request) return;
      let proposal = null;
      if (rawProposal && typeof rawProposal === 'object') {
        proposal = normalizeProposalInput(rawProposal, request).proposal;
      } else {
        const cached = await readJson(
          path.join(stateDir, 'mcp-inputs', `last-validated-${runId}.json`),
        ).catch(() => null);
        if (cached?.proposal && cached.requestId === request.requestId) proposal = cached.proposal;
      }
      if (proposal) onValidatedDraft(runId, { proposal, request, source: 'mcp' });
    } catch {}
  };
  const emitMcpOperation = async (runId, operation, input, result, signal) => {
    if (!runId || (typeof onToolEvent !== 'function' && typeof onValidatedDraft !== 'function'))
      return;
    if (operation === 'get_run_status') return;
    if (operation === 'validate_proposal') {
      if (result?.valid) {
        await emitValidatedFromMcp(runId, input?.proposal, signal);
      } else {
        emitToolEvent(runId, {
          source: 'mcp',
          phase: 'validate',
          tool: operation,
          label: 'Draft validation found issues',
          detail: Array.isArray(result?.errors) ? result.errors.slice(0, 2).join('; ') : undefined,
          status: 'warn',
        });
      }
      return;
    }
    if (operation === 'start_draft_check' || operation === 'check_proposal') {
      if (input?.proposal || input?.useLastValidated) {
        await emitValidatedFromMcp(runId, input?.proposal, signal);
      }
      emitToolEvent(runId, {
        source: 'mcp',
        phase: 'check',
        tool: operation,
        label:
          operation === 'start_draft_check'
            ? 'Started background sandbox build & layout check'
            : result?.status === 'passed'
              ? 'Draft build & layout check passed'
              : 'Ran sandbox draft check',
        detail: typeof result?.status === 'string' ? result.status : undefined,
        status: result?.status === 'failed' ? 'warn' : 'ok',
      });
      return;
    }
    if (operation === 'get_draft_check') {
      if (result?.status === 'completed' || result?.status === 'failed') {
        emitToolEvent(runId, {
          source: 'mcp',
          phase: 'check',
          tool: operation,
          label:
            result.status === 'completed'
              ? 'Background draft check completed'
              : 'Background draft check failed',
          status: result.status === 'completed' ? 'ok' : 'warn',
        });
      }
      return;
    }
    const targetPath = typeof input?.path === 'string' ? input.path : undefined;
    if (operation === 'read_granted_file' || operation === 'read_file_range') {
      emitToolEvent(runId, {
        source: 'mcp',
        phase: 'inspect',
        tool: operation,
        path: targetPath,
        label: targetPath ? `Reading ${targetPath}` : 'Reading project file',
        status: 'ok',
      });
    } else if (operation === 'search_project') {
      emitToolEvent(runId, {
        source: 'mcp',
        phase: 'inspect',
        tool: operation,
        label: 'Searching project source',
        detail: typeof input?.query === 'string' ? input.query.slice(0, 60) : undefined,
        status: 'ok',
      });
    } else if (
      operation === 'list_project_files' ||
      operation === 'get_project_map' ||
      operation === 'get_run_context'
    ) {
      emitToolEvent(runId, {
        source: 'mcp',
        phase: 'inspect',
        tool: operation,
        label:
          operation === 'get_run_context'
            ? 'Loaded task brief & context'
            : operation === 'get_project_map'
              ? 'Mapped project structure'
              : 'Listed project files',
        status: 'ok',
      });
    } else if (operation === 'check_color_contrast') {
      const fg = typeof input?.foreground === 'string' ? input.foreground : '';
      const bg = typeof input?.background === 'string' ? input.background : '';
      const ratio = typeof result?.ratio === 'number' ? `${result.ratio.toFixed(1)}:1` : '';
      const pass = result?.normalAAA
        ? 'AAA'
        : result?.normalAA
          ? 'AA'
          : result?.largeAA
            ? 'AA Large'
            : typeof result?.ratio === 'number'
              ? 'Below AA'
              : '';
      emitToolEvent(runId, {
        source: 'mcp',
        phase: 'design',
        tool: operation,
        label: fg && bg ? `Checking contrast (${fg} on ${bg})` : 'Checking color contrast',
        detail: [ratio, pass].filter(Boolean).join(' ') || undefined,
        status: result?.normalAA === false ? 'warn' : 'ok',
      });
    } else if (operation === 'audit_ui_quality') {
      const score = typeof result?.score === 'number' ? `Score ${result.score}/100` : undefined;
      emitToolEvent(runId, {
        source: 'mcp',
        phase: 'check',
        tool: operation,
        label: 'Auditing UI quality',
        detail: score,
        status: typeof result?.score === 'number' && result.score < 70 ? 'warn' : 'ok',
      });
    } else if (operation === 'save_task_plan') {
      const count = Array.isArray(input?.steps) ? input.steps.length : 0;
      emitToolEvent(runId, {
        source: 'mcp',
        phase: 'design',
        tool: operation,
        label: count ? `Updated task plan (${count} steps)` : 'Updated task plan',
        status: 'ok',
      });
    } else if (
      operation === 'get_workflow' ||
      operation === 'list_skills' ||
      operation === 'get_skill_guidance'
    ) {
      emitToolEvent(runId, {
        source: 'mcp',
        phase: 'design',
        tool: operation,
        label:
          operation === 'get_skill_guidance' && typeof input?.id === 'string'
            ? `Loaded design guide (${input.id})`
            : 'Loaded workflow & design skills',
        status: 'ok',
      });
    } else if (operation === 'read_check_screenshot' || operation === 'read_granted_image') {
      emitToolEvent(runId, {
        source: 'mcp',
        phase: 'check',
        tool: operation,
        label:
          operation === 'read_check_screenshot'
            ? 'Inspecting rendered screenshot'
            : 'Inspecting reference image',
        status: 'ok',
      });
    } else if (operation === 'submit_revision') {
      emitToolEvent(runId, {
        source: 'mcp',
        phase: 'submit',
        tool: operation,
        label: 'Submitted revision for review',
        status: 'ok',
      });
    }
  };
  const file = path.join(stateDir, 'studio-runtime', 'clients.sqlite');
  try {
    await fs.writeFile(file, '', { flag: 'wx', mode: 0o600 });
  } catch (e) {
    if (e.code !== 'EEXIST') throw e;
  }
  const stat = await fs.lstat(file);
  if (
    !stat.isFile() ||
    stat.isSymbolicLink() ||
    (process.platform !== 'win32' && (stat.uid !== process.getuid() || stat.mode & 0o077))
  )
    throw Error('Client storage must be a private regular file');
  const db = new DatabaseSync(file);
  db.exec(`PRAGMA busy_timeout=3000;
    CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY, tokenHash TEXT NOT NULL, metadata TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS client_requests(clientId TEXT NOT NULL, requestId TEXT NOT NULL, payloadHash TEXT NOT NULL, status TEXT NOT NULL, result TEXT, PRIMARY KEY(clientId, requestId));
    CREATE TABLE IF NOT EXISTS client_task_access(clientId TEXT NOT NULL, runId TEXT NOT NULL, PRIMARY KEY(clientId, runId));
    CREATE TABLE IF NOT EXISTS direct_tool_allowance(scopeId TEXT NOT NULL, clientId TEXT NOT NULL, requestId TEXT NOT NULL, payloadHash TEXT NOT NULL, PRIMARY KEY(scopeId,clientId,requestId));
    CREATE TABLE IF NOT EXISTS run_access(runId TEXT PRIMARY KEY, inputHash TEXT NOT NULL, requestId TEXT NOT NULL, expiresAt INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, policyJson TEXT NOT NULL);`);
  const active = new Map();
  const liveSubmissions = new Set();
  let closed = false;
  const credentialFile = (id) => path.join(stateDir, 'studio-runtime', 'client-' + id + '.json');
  function readRunAccessFromDb(runId) {
    const row = db
      .prepare('SELECT revoked, expiresAt, policyJson FROM run_access WHERE runId=?')
      .get(runId);
    if (!row) return null;
    const parsed = JSON.parse(row.policyJson);
    return {
      ...parsed,
      expiresAt: row.expiresAt,
      revoked: Boolean(row.revoked || parsed.revoked),
    };
  }
  function upsertRunAccessToDb(access) {
    db.prepare(
      'INSERT INTO run_access(runId, inputHash, requestId, expiresAt, revoked, policyJson) VALUES(?,?,?,?,?,?) ON CONFLICT(runId) DO UPDATE SET inputHash=excluded.inputHash, requestId=excluded.requestId, expiresAt=excluded.expiresAt, revoked=excluded.revoked, policyJson=excluded.policyJson',
    ).run(
      access.runId,
      access.inputHash,
      access.requestId,
      access.expiresAt,
      access.revoked ? 1 : 0,
      JSON.stringify(access),
    );
  }
  async function sharedTask(runId, project) {
    if (!/^[a-f0-9]{24}$/.test(runId ?? ''))
      throw denied(
        'Project-scoped MCP tools expect a 24-hex runId from Studio’s copied task prompt (or omit runId to use the latest active run).',
      );
    const record = await readJson(path.join(stateDir, 'workspace-runs', runId + '.json')).catch(
      () => null,
    );
    const dbAccess = readRunAccessFromDb(runId);
    const grant = record?.grant ?? dbAccess;
    if (
      record?.runId !== runId ||
      record.execution !== 'mcp' ||
      record.revoked ||
      dbAccess?.revoked ||
      !grant ||
      grant.revoked
    )
      throw denied('That runId is not an active MCP task in Studio.');
    if (project && !sameProjectPath(record.project, project))
      throw denied(
        `That runId belongs to "${path.basename(record.project)}", while this client enrollment is for "${path.basename(project)}". Open the run in Studio to connect a client for that folder.`,
      );
    return record;
  }
  function enrollmentRow(id) {
    const row = db.prepare('SELECT * FROM clients WHERE id=?').get(id);
    if (!row || row.revoked || closed) throw denied();
    return row;
  }
  function currentEnrollment(id) {
    const metadata = JSON.parse(enrollmentRow(id).metadata);
    if (Date.now() >= metadata.expiresAt) throw denied();
    return metadata;
  }
  function client(credentials) {
    if (
      closed ||
      !credentials ||
      !z.string().uuid().safeParse(credentials.clientId).success ||
      !/^[a-f0-9]{64}$/.test(credentials.token ?? '')
    )
      throw denied();
    const row = enrollmentRow(credentials.clientId);
    if (!timingSafeEqual(Buffer.from(row.tokenHash), Buffer.from(digest(credentials.token))))
      throw denied();
    return currentEnrollment(credentials.clientId);
  }
  const STANDALONE_CAPABLE_TOOLS = new Set([
    'list_skills',
    'get_skill_guidance',
    'check_color_contrast',
    'verify_ui_change',
    'visual_diff',
    'save_baseline',
  ]);
  async function authorizeEnrollment(clientId, operation, input) {
    const metadata = currentEnrollment(clientId);
    if (operation === 'list_tools') return metadata;
    if (!profiles[metadata.profile]?.includes(operation)) throw denied();
    if (input && typeof input === 'object' && input.grantId && !input.runId) {
      input.runId = input.grantId;
      delete input.grantId;
    }
    const hasExplicitRunId = Boolean(
      input && typeof input === 'object' && input.runId && input.runId !== 'latest',
    );
    const allowGlobalFallback = STANDALONE_CAPABLE_TOOLS.has(operation) && !hasExplicitRunId;
    const allowedRuns = metadata.runIds ?? metadata.grantIds ?? [];
    const allowAll = Boolean(metadata.allowAllActiveRuns || metadata.allowAllActiveGrants);
    if (input && typeof input === 'object' && (!input.runId || input.runId === 'latest')) {
      if (metadata.project) {
        input.runId = await resolveTargetRunId({
          stateDir,
          runId: 'latest',
          project: metadata.project,
          requireMcpExecution: true,
        }).catch(() => {
          if (allowGlobalFallback) return undefined;
          throw denied('No active MCP task found for this enrolled project.');
        });
      } else if (allowAll) {
        input.runId = await resolveTargetRunId({
          stateDir,
          runId: 'latest',
        }).catch(() => {
          if (allowGlobalFallback) return undefined;
          throw denied('No active MCP run found in Studio.');
        });
      } else if (allowedRuns.length === 1) {
        input.runId = allowedRuns[0];
      } else if (allowedRuns.length > 1) {
        input.runId = await resolveTargetRunId({
          stateDir,
          runId: 'latest',
          allowedRunIds: allowedRuns,
        }).catch(() => {
          if (allowGlobalFallback) return undefined;
          throw denied('No active task found among the enrolled runs.');
        });
      }
    }
    const targetRunId = input?.runId;
    if (allowGlobalFallback && !targetRunId) {
      return { ...metadata, grant: null, task: null };
    }
    if (
      !/^[a-f0-9]{24}$/.test(targetRunId ?? '') ||
      (!metadata.project && !allowAll && !allowedRuns.includes(targetRunId))
    )
      throw denied();
    const stored = await readStoredRunAccess(stateDir, targetRunId);
    const dbGrant = readRunAccessFromDb(targetRunId);
    const grant = stored.record?.grant ?? stored.sqlite ?? dbGrant;
    if (!grant) {
      if (allowGlobalFallback) {
        if (input && typeof input === 'object') delete input.runId;
        return { ...metadata, grant: null, task: null };
      }
      throw denied();
    }
    if (stored.record?.revoked || stored.sqlite?.revoked || dbGrant?.revoked || grant.revoked) {
      if (allowGlobalFallback) {
        if (input && typeof input === 'object') delete input.runId;
        return { ...metadata, grant: null, task: null };
      }
      throw Error('Grant revoked');
    }
    const task = metadata.project ? await sharedTask(grant.runId, metadata.project) : null;
    if (grant.directEditScope && !metadata.project && !allowedRuns.includes(grant.runId))
      throw denied();
    const draftScreenshot =
      operation === 'read_check_screenshot' && (input.jobId || input.proposalHash);
    const required = Object.hasOwn(draftJobTools, operation) ? 'check_proposal' : operation;
    if (grant.runId !== targetRunId || !grant.operations.includes(required)) {
      if (allowGlobalFallback) {
        if (input && typeof input === 'object') delete input.runId;
        return { ...metadata, grant: null, task: null };
      }
      throw denied();
    }
    if (
      draftScreenshot &&
      (!profiles[metadata.profile].includes('check_proposal') ||
        !grant.operations.includes('check_proposal'))
    )
      throw denied();
    if (Date.now() >= grant.expiresAt) {
      if (allowGlobalFallback) {
        if (input && typeof input === 'object') delete input.runId;
        return { ...metadata, grant: null, task: null };
      }
      throw Error('Grant expired. Open this run in Studio and choose Prepare a fresh client task.');
    }
    try {
      assertDirectGrantActive(stateDir, grant);
    } catch (error) {
      if (allowGlobalFallback) {
        if (input && typeof input === 'object') delete input.runId;
        return { ...metadata, grant: null, task: null };
      }
      throw error;
    }
    currentEnrollment(clientId);
    return { ...metadata, grant, task };
  }
  if (dispatcher)
    dispatcher.runDraft = (payload, signal) =>
      runDraftJob({
        stateDir,
        payload,
        signal,
        authorize: () =>
          authorizeEnrollment(payload.binding.clientId, 'start_draft_check', {
            runId: payload.binding.runId,
          }),
      });
  return {
    liveSubmissionPending(runId) {
      return liveSubmissions.has(runId);
    },
    async connect(input) {
      const { runId, clientName, profile } = z
        .object({
          runId: hexRunId,
          clientName: z.string().trim().min(1).max(80),
          profile: z.enum(['design-edit', 'design-review']),
        })
        .strict()
        .parse(input);
      const task = await sharedTask(runId);
      return this.enroll(
        { clientName, profile, runIds: [task.runId], ttlMinutes: 43200 },
        task.project,
      );
    },
    async enroll(input, project) {
      const parsed = enrollment.parse(input);
      const allowedRuns = [...new Set([...(parsed.runIds ?? []), ...(parsed.grantIds ?? [])])];
      const allowAll = Boolean(parsed.allowAllActiveRuns || parsed.allowAllActiveGrants);
      if (db.prepare('SELECT COUNT(*) AS n FROM clients').get().n >= 256)
        throw Error(
          'Client enrollment storage full; retain existing identities and use a new reviewed state root.',
        );
      for (const id of allowedRuns) {
        const stored = await readStoredRunAccess(stateDir, id);
        const dbGrant = readRunAccessFromDb(id);
        const grant = stored.record?.grant ?? stored.sqlite ?? dbGrant;
        if (
          !grant ||
          grant.runId !== id ||
          stored.record?.revoked ||
          stored.sqlite?.revoked ||
          dbGrant?.revoked ||
          grant.revoked ||
          Date.now() >= grant.expiresAt ||
          directGrantRevoked(stateDir, grant)
        )
          throw Error('Enrollment requires active grants');
        upsertRunAccessToDb(grant);
      }
      const token = randomBytes(32).toString('hex'),
        clientId = randomUUID();
      const metadata = {
        clientName: parsed.clientName,
        profile: parsed.profile,
        runIds: allowedRuns,
        grantIds: allowedRuns,
        ttlMinutes: parsed.ttlMinutes,
        allowAllActiveRuns: allowAll,
        allowAllActiveGrants: allowAll,
        clientId,
        createdAt: Date.now(),
        expiresAt: Date.now() + parsed.ttlMinutes * 60000,
        ...(project ? { project, credentialFile: credentialFile(clientId) } : {}),
      };
      if (project) {
        const existing = this.list().clients.find(
          (entry) =>
            !entry.revoked &&
            entry.expiresAt > Date.now() &&
            entry.project &&
            sameProjectPath(entry.project, project) &&
            entry.clientName === metadata.clientName &&
            entry.profile === metadata.profile,
        );
        if (
          existing &&
          (await fs.stat(existing.credentialFile).then(
            (stat) => stat.isFile(),
            () => false,
          ))
        )
          return existing;
        await fs.writeFile(metadata.credentialFile, JSON.stringify({ clientId, token }), {
          flag: 'wx',
          mode: 0o600,
        });
      }
      // Grant validation yields; enforce the cap again atomically with publication.
      try {
        if (db.prepare('SELECT COUNT(*) AS n FROM clients').get().n >= 256)
          throw Error('Client enrollment storage full; no identity was removed.');
        db.prepare('INSERT INTO clients(id,tokenHash,metadata) VALUES(?,?,?)').run(
          clientId,
          digest(token),
          JSON.stringify(metadata),
        );
      } catch (error) {
        if (project) await fs.unlink(metadata.credentialFile).catch(() => {});
        throw error;
      }
      return project ? metadata : { ...metadata, token };
    },
    list() {
      return {
        clients: db
          .prepare('SELECT metadata,revoked FROM clients')
          .all()
          .map((row) => ({ ...JSON.parse(row.metadata), revoked: !!row.revoked })),
      };
    },
    async designConnections(project, runId) {
      const now = Date.now();
      // Newest enrollment first: the connection a user just created is the one they are setting up.
      const candidates = this.list()
        .clients.filter(
          (entry) =>
            !entry.revoked &&
            entry.expiresAt > now &&
            entry.profile === 'design-edit' &&
            entry.project &&
            sameProjectPath(entry.project, project),
        )
        .sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0));
      const accessed = db.prepare('SELECT 1 FROM client_task_access WHERE clientId=? AND runId=?');
      const available = await Promise.all(
        candidates.map(async ({ clientId, clientName }) => {
          const file = await fs.stat(credentialFile(clientId)).catch(() => null);
          return file?.isFile()
            ? {
                clientId,
                clientName,
                serverName: projectClientServerName(clientId),
                taskAccessed: !!runId && !!accessed.get(clientId, runId),
              }
            : null;
        }),
      );
      return available.filter(Boolean);
    },
    async revoke(id) {
      if (!z.string().uuid().safeParse(id).success) throw denied();
      if (!db.prepare('UPDATE clients SET revoked=1 WHERE id=?').run(id).changes) throw denied();
      for (const controller of active.get(id) ?? []) controller.abort(denied());
      await fs.unlink(credentialFile(id)).catch((error) => {
        if (error.code !== 'ENOENT') throw error;
      });
      return { clientId: id, revoked: true };
    },
    async dispatch({ credentials, operation, input = {}, requestId, signal }) {
      const { clientId } = client(credentials);
      const explicitRunId = /^[a-f0-9]{24}$/.test(input?.runId ?? '');
      const authorize = () => authorizeEnrollment(clientId, operation, input);
      const metadata = await authorize();
      const reviewedFollowUp =
        !!metadata.project &&
        metadata.profile === 'design-edit' &&
        typeof onReviewedFollowUp === 'function';
      if (operation === 'list_tools')
        return {
          projectScoped: !!metadata.project,
          reviewedFollowUp,
          serverName: metadata.project
            ? projectClientServerName(metadata.clientId)
            : 'ui-design-workflow',
          tools: (dispatcher ? attachedWorkflowTools() : localWorkflowTools())
            .filter((tool) => profiles[metadata.profile].includes(tool.name))
            .map((tool) =>
              metadata.project
                ? {
                    ...tool,
                    inputSchema: z.toJSONSchema(
                      z
                        .object(projectClientToolInputSchema(tool.name, { reviewedFollowUp }))
                        .strict(),
                    ),
                  }
                : tool,
            ),
        };
      if (!z.string().uuid().safeParse(requestId).success)
        throw Error('Explicit request UUID required');
      if (!metadata.grant && STANDALONE_CAPABLE_TOOLS.has(operation)) {
        const controller = new AbortController();
        if (!active.has(metadata.clientId)) active.set(metadata.clientId, new Set());
        active.get(metadata.clientId).add(controller);
        try {
          const combined = signal
            ? AbortSignal.any([signal, controller.signal])
            : controller.signal;
          combined.throwIfAborted();
          const globalInput = { ...input };
          delete globalInput.runId;
          delete globalInput.grantId;
          const result = await dispatchWorkflowTool(operation, globalInput, {
            stateDir,
            signal: combined,
            studioAttached: true,
          });
          combined.throwIfAborted();
          currentEnrollment(clientId);
          return result;
        } finally {
          active.get(metadata.clientId)?.delete(controller);
        }
      }
      let followUp;
      if (Object.hasOwn(input, 'openFollowUp')) {
        if (!reviewedFollowUp || operation !== 'get_run_status' || metadata.grant.directEditScope)
          throw denied('Reviewed follow-ups require a project Design client and a reviewed run.');
        if (!explicitRunId || input.openNextBatch === true)
          throw Error(
            'A reviewed follow-up requires an explicit parent runId without openNextBatch.',
          );
        followUp = z
          .object(projectClientToolInputSchema(operation, { reviewedFollowUp }))
          .strict()
          .parse(input).openFollowUp;
      }
      const payloadHash = digest(JSON.stringify(canonical({ operation, input })));
      let grant = metadata.grant;
      const readsProgress =
        operation === 'get_draft_check' ||
        (operation === 'get_run_status' &&
          input.openNextBatch !== true &&
          input.openFollowUp === undefined);
      if (grant.directEditScope && !readsProgress) {
        const key = [grant.directEditScope, clientId, requestId];
        const prior = db
          .prepare(
            'SELECT payloadHash FROM direct_tool_allowance WHERE scopeId=? AND clientId=? AND requestId=?',
          )
          .get(...key);
        if (prior && prior.payloadHash !== payloadHash)
          throw Error('Client request identity conflict');
        if (!prior) {
          const used = db
            .prepare('SELECT COUNT(*) AS n FROM direct_tool_allowance WHERE scopeId=?')
            .get(grant.directEditScope).n;
          if (used >= grant.limits.maxTools) throw Error('Live edit task tool allowance reached');
          db.prepare('INSERT INTO direct_tool_allowance VALUES (?,?,?,?)').run(...key, payloadHash);
        }
      }
      if (
        Object.hasOwn(draftJobTools, operation) ||
        (operation === 'read_check_screenshot' && input.jobId)
      ) {
        const draftResult = await dispatchDraftJob(operation, input, {
          stateDir,
          clientId,
          signal,
          dispatcher,
          authorize,
          payloadIdentity:
            operation === 'start_draft_check'
              ? digest(JSON.stringify(canonical(input)))
              : undefined,
        });
        await emitMcpOperation(grant.runId, operation, input, draftResult, signal);
        return draftResult;
      }
      // No await between lookup/reservation: the single owner serializes duplicate identity claims.
      const row = db
        .prepare('SELECT * FROM client_requests WHERE clientId=? AND requestId=?')
        .get(metadata.clientId, requestId);
      // Plain progress polling is transient: it never reserves or replays a durable receipt.
      // Mutations (including openNextBatch/openFollowUp) keep exactly-once receipts.
      const transient = operation === 'get_run_status' && readsProgress;
      if (row && transient) {
        if (row.payloadHash !== payloadHash) throw Error('Client request identity conflict');
      } else if (row) {
        if (row.payloadHash !== payloadHash) throw Error('Client request identity conflict');
        if (row.status !== 'complete')
          throw Error(
            'Client request outcome unknown or pending; inspect Studio. It will not be replayed.',
          );
        const result = JSON.parse(row.result);
        const targetReplayRunId =
          result.nextBatchOpened || result.reviewFollowUpOpened ? result.nextRunId : input.runId;
        if (result.reviewFollowUpOpened) {
          await grantedSnapshot({ stateDir, runId: input.runId, signal }, operation);
          await authorizeEnrollment(clientId, operation, { runId: targetReplayRunId });
          await grantedSnapshot({ stateDir, runId: targetReplayRunId, signal }, operation);
        } else if (!['submit_revision', 'get_run_status'].includes(operation)) {
          await authorizeEnrollment(clientId, operation, { ...input, runId: targetReplayRunId });
          await grantedSnapshot({ stateDir, runId: targetReplayRunId, signal }, operation);
        } else {
          const feedback = await readFeedbackState(stateDir, targetReplayRunId, { signal });
          if (
            !feedback.row ||
            feedback.row.cancel_requested ||
            ['invalidated', 'cancelled', 'cancelling', 'accepted', 'rejected'].includes(
              feedback.row.status,
            )
          ) {
            throw Error('Grant snapshot is stale or no longer active');
          }
        }
        await authorize();
        signal?.throwIfAborted();
        return result;
      }
      if (!transient) {
        const usage = db
          .prepare(
            'SELECT COUNT(*) AS n, COALESCE(SUM(LENGTH(CAST(result AS BLOB))),0) AS bytes FROM client_requests',
          )
          .get();
        if (usage.n >= 10000 || usage.bytes >= 64 * 1024 * 1024)
          throw Error(
            'Client receipt storage full; no identities were removed and no request dispatched.',
          );
      }
      const liveSubmission = operation === 'submit_revision' && !!grant.directEditScope;
      if (liveSubmission && liveSubmissions.has(grant.runId))
        throw Error('A live submission is already in progress.');
      if (!transient)
        db.prepare("INSERT INTO client_requests VALUES(?,?,?,'pending',NULL)").run(
          metadata.clientId,
          requestId,
          payloadHash,
        );
      const controller = new AbortController();
      if (!active.has(metadata.clientId)) active.set(metadata.clientId, new Set());
      active.get(metadata.clientId).add(controller);
      if (liveSubmission) liveSubmissions.add(grant.runId);
      try {
        const combined = signal ? AbortSignal.any([signal, controller.signal]) : controller.signal;
        combined.throwIfAborted();
        let toolInput = input;
        let followUpRunId;
        if (followUp) {
          followUpRunId = await onReviewedFollowUp({
            runId: grant.runId,
            ...followUp,
            authorize,
            signal: combined,
          });
          toolInput = { runId: followUpRunId };
          grant = (await authorizeEnrollment(clientId, operation, toolInput)).grant;
        }
        let nextBatchOpened = false;
        // Advancement is a mutation: reserve the request identity before opening
        // the successor. Recovery returns its receipt rather than advancing again.
        if (
          metadata.profile === 'design-edit' &&
          metadata.task?.directEdit?.state === 'passed' &&
          input.openNextBatch === true &&
          ['get_run_status', 'get_run_context'].includes(operation) &&
          typeof onNextLiveBatch === 'function'
        ) {
          const advanced = await onNextLiveBatch(metadata.task.runId);
          if (advanced?.workspace?.runId) {
            input.runId = advanced.workspace.runId;
            grant = (await authorize()).grant;
            nextBatchOpened = true;
          }
        }
        let result;
        const liveRecord =
          operation === 'get_run_status' && grant.directEditScope && !nextBatchOpened
            ? await readJson(path.join(stateDir, 'workspace-runs', grant.runId + '.json')).catch(
                () => null,
              )
            : null;
        if (
          liveRecord?.directEdit &&
          ['publishing', 'checking', 'passed', 'blocked'].includes(liveRecord.directEdit.state)
        ) {
          const run = await statusRun({ stateDir, runId: grant.runId });
          const published = liveRecord.directEdit.state === 'passed';
          const blocked = liveRecord.directEdit.state === 'blocked';
          result = {
            ...grantedRunResult(run),
            ...(published ? { status: 'published', ledgerStatus: run.status, error: null } : {}),
            ...(blocked
              ? {
                  status: 'blocked',
                  ledgerStatus: run.status,
                  error: liveRecord.error ?? run.error ?? 'Post-write checks failed.',
                }
              : {}),
            liveEditState: liveRecord.directEdit.state,
            canOpenNextBatch: published,
            ...(published ? { nextAction: liveBatchAction(grant.runId) } : {}),
          };
        } else {
          result = await dispatchWorkflowTool(operation, toolInput, {
            stateDir,
            signal: combined,
            studioAttached: true,
            availableTools:
              operation === 'get_workflow'
                ? profiles[metadata.profile].filter(
                    (name) => dispatcher || !Object.hasOwn(draftJobTools, name),
                  )
                : undefined,
          });
        }
        combined.throwIfAborted();
        await authorize();
        if (followUpRunId) {
          Object.assign(result, {
            reviewFollowUpOpened: true,
            runId: followUpRunId,
            nextRunId: followUpRunId,
            requestId: grant.requestId,
          });
        } else if (nextBatchOpened) {
          Object.assign(result, {
            nextBatchOpened: true,
            runId: grant.runId,
            nextRunId: grant.runId,
            requestId: grant.requestId,
          });
        } else if (
          operation === 'get_run_status' &&
          grant.directEditScope &&
          result.liveEditState === undefined
        ) {
          const currentLive = await readJson(
            path.join(stateDir, 'workspace-runs', grant.runId + '.json'),
          ).catch(() => null);
          if (currentLive?.directEdit) {
            result.liveEditState = currentLive.directEdit.state;
            result.canOpenNextBatch = currentLive.directEdit.state === 'passed';
          }
        }
        if (liveSubmission && result.status === 'awaiting-human-review') {
          result.nextAction = liveBatchAction(grant.runId);
        } else if (
          reviewedFollowUp &&
          !grant.directEditScope &&
          grant.operations.includes('submit_revision') &&
          ['submit_revision', 'get_run_status'].includes(operation) &&
          result.status === 'awaiting-human-review' &&
          result.revisionId
        ) {
          result.nextAction = reviewedFollowUpAction(grant.runId, result.revisionId);
        }
        const encoded = JSON.stringify(result);
        if (Buffer.byteLength(encoded) > 16 * 1024 * 1024)
          throw Error('Client result exceeds byte limit; inspect Studio without replay.');
        if (!transient) {
          const retained = db
            .prepare(
              'SELECT COALESCE(SUM(LENGTH(CAST(result AS BLOB))),0) AS bytes FROM client_requests',
            )
            .get().bytes;
          if (retained + Buffer.byteLength(encoded) > 64 * 1024 * 1024)
            throw Error('Client receipt storage full; inspect Studio without replay.');
          db.prepare(
            "UPDATE client_requests SET status='complete',result=? WHERE clientId=? AND requestId=?",
          ).run(encoded, metadata.clientId, requestId);
        }
        if (operation === 'get_run_context') {
          db.prepare('INSERT OR IGNORE INTO client_task_access VALUES (?,?)').run(
            metadata.clientId,
            grant.runId,
          );
        }
        await emitMcpOperation(grant.runId, operation, toolInput, result, combined);
        if (liveSubmission && result.status === 'awaiting-human-review') {
          await onLiveSubmission?.(result, grant, () => {
            currentEnrollment(clientId);
            assertDirectGrantActive(stateDir, grant);
            const diskRecord = (() => {
              try {
                return JSON.parse(
                  readFileSync(
                    path.join(stateDir, 'workspace-runs', `${grant.runId}.json`),
                    'utf8',
                  ),
                );
              } catch {
                return null;
              }
            })();
            const dbAccess = readRunAccessFromDb(grant.runId);
            const effective = diskRecord?.grant ?? dbAccess ?? grant;
            if (
              Date.now() >= effective.expiresAt ||
              diskRecord?.revoked ||
              diskRecord?.grant?.revoked ||
              dbAccess?.revoked
            )
              throw Error('Live edit grant expired or was revoked');
          });
        }
        return result;
      } finally {
        active.get(metadata.clientId).delete(controller);
        if (liveSubmission) liveSubmissions.delete(grant.runId);
      }
    },
    abort() {
      closed = true;
      for (const controllers of active.values())
        for (const controller of controllers) controller.abort(Error('Studio owner is closing'));
    },
    close() {
      db.close();
    },
  };
}
