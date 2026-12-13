/** Human-issued, snapshot-scoped local run access. No shell, discovery, acceptance or original-file writes. */
import path from 'node:path';
import { lstatSync, readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { statusRun, resumeRun } from './runner.mjs';
import { Ledger } from './ledger.mjs';
import { readJson, readBounded, jsonArtifact, privateDirectory } from './run-files.mjs';
import { safeRelative, sha256 } from './index.mjs';
import { queryProjectMap } from './project-analysis.mjs';
import { setTimeout as delay } from 'node:timers/promises';
import { normalizeProposalInput } from './proposal-input.mjs';
import { saveModelNotes } from './model-notes.mjs';
import { cropReference } from './reference-regions.mjs';
import { discoverWorkflowModules } from './workflow-modules.mjs';
import { listSkillsForMcp } from './skills-registry.mjs';
import { resolveDesignGuideRef } from './design-blueprints.mjs';
import {
  grantedSnapshot,
  buildDefaultRunAccess,
  syncSqliteRunAccess,
  revokeSqliteRunAccess,
  readStoredRunAccess,
  readSqliteRunAccess,
  writeRunRecordJson,
  resolveTargetRunId,
} from './mcp-feedback.mjs';
import {
  buildProjectMap,
  summarizeProjectOrientation,
  summarizeWorkflowAnalysis,
} from './workflow-profiles.mjs';
import { normalizeRunLimits } from './provider-budget.mjs';
import {
  assertDirectGrantActive,
  assertDirectProposal,
  assertDirectRoot,
  directGrantRevoked,
} from './reviewed-apply.mjs';

const runRecordFile = (stateDir, id) => {
  if (!/^[a-f0-9]{24}$/.test(id ?? '')) throw Error('Invalid run ID');
  return path.join(stateDir, 'workspace-runs', id + '.json');
};

// An owner claim fails before the requested action begins. Keep the same
// proposal and authorization when retrying that specific contention.
export async function retryOwner(operation, signal) {
  const waits = [50, 100, 200, 400, 800];
  for (let attempt = 0; ; attempt++) {
    signal?.throwIfAborted();
    try {
      return await operation();
    } catch (error) {
      if (
        !(error.code === 'RUN_BUSY' || /^Local orchestration owner is busy;/.test(error.message)) ||
        attempt >= waits.length
      )
        throw error;
      await delay(waits[attempt], undefined, { signal });
    }
  }
}

async function guard(stateDir, grant) {
  assertDirectGrantActive(stateDir, grant);
  const stored = await readStoredRunAccess(stateDir, grant.runId);
  const liveGrant = stored.record?.grant ?? stored.sqlite ?? grant;
  if (stored.record?.revoked || stored.sqlite?.revoked || liveGrant.revoked || grant.revoked)
    throw Error('Grant was revoked');
  if (Date.now() >= liveGrant.expiresAt)
    throw Error('Grant expired; the operator must issue a new one');
}

// The immutable runner invokes authorization synchronously at each checkpoint.
// Read current durable access here; an async callback would detach revocation
// errors and let the runner continue (or crash on an unhandled rejection).
function guardSubmission(stateDir, grant, signal) {
  signal?.throwIfAborted();
  assertDirectGrantActive(stateDir, grant);
  let record = null;
  try {
    const file = runRecordFile(stateDir, grant.runId);
    const stat = lstatSync(file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 2 * 1024 * 1024)
      throw Error('Grant record must be a regular, bounded file');
    const bytes = readFileSync(file);
    if (bytes.length > 2 * 1024 * 1024) throw Error('Grant record exceeds byte budget');
    record = JSON.parse(bytes.toString('utf8'));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const sqlite = readSqliteRunAccess(stateDir, grant.runId);
  if (!record && !sqlite) throw Error('Grant not found or revoked');
  const current = record?.grant ?? sqlite ?? grant;
  if (record?.revoked || sqlite?.revoked || current.revoked || grant.revoked)
    throw Error('Grant was revoked');
  if (Date.now() >= Math.min(current.expiresAt, sqlite?.expiresAt ?? Infinity, grant.expiresAt))
    throw Error('Grant expired; the operator must issue a new one');
  if (current.runId !== grant.runId || current.inputHash !== grant.inputHash || current.requestId !== grant.requestId)
    throw Error('Grant identity changed; prepare a new grant');
  if (!current.operations.includes('submit_revision')) throw Error('Operation not granted');
}

async function grantedPacket(
  { stateDir, runId, grantId, signal },
  operation,
) {
  const snapshot = await grantedSnapshot({ stateDir, runId, grantId, signal }, operation);
  const packet = snapshot.artifacts.find((a) => a.role === 'packet' && a.valid);
  if (!packet) throw Error('Granted packet unavailable');
  return { ...snapshot, packetPath: packet.path };
}

// Status may report an active owner without waiting for an integrity check.
export async function grantedStatus({ stateDir, runId, grantId, signal }) {
  const targetRunId = await resolveTargetRunId({ stateDir, runId, grantId, signal });
  const stored = await readStoredRunAccess(stateDir, targetRunId);
  if (!stored.record && !stored.sqlite) throw Error('Grant not found or revoked');
  if (stored.record?.revoked || stored.sqlite?.revoked) throw Error('Grant was revoked');
  const run = await statusRun({ stateDir, runId: targetRunId });
  const request = await readJson(run.requestPath);
  const grant =
    stored.record?.grant ??
    stored.sqlite ??
    buildDefaultRunAccess({
      runId: targetRunId,
      inputHash: run.inputHash,
      request,
      expiresAt: stored.record?.expiresAt ?? (Number(run.createdAt) || Date.now()) + 3600000,
    });
  await guard(stateDir, grant);
  if (grant.runId !== targetRunId || !grant.operations.includes('get_run_status'))
    throw Error('Operation not granted; prepare a new grant');
  if (
    ['invalidated', 'cancelled', 'cancelling', 'accepted', 'rejected'].includes(run.status) ||
    run.inputHash !== grant.inputHash
  )
    throw Error('Grant snapshot is stale, unavailable or no longer active');
  if (run.integrity !== 'checked' && run.integrity !== 'deferred-while-owner-active')
    throw Error('Grant integrity is unavailable');
  await guard(stateDir, grant);
  if (request.requestId !== grant.requestId) throw Error('Granted request identity changed');
  await guard(stateDir, grant);
  return grantedRunResult(run);
}

export async function createGrant({
  stateDir,
  runId,
  expectedInputHash,
  limits,
  budgetHash,
  directScope,
  expiresAt,
}) {
  const run = await statusRun({ stateDir, runId });
  if (run.integrity === 'deferred-while-owner-active')
    throw Error('Local orchestration owner is busy; retry preparing the grant.');
  if (
    run.status !== 'waiting-external-response' ||
    run.mode !== 'manual' ||
    run.integrity !== 'checked' ||
    run.inputHash !== expectedInputHash
  )
    throw Error('Grant requires current waiting context; input identity changed or unavailable');
  const request = await readJson(run.requestPath);
  const approvedLimits = limits === undefined ? undefined : normalizeRunLimits(limits);
  const grant = buildDefaultRunAccess({
    runId,
    inputHash: run.inputHash,
    request,
    limits: approvedLimits,
    budgetHash,
    expiresAt: directScope?.expiresAt ?? expiresAt,
  });
  if (directScope) {
    grant.directEditScope = directScope.id;
    grant.editPolicy = {
      editablePaths: directScope.files.map((file) => file.path),
      createPaths: [],
    };
    await assertDirectRoot(directScope);
    await guard(stateDir, { ...grant, revoked: false });
  }
  const file = runRecordFile(stateDir, runId);
  const existing = await readJson(file).catch((error) => {
    if (error.code === 'ENOENT') return null;
    throw error;
  });
  const nextRecord = {
    version: 1,
    ...(existing ?? {}),
    runId,
    revoked: false,
    expiresAt: grant.expiresAt,
    grant,
  };
  await writeRunRecordJson(stateDir, file, nextRecord);
  syncSqliteRunAccess(stateDir, grant);
  return grant;
}

export async function revokeGrant({ stateDir, runId, grantId }) {
  const targetRunId = runId ?? grantId;
  const file = runRecordFile(stateDir, targetRunId);
  const stored = await readStoredRunAccess(stateDir, targetRunId);
  if (!stored.record && !stored.sqlite) throw Error('Grant not found');
  const nextRecord = {
    version: 1,
    ...(stored.record ?? {}),
    runId: targetRunId,
    revoked: true,
    ...(stored.record?.grant
      ? { grant: { ...stored.record.grant, revoked: true } }
      : stored.sqlite
        ? { grant: { ...stored.sqlite, revoked: true } }
        : {}),
  };
  await writeRunRecordJson(stateDir, file, nextRecord);
  revokeSqliteRunAccess(stateDir, targetRunId);
  return { id: targetRunId, runId: targetRunId, revoked: true };
}

export async function listGrants({ stateDir, runId }) {
  if (!/^[a-f0-9]{24}$/.test(runId ?? '')) return [];
  const stored = await readStoredRunAccess(stateDir, runId);
  const grant = stored.record?.grant ?? stored.sqlite;
  if (!grant) return [];
  return [
    {
      id: grant.id ?? runId,
      runId,
      expiresAt: grant.expiresAt,
      revoked: Boolean(
        stored.record?.revoked ||
          stored.sqlite?.revoked ||
          grant.revoked ||
          directGrantRevoked(stateDir, grant),
      ),
    },
  ];
}

const normalizeRequestedPath = (value) =>
  typeof value === 'string' && value.startsWith('./') ? value.slice(2) : value;

function buildAuthoritativeResponseContract(request) {
  const version = request.responseContract?.version ?? request.version ?? '1.0';
  const isV2 = version === '2.0';
  const sampleFile = request.files?.find((f) => f.kind === 'text');
  return {
    ...(request.responseContract ?? {}),
    version,
    requiredFields: ['version', 'requestId', 'summary', 'changes'],
    optionalFields: ['assumptions', 'uncertainties', 'checksNotRun'],
    editPreference:
      'Prefer surgical edits:[{old_str, new_str}] for existing text files (CRLF/LF line endings are normalized automatically while preserving the file original line endings). Use complete content only for new files (operation:"create", beforeSha256:null) or full rewrites. Never send both content and edits on the same change.',
    example: {
      version,
      requestId: request.requestId,
      summary: 'Concise description of the UI revision',
      changes: [
        {
          ...(isV2 ? { operation: 'replace', encoding: 'utf8' } : {}),
          path: sampleFile?.path ?? 'src/App.tsx',
          beforeSha256: sampleFile?.sha256 ?? '<64-hex-sha256-from-files>',
          edits: [{ old_str: 'exact anchor text', new_str: 'updated text' }],
        },
      ],
    },
  };
}

export async function getGrantedContext(args) {
  const { grant, request, authorize } = await grantedPacket(args, 'get_run_context');
  await authorize();
  const filterPaths =
    Array.isArray(args.paths) && args.paths.length
      ? new Set(
          args.paths.map((p) => {
            const clean = normalizeRequestedPath(p);
            safeRelative(clean);
            return clean;
          }),
        )
      : null;
  const includeContent = args.includeContent ?? (!args.compact || Boolean(filterPaths));
  const files = (
    filterPaths ? request.files.filter((f) => filterPaths.has(f.path)) : request.files
  ).map((f) =>
    includeContent
      ? f
      : {
          path: f.path,
          kind: f.kind,
          bytes: f.bytes,
          sha256: f.sha256,
          lineCount: typeof f.content === 'string' ? f.content.split(/\r?\n/).length : 0,
        },
  );
  const responseContract = buildAuthoritativeResponseContract(request);
  if (filterPaths && !args.compact) {
    const foundPaths = new Set(files.map((f) => f.path));
    const missingPaths = [...filterPaths].filter((p) => !foundPaths.has(p));
    return {
      runId: grant.runId,
      requestId: request.requestId,
      version: request.version,
      responseContract,
      files,
      ...(missingPaths.length ? { missingPaths } : {}),
      workflowSummary: { surgicalEditsSupported: true, guidanceTool: 'get_workflow' },
    };
  }
  if (args.compact) {
    const projectOrientation = summarizeProjectOrientation(
      request.files,
      request.projectMetadata,
      request.brief,
      request.mustPreserve,
    );
    return {
      runId: grant.runId,
      requestId: request.requestId,
      version: request.version,
      adapter: request.adapter,
      brief: request.brief,
      mustPreserve: request.mustPreserve,
      workflowProfile: request.workflowProfile ?? 'ui',
      ...(projectOrientation ? { projectOrientation } : {}),
      ...(request.workflowAnalysis
        ? {
            workflowAnalysis: summarizeWorkflowAnalysis(
              request.workflowProfile ?? 'ui',
              request.workflowAnalysis,
            ),
          }
        : {}),
      editPolicy: grant.editPolicy,
      limits: grant.limits,
      boundary: request.boundary,
      responseContract,
      references: (request.images ?? []).map(({ id, pointer }) => ({ id, pointer })),
      guidanceIds: (request.guidance ?? []).map(({ id }) => id),
      files,
      workflowSummary: { surgicalEditsSupported: true, guidanceTool: 'get_workflow' },
    };
  }
  const workflowModules = discoverWorkflowModules({
    detectedModules: request.projectMetadata?.detectedModules ?? null,
    stack: request.stack ?? 'static-public-v1',
    hasRun: true,
  });
  let specProject = null;
  let specBrief = request.brief ?? '';
  try {
    const row = await Ledger.open(args.stateDir);
    try {
      const spec = row.getRun(grant.runId)?.spec;
      specProject = spec?.project ?? null;
      specBrief = specBrief || spec?.brief || '';
    } finally {
      row.close();
    }
  } catch {}
  const [skillsInfo, designGuideRef] = await Promise.all([
    listSkillsForMcp({ stateDir: args.stateDir, project: specProject }).catch(() => ({
      skills: [],
    })),
    resolveDesignGuideRef({ project: specProject, brief: specBrief }).catch(() => null),
  ]);
  const workflowSummary = {
    profile: request.workflowProfile ?? 'ui',
    requiredSteps: ['get_run_context', 'validate_proposal', 'submit_revision'],
    optionalTools: [
      'list_skills',
      'get_skill_guidance',
      'audit_ui_quality',
      'check_proposal',
      'read_check_screenshot',
      'check_color_contrast',
      'get_workflow',
      'get_project_map',
      'search_project',
      'list_project_files',
      'read_file_range',
    ],
    surgicalEditsSupported: true,
    workflowModules,
    activeModules: workflowModules.activeModules ?? [],
    libraryRecipes: workflowModules.libraryRecipes ?? [],
    availableSkills: (skillsInfo.skills ?? []).slice(0, 16).map((skill) => ({
      id: skill.id,
      name: skill.name,
      scope: skill.scope,
      trigger: skill.trigger,
    })),
    ...(designGuideRef ? { designGuideRef } : {}),
  };
  if (includeContent && !filterPaths)
    return Object.defineProperty({ ...request, files }, 'workflowSummary', {
      value: { ...workflowSummary, responseContract },
      enumerable: false,
      configurable: true,
    });
  return { ...request, responseContract, files, workflowSummary };
}

export async function readGrantedFile(args) {
  const { request, grant, authorize } = await grantedPacket(args, 'read_granted_file');
  const target = normalizeRequestedPath(args.path);
  safeRelative(target);
  if (!grant.readablePaths.includes(target)) throw Error('Path is not readable under this grant');
  const file = request.files.find((f) => f.path === target);
  if (!file) throw Error('File unavailable in granted snapshot');
  if (args.sha256 !== undefined && args.sha256 !== file.sha256) throw Error('Stale file hash');
  await authorize();
  return { path: file.path, sha256: file.sha256, content: file.content };
}

export async function readGrantedImage(args) {
  args.signal?.throwIfAborted();
  const { request, packetPath, grant, authorize } = await grantedPacket(args, 'read_granted_image');
  if (!grant.images.includes(args.imageId)) throw Error('Image attachment was not granted');
  const attachment = request.images.find((i) => i.id === args.imageId);
  if (!attachment) throw Error('Image attachment unavailable');
  safeRelative(attachment.pointer);
  const bytes = await readBounded(
    path.join(packetPath, attachment.pointer),
    12 * 1024 * 1024,
  );
  if (sha256(bytes) !== attachment.sha256) throw Error('Image identity changed');
  await authorize();
  args.signal?.throwIfAborted();
  if (args.region === undefined)
    return { mimeType: attachment.mimeType, data: bytes.toString('base64') };
  const crop = await cropReference({
    bytes,
    mimeType: attachment.mimeType,
    region: args.region,
    signal: args.signal,
  });
  args.signal?.throwIfAborted();
  await grantedPacket(args, 'read_granted_image');
  await authorize();
  return { mimeType: crop.mimeType, data: crop.bytes.toString('base64') };
}

export function grantedRunResult(run) {
  return {
    id: run.id,
    status: run.status,
    revisionId: run.revisionId,
    checks: run.checks,
    error: run.error,
    integrity: run.integrity,
    busy: run.integrity === 'deferred-while-owner-active',
    executionMode: 'external-client',
    usage: null,
    cost: null,
  };
}

async function resolveSubmittedProposal(args, grant, request) {
  if (args.proposal !== undefined) return args.proposal;
  if (args.useLastValidated === true) {
    const cached = await readJson(
      path.join(args.stateDir, 'mcp-inputs', `last-validated-${grant.runId}.json`),
    ).catch(() => null);
    if (
      cached &&
      cached.runId === grant.runId &&
      cached.requestId === request.requestId &&
      cached.proposal
    ) {
      return cached.proposal;
    }
    throw Error(
      'No cached validated proposal matches this run and requestId. Run validate_proposal first or pass proposal directly.',
    );
  }
  throw Error('Provide proposal or set useLastValidated: true after running validate_proposal.');
}

export async function submitGrantedRevision(args) {
  const { grant, request, authorize: verifyAuthorization } = await grantedPacket(args, 'submit_revision');
  if (grant.directEditScope && args.studioAttached !== true)
    throw Error('Live submissions require an attached Studio client. Load the exact project server named in the Studio task prompt and reopen your client.');
  await verifyAuthorization();
  const authorize = () => guardSubmission(args.stateDir, grant, args.signal);
  const rawProposal = await resolveSubmittedProposal(args, grant, request);
  const { proposal, notes } = normalizeProposalInput(rawProposal, request);
  assertDirectProposal(grant, proposal);
  await authorize();
  await saveModelNotes({ stateDir: args.stateDir, runId: grant.runId, proposal, notes });
  const directory = await privateDirectory(args.stateDir, path.join(args.stateDir, 'mcp-inputs'));
  const response = path.join(directory, randomUUID() + '.json');
  await jsonArtifact(response, proposal, args.stateDir);
  await authorize();
  const submit = () =>
    resumeRun({ stateDir: args.stateDir, runId: grant.runId, response, authorize });
  // Always retry brief ledger owner contention (e.g. concurrent Studio statusRun polling),
  // while authorization/revocation/expiry errors still fail immediately.
  return retryOwner(submit, args.signal);
}

export async function getGrantedMap(args) {
  const { request, artifacts, authorize } = await grantedSnapshot(args, 'get_project_map');
  const record = artifacts.filter((a) => a.role === 'project-map' && a.valid).at(-1);
  const map = record ? await readJson(record.path) : buildProjectMap(request.files);
  await authorize();
  return queryProjectMap(map, args.query ?? '', args.limit ?? 30);
}
