/** Domain routes: workspace lifecycle, SSE telemetry, runs, jobs, grants, reviewed applications, and memory. */
import { existsSync } from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import {
  startRun,
  resumeRun,
  listRuns,
  cancelRun,
  decideRun,
  recordEvidence,
  checkRevision,
} from './runner.mjs';
import { createGrant, revokeGrant, listGrants, retryOwner } from './workflow-grants.mjs';
import { prepareRun } from './run-spec.mjs';
import { getProjectMap } from './project-analysis.mjs';
import { analyzeProject } from './project-analysis.mjs';
import { setHistoryDeleted, visibleHistory } from './studio-history.mjs';
import { dispatchWorkflowTool, localWorkflowTools } from './workflow-dispatch.mjs';
import { auditUiQualityAndSecurity } from './ui-quality-security.mjs';
import { buildSecurityReviewMarkdown, runSecurityReviewPipeline } from './security-workflow.mjs';
import { comparePngVisualDiff, verifyDesignSystemProposal } from './visual-diff.mjs';
import { exportShareableAuditReport } from './report-export.mjs';
import { buildChangeReviewSummary } from './change-review.mjs';
import { readModelNotes } from './model-notes.mjs';
import {
  prepareApplication,
  applyRevision,
  listApplications,
  rollbackApplication,
  exportReviewedGitBranch,
} from './reviewed-apply.mjs';
import { Ledger } from './ledger.mjs';
import { getProjectMemory, saveProjectMemory } from './project-memory.mjs';
import { enqueueJob, getJob, queryJobs, cancelJob, readDraftJobs } from './local-jobs.mjs';
import { readBounded, readJson, immutableFile, verifyArtifact } from './run-files.mjs';
import { isWithin, sha256, mockProposal } from './index.mjs';
import { detectProjectRemoteAndDeploy, runLocalDeployPreview } from './project-autodetect.mjs';
import { inspectGitState } from './visual-baseline.mjs';
import { body, json } from './studio-http.mjs';

export async function handleRunAndWorkspaceRoutes({
  req,
  res,
  url,
  route,
  stateDir,
  hubRoot,
  draining,
  workspace,
  clients,
  auth,
  repos,
  dispatcher,
  materialize,
  runInfo,
  artifact,
  download,
  openPreview,
  openDraftPreview,
  activeSseStreams,
}) {
  if (req.method === 'GET' && route === '/api/workflow/tools') {
    json(res, { tools: localWorkflowTools() });
    return true;
  }
  const toolRoute = route.match(/^\/api\/workflow\/tools\/([a-z_]+)$/);
  if (req.method === 'POST' && toolRoute) {
    json(res, await dispatchWorkflowTool(toolRoute[1], await body(req), { stateDir }));
    return true;
  }
  if (req.method === 'POST' && route === '/api/workspace/start') {
    json(res, await workspace.start(await body(req, 96 * 1024)), 202);
    return true;
  }

  const sseRoute = route.match(/^\/api\/workspace\/([a-f0-9]{24})\/events$/);
  if (req.method === 'GET' && sseRoute) {
    const runId = sseRoute[1];
    const record = await workspace.load(runId);
    if (!record) {
      throw Object.assign(new Error('Workspace revision unavailable'), { status: 404 });
    }
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    });
    const sendSse = (event, data) => {
      if (res.destroyed || res.writableEnded) return;
      res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    };
    const draftSummary = workspace.getDraftPreview(runId);
    if (draftSummary) draftSummary.ready = Boolean(record.trustProject);
    sendSse('snapshot', {
      apiVersion: 1,
      runId: record.runId,
      execution: record.execution,
      stage: record.stage,
      error: record.error ?? null,
      checks: record.checks ?? null,
      batchStatus: record.directEdit?.batchStatus ?? null,
      liveActivity: record.directEdit?.liveActivity ?? [],
      directEdit: record.directEdit ?? null,
      liveFeed: workspace.getLiveFeed(runId),
      draftPreview: draftSummary,
      updatedAt: Date.now(),
    });
    let closed = false;
    let unsubscribe = () => {};
    let heartbeat = null;
    const cleanup = () => {
      if (closed) return;
      closed = true;
      if (heartbeat) clearInterval(heartbeat);
      unsubscribe();
      activeSseStreams?.delete(res);
      if (!res.destroyed && !res.writableEnded) res.end();
    };
    activeSseStreams?.add(res);
    unsubscribe = workspace.subscribeRunEvents(runId, ({ event, data }) => {
      sendSse(event, data);
      if (event === 'close') cleanup();
    });
    heartbeat = setInterval(() => {
      if (!res.destroyed && !res.writableEnded) res.write(': heartbeat\n\n');
    }, 25000);
    heartbeat.unref?.();
    req.once('close', cleanup);
    res.once('close', cleanup);
    return true;
  }

  const draftJobRoute = route.match(
    /^\/api\/workspace\/([a-f0-9]{24})\/draft-checks(?:\/([a-f0-9-]{36})\/cancel)?$/,
  );
  if (draftJobRoute) {
    const [, runId, jobId] = draftJobRoute;
    if (req.method === 'GET' && !jobId) {
      json(res, await readDraftJobs({ stateDir, runId }));
      return true;
    }
    if (req.method === 'POST' && jobId) {
      await body(req, 4096);
      json(res, await dispatcher.cancelDraft({ runId, jobId }));
      return true;
    }
  }
  const workspaceRoute = route.match(
    /^\/api\/workspace\/([a-f0-9]{24})(?:\/(cancel|enable-preview|recover-draft|continue-preview|continue|retry-preview|retry|revoke-live-scope|next-live-batch|live-preview|draft-preview|recheck-live))?$/,
  );
  if (workspaceRoute) {
    const [, runId, action] = workspaceRoute;
    if (req.method === 'POST' && action === 'draft-preview') {
      await body(req, 4096);
      json(res, await openDraftPreview(runId));
      return true;
    }
    if (req.method === 'POST' && action === 'live-preview') {
      await body(req, 4096);
      const record = await workspace.load(runId);
      if (!record?.trustProject || !record.directEdit?.applicationId || !record.livePreview)
        throw Error('The published live batch preview is unavailable.');
      const receipts = await listApplications({ stateDir, runId });
      if (
        !receipts.some(
          (item) =>
            item.applicationId === record.directEdit.applicationId && item.status === 'applied',
        )
      )
        throw Error('This live batch is no longer applied.');
      json(res, await openPreview(await runInfo(runId), 'after', record.livePreview));
      return true;
    }
    if (
      req.method === 'POST' &&
      ['revoke-live-scope', 'next-live-batch', 'recheck-live'].includes(action)
    ) {
      const input = await body(req, 4096);
      if (action === 'next-live-batch' && draining)
        throw Object.assign(new Error('Studio is draining active work.'), { status: 503 });
      json(
        res,
        action === 'revoke-live-scope'
          ? await workspace.revokeLiveScope(runId)
          : action === 'recheck-live'
            ? await workspace.recheckLiveBatch(runId, { approved: input.approved })
            : await workspace.nextLiveBatch(runId),
      );
      return true;
    }
    if (req.method === 'POST' && (action === 'retry-preview' || action === 'retry')) {
      const input = await body(req, 4096);
      json(
        res,
        action === 'retry-preview'
          ? await workspace.prepareRetry(runId)
          : await workspace.retryTask(runId, input),
      );
      return true;
    }
    if (req.method === 'GET' && !workspaceRoute[2]) {
      const status = await workspace.status(runId);
      if (status.workspace && !status.workspace.checks) {
        status.workspace.checks = { build: 'not-run', layout: 'not-run' };
      }
      if (status.workspace?.execution === 'mcp') {
        const { jobs } = await readDraftJobs({ stateDir, runId, includeClientId: true });
        const connections = await clients.designConnections(status.workspace.project, runId);
        const serversByClient = new Map(
          connections.map(({ clientId, serverName }) => [clientId, serverName]),
        );
        status.draftChecks = jobs.map(({ clientId, ...job }) => {
          const serverName = serversByClient.get(clientId);
          return serverName ? { ...job, serverName } : job;
        });
        if (status.workspace.stage === 'waiting-client' || Boolean(status.workspace.directEdit)) {
          status.designConnections = connections.map(
            ({ clientName, serverName, taskAccessed }) => ({
              clientName,
              serverName,
              taskAccessed,
            }),
          );
        }
      }
      json(res, status);
      return true;
    }
    if (req.method === 'POST' && workspaceRoute[2]) {
      const input = await body(req, 4096);
      json(
        res,
        workspaceRoute[2] === 'cancel'
          ? await workspace.cancel(workspaceRoute[1])
          : workspaceRoute[2] === 'recover-draft'
            ? await workspace.recoverDraft(workspaceRoute[1], input.approved)
            : workspaceRoute[2] === 'continue-preview'
              ? await workspace.prepareContinuation(workspaceRoute[1])
              : workspaceRoute[2] === 'continue'
                ? await workspace.continueTask(workspaceRoute[1], input)
                : await workspace.enablePreview(workspaceRoute[1], input.approved),
      );
      return true;
    }
  }
  if (req.method === 'GET' && route === '/api/applications') {
    json(res, {
      applications: await listApplications({ stateDir, runId: url.searchParams.get('run') }),
    });
    return true;
  }
  if (req.method === 'POST' && route === '/api/applications/prepare') {
    const input = await body(req, 8192);
    json(
      res,
      await retryOwner(() =>
        prepareApplication({
          stateDir,
          runId: input.runId,
          revisionId: input.revisionId,
        }),
      ),
    );
    return true;
  }
  if (req.method === 'POST' && route === '/api/applications/apply') {
    const input = await body(req, 8192);
    json(
      res,
      await retryOwner(() =>
        applyRevision({
          stateDir,
          runId: input.runId,
          revisionId: input.revisionId,
          changeSetHash: input.changeSetHash,
          approved: input.approved,
        }),
      ),
    );
    return true;
  }
  const applicationRoute = route.match(/^\/api\/applications\/([a-f0-9]{64})\/rollback$/);
  if (req.method === 'POST' && applicationRoute) {
    const input = await body(req, 4096);
    json(
      res,
      await retryOwner(() =>
        rollbackApplication({
          stateDir,
          applicationId: applicationRoute[1],
          writeId: input.writeId,
          approved: input.approved,
        }),
      ),
    );
    return true;
  }
  if (req.method === 'GET' && route === '/api/runs') {
    const result = await listRuns({ stateDir }),
      ledger = await Ledger.open(stateDir);
    try {
      result.runs = (await visibleHistory({ stateDir, runs: result.runs })).map((run) => {
        const spec = ledger.getRun(run.id).spec;
        const verification =
          [
            'work/ui-design-studio/.verification',
            'work/studio-mcp-verification',
            'output/verification',
          ].some((folder) => isWithin(path.join(hubRoot, folder), spec.project)) ||
          /^(?:pilot-summary|graphify-pilot|graph-cancel)-[0-9]+$/.test(spec.requestKey);
        const category = verification
          ? 'verification'
          : spec.mode === 'mock'
            ? 'sample'
            : 'project';
        return {
          ...run,
          category,
          title: spec.project ? path.basename(spec.project) : run.requestKey,
          brief: String(spec.brief ?? '').slice(0, 160),
        };
      });
    } finally {
      ledger.close();
    }
    json(res, result);
    return true;
  }
  if (req.method === 'GET' && route === '/api/memory') {
    json(res, await getProjectMemory({ stateDir, project: url.searchParams.get('project') }));
    return true;
  }
  if (req.method === 'POST' && route === '/api/memory') {
    const input = await body(req, 20 * 1024);
    json(
      res,
      await saveProjectMemory({
        stateDir,
        project: input.project,
        content: input.content,
        expectedVersion: input.expectedVersion,
      }),
    );
    return true;
  }
  if (req.method === 'GET' && route === '/api/jobs') {
    json(
      res,
      await queryJobs({
        stateDir,
        status: url.searchParams.get('status') || undefined,
        query: url.searchParams.get('query') ?? '',
      }),
    );
    return true;
  }
  const jobRoute = route.match(/^\/api\/jobs\/([a-f0-9-]{36})(?:\/(cancel))?$/);
  if (jobRoute) {
    if (req.method === 'GET' && !jobRoute[2]) {
      json(res, await getJob({ stateDir, jobId: jobRoute[1] }));
      return true;
    }
    if (req.method === 'POST' && jobRoute[2] === 'cancel') {
      await body(req);
      json(res, await cancelJob({ stateDir, jobId: jobRoute[1] }));
      return true;
    }
  }
  if (req.method === 'POST' && route === '/api/jobs') {
    const input = await body(req);
    let payload;
    if (input.kind === 'start') {
      const spec = await materialize(input.spec, input.memoryVersion);
      if (
        input.expectedInputHash !== undefined &&
        (await prepareRun(spec, { stateDir, baseDir: hubRoot })).inputHash !==
          input.expectedInputHash
      )
        throw Object.assign(
          new Error('Context changed after your check. Check the project again before queuing it.'),
          { status: 409, code: 'PREFLIGHT_CHANGED' },
        );
      payload = { spec, expectedInputHash: input.expectedInputHash };
    } else if (input.kind === 'resume') {
      await runInfo(input.runId);
      payload = { runId: input.runId };
      if (input.responseText !== undefined) {
        if (
          typeof input.responseText !== 'string' ||
          Buffer.byteLength(input.responseText) > 512 * 1024
        )
          throw new Error('Response exceeds 512 KiB');
        const response = path.join(
          stateDir,
          'studio-inputs',
          `resume-${sha256(input.runId + input.responseText)}.json`,
        );
        try {
          await immutableFile(response, Buffer.from(input.responseText), stateDir);
        } catch (error) {
          if (
            error.code !== 'EEXIST' ||
            sha256(await readBounded(response)) !== sha256(Buffer.from(input.responseText))
          )
            throw error;
        }
        payload.response = response;
      }
    } else throw new Error('Only start and resume jobs are supported');
    const job = await enqueueJob({
      stateDir,
      kind: input.kind,
      idempotencyKey: input.operationId,
      payload,
    });
    dispatcher.tick().catch((error) => {
      dispatcher.lastError = error.message;
    });
    json(res, job, 202);
    return true;
  }
  if (req.method === 'POST' && route === '/api/preflight') {
    const input = await body(req),
      spec = await materialize(input.spec, input.memoryVersion),
      p = await prepareRun(spec, { stateDir, baseDir: hubRoot });
    if (spec.mode === 'mock') mockProposal(p.request);
    json(res, {
      adapter: p.spec.adapter,
      files: p.request.files.length,
      assets: p.request.files.filter((f) => f.kind === 'asset').length,
      contextBytes: Buffer.byteLength(JSON.stringify(p.request)),
      inputHash: p.inputHash,
      sourceFingerprint: p.sourceFingerprint,
      references: p.request.references.length,
      omissions: p.omissions,
      mode: p.spec.mode,
      preservedBehaviors: p.spec.mustPreserve,
      memoryVersion: input.memoryVersion ?? 0,
    });
    return true;
  }
  if (req.method === 'POST' && route === '/api/runs') {
    const input = await body(req),
      spec = await materialize(input.spec, input.memoryVersion);
    if (
      input.expectedInputHash !== undefined &&
      (await prepareRun(spec, { stateDir, baseDir: hubRoot })).inputHash !== input.expectedInputHash
    )
      throw Object.assign(
        new Error(
          'The project or selected context changed after your check. Check the project again before starting.',
        ),
        { status: 409, code: 'PREFLIGHT_CHANGED' },
      );
    json(res, await startRun({ stateDir, spec, baseDir: hubRoot }));
    return true;
  }
  const screenshotRoute = route.match(
    /^\/api\/runs\/([a-f0-9]{24})\/screenshot\/(before|after)\/([a-z0-9-]+)$/,
  );
  if (req.method === 'GET' && screenshotRoute) {
    const [, runId, variant, shotName] = screenshotRoute;
    const readLayoutShots = async (targetRunId) => {
      try {
        const ws = await readJson(path.join(stateDir, 'workspace-runs', `${targetRunId}.json`));
        if (Array.isArray(ws?.layout?.screenshots) && ws.layout.screenshots.length) {
          return { ws, shots: ws.layout.screenshots };
        }
        if (
          typeof ws?.layout?.reportPath === 'string' &&
          isWithin(stateDir, ws.layout.reportPath)
        ) {
          const saved = await readJson(ws.layout.reportPath);
          if (Array.isArray(saved?.screenshots)) return { ws, shots: saved.screenshots };
        }
        return { ws, shots: [] };
      } catch {
        return { ws: null, shots: [] };
      }
    };
    const current = await readLayoutShots(runId);
    let shots = current.shots;
    if (
      variant === 'before' &&
      current.ws?.parentRunId &&
      /^[a-f0-9]{24}$/.test(current.ws.parentRunId)
    ) {
      const parent = await readLayoutShots(current.ws.parentRunId);
      if (parent.shots.length) shots = parent.shots;
    }
    const found = shots.find((s) => s?.name === shotName && typeof s?.path === 'string');
    if (!found || !isWithin(stateDir, found.path)) {
      throw Object.assign(new Error('Requested screenshot is unavailable.'), { status: 404 });
    }
    const bytes = await readBounded(found.path, 16 * 1024 * 1024);
    if (typeof found.sha256 === 'string' && sha256(bytes) !== found.sha256) {
      throw Object.assign(new Error('Recorded screenshot integrity changed.'), { status: 409 });
    }
    res.writeHead(200, {
      'content-type': 'image/png',
      'cache-control': 'private, max-age=120',
    });
    res.end(bytes);
    return true;
  }
  const match = route.match(
    /^\/api\/runs\/([a-f0-9]{24})(?:\/(resume|cancel|decision|evidence|preview|download|content|grants|revoke|check|analysis|project-map|delete|restore|export-branch|export-report|security-review|visual-diff|ship-status|pr-status|push-pr|deploy-preview))?$/,
  );
  if (match) {
    const [, runId, action] = match,
      run = await runInfo(runId);
    if (req.method === 'GET' && !action) {
      json(res, run);
      return true;
    }
    if (req.method === 'GET' && action === 'download') {
      await download(run, url.searchParams.get('kind'), res);
      return true;
    }
    if (req.method === 'GET' && action === 'project-map') {
      json(res, await getProjectMap({ stateDir, runId }));
      return true;
    }
    if (req.method === 'GET' && action === 'ship-status') {
      const [detected, git, creds] = await Promise.all([
        detectProjectRemoteAndDeploy(run.project).catch(() => ({
          github: null,
          gitlab: null,
          remote: null,
          deployProviders: [],
        })),
        inspectGitState(run.project).catch(() => ({ isRepo: false })),
        auth?.resolveActiveCredentials?.().catch(() => null),
      ]);
      const suggestedBranch = `studio/review-${runId.slice(0, 8)}`;
      json(res, {
        project: run.project,
        git,
        remote: detected.remote ?? null,
        github: detected.github ?? null,
        gitlab: detected.gitlab ?? null,
        accountConnected: Boolean(
          creds && detected.remote && creds.provider === detected.remote.provider,
        ),
        accountProvider: creds?.provider ?? null,
        accountUsername: creds?.username ?? null,
        suggestedBranch,
        deployProviders: detected.deployProviders ?? [],
      });
      return true;
    }
    if (req.method === 'GET' && action === 'pr-status') {
      const branchName = url.searchParams.get('branch') ?? '';
      const prParam = url.searchParams.get('pr');
      const prNumber = prParam && /^\d+$/.test(prParam) ? Number(prParam) : null;
      if (!repos) {
        json(res, { previewUrl: null, state: 'pending' });
        return true;
      }
      json(
        res,
        await repos.getPullRequestPreviewStatus({
          projectDir: run.project,
          branchName,
          prNumber,
        }),
      );
      return true;
    }
    if (req.method === 'GET' && action === 'visual-diff') {
      const thresholdParam = Number(url.searchParams.get('threshold'));
      const threshold = Number.isFinite(thresholdParam)
        ? Math.max(0.02, Math.min(0.4, thresholdParam))
        : 0.1;
      const strictParam = url.searchParams.get('strict') === '1';
      const readShots = async (targetId) => {
        try {
          const ws = await readJson(path.join(stateDir, 'workspace-runs', `${targetId}.json`));
          if (Array.isArray(ws?.layout?.screenshots) && ws.layout.screenshots.length) {
            return { ws, shots: ws.layout.screenshots };
          }
          if (
            typeof ws?.layout?.reportPath === 'string' &&
            isWithin(stateDir, ws.layout.reportPath)
          ) {
            const saved = await readJson(ws.layout.reportPath);
            if (Array.isArray(saved?.screenshots)) return { ws, shots: saved.screenshots };
          }
          return { ws, shots: [] };
        } catch {
          return { ws: null, shots: [] };
        }
      };
      const current = await readShots(runId);
      const parentRunId =
        current.ws?.parentRunId && /^[a-f0-9]{24}$/.test(current.ws.parentRunId)
          ? current.ws.parentRunId
          : null;
      const parent = parentRunId ? await readShots(parentRunId) : { ws: null, shots: [] };
      const beforeByName = new Map(parent.shots.map((s) => [s.name, s]));
      const viewports = [];
      let maxMismatchPercentage = 0;
      let totalBoundingBoxes = 0;
      for (const afterShot of current.shots) {
        if (!afterShot?.name || !afterShot?.path || !isWithin(stateDir, afterShot.path)) continue;
        const hasDistinctBefore =
          beforeByName.has(afterShot.name) &&
          isWithin(stateDir, beforeByName.get(afterShot.name).path);
        const beforeShot = hasDistinctBefore ? beforeByName.get(afterShot.name) : afterShot;
        try {
          const [beforeBytes, afterBytes] = await Promise.all([
            readBounded(beforeShot.path, 16 * 1024 * 1024),
            readBounded(afterShot.path, 16 * 1024 * 1024),
          ]);
          const diff = await comparePngVisualDiff({
            beforePngBytes: beforeBytes,
            afterPngBytes: afterBytes,
            threshold,
          });
          if (diff.mismatchPercentage > maxMismatchPercentage) {
            maxMismatchPercentage = diff.mismatchPercentage;
          }
          totalBoundingBoxes += diff.boundingBoxes.length;
          viewports.push({
            name: afterShot.name,
            hasDistinctBefore,
            beforeUrl: `/api/runs/${runId}/screenshot/before/${encodeURIComponent(afterShot.name)}`,
            afterUrl: `/api/runs/${runId}/screenshot/after/${encodeURIComponent(afterShot.name)}`,
            ...diff,
          });
        } catch {
          // Skip unreadable screenshot
        }
      }
      let designSystemLock = null;
      try {
        const proposalArtifact = run.artifacts.filter((a) => a.role === 'proposal').at(-1);
        if (proposalArtifact && (await verifyArtifact(proposalArtifact, stateDir))) {
          const proposal = await readJson(proposalArtifact.path);
          designSystemLock = {
            strict: strictParam,
            filesScanned: Array.isArray(proposal?.changes) ? proposal.changes.length : 0,
            ...verifyDesignSystemProposal(proposal, { strict: strictParam }),
          };
        }
      } catch {}
      json(res, {
        runId,
        parentRunId,
        threshold,
        status:
          viewports.length > 0
            ? maxMismatchPercentage === 0
              ? 'identical'
              : 'diff-detected'
            : 'no-screenshots',
        maxMismatchPercentage,
        totalBoundingBoxes,
        viewports,
        summary:
          viewports.length === 0
            ? 'No local preview screenshots captured for this run yet.'
            : maxMismatchPercentage === 0
              ? `${viewports.length} viewport(s) compared (0% perceptual diff).`
              : `${viewports.length} viewport(s) compared · max ${maxMismatchPercentage}% pixel shift across ${totalBoundingBoxes} bounding box(es).`,
        designSystemLock,
      });
      return true;
    }
    if (req.method === 'GET' && action === 'content') {
      const historical = run.status === 'invalidated' && !!run.revisionId;
      async function contentArtifact(role) {
        if (!historical) return artifact(run, role);
        const retained = run.artifacts.filter((item) => item.role === role).at(-1);
        if (!retained || !(await verifyArtifact(retained, stateDir)))
          throw Object.assign(new Error('The recorded revision content is missing or changed.'), {
            status: 409,
          });
        return retained;
      }
      const packet = await contentArtifact('packet');
      const request = await readJson(path.join(packet.path, 'request.json'));
      let proposal = null,
        diff = '';
      const p = run.artifacts
        .filter((a) => a.role === 'proposal' && (historical || a.valid))
        .at(-1);
      if (p) {
        proposal = await readJson((await contentArtifact('proposal')).path);
        if (proposal.requestId !== request.requestId)
          throw Object.assign(
            new Error('The recorded proposal does not match its source snapshot.'),
            { status: 409 },
          );
      }
      if (run.exportDirectory)
        diff = (
          await readBounded(path.join((await contentArtifact('export')).path, 'changes.patch'))
        ).toString('utf8');
      let securityAndCraftAudit = null;
      let reviewSummary = null;
      let designSystemLock = null;
      if (proposal?.changes?.length) {
        designSystemLock = {
          strict: false,
          filesScanned: proposal.changes.length,
          ...verifyDesignSystemProposal(proposal, { strict: false }),
        };
        const patchedMap = new Map(
          (request.files ?? [])
            .filter((f) => typeof f.content === 'string')
            .map((f) => [f.path, { path: f.path, kind: f.kind ?? 'text', content: f.content }]),
        );
        for (const ch of proposal.changes) {
          if (ch.operation === 'delete') patchedMap.delete(ch.path);
          else if (typeof ch.content === 'string' && ch.encoding !== 'base64') {
            patchedMap.set(ch.path, { path: ch.path, kind: 'text', content: ch.content });
          }
        }
        let layoutReport = null;
        let buildCheck = null;
        try {
          const ws = await readJson(path.join(stateDir, 'workspace-runs', runId + '.json'));
          layoutReport = ws?.layout ?? null;
          if (ws?.checks?.build && ws.checks.build !== 'not-run') {
            buildCheck = { status: ws.checks.build };
          }
        } catch {}
        securityAndCraftAudit = await auditUiQualityAndSecurity({
          files: [...patchedMap.values()],
          stack: request.stack ?? run.adapter ?? null,
          framework:
            request.projectMetadata?.framework ??
            request.projectMetadata?.detectedModules?.framework ??
            null,
          layoutReport,
          buildCheck,
          mustPreserve: request.mustPreserve ?? [],
        }).catch(() => null);
        reviewSummary = buildChangeReviewSummary({
          request,
          proposal,
          audit: securityAndCraftAudit,
        });
      }
      json(res, {
        request,
        proposal,
        diff,
        ...(historical ? { historical: true } : {}),
        modelNotes: await readModelNotes({ stateDir, runId, proposal }),
        ...(reviewSummary ? { reviewSummary } : {}),
        ...(securityAndCraftAudit ? { securityAndCraftAudit } : {}),
        ...(designSystemLock ? { designSystemLock } : {}),
      });
      return true;
    }
    if (req.method === 'POST') {
      const input = await body(req);
      if (action === 'delete' || action === 'restore') {
        if (action === 'delete' && input.approved !== true)
          throw new Error(
            'Confirm deletion of this chat from History. Recovery records are retained.',
          );
        const active =
          workspace.running.has(runId) ||
          run.status === 'running' ||
          run.providerAttempts.some((attempt) => ['preparing', 'running'].includes(attempt.status));
        json(
          res,
          await setHistoryDeleted({ stateDir, runId, deleted: action === 'delete', active }),
        );
        return true;
      }
      if (action === 'security-review') {
        const exportCandidates = run.exportDirectory
          ? [
              path.join(run.exportDirectory, 'project'),
              path.join(run.exportDirectory, 'site'),
              run.exportDirectory,
            ]
          : [];
        const scanDir = exportCandidates.find((dir) => existsSync(dir)) ?? run.project;
        let changedPaths = [];
        try {
          const proposalArtifact = run.artifacts
            .filter((a) => a.role === 'proposal' && a.valid)
            .at(-1);
          if (proposalArtifact) {
            const prop = await readJson(proposalArtifact.path);
            changedPaths = (prop?.changes ?? []).map((c) => c.path).filter(Boolean);
          }
        } catch {}
        const report = await runSecurityReviewPipeline({
          projectDir: scanDir,
          changedPaths,
          hubRoot,
        });
        json(res, {
          ...report,
          markdown: buildSecurityReviewMarkdown(report, {
            title: `Studio Security & UI Review (${run.title || runId.slice(0, 8)})`,
          }),
        });
        return true;
      }
      if (action === 'analysis') {
        json(
          res,
          await analyzeProject({
            stateDir,
            runId,
            hubRoot,
            expectedInputHash: input.expectedInputHash,
          }),
        );
        return true;
      }
      if (action === 'grants') {
        json(
          res,
          await createGrant({ stateDir, runId, expectedInputHash: input.expectedInputHash }),
        );
        return true;
      }
      if (action === 'revoke') {
        const targetId = input?.runId ?? input?.grantId ?? runId;
        if (
          !(await listGrants({ stateDir, runId })).some(
            (g) => g.id === targetId || g.runId === runId,
          )
        )
          throw new Error('Grant does not belong to this run');
        json(res, await revokeGrant({ stateDir, runId, grantId: targetId }));
        return true;
      }
      if (action === 'check') {
        json(
          res,
          await checkRevision({
            stateDir,
            runId,
            revisionId: input.revisionId,
            approved: input.approved,
          }),
        );
        return true;
      }
      if (action === 'cancel') {
        json(res, await cancelRun({ stateDir, runId }));
        return true;
      }
      if (action === 'decision') {
        json(
          res,
          await decideRun({
            stateDir,
            runId,
            revisionId: input.revisionId,
            decision: input.decision,
            reason: input.reason,
          }),
        );
        return true;
      }
      if (action === 'preview') {
        json(res, await openPreview(run, input.variant));
        return true;
      }
      if (action === 'export-branch') {
        json(
          res,
          await exportReviewedGitBranch({
            stateDir,
            runId,
            revisionId: input.revisionId,
            branchName: input.branchName,
            approved: input.approved,
          }),
        );
        return true;
      }
      if (action === 'push-pr') {
        if (input.approved !== true) {
          throw Object.assign(
            new Error('Confirm before pushing a review branch and opening a pull request.'),
            { status: 403, code: 'SHIP_APPROVAL_REQUIRED' },
          );
        }
        if (!repos) {
          throw Object.assign(
            new Error('Repository helper is unavailable in this Studio session.'),
            {
              status: 503,
            },
          );
        }
        const desiredBranch =
          typeof input.branchName === 'string' && input.branchName.trim()
            ? input.branchName.trim()
            : `studio/review-${runId.slice(0, 8)}`;
        let exportedBranch = null;
        if (input.skipExport !== true) {
          exportedBranch = await exportReviewedGitBranch({
            stateDir,
            runId,
            revisionId: input.revisionId ?? run.revisionId,
            branchName: desiredBranch,
            approved: true,
          });
        }
        const pushed = await repos.pushBranchAndOpenPr({
          projectDir: run.project,
          branchName: exportedBranch?.branchName ?? desiredBranch,
          baseBranch: typeof input.baseBranch === 'string' ? input.baseBranch.trim() : '',
          title:
            typeof input.title === 'string' && input.title.trim()
              ? input.title.trim()
              : `UI Studio update (${path.basename(run.project || 'project')})`,
          bodyText:
            typeof input.bodyText === 'string' && input.bodyText.trim()
              ? input.bodyText.trim()
              : 'Reviewed UI changes applied and exported from local UI Design Studio.',
          approved: true,
        });
        json(res, {
          ...pushed,
          exportedCommit: exportedBranch?.commit ?? null,
        });
        return true;
      }
      if (action === 'deploy-preview') {
        if (input.approved !== true) {
          throw Object.assign(
            new Error('Confirm before deploying a preview with your local deploy CLI.'),
            { status: 403, code: 'DEPLOY_APPROVAL_REQUIRED' },
          );
        }
        const deployed = await runLocalDeployPreview({
          projectDir: run.project,
          provider: typeof input.provider === 'string' ? input.provider : 'vercel',
          approved: true,
        });
        json(res, deployed);
        return true;
      }
      if (action === 'export-report') {
        const historical = run.status === 'invalidated' && !!run.revisionId;
        async function reportArtifact(role) {
          if (!historical) return await artifact(run, role);
          const retained = run.artifacts.filter((item) => item.role === role).at(-1);
          if (!retained || !(await verifyArtifact(retained, stateDir)))
            throw Object.assign(new Error('The recorded revision content is missing or changed.'), {
              status: 409,
            });
          return retained;
        }
        const packet = await reportArtifact('packet');
        const request = await readJson(path.join(packet.path, 'request.json'));
        const proposalArtifact = run.artifacts
          .filter((a) => a.role === 'proposal' && (historical || a.valid))
          .at(-1);
        let proposal = null;
        if (proposalArtifact && (await verifyArtifact(proposalArtifact, stateDir))) {
          const parsedProposal = await readJson(proposalArtifact.path);
          if (parsedProposal?.requestId === request.requestId) proposal = parsedProposal;
        }
        const beforeFiles = (request.files ?? [])
          .filter((f) => typeof f.content === 'string')
          .map((f) => ({ path: f.path, kind: f.kind ?? 'text', content: f.content }));
        const patchedMap = new Map(beforeFiles.map((f) => [f.path, f]));
        for (const ch of proposal?.changes ?? []) {
          if (ch.operation === 'delete') patchedMap.delete(ch.path);
          else if (typeof ch.content === 'string' && ch.encoding !== 'base64') {
            patchedMap.set(ch.path, { path: ch.path, kind: 'text', content: ch.content });
          }
        }
        const readLayoutScreenshots = async (layout) => {
          if (Array.isArray(layout?.screenshots) && layout.screenshots.length) {
            return layout.screenshots;
          }
          if (typeof layout?.reportPath === 'string' && isWithin(stateDir, layout.reportPath)) {
            try {
              const savedReport = await readJson(layout.reportPath);
              if (Array.isArray(savedReport?.screenshots)) return savedReport.screenshots;
            } catch {}
          }
          return [];
        };
        let layoutReport = null;
        let buildCheck = null;
        let screenshots = [];
        let beforeScreenshots = [];
        try {
          const ws = await readJson(path.join(stateDir, 'workspace-runs', runId + '.json'));
          layoutReport = ws?.layout ?? null;
          if (ws?.checks?.build && ws.checks.build !== 'not-run') {
            buildCheck = { status: ws.checks.build };
          }
          screenshots = await readLayoutScreenshots(ws?.layout);
          if (ws?.parentRunId) {
            try {
              const parentWs = await readJson(
                path.join(stateDir, 'workspace-runs', ws.parentRunId + '.json'),
              );
              beforeScreenshots = await readLayoutScreenshots(parentWs?.layout);
            } catch {}
          }
        } catch {}
        const framework =
          request.projectMetadata?.framework ??
          request.projectMetadata?.detectedModules?.framework ??
          null;
        const stack = request.stack ?? run.adapter ?? null;
        const beforeReport = await auditUiQualityAndSecurity({
          files: beforeFiles,
          stack,
          framework,
          mustPreserve: request.mustPreserve ?? [],
        });
        const afterReport = await auditUiQualityAndSecurity({
          files: [...patchedMap.values()],
          stack,
          framework,
          layoutReport,
          buildCheck,
          mustPreserve: request.mustPreserve ?? [],
        });
        const outDir = path.join(stateDir, 'reports', `${runId}-${Date.now()}`);
        const exported = await exportShareableAuditReport({
          report: afterReport,
          beforeReport,
          outDir,
          projectLabel: path.basename(run.project || 'project') || 'project',
          screenshots,
          beforeScreenshots,
          embedScreenshots: true,
        });
        const [reportHtml, prMarkdown] = await Promise.all([
          readBounded(exported.htmlPath, 24 * 1024 * 1024).then((b) => b.toString('utf8')),
          readBounded(exported.mdPath, 512 * 1024).then((b) => b.toString('utf8')),
        ]);
        json(res, {
          reportHtml,
          prMarkdown,
          delta: exported.delta,
          score: afterReport.score,
          status: afterReport.status,
          signals: afterReport.signals ?? null,
          embeddedScreenshots: exported.screenshotsCopied ?? 0,
        });
        return true;
      }
      if (action === 'resume') {
        let response;
        if (input.responseText !== undefined) {
          if (
            typeof input.responseText !== 'string' ||
            Buffer.byteLength(input.responseText) > 512 * 1024
          )
            throw new Error('Response exceeds 512 KiB');
          response = path.join(stateDir, 'studio-inputs', `${randomUUID()}.json`);
          await immutableFile(response, Buffer.from(input.responseText), stateDir);
        }
        json(res, await resumeRun({ stateDir, runId, response }));
        return true;
      }
      if (action === 'evidence') {
        if (
          typeof input.reportText !== 'string' ||
          Buffer.byteLength(input.reportText) > 512 * 1024
        )
          throw new Error('Supply a report up to 512 KiB');
        const report = path.join(stateDir, 'studio-inputs', `${randomUUID()}.report`);
        await immutableFile(report, Buffer.from(input.reportText), stateDir);
        json(
          res,
          await recordEvidence({
            stateDir,
            runId,
            revisionId: input.revisionId,
            kind: input.kind,
            outcome: input.outcome,
            note: input.note,
            report,
          }),
        );
        return true;
      }
    }
  }
  return false;
}
