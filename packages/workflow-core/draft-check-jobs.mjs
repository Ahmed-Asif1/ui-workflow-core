/** Studio owner adapter for durable, grant-bound draft checks. */
import { z } from 'zod';
import { mcpToolInputSchema } from './mcp-tool-contract.mjs';
import { enqueueDraftJob, readDraftJobs } from './local-jobs.mjs';
import { grantedSnapshot, readCheckScreenshot } from './mcp-feedback.mjs';
import {
  prepareDraftCheck,
  reserveDraftCheck,
  executeDraftCheck,
  publicDraftReport,
} from './evidence-feedback.mjs';

function draftBinding(clientId, grant) {
  return {
    clientId,
    grantId: grant.id,
    runId: grant.runId,
    inputHash: grant.inputHash,
    requestId: grant.requestId,
  };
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

export async function dispatchDraftJob(
  operation,
  input,
  { stateDir, clientId, signal, dispatcher, authorize, payloadIdentity },
) {
  if (!dispatcher) throw Error('Draft checks require an active Studio owner');
  const args = {
    ...z.object(mcpToolInputSchema(operation)).strict().parse(normalizeRunIdInput(input)),
    stateDir,
    signal,
  };
  const prepared = operation === 'start_draft_check' ? await prepareDraftCheck(args) : null;
  const context = prepared?.c ?? (await grantedSnapshot(args, 'check_proposal'));
  const scope = draftBinding(clientId, context.grant);
  const target = { stateDir, runId: scope.runId, jobId: args.jobId, scope, signal };
  await authorize();
  let result;
  if (prepared) {
    result = await enqueueDraftJob({
      ...target,
      key: args.key,
      binding: { ...scope, proposalHash: prepared.proposalHash },
      proposal: args.proposal,
      payloadIdentity,
      reserve: () => reserveDraftCheck(prepared),
    });
  } else if (operation === 'cancel_draft_check') {
    result = await dispatcher.cancelDraft(target);
  } else if (operation === 'read_check_screenshot') {
    result = {
      image: await readCheckScreenshot({
        ...args,
        loadDraftReport: async () => {
          const job = await readDraftJobs({ ...target, includeReport: true });
          if (!job.report) throw Error('Draft check has no committed screenshot evidence');
          return job.report;
        },
      }),
    };
  } else {
    const { report, ...job } = await readDraftJobs({ ...target, includeReport: !!args.jobId });
    result = report ? { ...job, result: publicDraftReport(report, true) } : job;
  }
  await context.authorize();
  await authorize();
  signal?.throwIfAborted();
  return result;
}

export async function runDraftJob({ stateDir, payload: { binding, proposal }, signal, authorize }) {
  const controller = new AbortController();
  const jobSignal = AbortSignal.any([signal, controller.signal]);
  const guard = async () => {
    jobSignal.throwIfAborted();
    await authorize();
    jobSignal.throwIfAborted();
  };
  await guard();
  const args = {
    stateDir,
    runId: binding.runId,
    grantId: binding.grantId,
    proposal,
    signal: jobSignal,
  };
  const prepared = await prepareDraftCheck(args);
  const current = {
    ...draftBinding(binding.clientId, prepared.c.grant),
    proposalHash: prepared.proposalHash,
  };
  if (Object.keys(current).some((key) => current[key] !== binding[key]))
    throw Error('Draft check authorization or input identity changed');
  // Revoke or expire a live check even when a child process is between check stages.
  const timer = setInterval(() => guard().catch((error) => controller.abort(error)), 500);
  timer.unref();
  const timeout = setTimeout(
    () => controller.abort(Error('Draft check deadline reached')),
    (prepared.c.grant.limits?.timeoutMinutes ?? 10) * 60_000,
  );
  timeout.unref();
  try {
    const report = await executeDraftCheck(prepared, { stateDir, signal: jobSignal, guard });
    await grantedSnapshot(args, 'check_proposal');
    await guard();
    return { report, authorize: guard };
  } finally {
    clearInterval(timer);
    clearTimeout(timeout);
  }
}
