/** Bounded workflow tools; never a general shell or acceptance/application agent. */
import { ProviderError } from './providers/openrouter.mjs';
import { compactHistory } from './provider-context.mjs';
import { workflowTools, workflowToolsForRequest } from './workflow-tool-contract.mjs';
import { decodeProposalChangeArray } from './proposal-input.mjs';
import {
  DEFAULT_RUN_LIMITS,
  measureContext,
  budgetIdentity,
  reserveDispatch,
  settleDispatch,
  rejectDispatch,
  summarizeDispatchUsage,
} from './provider-budget.mjs';
export { workflowTools, workflowToolsForRequest } from './workflow-tool-contract.mjs';
const allowed = new Set(workflowTools.map((t) => t.name));
const normPath = (value) =>
  typeof value === 'string' && value.startsWith('./') && !value.startsWith('./.')
    ? value.slice(2)
    : value;
const changeList = (proposal) => {
  try {
    return decodeProposalChangeArray(proposal?.changes);
  } catch {
    return [];
  } // Canonical validation returns the safe schema diagnostic.
};
function combine(a, b) {
  if (!a || !b) return { promptTokens: null, completionTokens: null, costUsd: null };
  const sum = (k) => (a[k] == null || b[k] == null ? null : a[k] + b[k]);
  return {
    promptTokens: sum('promptTokens'),
    completionTokens: sum('completionTokens'),
    costUsd: sum('costUsd'),
  };
}
export async function runProviderAgent({
  adapter,
  apiKey,
  payload,
  request,
  executeTool,
  signal,
  maxTurns = DEFAULT_RUN_LIMITS.maxModelTurns,
  maxTools = DEFAULT_RUN_LIMITS.maxTools,
  maxToolCallsPerTurn = DEFAULT_RUN_LIMITS.maxToolCallsPerTurn,
  maxTotalTokens = 0,
  onProgress = async () => {},
  maxCostUsd,
  pricing,
  contextLength,
  maxOutputTokens = 0,
  authorize = async () => {},
  validateSubmission = async () => ({ valid: true }),
  beforeDispatch = async () => {},
  afterDispatch = async () => {},
  dispatchFinished = async () => {},
  retryRateLimits = false,
  retryToolFormatErrors = false,
  requestToolFormatRepair = async () => true,
  resumeContext,
  initialRead = [],
  onCheckpoint = async () => {},
}) {
  const preloaded = (request?.files ?? [])
    .filter((f) => typeof f?.path === 'string' && typeof f?.content === 'string')
    .map((f) => normPath(f.path));
  const history = structuredClone(resumeContext?.history ?? []),
    read = new Set([...(resumeContext?.read ?? []), ...initialRead, ...preloaded].map(normPath));
  let usage = null,
    usedTools = 0,
    completedModelTurns = 0,
    inFlight = false,
    currentTool = null;
  let consecutiveRateRejections = 0;
  let formatRepairs = 0;
  const agentStartedAt = Date.now();
  const available = request ? workflowToolsForRequest(request) : workflowTools;
  const accounting = { dispatches: [], maxCostUsd, limits: { maxTotalTokens } };
  const checkpoint = async () => {
    if (JSON.stringify(history).includes(apiKey))
      reject('credential-output', 'Context contained a credential and was discarded.');
    await onCheckpoint({ version: 1, history, read: [...read] });
  };
  const compact = (keepRecent = 8) => {
    const result = compactHistory(history, { keepRecent });
    if (result.afterBytes < result.beforeBytes)
      history.splice(0, history.length, ...result.history);
  };
  if (!Number.isInteger(maxTurns) || maxTurns < 1 || maxTurns > 1000)
    throw Error('Invalid model turn limit');
  const reject = (code, message) => {
    const error = new ProviderError(code, message);
    error.usage = usage;
    throw error;
  };
  try {
    for (let turn = 0; turn < maxTurns; turn++) {
      signal?.throwIfAborted();
      await authorize();
      await onProgress({
        phase: 'model',
        label: turn ? 'Working through the revision' : 'Understanding your project',
        turn: turn + 1,
      });
      const completionRequired = turn === maxTurns - 1;
      const tools = completionRequired
        ? available.filter((t) => t.name === 'submit_revision')
        : available;
      const turnInstruction = completionRequired
        ? 'This is the final model turn. Submit the actual revision now using submit_revision or return the proposal as JSON. Replace only files already read; do not request more tools.'
        : `Model budget: up to ${maxTurns} turns. Read necessary existing files promptly and reserve the final turn to submit the actual revision.`;
      if (measureContext(history).wireBytes > 512 * 1024) compact();
      const prepare = () =>
        adapter.prepareTurn?.({
          payload,
          history,
          tools,
          completionRequired,
          turnInstruction,
        });
      let prepared = prepare();
      let dispatchBody = prepared ?? { payload, history, tools, turnInstruction };
      let measurement = measureContext(dispatchBody);
      if (contextLength && measurement.inputTokens + maxOutputTokens > contextLength) {
        compact(0);
        prepared = prepare();
        dispatchBody = prepared ?? { payload, history, tools, turnInstruction };
        measurement = measureContext(dispatchBody);
      }
      const inputBytes = measurement.inputTokens;
      if (contextLength && inputBytes + maxOutputTokens > contextLength)
        reject(
          'context-limit',
          'The next tool turn exceeds the model context window. No further request was made.',
        );
      const allowance = pricing
        ? inputBytes * pricing.prompt + maxOutputTokens * pricing.completion + pricing.request
        : 0;
      const reservation = {
        payloadHash: budgetIdentity(dispatchBody),
        allowanceUsd: allowance,
        inputTokens: inputBytes,
        outputTokens: maxOutputTokens,
        measurement,
      };
      const localDispatch = reserveDispatch(accounting, reservation);
      await checkpoint();
      const dispatchId = await beforeDispatch(reservation);
      let reply,
        retry = false;
      try {
        await authorize();
        currentTool = null;
        inFlight = true;
        reply = await adapter.turn({
          apiKey,
          payload,
          history,
          tools,
          completionRequired,
          turnInstruction,
          signal,
          prepared,
        });
      } catch (error) {
        const rejected = error.diagnostic?.outcome === 'rejected';
        if (rejected) {
          inFlight = false;
          rejectDispatch(accounting, localDispatch.id, error.diagnostic, error.usage);
          await afterDispatch(dispatchId, error.usage, error.diagnostic);
          usage = summarizeDispatchUsage(accounting).usage;
          await checkpoint();
          consecutiveRateRejections++;
          retry =
            retryRateLimits &&
            error.diagnostic.retryable &&
            consecutiveRateRejections <= 2 &&
            turn + 1 < maxTurns;
          if (!retry) throw error;
        } else {
          if (error.diagnostic?.outcome === 'received') inFlight = false;
          // Keep per-dispatch usage separate from the aggregate attached by the outer handler.
          const dispatchUsage =
            error.code === 'http-401'
              ? { promptTokens: 0, completionTokens: 0, costUsd: 0 }
              : error.usage;
          if (dispatchUsage || error.diagnostic?.outcome === 'received') {
            settleDispatch(accounting, localDispatch.id, dispatchUsage);
            await afterDispatch(dispatchId, dispatchUsage, error.diagnostic);
          }
          const repairable =
            error.diagnostic?.httpStatus === 400 &&
            error.diagnostic?.providerCode === 'tool_use_failed' &&
            error.diagnostic?.outcome === 'received';
          if (
            !retryToolFormatErrors ||
            !repairable ||
            formatRepairs >= 2 ||
            turn + 1 >= maxTurns ||
            !(await requestToolFormatRepair())
          )
            throw error;
          formatRepairs++;
          history.push({
            role: 'user',
            content:
              'The provider rejected the last response tool-call format before any workflow tool from that response ran. Use only the currently advertised function names and valid JSON arguments. Reuse prior source reads; validate/check only changed drafts and finish with submit_revision. Do not replay unverified tool operations.',
          });
          usage = summarizeDispatchUsage(accounting).usage;
          await checkpoint();
          await onProgress({
            phase: 'repair',
            label: 'Repairing the rejected native tool-call format',
            turn: turn + 1,
          });
          retry = true;
        }
      } finally {
        await dispatchFinished(dispatchId);
      }
      if (retry) continue;
      inFlight = false;
      consecutiveRateRejections = 0;
      settleDispatch(accounting, localDispatch.id, reply.usage);
      await afterDispatch(dispatchId, reply.usage);
      usage = summarizeDispatchUsage(accounting).usage;
      completedModelTurns++;
      signal?.throwIfAborted();
      if (JSON.stringify(reply).includes(apiKey))
        reject('credential-output', 'The model returned a credential. Its output was discarded.');
      if (maxCostUsd > 0 && usage?.costUsd > maxCostUsd)
        reject(
          'budget',
          'Reported usage reached your request budget. No further model request was made.',
        );
      const calls = reply.calls ?? [];
      if (!Array.isArray(calls) || calls.length > maxToolCallsPerTurn)
        reject('tool-limit', 'The model exceeded the bounded tool-call limit.');
      if (!calls.length) {
        let proposal;
        try {
          proposal = JSON.parse(reply.text);
        } catch {
          history.push({
            role: 'user',
            content:
              'The response was not a JSON proposal. Return a valid proposal matching the supplied contract, or use the available tools to finish the work.',
          });
          await checkpoint();
          continue;
        }
        for (const change of changeList(proposal))
          if (
            typeof change?.path === 'string' &&
            change.operation !== 'create' &&
            change.beforeSha256 !== null &&
            !read.has(normPath(change.path))
          )
            reject('unread-change', 'The model attempted to replace a file before reading it.');
        const validation = await validateSubmission(proposal);
        if (validation.valid)
          return {
            proposal,
            ...summarizeDispatchUsage(accounting),
            turns: turn + 1,
            toolsUsed: usedTools,
            elapsedMs: Date.now() - agentStartedAt,
          };
        history.push({
          role: 'user',
          content: JSON.stringify({
            instruction: 'Repair the proposal using these validation diagnostics.',
            ...validation,
          }),
        });
        await checkpoint();
        continue;
      }
      history.push(reply.assistant);
      const readBeforeReply = new Set(read);
      let submitted;
      for (const call of calls) {
        if (
          !allowed.has(call.name) ||
          (completionRequired && call.name !== 'submit_revision') ||
          !call.args ||
          typeof call.args !== 'object' ||
          Array.isArray(call.args)
        )
          reject('tool-denied', 'The model requested an unavailable workflow tool.');
        currentTool = call.name;
        if (++usedTools > maxTools || Buffer.byteLength(JSON.stringify(call.args)) > 512 * 1024)
          reject('tool-limit', 'The model exceeded the tool or proposal budget.');
        if (call.name === 'check_proposal')
          for (const change of changeList(call.args))
            if (
              typeof change?.path === 'string' &&
              change.operation !== 'create' &&
              change.beforeSha256 !== null &&
              !readBeforeReply.has(normPath(change.path))
            )
              reject('unread-change', 'Read every existing file before checking a draft.');
        if (call.name === 'submit_revision') {
          for (const change of changeList(call.args))
            if (
              typeof change?.path === 'string' &&
              change.operation !== 'create' &&
              change.beforeSha256 !== null &&
              !readBeforeReply.has(normPath(change.path))
            )
              reject(
                'unread-change',
                'The model attempted to replace a file before reading it. No revision was submitted.',
              );
          signal?.throwIfAborted();
          await authorize();
          const validation = await validateSubmission(call.args);
          history.push({ role: 'tool', toolCallId: call.id, name: call.name, result: validation });
          if (validation.valid) submitted = call.args;
          continue;
        }
        signal?.throwIfAborted();
        await authorize();
        const labels = {
          read_file: 'Reading project source',
          get_project_context: 'Reviewing the brief',
          get_project_map: 'Mapping project structure',
          get_workflow: 'Reading workflow guidance',
          read_granted_image: 'Inspecting the reference image',
          read_check_screenshot: 'Reviewing the preview screenshot',
          get_run_status: 'Checking revision status',
          get_review_feedback: 'Reading your review feedback',
          get_check_results: 'Inspecting check results',
          validate_proposal: 'Validating proposed changes',
          check_proposal: 'Checking the draft locally',
          audit_ui_quality: 'Auditing UI security and craft',
          check_color_contrast: 'Checking color contrast',
        };
        await onProgress({
          phase: 'tool',
          tool: call.name,
          label: labels[call.name] ?? 'Using the selected workflow',
          turn: turn + 1,
          ...(call.name === 'read_file' && request?.files?.some((f) => f.path === call.args.path)
            ? { path: call.args.path }
            : {}),
        });
        let result;
        try {
          result = await executeTool(call.name, call.args);
        } catch (error) {
          if (error.code !== 'TOOL_INPUT_INVALID') throw error;
          const fields = Object.keys(
            available.find((t) => t.name === call.name)?.parameters?.properties ?? {},
          );
          result = {
            status: 'invalid-input',
            code: 'TOOL_INPUT_INVALID',
            message:
              'Correct the arguments to match the advertised tool schema, then retry within the approved run limits.',
            fields: (error.fields ?? []).filter((field) => fields.includes(field)).slice(0, 10),
          };
        }
        if (result?.status !== 'invalid-input' && !result?.error) {
          if (
            (call.name === 'read_file' || call.name === 'read_file_range') &&
            typeof call.args?.path === 'string'
          ) {
            read.add(normPath(call.args.path));
          } else if (call.name === 'get_project_context' && Array.isArray(result?.files)) {
            for (const file of result.files) {
              if (typeof file?.path === 'string' && typeof file?.content === 'string') {
                read.add(normPath(file.path));
              }
            }
          }
        }
        if (
          Buffer.byteLength(JSON.stringify(result)) > (result?.image ? 3 * 1024 * 1024 : 160 * 1024)
        )
          reject('tool-result-limit', 'Selected tool output exceeds the bounded context budget.');
        history.push({ role: 'tool', toolCallId: call.id, name: call.name, result });
      }
      if (submitted)
        return {
          proposal: submitted,
          ...summarizeDispatchUsage(accounting),
          turns: turn + 1,
          toolsUsed: usedTools,
          elapsedMs: Date.now() - agentStartedAt,
        };
      if (measureContext(history).wireBytes > 512 * 1024) compact();
      await checkpoint();
      const retained = measureContext(history);
      if (retained.textBytes > 2 * 1024 * 1024 || retained.wireBytes > 24 * 1024 * 1024)
        reject('context-limit', 'The model conversation reached its context byte limit.');
    }
    reject('turn-limit', 'The model reached the bounded turn limit without a revision.');
  } catch (cause) {
    let reason = 'the approved context could not be verified';
    const message = String(cause?.message ?? '');
    if (cause?.code === 'RUN_BUSY' || /owner.*busy|ledger.*busy/i.test(message))
      reason = 'Studio was busy with local work';
    else if (/expired|revoked/i.test(message))
      reason = 'the project permission expired or was revoked';
    else if (/stale|source.*changed|identity.*changed/i.test(message))
      reason = 'the project snapshot changed';
    else if (cause?.code === 'ENOENT') reason = 'a selected file or artifact was unavailable';
    else if (cause instanceof TypeError) reason = 'the model returned an invalid tool input';
    const error =
      cause instanceof ProviderError
        ? cause
        : new ProviderError(
            'workflow-interrupted',
            `${currentTool ? 'The ' + currentTool + ' tool' : 'The workflow context'} stopped because ${reason}. No further model request was made.`,
          );
    error.tool = currentTool;
    error.workflowDiagnostic = {
      stage: currentTool ? 'tool-execution' : 'context-or-dispatch',
      reason:
        cause instanceof ProviderError
          ? 'provider-or-limit'
          : cause.code === 'RUN_BUSY'
            ? 'local-contention'
            : ['ENOENT', 'EACCES', 'EPERM'].includes(cause.code)
              ? cause.code
              : 'context-unavailable',
    };
    error.completedModelTurns = completedModelTurns;
    error.usageIncomplete = inFlight;
    if (error.usage && error.usage !== usage)
      error.usage = completedModelTurns ? combine(usage, error.usage) : error.usage;
    else if (!error.usage) error.usage = usage;
    throw error;
  }
}
