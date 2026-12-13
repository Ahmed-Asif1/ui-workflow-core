/** Useful, bounded feedback from approved local checks; no raw log/path disclosure. */
import { hasPossibleSecret } from './sensitive-content.mjs';
export function safeDiagnosticMessage(value) {
  const text = String(value ?? '').replace(/\x1b\[[0-9;]*m/g, '');
  if (hasPossibleSecret(text)) return 'Diagnostic omitted because it may contain a credential.';
  return text
    .replace(/https?:\/\/[^\s"'<>]+/g, '[URL]')
    .replace(/\b[A-Za-z]:[\\/][^\s"'<>]+/g, '[local path]')
    .replace(/(^|[\s"'(])\/(?:[^\s/"')]+\/)+[^\s"')]+/g, '$1[local path]')
    .slice(0, 700);
}
export function sourceDiagnostics(output, allowedPaths) {
  const raw = String(output ?? '').replace(/\x1b\[[0-9;]*m/g, '');
  const tsMatches = [
    ...raw.matchAll(/^([^\r\n(]+)\((\d{1,6}),(\d{1,6})\): error (TS\d{3,6}):?\s*([^\r\n]*)/gm),
  ]
    .map((m) => ({
      path: m[1].replaceAll('\\', '/'),
      line: Number(m[2]),
      column: Number(m[3]),
      code: m[4],
      message: safeDiagnosticMessage(m[5]),
    }))
    .filter((d) => allowedPaths.has(d.path));

  if (tsMatches.length) return tsMatches.slice(0, 20);

  // Vite 8 (Rolldown), Rollup, and esbuild file-scoped build diagnostics (safe relative paths only).
  const bundlerMatches = [];
  const seen = new Set();
  for (const m of raw.matchAll(
    /^\[([A-Z0-9_]+)\]\s+([^\r\n]+?)\s+in\s+([^\s\r\n]+)(?:\r?\n[^\r\n]*\[\s*([^\s\]:]+):(\d{1,6}):(\d{1,6})\s*\])?/gm,
  )) {
    const relPath = (m[4] || m[3]).replaceAll('\\', '/').replace(/^\.\//, '');
    if (!allowedPaths.has(relPath)) continue;
    const line = m[5] ? Number(m[5]) : null;
    const column = m[6] ? Number(m[6]) : null;
    const key = `${relPath}:${line ?? 0}:${m[1]}`;
    if (seen.has(key)) continue;
    seen.add(key);
    bundlerMatches.push({
      path: relPath,
      line,
      column,
      code: m[1],
      message: safeDiagnosticMessage(`[${m[1]}] ${m[2]}`),
    });
  }
  for (const m of raw.matchAll(
    /(?:^|\s)([^\s\r\n:()[\]]+\.[A-Za-z0-9]{1,6}):(\d{1,6}):(\d{1,6}):\s*(?:ERROR|error):\s*([^\r\n]+)/gm,
  )) {
    const relPath = m[1].replaceAll('\\', '/').replace(/^\.\//, '');
    if (!allowedPaths.has(relPath)) continue;
    const line = Number(m[2]);
    const key = `${relPath}:${line}:BUILD`;
    if (seen.has(key)) continue;
    seen.add(key);
    bundlerMatches.push({
      path: relPath,
      line,
      column: Number(m[3]),
      code: 'BUILD',
      message: safeDiagnosticMessage(m[4]),
    });
  }
  return bundlerMatches.slice(0, 20);
}

function redactIdentifierText(value) {
  if (value === null || value === undefined) return null;
  const cleaned = safeDiagnosticMessage(String(value))
    .replace(
      /\b[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b/gi,
      '[redacted-uuid]',
    )
    .replace(/\bBearer\s+[A-Za-z0-9._-]{8,}/gi, 'Bearer [redacted]')
    .replace(/\b(?:x-goog-api-key|authorization)\s*[:=]\s*\S+/gi, '[redacted-header]');
  return cleaned;
}

function finiteOrNull(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function deriveSafeErrorCode({ workspace, attempt, recovery } = {}) {
  const err = String(attempt?.error ?? workspace?.error ?? '');
  if (!err && workspace?.stage !== 'failed' && workspace?.stage !== 'interrupted') {
    if (workspace?.checks?.build === 'failed') return 'BUILD_FAILED';
    if (workspace?.checks?.layout === 'failed') return 'LAYOUT_FAILED';
    return 'NO_ERROR';
  }
  if (recovery?.sourceConflict || /changed since|source changed/i.test(err))
    return 'SOURCE_CONFLICT';
  if (/exceeds your run budget|exceeds your total token limit|budget/i.test(err))
    return 'BUDGET_EXCEEDED';
  if (/zero-priced|price-policy|pricing/i.test(err)) return 'PRICE_POLICY';
  if (/429|rate limit|cooldown/i.test(err)) return 'HTTP_RATE_LIMIT';
  if (/401|403|api key|credential|connection/i.test(err)) return 'AUTH_OR_CONNECTION';
  if (workspace?.stage === 'cancelled' || attempt?.status === 'cancelled') return 'CANCELLED';
  if (workspace?.stage === 'interrupted' || attempt?.status === 'interrupted') return 'INTERRUPTED';
  if (recovery?.unknownOutcome) return 'UNKNOWN_DISPATCH_OUTCOME';
  if (workspace?.checks?.build === 'failed') return 'BUILD_FAILED';
  if (workspace?.checks?.layout === 'failed') return 'LAYOUT_FAILED';
  return 'RUN_ERROR';
}

function summarizeDiagnosticBilling(attempt) {
  const dispatches = Array.isArray(attempt?.dispatches) ? attempt.dispatches : [];
  if (!dispatches.length) {
    return { status: 'none', costUsd: null, promptTokens: null, completionTokens: null };
  }
  const hasReserved = dispatches.some((d) => d.status === 'reserved');
  let costKnown = true;
  let tokensKnown = true;
  let costUsd = 0;
  let promptTokens = 0;
  let completionTokens = 0;
  let cachedTokens = 0;
  let hasCachedTokens = false;
  for (const d of dispatches) {
    const u = d.usage;
    if (!u || typeof u.costUsd !== 'number' || !Number.isFinite(u.costUsd)) costKnown = false;
    else costUsd += u.costUsd;
    if (
      !u ||
      typeof u.promptTokens !== 'number' ||
      !Number.isFinite(u.promptTokens) ||
      typeof u.completionTokens !== 'number' ||
      !Number.isFinite(u.completionTokens)
    ) {
      tokensKnown = false;
    } else {
      promptTokens += u.promptTokens;
      completionTokens += u.completionTokens;
    }
    if (
      u &&
      typeof u.cachedTokens === 'number' &&
      Number.isFinite(u.cachedTokens) &&
      u.cachedTokens >= 0
    ) {
      cachedTokens += u.cachedTokens;
      hasCachedTokens = true;
    }
  }
  return {
    status: hasReserved ? 'unknown-pending-dispatch' : costKnown ? 'settled' : 'usage-unknown',
    costUsd: costKnown ? Number(costUsd.toFixed(6)) : null,
    promptTokens: tokensKnown ? promptTokens : null,
    completionTokens: tokensKnown ? completionTokens : null,
    ...(hasCachedTokens ? { cachedTokens } : {}),
  };
}

/**
 * Redacted troubleshooting bundle for developer bug reports.
 * Strictly omits file paths, source code, prompts/briefs, credentials, grants, and raw provider bodies.
 */
export function buildRedactedDiagnosticExport({
  workspace = null,
  attempt = null,
  recovery = null,
  doctor = null,
  runtime = {},
} = {}) {
  const doctorChecks = Array.isArray(doctor?.checks)
    ? doctor.checks.slice(0, 20).map((c) => ({
        name: String(c.name ?? 'check').slice(0, 64),
        ok: Boolean(c.ok),
        detail: redactIdentifierText(c.detail ?? ''),
      }))
    : [];

  return {
    schemaVersion: 1,
    redacted: true,
    omittedFields: [
      'sourceCode',
      'filePaths',
      'projectName',
      'briefAndMessages',
      'credentials',
      'grantTokens',
      'rawModelBodies',
    ],
    generatedAt: new Date().toISOString(),
    runtime: {
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      packageVersion: String(runtime.packageVersion ?? '0.1.0').slice(0, 32),
      workflowVersion: String(runtime.workflowVersion ?? '1.0').slice(0, 32),
    },
    doctor: doctor
      ? {
          ok: Boolean(doctor.ok),
          checks: doctorChecks,
        }
      : { ok: null, checks: [] },
    workspace: workspace
      ? {
          stage: String(workspace.stage ?? 'idle').slice(0, 40),
          execution: String(workspace.execution ?? 'none').slice(0, 24),
          adapter: String(workspace.adapter ?? 'none').slice(0, 40),
          errorCode: deriveSafeErrorCode({ workspace, attempt, recovery }),
          safeMessage: redactIdentifierText(workspace.error),
          checks: workspace.checks
            ? {
                build: String(workspace.checks.build ?? 'not-run').slice(0, 32),
                layout: String(workspace.checks.layout ?? 'not-run').slice(0, 32),
              }
            : null,
          hasGrant: Boolean(workspace.grant),
          liveEdit: workspace.directEdit
            ? {
                state: String(workspace.directEdit.state ?? 'unknown').slice(0, 32),
                batch: finiteOrNull(workspace.directEdit.batch) ?? 1,
                revoked: Boolean(workspace.directEdit.revoked),
              }
            : null,
        }
      : null,
    provider:
      attempt || workspace?.providerId
        ? {
            providerId: String(attempt?.providerId ?? workspace?.providerId ?? 'none').slice(0, 32),
            billingMode: String(
              attempt?.billingMode ?? workspace?.request?.billingMode ?? 'unknown',
            ).slice(0, 40),
            attemptStatus: String(attempt?.status ?? 'none').slice(0, 32),
            dispatchCount: Array.isArray(attempt?.dispatches) ? attempt.dispatches.length : 0,
            configuredRunCeiling: {
              budgetUsd: finiteOrNull(attempt?.maxCostUsd ?? workspace?.request?.budgetUsd),
              maxOutputTokens: finiteOrNull(
                attempt?.maxOutputTokens ?? workspace?.request?.maxOutputTokens,
              ),
              maxModelTurns: finiteOrNull(workspace?.request?.maxModelTurns),
            },
            settledBilling: summarizeDiagnosticBilling(attempt),
          }
        : null,
    recovery: recovery
      ? {
          draftAvailable: Boolean(recovery.draftAvailable),
          canContinue: Boolean(recovery.canContinue),
          canRetry: Boolean(recovery.canRetry),
          unknownOutcome: Boolean(recovery.unknownOutcome),
          sourceConflict: Boolean(recovery.sourceConflict),
          reason: redactIdentifierText(recovery.reason),
        }
      : null,
  };
}
