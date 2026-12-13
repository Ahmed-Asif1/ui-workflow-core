/** User-selected resource policy, frozen into each consent. No credentials or source in receipts. */
import { randomUUID, createHash } from 'node:crypto';
import { ProviderError } from './providers/openrouter.mjs';

export const DEFAULT_RUN_LIMITS = Object.freeze({
  maxModelTurns: 64,
  maxTools: 512,
  maxToolCallsPerTurn: 32,
  maxDraftChecks: 24,
  timeoutMinutes: 45,
  maxTotalTokens: 0,
});
const ranges = {
  maxModelTurns: [1, 1000],
  maxTools: [1, 10000],
  maxToolCallsPerTurn: [1, 128],
  maxDraftChecks: [1, 1000],
  timeoutMinutes: [1, 1440],
  maxTotalTokens: [0, 100000000],
};
export function normalizeRunLimits(input = {}) {
  if (
    !input ||
    typeof input !== 'object' ||
    Array.isArray(input) ||
    Object.keys(input).some((key) => !Object.hasOwn(ranges, key))
  )
    throw Error('Unknown run limit');
  const limits = { ...DEFAULT_RUN_LIMITS, ...input };
  for (const [key, [min, max]] of Object.entries(ranges))
    if (!Number.isSafeInteger(limits[key]) || limits[key] < min || limits[key] > max)
      throw Error(`Invalid ${key}: choose ${min}–${max}.`);
  return Object.freeze(limits);
}
export function budgetIdentity(value) {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

/** Conservative text byte allowance; images use an explicit estimate, never base64 text tokens. */
export function measureContext(value) {
  let images = 0;
  const text = JSON.stringify(value, (key, item) => {
    if (key === 'inlineData' && item?.data) {
      images++;
      return { mimeType: item.mimeType, image: true };
    }
    if (key === 'image' && item?.data) {
      images++;
      return { mimeType: item.mimeType, image: true };
    }
    if (key === 'image_url' && item?.url?.startsWith('data:image/')) {
      images++;
      return { image: true };
    }
    return item;
  });
  const textBytes = Buffer.byteLength(text);
  return {
    textBytes,
    images,
    wireBytes: Buffer.byteLength(JSON.stringify(value)),
    inputTokens: textBytes + 4096 + images * 8192,
    method: 'text-byte-upper-bound-plus-image-estimate',
  };
}
export function reserveDispatch(
  record,
  { payloadHash, allowanceUsd = 0, inputTokens = 0, outputTokens = 0 },
) {
  const spent = (record.dispatches ?? []).reduce(
    (sum, d) => sum + (d.usage?.costUsd ?? d.allowanceUsd),
    0,
  );
  if (
    !Number.isFinite(allowanceUsd) ||
    allowanceUsd < 0 ||
    (record.maxCostUsd > 0 && spent + allowanceUsd > record.maxCostUsd)
  )
    throw new ProviderError(
      'budget',
      'The next request exceeds your run budget. Adjust limits in Settings for a new run.',
    );
  const tokens = (record.dispatches ?? []).reduce(
    (sum, d) =>
      sum +
      (d.usage?.promptTokens != null && d.usage?.completionTokens != null
        ? d.usage.promptTokens + d.usage.completionTokens
        : d.inputTokens + d.outputTokens),
    0,
  );
  if (
    record.limits?.maxTotalTokens > 0 &&
    tokens + inputTokens + outputTokens > record.limits.maxTotalTokens
  )
    throw new ProviderError(
      'token-budget',
      'The next request exceeds your total token limit. Adjust limits in Settings for a new run.',
    );
  const dispatch = {
    id: randomUUID(),
    payloadHash,
    allowanceUsd,
    inputTokens,
    outputTokens,
    status: 'reserved',
    reservedAt: Date.now(),
    usage: null,
  };
  (record.dispatches ??= []).push(dispatch);
  return dispatch;
}
export function settleDispatch(record, id, usage) {
  const dispatch = record.dispatches.find((d) => d.id === id);
  if (!dispatch || dispatch.status !== 'reserved') throw Error('Dispatch reservation unavailable');
  const known = (value) =>
    typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
  const cachedTokens = usage ? known(usage.cachedTokens) : null;
  dispatch.usage = usage
    ? {
        promptTokens: known(usage.promptTokens),
        completionTokens: known(usage.completionTokens),
        costUsd: known(usage.costUsd),
        ...(cachedTokens != null ? { cachedTokens } : {}),
      }
    : null;
  dispatch.status = dispatch.usage?.costUsd != null ? 'settled' : 'usage-unknown';
  dispatch.settledAt = Date.now();
  dispatch.durationMs = Math.max(
    0,
    dispatch.settledAt - (dispatch.reservedAt ?? dispatch.settledAt),
  );
  return dispatch;
}
/** Explicit HTTP rejection is known; usage/billing may still be unknown. Retain its allowance. */
export function rejectDispatch(record, id, diagnostic, usage) {
  if (diagnostic?.outcome !== 'rejected') throw Error('A confirmed rejection is required');
  const dispatch = settleDispatch(record, id, usage);
  dispatch.status = 'rejected';
  dispatch.diagnostic = diagnostic;
  return dispatch;
}
/** Whole-run unknowns and the subtotal actually reported are different quantities. */
export function summarizeDispatchUsage(record) {
  const dispatches = record.dispatches ?? [],
    fields = ['promptTokens', 'completionTokens', 'costUsd'];
  const estimatedUsage = {
    inputTokens: dispatches.reduce(
      (sum, d) => sum + (Number.isFinite(d.inputTokens) ? d.inputTokens : 0),
      0,
    ),
    outputTokens: dispatches.reduce(
      (sum, d) => sum + (Number.isFinite(d.outputTokens) ? d.outputTokens : 0),
      0,
    ),
    allowanceUsd: Number(
      dispatches
        .reduce((sum, d) => sum + (Number.isFinite(d.allowanceUsd) ? d.allowanceUsd : 0), 0)
        .toFixed(6),
    ),
  };
  const dispatchDurationMs = dispatches.reduce((sum, d) => {
    if (typeof d.durationMs === 'number' && Number.isFinite(d.durationMs) && d.durationMs >= 0) {
      return sum + d.durationMs;
    }
    if (
      typeof d.settledAt === 'number' &&
      typeof d.reservedAt === 'number' &&
      d.settledAt >= d.reservedAt
    ) {
      return sum + (d.settledAt - d.reservedAt);
    }
    return sum;
  }, 0);
  const timingMs = { dispatchDurationMs, dispatchCount: dispatches.length };
  const cachedKnown = dispatches.flatMap((d) =>
    d.usage?.cachedTokens == null ? [] : [d.usage.cachedTokens],
  );
  const cachedTokens = cachedKnown.length ? cachedKnown.reduce((a, b) => a + b, 0) : null;
  const any =
    cachedTokens != null ||
    dispatches.some((d) => d.usage && fields.some((k) => d.usage[k] != null));
  if (!any) return { usage: null, reportedUsage: null, estimatedUsage, timingMs };
  const reportedUsage = {
    ...Object.fromEntries(
      fields.map((k) => {
        const known = dispatches.flatMap((d) => (d.usage?.[k] == null ? [] : [d.usage[k]]));
        return [k, known.length ? known.reduce((a, b) => a + b, 0) : null];
      }),
    ),
    ...(cachedTokens != null ? { cachedTokens } : {}),
  };
  const usage = {
    ...Object.fromEntries(
      fields.map((k) => [
        k,
        dispatches.some((d) => d.usage?.[k] == null) ? null : reportedUsage[k],
      ]),
    ),
    ...(cachedTokens != null ? { cachedTokens } : {}),
  };
  return { usage, reportedUsage, estimatedUsage, timingMs };
}
