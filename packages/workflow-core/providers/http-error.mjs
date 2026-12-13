import { ProviderError } from './provider-error.mjs';

/** A complete HTTP response can still contain an unusable/truncated native turn. */
export function responseFailure(providerId, finishReason, usage) {
  const outputLimit = ['MAX_TOKENS', 'length'].includes(finishReason);
  const blocked = [
    'SAFETY',
    'RECITATION',
    'BLOCKLIST',
    'PROHIBITED_CONTENT',
    'SPII',
    'content_filter',
  ].includes(finishReason);
  const malformed = ['MALFORMED_FUNCTION_CALL', 'UNEXPECTED_TOOL_CALL'].includes(finishReason);
  const label = { gemini: 'Google', groq: 'Groq', openrouter: 'OpenRouter' }[providerId];
  const error = new ProviderError(
    'incomplete-output',
    `${label} ${outputLimit ? 'reached the response output limit. Review the output allowance before a fresh request.' : blocked ? 'blocked the response under its content rules. Review the brief and provider policy.' : malformed ? 'returned an unusable tool call. The incomplete tool round cannot be replayed.' : 'did not return a complete usable response. The incomplete turn cannot be replayed.'}`,
  );
  error.usage = usage;
  error.diagnostic = {
    httpStatus: 200,
    category: outputLimit
      ? 'output-limit'
      : blocked
        ? 'content-blocked'
        : malformed
          ? 'tool-format'
          : 'incomplete-response',
    reason: 'incomplete-turn',
    providerCode: [
      'MAX_TOKENS',
      'length',
      'SAFETY',
      'RECITATION',
      'BLOCKLIST',
      'PROHIBITED_CONTENT',
      'SPII',
      'content_filter',
      'MALFORMED_FUNCTION_CALL',
      'UNEXPECTED_TOOL_CALL',
    ].includes(finishReason)
      ? finishReason
      : null,
    outcome: 'received',
    retryable: false,
    retryAfterMs: null,
    retryAt: null,
    retrySource: null,
  };
  return error;
}

const MAX_DELAY = 7 * 86400000;
const duration = (value) => {
  if (typeof value !== 'string' || !/^(?:\d+(?:\.\d+)?[hms])+$/.test(value)) return null;
  const ms = [...value.matchAll(/(\d+(?:\.\d+)?)([hms])/g)].reduce(
    (sum, m) => sum + Number(m[1]) * { h: 3600000, m: 60000, s: 1000 }[m[2]],
    0,
  );
  return Number.isFinite(ms) && ms >= 0 && ms <= MAX_DELAY ? Math.ceil(ms) : null;
};
function retryHeader(value, now) {
  if (!value) return null;
  if (/^\d+(?:\.\d+)?$/.test(value)) {
    const ms = Number(value) * 1000;
    return ms <= MAX_DELAY ? Math.ceil(ms) : null;
  }
  // Accept only HTTP dates, not JavaScript's permissive numeric date parsing.
  if (!/^[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$/.test(value)) return null;
  const ms = Date.parse(value) - now;
  return Number.isFinite(ms) && ms >= 0 && ms <= MAX_DELAY ? ms : null;
}
async function errorBody(response) {
  const reader = response.body?.getReader();
  if (!reader) return null;
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 32 * 1024) return null;
      chunks.push(Buffer.from(value));
    }
    return JSON.parse(Buffer.concat(chunks)).error ?? null;
  } catch {
    return null;
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

/** Parse to fixed categories/numbers only. Never retain upstream text, IDs, URLs or metadata. */
export async function httpError(response, providerId, { now = Date.now() } = {}) {
  const body = await errorBody(response);
  const text = typeof body?.message === 'string' ? body.message : '';
  const details = Array.isArray(body?.details) ? body.details : [];
  let status = response.status;
  if (
    providerId === 'gemini' &&
    status === 400 &&
    details.some((d) => d?.reason === 'API_KEY_INVALID')
  )
    status = 401;
  const quota = details
    .filter((d) => d?.['@type'] === 'type.googleapis.com/google.rpc.QuotaFailure')
    .flatMap((d) => (Array.isArray(d.violations) ? d.violations : []))
    .slice(0, 16);
  const ids = quota
    .map(
      (q) =>
        `${typeof q?.quotaId === 'string' ? q.quotaId : ''} ${typeof q?.quotaMetric === 'string' ? q.quotaMetric : ''}`,
    )
    .join(' ');
  const zero =
    quota.some((q) => q?.quotaValue === '0' || q?.quotaValue === 0) || /\blimit:\s*0\b/i.test(text);
  const daily = /perday|per_day|per day|daily|\b[rt]pd\b/i.test(ids + ' ' + text);
  const minute = /perminute|per_minute|per minute|\b[rt]pm\b/i.test(ids + ' ' + text);
  const tokens = /token|\btpm\b/i.test(ids + ' ' + text);
  let retryAfterMs = retryHeader(response.headers.get('retry-after'), now);
  let retrySource = retryAfterMs === null ? null : 'retry-after';
  const hints = details
    .filter((d) => d?.['@type'] === 'type.googleapis.com/google.rpc.RetryInfo')
    .map((d) => duration(d.retryDelay))
    .filter((v) => v !== null);
  if (hints.length && (retryAfterMs === null || Math.max(...hints) > retryAfterMs)) {
    retryAfterMs = Math.max(...hints);
    retrySource = 'google-retry-info';
  }
  if (providerId === 'groq' && retryAfterMs === null) {
    retryAfterMs = duration(text.match(/\btry again in\s+((?:\d+(?:\.\d+)?[hms])+)/i)?.[1]);
    if (retryAfterMs !== null) retrySource = 'groq-retry-hint';
  }
  let category = 'provider-error',
    reason = 'unknown';
  if (status === 401) category = 'credentials';
  else if (status === 402) category = 'billing';
  else if (status === 403) category = /billing|credit|budget/i.test(text) ? 'billing' : 'access';
  else if (status === 404)
    category = /data policy|zero data retention|zdr/i.test(text)
      ? 'policy'
      : /parameters/i.test(text)
        ? 'parameters'
        : 'model-unavailable';
  else if (status === 413) category = 'request-limit';
  else if ([400, 422].includes(status))
    category = /context|input.*token.*exceed|maximum.*token/i.test(text)
      ? 'context-limit'
      : 'parameters';
  if (status === 400 && ['tool_use_failed', 'json_validate_failed'].includes(body?.code)) {
    category = 'tool-format';
    reason = 'model-tool-call-rejected';
  } else if (status === 429) {
    category = zero
      ? 'quota-unavailable'
      : daily
        ? 'daily-quota'
        : /request too large/i.test(text)
          ? 'request-limit'
          : 'rate-limit';
    reason = daily
      ? tokens
        ? 'tokens-per-day'
        : 'requests-per-day'
      : minute
        ? tokens
          ? 'tokens-per-minute'
          : 'requests-per-minute'
        : 'unknown';
  } else if (status >= 500) category = 'unavailable';
  if (category === 'request-limit' && minute)
    reason = tokens ? 'tokens-per-minute' : 'requests-per-minute';
  const numberField = (name) => {
    const found = text.match(new RegExp('\\b' + name + '\\s*:?\\s*(\\d{1,15})(?!\\d|\\.\\d)', 'i'));
    const value = found ? Number(found[1]) : null;
    return Number.isSafeInteger(value) && value >= 0 ? value : null;
  };
  const reportedLimit =
    providerId === 'groq' &&
    ['tokens-per-minute', 'requests-per-minute', 'tokens-per-day', 'requests-per-day'].includes(
      reason,
    )
      ? {
          unit: reason,
          limit: numberField('Limit'),
          used: numberField('Used'),
          requested: numberField('Requested'),
        }
      : null;
  const diagnostic = {
    httpStatus: status,
    category,
    reason,
    providerCode: [
      'RESOURCE_EXHAUSTED',
      'INVALID_ARGUMENT',
      'PERMISSION_DENIED',
      'UNAUTHENTICATED',
      'NOT_FOUND',
      'rate_limit_exceeded',
      'invalid_api_key',
      'model_not_found',
      'context_length_exceeded',
      'tool_use_failed',
      'json_validate_failed',
    ].includes(body?.status ?? body?.code)
      ? (body.status ?? body.code)
      : null,
    outcome:
      category === 'tool-format'
        ? 'received'
        : [400, 401, 402, 403, 404, 413, 422, 429].includes(status)
          ? 'rejected'
          : 'unknown',
    retryable: status === 429 && category === 'rate-limit' && (minute || retryAfterMs !== null),
    retryAfterMs,
    retryAt: retryAfterMs === null ? null : now + retryAfterMs,
    retrySource,
    ...(reportedLimit && reportedLimit.limit !== null ? { reportedLimit } : {}),
  };
  const label = { gemini: 'Google', groq: 'Groq', openrouter: 'OpenRouter' }[providerId];
  const messages = {
    credentials: 'rejected this API key. Check the connection before a fresh request.',
    billing: 'reports a billing or spending restriction. Check the account before another request.',
    access: 'denied access. Check key restrictions, account and model access.',
    policy: 'has no endpoint matching the selected data policy. Review the policy and model.',
    parameters:
      'rejected the model or request parameters. Review the selected model and configuration.',
    'tool-format':
      'could not produce a usable tool call. The incomplete native turn was not executed or replayed; review model/tool compatibility.',
    'model-unavailable': 'could not find this model or endpoint. Refresh the model catalogue.',
    'context-limit': 'rejected the request context or output allowance. Review the model limits.',
    'quota-unavailable':
      'reports no quota allocation for this request. Check model access and account eligibility.',
    'daily-quota':
      'reports a daily quota limit. Wait for its reset before approving a continuation.',
    'request-limit':
      'reports that this request is too large for its allowance. Review input/output size and account limits; waiting alone may not make it fit.',
    'rate-limit': minute
      ? `reached a ${tokens ? 'token' : 'request'} rate limit per minute.`
      : 'is rate limiting requests. The quota window is unknown.',
    unavailable:
      'could not complete the request. Its outcome may be unknown; inspect provider activity before retrying.',
    'provider-error': 'could not complete the request. Inspect provider activity before retrying.',
  };
  const hint =
    retryAfterMs === null
      ? ''
      : ` Provider retry hint: ${new Date(now + retryAfterMs).toISOString()}.`;
  const allowance =
    reportedLimit?.limit != null
      ? ` Provider-reported limit: ${reportedLimit.limit} ${reportedLimit.unit}${reportedLimit.requested == null ? '' : '; requested: ' + reportedLimit.requested}.`
      : '';
  const error = new ProviderError(
    'http-' + status,
    `${label} ${messages[category]}${hint}${allowance}`,
  );
  error.diagnostic = diagnostic;
  return error;
}
