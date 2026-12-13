/** First-party dated observations, joined to live catalogue facts. No private receipts or rankings. */
const observed = {
  'gemini/gemini-3.5-flash-lite': {
    outcome: 'completed',
    summary:
      'Owner-run layout and image-guided state feedback completed; build, browser preservation and disposable Apply/Undo verified.',
    imagesObserved: true,
  },
  'gemini/gemini-3.5-flash': {
    outcome: 'not-completed',
    summary:
      'RPM waiting worked; the observed attempt later returned an incomplete response without a revision.',
  },
  'groq/openai/gpt-oss-20b': {
    outcome: 'completed-limited',
    summary:
      'One small revision completed after TPM waits. Larger feedback hit output and account request allowances.',
  },
  'groq/openai/gpt-oss-120b': {
    outcome: 'completed',
    summary:
      'Owner-run trusted Studio layout completed after TPM waits with build/browser preservation checks. Later feedback exceeded the observed 8,000 TPM allowance after native-call repair; use small scopes and review account limits.',
  },
  'groq/qwen/qwen3.8-27b': {
    outcome: 'not-completed',
    summary:
      'The owner-run trusted Studio task hit the account request allowance before staging. Catalogue context size does not establish free-account admission.',
  },
  'openrouter/nvidia/nemotron-3.5-super-vl:free': {
    outcome: 'completed',
    summary:
      'Trusted Studio layout and phone-feedback tasks completed with build and browser preservation checks. An earlier attempt required local draft recovery; consistent design quality remains under review.',
  },
  'openrouter/stealth/crouton-alpha': {
    outcome: 'not-completed',
    summary:
      'The observed account/endpoint denied access. Other accounts or later catalogue availability can differ.',
  },
  'openrouter/xingchen-agi/xing4.0-29b-a4b:free': {
    outcome: 'not-completed',
    summary: 'The owner-run full task was rate limited before staging a revision.',
  },
  'openrouter/liquid/lfm-2.5-2.6b:free': {
    outcome: 'not-completed',
    summary:
      'The owner-run full task stopped after repeated confirmed rate rejections; no revision was staged.',
  },
  'openrouter/recursive/flint-v1.0:free': {
    outcome: 'incompatible',
    summary:
      'The observed endpoint rejected the required parameters. Current catalogue listing does not prove compatibility.',
  },
  'openrouter/google/gemma-4-26b-a4b-it:free': {
    outcome: 'not-completed',
    summary: 'The observed attempt was rate limited before staging a revision.',
  },
};
const numericZero = (value) =>
  (typeof value === 'number' && Number.isFinite(value) && value === 0) ||
  (typeof value === 'string' && /^\d+(?:\.\d+)?$/.test(value) && Number(value) === 0);
export function hasZeroCataloguePricing(pricing) {
  return (
    !!pricing &&
    typeof pricing === 'object' &&
    !Array.isArray(pricing) &&
    numericZero(pricing.prompt) &&
    numericZero(pricing.completion) &&
    Object.values(pricing).every(numericZero)
  );
}
export function annotateModels(providerId, models, { now = Date.now() } = {}) {
  const catalogueCheckedAt = new Date(now).toISOString();
  return models.map((model) => {
    const record = observed[providerId + '/' + model.id];
    const observation = record
      ? {
          ...record,
          checkedAt: '2026-11-06',
          stale: now - Date.parse('2026-11-06T00:00:00Z') > 30 * 86400000,
          independentUser: false,
        }
      : null;
    const availability =
      providerId === 'openrouter'
        ? hasZeroCataloguePricing(model.pricing)
          ? 'catalogue-zero'
          : 'metered-or-unknown'
        : ['gemini', 'groq'].includes(providerId)
          ? 'account-required'
          : 'metered-or-unknown';
    return {
      ...model,
      freeUse: {
        catalogueCheckedAt,
        availability,
        recommended:
          model.supportsTools === true &&
          availability !== 'metered-or-unknown' &&
          observation?.outcome === 'completed' &&
          !observation.stale,
        observation,
      },
    };
  });
}
