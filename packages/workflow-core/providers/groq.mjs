/** GroqCloud text/tool adapter. Keys and provider traffic stay server-side. */
import { createOpenRouter, ProviderError } from './openrouter.mjs';
import { httpError, responseFailure } from './http-error.mjs';
const API = 'https://api.groq.com/openai/v1';
const numeric = (value) =>
  typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
function fail(code, message, usage) {
  const error = new ProviderError(code, message);
  if (usage) error.usage = usage;
  throw error;
}
async function boundedJson(response, limit = 8 * 1024 * 1024) {
  if (!response.body) fail('empty-response', 'Groq returned an empty response.');
  const reader = response.body.getReader(),
    chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) fail('response-limit', 'Groq response exceeded the byte limit.');
      chunks.push(Buffer.from(value));
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  try {
    return JSON.parse(Buffer.concat(chunks));
  } catch {
    fail('invalid-response', 'Groq returned invalid JSON.');
  }
}
export function createGroq({ fetchImpl = fetch } = {}) {
  const prepareTurn = createOpenRouter().prepareTurn;
  async function request(route, { apiKey, signal, body } = {}) {
    if (typeof apiKey !== 'string' || !apiKey)
      fail('key-required', 'Add a Groq connection before loading models.');
    let response;
    try {
      response = await fetchImpl(API + route, {
        method: body ? 'POST' : 'GET',
        redirect: 'error',
        signal: signal ?? AbortSignal.timeout(body ? 90000 : 15000),
        headers: { authorization: 'Bearer ' + apiKey, 'content-type': 'application/json' },
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
    } catch (error) {
      if (signal?.aborted) throw error;
      fail('network', 'Groq could not be reached. No automatic retry was made.');
    }
    if (!response.ok) throw await httpError(response, 'groq');
    return boundedJson(response);
  }
  function buildPayload({ model, messages, maxOutputTokens, tools }) {
    return {
      model,
      messages,
      stream: false,
      max_completion_tokens: maxOutputTokens,
      ...(tools?.length
        ? {
            tools: tools.map((tool) => ({ type: 'function', function: tool })),
            tool_choice: 'auto',
          }
        : { response_format: { type: 'json_object' } }),
    };
  }
  async function turn({
    apiKey,
    payload,
    history = [],
    tools,
    completionRequired = false,
    turnInstruction,
    signal,
    prepared,
  }) {
    const wire =
      prepared ?? prepareTurn({ payload, history, tools, completionRequired, turnInstruction });
    const result = await request('/chat/completions', { apiKey, signal, body: wire });
    const cachedTokens = numeric(
      result.usage?.prompt_tokens_details?.cached_tokens ?? result.usage?.cached_tokens,
    );
    const usage = result.usage
      ? {
          promptTokens: numeric(result.usage.prompt_tokens),
          completionTokens: numeric(result.usage.completion_tokens),
          costUsd: null,
          ...(cachedTokens != null ? { cachedTokens } : {}),
        }
      : null;
    const choice = result.choices?.[0],
      message = choice?.message;
    if (!message || !['stop', 'tool_calls'].includes(choice.finish_reason))
      throw responseFailure('groq', choice?.finish_reason, usage);
    const assistant = {
      role: 'assistant',
      content: message.content ?? null,
      ...(message.tool_calls ? { tool_calls: message.tool_calls } : {}),
      ...(message.reasoning ? { reasoning: message.reasoning } : {}),
    };
    if (JSON.stringify(assistant).includes(apiKey))
      fail('credential-output', 'Groq returned a credential; the response was discarded.', usage);
    let calls;
    try {
      calls = (message.tool_calls ?? []).map((call) => ({
        id: call.id,
        name: call.function.name,
        args: JSON.parse(call.function.arguments),
      }));
    } catch {
      fail('tool-format', 'Groq returned invalid tool arguments.', usage);
    }
    return {
      assistant,
      calls,
      text: typeof message.content === 'string' ? message.content : '',
      usage,
    };
  }
  return {
    id: 'groq',
    name: 'Groq',
    destination: API + '/chat/completions',
    capabilities: { text: true, tools: true, images: false },
    buildPayload,
    prepareTurn,
    turn,
    async models({ apiKey, signal } = {}) {
      const data = await request('/models', { apiKey, signal });
      if (!Array.isArray(data.data)) fail('catalogue', 'Groq returned an invalid model catalogue.');
      return data.data
        .filter(
          (model) =>
            model.active !== false &&
            /^[a-z0-9][a-z0-9._/:+-]{0,159}$/i.test(model.id) &&
            Number.isSafeInteger(model.context_window) &&
            model.context_window > 1024 &&
            !/(?:whisper|tts|guard|safeguard|orpheus|playai|compound)/i.test(model.id),
        )
        .map((model) => ({
          id: model.id,
          name: model.id,
          contextLength: model.context_window,
          maxCompletionTokens: Number.isSafeInteger(model.max_completion_tokens)
            ? model.max_completion_tokens
            : null,
          pricing: null,
          pricingStatus: 'account-tier-required',
          supportsTools: true,
          supportsImages: false,
        }));
    },
    async generate(options) {
      const reply = await turn(options);
      let proposal;
      try {
        proposal = JSON.parse(reply.text);
      } catch {
        fail('invalid-proposal', 'Groq did not return a valid JSON revision.', reply.usage);
      }
      return { proposal, usage: reply.usage };
    },
  };
}
