/** Deterministic, local-only compaction. Native assistant envelopes are never rewritten. */
import { budgetIdentity, measureContext } from './provider-budget.mjs';

export function compactHistory(history, { keepRecent = 8 } = {}) {
  const beforeBytes = measureContext(history).wireBytes;
  const compacted = history.map((item, index) => {
    if (item.role !== 'tool' || index >= history.length - keepRecent || item.result?.compacted)
      return item;
    if (Buffer.byteLength(JSON.stringify(item.result ?? null)) < 1024) return item;
    return {
      ...item,
      result: {
        compacted: true,
        resultHash: budgetIdentity(item.result),
        ...(typeof item.result?.path === 'string' ? { path: item.result.path } : {}),
        ...(typeof item.result?.sha256 === 'string' ? { sha256: item.result.sha256 } : {}),
        instruction:
          'Older tool output omitted locally. Read the scoped source or tool again if its contents are needed. Original read tracking is retained.',
      },
    };
  });
  return { history: compacted, beforeBytes, afterBytes: measureContext(compacted).wireBytes };
}
