/** One local provider lane and durable cooldown facts; never a second ledger writer. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { privateDirectory, readJson } from './run-files.mjs';

const lanes = new Map();
const providers = new Set(['gemini', 'groq', 'openrouter']);
export class ProviderRateLimits {
  constructor({ stateDir }) {
    this.stateDir = path.resolve(stateDir);
  }
  directory(providerId) {
    if (!providers.has(providerId)) throw Error('Invalid cooldown provider');
    return path.join(this.stateDir, 'provider-cooldowns', providerId);
  }
  async acquire(providerId, signal, onBlocked = async () => {}) {
    const key = this.directory(providerId),
      previous = lanes.get(key) ?? Promise.resolve();
    let unlock;
    const slot = new Promise((resolve) => {
      unlock = resolve;
    });
    const tail = previous.then(() => slot);
    const busy = lanes.has(key);
    lanes.set(key, tail);
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      unlock();
      tail.then(() => {
        if (lanes.get(key) === tail) lanes.delete(key);
      });
    };
    let abort;
    try {
      signal?.throwIfAborted();
      if (busy) await onBlocked();
      await Promise.race([
        previous,
        new Promise((_, reject) => {
          abort = () => reject(signal.reason);
          signal?.addEventListener('abort', abort, { once: true });
          if (signal?.aborted) abort();
        }),
      ]);
      signal?.throwIfAborted();
      return release;
    } catch (error) {
      release();
      throw error;
    } finally {
      if (abort) signal?.removeEventListener('abort', abort);
    }
  }
  async defer(providerId, { retryAt, reason }) {
    if (
      !Number.isSafeInteger(retryAt) ||
      retryAt < Date.now() ||
      retryAt > Date.now() + 7 * 86400000
    )
      return;
    const directory = await privateDirectory(this.stateDir, this.directory(providerId));
    const value = {
      version: 1,
      providerId,
      at: Date.now(),
      until: retryAt,
      reason: [
        'requests-per-minute',
        'tokens-per-minute',
        'requests-per-day',
        'tokens-per-day',
      ].includes(reason)
        ? reason
        : 'unknown',
    };
    const final = path.join(directory, randomUUID() + '.json'),
      temporary = final + '.tmp';
    await fs.writeFile(temporary, JSON.stringify(value), { flag: 'wx', mode: 0o600 });
    // The final name becomes visible only after complete bytes exist. An interrupted
    // publication leaves an ignored .tmp, never a partially parseable cooldown.
    try {
      await fs.link(temporary, final);
    } finally {
      await fs.unlink(temporary).catch(() => {});
    }
  }
  async current(providerId) {
    const directory = this.directory(providerId);
    let names;
    try {
      names = await fs.readdir(directory);
    } catch (e) {
      if (e.code === 'ENOENT') return null;
      throw e;
    }
    let current = null;
    for (const name of names.filter((n) => /^[a-f0-9-]{36}\.json$/.test(n))) {
      const value = await readJson(path.join(directory, name));
      if (
        value.version !== 1 ||
        value.providerId !== providerId ||
        !Number.isSafeInteger(value.until) ||
        !Number.isSafeInteger(value.at) ||
        value.until > value.at + 7 * 86400000
      )
        throw Error('Invalid provider cooldown record');
      if (value.until > Date.now() && (!current || value.until > current.until)) current = value;
    }
    return current;
  }
}
