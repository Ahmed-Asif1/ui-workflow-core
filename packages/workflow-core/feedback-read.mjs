/** Bounded serialized reads off the service event loop. No state or grant cache. */
import { Worker } from 'node:worker_threads';
import { mkdtempSync } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
const scratchRoots = new WeakMap();
function dispose(instance) {
  if (!instance) return;
  const directory = scratchRoots.get(instance);
  void instance
    .terminate()
    .then(async () => {
      if (
        directory &&
        path.dirname(directory) === path.resolve(os.tmpdir()) &&
        path.basename(directory).startsWith('workflow-feedback-')
      )
        await fs.rm(directory, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
    })
    .catch(() => {});
}
let worker = null,
  active = null,
  idleTimer,
  watchdog;
const queue = [];
const busy = () =>
  Object.assign(Error('Ledger read is busy; retry this local read'), { code: 'RUN_BUSY' });
function stop(error) {
  const old = worker;
  worker = null;
  clearTimeout(idleTimer);
  clearTimeout(watchdog);
  if (active) {
    active.finish(error);
    active = null;
  }
  for (const task of queue.splice(0)) task.finish(error);
  dispose(old);
}
function pump() {
  if (active || !queue.length) return;
  clearTimeout(idleTimer);
  if (!worker) {
    const scratchRoot = mkdtempSync(path.join(os.tmpdir(), 'workflow-feedback-'));
    worker = new Worker(new URL('./feedback-read-worker.mjs', import.meta.url), {
      workerData: { scratchRoot },
    });
    scratchRoots.set(worker, scratchRoot);
    const instance = worker;
    worker.on('error', () => {
      if (worker === instance) stop(busy());
    });
    worker.on('exit', () => {
      if (worker === instance) stop(busy());
    });
    worker.on('message', (message) => {
      if (worker !== instance) return;
      clearTimeout(watchdog);
      const task = active;
      active = null;
      task.finish(
        message.error
          ? Object.assign(Error(message.error.message), { code: message.error.code })
          : null,
        message.value,
      );
      if (queue.length) pump();
      else {
        worker.unref();
        idleTimer = setTimeout(() => {
          const old = worker;
          worker = null;
          dispose(old);
        }, 1000);
        idleTimer.unref();
      }
    });
  }
  active = queue.shift();
  worker.ref();
  watchdog = setTimeout(() => stop(busy()), 10000);
  watchdog.unref();
  worker.postMessage({ stateDir: active.stateDir, runId: active.runId });
}
export async function readFeedbackState(stateDir, runId, { signal } = {}) {
  signal?.throwIfAborted();
  if (queue.length >= 8) return Promise.reject(busy());
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => stop(busy()), 10000);
    timer.unref();
    const abort = () => {
      const index = queue.indexOf(task);
      if (index >= 0) queue.splice(index, 1);
      task.finish(signal.reason);
    };
    const task = {
      stateDir,
      runId,
      finish(error, value) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener('abort', abort);
        error ? reject(error) : resolve(value);
      },
    };
    signal?.addEventListener('abort', abort, { once: true });
    queue.push(task);
    pump();
  });
}
