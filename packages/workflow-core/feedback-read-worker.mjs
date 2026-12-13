/** Stable bounded SQLite byte-copy query; disposable copies only. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { parentPort, workerData } from 'node:worker_threads';
import { readBounded } from './run-files.mjs';
import { sha256 } from './index.mjs';
async function readState(stateDir, runId) {
  const dbPath = path.join(stateDir, 'ledger.sqlite');
  if ((await fs.lstat(dbPath)).isSymbolicLink()) throw Error('Linked ledger unsupported');
  // SQLite read-only connections still create/update WAL coordination files.
  // Read a stable bounded byte copy instead, and query only the disposable copy.
  const capture = async () => {
    const main = await readBounded(dbPath, 64 * 1024 * 1024);
    let wal = null;
    try {
      wal = await readBounded(dbPath + '-wal', 64 * 1024 * 1024);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    return { main, wal };
  };
  let first;
  for (let attempt = 0; attempt < 20; attempt++) {
    try {
      const candidate = await capture(),
        second = await capture();
      if (
        sha256(candidate.main) === sha256(second.main) &&
        sha256(candidate.wal ?? '') === sha256(second.wal ?? '')
      ) {
        first = candidate;
        break;
      }
    } catch (error) {
      if (!['EBUSY', 'EPERM'].includes(error.code)) throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  if (!first)
    throw Object.assign(Error('Ledger is busy; retry this local read'), { code: 'RUN_BUSY' });
  const temporary = await fs.mkdtemp(path.join(workerData.scratchRoot, 'read-'));
  let row, artifacts, revision, evidence;
  try {
    const copy = path.join(temporary, 'ledger.sqlite');
    await fs.writeFile(copy, first.main, { mode: 0o600 });
    if (first.wal) await fs.writeFile(copy + '-wal', first.wal, { mode: 0o600 });
    const db = new DatabaseSync(copy);
    try {
      db.exec('BEGIN');
      row = db.prepare('SELECT * FROM runs WHERE id=?').get(runId);
      artifacts = db
        .prepare('SELECT id,role,record_json,valid FROM artifacts WHERE run_id=?')
        .all(runId)
        .map((a) => ({ ...a, ...JSON.parse(a.record_json) }));
      revision = db
        .prepare('SELECT * FROM revisions WHERE run_id=? ORDER BY rowid DESC LIMIT 1')
        .get(runId);
      evidence = db.prepare('SELECT * FROM evidence WHERE run_id=?').all(runId);
      db.exec('COMMIT');
    } finally {
      db.close();
    }
  } finally {
    await fs
      .rm(temporary, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 })
      .catch(() => {});
  }
  return { row, artifacts, revision, evidence };
}

parentPort.on('message', async ({ stateDir, runId }) => {
  try {
    parentPort.postMessage({ value: await readState(stateDir, runId) });
  } catch (error) {
    parentPort.postMessage({
      error: {
        code: error.code,
        message:
          error.code === 'RUN_BUSY'
            ? 'Ledger is busy; retry this local read'
            : 'Ledger snapshot unavailable',
      },
    });
  }
});
