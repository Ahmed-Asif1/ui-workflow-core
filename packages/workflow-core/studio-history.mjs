/** History visibility is separate from revision and application recovery records. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { privateDirectory, readJson } from './run-files.mjs';

function identity(runId) {
  if (!/^[a-f0-9]{24}$/.test(runId ?? '')) throw new Error('Invalid chat identity');
  return runId;
}

async function recordFile(stateDir, runId) {
  identity(runId);
  const directory = await privateDirectory(stateDir, path.join(stateDir, 'studio-history'));
  return path.join(directory, runId + '.json');
}

async function readRecord(file, runId) {
  try {
    const record = await readJson(file);
    if (record.version !== 1 || record.runId !== runId || typeof record.deleted !== 'boolean')
      throw new Error('Chat history record is invalid');
    return record;
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

export async function setHistoryDeleted({ stateDir, runId, deleted, active = false }) {
  identity(runId);
  if (typeof deleted !== 'boolean') throw new Error('Chat deletion must be a boolean');
  if (deleted && active)
    throw Object.assign(new Error('Stop this revision before deleting its chat.'), { status: 409 });
  const file = await recordFile(stateDir, runId);
  const previous = await readRecord(file, runId);
  if (previous?.deleted === deleted) return previous;
  const record = { version: 1, runId, deleted, updatedAt: Date.now(), recoveryRetained: true };
  const temporary = file + '.' + randomUUID() + '.tmp';
  try {
    await fs.writeFile(temporary, JSON.stringify(record, null, 2), { flag: 'wx', mode: 0o600 });
    await fs.rename(temporary, file);
  } finally {
    await fs.unlink(temporary).catch((error) => {
      if (error.code !== 'ENOENT') throw error;
    });
  }
  return record;
}

export async function visibleHistory({ stateDir, runs }) {
  const records = await Promise.all(
    runs.map(async (run) => readRecord(await recordFile(stateDir, run.id), run.id)),
  );
  return runs.filter((_, index) => !records[index]?.deleted);
}
