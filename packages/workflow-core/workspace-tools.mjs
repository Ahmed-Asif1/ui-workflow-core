/** Snapshot-only developer tools; model requests never mutate their authorization. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { grantedSnapshot } from './mcp-feedback.mjs';
import { mcpToolInputSchema } from './mcp-tool-contract.mjs';
import { privateDirectory, readJson } from './run-files.mjs';
import { safeRelative } from './index.mjs';
import { hasPossibleSecret } from './sensitive-content.mjs';

export const workspaceToolNames = Object.freeze([
  'list_project_files',
  'search_project',
  'read_file_range',
  'save_task_plan',
  'request_capability',
]);
export async function readTaskState({ stateDir, runId }) {
  if (!/^[a-f0-9]{24}$/.test(runId ?? '')) throw Error('Invalid run ID');
  const directory = path.join(stateDir, 'task-progress', runId);
  let names;
  try {
    names = await fs.readdir(directory);
  } catch (error) {
    if (error.code === 'ENOENT') return { plan: null, capabilityRequests: [] };
    throw error;
  }
  const records = await Promise.all(
    names
      .filter((n) => /^[a-f0-9-]{36}\.json$/.test(n))
      .map((n) => readJson(path.join(directory, n))),
  );
  records.sort((a, b) => b.at - a.at);
  return {
    plan: records.find((r) => r.kind === 'plan') ?? null,
    capabilityRequests: records.filter((r) => r.kind === 'capability-request').slice(0, 100),
  };
}
function normalizeRunIdInput(input) {
  if (
    !input ||
    typeof input !== 'object' ||
    Array.isArray(input) ||
    !Object.hasOwn(input, 'grantId')
  )
    return input;
  const { grantId, ...rest } = input;
  return rest.runId !== undefined ? rest : { ...rest, runId: grantId };
}
export async function executeWorkspaceTool(name, args) {
  if (!workspaceToolNames.includes(name)) throw Error('Unknown workspace tool');
  const { stateDir, signal, ...rawInput } = args;
  const input = normalizeRunIdInput(rawInput);
  const schema = mcpToolInputSchema(name),
    parsed = z.object(schema).strict().safeParse(input);
  if (!parsed.success) {
    const fields = [
      ...new Set(
        parsed.error.issues.map((issue) =>
          Object.hasOwn(schema, issue.path[0]) && issue.path[0] !== 'runId'
            ? issue.path[0]
            : 'arguments',
        ),
      ),
    ];
    throw Object.assign(Error('Tool arguments must match the advertised schema.'), {
      code: 'TOOL_INPUT_INVALID',
      fields,
    });
  }
  const checked = parsed.data;
  const c = await grantedSnapshot({ stateDir, signal, runId: checked.runId }, name);
  const files = c.request.files.filter((f) => c.grant.readablePaths.includes(f.path));
  const rawPrefix = (checked.prefix ?? '').startsWith('./')
    ? checked.prefix.slice(2)
    : (checked.prefix ?? '');
  const prefix = rawPrefix;
  if (prefix) {
    safeRelative(prefix.replace(/\/$/, ''));
  }
  if (name === 'list_project_files') {
    const matched = files.filter((f) => f.path.startsWith(prefix)),
      offset = checked.offset ?? 0,
      limit = checked.limit ?? 100;
    await c.authorize();
    return {
      files: matched.slice(offset, offset + limit).map(({ path, kind, bytes, sha256 }) => ({
        path,
        kind,
        bytes,
        sha256,
        editable: c.grant.editPolicy.editablePaths.includes(path),
      })),
      total: matched.length,
      nextOffset: offset + limit < matched.length ? offset + limit : null,
    };
  }
  if (name === 'search_project') {
    const query = checked.caseSensitive ? checked.query : checked.query.toLowerCase(),
      limit = checked.limit ?? 30,
      matches = [];
    let truncated = false;
    outer: for (const file of files.filter((f) => f.path.startsWith(prefix)))
      for (const [index, line] of file.content.split(/\r?\n/).entries()) {
        const found = (checked.caseSensitive ? line : line.toLowerCase()).indexOf(query);
        if (found < 0) continue;
        if (matches.length >= limit) {
          truncated = true;
          break outer;
        }
        const start = Math.max(0, found - 120);
        matches.push({
          path: file.path,
          line: index + 1,
          column: found + 1,
          excerpt: line.slice(start, start + 500),
          sha256: file.sha256,
        });
      }
    await c.authorize();
    return { matches, truncated };
  }
  if (name === 'read_file_range') {
    const cleanPath = checked.path.startsWith('./') ? checked.path.slice(2) : checked.path;
    safeRelative(cleanPath);
    const file = files.find((f) => f.path === cleanPath);
    if (!file) throw Error('Path is not readable under this grant');
    if (checked.endLine < checked.startLine || checked.endLine - checked.startLine >= 500)
      throw Error('Read an ordered range of at most 500 lines');
    const lines = file.content.split(/\r?\n/);
    if (checked.startLine > lines.length) throw Error('Start line exceeds file length');
    await c.authorize();
    return {
      path: file.path,
      sha256: file.sha256,
      startLine: checked.startLine,
      endLine: Math.min(checked.endLine, lines.length),
      totalLines: lines.length,
      content: lines.slice(checked.startLine - 1, checked.endLine).join('\n'),
    };
  }
  if (hasPossibleSecret(JSON.stringify(checked)))
    throw Error('Remove possible credentials from task progress');
  for (const item of checked.paths ?? []) safeRelative(item);
  const directory = await privateDirectory(
    stateDir,
    path.join(stateDir, 'task-progress', c.grant.runId),
  );
  if ((await fs.readdir(directory)).length >= 1000)
    throw Error('Task progress storage limit reached');
  const record = {
    id: randomUUID(),
    runId: c.grant.runId,
    requestId: c.request.requestId,
    inputHash: c.grant.inputHash,
    at: Date.now(),
    ...(name === 'save_task_plan'
      ? { kind: 'plan', steps: checked.steps, verified: false }
      : {
          kind: 'capability-request',
          capability: checked.capability,
          reason: checked.reason,
          paths: checked.paths ?? [],
          status: 'pending-user-review',
          authorized: false,
        }),
  };
  await c.authorize();
  const destination = path.join(directory, record.id + '.json');
  const pending = destination + '.pending';
  try {
    // Readers enumerate only committed .json files. In particular, a Windows
    // copy can expose its destination before the writer releases the handle.
    await fs.writeFile(pending, JSON.stringify(record, null, 2) + '\n', {
      flag: 'wx',
      mode: 0o600,
    });
    await c.authorize();
    await fs.rename(pending, destination);
  } catch (error) {
    await fs.unlink(pending).catch(() => {});
    throw error;
  }
  return record;
}
