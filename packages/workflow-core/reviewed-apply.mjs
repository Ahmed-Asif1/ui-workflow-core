/** Reviewed original writes. Private, append-only recovery records; no project execution. */
import fs from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { spawn } from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import { randomUUID } from 'node:crypto';
import { Ledger } from './ledger.mjs';
import { startRun, statusRun } from './runner.mjs';
import { prepareRun } from './run-spec.mjs';
import { isWithin, sha256, validateProposal } from './index.mjs';
import { portablePath, validateReactProposal } from './react-vite.mjs';
import { privateDirectory, readBounded, readJson, verifyArtifact } from './run-files.mjs';

const hashPattern = /^[a-f0-9]{64}$/;
const idPattern = /^[a-f0-9]{64}$/;
const identity = stat => ({ dev: String(stat.dev), ino: String(stat.ino) });
const sameIdentity = (a, b) => a.dev === b.dev && a.ino === b.ino;
const safeError = error => error?.code === 'ABORT_ERR' ? 'Application cancelled at a safe checkpoint' : error?.applySafe ? error.message : 'Local file operation failed; inspect the private application recovery record';
function conflict(message) { const error = new Error(message); error.applySafe = true; return error; }
function requireApproval(approved) { if (approved !== true) throw conflict('Explicit Review and apply or rollback approval is required'); }
function validateHash(value) { if (!hashPattern.test(value ?? '')) throw conflict('Exact reviewed change-set hash is required'); }
function abort(signal) { if (signal?.aborted) { const error = new Error('Application cancelled'); error.code = 'ABORT_ERR'; throw error; } }

async function syncDirectory(directory) {
  let handle;
  try { handle = await fs.open(directory, 'r'); await handle.sync(); }
  catch (error) { if (!['EPERM', 'EISDIR', 'EINVAL', 'ENOTSUP', 'EBADF', 'EACCES'].includes(error.code)) throw error; }
  finally { await handle?.close(); }
}
async function durablePrivate(file, bytes, stateDir) {
  await privateDirectory(stateDir, path.dirname(file));
  const temporary = `${file}.${randomUUID()}.tmp`;
  const handle = await fs.open(temporary, 'wx', 0o600);
  try { await handle.writeFile(bytes); await handle.sync(); } finally { await handle.close(); }
  try { await fs.lstat(file); throw conflict('Recovery record already exists'); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }
  await fs.rename(temporary, file);
  await syncDirectory(path.dirname(file));
}
async function durableJson(file, value, stateDir) { await durablePrivate(file, Buffer.from(JSON.stringify(value, null, 2) + '\n'), stateDir); }

// Walk lexical ancestors too: realpath alone would silently accept a substituted junction.
async function rootIdentity(project, expected) {
  const absolute = path.resolve(project), parts = absolute.slice(path.parse(absolute).root.length).split(path.sep).filter(Boolean);
  let current = path.parse(absolute).root;
  for (const part of parts) {
    current = path.join(current, part);
    const stat = await fs.lstat(current);
    if (stat.isSymbolicLink() || !stat.isDirectory()) throw conflict('Project root or ancestor is linked or not a directory');
  }
  const real = await fs.realpath(absolute);
  if (real !== absolute) throw conflict('Project root spelling or physical identity changed');
  const actual = identity(await fs.lstat(absolute));
  if (expected && !sameIdentity(actual, expected)) throw conflict('Original project root identity changed');
  return actual;
}
async function exactPath(root, name, { createParents = false, createdDirectories } = {}) {
  portablePath(name);
  let current = root;
  const parts = name.split('/');
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i], last = i === parts.length - 1;
    const entries = await fs.readdir(current);
    const aliases = entries.filter(entry => entry.normalize('NFC').toLowerCase() === part.normalize('NFC').toLowerCase());
    if (aliases.some(entry => entry !== part) || aliases.length > 1) throw conflict(`Case or path alias conflict: ${name}`);
    current = path.join(current, part);
    let stat;
    try { stat = await fs.lstat(current); }
    catch (error) {
      if (error.code !== 'ENOENT') throw error;
      if (last) return { target: current, stat: null };
      if (!createParents) return { target: path.join(root, name), stat: null };
      await fs.mkdir(current);
      createdDirectories?.push(path.relative(root, current).split(path.sep).join('/'));
      stat = await fs.lstat(current);
    }
    if (stat.isSymbolicLink()) throw conflict(`Linked project path is unsupported: ${name}`);
    if (!isWithin(root, await fs.realpath(current)) || await fs.realpath(current) !== current) throw conflict(`Physical path alias conflict: ${name}`);
    if (!last && !stat.isDirectory()) throw conflict(`Project parent is not a directory: ${name}`);
    if (last && (!stat.isFile() || stat.nlink !== 1)) throw conflict(`Project target is nonregular or has aliases: ${name}`);
    if (last) return { target: current, stat };
  }
}
async function inspectTarget(manifest, change, expectedHash, options) {
  await rootIdentity(manifest.project, manifest.rootIdentity);
  const target = await exactPath(manifest.project, change.path, options);
  const actualHash = target.stat ? sha256(await readBounded(target.target, 128 * 1024)) : null;
  if (actualHash !== expectedHash) throw conflict(`Original changed or create collision: ${change.path}`);
  return target;
}
async function validRevision(ledger, runId, revisionId) {
  const run = ledger.getRun(runId), revision = ledger.revision(runId);
  if (!revision || !revision.valid || revision.id !== revisionId || run.cancel_requested || !['awaiting-human-review', 'accepted'].includes(run.status)) throw conflict('Revision is not current and reviewable for application');
  const prepared = await prepareRun(run.spec, { stateDir: ledger.stateDir });
  if (prepared.inputHash !== run.input_hash) throw conflict('Original source or request inputs changed since review');
  for (const artifact of ledger.artifacts(runId).filter(a => a.valid)) if (!await verifyArtifact(artifact, ledger.stateDir)) throw conflict('Reviewed artifact changed or is missing');
  const packet = ledger.stageArtifact(runId, 'packet'), proposalRecord = ledger.stageArtifact(runId, 'proposal'), reviewRecord = ledger.stageArtifact(runId, 'review');
  if (!packet || !proposalRecord || !reviewRecord || revision.review_artifact !== reviewRecord.id) throw conflict('Validated review artifacts are unavailable');
  const request = await readJson(path.join(packet.path, 'request.json')), proposal = await readJson(proposalRecord.path);
  (run.spec.adapter === 'react-vite-v1' ? validateReactProposal : validateProposal)(proposal, request);
  const review = await readJson(path.join(reviewRecord.path, 'review.json'));
  if (review.requestId !== request.requestId || review.changes.length !== proposal.changes.length) throw conflict('Review does not match the exact proposal');
  const changes = proposal.changes.map(change => {
    portablePath(change.path);
    if (change.encoding && change.encoding !== 'utf8') throw conflict('Reviewed application currently supports text create/replace only; binary assets cannot be applied');
    const operation = change.operation ?? 'replace', afterSha256 = sha256(Buffer.from(change.content));
    const reviewed = review.changes.find(item => item.path === change.path);
    if (!reviewed || reviewed.beforeSha256 !== change.beforeSha256 || reviewed.afterSha256 !== afterSha256 || (reviewed.operation ?? 'replace') !== operation) throw conflict('Review file hashes do not match the exact proposal');
    return { path: change.path, operation, beforeSha256: change.beforeSha256, afterSha256, bytes: Buffer.byteLength(change.content) };
  });
  const diffPath = path.join(reviewRecord.path, 'changes.patch'), diffBytes = await readBounded(diffPath);
  const manifest = { version: 1, runId, revisionId, inputHash: run.input_hash, requestId: request.requestId, proposalHash: proposalRecord.sha256, reviewHash: reviewRecord.sha256, project: run.spec.project, rootIdentity: await rootIdentity(run.spec.project), summary: proposal.summary, changes, diffPath, diffSha256: sha256(diffBytes) };
  for (const change of changes) await inspectTarget(manifest, change, change.beforeSha256);
  return { manifest, proposal, request, diff: diffBytes.toString('utf8') };
}
async function withOwner(stateDir, operation) {
  const ledger = await Ledger.open(stateDir);
  try { ledger.claim(); return await operation(ledger); } finally { ledger.close(); }
}
const preparedPath = (stateDir, hash) => path.join(stateDir, 'applications', 'prepared', `${hash}.json`);
const applicationPath = (stateDir, id) => path.join(stateDir, 'applications', 'records', id);
const applicationIdFor = hash => sha256(`reviewed-application-v1:${hash}`);
const writeIdFor = (applicationId, file) => sha256(JSON.stringify([
  applicationId, file.path, file.operation, file.beforeSha256, file.afterSha256,
]));

export async function prepareApplication({ stateDir, runId, revisionId }) {
  const status = await statusRun({ stateDir, runId });
  if (status.integrity !== 'checked') throw conflict('Local orchestration owner is busy; wait before reviewing application');
  return withOwner(stateDir, async ledger => {
    const { manifest, diff } = await validRevision(ledger, runId, revisionId);
    const changeSetHash = sha256(JSON.stringify(manifest)), manifestPath = preparedPath(ledger.stateDir, changeSetHash);
    try { const stored = await readJson(manifestPath); if (sha256(JSON.stringify(stored)) !== changeSetHash) throw conflict('Prepared change-set integrity mismatch'); }
    catch (error) { if (error.code !== 'ENOENT') throw error; await durableJson(manifestPath, manifest, ledger.stateDir); }
    return { ...manifest, id: changeSetHash, changeSetHash, manifestPath, diff };
  });
}
async function appendReceipt(ledger, receipt) {
  receipt.sequence = (receipt.sequence ?? 0) + 1;
  receipt.updatedAt = Date.now();
  await durableJson(path.join(applicationPath(ledger.stateDir, receipt.applicationId), 'journal', `${String(receipt.sequence).padStart(8, '0')}.json`), receipt, ledger.stateDir);
}
async function readReceipt(stateDir, applicationId) {
  if (!idPattern.test(applicationId ?? '')) throw conflict('Valid application identity is required');
  const directory = applicationPath(stateDir, applicationId);
  const names = (await fs.readdir(path.join(directory, 'journal'))).filter(name => /^\d{8}\.json$/.test(name)).sort();
  if (!names.length) throw conflict('Application recovery journal is missing');
  const receipt = await readJson(path.join(directory, 'journal', names.at(-1)));
  if (receipt.applicationId !== applicationId || applicationIdFor(receipt.changeSetHash) !== applicationId) throw conflict('Application recovery identity mismatch');
  return receipt;
}

async function applicationSource(ledger, applicationId) {
  const receipt = await readReceipt(ledger.stateDir, applicationId);
  if (receipt.status !== 'applied' || receipt.files.some(file => file.status !== 'applied' || file.operation !== 'replace'))
    throw conflict('Source can advance only from a committed text-replacement application');
  const prior = ledger.getRun(receipt.runId), packet = ledger.stageArtifact(receipt.runId, 'packet');
  // A status read after publication may already have invalidated the old run's
  // artifacts. Verify the retained packet against its original digest either way.
  const retained = packet ?? ledger.artifacts(receipt.runId).filter(record => record.role === 'packet').at(-1);
  if (!retained || !await verifyArtifact(retained, ledger.stateDir)) throw conflict('Previous source snapshot is unavailable');
  const previous = await readJson(path.join(retained.path, 'request.json'));
  const manifest = await readJson(preparedPath(ledger.stateDir, receipt.changeSetHash));
  if (sha256(JSON.stringify(manifest)) !== receipt.changeSetHash || manifest.runId !== receipt.runId ||
      manifest.revisionId !== receipt.revisionId || manifest.requestId !== previous.requestId ||
      manifest.inputHash !== prior.input_hash || manifest.project !== receipt.project ||
      !sameIdentity(manifest.rootIdentity, receipt.rootIdentity) || manifest.changes.length !== receipt.files.length)
    throw conflict('Previous application and source identities do not match');
  const next = new Map(previous.files.map(file => [file.path, file.sha256]));
  for (const [index, change] of manifest.changes.entries()) {
    const file = receipt.files[index];
    if (writeIdFor(receipt.applicationId, file) !== writeIdFor(receipt.applicationId, change) || next.get(file.path) !== file.beforeSha256)
      throw conflict('Application write does not match the frozen source');
    next.set(file.path, file.afterSha256);
  }
  return { receipt, spec: prior.spec, request: previous, sourceFingerprint: sha256(JSON.stringify([...next])) };
}

async function inspectApplicationSource(stateDir, source, spec, temporary) {
  await rootIdentity(source.receipt.project, source.receipt.rootIdentity);
  const prepared = await prepareRun(spec, { stateDir });
  await rootIdentity(source.receipt.project, source.receipt.rootIdentity);
  const omissions = temporary ? prepared.omissions.filter(file => file.path !== path.relative(source.receipt.project, temporary).split(path.sep).join('/')) : prepared.omissions;
  if (prepared.sourceFingerprint !== source.sourceFingerprint || JSON.stringify(omissions) !== JSON.stringify(source.request.omissions))
    throw conflict('Project source tree changed outside Studio’s application');
  for (const field of ['guidance', 'references', 'tools']) {
    if (JSON.stringify(prepared.request[field]) !== JSON.stringify(source.request[field]))
      throw conflict(`Frozen task ${field} changed`);
  }
  return prepared;
}

export async function inspectCommittedApplication({ stateDir, applicationId, scopeId }) {
  return withOwner(stateDir, async ledger => {
    const source = await applicationSource(ledger, applicationId);
    if (source.receipt.directEditScope !== scopeId) throw conflict('Application belongs to another edit scope');
    return inspectApplicationSource(ledger.stateDir, source, source.spec);
  });
}

export async function advanceApplicationSource({ stateDir, applicationId, requestKey, scopeId, testOnlyHooks = {} }) {
  const next = await withOwner(stateDir, async ledger => {
    const source = await applicationSource(ledger, applicationId);
    if (source.receipt.directEditScope !== scopeId) throw conflict('Application belongs to another edit scope');
    if (scopeId) checkScope(ledger.stateDir, await readDirectEditScope({ stateDir, scopeId }));
    const prepared = await inspectApplicationSource(ledger.stateDir, source, { ...source.spec, requestKey });
    const id = sha256(prepared.spec.requestKey).slice(0, 24);
    // The runner inspects twice, including immediately before packet commit.
    // Pin its input assignment only for Studio successors. Existing runners,
    // artifacts and prepared change-set identities use the same format as before.
    ledger.db.exec(`
      CREATE TABLE IF NOT EXISTS studio_source_expectations (
        run_id TEXT PRIMARY KEY, application_id TEXT NOT NULL, input_hash TEXT NOT NULL
      );
      CREATE TRIGGER IF NOT EXISTS studio_source_identity BEFORE UPDATE OF input_hash ON runs
      WHEN EXISTS (SELECT 1 FROM studio_source_expectations WHERE run_id = NEW.id AND input_hash <> NEW.input_hash)
      BEGIN SELECT RAISE(ABORT, 'Studio successor source identity changed before packet commit'); END;
    `);
    const binding = ledger.db.prepare('SELECT * FROM studio_source_expectations WHERE run_id = ?').get(id);
    if (binding ? binding.application_id !== applicationId || binding.input_hash !== prepared.inputHash : ledger.findKey(requestKey))
      throw conflict('Successor request key is already bound to another source');
    // Record the pin first under the same owner. A crash before createRun leaves
    // a reserved identity that the same transition can safely retry.
    if (!binding) ledger.db.prepare('INSERT INTO studio_source_expectations VALUES (?, ?, ?)').run(id, applicationId, prepared.inputHash);
    ledger.createRun({ id, requestKey, specHash: sha256(JSON.stringify(prepared.spec)), inputHash: prepared.inputHash, spec: prepared.spec });
    return { source, prepared, id };
  });
  await testOnlyHooks.afterInspection?.();
  let run;
  try { run = await startRun({ stateDir, spec: next.prepared.spec }); }
  catch (error) {
    if (error.message === 'Studio successor source identity changed before packet commit')
      await withOwner(stateDir, ledger => ledger.invalidate(next.id, error.message));
    throw error;
  }
  try {
    const current = await inspectApplicationSource(stateDir, next.source, next.prepared.spec);
    if (run.status !== 'waiting-external-response' || run.inputHash !== current.inputHash || run.inputHash !== next.prepared.inputHash)
      throw conflict('Canonical successor did not retain its checked source identity');
  } catch (error) {
    await withOwner(stateDir, ledger => ledger.invalidate(next.id, 'Studio successor source or root changed before admission'));
    throw error;
  }
  return run;
}

function scopeDirectory(stateDir, id) {
  if (!/^[a-f0-9-]{36}$/.test(id ?? '')) throw conflict('Exact live edit scope is required');
  return path.join(stateDir, 'direct-edit', id);
}
export function canDirectEditPath(name) {
  return /\.(?:html|css|scss|js|jsx|ts|tsx|mjs)$/i.test(name) && !/(?:^|[./_-])(?:config|lock|secret|credential|service-account|env)(?:[./_-]|$)/i.test(name);
}
export function directGrantRevoked(stateDir, grant) {
  return !!grant.directEditScope && existsSync(path.join(scopeDirectory(stateDir, grant.directEditScope), 'revoked'));
}
export function assertDirectGrantActive(stateDir, grant) {
  if (directGrantRevoked(stateDir, grant))
    throw conflict('Live edit scope was revoked');
}
export async function assertDirectRoot(scope) {
  await rootIdentity(scope.project, scope.rootIdentity);
}
export function assertDirectProposal(grant, proposal) {
  if (grant.directEditScope && proposal.changes.some(change =>
    (change.operation ?? 'replace') !== 'replace' || (change.encoding ?? 'utf8') !== 'utf8' ||
    !grant.editPolicy.editablePaths.includes(change.path) || sha256(Buffer.from(change.content)) === change.beforeSha256))
    throw conflict('Proposal contains a change outside the live edit scope');
}
function checkScope(stateDir, scope) {
  if (existsSync(path.join(scopeDirectory(stateDir, scope.id), 'revoked'))) throw conflict('Live edit scope was revoked');
  if (Date.now() >= scope.expiresAt) throw conflict('Live edit task allowance expired');
}
export async function readDirectEditScope({ stateDir, scopeId }) {
  const scope = await readJson(path.join(scopeDirectory(stateDir, scopeId), 'scope.json'));
  if (scope.id !== scopeId) throw conflict('Live edit scope identity changed');
  return { ...scope, revoked: existsSync(path.join(scopeDirectory(stateDir, scope.id), 'revoked')) };
}
export async function revokeDirectEditScope(input) {
  const scope = await readDirectEditScope(input);
  try { await durablePrivate(path.join(scopeDirectory(input.stateDir, scope.id), 'revoked'), Buffer.from('revoked\n'), input.stateDir); }
  catch (error) { if (!existsSync(path.join(scopeDirectory(input.stateDir, scope.id), 'revoked'))) throw error; }
  return { revoked: true };
}
export async function createDirectEditScope({ stateDir, runId, paths, expectedInputHash, expiresAt, limits }) {
  if (!Array.isArray(paths) || !paths.length || paths.length > 30 || new Set(paths).size !== paths.length || !Number.isSafeInteger(expiresAt) || expiresAt <= Date.now())
    throw conflict('Choose exact existing UI files and a bounded live edit allowance');
  return withOwner(stateDir, async ledger => {
    const run = ledger.getRun(runId), prepared = await prepareRun(run.spec, { stateDir: ledger.stateDir });
    const packet = ledger.stageArtifact(runId, 'packet');
    if (!packet || !await verifyArtifact(packet, ledger.stateDir) || prepared.inputHash !== expectedInputHash || run.input_hash !== expectedInputHash)
      throw conflict('Live edit source changed before scope authorization');
    const root = await rootIdentity(run.spec.project);
    const id = randomUUID(), directory = scopeDirectory(ledger.stateDir, id);
    const files = paths.map(name => {
      portablePath(name);
      const file = prepared.request.files.find(file => file.path === name && file.kind === 'text');
      if (!file || !canDirectEditPath(name) ||
          (run.spec.projectPolicy && !run.spec.projectPolicy.editablePaths.includes(name))) throw conflict(`Path is unavailable for live editing: ${name}`);
      return { path: name, originalHash: file.sha256 };
    });
    const scope = { version: 1, id, project: run.spec.project, rootIdentity: root, initialRunId: runId, initialInputHash: expectedInputHash, files, expiresAt, limits };
    for (const [index, file] of files.entries()) {
      const target = await inspectTarget(scope, file, file.originalHash);
      const bytes = await readBounded(target.target, 128 * 1024);
      if (sha256(bytes) !== file.originalHash) throw conflict(`Scope original changed: ${file.path}`);
      await durablePrivate(path.join(directory, 'originals', String(index)), bytes, ledger.stateDir);
    }
    await inspectApplicationSource(ledger.stateDir, { receipt: scope, sourceFingerprint: prepared.sourceFingerprint, request: prepared.request }, run.spec);
    await durableJson(path.join(directory, 'scope.json'), scope, ledger.stateDir);
    return scope;
  });
}

export async function publishDirectEdit({ stateDir, runId, revisionId, scopeId, authorize, signal, testOnlyHooks }) {
  const scope = await readDirectEditScope({ stateDir, scopeId });
  checkScope(stateDir, scope);
  const prepared = await prepareApplication({ stateDir, runId, revisionId });
  return applyRevision({ stateDir, runId, revisionId, changeSetHash: prepared.changeSetHash, approved: true, directEdit: { scope, authorize }, signal, testOnlyHooks });
}
function rollbackStatus(files) {
  if (files.some(file => file.status === 'conflict')) return 'rollback-conflict';
  if (files.every(file => ['rolled-back', 'pending'].includes(file.status))) return 'rolled-back';
  return files.some(file => file.status === 'rolled-back') ? 'partially-rolled-back' : 'partial';
}
async function inferInterrupted(receipt, { ownerEnded = true } = {}) {
  if (!['applying', 'rolling-back'].includes(receipt.status)) return receipt;
  for (const file of receipt.files.filter(file => ['writing', 'restoring'].includes(file.status))) {
    try {
      await rootIdentity(receipt.project, receipt.rootIdentity);
      const current = await exactPath(receipt.project, file.path);
      const hash = current.stat ? sha256(await readBounded(current.target, 128 * 1024)) : null;
      if (file.status === 'writing') file.status = hash === file.afterSha256 ? 'applied' : hash === file.beforeSha256 ? 'pending' : 'conflict';
      else file.status = hash === file.beforeSha256 ? 'rolled-back' : hash === file.afterSha256 ? 'applied' : 'conflict';
    } catch { file.status = 'conflict'; }
  }
  receipt.status = receipt.status === 'rolling-back' ? rollbackStatus(receipt.files) : 'partial';
  if (ownerEnded) {
    receipt.error = 'Owner ended before application completion; file outcomes were recovered from before/after hashes';
    receipt.interrupted = true;
  }
  receipt.recoveryAvailable = receipt.files.some(file => ['applied', 'conflict'].includes(file.status));
  return receipt;
}
function publicReceipt(receipt) {
  const { sequence, files, ...safe } = receipt;
  return {
    ...safe,
    files: files.map(file => ({ ...file, writeId: writeIdFor(receipt.applicationId, file) })),
  };
}
export async function listApplications({ stateDir, runId }) {
  const ledger = await Ledger.open(stateDir);
  try {
    const directory = path.join(ledger.stateDir, 'applications', 'records');
    let entries;
    try { entries = await fs.readdir(directory, { withFileTypes: true }); } catch (error) { if (error.code === 'ENOENT') return []; throw error; }
    const receipts = [];
    const owner = ledger.db.prepare('SELECT * FROM ownership WHERE id=1').get();
    let ownerAlive = !!owner;
    if (owner?.hostname === os.hostname()) { try { process.kill(owner.pid, 0); } catch (error) { if (error.code === 'ESRCH') ownerAlive = false; } }
    for (const entry of entries) {
      if (!entry.isDirectory() || !idPattern.test(entry.name)) continue;
      const receipt = await readReceipt(ledger.stateDir, entry.name);
      if (!runId || receipt.runId === runId) receipts.push(publicReceipt(ownerAlive ? receipt : await inferInterrupted(receipt)));
    }
    return receipts.sort((a, b) => b.createdAt - a.createdAt);
  } finally { ledger.close(); }
}
async function newerPublishedWrites(ledger, receipt) {
  const writes = new Set();
  if (!receipt.directEditScope) return writes;
  const entries = await fs.readdir(path.join(ledger.stateDir, 'applications', 'records'), { withFileTypes: true });
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name === receipt.applicationId || !idPattern.test(entry.name)) continue;
    const newer = await readReceipt(ledger.stateDir, entry.name);
    if (newer.createdAt <= receipt.createdAt || newer.project !== receipt.project || !sameIdentity(newer.rootIdentity, receipt.rootIdentity)) continue;
    await inferInterrupted(newer, { ownerEnded: false });
    for (const file of newer.files) {
      if (['applied', 'conflict'].includes(file.status)) writes.add(JSON.stringify([file.path, file.afterSha256]));
    }
  }
  return writes;
}
async function stageAndWrite(manifest, file, bytes, expectedHash, { createdDirectories, beforePublish, checkSource, checkpoint } = {}) {
  const target = await inspectTarget(manifest, file, expectedHash, { createParents: true, createdDirectories });
  const temporary = path.join(path.dirname(target.target), `.workflow-apply-${randomUUID()}.tmp`);
  const handle = await fs.open(temporary, 'wx', target.stat ? target.stat.mode & 0o777 : 0o644);
  let writeAttempted = false;
  try {
    try { await handle.writeFile(bytes); await handle.sync(); } finally { await handle.close(); }
    await inspectTarget(manifest, file, expectedHash);
    await beforePublish?.();
    if (checkSource) await checkSource(temporary);
    // Journal durability can take time; recheck after it and immediately before publication.
    await inspectTarget(manifest, file, expectedHash);
    checkpoint?.();
    writeAttempted = true;
    if (expectedHash === null) { await fs.link(temporary, target.target); await fs.unlink(temporary); }
    else await fs.rename(temporary, target.target);
    await syncDirectory(path.dirname(target.target));
  } catch (error) { error.applyWriteAttempted = writeAttempted; throw error; }
  finally { await fs.unlink(temporary).catch(error => { if (error.code !== 'ENOENT') throw error; }); }
}

export async function applyRevision({ stateDir, runId, revisionId, changeSetHash, approved, directEdit, signal, testOnlyHooks = {} }) {
  requireApproval(approved); validateHash(changeSetHash);
  return withOwner(stateDir, async ledger => {
    const applicationId = applicationIdFor(changeSetHash);
    try {
      const previous = await readReceipt(ledger.stateDir, applicationId);
      if (previous.runId !== runId || previous.revisionId !== revisionId) throw conflict('Application does not match the exact run and revision');
      if (directEdit && previous.directEditScope !== directEdit.scope.id) throw conflict('Existing application belongs to a different authorization');
      const wasInterrupted = previous.interrupted;
      const recovered = await inferInterrupted(previous);
      if (recovered.interrupted && !wasInterrupted) await appendReceipt(ledger, recovered);
      return publicReceipt(recovered);
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
    const manifest = await readJson(preparedPath(ledger.stateDir, changeSetHash));
    if (sha256(JSON.stringify(manifest)) !== changeSetHash || manifest.runId !== runId || manifest.revisionId !== revisionId) throw conflict('Reviewed change-set identity mismatch');
    const current = await validRevision(ledger, runId, revisionId);
    if (sha256(JSON.stringify(current.manifest)) !== changeSetHash) throw conflict('Reviewed change-set or original root changed');
    const scope = directEdit?.scope;
    const verifyAuthority = () => {
      if (!scope) return;
      checkScope(ledger.stateDir, scope);
      try { directEdit.authorize?.(); }
      catch { throw conflict('The attached client or its grant lost authorization before publication'); }
    };
    const expected = scope ? new Map(current.request.files.map(file => [file.path, file.sha256])) : null;
    const checkSource = scope ? temporary => inspectApplicationSource(ledger.stateDir, { receipt: scope, sourceFingerprint: sha256(JSON.stringify([...expected])), request: current.request }, ledger.getRun(runId).spec, temporary) : undefined;
    if (scope) {
      verifyAuthority();
      if (scope.project !== manifest.project || !sameIdentity(scope.rootIdentity, manifest.rootIdentity))
        throw conflict('Run is outside the authorized live source lineage');
      if (runId === scope.initialRunId) {
        if (scope.initialInputHash !== manifest.inputHash) throw conflict('Initial live source identity changed');
      } else {
        const binding = ledger.db.prepare('SELECT * FROM studio_source_expectations WHERE run_id = ?').get(runId);
        if (binding?.input_hash !== manifest.inputHash) throw conflict('Run is outside the authorized live source lineage');
        const parent = await readReceipt(ledger.stateDir, binding.application_id);
        if (parent.directEditScope !== scope.id || parent.status !== 'applied') throw conflict('The previous live application is no longer current');
      }
      if (manifest.changes.some(change => change.operation !== 'replace' || change.beforeSha256 === change.afterSha256 || !scope.files.some(file => file.path === change.path)))
        throw conflict('Live edit changes are outside the exact replacement scope');
      for (const [index, file] of scope.files.entries()) {
        const bytes = await readBounded(path.join(scopeDirectory(ledger.stateDir, scope.id), 'originals', String(index)), 128 * 1024);
        if (sha256(bytes) !== file.originalHash) throw conflict('Live edit original recovery bytes changed');
      }
      await checkSource();
    }
    const receipt = { version: 1, applicationId, runId, revisionId, changeSetHash, project: manifest.project, rootIdentity: manifest.rootIdentity, ...(scope ? { directEditScope: scope.id } : {}), status: 'applying', createdAt: Date.now(), files: manifest.changes.map(change => ({ ...change, status: 'pending', backupPath: null })), createdDirectories: [], error: null, recoveryAvailable: false };
    await appendReceipt(ledger, receipt);
    let activeFile;
    try {
      abort(signal);
      for (let index = 0; index < receipt.files.length; index++) {
        const file = receipt.files[index];
        const target = await inspectTarget(manifest, file, file.beforeSha256);
        if (file.operation === 'replace') {
          const bytes = await readBounded(target.target, 128 * 1024);
          if (sha256(bytes) !== file.beforeSha256) throw conflict(`Original changed before backup: ${file.path}`);
          file.backupPath = path.join(applicationPath(ledger.stateDir, applicationId), 'backups', `${index}.original`);
          await durablePrivate(file.backupPath, bytes, ledger.stateDir);
        }
      }
      await appendReceipt(ledger, receipt);
      for (let index = 0; index < receipt.files.length; index++) {
        const file = receipt.files[index];
        activeFile = file;
        ledger.heartbeat(); abort(signal);
        if (ledger.getRun(runId).cancel_requested) abort({ aborted: true });
        await testOnlyHooks.beforeWrite?.({ index, path: file.path, applicationId });
        abort(signal);
        const content = current.proposal.changes.find(change => change.path === file.path).content;
        await stageAndWrite(manifest, file, Buffer.from(content), file.beforeSha256, { createdDirectories: receipt.createdDirectories, beforePublish: async () => { abort(signal); if (ledger.getRun(runId).cancel_requested) abort({ aborted: true }); file.status = 'writing'; await appendReceipt(ledger, receipt); await testOnlyHooks.beforePublish?.({ index, path: file.path, applicationId }); }, checkSource, checkpoint: () => { abort(signal); if (ledger.getRun(runId).cancel_requested) abort({ aborted: true }); verifyAuthority(); } });
        expected?.set(file.path, file.afterSha256);
        await testOnlyHooks.afterWriteBeforeJournal?.({ index, path: file.path, applicationId });
        file.status = 'applied'; receipt.recoveryAvailable = true; await appendReceipt(ledger, receipt);
        await testOnlyHooks.afterWrite?.({ index, path: file.path, applicationId });
      }
      receipt.status = 'applied';
    } catch (error) {
      if (error.applyWriteAttempted === false && activeFile?.status === 'writing') activeFile.status = 'pending';
      await inferInterrupted(receipt, { ownerEnded: false });
      receipt.status = receipt.files.some(file => ['applied', 'conflict'].includes(file.status)) ? 'partial' : error.code === 'ABORT_ERR' ? 'cancelled' : 'failed';
      receipt.error = safeError(error);
    }
    await appendReceipt(ledger, receipt);
    ledger.event(runId, 'application', `${applicationId}: ${receipt.status}`);
    return publicReceipt(receipt);
  });
}

export async function rollbackApplication({ stateDir, applicationId, writeId, approved, signal }) {
  requireApproval(approved);
  if (writeId !== undefined && (typeof writeId !== 'string' || !idPattern.test(writeId)))
    throw conflict('An exact write identity is required for individual Undo');
  return withOwner(stateDir, async ledger => {
    const stored = await readReceipt(ledger.stateDir, applicationId);
    const needsRecovery = ['applying', 'rolling-back'].includes(stored.status);
    const receipt = await inferInterrupted(stored);
    const selected = writeId === undefined ? null : receipt.files.find(file => writeIdFor(applicationId, file) === writeId);
    if (writeId !== undefined && !selected) throw conflict('This write does not belong to the application');
    if (selected?.status === 'pending') throw conflict('This write was never applied');
    if (needsRecovery) await appendReceipt(ledger, receipt);
    if (receipt.status === 'rolled-back' || selected?.status === 'rolled-back') return publicReceipt(receipt);
    const newerWrites = await newerPublishedWrites(ledger, receipt);
    receipt.status = 'rolling-back'; receipt.error = null;
    await appendReceipt(ledger, receipt);
    const files = selected ? [selected] : [...receipt.files].reverse();
    for (const file of files) {
      if (['pending', 'rolled-back'].includes(file.status)) continue;
      try {
        ledger.heartbeat(); abort(signal);
        if (newerWrites.has(JSON.stringify([file.path, file.afterSha256]))) throw conflict(`A newer application owns the published bytes: ${file.path}`);
        await inspectTarget(receipt, file, file.afterSha256);
        let bytes;
        if (file.operation === 'replace') {
          if (!file.backupPath || !isWithin(applicationPath(ledger.stateDir, applicationId), file.backupPath)) throw conflict('Original recovery backup is unavailable');
          bytes = await readBounded(file.backupPath, 128 * 1024);
          if (sha256(bytes) !== file.beforeSha256) throw conflict('Original recovery backup integrity mismatch');
        }
        file.status = 'restoring'; await appendReceipt(ledger, receipt);
        if (file.operation === 'create') {
          await inspectTarget(receipt, file, file.afterSha256); abort(signal);
          await fs.unlink(path.join(receipt.project, file.path));
          await syncDirectory(path.dirname(path.join(receipt.project, file.path)));
        } else await stageAndWrite(receipt, file, bytes, file.afterSha256, { checkpoint: () => abort(signal) });
        file.status = 'rolled-back';
        delete file.error;
        await appendReceipt(ledger, receipt);
      } catch (error) {
        if (error.code === 'ABORT_ERR') {
          if (file.status === 'restoring') file.status = 'applied';
          receipt.error = 'Rollback cancelled at a safe checkpoint';
          break;
        }
        file.status = 'conflict'; file.error = safeError(error);
        await appendReceipt(ledger, receipt);
      }
    }
    receipt.status = rollbackStatus(receipt.files);
    if (receipt.status === 'rollback-conflict') receipt.error = 'Newer edits or changed paths were preserved. Inspect the applied files for recovery details.';
    receipt.recoveryAvailable = receipt.files.some(file => ['applied', 'conflict', 'restoring'].includes(file.status));
    await appendReceipt(ledger, receipt);
    ledger.event(receipt.runId, 'application-rollback', `${applicationId}: ${receipt.status}`);
    return publicReceipt(receipt);
  });
}

function runGit(args, { input = null, extraEnv = null, cwd = undefined } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn('git', args, {
      cwd,
      shell: false,
      windowsHide: true,
      env: extraEnv ? { ...process.env, ...extraEnv } : process.env,
      stdio: [input !== null ? 'pipe' : 'ignore', 'pipe', 'pipe'],
    });
    const out = [];
    const err = [];
    child.stdout.on('data', (chunk) => out.push(chunk));
    child.stderr.on('data', (chunk) => err.push(chunk));
    child.on('error', reject);
    child.on('close', (code) => {
      const stdout = Buffer.concat(out).toString('utf8');
      const stderr = Buffer.concat(err).toString('utf8');
      if (code === 0) resolve(stdout);
      else reject(Object.assign(new Error(stderr.trim() || `git exited with status ${code}`), { code, stderr }));
    });
    if (input !== null) {
      child.stdin.end(input);
    }
  });
}

export async function exportReviewedGitBranch({ stateDir, runId, revisionId, branchName, approved } = {}) {
  requireApproval(approved);
  const prepared = await prepareApplication({ stateDir, runId, revisionId });
  const { proposal } = await withOwner(stateDir, (ledger) => validRevision(ledger, runId, revisionId));
  const rawBranch = branchName === undefined || branchName === ''
    ? `review/studio-${String(runId).slice(0, 8)}`
    : branchName;
  const safeBranch = typeof rawBranch === 'string' ? rawBranch.trim() : '';
  if (
    !safeBranch ||
    safeBranch.length > 80 ||
    safeBranch.startsWith('-') ||
    safeBranch.includes('..') ||
    safeBranch.includes('//') ||
    safeBranch.endsWith('/') ||
    safeBranch.endsWith('.lock') ||
    !/^[A-Za-z0-9][A-Za-z0-9._/-]{0,79}$/.test(safeBranch)
  ) {
    throw conflict('Choose a valid Git branch name such as review/studio-revision.');
  }

  let repoRoot;
  try {
    repoRoot = await fs.realpath((await runGit(['-C', prepared.project, 'rev-parse', '--show-toplevel'])).trim());
  } catch {
    throw conflict('This project folder is not inside an initialized Git repository. Use Download patch or Export zip instead.');
  }
  const projectReal = await fs.realpath(prepared.project);
  if (!isWithin(repoRoot, projectReal)) {
    throw conflict('Project folder resolves outside its Git repository root.');
  }

  let headSha;
  try {
    headSha = (await runGit(['-C', repoRoot, 'rev-parse', '--verify', 'HEAD^{commit}'])).trim();
  } catch {
    throw conflict('Target Git repository needs at least one initial commit before exporting a review branch.');
  }

  let branchExists = false;
  try {
    await runGit(['-C', repoRoot, 'show-ref', '--verify', '--quiet', `refs/heads/${safeBranch}`]);
    branchExists = true;
  } catch {
    branchExists = false;
  }
  if (branchExists) {
    throw conflict(`Git branch "${safeBranch}" already exists; choose a new branch name.`);
  }

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'studio-git-branch-'));
  const tmpIndex = path.join(tmpDir, 'index');
  try {
    await runGit(['-C', repoRoot, 'read-tree', headSha], { extraEnv: { GIT_INDEX_FILE: tmpIndex } });
    for (const file of prepared.changes) {
      const change = proposal.changes.find((item) => item.path === file.path);
      if (!change || typeof change.content !== 'string') {
        throw conflict(`Reviewed proposal content missing for ${file.path}.`);
      }
      const bytes = Buffer.from(change.content, 'utf8');
      if (sha256(bytes) !== file.afterSha256) {
        throw conflict(`Reviewed proposal integrity mismatch for ${file.path}.`);
      }
      const blobSha = (await runGit(['-C', repoRoot, 'hash-object', '-w', '--stdin'], { input: bytes })).trim();
      const repoRel = path.relative(repoRoot, path.join(projectReal, file.path)).replaceAll('\\', '/');
      await runGit(
        ['-C', repoRoot, 'update-index', '--add', '--cacheinfo', `100644,${blobSha},${repoRel}`],
        { extraEnv: { GIT_INDEX_FILE: tmpIndex } },
      );
    }
    const treeSha = (await runGit(['-C', repoRoot, 'write-tree'], { extraEnv: { GIT_INDEX_FILE: tmpIndex } })).trim();

    let authorName = '';
    let authorEmail = '';
    try { authorName = (await runGit(['-C', repoRoot, 'config', '--get', 'user.name'])).trim(); } catch {}
    try { authorEmail = (await runGit(['-C', repoRoot, 'config', '--get', 'user.email'])).trim(); } catch {}
    const commitIdentity = {
      GIT_AUTHOR_NAME: authorName || 'UI Design Studio',
      GIT_AUTHOR_EMAIL: authorEmail || 'studio@local.invalid',
      GIT_COMMITTER_NAME: authorName || 'UI Design Studio',
      GIT_COMMITTER_EMAIL: authorEmail || 'studio@local.invalid',
    };
    const commitMessage = `UI Design Studio review (${String(runId).slice(0, 8)})\n\nRevision: ${prepared.revisionId}\nChange-set: ${prepared.changeSetHash}\nTarget: unmerged local review branch`;
    const commitSha = (
      await runGit(['-C', repoRoot, 'commit-tree', treeSha, '-p', headSha, '-m', commitMessage], {
        extraEnv: commitIdentity,
      })
    ).trim();
    await runGit(['-C', repoRoot, 'update-ref', `refs/heads/${safeBranch}`, commitSha, '']);
    return {
      exported: true,
      branchName: safeBranch,
      commitSha,
      baseHeadSha: headSha,
      changeSetHash: prepared.changeSetHash,
      fileCount: prepared.changes.length,
    };
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
}
