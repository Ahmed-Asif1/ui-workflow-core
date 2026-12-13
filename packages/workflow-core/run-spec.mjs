import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectProject, makeRequest, isWithin, sha256, checkStaticLocalDependencies } from './index.mjs';
import { hasPossibleSecret } from './sensitive-content.mjs';
import { physicalPath, readBounded } from './run-files.mjs';
import { normalizeProjectPolicy, inspectReactProject } from './react-vite.mjs';
import {selectProfile,analyzeSearch,buildProjectMap} from './workflow-profiles.mjs';
import { readProjectRules } from './project-rules.mjs';

export const RUN_VERSION = 1;
const coreDir = path.dirname(fileURLToPath(import.meta.url));
function keys(value, allowed, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`Invalid ${label}: unknown fields or object expected`);
  const unknown = Object.keys(value).filter(k => !allowed.includes(k));
  if (unknown.length) throw new Error(`Invalid ${label}: unknown fields or object expected (unsupported: ${unknown.slice(0, 5).map(k => JSON.stringify(k.slice(0, 40))).join(', ')}). If Studio was updated, restart it so the backend matches the UI.`);
}
function text(value, max, label) {
  if (typeof value !== 'string' || !value.trim() || Buffer.byteLength(value) > max || hasPossibleSecret(value) || value.includes('\0')) throw new Error(`Invalid ${label}: nonempty bounded text without detected credentials required`);
  return value.trim();
}
export function normalizeSpec(input, baseDir = process.cwd()) {
  keys(input, ['version','requestKey','adapter','project','brief','mustPreserve','mode','references','guidance','limits','projectPolicy','workflowProfile','allowStaticCreate'], 'run specification');
  const workflowProfile=selectProfile(input.workflowProfile,input.brief);
  if (input.version !== 1 || !['static-public-v1','react-vite-v1'].includes(input.adapter)) throw new Error('Supported version/adapters: 1 / static-public-v1, react-vite-v1');
  const react = input.adapter === 'react-vite-v1';
  if (react && input.mode !== 'manual') throw new Error('React/Vite currently requires manual mode');
  if (!react && input.projectPolicy !== undefined) throw new Error('projectPolicy is only supported by react-vite-v1');
  if (input.allowStaticCreate !== undefined && (react || typeof input.allowStaticCreate !== 'boolean' || (input.allowStaticCreate && input.mode !== 'manual'))) throw new Error('allowStaticCreate requires a boolean and can only be enabled in static manual review runs');
  const projectPolicy = react ? normalizeProjectPolicy(input.projectPolicy) : undefined;
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$/.test(input.requestKey ?? '')) throw new Error('requestKey must be 1–80 letters, digits, hyphens or underscores');
  if (!['manual','mock'].includes(input.mode)) throw new Error('mode must be manual or mock; connected providers unavailable');
  const project = path.resolve(baseDir, text(input.project, 4096, 'project path'));
  if (!Array.isArray(input.mustPreserve) || input.mustPreserve.length > 30) throw new Error('mustPreserve must be an array of at most 30 behaviors');
  const mustPreserve = input.mustPreserve.map(v => text(v, 1000, 'preserved behavior'));
  const guidance = input.guidance ?? [], references = input.references ?? [];
  if (!Array.isArray(guidance) || guidance.length > 4 || !Array.isArray(references) || references.length > 8) throw new Error('At most four guidance files and eight references supported');
  const ids = new Set();
  function selection(g, type) {
    keys(g, type === 'guidance' ? ['id','version','path'] : ['id','path','provenance','reuse','attach'], type);
    if (!/^[a-z0-9][a-z0-9-]{0,79}$/.test(g.id ?? '') || ids.has(g.id)) throw new Error('Selection IDs must be valid and unique');
    ids.add(g.id);
    const common = { id: g.id, path: path.resolve(baseDir, text(g.path, 4096, `${type} path`)) };
    if (type === 'guidance') return { ...common, version: text(g.version, 100, 'guidance version') };
    if (typeof g.attach !== 'boolean') throw new Error('Reference attach must explicitly authorize true or false');
    return { ...common, provenance: text(g.provenance, 1000, 'reference provenance'), reuse: text(g.reuse, 200, 'reference reuse rights'), attach: g.attach };
  }
  const limits = input.limits ?? {};
  keys(limits, ['maxAttempts','packetBytes'], 'limits');
  const maxAttempts = limits.maxAttempts ?? 3, packetBytes = limits.packetBytes ?? 800000;
  if (!Number.isSafeInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 5 || !Number.isSafeInteger(packetBytes) || packetBytes < 1 || packetBytes > 1024 * 1024) throw new Error('Limits require maxAttempts 1–5 and packetBytes 1–1048576');
  return { version: 1, requestKey: input.requestKey, adapter: input.adapter, project, brief: text(input.brief, 12288, 'brief'), mustPreserve, mode: input.mode, references: references.map(g => selection(g,'reference')), guidance: guidance.map(g => selection(g,'guidance')), limits: { maxAttempts, packetBytes }, ...(react ? { projectPolicy } : {}), ...(input.workflowProfile!==undefined||workflowProfile!=='ui'?{workflowProfile}:{}), ...(input.allowStaticCreate === true ? { allowStaticCreate: true } : {}) };
}

// These exact revisions add a gated static creation path while retaining the
// byte-identical legacy response, review, export, and application contracts.
// Unknown core edits retain their actual hashes and still invalidate stale
// packets. No alias is used for the opt-in policy or either journal file.
const staticCreateCompatibility = [
  ['index.mjs', '6c3ea440387f6ca59fd97c69b7ee1759ff0db8f98a2d91dcb8434de4b07c20c4', '125bc63594b32db2529fdbb4511def698719fd7f161b94acd38585af69d6fb5a'],
  ['runner.mjs', '64a29c4bcdea8ee92aae167463986ff6735dd9fdc0e507dabcb47814a802abea', '7829eb08cfed49bcd1d946e975ea1a8eb916c879105779f0476fa9b7fa1a6fdf'],
];

export async function toolIdentity(adapter = 'static-public-v1', { legacyPacket = false } = {}) {
  // Keep strict content hashes on the immutable ledger/journal/apply boundary; framework inspection,
  // analysis profiles, and declared checks are versioned declaratively ('v2').
  const coreFiles = ['index.mjs', 'run-files.mjs', 'ledger.mjs', 'runner.mjs'];
  const hashes = [];
  for (const file of coreFiles) {
    hashes.push([file, sha256(await fs.readFile(path.join(coreDir, file)))]);
  }
  if (legacyPacket && staticCreateCompatibility.every(([name, current]) => hashes.find(([file]) => file === name)?.[1] === current)) {
    for (const [name, , legacy] of staticCreateCompatibility) hashes.find(([file]) => file === name)[1] = legacy;
  }
  const applySha256 = sha256(await fs.readFile(path.join(coreDir, 'reviewed-apply.mjs')));
  return {
    node: process.versions.node,
    sqlite: process.versions.sqlite,
    platform: process.platform,
    arch: process.arch,
    adapter,
    engine: 'local-run-v2',
    adapterVersion: 'v2',
    analysisVersion: 'v2',
    checksVersion: 'v2',
    files: hashes,
    applySha256,
  };
}

export async function prepareRun(input, { stateDir, baseDir = process.cwd() } = {}) {
  const spec = normalizeSpec(input, baseDir);
  const root = await fs.realpath(spec.project), state = await physicalPath(stateDir);
  if (isWithin(root, state) || isWithin(state, root)) throw new Error('Private state must be separate from and outside the source project');
  const loadedRules = await readProjectRules(root);
  const rules = loadedRules.exists ? loadedRules.rules : null;
  const effectiveMustPreserve = rules?.mustPreserve?.length
    ? Array.from(new Set([...spec.mustPreserve, ...rules.mustPreserve])).slice(0, 16)
    : spec.mustPreserve;
  const react = spec.adapter === 'react-vite-v1';
  const effectivePolicy =
    react && rules?.includeDirs?.length && !spec.projectPolicy?.includeDirs?.length
      ? { ...spec.projectPolicy, includeDirs: rules.includeDirs }
      : spec.projectPolicy;
  const inventory = react ? await inspectReactProject(spec.project, effectivePolicy) : await inspectProject(root);
  if (inventory.files.some(file => typeof file.content === 'string' && hasPossibleSecret(file.content)))
    throw new Error('Source may contain a credential; remove sensitive content before preparing context');
  const allowedSkippedReasons = new Set([
    'private or generated path',
    'outside active UI source scope',
    'excluded by includeDirs scope',
    'auto-scoped to fit 100-file context budget',
    'auto-scoped to fit context byte budget',
  ]);
  const unsupported = inventory.skipped.filter(f => !allowedSkippedReasons.has(f.reason));
  if (unsupported.length) throw new Error(`Unsupported input: ${unsupported.map(f => `${f.path} (${f.reason})`).join(', ')}. ${spec.allowStaticCreate ? 'Static projects must contain only supported public source and assets.' : 'static-public-v1 preserves supported files only; SVG/framework/new files are unavailable.'}`);
  if (!react) checkStaticLocalDependencies(inventory.files, { caseInsensitiveHtml: spec.allowStaticCreate });
  const guidance = [];
  for (const guide of spec.guidance) {
    const bytes = await readBounded(guide.path, 32 * 1024);
    const content = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    text(content, 32 * 1024, 'selected guidance');
    guidance.push({ id: guide.id, version: guide.version, sha256: sha256(bytes), content, trust: 'selected-guidance-data' });
  }
  const references = [], attachments = [];
  let imageBytes = 0;
  const mimes = { '.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.webp':'image/webp','.avif':'image/avif' };
  for (const ref of spec.references) {
    const ext = path.extname(ref.path).toLowerCase(), mimeType = mimes[ext];
    if (!mimeType) throw new Error('Unsupported reference image format; use PNG, JPEG, WebP or AVIF');
    const bytes = await readBounded(ref.path, 12 * 1024 * 1024); imageBytes += bytes.length;
    if (imageBytes > 24 * 1024 * 1024) throw new Error('Reference image budget exceeds 24 MiB');
    const hash = sha256(bytes), pointer = `attachments/${ref.id}${ext}`;
    references.push({ id: ref.id, provenance: ref.provenance, reuse: ref.reuse, sha256: hash, bytes: bytes.length, mimeType, authorizedAttachment: ref.attach });
    if (ref.attach) attachments.push({ pointer, mimeType, sha256: hash, bytes, id: ref.id });
  }
  const { requestId: unused, ...base } = makeRequest(inventory, spec.brief, references.map(r => r.id));
  const tools = await toolIdentity(spec.adapter, { legacyPacket: !spec.allowStaticCreate });
  const adapterFields = react ? { version: '2.0', projectPolicy: effectivePolicy, projectMetadata: inventory.projectMetadata, responseContract: { version: '2.0', requestId: 'echo-request-id', summary: 'Describe actual edits', changes: [{ operation: 'replace|create', path: 'explicitly-permitted-path', beforeSha256: 'echo-source-hash for replace; null for create', encoding: 'utf8 for text; base64 for binary asset', content: 'complete file content' }] } } : spec.allowStaticCreate ? {
    projectPolicy: { editablePaths: inventory.files.filter(file => file.kind === 'text').map(file => file.path), createPaths: [], allowStaticCreate: true },
    responseContract: { version: '1.0', requestId: 'echo-request-id', summary: 'Describe actual edits', changes: [
      { path: 'existing/text-file.css', beforeSha256: 'echo-source-sha256', content: 'complete replacement UTF-8 file' },
      { operation: 'create', path: 'new/public-file.html', beforeSha256: null, encoding: 'utf8', content: 'complete new HTML, CSS, JS or MJS file' },
    ] },
  } : {};
  const profile=spec.workflowProfile??'ui';
  const analysis=profile==='ui'?{}:profile==='audit'?{workflowProfile:profile}:{workflowProfile:profile,workflowAnalysis:profile==='architecture'?buildProjectMap(inventory.files,inventory.projectMetadata):analyzeSearch(inventory.files,profile)};
  const rulesField = rules ? { projectRules: { version: 1, designGuide: rules.designGuide, pinnedSkills: rules.pinnedSkills, includeDirs: rules.includeDirs, sha256: loadedRules.sha256 } } : {};
  const payload = { ...base, ...adapterFields, ...analysis, ...rulesField, runVersion: 1, adapter: spec.adapter, executionMode: spec.mode, mustPreserve: effectiveMustPreserve, guidance, references, images: attachments.map(a => ({ id: a.id, pointer: a.pointer, sha256: a.sha256, mimeType: a.mimeType, delivery: 'manual-attachment-only' })), preview: { status: 'unavailable', reason: 'No preview capture was authorized or performed by this engine' }, designIntent: spec.brief, tools, omissions: inventory.skipped };
  const request = { ...payload, requestId: sha256(JSON.stringify(payload)) };
  if (Buffer.byteLength(JSON.stringify(request)) > spec.limits.packetBytes) throw new Error('Context packet exceeds configured packet byte budget');
  const inputHash = sha256(JSON.stringify({ requestId: request.requestId, limits: spec.limits }));
  return { spec, request, inputHash, sourceFingerprint: request.sourceFingerprint, tools, attachments, omissions: inventory.skipped };
}
