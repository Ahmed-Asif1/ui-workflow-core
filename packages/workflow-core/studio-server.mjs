/** Trusted-local HTTP adapter over the same runner used by the CLI. No imported commands. */
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { BRAND } from './brand.mjs';
import { buildZip } from './mcpb-bundle.mjs';
import { statusRun } from './runner.mjs';
import { listGrants } from './workflow-grants.mjs';
import { selectNativeFolder } from './studio-settings.mjs';
import { selectProfile } from './workflow-profiles.mjs';
import { matchHallmarkDirectionId } from './design-blueprints.mjs';
import { ProviderSession } from './provider-session.mjs';
import { createGemini } from './providers/gemini.mjs';
import { createGroq } from './providers/groq.mjs';
import { CredentialStore } from './credential-store.mjs';
import { createWindowsCredentialVault } from './windows-native.mjs';
import { StudioWorkspace, captureLocalLayout } from './studio-workspace.mjs';
import { readDirectEditScope } from './reviewed-apply.mjs';
import { Ledger, createLedgerStore } from './ledger.mjs';
import { getProjectMemory } from './project-memory.mjs';
import { LocalDispatcher } from './local-jobs.mjs';
import {
  readBounded,
  readJson,
  physicalPath,
  privateDirectory,
  immutableFile,
  verifyArtifact,
} from './run-files.mjs';
import { isWithin, sha256, createReview } from './index.mjs';
import { createReactReview, inspectReactProject } from './react-vite.mjs';
import { checkReactProject } from './declared-checks.mjs';
import { hasPossibleSecret } from './sensitive-content.mjs';
import {
  setBoundedCache,
  json,
  listen,
  close,
  regularWithin,
  startStaticPreviewServer,
  servePublicAsset,
} from './studio-http.mjs';
import {
  claimStudioAuthority,
  controlStudioAuthority,
  discoverStudioAuthority,
} from './studio-authority.mjs';
import { createStudioClients } from './studio-clients.mjs';
import { startStudioClientRpc } from './studio-client-rpc.mjs';
import { cropReference } from './reference-regions.mjs';
import { handleClientAndSettingsRoutes } from './studio-routes-clients.mjs';
import { handleProviderRoutes } from './studio-routes-providers.mjs';
import { handleProjectRoutes } from './studio-routes-projects.mjs';
import { handleRunAndWorkspaceRoutes } from './studio-routes-runs.mjs';
import { StudioAuth } from './studio-auth.mjs';
import {
  handleAuthCallbackRoute,
  handleAuthRoutes,
  handleBillingWebhookRoute,
} from './studio-routes-auth.mjs';
import { StudioRepositories } from './studio-repos.mjs';
import { handleRepoRoutes } from './studio-routes-repos.mjs';

async function loadOptionalCloudSync({ stateDir, auth, fetchImpl, env }) {
  try {
    const mod = await import('./studio-cloud-sync.mjs');
    if (typeof mod?.StudioCloudSync !== 'function') return null;
    return new mod.StudioCloudSync({ stateDir, auth, fetchImpl, env });
  } catch (error) {
    if (error?.code === 'ERR_MODULE_NOT_FOUND') return null;
    throw error;
  }
}

const sharedRefDigestCache = new Map();
const sharedCatalogCache = new Map();
const CORE_DIR = path.dirname(fileURLToPath(import.meta.url));
const NPM_PACKAGE_NAME = '@ui-workflow/core';
const NPM_UPDATE_CACHE_TTL_MS = 6 * 60 * 60 * 1000;

/** Compare two dotted semver strings (returns 1 if a > b, -1 if a < b, 0 if equal). */
export function compareSemver(a, b) {
  const parse = (raw) => {
    const clean = String(raw ?? '')
      .trim()
      .replace(/^v/i, '');
    const [core, pre = ''] = clean.split('-', 2);
    const nums = core.split('.').map((part) => Number.parseInt(part, 10) || 0);
    return { major: nums[0] ?? 0, minor: nums[1] ?? 0, patch: nums[2] ?? 0, pre };
  };
  const va = parse(a);
  const vb = parse(b);
  for (const key of ['major', 'minor', 'patch']) {
    if (va[key] !== vb[key]) return va[key] > vb[key] ? 1 : -1;
  }
  if (!va.pre && vb.pre) return 1;
  if (va.pre && !vb.pre) return -1;
  if (va.pre !== vb.pre) return va.pre > vb.pre ? 1 : -1;
  return 0;
}

async function readCurrentPackageVersion() {
  try {
    const pkg = JSON.parse(await fs.readFile(path.join(CORE_DIR, 'package.json'), 'utf8'));
    return typeof pkg?.version === 'string' && pkg.version.trim() ? pkg.version.trim() : '0.0.0';
  } catch {
    return '0.0.0';
  }
}

/** Returns true when a folder is an OS system directory that should never be scanned as a web project. */
export function isOsSystemDir(candidatePath, { platform = process.platform } = {}) {
  if (typeof candidatePath !== 'string' || !candidatePath.trim()) return false;
  const pathApi = platform === 'win32' ? path.win32 : path.posix;
  const normalized = pathApi.resolve(candidatePath.trim());
  const parsed = pathApi.parse(normalized);
  const stripTrail = (p) => (p.length > parsed.root.length ? p.replace(/[\\/]+$/, '') : p);
  const target = stripTrail(normalized);
  if (platform === 'win32') {
    const lower = target.toLowerCase();
    const rootLower = parsed.root.toLowerCase();
    const winSystemPrefixes = [
      `${rootLower}windows`,
      `${rootLower}program files`,
      `${rootLower}program files (x86)`,
      `${rootLower}programdata`,
      `${rootLower}system volume information`,
      `${rootLower}$recycle.bin`,
    ];
    return winSystemPrefixes.some((prefix) => lower === prefix || lower.startsWith(`${prefix}\\`));
  }
  const posixSystemPrefixes = [
    '/bin',
    '/sbin',
    '/usr',
    '/etc',
    '/var',
    '/proc',
    '/sys',
    '/dev',
    '/system',
    '/library',
    '/applications',
    '/private',
  ];
  const lower = target.toLowerCase();
  return posixSystemPrefixes.some((prefix) => lower === prefix || lower.startsWith(`${prefix}/`));
}

/** Returns true when a folder is the user's home directory, a filesystem root, or an OS system directory (unsafe to auto-inspect). */
export function isUnsafeAutoProjectDir(
  candidatePath,
  { homeDir = os.homedir(), platform = process.platform } = {},
) {
  if (typeof candidatePath !== 'string' || !candidatePath.trim()) return false;
  const pathApi = platform === 'win32' ? path.win32 : path.posix;
  const normalized = pathApi.resolve(candidatePath.trim());
  const parsed = pathApi.parse(normalized);
  if (normalized === parsed.root) return true;
  if (isOsSystemDir(normalized, { platform })) return true;
  if (typeof homeDir === 'string' && homeDir.trim()) {
    const normHome = pathApi.resolve(homeDir.trim());
    const stripTrail = (p) => (p.length > parsed.root.length ? p.replace(/[\\/]+$/, '') : p);
    const a = stripTrail(normalized);
    const b = stripTrail(normHome);
    if (platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b) return true;
  }
  return false;
}

export async function computeStudioBuildStamp(publicDir) {
  const targets = [
    publicDir ? path.join(publicDir, 'index.html') : null,
    path.join(CORE_DIR, 'studio-server.mjs'),
    path.join(CORE_DIR, 'studio-routes-projects.mjs'),
    path.join(CORE_DIR, 'visual-baseline.mjs'),
  ].filter(Boolean);
  const parts = [];
  for (const file of targets) {
    try {
      const stat = await fs.stat(file);
      parts.push(`${path.basename(file)}:${stat.size}:${Math.trunc(stat.mtimeMs)}`);
    } catch {
      parts.push(`${path.basename(file)}:missing`);
    }
  }
  return sha256(parts.join('|')).slice(0, 16);
}

async function probeStudioVersion(origin) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    try {
      const req = http.get(`${origin}/api/studio/version`, { agent: false }, (res) => {
        if (res.statusCode !== 200) {
          res.resume();
          return done(null);
        }
        const chunks = [];
        let size = 0;
        res.on('data', (c) => {
          size += c.length;
          if (size <= 8192) chunks.push(c);
        });
        res.on('end', () => {
          try {
            done(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          } catch {
            done(null);
          }
        });
      });
      req.on('error', () => done(null));
      const timer = setTimeout(() => {
        req.destroy();
        done(null);
      }, 600);
      req.once('close', () => clearTimeout(timer));
    } catch {
      done(null);
    }
  });
}

export async function createLocalStudio(options) {
  const publicDir = await fs.realpath(options.publicDir);
  const hubRoot = await fs.realpath(options.hubRoot);
  const stateDir = await physicalPath(options.stateDir);
  if (isWithin(publicDir, stateDir) || isWithin(stateDir, publicDir))
    throw new Error('Studio private state must stay outside the public UI');
  const authority = await claimStudioAuthority({ stateDir });
  let cleanup = () => authority.close();
  try {
    return await createOwnedStudio(
      { ...options, publicDir, hubRoot, stateDir },
      authority,
      (closeFn) => {
        cleanup = closeFn;
      },
    );
  } catch (error) {
    try {
      await cleanup();
    } catch (cleanupError) {
      error.cause ??= cleanupError;
    }
    throw error;
  }
}

async function createOwnedStudio(
  {
    publicDir,
    stateDir,
    hubRoot,
    defaultProject = null,
    port = 0,
    selectFolder = selectNativeFolder,
    providerAdapter,
    providerAdapters = [],
    credentialVault,
    captureLayout = captureLocalLayout,
    onLog,
    onUsageEvent = null,
    ledgerFactory = null,
    authFetch,
    execCli,
    openUrl,
    authEnv,
    repoFetch,
    execGit,
    updateFetch,
  },
  authority,
  registerCleanup,
) {
  const emitLog = (level, scope, message) => {
    if (typeof onLog !== 'function') return;
    try {
      const clean = String(message ?? '')
        .replace(
          /([a-zA-Z0-9_-]*(?:api[_-]?key|token|secret|authorization|bearer)[a-zA-Z0-9_-]*\s*[:=]\s*)([^\s,;]+)/gi,
          '$1[redacted]',
        )
        .replace(
          /\b(?:sk-[a-zA-Z0-9_-]{8,}|AIza[0-9A-Za-z_-]{16,}|gsk_[a-zA-Z0-9_-]{12,})\b/g,
          '[redacted]',
        );
      const safe = hasPossibleSecret(clean)
        ? 'Log message omitted because it may contain a credential.'
        : clean;
      onLog({ at: new Date().toISOString(), level, scope, message: safe.slice(0, 320) });
    } catch {}
  };
  const effectiveDefaultProject =
    typeof defaultProject === 'string' &&
    defaultProject.trim() &&
    !isUnsafeAutoProjectDir(defaultProject)
      ? defaultProject
      : null;
  const folders = new AbortController();
  const startedBuildStamp = await computeStudioBuildStamp(publicDir);
  const currentVersion = await readCurrentPackageVersion();
  let updateCheckCache = null;
  let updateCheckInflight = null;

  async function checkNpmUpdate({ force = false } = {}) {
    const now = Date.now();
    if (!force && updateCheckCache && now - updateCheckCache.checkedAt < NPM_UPDATE_CACHE_TTL_MS) {
      return updateCheckCache;
    }
    if (!force && updateCheckInflight) return updateCheckInflight;
    const base = {
      packageName: NPM_PACKAGE_NAME,
      currentVersion,
      latestVersion: currentVersion,
      updateAvailable: false,
      installCommand: `npm install -g ${NPM_PACKAGE_NAME}@latest`,
      npxCommand: `npx ${NPM_PACKAGE_NAME}@latest studio`,
      packageUrl: `https://www.npmjs.com/package/${NPM_PACKAGE_NAME}`,
      checkedAt: now,
    };
    const disableEnv =
      (authEnv?.STUDIO_DISABLE_UPDATE_CHECK ?? process.env.STUDIO_DISABLE_UPDATE_CHECK) === '1';
    if (disableEnv && !updateFetch) {
      return { ...base, skipped: true };
    }
    const fetchFn = updateFetch ?? globalThis.fetch;
    if (typeof fetchFn !== 'function') {
      return { ...base, skipped: true };
    }
    const task = (async () => {
      try {
        const res = await fetchFn(
          `https://registry.npmjs.org/${encodeURIComponent(NPM_PACKAGE_NAME)}/latest`,
          {
            headers: { accept: 'application/json' },
            signal: AbortSignal.timeout(4000),
          },
        );
        if (!res?.ok) return { ...base, offline: true };
        const data = await res.json();
        const latestVersion =
          typeof data?.version === 'string' && /^\d+\.\d+\.\d+/.test(data.version.trim())
            ? data.version.trim()
            : currentVersion;
        const result = {
          ...base,
          latestVersion,
          updateAvailable: compareSemver(latestVersion, currentVersion) > 0,
          checkedAt: Date.now(),
        };
        updateCheckCache = result;
        return result;
      } catch {
        return { ...base, offline: true };
      } finally {
        updateCheckInflight = null;
      }
    })();
    updateCheckInflight = task;
    return task;
  }
  let dispatcher,
    clients,
    clientRpc,
    providers,
    credentials,
    auth,
    cloudSync,
    repos,
    workspace,
    server,
    sourcePreviewServer = null,
    draining = false,
    closing;
  const checkPreviewServers = new Set();
  const revisionPreviews = new Map();
  const draftPreviewServers = new Map();
  const activeSseStreams = new Set();
  const shutdown = () =>
    (closing ??= (async () => {
      draining = true;
      folders.abort();
      for (const stream of [...activeSseStreams]) {
        try {
          if (!stream.destroyed && !stream.writableEnded) stream.end();
        } catch {}
      }
      activeSseStreams.clear();
      const stoppingDispatcher = dispatcher?.close();
      stoppingDispatcher?.catch(() => {});
      const errors = [];
      for (const cleanup of [
        () => clientRpc?.close(),
        () => stoppingDispatcher,
        () => clients?.close(),
        () => providers?.close(),
        () => workspace?.close(),
        () => auth?.close(),
        () => credentials?.close(),
        async () => {
          const pending = [...revisionPreviews.values()];
          revisionPreviews.clear();
          await Promise.all(pending.map(async (preview) => close((await preview).server)));
        },
        async () => {
          const pending = [...draftPreviewServers.values()];
          draftPreviewServers.clear();
          await Promise.allSettled(pending.map(async (entry) => close(entry.server)));
        },
        () => close(sourcePreviewServer),
        () =>
          Promise.allSettled([...checkPreviewServers].map((s) => close(s))).then(() =>
            checkPreviewServers.clear(),
          ),
        () => close(server),
        () => authority.close(),
      ]) {
        try {
          await cleanup();
        } catch (error) {
          errors.push(error);
        }
      }
      sourcePreviewServer = null;
      if (errors.length) throw new AggregateError(errors, 'Studio cleanup reported failures');
    })());
  registerCleanup(shutdown);
  authority.setControlHandler?.((action) => {
    draining = true;
    if (dispatcher) {
      dispatcher.stopped = true;
      if (dispatcher.timer) clearInterval(dispatcher.timer);
    }
    if (action === 'stop') setImmediate(() => void shutdown().catch(() => {}));
  });
  const initial = await createLedgerStore(stateDir, { customStoreFactory: ledgerFactory });
  initial.close();
  dispatcher = new LocalDispatcher(stateDir);
  clients = await createStudioClients({
    stateDir,
    dispatcher,
    onLiveSubmission: (...args) => workspace.scheduleLiveSubmission(...args),
    onNextLiveBatch: (id) => workspace.nextLiveBatch(id),
    onReviewedFollowUp: (input) => workspace.openReviewedFollowUp(input),
    onToolEvent: (runId, event) => workspace?.recordToolEvent(runId, event),
    onValidatedDraft: (runId, draft) => workspace?.recordValidatedDraft(runId, draft),
  });
  clientRpc = await startStudioClientRpc({
    stateDir,
    authority,
    clients,
    onLog: (level, scope, message) => emitLog(level, scope, message),
  });
  providers = new ProviderSession({
    stateDir,
    adapter: providerAdapter,
    adapters: [createGemini(), createGroq(), ...providerAdapters],
    onUsageEvent,
    onToolEvent: (runId, event) => workspace?.recordToolEvent(runId, event),
    onValidatedDraft: (runId, draft) => workspace?.recordValidatedDraft(runId, draft),
  });
  const sharedVault = credentialVault ?? createWindowsCredentialVault({ stateDir });
  credentials = new CredentialStore({ stateDir, vault: sharedVault });
  auth = new StudioAuth({
    stateDir,
    vault: sharedVault,
    fetchImpl: authFetch,
    execCli,
    openUrl,
    env: authEnv,
  });
  cloudSync = await loadOptionalCloudSync({
    stateDir,
    auth,
    fetchImpl: authFetch,
    env: authEnv,
  });
  repos = new StudioRepositories({
    hubRoot,
    auth,
    fetchImpl: repoFetch ?? authFetch,
    execGit,
  });
  workspace = new StudioWorkspace({
    stateDir,
    hubRoot,
    providers,
    credentials,
    materialize,
    openPreview,
    captureLayout,
    liveSubmissionPending: (runId) => clients.liveSubmissionPending(runId),
    onStageChange: ({ runId, execution, stage, error }) =>
      emitLog(
        error ? 'warn' : 'info',
        'run',
        `${runId} (${execution}) -> ${stage}${error ? `: ${error}` : ''}`,
      ),
  });
  const key = randomBytes(32).toString('hex'),
    session = randomBytes(32).toString('hex');
  const selections = new Map();
  const immutableAssetCache = new Map();
  let origin, cookieName;
  const uploads = path.join(stateDir, 'studio-uploads');
  await privateDirectory(stateDir, uploads);

  async function readVerifiedDigest(file, expectedSha, limit = 12 * 1024 * 1024) {
    try {
      const stat = await fs.stat(file);
      if (!stat.isFile() || stat.size > limit) return false;
      const cached = sharedRefDigestCache.get(file);
      if (cached && cached.mtimeMs === stat.mtimeMs && cached.size === stat.size) {
        return cached.sha256 === expectedSha;
      }
      const digest = sha256(await readBounded(file, limit));
      setBoundedCache(
        sharedRefDigestCache,
        file,
        { mtimeMs: stat.mtimeMs, size: stat.size, sha256: digest },
        512,
      );
      return digest === expectedSha;
    } catch {
      sharedRefDigestCache.delete(file);
      return false;
    }
  }

  async function references() {
    const list = [];
    const catalogPath = path.join(hubRoot, 'references/catalog.json');
    let catalogStat;
    try {
      catalogStat = await fs.stat(catalogPath);
    } catch (error) {
      if (error && error.code === 'ENOENT') return list;
      throw error;
    }
    const cachedCatalog = sharedCatalogCache.get(catalogPath);
    let catalog;
    if (
      cachedCatalog &&
      cachedCatalog.mtimeMs === catalogStat.mtimeMs &&
      cachedCatalog.size === catalogStat.size
    ) {
      catalog = cachedCatalog.data;
    } else {
      catalog = await readJson(catalogPath);
      setBoundedCache(
        sharedCatalogCache,
        catalogPath,
        { mtimeMs: catalogStat.mtimeMs, size: catalogStat.size, data: catalog },
        64,
      );
    }
    const catalogEntries = await Promise.all(
      catalog.references.map(async (ref) => {
        const asset = ref.assets.find((a) => a.role === 'overview') ?? ref.assets[0];
        if (
          !asset ||
          !['image/png', 'image/jpeg', 'image/webp', 'image/avif'].includes(asset.mimeType)
        )
          return null;
        const file = await physicalPath(path.join(hubRoot, asset.path));
        if (!isWithin(path.join(hubRoot, 'references'), file)) return null;
        const available = await readVerifiedDigest(file, asset.sha256);
        return {
          id: ref.id,
          title: ref.title,
          path: file,
          provenance: `${ref.source.kind}: ${ref.source.url ?? ref.source.manifest ?? ref.id}`,
          reuse: 'inspiration-only; production rights unverified',
          sha256: asset.sha256,
          mimeType: asset.mimeType,
          width: asset.width,
          height: asset.height,
          available,
          productionAssetUse: false,
          imageURL: `/api/reference-image/${ref.id}`,
        };
      }),
    );
    for (const selection of catalogEntries) {
      if (!selection) continue;
      selections.set(selection.id, selection);
      list.push(selection);
    }
    for (const name of (await fs.readdir(uploads)).filter((n) =>
      /^upload-[a-f0-9-]+\.json$/.test(n),
    )) {
      try {
        const ref = await readJson(path.join(uploads, name));
        if (!/^upload-[a-f0-9-]+$/.test(ref.id)) continue;
        ref.path = await physicalPath(path.join(uploads, ref.filename));
        if (!isWithin(uploads, ref.path)) continue;
        ref.available = await readVerifiedDigest(ref.path, ref.sha256);
        selections.set(ref.id, ref);
        list.push(ref);
      } catch {
        /* A damaged upload remains on disk, never a usable selection. */
      }
    }
    return list.map(({ path: unused, ...ref }) => ref);
  }

  async function materialize(spec, memoryVersion, { parentRunId } = {}) {
    if (!spec || typeof spec !== 'object') throw new Error('A run specification is required');
    if (!Array.isArray(spec.references ?? []) || (spec.references ?? []).length > 8)
      throw new Error('Select at most eight reference images');
    if ((spec.references ?? []).length > 0) await references();
    let parentPacketInfo = null;
    const resolveParentImage = async (selectionId) => {
      if (!/^[a-f0-9]{24}$/.test(parentRunId ?? '')) return null;
      if (!parentPacketInfo) {
        try {
          // Read retained packet artifacts directly from the ledger without triggering
          // source-freshness invalidation; post-Apply source changes must not break
          // inheritance of immutable cropped reference images stored in stateDir.
          const l = await Ledger.open(stateDir);
          let packet = null;
          try {
            packet =
              l
                .artifacts(parentRunId)
                .filter((a) => a.role === 'packet')
                .at(-1) ?? null;
          } finally {
            l.close();
          }
          if (!packet || !(await verifyArtifact({ ...packet, valid: true }, stateDir))) {
            parentPacketInfo = { packetDir: null, images: [], references: [] };
          } else {
            const packetDir = await physicalPath(packet.path);
            const reqJson = await readJson(path.join(packetDir, 'request.json'));
            parentPacketInfo = {
              packetDir,
              images: Array.isArray(reqJson.images) ? reqJson.images : [],
              references: Array.isArray(reqJson.references) ? reqJson.references : [],
            };
          }
        } catch {
          parentPacketInfo = { packetDir: null, images: [], references: [] };
        }
      }
      const match = parentPacketInfo.images.find(
        (img) =>
          img &&
          img.id === selectionId &&
          (typeof img.pointer === 'string' || typeof img.path === 'string'),
      );
      if (!match) return null;
      const refMeta = parentPacketInfo.references.find((r) => r && r.id === selectionId);
      try {
        const rawCandidate =
          typeof match.pointer === 'string' && parentPacketInfo.packetDir
            ? path.resolve(parentPacketInfo.packetDir, match.pointer)
            : match.path;
        const verifiedPath = await physicalPath(rawCandidate);
        const physicalState = await physicalPath(stateDir);
        const physicalHub = await physicalPath(hubRoot);
        const insidePacket = parentPacketInfo.packetDir
          ? isWithin(parentPacketInfo.packetDir, verifiedPath)
          : false;
        const insideState = isWithin(physicalState, verifiedPath);
        const insideHub = isWithin(physicalHub, verifiedPath);
        if (typeof match.pointer === 'string' && !insidePacket) return null;
        if (!insideState && !insideHub) return null;
        const bytes = await readBounded(verifiedPath, 12 * 1024 * 1024);
        if (typeof match.sha256 === 'string' && sha256(bytes) !== match.sha256) return null;
        return {
          id: match.id,
          path: verifiedPath,
          provenance:
            refMeta?.provenance ?? match.provenance ?? `inherited from run ${parentRunId}`,
          reuse: refMeta?.reuse ?? match.reuse ?? 'inspiration-only; production rights unverified',
        };
      } catch {
        return null;
      }
    };
    const selected = await Promise.all(
      (spec.references ?? []).map(async (ref) => {
        if (
          Object.keys(ref).some((k) => !['selectionId', 'attach', 'region', 'focus'].includes(k)) ||
          typeof ref.attach !== 'boolean'
        )
          throw new Error('Choose a known reference and explicitly choose attachment permission');
        const found = selections.get(ref.selectionId);
        if (!found?.available) {
          const inherited = await resolveParentImage(ref.selectionId);
          if (!inherited)
            throw new Error('Selected reference is missing or changed; choose another image');
          if (ref.region !== undefined)
            throw new Error('Cropping requires the original selection image');
          let provenance = inherited.provenance;
          if (ref.focus) {
            if (typeof ref.focus !== 'string' || ref.focus.length > 300)
              throw Error('Reference focus must be at most 300 characters');
            provenance += '; owner focus: ' + ref.focus;
          }
          return {
            id: inherited.id,
            path: inherited.path,
            provenance,
            reuse: inherited.reuse,
            attach: ref.attach,
          };
        }
        if (ref.focus !== undefined && (typeof ref.focus !== 'string' || ref.focus.length > 300))
          throw Error('Reference focus must be at most 300 characters');
        let selectedPath = found.path,
          id = found.id,
          provenance = found.provenance;
        if (ref.region !== undefined) {
          if (ref.attach !== true)
            throw Error('Cropping requires explicit reference attachment permission');
          const cropped = await cropReference({
            bytes: await readBounded(found.path, 12 * 1024 * 1024),
            mimeType: found.mimeType,
            region: ref.region,
          });
          const hash = sha256(cropped.bytes);
          id = 'crop-' + sha256(found.id + hash).slice(0, 24);
          selectedPath = path.join(stateDir, 'reference-crops', hash + '.png');
          try {
            await immutableFile(selectedPath, cropped.bytes, stateDir);
          } catch (error) {
            if (
              error.code !== 'EEXIST' ||
              sha256(await readBounded(selectedPath, 2 * 1024 * 1024)) !== hash
            )
              throw error;
          }
          provenance +=
            '; cropped from ' + found.sha256 + ' region ' + JSON.stringify(cropped.region);
        }
        if (ref.focus) provenance += '; owner focus: ' + ref.focus;
        return { id, path: selectedPath, provenance, reuse: found.reuse, attach: ref.attach };
      }),
    );
    if (spec.guidance?.length)
      throw new Error(
        'Studio selects versioned interface and preservation guidance; custom guidance remains available through the CLI',
      );
    const react = spec.adapter === 'react-vite-v1';
    const guidance = [];
    const pushHubGuidanceIfPresent = async (id, version, relPath) => {
      const target = path.join(hubRoot, relPath);
      if (
        await fs.access(target).then(
          () => true,
          () => false,
        )
      ) {
        guidance.push({ id, version, path: target });
      }
    };
    await pushHubGuidanceIfPresent(
      react ? 'react-preservation' : 'static-preservation',
      '1',
      react ? 'docs/workflow-react-guidance.md' : 'docs/workflow-static-guidance.md',
    );
    const profile = selectProfile(spec.workflowProfile, spec.brief);
    if (profile === 'ui')
      await pushHubGuidanceIfPresent('interface-quality', '1', 'docs/workflow-ui-guidance.md');
    if (
      profile === 'ui' &&
      (matchHallmarkDirectionId(spec.brief) ||
        /\[Hallmark Style Direction:|\bhallmark\b/i.test(String(spec.brief ?? '')))
    ) {
      await pushHubGuidanceIfPresent(
        'hallmark-style-craft',
        '1',
        'docs/workflow-hallmark-styles.md',
      );
    }
    if (['seo', 'ai-search', 'seo-ai-search'].includes(profile)) {
      await pushHubGuidanceIfPresent(
        'search-preservation',
        '1',
        'docs/workflow-search-guidance.md',
      );
    }
    if (profile === 'audit')
      await pushHubGuidanceIfPresent('audit-remediation', '1', 'docs/workflow-audit-guidance.md');
    if (memoryVersion !== undefined && memoryVersion !== 0) {
      if (!Number.isSafeInteger(memoryVersion) || memoryVersion < 1)
        throw new Error('Choose a saved project memory version');
      const memory = await getProjectMemory({
        stateDir,
        project: spec.project,
        version: memoryVersion,
      });
      if (!memory.path) throw new Error('Selected memory version is unavailable');
      guidance.push({ id: 'project-memory', version: String(memory.version), path: memory.path });
    }
    return { ...spec, references: selected, guidance };
  }

  async function runInfo(runId) {
    if (!/^[a-f0-9]{24}$/.test(runId)) throw new Error('Invalid run ID');
    const run = await statusRun({ stateDir, runId });
    const l = await Ledger.open(stateDir);
    try {
      const spec = l.getRun(runId).spec;
      let live;
      try {
        const ws = await readJson(path.join(stateDir, 'workspace-runs', runId + '.json'));
        if (ws?.directEdit) {
          const scope = await readDirectEditScope({
            stateDir,
            scopeId: ws.directEdit.scopeId,
          }).catch(() => null);
          const revoked = Boolean(scope?.revoked ?? ws.directEdit.revoked);
          const batchStatus = revoked
            ? 'revoked'
            : (ws.directEdit.batchStatus ??
              (ws.directEdit.state === 'passed'
                ? 'published-ready'
                : ['blocked', 'interrupted'].includes(ws.directEdit.state)
                  ? 'failed'
                  : 'active'));
          live = {
            ...ws.directEdit,
            revoked,
            batchStatus,
            liveActivity: Array.isArray(ws.directEdit.liveActivity)
              ? ws.directEdit.liveActivity
              : [],
          };
        }
      } catch {}
      return {
        ...run,
        project: spec.project,
        brief: spec.brief,
        mustPreserve: spec.mustPreserve,
        references: (spec.references ?? [])
          .filter((r) => r?.id)
          .map(({ id, attach, provenance, reuse }) => ({
            id,
            attach: Boolean(attach),
            provenance,
            reuse,
          })),
        grants: await listGrants({ stateDir, runId }),
        providerAttempts: (await providers.list(runId)).attempts,
        ...(live ? { live } : {}),
      };
    } finally {
      l.close();
    }
  }

  async function artifact(run, role, { allowHistorical = false } = {}) {
    if (run.status === 'invalidated' && !allowHistorical)
      throw Object.assign(
        new Error('This revision is stale; start a new revision before exporting'),
        { status: 409 },
      );
    const record = run.artifacts
      .filter((a) => a.role === role && (allowHistorical || a.valid))
      .at(-1);
    if (!record || !(await verifyArtifact(record, stateDir)))
      throw Object.assign(
        new Error('Requested output is unavailable or changed; refresh the run'),
        { status: 409 },
      );
    return record;
  }

  async function download(run, kind, res) {
    const normalizedKind = kind === 'patch' ? 'diff' : kind === 'review' ? 'export' : kind;
    const role =
      normalizedKind === 'handoff' || normalizedKind === 'request'
        ? 'packet'
        : normalizedKind === 'export' || normalizedKind === 'diff'
          ? 'export'
          : null;
    if (!role) throw new Error('Unknown download');
    const record = await artifact(run, role);
    if (normalizedKind === 'request' || normalizedKind === 'diff') {
      const filename = normalizedKind === 'request' ? 'request.json' : 'changes.patch';
      const bytes = await readBounded(await regularWithin(record.path, filename));
      res.writeHead(200, {
        'content-type': 'application/octet-stream',
        'content-disposition': `attachment; filename="${filename}"`,
        'cache-control': 'no-store',
      });
      res.end(bytes);
      return;
    }
    const zipEntries = [];
    for (const file of record.manifest) {
      const bytes = await readBounded(
        await regularWithin(record.path, file.path),
        48 * 1024 * 1024,
      );
      if (sha256(bytes) !== file.sha256) throw new Error('Output changed while preparing download');
      zipEntries.push({ name: file.path, data: bytes });
    }
    const bytes = buildZip(zipEntries);
    res.writeHead(200, {
      'content-type': 'application/zip',
      'content-disposition': `attachment; filename="studio-${kind}-${run.id}.zip"`,
      'cache-control': 'no-store',
    });
    res.end(bytes);
  }

  async function openPreview(run, variant, published, { ephemeral = false } = {}) {
    if (!['before', 'after'].includes(variant)) throw new Error('Choose before or after');
    const historical = !published && run.status === 'invalidated' && Boolean(run.revisionId);
    const request = published
      ? null
      : await readJson(
          path.join(
            (await artifact(run, 'packet', { allowHistorical: historical })).path,
            'request.json',
          ),
        );
    const adapter = request?.adapter ?? run.capabilities.adapter;
    let root, files;
    if (published) {
      if (!(await verifyArtifact(published, stateDir)))
        throw Error('The checked batch preview is unavailable or changed.');
      root = await fs.realpath(published.path);
      files = published.manifest;
    } else if (adapter === 'react-vite-v1') {
      if (variant === 'before') {
        const baseline = (await workspace.load(run.id))?.baseline;
        if (!baseline || !(await verifyArtifact(baseline, stateDir)))
          throw Object.assign(
            new Error('The original preview needs a successful local baseline build.'),
            { status: 409 },
          );
        root = await fs.realpath(baseline.path);
        files = baseline.manifest;
      } else {
        const built = await artifact(run, 'build-output', { allowHistorical: historical });
        root = await fs.realpath(built.path);
        files = built.manifest;
      }
    } else if (variant === 'before') {
      root = await fs.realpath(run.project);
      files = request.files;
      if (historical) {
        let unchanged = true;
        for (const f of files) {
          try {
            const bytes = await readBounded(await regularWithin(root, f.path));
            if (sha256(bytes) !== f.sha256) {
              unchanged = false;
              break;
            }
          } catch {
            unchanged = false;
            break;
          }
        }
        if (!unchanged) {
          throw Object.assign(
            new Error(
              'Original project files changed on disk. Switch to Revision to inspect the saved snapshot, or start a fresh revision.',
            ),
            { status: 409 },
          );
        }
      }
    } else {
      const exported = await artifact(run, 'export', { allowHistorical: historical });
      root = await fs.realpath(path.join(exported.path, 'public'));
      files = exported.manifest
        .filter((f) => f.path.startsWith('public/'))
        .map(({ path: p, sha256: h }) => ({ path: p.slice('public/'.length), sha256: h }));
    }
    const launch = () =>
      startStaticPreviewServer({
        root,
        files,
        frameAncestorsOrigin: origin,
        // Static Next.js route data stays on this separate read-only, hash-checked origin.
        allowLocalData:
          adapter === 'react-vite-v1' &&
          (request?.projectMetadata?.framework?.startsWith('nextjs-') ||
            (published && files.some((file) => file.path.startsWith('_next/static/')))),
      });
    let started;
    if (ephemeral) {
      started = await launch();
      checkPreviewServers.add(started.server);
    } else {
      const key = JSON.stringify([
        run.id,
        run.revisionId,
        variant,
        root,
        published?.sha256 ?? null,
      ]);
      const pending = revisionPreviews.get(key) ?? launch();
      revisionPreviews.delete(key);
      revisionPreviews.set(key, pending);
      if (revisionPreviews.size > 8) {
        const oldest = revisionPreviews.keys().next().value;
        const evicted = revisionPreviews.get(oldest);
        revisionPreviews.delete(oldest);
        void evicted.then((preview) => close(preview.server)).catch(() => {});
      }
      try {
        started = await pending;
      } catch (error) {
        if (revisionPreviews.get(key) === pending) revisionPreviews.delete(key);
        throw error;
      }
    }
    return {
      url: started.url,
      variant,
      revisionId: run.revisionId,
      ...(historical ? { historical: true } : {}),
      ...(ephemeral
        ? {
            close: async () => {
              checkPreviewServers.delete(started.server);
              await close(started.server);
            },
          }
        : {}),
      limitations: [
        'Preview runs browser scripts on a separate restricted origin',
        'Preview runs on an isolated localhost port with external network and forms blocked; this is not a hostile-code sandbox or a full behavior test',
      ],
    };
  }

  async function collectPreviewManifest(rootDir) {
    const files = [];
    async function walk(dir, prefix = '') {
      const entries = await fs.readdir(dir, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.isSymbolicLink()) continue;
        const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          await walk(full, rel);
        } else if (entry.isFile()) {
          const bytes = await readBounded(full, 12 * 1024 * 1024);
          files.push({ path: rel, sha256: sha256(bytes) });
        }
      }
    }
    await walk(rootDir);
    return files;
  }

  async function openDraftPreview(runId) {
    const record = await workspace.load(runId);
    if (!record) {
      throw Object.assign(new Error('Workspace revision unavailable'), { status: 404 });
    }
    if (record.trustProject !== true) {
      throw Object.assign(
        new Error('Trust this local project in Studio to open the live sandbox draft preview.'),
        { status: 403 },
      );
    }
    let draft = workspace.getValidatedDraft(runId);
    if (!draft) {
      const cached = await readJson(
        path.join(stateDir, 'mcp-inputs', `last-validated-${runId}.json`),
      ).catch(() => null);
      if (cached?.runId === runId && cached.proposal) {
        const run = await runInfo(runId);
        const packet = await artifact(run, 'packet', { allowHistorical: false }).catch(() => null);
        const request = packet
          ? await readJson(path.join(packet.path, 'request.json')).catch(() => null)
          : null;
        if (request && cached.requestId === request.requestId) {
          draft = {
            proposalHash: sha256(JSON.stringify(cached.proposal)),
            proposal: cached.proposal,
            request,
            source: 'mcp',
            summary: String(cached.proposal.summary ?? 'Validated draft').slice(0, 160),
            filesChanged: Array.isArray(cached.proposal.changes)
              ? cached.proposal.changes.length
              : 0,
            updatedAt: cached.savedAt ?? Date.now(),
          };
        }
      }
    }
    if (!draft?.proposal || !draft?.request) {
      return {
        status: 'unavailable',
        reason: 'No validated draft is available yet.',
      };
    }
    const existing = draftPreviewServers.get(runId);
    if (existing && existing.proposalHash === draft.proposalHash) {
      return {
        status: 'ready',
        url: existing.url,
        proposalHash: draft.proposalHash,
        summary: draft.summary,
        filesChanged: draft.filesChanged,
        updatedAt: draft.updatedAt,
        sandboxed: true,
        limitations: [
          'Sandbox draft preview runs on a separate restricted localhost origin',
          'Original project files remain untouched until you Apply or publish a Live Edit batch',
        ],
      };
    }
    const baseDir = await privateDirectory(stateDir, path.join(stateDir, 'draft-previews', runId));
    const stage = path.join(baseDir, draft.proposalHash.slice(0, 16));
    if (!isWithin(baseDir, stage)) {
      throw Object.assign(new Error('Invalid draft preview path'), { status: 400 });
    }
    const react = record.adapter === 'react-vite-v1';
    let previewRoot = null;
    let files = [];
    if (react) {
      await fs.rm(stage, { recursive: true, force: true }).catch(() => {});
      await createReactReview({
        project: record.project,
        request: draft.request,
        proposal: draft.proposal,
        out: stage,
      });
      const stagedProject = path.join(stage, 'project');
      const inventory = await inspectReactProject(stagedProject, {
        editablePaths: [],
        createPaths: [],
      });
      const fingerprint = sha256(JSON.stringify(inventory.files.map((f) => [f.path, f.sha256])));
      const checked = await checkReactProject({
        project: stagedProject,
        dependencyProject: record.project,
        stateDir,
        expectedFingerprint: fingerprint,
        approved: true,
      });
      if (checked.status !== 'passed' || !checked.built) {
        return {
          status: 'unavailable',
          proposalHash: draft.proposalHash,
          summary: draft.summary,
          filesChanged: draft.filesChanged,
          updatedAt: draft.updatedAt,
          reason:
            checked.preview?.reason ??
            'Draft build did not succeed yet; sandbox preview will refresh after the next clean build.',
        };
      }
      previewRoot = await fs.realpath(checked.built.path);
      files = checked.built.manifest;
    } else {
      await fs.rm(stage, { recursive: true, force: true }).catch(() => {});
      await createReview({
        project: record.project,
        request: draft.request,
        proposal: draft.proposal,
        out: stage,
      });
      previewRoot = await fs.realpath(path.join(stage, 'public'));
      files = await collectPreviewManifest(previewRoot);
    }
    const started = await startStaticPreviewServer({
      root: previewRoot,
      files,
      frameAncestorsOrigin: origin,
      allowLocalData:
        react &&
        (draft.request?.projectMetadata?.framework?.startsWith('nextjs-') ||
          files.some((file) => file.path.startsWith('_next/static/'))),
    });
    if (existing) {
      void close(existing.server).catch(() => {});
    }
    draftPreviewServers.delete(runId);
    draftPreviewServers.set(runId, {
      proposalHash: draft.proposalHash,
      server: started.server,
      url: started.url,
    });
    if (draftPreviewServers.size > 6) {
      const oldest = draftPreviewServers.keys().next().value;
      const evicted = draftPreviewServers.get(oldest);
      draftPreviewServers.delete(oldest);
      if (evicted) void close(evicted.server).catch(() => {});
    }
    return {
      status: 'ready',
      url: started.url,
      proposalHash: draft.proposalHash,
      summary: draft.summary,
      filesChanged: draft.filesChanged,
      updatedAt: draft.updatedAt,
      sandboxed: true,
      limitations: [
        'Sandbox draft preview runs on a separate restricted localhost origin',
        'Original project files remain untouched until you Apply or publish a Live Edit batch',
      ],
    };
  }

  server = http.createServer(async (req, res) => {
    try {
      if (closing) throw Object.assign(new Error('Studio is shutting down'), { status: 503 });
      const url = new URL(req.url, origin),
        route = url.pathname,
        originUrl = new URL(origin),
        publicOriginRaw = String(process.env.STUDIO_PUBLIC_ORIGIN ?? '')
          .trim()
          .replace(/\/+$/, ''),
        publicOriginUrl = (() => {
          if (!publicOriginRaw) return null;
          try {
            return new URL(publicOriginRaw);
          } catch {
            return null;
          }
        })(),
        isOAuthCallback = /^\/api\/auth\/callback\/(google|github|gitlab|figma)$/.test(route),
        validHost =
          req.headers.host === originUrl.host ||
          (publicOriginUrl && req.headers.host === publicOriginUrl.host) ||
          (isOAuthCallback && req.headers.host === `localhost:${originUrl.port}`),
        validOrigin =
          !req.headers.origin ||
          req.headers.origin === origin ||
          (publicOriginUrl && req.headers.origin === publicOriginUrl.origin) ||
          (isOAuthCallback &&
            req.method === 'POST' &&
            req.headers.origin === 'https://accounts.google.com');
      if (!validHost || !validOrigin)
        throw Object.assign(new Error('Only the local Studio origin may access this workspace'), {
          status: 403,
        });
      if (authority.handle(req, res)) return;
      res.setHeader('referrer-policy', 'no-referrer');
      res.setHeader('x-content-type-options', 'nosniff');
      if (await handleAuthCallbackRoute({ req, res, url, route, origin, auth })) return;
      if (route === '/api/studio/version' && req.method === 'GET') {
        const latestBuildStamp = await computeStudioBuildStamp(publicDir);
        json(res, {
          productTitle: BRAND.productTitle,
          version: currentVersion,
          buildStamp: startedBuildStamp,
          latestBuildStamp,
          stale: Boolean(
            startedBuildStamp && latestBuildStamp && startedBuildStamp !== latestBuildStamp,
          ),
        });
        return;
      }
      if (route === '/api/studio/update-check' && req.method === 'GET') {
        const force = url.searchParams.get('force') === '1';
        json(res, await checkNpmUpdate({ force }));
        return;
      }
      if (await handleBillingWebhookRoute({ req, res, route, cloudSync })) return;
      if (route.startsWith('/api/')) {
        if (
          !(req.headers.cookie ?? '')
            .split(';')
            .map((s) => s.trim())
            .includes(`${cookieName}=${session}`)
        )
          throw Object.assign(new Error('Open Studio locally to start a session'), { status: 403 });
        if (route === '/api/session' && req.method === 'GET') {
          const latestBuildStamp = await computeStudioBuildStamp(publicDir);
          json(res, {
            key,
            buildStamp: startedBuildStamp,
            latestBuildStamp,
            stale: Boolean(
              startedBuildStamp && latestBuildStamp && startedBuildStamp !== latestBuildStamp,
            ),
          });
          return;
        }
        const isImage =
          route.startsWith('/api/reference-image/') ||
          (req.method === 'GET' &&
            (/^\/api\/runs\/[a-f0-9]{24}\/screenshot\/(before|after)\/[a-z0-9-]+$/.test(route) ||
              /^\/api\/visual-diff\/asset\/[a-f0-9-]{36}$/.test(route)));
        // Native EventSource cannot send the Studio key. Keep the session cookie and
        // require a same-origin browser request for this read-only stream.
        const isBrowserEventStream =
          req.method === 'GET' &&
          (/^\/api\/workspace\/[a-f0-9]{24}\/events$/.test(route) ||
            /^\/api\/workflow-graph\/executions\/[a-f0-9-]{8,64}\/events$/.test(route)) &&
          req.headers['sec-fetch-site'] === 'same-origin' &&
          req.headers.accept === 'text/event-stream';
        if (!isImage && !isBrowserEventStream && req.headers['x-studio-key'] !== key)
          throw Object.assign(new Error('Local workspace session key required'), { status: 403 });
        if (
          draining &&
          req.method === 'POST' &&
          ['/api/workspace/start', '/api/jobs', '/api/providers/start', '/api/runs'].includes(route)
        )
          throw Object.assign(
            new Error('Studio is draining active work before shutdown; no new run was started.'),
            { status: 503 },
          );
        if (req.method === 'POST' && route === '/api/studio/shutdown') {
          json(res, { ok: true, status: 'stopping' });
          setTimeout(() => {
            void shutdown();
          }, 60).unref();
          return;
        }

        const ctx = {
          req,
          res,
          url,
          route,
          origin,
          stateDir,
          hubRoot,
          defaultProject: effectiveDefaultProject,
          publicDir,
          draining,
          clients,
          dispatcher,
          providers,
          credentials,
          auth,
          cloudSync,
          repos,
          workspace,
          selectFolder,
          folders,
          references,
          selections,
          uploads,
          isImage,
          materialize,
          runInfo,
          artifact,
          download,
          openPreview,
          openDraftPreview,
          activeSseStreams,
          getSourcePreviewServer: () => sourcePreviewServer,
          setSourcePreviewServer: (srv) => {
            sourcePreviewServer = srv;
          },
        };

        if (
          (await handleAuthRoutes(ctx)) ||
          (await handleRepoRoutes(ctx)) ||
          (await handleClientAndSettingsRoutes(ctx)) ||
          (await handleProviderRoutes(ctx)) ||
          (await handleProjectRoutes(ctx)) ||
          (await handleRunAndWorkspaceRoutes(ctx))
        ) {
          return;
        }
        throw Object.assign(new Error('Studio operation not found'), { status: 404 });
      }
      await servePublicAsset({
        req,
        res,
        route,
        publicDir,
        cookieName,
        session,
        immutableAssetCache,
        allowGoogleGsi: await auth.hasGoogleClientId(),
      });
    } catch (error) {
      if (res.headersSent) {
        if (!res.destroyed && !res.writableEnded) res.end();
        return;
      }
      const errorRoute = String(req.url ?? '/').split('?')[0];
      const reviewConflict =
        error.applySafe &&
        /^(?:Original (?:source or request inputs changed|changed|project root identity changed)|Revision is not current|Reviewed change-set or original root changed|Reviewed artifact changed)/.test(
          error.message,
        ) &&
        req.method === 'POST' &&
        ['/api/applications/prepare', '/api/applications/apply'].includes(errorRoute);
      const status = error.status ?? (reviewConflict ? 409 : 400);
      const rawMessage = String(error.message ?? '').slice(0, 3000);
      const description =
        error.code === 'ENOENT'
          ? 'That folder or file is unavailable. Check the project path or selected file and try again.'
          : hasPossibleSecret(rawMessage)
            ? 'Local operation failed; diagnostic omitted because it may contain a credential.'
            : rawMessage;
      if (status >= 400 && !errorRoute.startsWith('/favicon')) {
        emitLog(
          status >= 500 ? 'error' : 'warn',
          'http',
          `${req.method} ${errorRoute} -> ${status}: ${description}`,
        );
      }
      json(
        res,
        {
          error: description,
          ...(error.runId ? { runId: error.runId } : {}),
          ...(reviewConflict
            ? { code: 'REVIEW_CONFLICT' }
            : ['PREFLIGHT_CHANGED', 'PROJECT_CHANGED', 'CONNECTION_REQUIRED'].includes(error.code)
              ? { code: error.code }
              : {}),
          ...(error.canNormalizeSnapshot
            ? {
                canNormalizeSnapshot: true,
                detectedRoot: error.detectedRoot ?? '.',
                detectedKind: error.detectedKind ?? 'static-html',
              }
            : {}),
          ...(Array.isArray(error.suggestedSubfolders) && error.suggestedSubfolders.length > 0
            ? { suggestedSubfolders: error.suggestedSubfolders }
            : {}),
        },
        status,
      );
    }
  });
  origin = await listen(server, port);
  cookieName = `studio_${server.address().port}`;
  const descriptor = await authority.publish(origin);
  dispatcher.start();
  if (!execCli && !credentialVault) {
    auth.warmStatusCache();
  }
  void references().catch(() => {});
  emitLog('info', 'studio', `Ready at ${origin}`);
  return {
    origin,
    stateDir,
    buildStamp: startedBuildStamp,
    authority: descriptor,
    close: shutdown,
  };
}

/** An authenticated same-user launcher attachment grants no workflow operations. */
export async function startOrAttachStudio(options) {
  const autoRestartStale = options?.autoRestartStale === true;
  const attach = (descriptor) => ({
    origin: descriptor.origin,
    stateDir: options.stateDir,
    authority: descriptor,
    attached: true,
    close: async () => {},
  });
  let active = null;
  try {
    active = await discoverStudioAuthority(options);
  } catch (error) {
    if (autoRestartStale && error?.code === 'STUDIO_AUTHORITY_INCOMPATIBLE') {
      return {
        ...(await controlStudio({ ...options, action: 'restart' })),
        restartedReason: 'incompatible-server',
      };
    }
    throw error;
  }
  if (active) {
    if (autoRestartStale) {
      const [expectedStamp, runningVersion] = await Promise.all([
        computeStudioBuildStamp(options.publicDir),
        probeStudioVersion(active.origin),
      ]);
      const isStale =
        runningVersion &&
        (runningVersion.stale === true ||
          (runningVersion.buildStamp && runningVersion.buildStamp !== expectedStamp));
      if (isStale) {
        return {
          ...(await controlStudio({ ...options, action: 'restart' })),
          restartedReason: 'stale-build',
        };
      }
    }
    return attach(active);
  }
  try {
    return { ...(await createLocalStudio(options)), attached: false };
  } catch (error) {
    if (error.code !== 'STUDIO_AUTHORITY_BUSY') throw error;
    // A simultaneous launch may have claimed ownership. Never start a second authority.
    const concurrent = await discoverStudioAuthority(options);
    if (concurrent) return attach(concurrent);
    throw error;
  }
}

export async function controlStudio(options) {
  const action = options.action ?? 'status';
  if (action === 'status' || action === 'drain' || action === 'stop') {
    const result = await controlStudioAuthority({ stateDir: options.stateDir, action });
    if (action === 'stop' && result.status === 'stopping') {
      const deadline = Date.now() + 5000;
      while (Date.now() < deadline) {
        const current = await discoverStudioAuthority({
          stateDir: options.stateDir,
          allowIncompatible: true,
        }).catch(() => null);
        if (!current) return { ...result, status: 'stopped' };
        await new Promise((resolve) => setTimeout(resolve, 60));
      }
    }
    return result;
  }
  if (action === 'restart') {
    await controlStudio({ ...options, action: 'stop' });
    return { ...(await createLocalStudio(options)), attached: false, restarted: true };
  }
  throw new Error('Unsupported Studio lifecycle action');
}
