/** Disposable, read-only local preview of a hash-bound trusted draft. */
import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { readBounded } from './run-files.mjs';
import { safeRelative, sha256 } from './index.mjs';
import { captureLocalLayout } from './layout-capture.mjs';
import { MIME, nextStaticRouteAliases, resolvePreviewPath } from './studio-http.mjs';

const MAX_MANIFEST_HASH_CACHE = 4096;
const MAX_MANIFEST_FILE_BYTES = 48 * 1024 * 1024;
const manifestHashCache = new Map();
let manifestCacheHits = 0;
let manifestCacheMisses = 0;

export function clearPreviewManifestCache() {
  manifestHashCache.clear();
  manifestCacheHits = 0;
  manifestCacheMisses = 0;
}

export function getPreviewManifestCacheStats() {
  return {
    entries: manifestHashCache.size,
    hits: manifestCacheHits,
    misses: manifestCacheMisses,
  };
}

function setManifestHashEntry(key, value) {
  if (manifestHashCache.has(key)) manifestHashCache.delete(key);
  manifestHashCache.set(key, value);
  if (manifestHashCache.size > MAX_MANIFEST_HASH_CACHE) {
    const oldest = manifestHashCache.keys().next().value;
    if (oldest !== undefined) manifestHashCache.delete(oldest);
  }
}

export async function previewManifest(root) {
  const realRoot = await fs.realpath(root);
  const files = [];
  async function walk(directory, prefix = '') {
    for (const entry of (await fs.readdir(directory, { withFileTypes: true })).sort((a, b) =>
      a.name.localeCompare(b.name),
    )) {
      if (entry.name.startsWith('.')) continue;
      const rel = prefix + entry.name;
      safeRelative(rel);
      if (entry.isSymbolicLink()) throw Error('Linked artifact is unsupported');
      if (entry.isDirectory()) await walk(path.join(directory, entry.name), rel + '/');
      else if (entry.isFile()) {
        const absFile = path.join(realRoot, rel);
        const stat = await fs.lstat(absFile);
        if (stat.isSymbolicLink() || !stat.isFile()) throw Error('Linked artifact is unsupported');
        if (stat.size > MAX_MANIFEST_FILE_BYTES) throw Error('Artifact exceeds size limit');
        const cached = manifestHashCache.get(absFile);
        if (cached && cached.mtimeMs === stat.mtimeMs && cached.size === stat.size) {
          manifestCacheHits++;
          files.push({ path: rel, sha256: cached.sha256, bytes: stat.size });
        } else {
          manifestCacheMisses++;
          const bytes = await readBounded(absFile, MAX_MANIFEST_FILE_BYTES);
          const digest = sha256(bytes);
          setManifestHashEntry(absFile, {
            mtimeMs: stat.mtimeMs,
            size: bytes.length,
            sha256: digest,
          });
          files.push({ path: rel, sha256: digest, bytes: bytes.length });
        }
      } else throw Error('Nonregular artifact is unsupported');
    }
  }
  await walk(realRoot);
  return files;
}

export async function captureDraft({
  root,
  stateDir,
  runId,
  mustPreserve = [],
  interactions = [],
  ignoreSelectors = [],
  maskSelectors = [],
  deterministic = false,
  brief = '',
  allowLocalData = false,
  signal,
  browser = null,
  browserEngine = null,
  launchBrowser,
  captureFn = captureLocalLayout,
}) {
  const real = await fs.realpath(root),
    privateState = await fs.realpath(stateDir),
    manifest = await previewManifest(real),
    allowed = new Map(manifest.map((f) => [f.path, f.sha256]));
  let origin;
  const aliases = allowLocalData ? nextStaticRouteAliases(allowed.keys()) : undefined;
  const server = http.createServer(async (req, res) => {
    try {
      if (req.headers.host !== new URL(origin).host || !['GET', 'HEAD'].includes(req.method))
        throw Error('Denied');
      const pathname = decodeURIComponent(new URL(req.url, 'http://local.invalid').pathname),
        name = resolvePreviewPath(pathname, allowed, aliases);
      if (!name || name.split('/').some((p) => !p || p === '.' || p === '..' || p.includes('\\')))
        throw Error('Denied');
      let file = real;
      for (const part of name.split('/')) {
        file = path.join(file, part);
        if ((await fs.lstat(file)).isSymbolicLink()) throw Error('Denied');
      }
      const bytes = await readBounded(file, 12 * 1024 * 1024);
      if (sha256(bytes) !== allowed.get(name)) throw Error('Changed');
      res.writeHead(200, {
        'content-type': MIME[path.extname(name).toLowerCase()] ?? 'application/octet-stream',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
        'content-security-policy': `sandbox allow-scripts allow-same-origin; default-src 'self' data:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src ${allowLocalData ? "'self'" : "'none'"}; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'`,
      });
      res.end(req.method === 'HEAD' ? undefined : bytes);
    } catch {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('Unavailable');
    }
  });
  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    origin = `http://127.0.0.1:${server.address().port}`;
    return await captureFn({
      url: origin,
      stateDir: privateState,
      runId,
      mustPreserve,
      interactions,
      ignoreSelectors,
      maskSelectors,
      deterministic,
      brief,
      signal,
      ...(browser ? { browser, browserEngine } : {}),
      ...(launchBrowser ? { launchBrowser } : {}),
    });
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
}
