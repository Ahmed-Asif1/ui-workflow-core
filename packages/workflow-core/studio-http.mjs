/** Low-level HTTP/static/preview transport helpers for the local Studio server. */
import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import zlib from 'node:zlib';
import { promisify } from 'node:util';
import { readBounded, physicalPath } from './run-files.mjs';
import { isWithin, safeRelative, sha256 } from './index.mjs';

const brotliCompressAsync = promisify(zlib.brotliCompress);
const gzipAsync = promisify(zlib.gzip);

const COMPRESSIBLE_EXT = new Set([
  '.js',
  '.mjs',
  '.css',
  '.html',
  '.svg',
  '.json',
  '.webmanifest',
  '.txt',
]);
const COMPRESS_MIN_BYTES = 1024;
const JSON_COMPRESS_MIN_BYTES = 8192;

function selectEncoding(acceptEncodingHeader) {
  const header = String(acceptEncodingHeader ?? '').toLowerCase();
  if (/\bbr\b/.test(header)) return 'br';
  if (/\bgzip\b/.test(header)) return 'gzip';
  return 'identity';
}

function compressBuffer(bytes, encoding, quality = 2) {
  if (encoding === 'br') {
    return zlib.brotliCompressSync(bytes, {
      params: {
        [zlib.constants.BROTLI_PARAM_QUALITY]: quality,
        [zlib.constants.BROTLI_PARAM_SIZE_HINT]: bytes.length,
      },
    });
  }
  if (encoding === 'gzip') {
    return zlib.gzipSync(bytes, { level: quality >= 4 ? 4 : 2 });
  }
  return bytes;
}

async function compressBufferAsync(bytes, encoding, quality = 2) {
  if (encoding === 'br') {
    return brotliCompressAsync(bytes, {
      params: {
        [zlib.constants.BROTLI_PARAM_QUALITY]: quality,
        [zlib.constants.BROTLI_PARAM_SIZE_HINT]: bytes.length,
      },
    });
  }
  if (encoding === 'gzip') {
    return gzipAsync(bytes, { level: quality >= 4 ? 4 : 2 });
  }
  return bytes;
}

export const MIME = {
  '.svg': 'image/svg+xml',
  '.html': 'text/html; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.avif': 'image/avif',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
};

export function setBoundedCache(cache, key, value, max) {
  if (cache.size >= max) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(key, value);
}

export function json(res, value, status = 200) {
  const raw = Buffer.from(JSON.stringify({ apiVersion: 1, ...value }), 'utf8');
  const encoding =
    raw.length >= JSON_COMPRESS_MIN_BYTES
      ? selectEncoding(res.req?.headers?.['accept-encoding'])
      : 'identity';
  const payload = encoding === 'identity' ? raw : compressBuffer(raw, encoding, 4);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...(encoding !== 'identity' ? { 'content-encoding': encoding, vary: 'Accept-Encoding' } : {}),
  });
  res.end(payload);
}

export async function body(req, limit = 1024 * 1024) {
  if (!/^application\/json(?:;|$)/i.test(req.headers['content-type'] ?? ''))
    throw new Error('Expected JSON input');
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw new Error('Input exceeds byte limit');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

export async function listen(server, port = 0) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  return `http://127.0.0.1:${server.address().port}`;
}

export async function close(server) {
  if (!server) return;
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
}

export async function regularWithin(root, relative) {
  safeRelative(relative);
  const actual = await physicalPath(path.join(root, relative));
  if (!isWithin(root, actual)) throw new Error('Path escaped selected root');
  let p = root;
  for (const segment of relative.split('/')) {
    p = path.join(p, segment);
    if ((await fs.lstat(p)).isSymbolicLink()) throw new Error('Linked paths are unsupported');
  }
  return actual;
}

export function nextStaticRouteAliases(paths) {
  const aliases = new Map();
  for (const relative of paths) {
    const segment = /(?:^|\/)(__next\.[^/]+\/.+\.txt)$/.exec(relative)?.[1];
    if (!segment) continue;
    // On Windows, Next may emit segment files in directories even though its client asks for dot-separated names.
    const alias = relative.slice(0, -segment.length) + segment.replaceAll('/', '.');
    aliases.set(alias, aliases.has(alias) ? null : relative);
  }
  return aliases;
}

export function resolvePreviewPath(pathname, allowed, aliases) {
  const relative = pathname.slice(1) || 'index.html';
  if (allowed.has(relative)) return relative;
  const aliased = aliases?.get(relative);
  if (aliased) return aliased;
  const clean = relative.replace(/\/$/, '');
  const directoryEntry = clean + '/index.html';
  if (allowed.has(directoryEntry)) return directoryEntry;
  if (!path.posix.extname(clean) && allowed.has(clean + '.html')) return clean + '.html';
  return null;
}

export async function startStaticPreviewServer({
  currentServer,
  root,
  files,
  frameAncestorsOrigin,
  allowSameOrigin = true,
  allowLocalData = false,
}) {
  const allowed = new Map(files.map((f) => [f.path, f.sha256]));
  const aliases = allowLocalData ? nextStaticRouteAliases(allowed.keys()) : undefined;
  await close(currentServer);
  let previewOrigin;
  const nextServer = http.createServer(async (req, res) => {
    try {
      if (req.headers.host !== new URL(previewOrigin).host)
        throw new Error('Unexpected preview host');
      if (!['GET', 'HEAD'].includes(req.method)) throw new Error('Read-only preview');
      const pathname = decodeURIComponent(new URL(req.url, 'http://preview.local').pathname);
      const relative = resolvePreviewPath(pathname, allowed, aliases);
      if (!relative) throw new Error('Not a public project file');
      const bytes = await readBounded(await regularWithin(root, relative), 12 * 1024 * 1024);
      if (sha256(bytes) !== allowed.get(relative)) throw new Error('Preview source changed');
      res.writeHead(200, {
        'content-type': MIME[path.extname(relative)] ?? 'application/octet-stream',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
        'content-security-policy': `sandbox allow-scripts${allowSameOrigin ? ' allow-same-origin' : ''}; default-src 'self' data:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src ${allowLocalData ? "'self'" : "'none'"}; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors ${frameAncestorsOrigin}`,
      });
      res.end(req.method === 'HEAD' ? undefined : bytes);
    } catch {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('Preview file unavailable');
    }
  });
  previewOrigin = await listen(nextServer);
  return { server: nextServer, url: previewOrigin };
}

export async function servePublicAsset({
  req,
  res,
  route,
  publicDir,
  cookieName,
  session,
  immutableAssetCache,
  allowGoogleGsi = false,
}) {
  if (!['GET', 'HEAD'].includes(req.method))
    throw Object.assign(new Error('Method not supported'), { status: 405 });
  const relative = route === '/' ? 'index.html' : decodeURIComponent(route.slice(1));
  const ext = path.extname(relative).toLowerCase();
  const isImmutableAsset =
    relative.startsWith('assets/') &&
    !relative.includes('..') &&
    !relative.includes('\\') &&
    /-[a-zA-Z0-9_-]{8,}\.[a-z0-9]+$/i.test(relative);
  let entry = isImmutableAsset ? immutableAssetCache.get(relative) : undefined;
  if (entry instanceof Uint8Array) {
    entry = { raw: entry, etag: `"${sha256(entry).slice(0, 16)}"`, br: null, gzip: null };
    immutableAssetCache.set(relative, entry);
  }
  if (!entry) {
    let raw;
    try {
      raw = await readBounded(await regularWithin(publicDir, relative));
    } catch {
      throw Object.assign(new Error('Page not found'), { status: 404 });
    }
    entry = { raw, etag: `"${sha256(raw).slice(0, 16)}"`, br: null, gzip: null };
    if (isImmutableAsset) {
      setBoundedCache(immutableAssetCache, relative, entry, 96);
    }
  }
  if (!isImmutableAsset) {
    res.setHeader('set-cookie', `${cookieName}=${session}; HttpOnly; SameSite=Strict; Path=/`);
  }
  const compressible = COMPRESSIBLE_EXT.has(ext) && entry.raw.length >= COMPRESS_MIN_BYTES;
  const encoding = compressible ? selectEncoding(req.headers['accept-encoding']) : 'identity';
  const csp = allowGoogleGsi
    ? "default-src 'self'; script-src 'self' https://accounts.google.com/gsi/client; worker-src 'self'; style-src 'self' https://accounts.google.com/gsi/style; img-src 'self' blob:; connect-src 'self' https://accounts.google.com/gsi/; frame-src http://127.0.0.1:* https://accounts.google.com/gsi/; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"
    : "default-src 'self'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; frame-src http://127.0.0.1:*; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'";
  const commonHeaders = {
    'content-type': MIME[ext] ?? 'application/octet-stream',
    'cache-control': isImmutableAsset ? 'private, max-age=31536000, immutable' : 'no-store',
    etag: entry.etag,
    ...(compressible ? { vary: 'Accept-Encoding' } : {}),
    ...(allowGoogleGsi ? { 'cross-origin-opener-policy': 'same-origin-allow-popups' } : {}),
    'content-security-policy': csp,
  };
  if (isImmutableAsset && req.headers['if-none-match'] === entry.etag) {
    res.writeHead(304, commonHeaders);
    res.end();
    return;
  }
  let bodyBytes = entry.raw;
  if (encoding === 'br') {
    if (!entry.br) {
      entry.brPromise ??= compressBufferAsync(entry.raw, 'br', isImmutableAsset ? 2 : 1)
        .then((buf) => {
          entry.br = buf;
          return buf;
        })
        .finally(() => {
          entry.brPromise = null;
        });
      bodyBytes = await entry.brPromise;
    } else {
      bodyBytes = entry.br;
    }
  } else if (encoding === 'gzip') {
    if (!entry.gzip) {
      entry.gzipPromise ??= compressBufferAsync(entry.raw, 'gzip', isImmutableAsset ? 4 : 2)
        .then((buf) => {
          entry.gzip = buf;
          return buf;
        })
        .finally(() => {
          entry.gzipPromise = null;
        });
      bodyBytes = await entry.gzipPromise;
    } else {
      bodyBytes = entry.gzip;
    }
  }
  res.writeHead(200, {
    ...commonHeaders,
    ...(encoding !== 'identity' ? { 'content-encoding': encoding } : {}),
  });
  res.end(req.method === 'HEAD' ? undefined : bodyBytes);
}
