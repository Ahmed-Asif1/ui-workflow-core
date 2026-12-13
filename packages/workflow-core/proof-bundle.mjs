/**
 * Local Proof Bundle v1 packer, offline interactive viewer, and generic vendor-neutral uploader
 * (`ui-workflow.proof-bundle.v1`).
 * Zero hardcoded SaaS URLs, zero billing code, zero hosted secrets.
 */
import fs from 'node:fs/promises';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from './index.mjs';
import { hasPossibleSecret } from './sensitive-content.mjs';

export const PROOF_BUNDLE_SCHEMA = 'ui-workflow.proof-bundle.v1';
export const MAX_PROOF_FILE_BYTES = 5 * 1024 * 1024; // 5 MiB per screenshot
export const MAX_PROOF_TOTAL_BYTES = 25 * 1024 * 1024; // 25 MiB per bundle
export const MAX_PROOF_FILES = 64;
export const MAX_FINDINGS_BYTES = 2 * 1024 * 1024; // 2 MiB
export const MAX_FIX_PROMPT_BYTES = 256 * 1024; // 256 KiB

const PKG_VERSION = (() => {
  try {
    const pkgPath = fileURLToPath(new URL('./package.json', import.meta.url));
    return JSON.parse(readFileSync(pkgPath, 'utf8')).version || '0.0.0';
  } catch {
    return '0.0.0';
  }
})();

function redactString(value, projectDir = null) {
  let text = String(value ?? '');
  if (!text) return '';
  if (projectDir) {
    const absNorm = path.resolve(projectDir).replace(/\\/g, '/');
    const absWin = path.resolve(projectDir).replace(/\//g, '\\');
    text = text.split(absNorm).join('.').split(absWin).join('.');
  }
  // Scrub common Windows / POSIX home paths
  text = text
    .replace(/[A-Za-z]:\\Users\\[^\\\s"'`]+/g, '<user-home>')
    .replace(/\/(?:Users|home)\/[^/\s"'`]+/g, '<user-home>');
  if (hasPossibleSecret(text)) {
    return '[REDACTED: potential credential removed]';
  }
  return text;
}

function redactFinding(item, projectDir) {
  if (!item || typeof item !== 'object') return null;
  return {
    id: item.id ?? null,
    code: item.code ?? null,
    severity: item.severity ?? 'medium',
    category: item.category ?? null,
    path: item.path ? redactString(item.path, projectDir) : null,
    line: typeof item.line === 'number' ? item.line : null,
    selector: item.selector ? redactString(item.selector, projectDir) : null,
    message: redactString(item.message ?? '', projectDir),
    action: item.action ? redactString(item.action, projectDir) : null,
  };
}

function sanitizeScreenshotFilename(rawName, fallbackIndex) {
  const base = String(rawName || `capture-${fallbackIndex}`)
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
  const ensured = base || `capture-${fallbackIndex}`;
  return ensured.endsWith('.png') ? ensured : `${ensured}.png`;
}

function collectScreenshotSources(diffResult) {
  const candidates = [];
  const seen = new Set();
  const add = (label, filePath) => {
    if (!filePath || typeof filePath !== 'string') return;
    const resolved = path.resolve(filePath);
    if (seen.has(resolved) || !existsSync(resolved)) return;
    seen.add(resolved);
    candidates.push({ label, filePath: resolved });
  };

  const vd = diffResult?.visualDiff;
  if (vd && Array.isArray(vd.comparisons)) {
    for (const comp of vd.comparisons) {
      const prefix = `${comp.route || 'root'}-${comp.viewport || 'desktop'}`;
      add(`${prefix}-before`, comp.beforePath);
      add(`${prefix}-after`, comp.afterPath);
      add(`${prefix}-diff`, comp.diffPath);
    }
  }
  if (Array.isArray(diffResult?.routeReports)) {
    for (const rr of diffResult.routeReports) {
      const prefix = rr.route || 'root';
      for (const state of rr.layout?.states ?? []) {
        if (state.screenshot) {
          add(`${prefix}-${state.name || state.width || 'view'}`, state.screenshot);
        }
      }
    }
  }
  return candidates;
}

export async function packProofBundle({
  diffResult,
  outDir,
  projectDir = null,
  createdAt = new Date().toISOString(),
} = {}) {
  if (!diffResult || typeof diffResult !== 'object') {
    throw new Error('packProofBundle requires a diffResult object from runVisualDiff().');
  }
  if (!outDir || typeof outDir !== 'string') {
    throw new Error('packProofBundle requires an output directory path (outDir).');
  }

  const targetDir = path.resolve(outDir);
  const screenshotsDir = path.join(targetDir, 'screenshots');
  await fs.mkdir(targetDir, { recursive: true });

  const delta = diffResult.delta ?? {};
  const introduced = (Array.isArray(delta.introduced) ? delta.introduced : [])
    .map((f) => redactFinding(f, projectDir))
    .filter(Boolean);
  const resolved = (Array.isArray(delta.resolved) ? delta.resolved : [])
    .map((f) => redactFinding(f, projectDir))
    .filter(Boolean);

  const findingsPayload = {
    schema: PROOF_BUNDLE_SCHEMA,
    mode: diffResult.mode ?? 'unknown',
    comparisonLabel: redactString(diffResult.comparisonLabel ?? '', projectDir),
    passed: Boolean(diffResult.passed),
    newOnly: diffResult.newOnly !== false,
    routes: Array.isArray(diffResult.routes) ? diffResult.routes : ['/'],
    counts: {
      introduced: introduced.length,
      resolved: resolved.length,
      unchanged: Number(delta.unchangedCount ?? 0),
    },
    introduced,
    resolved,
    visualDiff: diffResult.visualDiff
      ? {
          changedCount: Number(diffResult.visualDiff.changedCount ?? 0),
          maxDiffRatio: Number(diffResult.visualDiff.maxDiffRatio ?? 0),
        }
      : null,
  };

  const findingsJson = `${JSON.stringify(findingsPayload, null, 2)}\n`;
  const fixPromptRaw = diffResult.aiFixPrompt
    ? String(diffResult.aiFixPrompt)
    : introduced.length === 0
      ? 'No newly introduced UI, accessibility, or security issues detected.'
      : introduced
          .map((f) => `- [${f.severity}] ${f.code}${f.path ? ` (${f.path})` : ''}: ${f.message}`)
          .join('\n');
  const fixPromptMd = `${redactString(fixPromptRaw, projectDir)}\n`;

  const files = [];
  let totalBytes = 0;

  const writeBundleFile = async (relPosixPath, kind, buf) => {
    if (files.length >= MAX_PROOF_FILES) return false;
    if (buf.length > MAX_PROOF_FILE_BYTES) {
      throw new Error(
        `Proof bundle file "${relPosixPath}" exceeds ${MAX_PROOF_FILE_BYTES} byte limit.`,
      );
    }
    if (totalBytes + buf.length > MAX_PROOF_TOTAL_BYTES) {
      throw new Error(`Proof bundle exceeds ${MAX_PROOF_TOTAL_BYTES} byte total limit.`);
    }
    const dest = path.join(targetDir, ...relPosixPath.split('/'));
    await fs.mkdir(path.dirname(dest), { recursive: true });
    await fs.writeFile(dest, buf);
    totalBytes += buf.length;
    files.push({
      path: relPosixPath,
      kind,
      sha256: sha256(buf),
      bytes: buf.length,
    });
    return true;
  };

  await writeBundleFile('findings.json', 'findings', Buffer.from(findingsJson, 'utf8'));
  await writeBundleFile('fix-prompt.md', 'fix-prompt', Buffer.from(fixPromptMd, 'utf8'));

  const screenshots = collectScreenshotSources(diffResult);
  let screenshotIndex = 0;
  for (const shot of screenshots) {
    if (files.length >= MAX_PROOF_FILES) break;
    let stat;
    try {
      stat = await fs.lstat(shot.filePath);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink() || !stat.isFile()) continue;
    if (stat.size > MAX_PROOF_FILE_BYTES) continue;
    if (totalBytes + stat.size > MAX_PROOF_TOTAL_BYTES) break;
    const buf = await fs.readFile(shot.filePath);
    const filename = sanitizeScreenshotFilename(shot.label, ++screenshotIndex);
    await fs.mkdir(screenshotsDir, { recursive: true });
    await writeBundleFile(`screenshots/${filename}`, 'screenshot', buf);
  }

  const summary = {
    mode: findingsPayload.mode,
    comparisonLabel: findingsPayload.comparisonLabel,
    passed: findingsPayload.passed,
    routes: findingsPayload.routes,
    introducedCount: introduced.length,
    resolvedCount: resolved.length,
    visualChangedRoutes: findingsPayload.visualDiff?.changedCount ?? 0,
    screenshotCount: files.filter((f) => f.kind === 'screenshot').length,
  };

  const bundleSha256 = sha256(
    JSON.stringify({
      schema: PROOF_BUNDLE_SCHEMA,
      summary,
      files,
    }),
  );

  const manifest = {
    schema: PROOF_BUNDLE_SCHEMA,
    createdAt,
    tool: { name: '@ui-workflow/core', version: PKG_VERSION },
    summary,
    redaction: {
      secretsRedacted: true,
      hostPathsStripped: true,
      maxFileBytes: MAX_PROOF_FILE_BYTES,
      maxTotalBytes: MAX_PROOF_TOTAL_BYTES,
    },
    files,
    bundleSha256,
  };

  const manifestPath = path.join(targetDir, 'manifest.json');
  await fs.writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  return {
    outDir: targetDir,
    manifestPath,
    manifest,
    totalBytes,
  };
}

function assertSafeBundleRelPath(relPath) {
  if (typeof relPath !== 'string' || !relPath || relPath.startsWith('/') || relPath.includes('\\')) {
    throw new Error(`Invalid proof bundle relative path: ${String(relPath)}`);
  }
  const segments = relPath.split('/');
  if (segments.some((seg) => !seg || seg === '.' || seg === '..')) {
    throw new Error(`Unsafe path traversal in proof bundle: ${relPath}`);
  }
  return segments;
}

export function computeBundleSha256(manifest) {
  return sha256(
    JSON.stringify({
      schema: manifest.schema,
      summary: manifest.summary,
      files: manifest.files,
    }),
  );
}

export async function readAndVerifyProofBundle(bundleDir) {
  if (!bundleDir || typeof bundleDir !== 'string') {
    throw new Error('A Proof Bundle v1 directory path is required.');
  }
  const resolvedDir = await fs.realpath(path.resolve(bundleDir));
  const manifestPath = path.join(resolvedDir, 'manifest.json');
  const manifestStat = await fs.lstat(manifestPath).catch(() => null);
  if (!manifestStat || manifestStat.isSymbolicLink() || !manifestStat.isFile()) {
    throw new Error(`Missing manifest.json in proof bundle directory: ${resolvedDir}`);
  }
  const manifest = JSON.parse(await fs.readFile(manifestPath, 'utf8'));
  if (!manifest || manifest.schema !== PROOF_BUNDLE_SCHEMA) {
    throw new Error(
      `Unsupported proof bundle schema "${manifest?.schema ?? 'unknown'}". Expected "${PROOF_BUNDLE_SCHEMA}".`,
    );
  }
  if (!Array.isArray(manifest.files) || manifest.files.length === 0) {
    throw new Error('Proof bundle manifest.json has no files.');
  }
  if (manifest.files.length > MAX_PROOF_FILES) {
    throw new Error(`Proof bundle exceeds maximum file count (${MAX_PROOF_FILES}).`);
  }

  const expectedBundleSha = computeBundleSha256(manifest);
  if (manifest.bundleSha256 !== expectedBundleSha) {
    throw new Error(
      `Proof bundle integrity check failed: manifest bundleSha256 mismatch (expected ${expectedBundleSha}, got ${manifest.bundleSha256}).`,
    );
  }

  let totalBytes = 0;
  let findings = null;
  let fixPrompt = '';
  const screenshots = [];

  for (const entry of manifest.files) {
    const segments = assertSafeBundleRelPath(entry.path);
    const fullPath = path.join(resolvedDir, ...segments);
    const st = await fs.lstat(fullPath).catch(() => null);
    if (!st || st.isSymbolicLink() || !st.isFile()) {
      throw new Error(`Proof bundle file missing or invalid (symlinks rejected): ${entry.path}`);
    }
    if (st.size > MAX_PROOF_FILE_BYTES) {
      throw new Error(`Proof bundle file "${entry.path}" exceeds 5 MiB limit.`);
    }
    totalBytes += st.size;
    if (totalBytes > MAX_PROOF_TOTAL_BYTES) {
      throw new Error(`Proof bundle exceeds 25 MiB total limit.`);
    }
    const buf = await fs.readFile(fullPath);
    if (buf.length !== entry.bytes) {
      throw new Error(`Proof bundle file size mismatch for "${entry.path}".`);
    }
    const actualSha = sha256(buf);
    if (actualSha !== entry.sha256) {
      throw new Error(`Proof bundle SHA-256 mismatch for "${entry.path}".`);
    }

    if (entry.path === 'findings.json') {
      if (buf.length > MAX_FINDINGS_BYTES) {
        throw new Error('findings.json exceeds 2 MiB limit.');
      }
      findings = JSON.parse(buf.toString('utf8'));
    } else if (entry.path === 'fix-prompt.md') {
      if (buf.length > MAX_FIX_PROMPT_BYTES) {
        throw new Error('fix-prompt.md exceeds 256 KiB limit.');
      }
      fixPrompt = buf.toString('utf8');
    } else if (entry.kind === 'screenshot' || entry.path.startsWith('screenshots/')) {
      if (!entry.path.toLowerCase().endsWith('.png')) {
        throw new Error(`Only .png screenshots are permitted in proof bundles: ${entry.path}`);
      }
      screenshots.push({
        path: entry.path,
        filename: path.posix.basename(entry.path),
        sha256: actualSha,
        bytes: buf.length,
        buffer: buf,
      });
    }
  }

  if (!findings || typeof findings !== 'object') {
    throw new Error('Proof bundle is missing findings.json.');
  }

  return {
    bundleDir: resolvedDir,
    manifest,
    findings,
    fixPrompt,
    screenshots,
    totalBytes,
  };
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonForScriptTag(data) {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function groupScreenshotsForViewer(screenshots) {
  const pairs = new Map();
  const singles = [];
  for (const shot of screenshots) {
    const name = String(shot.filename || path.posix.basename(shot.path || ''));
    const match = /^(.*)-(before|after|diff)\.png$/i.exec(name);
    if (match) {
      const key = match[1] || 'capture';
      const role = match[2].toLowerCase();
      if (!pairs.has(key)) pairs.set(key, { id: key, before: null, after: null, diff: null });
      pairs.get(key)[role] = { filename: name, src: shot.src };
    } else {
      singles.push({ filename: name, src: shot.src });
    }
  }
  const comparisons = [];
  for (const entry of pairs.values()) {
    if (entry.before && entry.after) {
      comparisons.push(entry);
    } else {
      for (const role of ['before', 'after', 'diff']) {
        if (entry[role]) singles.push(entry[role]);
      }
    }
  }
  return { comparisons, singles };
}

/**
 * Shared CSP-safe interactive HTML Proof Viewer renderer.
 * Used both offline (`ui-workflow proof view`) and by hosted Phase A viewers.
 */
export function renderProofViewerHtml({
  manifest,
  findings,
  fixPrompt = '',
  screenshots = [],
  approval = null,
  nonce = null,
} = {}) {
  const summary = manifest?.summary ?? {};
  const passed = Boolean(summary.passed);
  const bundleSha = String(manifest?.bundleSha256 ?? '');
  const shortSha = bundleSha.slice(0, 12) || 'unverified';
  const title = `UI Workflow Proof — ${summary.comparisonLabel || shortSha}`;
  const { comparisons, singles } = groupScreenshotsForViewer(screenshots);

  const payload = {
    schema: manifest?.schema ?? PROOF_BUNDLE_SCHEMA,
    createdAt: manifest?.createdAt ?? null,
    tool: manifest?.tool ?? null,
    summary,
    bundleSha256: bundleSha,
    introduced: Array.isArray(findings?.introduced) ? findings.introduced : [],
    resolved: Array.isArray(findings?.resolved) ? findings.resolved : [],
    routes: Array.isArray(findings?.routes) ? findings.routes : summary.routes ?? ['/'],
    fixPrompt: String(fixPrompt ?? ''),
    comparisons,
    singles,
    approval: approval
      ? {
          proofId: String(approval.proofId ?? ''),
          commitSha: approval.commitSha ? String(approval.commitSha) : null,
          repo: approval.repo ? String(approval.repo) : null,
          status: String(approval.status ?? 'pending'),
          approvedBy: approval.approvedBy ? String(approval.approvedBy) : null,
          approvedAt: approval.approvedAt ? String(approval.approvedAt) : null,
          approveEndpoint: approval.approveEndpoint ? String(approval.approveEndpoint) : null,
        }
      : null,
  };

  const scriptNonceAttr = nonce ? ` nonce="${escapeHtml(nonce)}"` : '';
  const cspScriptSrc = nonce ? `'nonce-${escapeHtml(nonce)}'` : `'unsafe-inline'`;
  const csp = [
    `default-src 'none'`,
    `style-src 'unsafe-inline'`,
    `img-src 'self' data: blob:`,
    `script-src ${cspScriptSrc}`,
    `connect-src 'self'`,
    `base-uri 'none'`,
    `form-action 'none'`,
  ].join('; ');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<title>${escapeHtml(title)}</title>
<style>
:root { --bg:#0b0d12; --surface:#131722; --surface-2:#1a2030; --border:#273046; --text:#f1f5f9; --muted:#94a3b8; --accent:#3b82f6; --pass:#22c55e; --fail:#ef4444; --warn:#f59e0b; }
* { box-sizing:border-box; }
body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
.wrap { max-width:1160px; margin:0 auto; padding:24px 20px 64px; }
header { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:16px; padding-bottom:20px; border-bottom:1px solid var(--border); }
.title-row { display:flex; align-items:center; gap:12px; flex-wrap:wrap; }
h1 { margin:0; font-size:20px; font-weight:650; }
.badge { display:inline-flex; align-items:center; gap:6px; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; border:1px solid var(--border); background:var(--surface); }
.badge.pass { color:var(--pass); border-color:rgba(34,197,94,.4); background:rgba(34,197,94,.12); }
.badge.fail { color:var(--fail); border-color:rgba(239,68,68,.4); background:rgba(239,68,68,.12); }
.badge.sha { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; color:var(--muted); }
.meta { color:var(--muted); font-size:13px; margin-top:4px; }
.actions { display:flex; gap:10px; flex-wrap:wrap; align-items:center; }
button, .btn { appearance:none; border:1px solid var(--border); background:var(--surface-2); color:var(--text); border-radius:8px; padding:8px 14px; font-size:13px; font-weight:550; cursor:pointer; }
button:hover { border-color:var(--accent); }
button:focus-visible, input:focus-visible, select:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
button.approve { background:#15803d; border-color:#16a34a; color:#fff; }
button.reject { background:#991b1b; border-color:#dc2626; color:#fff; }
.stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin:20px 0; }
.stat { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:12px 14px; }
.stat .k { font-size:12px; color:var(--muted); }
.stat .v { font-size:22px; font-weight:650; margin-top:2px; }
.approval-bar { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:14px 16px; margin-bottom:20px; }
.section { margin-top:28px; }
.section h2 { font-size:16px; margin:0 0 12px; }
.slider-card { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:16px; }
.slider-head { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:12px; }
.slider-stage { position:relative; width:100%; overflow:hidden; border-radius:8px; border:1px solid var(--border); background:#000; }
.slider-stage img { display:block; width:100%; height:auto; user-select:none; }
.slider-after { position:absolute; inset:0; overflow:hidden; }
.slider-divider { position:absolute; top:0; bottom:0; width:2px; background:var(--accent); pointer-events:none; }
.slider-range { width:100%; margin-top:10px; accent-color:var(--accent); }
.filters { display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-bottom:14px; }
.filters input, .filters select { background:var(--surface); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 10px; font-size:13px; }
.finding { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:12px 14px; margin-bottom:10px; }
.finding-top { display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:6px; }
.sev { font-size:11px; font-weight:700; text-transform:uppercase; padding:2px 7px; border-radius:6px; }
.sev.critical, .sev.high { background:rgba(239,68,68,.18); color:#fca5a5; }
.sev.medium { background:rgba(245,158,11,.18); color:#fcd34d; }
.sev.low, .sev.info { background:rgba(148,163,184,.18); color:#cbd5e1; }
.code { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; color:#93c5fd; }
.path { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; color:var(--muted); }
.msg { font-size:14px; margin:0; }
.act { font-size:12px; color:var(--muted); margin:6px 0 0; }
pre.prompt { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:14px; overflow:auto; font-size:12.5px; white-space:pre-wrap; max-height:320px; }
.empty { color:var(--muted); font-size:14px; padding:16px; background:var(--surface); border:1px dashed var(--border); border-radius:10px; }
.shots-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(280px,1fr)); gap:14px; }
.shot-card { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:10px; }
.shot-card img { width:100%; height:auto; border-radius:6px; border:1px solid var(--border); }
.shot-card .cap { font-size:12px; color:var(--muted); margin-top:6px; font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="title-row">
        <span class="badge ${passed ? 'pass' : 'fail'}">${passed ? 'PASS' : 'NEEDS FIX'}</span>
        <h1>UI Workflow Proof</h1>
        <span class="badge sha" id="sha-badge" title="${escapeHtml(bundleSha)}">bundleSha256: ${escapeHtml(shortSha)}</span>
      </div>
      <div class="meta" id="meta-line">${escapeHtml(summary.comparisonLabel || 'Local Proof Bundle v1')}</div>
    </div>
    <div class="actions">
      <button type="button" class="primary" id="copy-prompt-btn">Copy AI Fix Prompt</button>
    </div>
  </header>

  <div id="approval-root"></div>

  <div class="stats" id="stats-root"></div>

  <section class="section" id="visual-section">
    <h2>Visual Comparison</h2>
    <div id="visual-root"></div>
  </section>

  <section class="section" id="findings-section">
    <h2>Findings</h2>
    <div class="filters">
      <select id="bucket-filter" aria-label="Finding bucket">
        <option value="introduced">Introduced</option>
        <option value="resolved">Resolved</option>
      </select>
      <select id="severity-filter" aria-label="Severity filter">
        <option value="all">All severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
      <input id="route-filter" type="search" placeholder="Filter by route, file, or code..." aria-label="Filter by route, file, or code">
    </div>
    <div id="findings-root"></div>
  </section>

  <section class="section">
    <h2>AI Fix Prompt</h2>
    <pre class="prompt" id="fix-prompt-pre"></pre>
  </section>
</div>
<script id="proof-data" type="application/json">${safeJsonForScriptTag(payload)}</script>
<script${scriptNonceAttr}>
(function () {
  var data = JSON.parse(document.getElementById('proof-data').textContent || '{}');
  var el = function (tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  };

  // Stats
  var statsRoot = document.getElementById('stats-root');
  var summary = data.summary || {};
  [
    ['Introduced', summary.introducedCount || 0],
    ['Resolved', summary.resolvedCount || 0],
    ['Routes', (data.routes || []).length],
    ['Screenshots', summary.screenshotCount || 0]
  ].forEach(function (pair) {
    var card = el('div', 'stat');
    card.appendChild(el('div', 'k', pair[0]));
    card.appendChild(el('div', 'v', pair[1]));
    statsRoot.appendChild(card);
  });

  // Optional Hosted Approval Bar
  var approvalRoot = document.getElementById('approval-root');
  if (data.approval && data.approval.approveEndpoint) {
    var bar = el('div', 'approval-bar');
    var info = el('div');
    var statusLabel = el('strong', '', 'Review status: ' + (data.approval.status || 'pending'));
    info.appendChild(statusLabel);
    if (data.approval.approvedBy) {
      info.appendChild(el('div', 'meta', 'Approved by ' + data.approval.approvedBy + (data.approval.approvedAt ? ' at ' + data.approval.approvedAt : '')));
    } else if (data.approval.commitSha) {
      info.appendChild(el('div', 'meta', 'Bound to commit ' + data.approval.commitSha.slice(0, 10) + ' · sha256 ' + (data.bundleSha256 || '').slice(0, 12)));
    }
    var btns = el('div', 'actions');
    var approveBtn = el('button', 'approve', 'Approve Proof');
    approveBtn.type = 'button';
    var changesBtn = el('button', 'reject', 'Request Changes');
    changesBtn.type = 'button';
    var submitDecision = function (decision) {
      var token = window.sessionStorage.getItem('ui_workflow_id_token') || '';
      if (!token) {
        token = window.prompt('Paste your Firebase ID token to submit review decision:') || '';
        if (!token) return;
        window.sessionStorage.setItem('ui_workflow_id_token', token);
      }
      fetch(data.approval.approveEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
        body: JSON.stringify({ decision: decision, bundleSha256: data.bundleSha256, commitSha: data.approval.commitSha })
      }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); })
        .then(function (res) {
          statusLabel.textContent = res.ok ? ('Review status: ' + (res.body.decision || decision)) : ('Review failed: ' + (res.body.error || 'error'));
        }).catch(function () {
          statusLabel.textContent = 'Review request failed.';
        });
    };
    approveBtn.addEventListener('click', function () { submitDecision('approved'); });
    changesBtn.addEventListener('click', function () { submitDecision('changes_requested'); });
    btns.appendChild(approveBtn);
    btns.appendChild(changesBtn);
    bar.appendChild(info);
    bar.appendChild(btns);
    approvalRoot.appendChild(bar);
  }

  // Visual Comparisons (Before/After slider)
  var visualRoot = document.getElementById('visual-root');
  var comparisons = data.comparisons || [];
  var singles = data.singles || [];
  if (comparisons.length === 0 && singles.length === 0) {
    visualRoot.appendChild(el('div', 'empty', 'No screenshots were included in this proof bundle. Run with --render to capture desktop and mobile views.'));
  } else {
    comparisons.forEach(function (comp) {
      var card = el('div', 'slider-card');
      var head = el('div', 'slider-head');
      head.appendChild(el('strong', '', comp.id + ' (Before vs After)'));
      var modeControls = el('div', 'actions');
      var diffBtn = null;
      if (comp.diff) {
        diffBtn = el('button', '', 'Toggle Pixel Diff');
        diffBtn.type = 'button';
        modeControls.appendChild(diffBtn);
      }
      head.appendChild(modeControls);
      card.appendChild(head);

      var stage = el('div', 'slider-stage');
      var beforeImg = document.createElement('img');
      beforeImg.src = comp.before.src;
      beforeImg.alt = comp.id + ' before';
      var afterWrap = el('div', 'slider-after');
      afterWrap.style.clipPath = 'inset(0 50% 0 0)';
      var afterImg = document.createElement('img');
      afterImg.src = comp.after.src;
      afterImg.alt = comp.id + ' after';
      afterWrap.appendChild(afterImg);
      var divider = el('div', 'slider-divider');
      divider.style.left = '50%';
      stage.appendChild(beforeImg);
      stage.appendChild(afterWrap);
      stage.appendChild(divider);
      card.appendChild(stage);

      var range = document.createElement('input');
      range.type = 'range';
      range.min = '0';
      range.max = '100';
      range.value = '50';
      range.className = 'slider-range';
      range.setAttribute('aria-label', 'Before and after split for ' + comp.id);
      range.addEventListener('input', function () {
        var pct = Number(range.value);
        afterWrap.style.clipPath = 'inset(0 ' + (100 - pct) + '% 0 0)';
        divider.style.left = pct + '%';
      });
      card.appendChild(range);

      if (diffBtn && comp.diff) {
        var showingDiff = false;
        diffBtn.addEventListener('click', function () {
          showingDiff = !showingDiff;
          afterImg.src = showingDiff ? comp.diff.src : comp.after.src;
          diffBtn.textContent = showingDiff ? 'Show After' : 'Toggle Pixel Diff';
        });
      }
      visualRoot.appendChild(card);
    });
    if (singles.length > 0) {
      var grid = el('div', 'shots-grid');
      singles.forEach(function (shot) {
        var sc = el('div', 'shot-card');
        var img = document.createElement('img');
        img.src = shot.src;
        img.alt = shot.filename;
        sc.appendChild(img);
        sc.appendChild(el('div', 'cap', shot.filename));
        grid.appendChild(sc);
      });
      visualRoot.appendChild(grid);
    }
  }

  // Findings list with severity + route/file filters
  var bucketFilter = document.getElementById('bucket-filter');
  var severityFilter = document.getElementById('severity-filter');
  var routeFilter = document.getElementById('route-filter');
  var findingsRoot = document.getElementById('findings-root');

  function renderFindings() {
    findingsRoot.textContent = '';
    var bucket = bucketFilter.value === 'resolved' ? (data.resolved || []) : (data.introduced || []);
    var sev = severityFilter.value;
    var q = (routeFilter.value || '').trim().toLowerCase();
    var filtered = bucket.filter(function (item) {
      if (sev !== 'all' && String(item.severity || '').toLowerCase() !== sev) return false;
      if (q) {
        var hay = [item.path, item.code, item.message, item.selector, item.category].filter(Boolean).join(' ').toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
    if (filtered.length === 0) {
      findingsRoot.appendChild(el('div', 'empty', 'No findings match the current filters.'));
      return;
    }
    filtered.forEach(function (item) {
      var box = el('div', 'finding');
      var top = el('div', 'finding-top');
      var s = String(item.severity || 'medium').toLowerCase();
      top.appendChild(el('span', 'sev ' + s, s));
      top.appendChild(el('span', 'code', item.code || item.id || 'CHECK'));
      if (item.path) top.appendChild(el('span', 'path', item.path + (item.line ? ':' + item.line : '')));
      box.appendChild(top);
      box.appendChild(el('p', 'msg', item.message || ''));
      if (item.action) box.appendChild(el('p', 'act', 'Fix: ' + item.action));
      findingsRoot.appendChild(box);
    });
  }
  bucketFilter.addEventListener('change', renderFindings);
  severityFilter.addEventListener('change', renderFindings);
  routeFilter.addEventListener('input', renderFindings);
  renderFindings();

  // Fix Prompt + 1-click Copy
  var promptText = data.fixPrompt || '';
  document.getElementById('fix-prompt-pre').textContent = promptText;
  var copyBtn = document.getElementById('copy-prompt-btn');
  copyBtn.addEventListener('click', function () {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(promptText).then(function () {
        copyBtn.textContent = 'Copied!';
        setTimeout(function () { copyBtn.textContent = 'Copy AI Fix Prompt'; }, 1600);
      });
    }
  });
})();
</script>
</body>
</html>
`;
}

export async function buildProofViewer({ bundleDir, outFile = null } = {}) {
  const verified = await readAndVerifyProofBundle(bundleDir);
  const embeddedShots = verified.screenshots.map((shot) => ({
    path: shot.path,
    filename: shot.filename,
    src: `data:image/png;base64,${shot.buffer.toString('base64')}`,
  }));
  const html = renderProofViewerHtml({
    manifest: verified.manifest,
    findings: verified.findings,
    fixPrompt: verified.fixPrompt,
    screenshots: embeddedShots,
  });
  const targetFile = outFile
    ? path.resolve(outFile)
    : path.join(verified.bundleDir, 'viewer.html');
  await fs.mkdir(path.dirname(targetFile), { recursive: true });
  const buf = Buffer.from(html, 'utf8');
  await fs.writeFile(targetFile, buf);
  return {
    outFile: targetFile,
    bundleSha256: verified.manifest.bundleSha256,
    bytes: buf.length,
    screenshotCount: embeddedShots.length,
  };
}

function validateUploadEndpoint(endpoint) {
  if (!endpoint || typeof endpoint !== 'string') {
    throw new Error(
      'Missing --endpoint <url>. Provide a proof upload endpoint URL (no default SaaS URL is hardcoded in @ui-workflow/core).',
    );
  }
  let parsed;
  try {
    parsed = new URL(endpoint);
  } catch {
    throw new Error(`Invalid upload endpoint URL: ${endpoint}`);
  }
  const isLoopback =
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === 'localhost' ||
    parsed.hostname === '::1';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw new Error(
      `Proof upload endpoint must use https:// (or http://localhost for local testing). Got: ${parsed.protocol}`,
    );
  }
  return parsed.toString();
}

export async function pushProofBundle({
  bundleDir,
  endpoint,
  token = process.env.UI_WORKFLOW_UPLOAD_TOKEN || '',
  commitSha = process.env.GITHUB_SHA || null,
  repo = process.env.GITHUB_REPOSITORY || null,
  prNumber = null,
  fetchImpl = globalThis.fetch,
} = {}) {
  const uploadUrl = validateUploadEndpoint(endpoint);
  const authToken = String(token ?? '').trim();
  if (!authToken) {
    throw new Error(
      'Missing upload token. Set UI_WORKFLOW_UPLOAD_TOKEN in the environment before running `ui-workflow proof push`.',
    );
  }
  if (typeof fetchImpl !== 'function') {
    throw new Error('Global fetch is unavailable in this Node.js runtime.');
  }

  const verified = await readAndVerifyProofBundle(bundleDir);
  const payload = {
    schema: PROOF_BUNDLE_SCHEMA,
    manifest: verified.manifest,
    findings: verified.findings,
    fixPrompt: verified.fixPrompt,
    screenshots: verified.screenshots.map((shot) => ({
      path: shot.path,
      filename: shot.filename,
      sha256: shot.sha256,
      bytes: shot.bytes,
      base64: shot.buffer.toString('base64'),
    })),
    metadata: {
      ...(commitSha ? { commitSha: String(commitSha) } : {}),
      ...(repo ? { repo: String(repo) } : {}),
      ...(prNumber !== null && prNumber !== undefined && prNumber !== ''
        ? { prNumber: Number(prNumber) }
        : {}),
    },
  };

  const response = await fetchImpl(uploadUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${authToken}`,
      'X-Proof-Bundle-Sha256': verified.manifest.bundleSha256,
    },
    body: JSON.stringify(payload),
  });

  const responseText = await response.text();
  let parsedBody = null;
  try {
    parsedBody = responseText ? JSON.parse(responseText) : null;
  } catch {
    parsedBody = null;
  }
  if (!response.ok) {
    const detail = parsedBody?.error || parsedBody?.message || responseText.slice(0, 200);
    throw new Error(`Proof upload failed (${response.status}): ${detail || response.statusText}`);
  }
  if (!parsedBody || typeof parsedBody.viewerUrl !== 'string' || !parsedBody.viewerUrl) {
    throw new Error('Proof upload response did not include a valid viewerUrl.');
  }

  return {
    proofId: parsedBody.proofId ?? null,
    viewerUrl: parsedBody.viewerUrl,
    expiresAt: parsedBody.expiresAt ?? null,
    bundleSha256: verified.manifest.bundleSha256,
    status: response.status,
  };
}
