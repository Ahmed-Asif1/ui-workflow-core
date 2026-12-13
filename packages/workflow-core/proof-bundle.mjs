/**
 * Local Proof Bundle v1 packer (`ui-workflow.proof-bundle.v1`).
 * Writes a self-contained, redacted, hash-verified proof directory from a visual diff run.
 * Local only — zero network upload.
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
