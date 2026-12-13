/** Deterministic, factual CodeRabbit-style change explanations for reviewed diffs and Studio UI. */
import path from 'node:path';

function inferFileRole(filePath) {
  const norm = String(filePath ?? '').replace(/\\/g, '/');
  if (/^(?:src\/)?app\/(?:.*\/)?layout\.(?:tsx|jsx|ts|js)$/.test(norm)) return 'App Router layout';
  if (/^(?:src\/)?app\/(?:.*\/)?page\.(?:tsx|jsx|ts|js)$/.test(norm)) return 'App Router page';
  if (/^(?:src\/)?app\//.test(norm)) return 'App Router module';
  if (/^(?:src\/)?pages\//.test(norm)) return 'Pages Router route';
  if (/^(?:src\/)?components\/ui\//.test(norm)) return 'shadcn/ui primitive';
  if (/^(?:src\/)?components\//.test(norm)) return 'UI component';
  if (/^(?:src\/)?hooks\//.test(norm)) return 'React hook';
  if (/^(?:src\/)?lib\//.test(norm)) return 'Utility module';
  if (/\.css$/i.test(norm)) return 'Stylesheet / tokens';
  if (/\.html$/i.test(norm)) return 'Document shell';
  if (/\.svg$/i.test(norm)) return 'Vector asset';
  if (/\.(?:png|jpe?g|webp|avif|gif|ico|woff2?)$/i.test(norm)) return 'Binary asset';
  return path.posix.extname(norm).toUpperCase().replace('.', '') || 'Source file';
}

function lineDelta(beforeText, afterText) {
  const oldLines = beforeText === '' ? [] : beforeText.split(/\r?\n/);
  const newLines = afterText === '' ? [] : afterText.split(/\r?\n/);
  if (!oldLines.length) return { added: newLines.length, removed: 0 };
  if (!newLines.length) return { added: 0, removed: oldLines.length };
  const oldCounts = new Map();
  for (const line of oldLines) oldCounts.set(line, (oldCounts.get(line) ?? 0) + 1);
  let matched = 0;
  for (const line of newLines) {
    const remaining = oldCounts.get(line) ?? 0;
    if (remaining > 0) {
      matched++;
      oldCounts.set(line, remaining - 1);
    }
  }
  return {
    added: Math.max(0, newLines.length - matched),
    removed: Math.max(0, oldLines.length - matched),
  };
}

function extractHighlights({ filePath, operation, beforeText, afterText, encoding }) {
  const highlights = [];
  if (operation === 'create') {
    highlights.push('Created new file under allowed project roots.');
  } else if (operation === 'delete') {
    highlights.push('Removed file from staged project snapshot.');
    return highlights;
  }
  if (encoding === 'base64') {
    highlights.push('Updated binary asset payload.');
    return highlights;
  }

  const norm = String(filePath ?? '').replace(/\\/g, '/');
  const ext = path.posix.extname(norm).toLowerCase();
  const isCode = ['.js', '.mjs', '.jsx', '.ts', '.tsx'].includes(ext);
  const isCss = ext === '.css';
  const isHtml = ext === '.html' || ext === '.htm';

  if (isCode) {
    const addedClientDirective =
      !/^['"]use client['"]/m.test(beforeText) && /^['"]use client['"]/m.test(afterText);
    if (addedClientDirective) {
      highlights.push("Added leading `'use client'` directive for App Router client hooks/events.");
    }
    const exportsAdded = [
      ...afterText.matchAll(
        /\bexport\s+(?:default\s+)?(?:async\s+)?(?:function|const|class)\s+([A-Za-z_$][\w$]*)/g,
      ),
    ]
      .map((m) => m[1])
      .filter((name) => !new RegExp(`\\b${name}\\b`).test(beforeText));
    if (exportsAdded.length) {
      highlights.push(`Added export(s): ${exportsAdded.slice(0, 4).join(', ')}.`);
    }
    const hookMatches = [
      ...new Set(
        [
          ...afterText.matchAll(
            /\b(use(?:State|Effect|Memo|Callback|Ref|ReducedMotion|Transition|Router))\b/g,
          ),
        ].map((m) => m[1]),
      ),
    ];
    const newHooks = hookMatches.filter((h) => !new RegExp(`\\b${h}\\b`).test(beforeText));
    if (newHooks.length) {
      highlights.push(`Introduced hook(s): ${newHooks.slice(0, 4).join(', ')}.`);
    }
    if (!/\bfocus-visible:/i.test(beforeText) && /\bfocus-visible:/i.test(afterText)) {
      highlights.push('Added Tailwind focus-visible ring styling.');
    }
    if (
      !/\bmotion-(?:reduce|safe):/i.test(beforeText) &&
      /\bmotion-(?:reduce|safe):/i.test(afterText)
    ) {
      highlights.push('Added reduced-motion utility guards.');
    }
    if (!/\baria-[a-z-]+=/i.test(beforeText) && /\baria-[a-z-]+=/i.test(afterText)) {
      highlights.push('Added ARIA attributes for assistive technology semantics.');
    }
  }

  if (isCss) {
    if (!/@theme\s*\{/.test(beforeText) && /@theme\s*\{/.test(afterText)) {
      highlights.push('Configured Tailwind v4 `@theme` design tokens.');
    }
    const newVars = [...afterText.matchAll(/(--[a-z0-9-]+)\s*:/gi)]
      .map((m) => m[1])
      .filter((name) => !beforeText.includes(name));
    if (newVars.length) {
      const uniqueVars = [...new Set(newVars)];
      highlights.push(
        `Defined ${uniqueVars.length} CSS custom propert${uniqueVars.length === 1 ? 'y' : 'ies'} (${uniqueVars.slice(0, 3).join(', ')}).`,
      );
    }
    if (!/:focus-visible\b/.test(beforeText) && /:focus-visible\b/.test(afterText)) {
      highlights.push('Added `:focus-visible` keyboard focus styles.');
    }
    if (
      !/@media\s*\(\s*prefers-reduced-motion/i.test(beforeText) &&
      /@media\s*\(\s*prefers-reduced-motion/i.test(afterText)
    ) {
      highlights.push('Added `@media (prefers-reduced-motion: reduce)` safeguard.');
    }
    if (!/@media\b/.test(beforeText) && /@media\b/.test(afterText)) {
      highlights.push('Added responsive media query breakpoints.');
    }
  }

  if (isHtml) {
    if (!/<main\b/i.test(beforeText) && /<main\b/i.test(afterText)) {
      highlights.push('Added `<main>` landmark structure.');
    }
    if (!/\bviewport\b/i.test(beforeText) && /\bviewport\b/i.test(afterText)) {
      highlights.push('Added responsive viewport meta configuration.');
    }
  }

  if (!highlights.length) {
    const { added, removed } = lineDelta(beforeText, afterText);
    highlights.push(`Modified ${added} added / ${removed} removed line(s).`);
  }
  return highlights;
}

/**
 * Build a CodeRabbit-style per-file explanation and risk summary from request, proposal, and security/craft audit.
 */
export function buildChangeReviewSummary({ request = null, proposal = null, audit = null } = {}) {
  const changes = Array.isArray(proposal?.changes) ? proposal.changes : [];
  if (!changes.length) return null;

  const originalByPath = new Map(
    (request?.files ?? []).map((f) => [f.path, typeof f.content === 'string' ? f.content : '']),
  );
  const allFindings = [...(audit?.security?.findings ?? []), ...(audit?.craft?.findings ?? [])];

  let totalAdded = 0;
  let totalRemoved = 0;
  let createdFiles = 0;
  let modifiedFiles = 0;
  let deletedFiles = 0;

  const files = changes.map((change) => {
    const operation = change.operation ?? (originalByPath.has(change.path) ? 'replace' : 'create');
    if (operation === 'create') createdFiles++;
    else if (operation === 'delete') deletedFiles++;
    else modifiedFiles++;

    const beforeText = originalByPath.get(change.path) ?? '';
    const afterText =
      change.encoding === 'base64' || typeof change.content !== 'string' ? '' : change.content;
    const { added, removed } =
      change.encoding === 'base64' ? { added: 0, removed: 0 } : lineDelta(beforeText, afterText);
    totalAdded += added;
    totalRemoved += removed;

    const fileFindings = allFindings.filter((f) => f.path === change.path);
    const hasCriticalOrHigh = fileFindings.some(
      (f) => f.severity === 'critical' || f.severity === 'high',
    );
    const riskLevel = hasCriticalOrHigh ? 'high' : fileFindings.length > 0 ? 'medium' : 'low';

    return {
      path: change.path,
      role: inferFileRole(change.path),
      operation,
      added,
      removed,
      riskLevel,
      highlights: extractHighlights({
        filePath: change.path,
        operation,
        beforeText,
        afterText,
        encoding: change.encoding,
      }),
      findings: fileFindings.map((f) => ({
        code: f.code,
        severity: f.severity,
        category: f.category,
        line: f.line ?? null,
        message: f.message,
        action: f.action,
      })),
    };
  });

  const overallRisk =
    audit?.status === 'failed' || files.some((f) => f.riskLevel === 'high')
      ? 'high'
      : audit?.status === 'warning' || files.some((f) => f.riskLevel === 'medium')
        ? 'medium'
        : 'low';

  return {
    version: '1.0',
    summary: typeof proposal?.summary === 'string' ? proposal.summary.trim() : '',
    fileCount: files.length,
    createdFiles,
    modifiedFiles,
    deletedFiles,
    totalAdded,
    totalRemoved,
    riskLevel: overallRisk,
    audit: audit
      ? {
          status: audit.status,
          score: audit.score,
          securityFindings: audit.summary?.securityFindings ?? 0,
          craftFindings: audit.summary?.craftFindings ?? 0,
          repairHints: audit.repairHints ?? [],
        }
      : null,
    files,
  };
}
