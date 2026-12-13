/**
 * Shared sequential workflow runner, ready-to-run Recipes & Automations,
 * GitHub Actions YAML generator, and SQLite run-history persistence.
 * Used identically by Studio (`POST /api/workflow-graph/execute`) and CLI (`ui-workflow run`).
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { inspectProject, sha256 } from './index.mjs';
import { inspectReactProject } from './react-vite.mjs';
import { inspectProjectSetup, readConnectorSettings } from './studio-settings.mjs';
import { inspectSetupModules } from './setup-modules.mjs';
import { readProjectRules } from './project-rules.mjs';
import { runSecurityReviewPipeline } from './security-workflow.mjs';
import { groupFindingsByPriority } from './ui-quality-security.mjs';
import { analyzeSearch, buildProjectMap } from './workflow-profiles.mjs';
import { comparePngVisualDiff, verifyDesignSystemProposal } from './visual-diff.mjs';
import { captureLocalLayout } from './layout-capture.mjs';
import {
  captureMultiRouteUrl,
  detectLoopbackDevServer,
  inspectGitState,
  listVisualBaselines,
  resolveRoutes,
  runVisualDiff,
} from './visual-baseline.mjs';
import { detectProjectStackAndRoutes } from './project-init.mjs';
import { exportShareableAuditReport } from './report-export.mjs';
import { detectProjectRemoteAndDeploy } from './project-autodetect.mjs';
import { readBounded, readJson } from './run-files.mjs';
import { close as closeHttpServer, startStaticPreviewServer } from './studio-http.mjs';

export const WORKFLOW_RECIPES = Object.freeze([
  {
    id: 'pr-visual-proof',
    name: 'Check a Pull Request',
    shortDesc: 'Scan changed UI files, check layout and contrast, and post one clean PR summary.',
    trigger: 'On pull requests',
    outcome: 'One PR summary + pass/fail check',
    profile: 'audit',
    minScoreThreshold: 75,
    strictDesignSystem: false,
    render: true,
    useVisualDiff: true,
    connectors: ['github', 'playwright', 'gitleaks', 'osv'],
    cliCommand: 'ui-workflow run pr-visual-proof',
    steps: ['node-intake', 'node-scope', 'node-visual-qa', 'node-security-gate', 'node-delivery'],
  },
  {
    id: 'branch-visual-diff',
    name: 'Compare Branch Changes',
    shortDesc: 'See before-and-after screenshots against main without touching your Git files.',
    trigger: 'Before opening a PR',
    outcome: 'Interactive diff slider + layout summary',
    profile: 'audit',
    minScoreThreshold: 72,
    strictDesignSystem: false,
    render: true,
    useVisualDiff: true,
    connectors: ['github', 'playwright'],
    cliCommand: 'ui-workflow run branch-visual-diff',
    steps: ['node-intake', 'node-visual-qa', 'node-security-gate', 'node-delivery'],
  },
  {
    id: 'pre-push-guardrail',
    name: 'Quick Check Before Push',
    shortDesc: 'Fast scan for leaked keys, broken links, and accessibility bugs — no browser needed.',
    trigger: 'Before git push',
    outcome: 'Fast local pass/fail check',
    profile: 'audit',
    minScoreThreshold: 80,
    strictDesignSystem: true,
    render: false,
    useVisualDiff: false,
    connectors: ['gitleaks', 'osv', 'github'],
    cliCommand: 'ui-workflow run pre-push-guardrail',
    steps: ['node-intake', 'node-scope', 'node-visual-qa', 'node-security-gate', 'node-delivery'],
  },
  {
    id: 'multi-route-dev-audit',
    name: 'Check Running App',
    shortDesc: 'Finds your local dev server and checks desktop, mobile, and dark mode pages.',
    trigger: 'While your app runs locally',
    outcome: 'Screenshots & checks across pages',
    profile: 'audit',
    minScoreThreshold: 72,
    strictDesignSystem: false,
    render: true,
    autoDevServer: true,
    useVisualDiff: false,
    connectors: ['playwright', 'vercel', 'netlify', 'cloudflare'],
    cliCommand: 'ui-workflow run multi-route-dev-audit',
    steps: ['node-intake', 'node-scope', 'node-visual-qa', 'node-security-gate', 'node-delivery'],
  },
  {
    id: 'figma-to-code-check',
    name: 'Match Figma Design',
    shortDesc: 'Compare your code against a Figma link or local design tokens.',
    trigger: 'After building a screen',
    outcome: 'Token match + contrast report',
    profile: 'ui',
    minScoreThreshold: 75,
    strictDesignSystem: true,
    render: false,
    useVisualDiff: false,
    connectors: ['figma', 'storybook', 'reference-library'],
    cliCommand: 'ui-workflow run figma-to-code-check',
    defaultCustomNodes: [
      {
        id: 'mod-figma-check',
        kind: 'figma',
        stage: 'before-ai',
        title: 'Figma Design',
        subtitle: 'Frame & tokens',
        enabled: true,
        connectorId: 'figma',
        moduleId: 'figmasync',
        config: { figmaUrl: '', figmaMode: 'Colors & Layout' },
      },
    ],
    steps: [
      'node-intake',
      'node-context',
      'node-scope',
      'node-visual-qa',
      'node-security-gate',
      'node-delivery',
    ],
  },
  {
    id: 'ai-fix-loop',
    name: 'Prepare AI Fix List',
    shortDesc: 'Find UI bugs and copy a ready-to-paste fix prompt for Cursor, Claude, or Codex.',
    trigger: 'When fixing issues with AI',
    outcome: 'Ready-to-paste fix prompt',
    profile: 'audit',
    minScoreThreshold: 75,
    strictDesignSystem: false,
    render: false,
    useVisualDiff: false,
    connectors: ['ide-mcp', 'github', 'linear', 'slack'],
    cliCommand: 'ui-workflow run ai-fix-loop',
    steps: [
      'node-intake',
      'node-scope',
      'node-engine',
      'node-visual-qa',
      'node-security-gate',
      'node-delivery',
    ],
  },
]);

export function resolveProjectCustomRecipes(projectRules = null) {
  const rawList = Array.isArray(projectRules?.recipes) ? projectRules.recipes : [];
  return rawList.map((rec) => {
    const stepItems = (rec.steps ?? []).map((s) => (typeof s === 'string' ? { kind: s } : s));
    const kinds = new Set(stepItems.map((s) => s.kind));
    const mappedCoreSteps = ['node-intake', 'node-scope'];
    if (kinds.has('visual-diff')) mappedCoreSteps.push('node-visual-qa');
    if (kinds.has('audit') || kinds.has('security-gate')) mappedCoreSteps.push('node-security-gate');
    mappedCoreSteps.push('node-delivery');

    const extraCustomNodes = [];
    for (let i = 0; i < stepItems.length; i++) {
      const st = stepItems[i];
      if (['deploy-preview', 'export-report', 'notify-slack'].includes(st.kind)) {
        extraCustomNodes.push({
          id: `recipe-${rec.id}-${st.kind}-${i + 1}`,
          kind: st.kind,
          stage: 'delivery',
          title:
            st.title ||
            (st.kind === 'deploy-preview'
              ? 'Deploy Preview Check'
              : st.kind === 'export-report'
                ? 'Export QA Report'
                : 'Slack Notification'),
          subtitle: `Custom step (${st.kind})`,
          enabled: true,
          config: { ...st },
        });
      }
    }
    const visualStep = stepItems.find((s) => s.kind === 'visual-diff');
    const securityStep = stepItems.find((s) => s.kind === 'security-gate' || s.kind === 'audit');
    return {
      id: rec.id,
      name: rec.name,
      shortDesc: rec.description || rec.shortDesc || `Custom recipe from .ui-workflow.json`,
      trigger: 'Custom (.ui-workflow.json)',
      outcome: stepItems.map((s) => s.kind).join(' → '),
      profile: rec.profile || 'audit',
      minScoreThreshold: rec.minScoreThreshold ?? securityStep?.minScore ?? 75,
      strictDesignSystem:
        typeof rec.strictDesignSystem === 'boolean'
          ? rec.strictDesignSystem
          : Boolean(securityStep?.strict),
      render: Boolean(visualStep?.render ?? visualStep),
      useVisualDiff: kinds.has('visual-diff'),
      baseRef: visualStep?.baseRef ?? null,
      visualDiffThreshold: visualStep?.threshold ?? null,
      routes: rec.routes ?? null,
      connectors: [],
      cliCommand: `ui-workflow run ${rec.id}`,
      steps: mappedCoreSteps,
      defaultCustomNodes: extraCustomNodes,
      customStepKinds: stepItems,
      isCustom: true,
    };
  });
}

export function listAllWorkflowRecipes(projectRules = null) {
  const custom = resolveProjectCustomRecipes(projectRules);
  if (!custom.length) return [...WORKFLOW_RECIPES];
  const builtinIds = new Set(WORKFLOW_RECIPES.map((r) => r.id));
  const filteredCustom = custom.filter((r) => !builtinIds.has(r.id));
  return [...WORKFLOW_RECIPES, ...filteredCustom];
}

export function getWorkflowRecipe(recipeId, projectRules = null) {
  if (!recipeId) return null;
  const clean = String(recipeId).trim().toLowerCase();
  const builtin = WORKFLOW_RECIPES.find((r) => r.id === clean);
  if (builtin) return builtin;
  return resolveProjectCustomRecipes(projectRules).find((r) => r.id === clean) ?? null;
}

const SKIP_DESIGN_LOCK_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.turbo',
  'output',
  '.private',
  '.studio-state',
  '.tools',
  'coverage',
  '.ui-workflow',
]);

async function collectUiFilesForDesignLock(projectDir, maxFiles = 40) {
  const files = [];
  async function walk(dir, depth) {
    if (depth > 4 || files.length >= maxFiles) return;
    let entries = [];
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (files.length >= maxFiles) break;
      if (entry.name.startsWith('.')) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DESIGN_LOCK_DIRS.has(entry.name)) continue;
        if (depth === 0 && entry.name === 'work') continue;
        await walk(full, depth + 1);
      } else if (entry.isFile() && /\.(?:tsx|jsx|html|vue|svelte)$/i.test(entry.name)) {
        try {
          const content = (await readBounded(full, 128 * 1024)).toString('utf8');
          files.push({
            path: path.relative(projectDir, full).replace(/\\/g, '/'),
            content,
          });
        } catch {
          // Skip unreadable or oversized files
        }
      }
    }
  }
  await walk(projectDir, 0);
  return files;
}

function samePathLoose(a, b) {
  if (!a || !b) return false;
  const na = path.resolve(a);
  const nb = path.resolve(b);
  return process.platform === 'win32' ? na.toLowerCase() === nb.toLowerCase() : na === nb;
}

async function readRunScreenshotsFromLayout(stateDir, layout) {
  if (Array.isArray(layout?.screenshots) && layout.screenshots.length > 0) {
    return layout.screenshots;
  }
  if (typeof layout?.reportPath === 'string' && stateDir) {
    const resolved = path.resolve(layout.reportPath);
    const base = path.resolve(stateDir);
    const normResolved = process.platform === 'win32' ? resolved.toLowerCase() : resolved;
    const normBase = process.platform === 'win32' ? base.toLowerCase() : base;
    if (normResolved === normBase || normResolved.startsWith(normBase + path.sep)) {
      try {
        const saved = await readJson(resolved);
        if (Array.isArray(saved?.screenshots)) return saved.screenshots;
      } catch {
        // Ignore missing layout report
      }
    }
  }
  return [];
}

async function findLatestRunVisualDiff({ stateDir, targetProject, threshold = 0.1 }) {
  if (!stateDir) {
    return {
      status: 'no-screenshots',
      runId: null,
      threshold,
      maxMismatchPercentage: 0,
      totalBoundingBoxes: 0,
      viewports: [],
      summary: 'No local layout screenshots captured for this project yet.',
    };
  }
  const wsDir = path.join(stateDir, 'workspace-runs');
  let entries = [];
  try {
    entries = await fs.readdir(wsDir);
  } catch {
    return {
      status: 'no-screenshots',
      runId: null,
      threshold,
      maxMismatchPercentage: 0,
      totalBoundingBoxes: 0,
      viewports: [],
      summary: 'No local layout screenshots captured for this project yet.',
    };
  }
  const candidates = [];
  for (const name of entries) {
    if (!/^[a-f0-9]{24}\.json$/.test(name)) continue;
    try {
      const full = path.join(wsDir, name);
      const stat = await fs.stat(full);
      const record = await readJson(full);
      if (record && samePathLoose(record.project, targetProject) && record.layout) {
        candidates.push({ record, mtimeMs: stat.mtimeMs });
      }
    } catch {
      // Ignore malformed workspace record
    }
  }
  candidates.sort(
    (a, b) =>
      b.mtimeMs - a.mtimeMs ||
      (b.record.createdAt ?? 0) - (a.record.createdAt ?? 0) ||
      (b.record.parentRunId ? 1 : 0) - (a.record.parentRunId ? 1 : 0),
  );
  const latest = candidates[0]?.record ?? null;
  if (!latest) {
    return {
      status: 'no-screenshots',
      runId: null,
      threshold,
      maxMismatchPercentage: 0,
      totalBoundingBoxes: 0,
      viewports: [],
      summary: 'No local layout screenshots captured for this project yet.',
    };
  }
  const afterShots = await readRunScreenshotsFromLayout(stateDir, latest.layout);
  let beforeShots = [];
  if (latest.parentRunId && /^[a-f0-9]{24}$/.test(latest.parentRunId)) {
    const parentRecord = await readJson(path.join(wsDir, `${latest.parentRunId}.json`)).catch(
      () => null,
    );
    if (parentRecord?.layout) {
      beforeShots = await readRunScreenshotsFromLayout(stateDir, parentRecord.layout);
    }
  }
  const beforeByName = new Map(beforeShots.map((s) => [s.name, s]));
  const viewports = [];
  let maxMismatchPercentage = 0;
  let totalBoundingBoxes = 0;
  for (const afterShot of afterShots) {
    if (!afterShot?.name || !afterShot?.path) continue;
    const beforeShot = beforeByName.get(afterShot.name) ?? afterShot;
    const hasDistinctBefore = beforeByName.has(afterShot.name);
    try {
      const [beforeBytes, afterBytes] = await Promise.all([
        readBounded(beforeShot.path, 16 * 1024 * 1024),
        readBounded(afterShot.path, 16 * 1024 * 1024),
      ]);
      const diff = await comparePngVisualDiff({
        beforePngBytes: beforeBytes,
        afterPngBytes: afterBytes,
        threshold,
      });
      if (diff.mismatchPercentage > maxMismatchPercentage) {
        maxMismatchPercentage = diff.mismatchPercentage;
      }
      totalBoundingBoxes += diff.boundingBoxes.length;
      viewports.push({
        name: afterShot.name,
        hasDistinctBefore,
        beforeUrl: `/api/runs/${latest.runId}/screenshot/before/${encodeURIComponent(afterShot.name)}`,
        afterUrl: `/api/runs/${latest.runId}/screenshot/after/${encodeURIComponent(afterShot.name)}`,
        ...diff,
      });
    } catch {
      // Skip unreadable screenshot
    }
  }
  return {
    status:
      viewports.length > 0
        ? maxMismatchPercentage === 0
          ? 'identical'
          : 'diff-detected'
        : 'no-screenshots',
    runId: latest.runId,
    parentRunId: latest.parentRunId ?? null,
    threshold,
    maxMismatchPercentage,
    totalBoundingBoxes,
    viewports,
    summary:
      viewports.length === 0
        ? 'No readable PNG screenshots found for visual comparison.'
        : maxMismatchPercentage === 0
          ? `${viewports.length} viewport(s) compared (0% visual shift).`
          : `${viewports.length} viewport(s) compared · max ${maxMismatchPercentage}% pixel shift across ${totalBoundingBoxes} region(s).`,
  };
}

function parseFigmaUrlParts(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl ?? '').trim());
    if (parsed.protocol !== 'https:' || !/(?:^|\.)figma\.com$/i.test(parsed.hostname)) return null;
    const match = parsed.pathname.match(/^\/(?:design|file|proto|board)\/([A-Za-z0-9_-]{6,})/);
    if (!match) return null;
    return {
      fileKey: match[1],
      nodeId: parsed.searchParams.get('node-id') || null,
      kind: parsed.pathname.split('/')[1] || 'design',
    };
  } catch {
    return null;
  }
}

async function inspectLocalFigmaTokens(projectDir) {
  const candidates = [
    'design-tokens.json',
    'figma-tokens.json',
    'tokens.json',
    'src/design-tokens.json',
    'src/tokens.json',
    'styles/tokens.json',
  ];
  for (const rel of candidates) {
    try {
      const full = path.join(projectDir, rel);
      const data = await readJson(full);
      if (data && typeof data === 'object' && !Array.isArray(data)) {
        const countLeaves = (obj, depth = 0) => {
          if (!obj || typeof obj !== 'object' || depth > 5) return 0;
          if ('$value' in obj || 'value' in obj) return 1;
          return Object.values(obj).reduce((sum, v) => sum + countLeaves(v, depth + 1), 0);
        };
        return { path: rel, tokenCount: Math.max(Object.keys(data).length, countLeaves(data)) };
      }
    } catch {
      // Optional local token file not present
    }
  }
  return null;
}

async function inspectProjectDesignTokens(projectDir) {
  const tokenSources = [];
  let tailwindTokenCount = 0;
  let cssVariableCount = 0;
  let hasAtTheme = false;

  const localJson = await inspectLocalFigmaTokens(projectDir);
  if (localJson) {
    tokenSources.push({
      kind: 'json-tokens',
      path: localJson.path,
      label: `${localJson.path} (${localJson.tokenCount} tokens)`,
      count: localJson.tokenCount,
    });
  }

  // Check tailwind.config.*
  for (const twFile of [
    'tailwind.config.ts',
    'tailwind.config.js',
    'tailwind.config.mjs',
    'tailwind.config.cjs',
  ]) {
    try {
      const text = (await readBounded(path.join(projectDir, twFile), 64 * 1024)).toString('utf8');
      const colorMatches =
        text.match(/#[0-9a-fA-F]{3,8}\b|(?:rgb|hsl|oklch|oklab)\([^)]+\)/g) ?? [];
      const keyMatches =
        text.match(/\b(?:colors|fontFamily|spacing|borderRadius|screens)\s*:/g) ?? [];
      const count = Math.max(colorMatches.length, keyMatches.length);
      tailwindTokenCount += count;
      tokenSources.push({
        kind: 'tailwind',
        path: twFile,
        label: `${twFile} (${count} theme entries)`,
        count,
      });
      break;
    } catch {
      // No tailwind config of this name
    }
  }

  // Scan CSS files for @theme and CSS custom properties (--*)
  const cssVars = new Set();
  const cssFilesWithTokens = [];
  async function walkCss(dir, depth) {
    if (depth > 3 || cssFilesWithTokens.length >= 12) return;
    let entries = [];
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (cssFilesWithTokens.length >= 12) break;
      if (entry.name.startsWith('.')) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DESIGN_LOCK_DIRS.has(entry.name)) continue;
        if (depth === 0 && entry.name === 'work') continue;
        await walkCss(full, depth + 1);
      } else if (entry.isFile() && /\.css$/i.test(entry.name)) {
        try {
          const text = (await readBounded(full, 128 * 1024)).toString('utf8');
          const matches = text.match(/--[a-zA-Z0-9_-]+\s*:/g) ?? [];
          const usesAtTheme = /@theme\b/.test(text);
          if (usesAtTheme) hasAtTheme = true;
          if (matches.length > 0 || usesAtTheme) {
            for (const m of matches) cssVars.add(m.replace(/:$/, '').trim());
            cssFilesWithTokens.push({
              path: path.relative(projectDir, full).replace(/\\/g, '/'),
              count: matches.length,
              usesAtTheme,
            });
          }
        } catch {
          // Skip unreadable CSS file
        }
      }
    }
  }
  await walkCss(projectDir, 0);
  cssVariableCount = cssVars.size;
  for (const cssFile of cssFilesWithTokens.slice(0, 4)) {
    tokenSources.push({
      kind: cssFile.usesAtTheme ? 'tailwind-theme' : 'css-vars',
      path: cssFile.path,
      label: `${cssFile.path} (${cssFile.usesAtTheme ? '@theme · ' : ''}${cssFile.count} CSS vars)`,
      count: cssFile.count,
    });
  }

  return {
    localJson,
    tokenSources,
    tailwindTokenCount,
    cssVariableCount,
    hasAtTheme,
  };
}

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function buildDeduplicatedAiFixList({
  projectLabel,
  score,
  findings = [],
  designSystemLock = null,
}) {
  const seen = new Set();
  const unique = [];
  for (const f of findings) {
    const filePath = f.path || 'project';
    const line = f.line ?? null;
    const key = `${f.code || ''}|${filePath}|${line ?? ''}|${f.message || ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push({
      severity: f.severity || 'medium',
      code: f.code || 'UI_ISSUE',
      file: filePath,
      line,
      message: f.message || '',
      hint: f.action || f.hint || f.message || '',
      category: f.category || 'quality',
    });
  }
  for (const v of designSystemLock?.violations ?? []) {
    const filePath = v.path || 'project';
    const line = v.line ?? null;
    const key = `${v.code || 'DESIGN_SYSTEM'}|${filePath}|${line ?? ''}|${v.message || ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push({
      severity: v.severity || 'medium',
      code: v.code || 'DESIGN_SYSTEM_TOKEN',
      file: filePath,
      line,
      message: v.message || 'Design system token mismatch',
      hint: v.hint || v.message || 'Align component styling with project design tokens.',
      category: 'design-system',
    });
  }

  unique.sort(
    (a, b) =>
      (SEV_RANK[a.severity] ?? 3) - (SEV_RANK[b.severity] ?? 3) ||
      a.file.localeCompare(b.file) ||
      (a.line ?? 0) - (b.line ?? 0),
  );

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  const byFile = new Map();
  for (const item of unique) {
    if (item.severity in severityCounts) severityCounts[item.severity] += 1;
    if (!byFile.has(item.file)) byFile.set(item.file, []);
    byFile.get(item.file).push(item);
  }
  const groupedByFile = Array.from(byFile.entries()).map(([file, items]) => ({ file, items }));

  const lines = [
    `Fix the following deduplicated UI, accessibility, and security issues in ${projectLabel} (current score: ${score}/100):`,
    '',
  ];
  if (groupedByFile.length === 0) {
    lines.push('No issues found. All checked rules passed.');
  } else {
    for (const group of groupedByFile.slice(0, 15)) {
      lines.push(`### ${group.file}`);
      for (const item of group.items.slice(0, 10)) {
        const loc = item.line ? `${group.file}:${item.line}` : group.file;
        lines.push(
          `- [${item.severity.toUpperCase()}] \`${item.code}\` at \`${loc}\` — ${item.message}${item.hint && item.hint !== item.message ? ` (Fix: ${item.hint})` : ''}`,
        );
      }
      lines.push('');
    }
    lines.push(
      'Requirements: keep existing layouts, keyboard navigation, and text contrast (>= 4.5:1) intact. Re-run `ui-workflow audit` after editing to verify.',
    );
  }

  return {
    kind: 'ai-fix-loop',
    totalUniqueIssues: unique.length,
    severityCounts,
    groupedByFile: groupedByFile.slice(0, 15),
    aiFixPrompt: lines.join('\n').trim(),
  };
}

function buildPrePushGuardrailReport({
  securityReport,
  designSystemLock,
  minScore,
  durationMs,
}) {
  const findings = securityReport?.findings ?? [];
  const counts = {
    secrets: 0,
    xss: 0,
    unsafeLinks: 0,
    a11y: 0,
    tailwind: 0,
    total: findings.length,
  };
  for (const f of findings) {
    const code = String(f.code ?? '').toLowerCase();
    const cat = String(f.category ?? '').toLowerCase();
    if (/secret|key|token|credential|password/.test(code) || cat === 'secrets') counts.secrets += 1;
    else if (
      /unsafe_url|javascript_url|javascript_uri|unsafe_link|target_blank|noopener|href/.test(code)
    )
      counts.unsafeLinks += 1;
    else if (/xss|innerhtml|dangerously|eval|inline_script|inject/.test(code)) counts.xss += 1;
    else if (cat === 'accessibility' || /a11y|wcag|alt|focus|contrast|aria|label|button/.test(code))
      counts.a11y += 1;
    else if (/tailwind|arbitrary|inline_style|token/.test(code)) counts.tailwind += 1;
  }
  const dsViolations = designSystemLock?.violations ?? [];
  counts.tailwind += dsViolations.length;
  counts.total += dsViolations.length;

  const blockers = findings
    .filter((f) => f.severity === 'critical' || f.severity === 'high')
    .slice(0, 20)
    .map((f) => ({
      severity: f.severity,
      code: f.code,
      location: f.path ? `${f.path}${f.line ? `:${f.line}` : ''}` : 'project',
      path: f.path ?? null,
      line: f.line ?? null,
      message: f.message,
      action: f.action ?? '',
    }));

  return {
    kind: 'pre-push-guardrail',
    verdict: blockers.length === 0 ? 'pass' : 'fail',
    durationMs,
    score: securityReport?.score ?? 0,
    minScoreThreshold: minScore,
    counts,
    blockers,
  };
}

export function buildWorkflowVerdict({
  cancelled = false,
  skipSecurityBecauseNoDevServer = false,
  securityReport = null,
  designSystemLock = null,
  strictDesignSystem = false,
  livePlaywrightReport = null,
  branchDiff = null,
  gateFailed = false,
} = {}) {
  const findings = Array.isArray(securityReport?.findings) ? securityReport.findings : [];
  const grouped = groupFindingsByPriority(findings);
  const dsViolations = Array.isArray(designSystemLock?.violations) ? designSystemLock.violations : [];
  const strictDsBlockerCount = strictDesignSystem && designSystemLock && !designSystemLock.compliant
    ? dsViolations.length
    : 0;

  const counts = {
    mustFix: grouped.counts.mustFix + strictDsBlockerCount,
    shouldReview: grouped.counts.shouldReview + (strictDsBlockerCount > 0 ? 0 : dsViolations.length),
    polish: grouped.counts.polish,
  };

  const renderRan = Boolean(
    livePlaywrightReport ||
      (branchDiff?.visualDiff?.viewports?.length ?? 0) > 0 ||
      securityReport?.signals?.layout?.status === 'passed' ||
      securityReport?.signals?.layout?.status === 'failed',
  );

  // 1. Safety & secrets
  const secFindings = findings.filter((f) => f.category === 'security');
  const secBlockers = secFindings.filter((f) => f.severity === 'critical' || f.severity === 'high').length;
  const safetyCheck = skipSecurityBecauseNoDevServer
    ? {
        id: 'safety',
        label: 'Safety & secrets',
        status: 'skipped',
        detail: 'Skipped until your local app is running',
      }
    : secBlockers > 0
      ? {
          id: 'safety',
          label: 'Safety & secrets',
          status: 'failed',
          detail: `${secBlockers} urgent safety issue${secBlockers === 1 ? '' : 's'} found`,
        }
      : secFindings.length > 0
        ? {
            id: 'safety',
            label: 'Safety & secrets',
            status: 'warning',
            detail: `No urgent risks · ${secFindings.length} safety note${secFindings.length === 1 ? '' : 's'} to review`,
          }
        : {
            id: 'safety',
            label: 'Safety & secrets',
            status: 'passed',
            detail: 'No leaked keys, unsafe scripts, or dangerous links',
          };

  // 2. Layout & mobile fit
  const liveStates = Array.isArray(livePlaywrightReport?.states) ? livePlaywrightReport.states : [];
  const renderedOverflowCount = liveStates.filter((s) => s.overflow).length;
  const layoutFindings = findings.filter((f) => f.category === 'layout');
  const layoutBlockers =
    renderedOverflowCount +
    layoutFindings.filter((f) => f.severity === 'critical' || f.severity === 'high').length;
  const layoutCheck = skipSecurityBecauseNoDevServer
    ? {
        id: 'layout',
        label: 'Layout & mobile fit',
        status: 'skipped',
        detail: 'Start your local app to capture desktop and mobile screens',
      }
    : layoutBlockers > 0
      ? {
          id: 'layout',
          label: 'Layout & mobile fit',
          status: 'failed',
          detail: `${layoutBlockers} layout or mobile overflow issue${layoutBlockers === 1 ? '' : 's'} found`,
        }
      : layoutFindings.length > 0
        ? {
            id: 'layout',
            label: 'Layout & mobile fit',
            status: 'warning',
            detail: `${layoutFindings.length} fixed-width or layout note${layoutFindings.length === 1 ? '' : 's'} to double-check`,
          }
        : renderRan
          ? {
              id: 'layout',
              label: 'Layout & mobile fit',
              status: 'passed',
              detail: 'Desktop and mobile pages fit cleanly with no cut-off overflow',
            }
          : {
              id: 'layout',
              label: 'Layout & mobile fit',
              status: 'skipped',
              detail: 'Code scan clean — start your local app for live screenshots',
            };

  // 3. Text readability
  const contrastFailures =
    (livePlaywrightReport?.renderedContrast?.failureCount ?? 0) +
    (livePlaywrightReport?.renderedContrast?.darkFailureCount ?? 0) +
    findings.filter((f) => f.code === 'WCAG_CONTRAST_FAILURE').length;
  const readabilityCheck = skipSecurityBecauseNoDevServer
    ? {
        id: 'readability',
        label: 'Text readability',
        status: 'skipped',
        detail: 'Start your local app to check live text contrast',
      }
    : contrastFailures > 0
      ? {
          id: 'readability',
          label: 'Text readability',
          status: 'failed',
          detail: `${contrastFailures} low-contrast text item${contrastFailures === 1 ? '' : 's'} hard to read`,
        }
      : renderRan
        ? {
            id: 'readability',
            label: 'Text readability',
            status: 'passed',
            detail: 'Text contrast is easy to read in light and dark modes',
          }
        : {
            id: 'readability',
            label: 'Text readability',
            status: 'skipped',
            detail: 'Not measured yet — run Check Running App for live contrast',
          };

  // 4. Accessibility
  const a11yFindings = findings.filter(
    (f) => f.category === 'accessibility' && f.code !== 'WCAG_CONTRAST_FAILURE',
  );
  const a11yBlockers = a11yFindings.filter(
    (f) => f.severity === 'critical' || f.severity === 'high',
  ).length;
  const a11yCheck = skipSecurityBecauseNoDevServer
    ? {
        id: 'accessibility',
        label: 'Accessibility',
        status: 'skipped',
        detail: 'Skipped until your local app is running',
      }
    : a11yBlockers > 0
      ? {
          id: 'accessibility',
          label: 'Accessibility',
          status: 'failed',
          detail: `${a11yBlockers} urgent accessibility issue${a11yBlockers === 1 ? '' : 's'} found`,
        }
      : a11yFindings.length > 0
        ? {
            id: 'accessibility',
            label: 'Accessibility',
            status: 'warning',
            detail: `${a11yFindings.length} label, alt text, or focus item${a11yFindings.length === 1 ? '' : 's'} to review`,
          }
        : {
            id: 'accessibility',
            label: 'Accessibility',
            status: 'passed',
            detail: 'Buttons, links, alt text, and keyboard focus look good',
          };

  // 5. Loading & errors (broken images, failed assets, console/page crashes, loading speed & stability)
  const runtimeFindings = findings.filter((f) => f.category === 'runtime');
  const runtimeBlockers = runtimeFindings.filter(
    (f) => f.severity === 'critical' || f.severity === 'high',
  ).length;
  const rh = livePlaywrightReport?.runtimeHealth ?? securityReport?.runtimeHealth ?? null;
  const brokenImagesCount =
    Number(rh?.counts?.brokenImages ?? 0) ||
    runtimeFindings.filter((f) => f.code === 'BROKEN_IMAGE').length;
  const failedReqCount =
    Number(rh?.counts?.failedRequests ?? 0) ||
    runtimeFindings.filter(
      (f) => f.code === 'FAILED_MAIN_ASSET' || f.code === 'FAILED_NETWORK_REQUEST',
    ).length;
  const consoleErrCount =
    Number(rh?.counts?.consoleErrors ?? 0) ||
    runtimeFindings.filter((f) => f.code === 'CONSOLE_ERROR').length;
  const pageCrashCount =
    Number(rh?.counts?.pageErrors ?? 0) ||
    runtimeFindings.filter((f) => f.code === 'RENDERED_PAGE_ERROR').length;
  const slowMainContent =
    Boolean(rh?.vitals?.slowLcp) || runtimeFindings.some((f) => f.code === 'SLOW_LCP');
  const pageJumpsWhileLoading =
    Boolean(rh?.vitals?.highCls) || runtimeFindings.some((f) => f.code === 'HIGH_CLS');

  const runtimeWarningParts = [];
  if (brokenImagesCount > 0) {
    runtimeWarningParts.push(`${brokenImagesCount} broken image${brokenImagesCount === 1 ? '' : 's'}`);
  }
  if (failedReqCount > 0) {
    runtimeWarningParts.push(`${failedReqCount} failed request${failedReqCount === 1 ? '' : 's'}`);
  }
  if (consoleErrCount > 0) {
    runtimeWarningParts.push(`${consoleErrCount} browser error${consoleErrCount === 1 ? '' : 's'}`);
  }
  if (pageJumpsWhileLoading) {
    runtimeWarningParts.push('Page jumps while loading');
  }
  if (slowMainContent) {
    runtimeWarningParts.push('Slow main image');
  }

  const runtimeCheck =
    skipSecurityBecauseNoDevServer || !renderRan
      ? {
          id: 'runtime',
          label: 'Loading & errors',
          status: 'skipped',
          detail: 'Start your local app to check broken images, page crashes, and loading speed',
        }
      : runtimeBlockers > 0 || pageCrashCount > 0 || (rh?.counts?.criticalFailedRequests ?? 0) > 0
        ? {
            id: 'runtime',
            label: 'Loading & errors',
            status: 'failed',
            detail: `${Math.max(runtimeBlockers, pageCrashCount + (rh?.counts?.criticalFailedRequests ?? 0))} page crash or broken main file issue${Math.max(runtimeBlockers, pageCrashCount + (rh?.counts?.criticalFailedRequests ?? 0)) === 1 ? '' : 's'} found`,
          }
        : runtimeWarningParts.length > 0 || runtimeFindings.length > 0
          ? {
              id: 'runtime',
              label: 'Loading & errors',
              status: 'warning',
              detail:
                runtimeWarningParts.length > 0
                  ? runtimeWarningParts.slice(0, 3).join(' · ')
                  : `${runtimeFindings.length} loading or browser note${runtimeFindings.length === 1 ? '' : 's'} to review`,
            }
          : {
              id: 'runtime',
              label: 'Loading & errors',
              status: 'passed',
              detail: 'Page loaded cleanly with no broken images, crashes, or layout jumps',
            };

  // 6. Tests
  const ti = securityReport?.testIntegrity;
  const testsCheck = skipSecurityBecauseNoDevServer || !ti
    ? {
        id: 'tests',
        label: 'Tests',
        status: 'skipped',
        detail: 'Not checked in this run',
      }
    : ti.tautologyCount > 0
      ? {
          id: 'tests',
          label: 'Tests',
          status: 'failed',
          detail: `${ti.tautologyCount} empty or always-passing test check${ti.tautologyCount === 1 ? '' : 's'} found`,
        }
      : ti.testFilesCount === 0 && ti.declaredChecksCount === 0
        ? {
            id: 'tests',
            label: 'Tests',
            status: 'skipped',
            detail: 'No test folder found yet (optional)',
          }
        : ti.vacuousFiles > 0 || ti.sourceMirrorFiles > 0
          ? {
              id: 'tests',
              label: 'Tests',
              status: 'warning',
              detail: `${ti.testFilesCount} test file${ti.testFilesCount === 1 ? '' : 's'} found, with ${ti.vacuousFiles + ti.sourceMirrorFiles} quality note${ti.vacuousFiles + ti.sourceMirrorFiles === 1 ? '' : 's'}`,
            }
          : {
              id: 'tests',
              label: 'Tests',
              status: 'passed',
              detail: `${ti.testFilesCount} test file${ti.testFilesCount === 1 ? '' : 's'} with ${ti.totalAssertions} real check${ti.totalAssertions === 1 ? '' : 's'}`,
            };

  const checks = [safetyCheck, layoutCheck, readabilityCheck, a11yCheck, runtimeCheck, testsCheck];

  if (cancelled) {
    return {
      status: 'warning',
      label: 'Cancelled',
      summary: 'Check was stopped before finishing.',
      counts,
      checks,
    };
  }
  if (skipSecurityBecauseNoDevServer) {
    return {
      status: 'warning',
      label: 'Needs review',
      summary: 'Start your local app (for example npm run dev) and run again to check live pages.',
      counts,
      checks,
    };
  }
  const hasRealBlocker =
    counts.mustFix > 0 ||
    Boolean(securityReport?.summary?.escalationRequired) ||
    renderedOverflowCount > 0 ||
    gateFailed;

  if (hasRealBlocker) {
    const n = Math.max(1, counts.mustFix || renderedOverflowCount);
    return {
      status: 'failed',
      label: 'Fix before shipping',
      summary: `Found ${n} must-fix issue${n === 1 ? '' : 's'}${counts.shouldReview > 0 ? ` and ${counts.shouldReview} item${counts.shouldReview === 1 ? '' : 's'} to review` : ''}.`,
      counts,
      checks,
    };
  }
  if (counts.shouldReview > 0) {
    return {
      status: 'warning',
      label: 'Needs review',
      summary: `No urgent blockers found, with ${counts.shouldReview} item${counts.shouldReview === 1 ? '' : 's'} worth reviewing.`,
      counts,
      checks,
    };
  }
  return {
    status: 'passed',
    label: 'Looks good',
    summary:
      counts.polish > 0
        ? `No blockers found — just ${counts.polish} optional polish suggestion${counts.polish === 1 ? '' : 's'}.`
        : 'All checked safety, layout, and accessibility rules passed.',
    counts,
    checks,
  };
}

// ---------- Run History Persistence (SQLite in Studio; lightweight JSON fallback in CLI / when node:sqlite unavailable) ----------

let cachedDatabaseSync;
async function loadSqliteDatabaseSync() {
  if (cachedDatabaseSync !== undefined) return cachedDatabaseSync;
  try {
    const mod = await import('node:sqlite');
    cachedDatabaseSync = typeof mod?.DatabaseSync === 'function' ? mod.DatabaseSync : null;
  } catch {
    cachedDatabaseSync = null;
  }
  return cachedDatabaseSync;
}

async function openWorkflowRunsDb(stateDir) {
  const DatabaseSync = await loadSqliteDatabaseSync();
  if (!DatabaseSync) return null;
  await fs.mkdir(stateDir, { recursive: true });
  const dbPath = path.join(stateDir, 'workflow-runs.sqlite');
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS workflow_runs (
      id TEXT PRIMARY KEY,
      project TEXT NOT NULL,
      recipe_id TEXT NOT NULL,
      recipe_name TEXT NOT NULL,
      profile TEXT NOT NULL,
      score INTEGER NOT NULL,
      previous_score INTEGER,
      score_delta INTEGER,
      findings_count INTEGER NOT NULL,
      findings_delta INTEGER,
      gate_passed INTEGER NOT NULL,
      status TEXT NOT NULL,
      duration_ms INTEGER NOT NULL,
      executed_at TEXT NOT NULL,
      summary TEXT NOT NULL,
      steps_json TEXT NOT NULL,
      details_json TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_workflow_runs_project_time
      ON workflow_runs (project, executed_at DESC);
  `);
  try {
    db.exec(`ALTER TABLE workflow_runs ADD COLUMN details_json TEXT`);
  } catch {
    // Column already exists on upgraded databases.
  }
  return db;
}

function normalizeProjectKey(projectDir) {
  const resolved = path.resolve(projectDir);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function computeRunTrend(runs) {
  if (!Array.isArray(runs) || runs.length === 0) return null;
  const latest = runs[0];
  const oldest = runs[runs.length - 1];
  const passedCount = runs.filter((r) => r.gatePassed).length;
  return {
    runCount: runs.length,
    latestScore: latest.score,
    scoreDelta: latest.scoreDelta,
    overallDelta: latest.score - oldest.score,
    passRate: Math.round((passedCount / runs.length) * 100),
    avgDurationMs: Math.round(runs.reduce((s, r) => s + r.durationMs, 0) / runs.length),
    scores: runs
      .slice(0, 10)
      .reverse()
      .map((r) => r.score),
  };
}

async function readJsonRunHistory(stateDir) {
  const jsonPath = path.join(stateDir, 'workflow-runs.json');
  try {
    const parsed = await readJson(jsonPath);
    return Array.isArray(parsed?.runs) ? parsed.runs : [];
  } catch {
    return [];
  }
}

async function recordWorkflowRunJson({ stateDir, run }) {
  await fs.mkdir(stateDir, { recursive: true });
  const jsonPath = path.join(stateDir, 'workflow-runs.json');
  const projectKey = normalizeProjectKey(run.project);
  const existing = await readJsonRunHistory(stateDir);
  const prev = existing.find((r) => r.project === projectKey) ?? null;
  const previousScore = prev ? Number(prev.score) : null;
  const scoreDelta = previousScore !== null ? (Number(run.score) || 0) - previousScore : 0;
  const findingsDelta = prev ? (Number(run.findingsCount) || 0) - Number(prev.findingsCount) : 0;
  const id = run.runId || randomUUID();
  const entry = {
    id,
    project: projectKey,
    recipeId: run.recipeId || 'custom',
    recipeName: run.recipeName || 'Workflow Audit',
    profile: run.profile || 'audit',
    score: Number(run.score) || 0,
    previousScore,
    scoreDelta,
    findingsCount: Number(run.findingsCount) || 0,
    findingsDelta,
    gatePassed: Boolean(run.gatePassed),
    status: run.status || (run.gatePassed ? 'passed' : 'failed'),
    durationMs: Math.max(1, Number(run.durationMs) || 1),
    executedAt: run.executedAt || new Date().toISOString(),
    summary: String(run.summary ?? '').slice(0, 300),
    steps: (run.steps ?? []).map((s) => ({
      id: s.id,
      title: s.title,
      status: s.status,
      durationMs: s.durationMs,
    })),
    ...(run.verdict ? { verdict: run.verdict } : {}),
    ...(run.counts ? { counts: run.counts } : {}),
    ...(Array.isArray(run.topFindings) ? { topFindings: run.topFindings } : {}),
    ...(run.aiFixPrompt ? { aiFixPrompt: run.aiFixPrompt } : {}),
  };
  const perProject = [entry, ...existing.filter((r) => r.project === projectKey)].slice(0, 100);
  const others = existing.filter((r) => r.project !== projectKey).slice(0, 300);
  const merged = [...perProject, ...others].sort((a, b) =>
    String(b.executedAt ?? '').localeCompare(String(a.executedAt ?? '')),
  );
  const tempPath = `${jsonPath}.${randomUUID()}.tmp`;
  await fs.writeFile(
    tempPath,
    `${JSON.stringify({ version: 1, runs: merged }, null, 2)}\n`,
    'utf8',
  );
  await fs.rename(tempPath, jsonPath);
  return {
    id,
    previousScore,
    scoreDelta,
    findingsDelta,
    storage: 'json',
  };
}

export async function recordWorkflowRun({ stateDir, run, storageMode = 'auto' }) {
  if (!stateDir || !run) return null;
  if (storageMode === 'json') {
    return recordWorkflowRunJson({ stateDir, run });
  }
  let db;
  try {
    db = await openWorkflowRunsDb(stateDir);
    if (!db) {
      return recordWorkflowRunJson({ stateDir, run });
    }
    const projectKey = normalizeProjectKey(run.project);
    const prev = db
      .prepare(
        `SELECT score, findings_count FROM workflow_runs WHERE project = ? ORDER BY executed_at DESC LIMIT 1`,
      )
      .get(projectKey);
    const previousScore = prev ? Number(prev.score) : null;
    const scoreDelta = previousScore !== null ? run.score - previousScore : 0;
    const findingsDelta = prev ? run.findingsCount - Number(prev.findings_count) : 0;
    const id = run.runId || randomUUID();
    const detailsPayload = JSON.stringify({
      ...(run.verdict ? { verdict: run.verdict } : {}),
      ...(run.counts ? { counts: run.counts } : {}),
      ...(Array.isArray(run.topFindings) ? { topFindings: run.topFindings } : {}),
      ...(run.aiFixPrompt ? { aiFixPrompt: String(run.aiFixPrompt).slice(0, 4000) } : {}),
    });
    db.prepare(
      `INSERT INTO workflow_runs (
        id, project, recipe_id, recipe_name, profile, score, previous_score, score_delta,
        findings_count, findings_delta, gate_passed, status, duration_ms, executed_at, summary, steps_json, details_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      id,
      projectKey,
      run.recipeId || 'custom',
      run.recipeName || 'Workflow Audit',
      run.profile || 'audit',
      Number(run.score) || 0,
      previousScore,
      scoreDelta,
      Number(run.findingsCount) || 0,
      findingsDelta,
      run.gatePassed ? 1 : 0,
      run.status || (run.gatePassed ? 'passed' : 'failed'),
      Math.max(1, Number(run.durationMs) || 1),
      run.executedAt || new Date().toISOString(),
      String(run.summary ?? '').slice(0, 300),
      JSON.stringify(
        (run.steps ?? []).map((s) => ({
          id: s.id,
          title: s.title,
          status: s.status,
          durationMs: s.durationMs,
        })),
      ),
      detailsPayload,
    );
    // Keep table bounded to last 100 runs per project
    db.prepare(
      `DELETE FROM workflow_runs WHERE project = ? AND id NOT IN (
        SELECT id FROM workflow_runs WHERE project = ? ORDER BY executed_at DESC LIMIT 100
      )`,
    ).run(projectKey, projectKey);
    return {
      id,
      previousScore,
      scoreDelta,
      findingsDelta,
      storage: 'sqlite',
    };
  } catch {
    return recordWorkflowRunJson({ stateDir, run });
  } finally {
    try {
      db?.close();
    } catch {}
  }
}

export async function listWorkflowRuns({
  stateDir,
  project = null,
  limit = 15,
  storageMode = 'auto',
} = {}) {
  if (!stateDir) return { runs: [], trend: null };
  const safeLimit = Math.max(1, Math.min(50, Number(limit) || 15));
  const listFromJson = async () => {
    const all = await readJsonRunHistory(stateDir);
    const filtered = project ? all.filter((r) => r.project === normalizeProjectKey(project)) : all;
    const runs = filtered.slice(0, safeLimit);
    return { runs, trend: computeRunTrend(runs) };
  };
  if (storageMode === 'json') {
    return listFromJson();
  }
  const dbPath = path.join(stateDir, 'workflow-runs.sqlite');
  let hasSqlite = false;
  try {
    await fs.access(dbPath);
    hasSqlite = true;
  } catch {
    hasSqlite = false;
  }
  if (!hasSqlite) {
    return listFromJson();
  }
  let db;
  try {
    db = await openWorkflowRunsDb(stateDir);
    if (!db) return listFromJson();
    const rows = project
      ? db
          .prepare(
            `SELECT * FROM workflow_runs WHERE project = ? ORDER BY executed_at DESC LIMIT ?`,
          )
          .all(normalizeProjectKey(project), safeLimit)
      : db.prepare(`SELECT * FROM workflow_runs ORDER BY executed_at DESC LIMIT ?`).all(safeLimit);

    const runs = rows.map((row) => {
      let extra = {};
      if (typeof row.details_json === 'string' && row.details_json) {
        try {
          extra = JSON.parse(row.details_json) || {};
        } catch {
          extra = {};
        }
      }
      return {
        id: row.id,
        project: row.project,
        recipeId: row.recipe_id,
        recipeName: row.recipe_name,
        profile: row.profile,
        score: Number(row.score),
        previousScore: row.previous_score !== null ? Number(row.previous_score) : null,
        scoreDelta: row.score_delta !== null ? Number(row.score_delta) : 0,
        findingsCount: Number(row.findings_count),
        findingsDelta: row.findings_delta !== null ? Number(row.findings_delta) : 0,
        gatePassed: Boolean(row.gate_passed),
        status: row.status,
        durationMs: Number(row.duration_ms),
        executedAt: row.executed_at,
        summary: row.summary,
        steps: (() => {
          try {
            return JSON.parse(row.steps_json);
          } catch {
            return [];
          }
        })(),
        ...(extra.verdict ? { verdict: extra.verdict } : {}),
        ...(extra.counts ? { counts: extra.counts } : {}),
        ...(Array.isArray(extra.topFindings) ? { topFindings: extra.topFindings } : {}),
        ...(extra.aiFixPrompt ? { aiFixPrompt: extra.aiFixPrompt } : {}),
      };
    });

    return { runs, trend: computeRunTrend(runs) };
  } catch {
    return listFromJson();
  } finally {
    try {
      db?.close();
    } catch {}
  }
}

// ---------- GitHub Actions YAML Exporter ----------

export function generateWorkflowGithubActionYaml({
  recipeId = 'pr-visual-proof',
  projectRules = null,
  minScoreThreshold = 75,
  routes = null,
  previewUrl = false,
} = {}) {
  const recipe = getWorkflowRecipe(recipeId, projectRules) ?? WORKFLOW_RECIPES[0];
  const resolvedRoutes = resolveRoutes({
    cliRoutes: routes ?? recipe.routes ?? null,
    projectRules,
  });
  const effectiveMinScore = Number(minScoreThreshold ?? recipe.minScoreThreshold) || 75;
  const routesFlag =
    resolvedRoutes.length > 1 || resolvedRoutes[0] !== '/'
      ? ` --routes ${resolvedRoutes.join(',')}`
      : '';
  const isDiff =
    !recipe.isCustom && (recipe.id === 'branch-visual-diff' || recipe.id === 'pr-visual-proof');
  const mainCmd = previewUrl
    ? `npx --no-install ui-workflow diff --url "\${{ inputs.preview_url || env.PREVIEW_URL }}" --base-url "\${{ inputs.base_url || env.BASE_URL }}"${routesFlag} --pr-proof > ui-workflow-proof.md`
    : isDiff
      ? `npx --no-install ui-workflow diff --project . --base "\${{ github.base_ref || 'main' }}"${routesFlag} --pr-proof > ui-workflow-proof.md`
      : `npx --no-install ui-workflow run ${recipe.id} --project . --min-score ${effectiveMinScore}${routesFlag} --json > ui-workflow-run.json`;

  return `# Generated by UI Design Studio — Recipe: ${recipe.name}
# Commit this file to .github/workflows/ui-workflow-pr.yml

name: UI Workflow — ${recipe.name}

on:
  pull_request:
    paths:
      - 'src/**'
      - 'app/**'
      - 'pages/**'
      - 'components/**'
      - 'styles/**'
      - 'public/**'
      - 'index.html'
      - 'package.json'
      - 'tailwind.config.*'
      - 'next.config.*'
      - '.ui-workflow.json'
  workflow_dispatch:
    inputs:
      preview_url:
        description: 'Optional preview deployment URL (Vercel / Cloudflare / Netlify)'
        required: false
        type: string
      base_url:
        description: 'Optional production/base URL to compare against'
        required: false
        type: string

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  ui-workflow:
    name: ${recipe.name}
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: '22'

      - name: Install dependencies (scripts disabled)
        run: npm ci --ignore-scripts

      - name: Run ${recipe.name}
        id: workflow_run
        continue-on-error: true
        run: |
          ${mainCmd}
          if [ -f ui-workflow-proof.md ]; then
            cat ui-workflow-proof.md >> "$GITHUB_STEP_SUMMARY"
          fi

      - name: Generate SARIF security & accessibility report
        id: audit_sarif
        continue-on-error: true
        run: npx --no-install ui-workflow audit --project . --sarif > ui-workflow.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('ui-workflow.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ui-workflow.sarif

      - name: Post or update sticky PR Proof comment
        if: always() && github.event_name == 'pull_request' && hashFiles('ui-workflow-proof.md') != ''
        uses: actions/github-script@v7
        with:
          script: |
            const fs = require('fs');
            const marker = '<!-- ui-workflow-proof -->';
            const legacyMarker = '<!-- ui-workflow-pr-proof -->';
            const rawBody = fs.readFileSync('ui-workflow-proof.md', 'utf8');
            const body = rawBody.includes(marker) ? rawBody : marker + '\n' + rawBody;
            const { data: comments } = await github.rest.issues.listComments({
              owner: context.repo.owner,
              repo: context.repo.repo,
              issue_number: context.issue.number,
            });
            const existing = comments.find(
              (c) => c.body && (c.body.includes(marker) || c.body.includes(legacyMarker)),
            );
            if (existing) {
              await github.rest.issues.updateComment({
                owner: context.repo.owner,
                repo: context.repo.repo,
                comment_id: existing.id,
                body,
              });
            } else {
              await github.rest.issues.createComment({
                owner: context.repo.owner,
                repo: context.repo.repo,
                issue_number: context.issue.number,
                body,
              });
            }

      - name: Fail if blocking UI or security gate failed
        if: steps.workflow_run.outcome == 'failure' || steps.audit_sarif.outcome == 'failure'
        run: |
          echo "${recipe.name} reported blocking UI or security issues."
          exit 1
`;
}

// ---------- Shared Sequential Pipeline Executor ----------

/**
 * Executes enabled pipeline steps as a parallel DAG of independent stages with AbortSignal
 * cancellation and live node-by-node progress callbacks.
 */
export async function executeWorkflowPipeline({
  projectDir,
  stateDir = null,
  hubRoot = null,
  recipeId = null,
  profile = null,
  enabledNodes = {},
  hiddenCoreNodes = [],
  customNodes = [],
  minScoreThreshold = null,
  strictDesignSystem = null,
  visualDiffThreshold = 0.1,
  enableExternalScanners = true,
  failFast = false,
  url = null,
  baseUrl = null,
  baseRef = null,
  baselineName = null,
  routes = null,
  render = false,
  trustBuild = false,
  maskSelectors = [],
  deterministic = false,
  newOnly = true,
  changedOnly = false,
  storageMode = 'auto',
  origin = 'http://127.0.0.1',
  persistHistory = true,
  signal = null,
  onProgress = null,
  concurrency = 3,
  probeDevServerFn = detectLoopbackDevServer,
  captureFn = undefined,
  securityRunner = runSecurityReviewPipeline,
  detectDeployFn = detectProjectRemoteAndDeploy,
  exportReportFn = exportShareableAuditReport,
} = {}) {
  const totalStart = Date.now();
  const runId = randomUUID();
  const absProject = path.resolve(projectDir);
  const resolvedHubRoot = hubRoot ? path.resolve(hubRoot) : absProject;

  const loadedRules = await readProjectRules(absProject).catch(() => ({
    exists: false,
    rules: null,
  }));
  const projectRules = loadedRules.rules ?? null;
  const recipe = getWorkflowRecipe(recipeId, projectRules);
  const activeRecipeId = recipe?.id ?? null;
  const effectiveBaseRef = baseRef || recipe?.baseRef || null;

  let effectiveRoutes = resolveRoutes({
    cliRoutes: routes ?? recipe?.routes ?? null,
    projectRules,
  });
  if (
    !routes &&
    !recipe?.routes &&
    (!Array.isArray(projectRules?.routes) || projectRules.routes.length === 0) &&
    (activeRecipeId === 'multi-route-dev-audit' ||
      activeRecipeId === 'pr-visual-proof' ||
      activeRecipeId === 'branch-visual-diff')
  ) {
    const detected = await detectProjectStackAndRoutes(absProject).catch(() => null);
    if (Array.isArray(detected?.routes) && detected.routes.length > 0) {
      effectiveRoutes = resolveRoutes({ cliRoutes: detected.routes, projectRules });
    }
  }

  const focusProfile = ['ui', 'audit', 'seo', 'ai-search', 'architecture'].includes(profile)
    ? profile
    : (recipe?.profile ?? 'ui');
  const minScore = Math.max(
    40,
    Math.min(95, Number(minScoreThreshold ?? recipe?.minScoreThreshold) || 72),
  );
  const strictDs =
    typeof strictDesignSystem === 'boolean'
      ? strictDesignSystem
      : Boolean(recipe?.strictDesignSystem);
  const rawThreshold = visualDiffThreshold ?? recipe?.visualDiffThreshold ?? 0.1;
  const diffThreshold = Number.isFinite(Number(rawThreshold))
    ? Math.max(0.02, Math.min(0.4, Number(rawThreshold)))
    : 0.1;

  const emitProgress = (evt) => {
    if (typeof onProgress !== 'function') return;
    try {
      onProgress({
        runId,
        recipeId: activeRecipeId ?? 'custom',
        recipeName: recipe?.name ?? 'Custom Pipeline',
        elapsedMs: Math.max(0, Date.now() - totalStart),
        ...evt,
      });
    } catch {
      // Progress listener failures must never abort pipeline execution.
    }
  };

  emitProgress({ type: 'start', status: 'running' });

  const hiddenSet = new Set(Array.isArray(hiddenCoreNodes) ? hiddenCoreNodes : []);
  const isEnabled = (nodeId) => {
    if (hiddenSet.has(nodeId)) return false;
    if (recipe && Array.isArray(recipe.steps) && !recipe.steps.includes(nodeId)) {
      if (enabledNodes[nodeId] !== true) return false;
    }
    return enabledNodes[nodeId] !== false;
  };

  // Load enabled connectors & installed modules so steps can reference live integrations
  const [connectorInfo, setupModulesInfo] = await Promise.all([
    stateDir
      ? readConnectorSettings({ stateDir }).catch(() => ({ externalConnectors: [] }))
      : Promise.resolve({ externalConnectors: [] }),
    stateDir
      ? inspectSetupModules({ hubRoot: resolvedHubRoot, stateDir }).catch(() => ({ modules: [] }))
      : Promise.resolve({ modules: [] }),
  ]);
  const allConnectors = connectorInfo?.externalConnectors ?? [];
  const enabledConnectors = allConnectors
    .filter((c) => c.status === 'connected' || c.status === 'configured')
    .map((c) => ({ id: c.id, name: c.name, status: c.status, endpointUrl: c.endpointUrl ?? '' }));
  const connById = new Map(allConnectors.map((c) => [c.id, c]));
  const modById = new Map((setupModulesInfo?.modules ?? []).map((m) => [m.id, m]));

  const activeCustomNodes =
    Array.isArray(customNodes) && customNodes.length > 0
      ? [...customNodes, ...(recipe?.isCustom ? (recipe.defaultCustomNodes ?? []) : [])]
      : (recipe?.defaultCustomNodes ?? []);

  // Shared context passed forward across DAG stages
  const ctx = {
    setup: null,
    securityReport: null,
    uiFiles: [],
    designSystemLock: null,
    visualDiff: {
      status: 'no-screenshots',
      runId: null,
      threshold: diffThreshold,
      maxMismatchPercentage: 0,
      totalBoundingBoxes: 0,
      viewports: [],
      summary: 'No screenshots compared in this run.',
    },
    branchDiff: null,
    livePlaywrightReport: null,
    figmaCheck: null,
    projectFilesCache: null,
    devServerUrl: null,
    devServerMissingNotice: null,
    gitState: null,
    gitMissingNotice: null,
    exportedReport: null,
    deployReadiness: null,
    gateFailed: false,
    failedStepId: null,
    cancelled: Boolean(signal?.aborted),
  };

  const getProjectFiles = async () => {
    if (ctx.projectFilesCache) return ctx.projectFilesCache;
    try {
      if (ctx.setup?.adapter === 'react-vite-v1') {
        const inv = await inspectReactProject(absProject, { editablePaths: [], createPaths: [] });
        ctx.projectFilesCache = { files: inv.files, metadata: inv.projectMetadata };
      } else {
        const inv = await inspectProject(absProject);
        ctx.projectFilesCache = { files: inv.files, metadata: {} };
      }
    } catch {
      ctx.projectFilesCache = { files: ctx.uiFiles, metadata: {} };
    }
    return ctx.projectFilesCache;
  };

  const orderedSteps = [];
  const nodeResults = {};
  const parallelStages = [];

  async function runStep(id, title, stage, enabled, executor, { parallelGroup = null } = {}) {
    if (signal?.aborted) {
      ctx.cancelled = true;
      const cancelledEntry = {
        id,
        title,
        stage,
        status: 'cancelled',
        durationMs: 0,
        source: 'static',
        summary: 'Cancelled before starting.',
        details: [],
        ...(parallelGroup ? { parallelGroup } : {}),
      };
      nodeResults[id] = cancelledEntry;
      emitProgress({
        type: 'step',
        id,
        title,
        stage,
        status: 'cancelled',
        durationMs: 0,
        summary: cancelledEntry.summary,
      });
      return cancelledEntry;
    }
    if (!enabled) {
      const skipped = {
        id,
        title,
        stage,
        status: 'skipped',
        durationMs: 0,
        source: 'static',
        summary: 'Skipped (disabled in workflow).',
        details: [],
        ...(parallelGroup ? { parallelGroup } : {}),
      };
      nodeResults[id] = skipped;
      emitProgress({
        type: 'step',
        id,
        title,
        stage,
        status: 'skipped',
        durationMs: 0,
        summary: skipped.summary,
      });
      return skipped;
    }
    if (failFast && ctx.gateFailed) {
      const skipped = {
        id,
        title,
        stage,
        status: 'skipped',
        durationMs: 0,
        source: 'static',
        summary: `Skipped because earlier step "${ctx.failedStepId}" failed.`,
        details: [],
        ...(parallelGroup ? { parallelGroup } : {}),
      };
      nodeResults[id] = skipped;
      emitProgress({
        type: 'step',
        id,
        title,
        stage,
        status: 'skipped',
        durationMs: 0,
        summary: skipped.summary,
      });
      return skipped;
    }
    const stepStart = Date.now();
    emitProgress({
      type: 'step',
      id,
      title,
      stage,
      status: 'running',
      durationMs: 0,
      ...(parallelGroup ? { parallelGroup } : {}),
    });
    try {
      const res = await executor();
      if (signal?.aborted) {
        ctx.cancelled = true;
        const entry = {
          id,
          title,
          stage,
          status: 'cancelled',
          durationMs: Math.max(1, Date.now() - stepStart),
          source: 'static',
          summary: 'Cancelled by user.',
          details: [],
          ...(parallelGroup ? { parallelGroup } : {}),
        };
        nodeResults[id] = entry;
        emitProgress({
          type: 'step',
          id,
          title,
          stage,
          status: 'cancelled',
          durationMs: entry.durationMs,
          summary: entry.summary,
        });
        return entry;
      }
      const entry = {
        id,
        title,
        stage,
        status: res.status || 'passed',
        durationMs: Math.max(1, Date.now() - stepStart),
        source: res.source || 'static',
        summary: res.summary || 'Completed',
        details: Array.isArray(res.details) ? res.details : [],
        ...(parallelGroup ? { parallelGroup } : {}),
        ...(res.fallbackHint ? { fallbackHint: res.fallbackHint } : {}),
        ...(res.output !== undefined ? { output: res.output } : {}),
      };
      if (entry.status === 'failed') {
        ctx.gateFailed = true;
        if (!ctx.failedStepId) ctx.failedStepId = id;
      }
      nodeResults[id] = entry;
      emitProgress({
        type: 'step',
        id,
        title,
        stage,
        status: entry.status,
        durationMs: entry.durationMs,
        summary: entry.summary,
      });
      return entry;
    } catch (err) {
      const isAbort = Boolean(signal?.aborted || err?.name === 'AbortError');
      if (isAbort) ctx.cancelled = true;
      const entry = {
        id,
        title,
        stage,
        status: isAbort ? 'cancelled' : 'failed',
        durationMs: Math.max(1, Date.now() - stepStart),
        source: 'fallback',
        summary: isAbort
          ? 'Cancelled by user.'
          : String(err?.message ?? 'Step failed').slice(0, 180),
        details: [],
        ...(parallelGroup ? { parallelGroup } : {}),
      };
      if (!isAbort) {
        ctx.gateFailed = true;
        if (!ctx.failedStepId) ctx.failedStepId = id;
      }
      nodeResults[id] = entry;
      emitProgress({
        type: 'step',
        id,
        title,
        stage,
        status: entry.status,
        durationMs: entry.durationMs,
        summary: entry.summary,
      });
      return entry;
    }
  }

  async function runStageWave(groupName, tasks) {
    if (!tasks.length) return [];
    const activeCount = tasks.filter((t) => t.enabled).length;
    if (failFast || activeCount <= 1) {
      const entries = [];
      for (const task of tasks) {
        const entry = await runStep(task.id, task.title, task.stage, task.enabled, task.executor);
        orderedSteps.push(entry);
        entries.push(entry);
      }
      return entries;
    }
    parallelStages.push({
      group: groupName,
      steps: tasks.filter((t) => t.enabled).map((t) => t.id),
    });
    const settled = await Promise.allSettled(
      tasks.map((task) =>
        runStep(task.id, task.title, task.stage, task.enabled, task.executor, {
          parallelGroup: task.enabled ? groupName : null,
        }),
      ),
    );
    const entries = settled.map((res, idx) => {
      if (res.status === 'fulfilled') return res.value;
      const t = tasks[idx];
      const fallback = {
        id: t.id,
        title: t.title,
        stage: t.stage,
        status: signal?.aborted ? 'cancelled' : 'failed',
        durationMs: 1,
        source: 'fallback',
        summary: String(res.reason?.message ?? 'Step failed').slice(0, 180),
        details: [],
        parallelGroup: groupName,
      };
      nodeResults[t.id] = fallback;
      return fallback;
    });
    orderedSteps.push(...entries);
    return entries;
  }

  // Wave 1: Read Project Files (must run first so downstream stages know stack, routes & dev server)
  orderedSteps.push(
    await runStep('node-intake', 'Read project files', 'intake', true, async () => {
      ctx.setup = await inspectProjectSetup(absProject).catch(() => ({
        adapter: 'static-public-v1',
        detectedLabel: 'Static HTML',
      }));
      const stackLabel =
        ctx.setup?.detectedModules?.framework === 'nextjs-app'
          ? 'Next.js App Router'
          : ctx.setup?.detectedModules?.framework === 'nextjs-pages'
            ? 'Next.js Pages Router'
            : ctx.setup?.adapter === 'react-vite-v1'
              ? 'React / Vite'
              : 'Static HTML';

      const details = [
        `Stack: ${stackLabel}`,
        `Routes: ${effectiveRoutes.join(', ')}`,
        `Rules file: ${loadedRules.exists ? '.ui-workflow.json found' : 'Using default rules'}`,
      ];

      if (url === 'auto' || recipe?.autoDevServer) {
        const probed = await probeDevServerFn();
        if (probed?.found && probed.url) {
          ctx.devServerUrl = probed.url;
          details.push(`Local dev server detected at ${probed.url}`);
        } else {
          ctx.devServerMissingNotice =
            'No running local dev server detected on ports 3000/5173/4321/3001 — start your dev server (e.g. `npm run dev`) and click Run now again';
          details.push(ctx.devServerMissingNotice);
        }
      } else if (url) {
        ctx.devServerUrl = url;
        details.push(`Target URL: ${url}`);
      }

      return {
        status: 'passed',
        source: ctx.devServerUrl ? 'live' : 'static',
        summary: `${stackLabel} · ${effectiveRoutes.length} route(s)${ctx.devServerUrl ? ` · ${ctx.devServerUrl}` : ''}`,
        details,
        output: {
          stack: stackLabel,
          routes: effectiveRoutes,
          rulesFound: loadedRules.exists,
          devServerUrl: ctx.devServerUrl,
        },
      };
    }),
  );

  // Wave 2 (Parallel): Design Style + Files & Rules + before-ai custom steps (e.g. Figma token checks)
  const skipDesign = focusProfile !== 'ui';
  const beforeAiTasks = [
    {
      id: 'node-context',
      title: 'Design direction',
      stage: 'before-ai',
      enabled: isEnabled('node-context') && !skipDesign,
      executor: async () => {
        const guide = projectRules?.designGuide || 'impeccable';
        const skillsCount = (projectRules?.pinnedSkills ?? []).length;
        return {
          status: 'passed',
          source: 'static',
          summary: `Guide: ${guide} · ${skillsCount} pinned guide(s)`,
          details: [`Design guide: ${guide}`, `Pinned guides: ${skillsCount}`],
          output: { designGuide: guide, pinnedSkills: projectRules?.pinnedSkills ?? [] },
        };
      },
    },
    {
      id: 'node-scope',
      title: 'Folders & rules',
      stage: 'before-ai',
      enabled: isEnabled('node-scope'),
      executor: async () => {
        const dirs = projectRules?.includeDirs ?? [];
        const kept = projectRules?.mustPreserve ?? [];
        return {
          status: 'passed',
          source: 'static',
          summary: `${dirs.length || 'All'} folder(s) in read-only scope · ${kept.length} preserved rule(s)`,
          details: [
            `Folders: ${dirs.length ? dirs.join(', ') : 'Auto-scoped'}`,
            `Preserved items: ${kept.length ? kept.join(', ') : 'Default navigation & focus'}`,
            ...(enabledConnectors.length
              ? [`Active connectors: ${enabledConnectors.map((c) => c.name).join(', ')}`]
              : []),
          ],
          output: { includeDirs: dirs, mustPreserve: kept },
        };
      },
    },
    ...activeCustomNodes
      .filter((n) => n.stage === 'before-ai')
      .map((cNode) => ({
        id: cNode.id,
        title: cNode.title,
        stage: 'before-ai',
        enabled: cNode.enabled !== false,
        executor: async () => {
          if (cNode.kind === 'figma') {
            const figmaConn = connById.get('figma');
            const urlVal = cNode.config?.figmaUrl || figmaConn?.endpointUrl || '';
            const parsedFigma = parseFigmaUrlParts(urlVal);
            const tokenScan = await inspectProjectDesignTokens(absProject);
            const localTokens = tokenScan.localJson;
            const modeLabel = cNode.config?.figmaMode || 'Colors & Layout';
            const details = [];
            if (parsedFigma) {
              details.push(
                `Figma ${parsedFigma.kind} key: ${parsedFigma.fileKey}${parsedFigma.nodeId ? ` (node ${parsedFigma.nodeId})` : ''}`,
              );
            }
            for (const src of tokenScan.tokenSources) {
              details.push(`Token source: ${src.label}`);
            }
            if (projectRules?.designGuide) {
              details.push(`Design guide: ${projectRules.designGuide}`);
            }
            const isReady = Boolean(
              parsedFigma ||
              localTokens ||
              tokenScan.tailwindTokenCount > 0 ||
              tokenScan.cssVariableCount > 0 ||
              projectRules?.designGuide,
            );
            ctx.figmaCheck = {
              figmaUrl: urlVal || null,
              figmaFileKey: parsedFigma?.fileKey ?? null,
              figmaNodeId: parsedFigma?.nodeId ?? null,
              designGuide: projectRules?.designGuide ?? null,
              tokenSources: tokenScan.tokenSources,
              tailwindTokenCount: tokenScan.tailwindTokenCount,
              cssVariableCount: tokenScan.cssVariableCount,
              hasAtTheme: tokenScan.hasAtTheme,
              configured: isReady,
              needsSetupPrompt:
                !parsedFigma &&
                !localTokens &&
                tokenScan.tailwindTokenCount === 0 &&
                tokenScan.cssVariableCount === 0,
            };
            return {
              status: isReady ? 'passed' : 'warning',
              source: parsedFigma ? 'live' : isReady ? 'static' : 'fallback',
              summary: parsedFigma
                ? `Figma ${parsedFigma.fileKey.slice(0, 8)}… ready (${modeLabel})`
                : tokenScan.tokenSources.length > 0
                  ? `Found ${tokenScan.tokenSources.length} local token source(s) (${tokenScan.cssVariableCount} CSS vars)`
                  : projectRules?.designGuide
                    ? `Using design guide "${projectRules.designGuide}" (no Figma link yet)`
                    : 'No Figma link or local design tokens found yet',
              details,
              ...(!isReady
                ? {
                    fallbackHint:
                      'Add a Figma URL in Connections → Figma (or connect https://mcp.figma.com/mcp), select a design guide in .ui-workflow.json, or add design-tokens.json / CSS custom properties.',
                  }
                : {}),
            };
          }
          return {
            status: 'passed',
            source: 'static',
            summary: cNode.config?.notes?.slice(0, 90) || `${cNode.title} context ready`,
            details: cNode.config?.notes ? [cNode.config.notes] : [],
          };
        },
      })),
  ];
  await runStageWave('prepare', beforeAiTasks);

  // Wave 3: AI Fix Handoff
  orderedSteps.push(
    await runStep('node-engine', 'AI fix handoff', 'engine', isEnabled('node-engine'), async () => {
      const isLocalOnly = focusProfile === 'audit' && recipe?.id !== 'ai-fix-loop';
      return {
        status: 'passed',
        source: 'static',
        summary: isLocalOnly
          ? 'Local checks only — zero API credits used'
          : 'Ready to hand off findings to your AI client or Studio Auto',
        details: [
          'Works with Cursor, Claude Code, Codex, and Antigravity via MCP with zero API keys.',
        ],
      };
    }),
  );

  // Wave 4 (Parallel): Visual Check + Security & Code Audit + independent after-ai checks (Playwright, SEO, Graphify)
  const skipSecurityBecauseNoDevServer =
    activeRecipeId === 'multi-route-dev-audit' && !ctx.devServerUrl;
  const runExternalScannersForRecipe =
    activeRecipeId === 'pre-push-guardrail' ? false : enableExternalScanners;

  const visualQaTask = {
    id: 'node-visual-qa',
    title: 'Check layout & screenshots',
    stage: 'after-ai',
    enabled: isEnabled('node-visual-qa'),
    executor: async () => {
      ctx.uiFiles = await collectUiFilesForDesignLock(absProject);
      ctx.designSystemLock = {
        strict: strictDs,
        filesScanned: ctx.uiFiles.length,
        ...verifyDesignSystemProposal(ctx.uiFiles, { strict: strictDs }),
      };

      // Fast static-only path for Quick Check Before Push (< 2s, zero browser launch)
      if (activeRecipeId === 'pre-push-guardrail') {
        ctx.visualDiff = {
          status: 'no-screenshots',
          runId: null,
          threshold: diffThreshold,
          maxMismatchPercentage: 0,
          totalBoundingBoxes: 0,
          viewports: [],
          summary: 'Skipped browser launch — static-only pre-push guardrail.',
        };
        const dsFailed = strictDs && !ctx.designSystemLock.compliant;
        return {
          status: dsFailed ? 'failed' : ctx.designSystemLock.compliant ? 'passed' : 'warning',
          source: 'static',
          summary: `Fast static check: ${ctx.designSystemLock.compliant ? `${ctx.designSystemLock.filesScanned} UI files clean` : `${ctx.designSystemLock.violationCount} Tailwind/component issue(s)`}`,
          details: [
            'Zero browser launch (target < 2s)',
            `UI files scanned: ${ctx.designSystemLock.filesScanned}`,
          ],
          output: {
            compliant: ctx.designSystemLock.compliant,
            violationCount: ctx.designSystemLock.violationCount,
            maxMismatchPercentage: 0,
            viewportsCount: 0,
          },
        };
      }

      // Live dev server audit: never silently fall back to generic static audit if no dev server is running
      if (activeRecipeId === 'multi-route-dev-audit') {
        if (!ctx.devServerUrl) {
          const notice =
            ctx.devServerMissingNotice ||
            'No running local dev server detected on ports 3000/5173/4321/3001 — start your dev server (e.g. `npm run dev`) and click Run now again';
          ctx.visualDiff = {
            status: 'no-dev-server',
            runId: null,
            threshold: diffThreshold,
            maxMismatchPercentage: 0,
            totalBoundingBoxes: 0,
            viewports: [],
            summary: notice,
          };
          return {
            status: 'warning',
            source: 'fallback',
            summary: notice,
            details: [
              'Checked loopback ports: 3000, 5173, 4321, 3001',
              `Configured routes: ${effectiveRoutes.join(', ')}`,
            ],
            fallbackHint:
              'Start your app locally (for example `npm run dev`) and click Run now again.',
            output: {
              devServerDetected: false,
              routes: effectiveRoutes,
            },
          };
        }
        try {
          ctx.livePlaywrightReport = await captureMultiRouteUrl({
            baseUrl: ctx.devServerUrl,
            routes: effectiveRoutes,
            stateDir: stateDir || undefined,
            projectRules,
            allowRemoteHttps: /^https:\/\//i.test(ctx.devServerUrl),
            concurrency,
            signal,
            ...(captureFn ? { captureFn } : {}),
          });
        } catch (err) {
          if (signal?.aborted) throw err;
          const msg = String(err?.message ?? 'Live route capture failed').slice(0, 180);
          return {
            status: 'warning',
            source: 'fallback',
            summary: `Dev server at ${ctx.devServerUrl} could not be captured: ${msg}`,
            details: [`Target URL: ${ctx.devServerUrl}`, `Routes: ${effectiveRoutes.join(', ')}`],
          };
        }
        const states = ctx.livePlaywrightReport?.states ?? [];
        const overflowCount = states.filter((s) => s.overflow).length;
        const contrastFailures = ctx.livePlaywrightReport?.renderedContrast?.failureCount ?? 0;
        const a11yCount = ctx.livePlaywrightReport?.accessibility?.issueCount ?? 0;
        return {
          status:
            overflowCount > 0
              ? 'failed'
              : contrastFailures > 0 || a11yCount > 0
                ? 'warning'
                : 'passed',
          source: 'live',
          summary: `Audited ${effectiveRoutes.length} route(s) at ${ctx.devServerUrl} (${states.length} viewport states · ${contrastFailures} contrast · ${overflowCount} overflow)`,
          details: [
            `Dev server: ${ctx.devServerUrl}`,
            `Routes checked: ${effectiveRoutes.join(', ')}`,
            `Desktop, mobile & dark mode states: ${states.length}`,
            `Rendered contrast failures: ${contrastFailures}`,
            `Horizontal overflow states: ${overflowCount}`,
          ],
          output: {
            devServerDetected: true,
            devServerUrl: ctx.devServerUrl,
            routes: effectiveRoutes,
            statesCount: states.length,
            contrastFailures,
            overflowCount,
          },
        };
      }

      // Run real multi-route or baseline/git visual diff when requested by recipe or options
      const shouldRunDiff = Boolean(
        effectiveBaseRef || baselineName || (url && baseUrl) || recipe?.useVisualDiff,
      );
      const baselines = shouldRunDiff
        ? await listVisualBaselines({ projectDir: absProject }).catch(() => [])
        : [];
      const gitState = shouldRunDiff ? await inspectGitState(absProject) : { isRepo: false };
      ctx.gitState = gitState;

      // For PR visual proof, check configured Vercel/Cloudflare/Netlify preview + base URLs if not explicitly supplied
      let effectiveAfterUrl = ctx.devServerUrl || url;
      let effectiveBaseUrl = baseUrl;
      if (activeRecipeId === 'pr-visual-proof' && !effectiveAfterUrl && !effectiveBaseUrl) {
        const previewConn = allConnectors.find(
          (c) => ['vercel', 'cloudflare', 'netlify'].includes(c.id) && c.endpointUrl && c.baseUrl,
        );
        if (previewConn) {
          effectiveAfterUrl = previewConn.endpointUrl;
          effectiveBaseUrl = previewConn.baseUrl;
        }
      }

      const isBranchRecipe = activeRecipeId === 'branch-visual-diff';
      const isPrRecipe = activeRecipeId === 'pr-visual-proof';
      const canRunGitDiff = Boolean(gitState.isRepo && gitState.headSha);
      const canRunUrlDiff = Boolean(effectiveAfterUrl && effectiveBaseUrl);
      const canRunBaselineDiff = Boolean(baselineName || baselines.length > 0);

      let gitMissingNotice = null;
      if (isBranchRecipe && !canRunGitDiff && !effectiveBaseRef) {
        gitMissingNotice = !gitState.isRepo
          ? 'No Git repository detected — run Quick Check Before Push instead, or initialize Git first.'
          : 'No base Git branch or commit detected — make an initial commit or run Quick Check Before Push instead.';
        ctx.gitMissingNotice = gitMissingNotice;
        ctx.visualDiff = {
          status: 'git-required',
          runId: null,
          threshold: diffThreshold,
          maxMismatchPercentage: 0,
          totalBoundingBoxes: 0,
          viewports: [],
          summary: gitMissingNotice,
        };
      } else if (
        shouldRunDiff &&
        (effectiveBaseRef || canRunUrlDiff || canRunGitDiff || (!isBranchRecipe && canRunBaselineDiff))
      ) {
        try {
          const chosenBaseRef = isBranchRecipe
            ? effectiveBaseRef || gitState.defaultBase || 'main'
            : effectiveBaseRef || (!canRunUrlDiff && canRunGitDiff ? gitState.defaultBase : null);
          const chosenBaseline =
            !chosenBaseRef && !canRunUrlDiff ? baselineName || baselines[0]?.name || null : null;
          const diffRes = await runVisualDiff({
            projectDir: canRunUrlDiff ? null : absProject,
            baseRef: chosenBaseRef,
            baselineName: chosenBaseline,
            url: effectiveAfterUrl,
            baseUrl: effectiveBaseUrl,
            routes: effectiveRoutes,
            render: Boolean(render || recipe?.render || effectiveAfterUrl),
            trustBuild,
            threshold: diffThreshold,
            maskSelectors,
            deterministic,
            newOnly: isPrRecipe ? true : newOnly,
            stateDir,
            concurrency,
            signal,
            ...(captureFn ? { captureFn } : {}),
          });
          ctx.branchDiff = diffRes;
          ctx.visualDiff = diffRes.visualDiff;
        } catch (err) {
          if (signal?.aborted) throw err;
          const msg = String(err?.message ?? 'Visual diff skipped').slice(0, 180);
          ctx.visualDiff = await findLatestRunVisualDiff({
            stateDir,
            targetProject: absProject,
            threshold: diffThreshold,
          });
          if (ctx.visualDiff.viewports.length === 0) {
            ctx.visualDiff.summary = `Visual diff fell back to static check (${msg}).`;
          }
        }
      } else if (isPrRecipe && !canRunGitDiff && !canRunUrlDiff && !canRunBaselineDiff) {
        gitMissingNotice =
          'No Git repository, saved baseline, or preview URLs found — showing local audit findings instead.';
        ctx.gitMissingNotice = gitMissingNotice;
      } else if (ctx.devServerUrl && stateDir) {
        try {
          ctx.livePlaywrightReport = await captureMultiRouteUrl({
            baseUrl: ctx.devServerUrl,
            routes: effectiveRoutes,
            stateDir,
            projectRules,
            allowRemoteHttps: /^https:\/\//i.test(ctx.devServerUrl),
            concurrency,
            signal,
            ...(captureFn ? { captureFn } : {}),
          });
        } catch (err) {
          if (signal?.aborted) throw err;
          // Fallback cleanly to latest run diff
        }
        ctx.visualDiff = await findLatestRunVisualDiff({
          stateDir,
          targetProject: absProject,
          threshold: diffThreshold,
        });
      } else {
        ctx.visualDiff = await findLatestRunVisualDiff({
          stateDir,
          targetProject: absProject,
          threshold: diffThreshold,
        });
      }

      const designLockFailed = strictDs && !ctx.designSystemLock.compliant;
      const visualStatus = designLockFailed
        ? 'failed'
        : gitMissingNotice ||
            !ctx.designSystemLock.compliant ||
            ctx.visualDiff.maxMismatchPercentage > diffThreshold * 100
          ? 'warning'
          : 'passed';

      const details = [
        ...(gitMissingNotice ? [gitMissingNotice] : []),
        `Component check: ${ctx.designSystemLock.compliant ? `clean (${ctx.designSystemLock.filesScanned} files)` : `${ctx.designSystemLock.violationCount} issue(s)`}`,
        `Visual diff: ${ctx.visualDiff.summary}`,
        ...(ctx.branchDiff ? [`Comparison: ${ctx.branchDiff.comparisonLabel}`] : []),
        ...(ctx.livePlaywrightReport?.routes
          ? [`Live routes checked: ${ctx.livePlaywrightReport.routes.join(', ')}`]
          : []),
      ];

      return {
        status: visualStatus,
        source:
          ctx.branchDiff || ctx.livePlaywrightReport || ctx.visualDiff.viewports.length > 0
            ? 'live'
            : 'static',
        summary: gitMissingNotice
          ? gitMissingNotice
          : ctx.branchDiff
            ? `${ctx.branchDiff.comparisonLabel} · ${ctx.branchDiff.delta.introducedCount} new issue(s) · ${ctx.visualDiff.maxMismatchPercentage}% diff`
            : `Components: ${ctx.designSystemLock.compliant ? 'clean' : `${ctx.designSystemLock.violationCount} issue(s)`} · ${ctx.visualDiff.viewports.length > 0 ? `${ctx.visualDiff.maxMismatchPercentage}% diff` : 'Static check'}`,
        ...(gitMissingNotice ? { remediation: gitMissingNotice } : {}),
        details,
        output: {
          compliant: ctx.designSystemLock.compliant,
          violationCount: ctx.designSystemLock.violationCount,
          maxMismatchPercentage: ctx.visualDiff.maxMismatchPercentage,
          viewportsCount: ctx.visualDiff.viewports.length,
        },
      };
    },
  };

  const securityGateTask = {
    id: 'node-security-gate',
    title: 'Check safety & secrets',
    stage: 'after-ai',
    enabled: isEnabled('node-security-gate') && !skipSecurityBecauseNoDevServer,
    executor: async () => {
      const hasLiveRender = Boolean(
        ctx.livePlaywrightReport || (ctx.visualDiff?.viewports?.length ?? 0) > 0,
      );
      const effectiveChangedOnly = Boolean(changedOnly);
      ctx.securityReport = await securityRunner({
        projectDir: absProject,
        hubRoot: resolvedHubRoot,
        enableExternalScanners: runExternalScannersForRecipe,
        renderChecked: hasLiveRender,
        layoutReport: ctx.livePlaywrightReport ?? null,
        changedOnly: effectiveChangedOnly,
        baseRef: effectiveBaseRef,
      });
      const grouped = groupFindingsByPriority(ctx.securityReport.findings ?? []);
      const designLockFailed = strictDs && ctx.designSystemLock && !ctx.designSystemLock.compliant;
      const blockers = grouped.counts.mustFix + (designLockFailed ? ctx.designSystemLock.violationCount : 0);
      const hasReviewItems = grouped.counts.shouldReview > 0;
      const status =
        ctx.securityReport.summary.escalationRequired || blockers > 0
          ? 'failed'
          : hasReviewItems
            ? 'warning'
            : 'passed';

      const secCount = (ctx.securityReport.findings ?? []).filter((f) => f.category === 'security').length;
      const snippetParts = [];
      if (blockers > 0) snippetParts.push(`${blockers} must fix`);
      else snippetParts.push(`${secCount} safety ${secCount === 1 ? 'note' : 'notes'}`);
      if (grouped.counts.shouldReview > 0) {
        snippetParts.push(`${grouped.counts.shouldReview} to review`);
      } else if (grouped.counts.polish > 0) {
        snippetParts.push(`${grouped.counts.polish} polish`);
      } else if (blockers === 0 && secCount === 0) {
        snippetParts.length = 0;
        snippetParts.push('0 secrets · all safety checks passed');
      }

      return {
        status,
        source: 'live',
        summary: snippetParts.join(' · '),
        details: [
          `Files checked: ${ctx.securityReport.filesAudited}`,
          `Must fix: ${grouped.counts.mustFix} · Should review: ${grouped.counts.shouldReview} · Optional polish: ${grouped.counts.polish}`,
          ...(ctx.securityReport.scoreBreakdown
            ? [
                `Safety & secrets: ${ctx.securityReport.scoreBreakdown.securitySurface.score}/30`,
                `Layout & accessibility: ${ctx.securityReport.scoreBreakdown.uiCraftAndA11y.score}/25`,
                `Tests: ${ctx.securityReport.scoreBreakdown.testIntegrity.score}/25`,
              ]
            : []),
        ],
        output: {
          score: ctx.securityReport.score,
          findingsCount: ctx.securityReport.findings.length,
          mustFix: grouped.counts.mustFix,
          shouldReview: grouped.counts.shouldReview,
          polish: grouped.counts.polish,
          escalationRequired: ctx.securityReport.summary.escalationRequired,
        },
      };
    },
  };

  const independentAfterCustom = activeCustomNodes.filter(
    (n) => n.stage === 'after-ai' && n.kind !== 'a11y',
  );
  const dependentAfterCustom = activeCustomNodes.filter(
    (n) => n.stage === 'after-ai' && n.kind === 'a11y',
  );

  const buildAfterCustomTask = (cNode) => ({
    id: cNode.id,
    title: cNode.title,
    stage: 'after-ai',
    enabled: cNode.enabled !== false,
    executor: async () => {
      if (cNode.kind === 'playwright') {
        const pwMod = modById.get('playwright');
        const vps = cNode.config?.viewports?.length
          ? cNode.config.viewports
          : ['desktop', 'mobile'];
        if (pwMod?.installed === false && !ctx.devServerUrl) {
          return {
            status: 'warning',
            source: 'fallback',
            summary: 'Local browser engine not configured for Playwright yet',
            details: [`Configured viewports: ${vps.join(', ')}`],
            fallbackHint:
              'Install Chrome/Edge or run `npx playwright install chromium` to enable live browser checks.',
          };
        }
        let previewRoot = null;
        let previewFiles = null;
        if (ctx.setup?.adapter === 'static-public-v1') {
          try {
            const inv = await inspectProject(absProject);
            previewRoot = await fs.realpath(absProject);
            previewFiles = inv.files.map((f) => ({ path: f.path, sha256: f.sha256 }));
          } catch {}
        } else {
          try {
            const distDir = path.join(absProject, 'dist');
            const distStat = await fs.stat(path.join(distDir, 'index.html'));
            if (distStat.isFile()) {
              const inv = await inspectProject(distDir);
              previewRoot = await fs.realpath(distDir);
              previewFiles = inv.files.map((f) => ({ path: f.path, sha256: f.sha256 }));
            }
          } catch {}
        }
        if (previewRoot && previewFiles?.length && stateDir) {
          let previewSrv = null;
          try {
            const started = await startStaticPreviewServer({
              currentServer: null,
              root: previewRoot,
              files: previewFiles,
              frameAncestorsOrigin: origin,
              allowSameOrigin: true,
            });
            previewSrv = started.server;
            const probeRunId = sha256(`wf-pw:${absProject}:${Date.now()}`).slice(0, 24);
            const layout = await (captureFn ?? captureLocalLayout)({
              url: started.url,
              stateDir,
              runId: probeRunId,
              mustPreserve: [],
              interactions: [],
              signal,
            });
            ctx.livePlaywrightReport = layout;
            const states = Array.isArray(layout.states) ? layout.states : [];
            const overflowCount = states.filter((s) => s.overflow).length;
            const scriptErrorCount = states.reduce(
              (sum, s) => sum + (Array.isArray(s.scriptErrors) ? s.scriptErrors.length : 0),
              0,
            );
            const contrastFailures = layout.renderedContrast?.failures?.length ?? 0;
            return {
              status:
                scriptErrorCount > 0 || overflowCount > 0
                  ? 'failed'
                  : contrastFailures > 0
                    ? 'warning'
                    : 'passed',
              source: 'live',
              summary: `Checked ${states.length} viewport(s): ${overflowCount} overflow, ${contrastFailures} contrast, ${scriptErrorCount} script error(s)`,
              details: [
                `Viewports: ${states.map((s) => s.name).join(', ') || vps.join(', ')}`,
                `Contrast failures: ${contrastFailures}`,
                `Overflow states: ${overflowCount}`,
              ],
            };
          } catch (err) {
            if (signal?.aborted) throw err;
            return {
              status: 'warning',
              source: 'fallback',
              summary: `Browser check skipped (${String(err?.message ?? 'browser unavailable').slice(0, 72)})`,
              details: [`Configured viewports: ${vps.join(', ')}`],
            };
          } finally {
            await closeHttpServer(previewSrv).catch(() => {});
          }
        }
        return {
          status: ctx.visualDiff.viewports.length > 0 ? 'passed' : 'warning',
          source: ctx.visualDiff.viewports.length > 0 ? 'live' : 'fallback',
          summary:
            ctx.visualDiff.viewports.length > 0
              ? `Browser ready (${vps.join(', ')}) · ${ctx.visualDiff.viewports.length} capture(s) compared`
              : `Browser ready (${vps.join(', ')}) · run a dev server or build to capture screenshots`,
          details: [`Viewports: ${vps.join(', ')}`],
        };
      }
      if (cNode.kind === 'seo') {
        const { files } = await getProjectFiles();
        const seoAnalysis = analyzeSearch(files, 'seo-ai-search');
        const pages = seoAnalysis?.pages ?? [];
        const issues = [];
        for (const pg of pages) {
          const c = pg.checks ?? {};
          if (c.title === 'missing') issues.push(`${pg.path}: missing <title>`);
          if (c.description === 'missing') issues.push(`${pg.path}: missing meta description`);
          if (c.language === 'missing') issues.push(`${pg.path}: missing <html lang>`);
          if (c.mainHeading !== 'one-heading') issues.push(`${pg.path}: verify single <h1>`);
        }
        return {
          status: pages.length === 0 || issues.length > 0 ? 'warning' : 'passed',
          source: pages.length > 0 ? 'static' : 'fallback',
          summary:
            pages.length === 0
              ? 'No static HTML pages found for SEO scan'
              : issues.length === 0
                ? `SEO clean across ${pages.length} page(s)`
                : `${issues.length} SEO improvement(s) across ${pages.length} page(s)`,
          details: issues.slice(0, 6),
        };
      }
      if (cNode.kind === 'graphify') {
        const { files, metadata } = await getProjectFiles();
        const map = buildProjectMap(files, metadata);
        const nodeCount = map?.nodes?.length ?? files.length;
        const edgeCount = map?.edges?.length ?? 0;
        return {
          status: 'passed',
          source: 'static',
          summary: `Mapped ${nodeCount} files and ${edgeCount} import connection(s)`,
          details: [`Engine: ${map?.engine ?? 'import-map'}`],
        };
      }
      if (cNode.kind === 'a11y') {
        const staticA11y = (ctx.securityReport?.findings ?? []).filter(
          (f) =>
            f.category === 'accessibility' ||
            /a11y|wcag|clickable|focus|reduced_motion|alt/i.test(f.code ?? ''),
        );
        const renderedContrastCount =
          ctx.livePlaywrightReport?.renderedContrast?.failures?.length ?? null;
        const totalIssues = staticA11y.length + (renderedContrastCount ?? 0);
        return {
          status: totalIssues === 0 ? 'passed' : 'warning',
          source: renderedContrastCount !== null ? 'live' : 'static',
          summary:
            totalIssues === 0
              ? 'Accessibility & contrast checks passed'
              : `${totalIssues} accessibility issue(s) found`,
          details: staticA11y.slice(0, 4).map((f) => `${f.path ? `${f.path}: ` : ''}${f.message}`),
          ...(renderedContrastCount === null
            ? {
                fallbackHint:
                  'Run with a browser check (Playwright or system Chrome/Edge) to measure live rendered WCAG contrast ratios.',
              }
            : {}),
        };
      }
      return {
        status: 'passed',
        source: 'static',
        summary: cNode.config?.notes?.slice(0, 90) || 'Custom check passed',
        details: cNode.config?.notes ? [cNode.config.notes] : [],
      };
    },
  });

  await runStageWave('verify', [
    visualQaTask,
    securityGateTask,
    ...independentAfterCustom.map(buildAfterCustomTask),
  ]);

  // Ensure securityReport & designSystemLock exist even when disabled or cancelled
  if (!ctx.securityReport) {
    if (skipSecurityBecauseNoDevServer || ctx.cancelled) {
      ctx.securityReport = {
        score: 0,
        filesAudited: 0,
        findings: [],
        scoreBreakdown: {
          securitySurface: { score: 0, max: 30, label: 'Security Surface' },
          uiCraftAndA11y: { score: 0, max: 25, label: 'UI Craft & A11y' },
          testIntegrity: { score: 0, max: 25, label: 'Test Integrity' },
          verificationDepth: { score: 0, max: 20, label: 'Verification Depth' },
        },
        summary: {
          escalationRequired: false,
          scannersRun: [],
        },
      };
    } else {
      ctx.securityReport = await securityRunner({
        projectDir: absProject,
        hubRoot: resolvedHubRoot,
        enableExternalScanners: false,
      });
    }
  }
  if (!ctx.designSystemLock && !ctx.cancelled) {
    ctx.uiFiles = await collectUiFilesForDesignLock(absProject);
    ctx.designSystemLock = {
      strict: strictDs,
      filesScanned: ctx.uiFiles.length,
      ...verifyDesignSystemProposal(ctx.uiFiles, { strict: strictDs }),
    };
  }

  // Run dependent after-ai checks (e.g. a11y) once both security & visual checks have settled
  for (const cNode of dependentAfterCustom) {
    const task = buildAfterCustomTask(cNode);
    orderedSteps.push(await runStep(task.id, task.title, task.stage, task.enabled, task.executor));
  }

  // Step 7: Prepare Report & Fix List (honest blocker-based verdict)
  const verdict = buildWorkflowVerdict({
    cancelled: ctx.cancelled,
    skipSecurityBecauseNoDevServer,
    securityReport: ctx.securityReport,
    designSystemLock: ctx.designSystemLock,
    strictDesignSystem: strictDs,
    livePlaywrightReport: ctx.livePlaywrightReport,
    branchDiff: ctx.branchDiff,
    gateFailed: ctx.gateFailed,
  });
  const designLockFailed = strictDs && ctx.designSystemLock && !ctx.designSystemLock.compliant;
  const gatePassed =
    !ctx.cancelled &&
    !skipSecurityBecauseNoDevServer &&
    !ctx.securityReport.summary.escalationRequired &&
    !designLockFailed &&
    verdict.counts.mustFix === 0 &&
    !ctx.gateFailed;

  orderedSteps.push(
    await runStep('node-delivery', 'Prepare report & fix list', 'delivery', true, async () => {
      const notifyTargets = enabledConnectors.filter((c) =>
        ['linear', 'github-issues', 'slack'].includes(c.id),
      );
      const details = skipSecurityBecauseNoDevServer
        ? [
            'Start your local dev server (for example `npm run dev`) on port 3000, 5173, 4321, or 3001 and run again.',
          ]
        : [
            `Verdict: ${verdict.label} — ${verdict.summary}`,
            `Must fix: ${verdict.counts.mustFix} · Should review: ${verdict.counts.shouldReview} · Optional polish: ${verdict.counts.polish}`,
            ...(notifyTargets.length
              ? [`Ready to share via: ${notifyTargets.map((c) => c.name).join(', ')}`]
              : []),
          ];
      return {
        status: skipSecurityBecauseNoDevServer
          ? 'warning'
          : verdict.status === 'failed'
            ? 'failed'
            : verdict.status === 'warning'
              ? 'warning'
              : 'passed',
        source: 'static',
        summary: skipSecurityBecauseNoDevServer
          ? 'Skipped — start local app to capture'
          : `${verdict.label} · ${verdict.summary}`,
        details,
      };
    }),
  );

  // Delivery Custom Steps (Git branch, export-report, deploy-preview, notify-slack, custom)
  for (const cNode of activeCustomNodes.filter((n) => n.stage === 'delivery')) {
    orderedSteps.push(
      await runStep(cNode.id, cNode.title, 'delivery', cNode.enabled !== false, async () => {
        if (cNode.kind === 'git') {
          const gitInfo = await inspectGitState(absProject);
          const prefix = cNode.config?.branchPrefix || 'studio/';
          return {
            status: gitInfo.isRepo ? 'passed' : 'warning',
            source: gitInfo.isRepo ? 'live' : 'fallback',
            summary: gitInfo.isRepo
              ? `Git branch "${gitInfo.branch}" (${gitInfo.dirtyCount} modified) · export prefix "${prefix}"`
              : `Not a Git repository (export prefix "${prefix}")`,
            details: gitInfo.isRepo
              ? [`Branch: ${gitInfo.branch}`, `Modified files: ${gitInfo.dirtyCount}`]
              : ['Initialize Git (`git init`) to enable branch diff & review branch export.'],
            ...(gitInfo.isRepo
              ? {}
              : {
                  fallbackHint:
                    'Run `git init` in this project folder to enable branch visual diffs and review branch export.',
                }),
          };
        }
        if (cNode.kind === 'export-report') {
          const relOut = cNode.config?.outDir || path.join('.ui-workflow', 'reports', runId.slice(0, 8));
          const resolvedOut = path.resolve(absProject, relOut);
          const normProj = process.platform === 'win32' ? absProject.toLowerCase() : absProject;
          const normOut = process.platform === 'win32' ? resolvedOut.toLowerCase() : resolvedOut;
          if (!normOut.startsWith(normProj + path.sep)) {
            throw new Error('export-report outDir must stay inside the project folder.');
          }
          const syntheticAudit = {
            version: '1.0',
            status: gatePassed ? 'passed' : 'warning',
            score: ctx.securityReport.score,
            summary: {
              framework: ctx.setup?.detectedModules?.framework ?? 'unknown',
              filesAudited: ctx.securityReport.filesAudited ?? 0,
              renderChecked: Boolean(ctx.livePlaywrightReport || ctx.branchDiff),
              securityFindings: ctx.securityReport.findings.length,
              craftFindings: 0,
            },
            signals: ctx.securityReport.signals ?? {},
            security: { status: gatePassed ? 'passed' : 'warning', findings: ctx.securityReport.findings },
            craft: { status: 'passed', findings: [] },
            repairHints: ctx.securityReport.findings.slice(0, 12).map((f) => ({
              code: f.code,
              severity: f.severity,
              path: f.path ?? undefined,
              line: f.line ?? undefined,
              hint: f.action || f.message,
            })),
          };
          const exported = await exportReportFn({
            report: syntheticAudit,
            outDir: resolvedOut,
            projectLabel: path.basename(absProject),
            timingMs: Date.now() - totalStart,
          });
          ctx.exportedReport = exported;
          return {
            status: 'passed',
            source: 'live',
            summary: `Exported HTML, Markdown, JSON & SARIF reports to ${relOut}`,
            details: [
              `HTML: ${path.relative(absProject, exported.htmlPath).replace(/\\/g, '/')}`,
              `Markdown: ${path.relative(absProject, exported.mdPath).replace(/\\/g, '/')}`,
            ],
            output: { outDir: resolvedOut, htmlPath: exported.htmlPath, mdPath: exported.mdPath },
          };
        }
        if (cNode.kind === 'deploy-preview') {
          const detected = await detectDeployFn(absProject).catch(() => null);
          ctx.deployReadiness = detected;
          const providers = detected?.deployProviders ?? [];
          const preferred = cNode.config?.provider && cNode.config.provider !== 'auto'
            ? providers.find((p) => p.id === cNode.config.provider)
            : providers.find((p) => p.ready) ?? providers[0];
          const readyLabel = preferred?.ready
            ? `${preferred.name} CLI ready — confirm deploy from Studio Review or run manually`
            : 'No deploy CLI detected (install vercel, wrangler, or netlify CLI to enable 1-click preview deploys)';
          return {
            status: preferred?.ready ? 'passed' : 'warning',
            source: preferred?.ready ? 'live' : 'fallback',
            summary: readyLabel,
            details: [
              'Local-first safeguard: recipes never auto-deploy without an explicit confirmation click.',
              ...(preferred ? [`Detected target: ${preferred.name} (${preferred.configFile || 'CLI'})`] : []),
            ],
            output: { provider: preferred?.id ?? null, ready: Boolean(preferred?.ready) },
          };
        }
        if (cNode.kind === 'notify-slack') {
          const slackConn = connById.get('slack');
          const connected = slackConn?.status === 'connected' || slackConn?.status === 'configured';
          return {
            status: connected ? 'passed' : 'warning',
            source: connected ? 'live' : 'fallback',
            summary: connected
              ? 'Slack notification summary prepared (confirm send in Studio)'
              : 'Slack connector not configured yet — configure in Connections to notify a channel',
            details: [
              `Score: ${ctx.securityReport.score}/100 · ${ctx.securityReport.findings.length} finding(s)`,
            ],
          };
        }
        return {
          status: 'passed',
          source: 'static',
          summary: cNode.config?.notes?.slice(0, 90) || `${cNode.title} ready`,
          details: cNode.config?.notes ? [cNode.config.notes] : [],
        };
      }),
    );
  }

  const totalDurationMs = Math.max(1, Date.now() - totalStart);
  const executedAt = new Date().toISOString();
  const recipeName = recipe?.name ?? 'Custom Pipeline';
  const projectLabel = path.basename(absProject);

  // Build tailored per-recipe structured output so every Automation recipe returns its promised view & actions
  let recipeOutput = null;
  if (activeRecipeId === 'pr-visual-proof') {
    const bd = ctx.branchDiff;
    recipeOutput = {
      kind: 'pr-visual-proof',
      hasDiff: Boolean(bd),
      mode: bd?.mode ?? 'static-fallback',
      comparisonLabel: bd?.comparisonLabel ?? `Local PR audit (${projectLabel})`,
      beforeScore: bd?.delta?.beforeScore ?? ctx.securityReport.score,
      afterScore: bd?.delta?.afterScore ?? ctx.securityReport.score,
      scoreDelta: bd?.delta?.scoreDelta ?? 0,
      introducedCount: bd?.delta?.introducedCount ?? ctx.securityReport.findings.length,
      resolvedCount: bd?.delta?.resolvedCount ?? 0,
      remainingCount: bd?.delta?.remainingCount ?? 0,
      introduced:
        bd?.delta?.introduced ??
        ctx.securityReport.findings.slice(0, 15).map((f) => ({
          code: f.code,
          severity: f.severity,
          category: f.category,
          location: f.path ? `${f.path}${f.line ? `:${f.line}` : ''}` : 'project',
          message: f.message,
          action: f.action,
        })),
      resolved: bd?.delta?.resolved ?? [],
      layoutShifts: bd?.delta?.layoutShifts ?? [],
      maxMismatchPercentage: ctx.visualDiff.maxMismatchPercentage,
      totalBoundingBoxes: ctx.visualDiff.totalBoundingBoxes,
      prProofMarkdown:
        bd?.prProofMarkdown ||
        [
          `### UI Check Summary — ${gatePassed ? 'Passed' : 'Needs review'}`,
          '',
          `**Project**: \`${projectLabel}\` · **Score**: **${ctx.securityReport.score}/100** · **Issues**: ${ctx.securityReport.findings.length}`,
          '',
          ...(ctx.securityReport.findings.length
            ? ctx.securityReport.findings
                .slice(0, 12)
                .map(
                  (f) =>
                    `- **[${f.severity}] \`${f.code}\`** at \`${f.path ? `${f.path}${f.line ? `:${f.line}` : ''}` : 'project'}\` — ${f.message}`,
                )
            : ['No UI, accessibility, or security issues found.']),
        ].join('\n'),
      aiFixPrompt:
        bd?.aiFixPrompt ||
        buildDeduplicatedAiFixList({
          projectLabel,
          score: ctx.securityReport.score,
          findings: ctx.securityReport.findings,
          designSystemLock: ctx.designSystemLock,
        }).aiFixPrompt,
      notice: ctx.gitMissingNotice ?? null,
    };
  } else if (activeRecipeId === 'branch-visual-diff') {
    const bd = ctx.branchDiff;
    recipeOutput = {
      kind: 'branch-visual-diff',
      gitRequired: ctx.visualDiff.status === 'git-required',
      notice: ctx.gitMissingNotice ?? null,
      comparisonLabel: bd?.comparisonLabel ?? `Branch diff (${projectLabel})`,
      baseRef: baseRef || ctx.gitState?.defaultBase || 'main',
      branch: ctx.gitState?.branch ?? null,
      beforeScore: bd?.delta?.beforeScore ?? ctx.securityReport.score,
      afterScore: bd?.delta?.afterScore ?? ctx.securityReport.score,
      scoreDelta: bd?.delta?.scoreDelta ?? 0,
      introducedCount: bd?.delta?.introducedCount ?? 0,
      resolvedCount: bd?.delta?.resolvedCount ?? 0,
      maxMismatchPercentage: ctx.visualDiff.maxMismatchPercentage,
      totalBoundingBoxes: ctx.visualDiff.totalBoundingBoxes,
      layoutShifts: bd?.delta?.layoutShifts ?? [],
      aiFixPrompt: bd?.aiFixPrompt ?? '',
      prProofMarkdown: bd?.prProofMarkdown ?? '',
    };
  } else if (activeRecipeId === 'pre-push-guardrail') {
    recipeOutput = buildPrePushGuardrailReport({
      securityReport: ctx.securityReport,
      designSystemLock: ctx.designSystemLock,
      minScore,
      durationMs: totalDurationMs,
    });
  } else if (activeRecipeId === 'multi-route-dev-audit') {
    const live = ctx.livePlaywrightReport;
    recipeOutput = {
      kind: 'multi-route-dev-audit',
      devServerDetected: Boolean(ctx.devServerUrl),
      devServerUrl: ctx.devServerUrl,
      probedPorts: [3000, 5173, 4321, 3001],
      notice: ctx.devServerUrl
        ? null
        : ctx.devServerMissingNotice ||
          'No running local dev server detected on ports 3000/5173/4321/3001 — start your dev server (e.g. `npm run dev`) and click Run now again',
      routes: effectiveRoutes,
      perRoute: (live?.perRoute ?? []).map((pr) => ({
        route: pr.route,
        url: pr.url,
        overflowCount: (pr.states ?? []).filter((s) => s.overflow).length,
        contrastFailureCount: pr.renderedContrast?.failures?.length ?? 0,
        a11yIssueCount: pr.accessibility?.issues?.length ?? 0,
        states: (pr.states ?? []).map((s) => ({
          name: s.name,
          width: s.width,
          overflow: Boolean(s.overflow),
        })),
        screenshots: (pr.screenshots ?? []).map((s) => ({
          name: s.name,
          viewportName: s.viewportName ?? s.name,
          route: s.route ?? pr.route,
        })),
      })),
      renderedContrast: live?.renderedContrast ?? null,
      accessibility: live?.accessibility ?? null,
    };
  } else if (activeRecipeId === 'figma-to-code-check') {
    const figmaInfo = ctx.figmaCheck ?? {
      figmaUrl: null,
      figmaFileKey: null,
      figmaNodeId: null,
      designGuide: projectRules?.designGuide ?? null,
      ...(await inspectProjectDesignTokens(absProject)),
    };
    const contrastFindings = (ctx.securityReport.findings ?? []).filter(
      (f) =>
        f.category === 'accessibility' ||
        /contrast|wcag|color|a11y/i.test(`${f.code ?? ''} ${f.message ?? ''}`),
    );
    const tokenViolations = ctx.designSystemLock?.violations ?? [];
    const configured = Boolean(
      figmaInfo.figmaFileKey || (figmaInfo.tokenSources?.length ?? 0) > 0 || figmaInfo.designGuide,
    );
    recipeOutput = {
      kind: 'figma-to-code-check',
      configured,
      needsSetupPrompt: !figmaInfo.figmaFileKey && (figmaInfo.tokenSources?.length ?? 0) === 0,
      figmaUrl: figmaInfo.figmaUrl ?? null,
      figmaFileKey: figmaInfo.figmaFileKey ?? null,
      designGuide: figmaInfo.designGuide ?? null,
      tokenSources: figmaInfo.tokenSources ?? [],
      cssVariableCount: figmaInfo.cssVariableCount ?? 0,
      tailwindTokenCount: figmaInfo.tailwindTokenCount ?? 0,
      hasAtTheme: Boolean(figmaInfo.hasAtTheme),
      contrastFindings: contrastFindings.slice(0, 15).map((f) => ({
        severity: f.severity,
        code: f.code,
        location: f.path ? `${f.path}${f.line ? `:${f.line}` : ''}` : 'project',
        message: f.message,
        action: f.action ?? '',
      })),
      tokenViolations: tokenViolations.slice(0, 15),
    };
  } else if (activeRecipeId === 'ai-fix-loop') {
    recipeOutput = buildDeduplicatedAiFixList({
      projectLabel,
      score: ctx.securityReport.score,
      findings: ctx.securityReport.findings,
      designSystemLock: ctx.designSystemLock,
    });
  }

  const summaryText = ctx.cancelled
    ? `${recipeName} · Cancelled`
    : skipSecurityBecauseNoDevServer
      ? `${recipeName} · No local dev server running`
      : `${recipeName} · ${verdict.label} · ${verdict.summary}`;

  const topFindingsForHistory = (ctx.securityReport.findings ?? []).slice(0, 6).map((f) => ({
    severity: f.severity,
    code: f.code,
    path: f.path ?? null,
    line: f.line ?? null,
    message: f.message,
    action: f.action ?? '',
  }));
  const runFixPrompt =
    recipeOutput?.aiFixPrompt ||
    buildDeduplicatedAiFixList({
      projectLabel,
      score: ctx.securityReport.score,
      findings: ctx.securityReport.findings,
      designSystemLock: ctx.designSystemLock,
    }).aiFixPrompt;

  let historyRecord = null;
  let history = { runs: [], trend: null };
  if (persistHistory && stateDir && !ctx.cancelled) {
    historyRecord = await recordWorkflowRun({
      stateDir,
      storageMode,
      run: {
        runId,
        project: absProject,
        recipeId: recipe?.id ?? 'custom',
        recipeName,
        profile: focusProfile,
        score: ctx.securityReport.score,
        findingsCount: ctx.securityReport.findings.length,
        gatePassed,
        status: verdict.status,
        durationMs: totalDurationMs,
        executedAt,
        summary: summaryText,
        steps: orderedSteps,
        verdict: {
          status: verdict.status,
          label: verdict.label,
          summary: verdict.summary,
          counts: verdict.counts,
        },
        counts: verdict.counts,
        topFindings: topFindingsForHistory,
        aiFixPrompt: runFixPrompt,
      },
    }).catch(() => null);
    history = await listWorkflowRuns({
      stateDir,
      project: absProject,
      limit: 12,
      storageMode,
    }).catch(() => ({
      runs: [],
      trend: null,
    }));
  }

  const pipelineResult = {
    runId,
    recipeId: recipe?.id ?? 'custom',
    recipeName,
    ...(recipe?.isCustom ? { isCustomRecipe: true } : {}),
    executedAt,
    totalDurationMs,
    project: absProject,
    profile: focusProfile,
    routes: effectiveRoutes,
    gatePassed,
    cancelled: Boolean(ctx.cancelled),
    status: ctx.cancelled ? 'cancelled' : gatePassed ? 'passed' : 'failed',
    verdict,
    minScoreThreshold: minScore,
    parallelStages,
    steps: orderedSteps,
    nodeResults,
    designSystemLock: ctx.designSystemLock,
    visualDiff: ctx.visualDiff,
    branchDiff: ctx.branchDiff
      ? {
          mode: ctx.branchDiff.mode,
          comparisonLabel: ctx.branchDiff.comparisonLabel,
          delta: ctx.branchDiff.delta,
          aiFixPrompt: ctx.branchDiff.aiFixPrompt,
          prProofMarkdown: ctx.branchDiff.prProofMarkdown,
        }
      : null,
    ...(ctx.exportedReport ? { exportedReport: ctx.exportedReport } : {}),
    ...(ctx.deployReadiness ? { deployReadiness: ctx.deployReadiness } : {}),
    recipeOutput,
    securityReport: ctx.securityReport,
    enabledConnectors,
    historyDelta: historyRecord,
    runHistory: history.runs,
    runTrend: history.trend,
  };

  emitProgress({
    type: ctx.cancelled ? 'cancelled' : 'done',
    status: pipelineResult.status,
    gatePassed,
    totalDurationMs,
  });

  if (ctx.branchDiff?._viewportBuffers) {
    Object.defineProperty(pipelineResult, '_viewportBuffers', {
      value: ctx.branchDiff._viewportBuffers,
      enumerable: false,
    });
  }
  if (ctx.livePlaywrightReport?.screenshots?.length) {
    Object.defineProperty(pipelineResult, '_liveScreenshots', {
      value: ctx.livePlaywrightReport.screenshots.map((s) => ({
        name: s.name,
        route: s.route ?? '/',
        path: s.path,
      })),
      enumerable: false,
    });
  }

  return pipelineResult;
}
