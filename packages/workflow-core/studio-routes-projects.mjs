/** Domain routes: project selection, inspection, preview, starter creation, `.ui-workflow.json` rules, context & references. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { readImageDimensions } from './reference-regions.mjs';
import {
  inspectProjectSetup,
  importWebsiteSnapshot,
  readConnectorSettings,
} from './studio-settings.mjs';
import { inspectSetupModules } from './setup-modules.mjs';
import { checkReactProject, installReactDependencies } from './declared-checks.mjs';
import { inspectReactProject } from './react-vite.mjs';
import { createProject } from './project-starter.mjs';
import { inspectProject, sha256 } from './index.mjs';
import { immutableFile, jsonArtifact, readBounded, readJson } from './run-files.mjs';
import {
  NON_IGNORABLE_SECURITY_CHECKS,
  addIgnoreRuleToProjectRules,
  readProjectRules,
  removeIgnoreRuleFromProjectRules,
  validateProjectRules,
  writeProjectRules,
} from './project-rules.mjs';
import { detectSecurityToolchain } from './security-workflow.mjs';
import {
  comparePngVisualDiff,
  compareVisualDiff,
  verifyDesignSystemProposal,
} from './visual-diff.mjs';
import {
  WORKFLOW_RECIPES,
  executeWorkflowPipeline,
  generateWorkflowGithubActionYaml,
  listAllWorkflowRecipes,
  listWorkflowRuns,
} from './workflow-runner.mjs';
import {
  detectLoopbackDevServer,
  inspectGitState,
  listVisualBaselines,
  runVisualDiff,
  saveVisualBaseline,
} from './visual-baseline.mjs';
import { detectProjectRemoteAndDeploy, findLatestVercelPreview } from './project-autodetect.mjs';
import { detectBrowserRuntime } from './layout-capture.mjs';
import { detectProjectStackAndRoutes } from './project-init.mjs';
import { recommendProjectStackAndUi } from './project-analysis.mjs';
import { MIME, body, json, startStaticPreviewServer } from './studio-http.mjs';
import { sourceDiagnostics } from './safe-diagnostics.mjs';

const IMAGE_TYPES = new Set(['png', 'jpg', 'jpeg', 'webp', 'avif']);
const visualDiffAssets = new Map();
const MAX_VISUAL_DIFF_ASSETS = 64;
const workflowExecutions = new Map();
const MAX_WORKFLOW_EXECUTIONS = 32;

function pruneWorkflowExecutions() {
  while (workflowExecutions.size > MAX_WORKFLOW_EXECUTIONS) {
    const oldestKey = workflowExecutions.keys().next().value;
    if (!oldestKey) break;
    workflowExecutions.delete(oldestKey);
  }
}

async function hydrateWorkflowExecutionResult(result) {
  if (!result || typeof result !== 'object') return result;
  if (
    Array.isArray(result._viewportBuffers) &&
    result._viewportBuffers.length > 0 &&
    result.visualDiff?.viewports
  ) {
    const bufferMap = new Map(result._viewportBuffers.map((entry) => [entry.name, entry]));
    result.visualDiff = {
      ...result.visualDiff,
      viewports: result.visualDiff.viewports.map((vp) => {
        const bufs = bufferMap.get(vp.name);
        return {
          ...vp,
          beforeUrl: bufs?.beforeBytes
            ? storeVisualDiffAsset(bufs.beforeBytes)
            : vp.beforeUrl || '',
          afterUrl: bufs?.afterBytes ? storeVisualDiffAsset(bufs.afterBytes) : vp.afterUrl || '',
        };
      }),
    };
  }
  if (
    Array.isArray(result._liveScreenshots) &&
    result._liveScreenshots.length > 0 &&
    result.recipeOutput?.kind === 'multi-route-dev-audit' &&
    Array.isArray(result.recipeOutput.perRoute)
  ) {
    const shotUrlByName = new Map();
    for (const shot of result._liveScreenshots) {
      if (!shot?.name || !shot?.path) continue;
      try {
        const bytes = await readBounded(shot.path, 12 * 1024 * 1024);
        shotUrlByName.set(shot.name, storeVisualDiffAsset(bytes));
      } catch {
        // Ignore unreadable screenshot
      }
    }
    result.recipeOutput = {
      ...result.recipeOutput,
      perRoute: result.recipeOutput.perRoute.map((pr) => ({
        ...pr,
        screenshots: (pr.screenshots ?? []).map((s) => ({
          ...s,
          imageUrl: shotUrlByName.get(s.name) ?? '',
        })),
      })),
    };
  }
  return result;
}

function storeVisualDiffAsset(bytes) {
  const token = randomUUID();
  visualDiffAssets.set(token, bytes);
  if (visualDiffAssets.size > MAX_VISUAL_DIFF_ASSETS) {
    const oldest = visualDiffAssets.keys().next().value;
    if (oldest) visualDiffAssets.delete(oldest);
  }
  return `/api/visual-diff/asset/${token}`;
}

async function resolveWorkflowTargetDir(projectCandidate, hubRoot, publicDir) {
  if (
    typeof projectCandidate === 'string' &&
    projectCandidate.trim() &&
    path.isAbsolute(projectCandidate) &&
    !/[\x00-\x1f]/.test(projectCandidate)
  ) {
    try {
      const st = await fs.stat(projectCandidate);
      if (st.isDirectory()) {
        return { targetProject: path.resolve(projectCandidate), isDemoFallback: false };
      }
    } catch {
      // Fall back to default target below
    }
  }
  for (const fallback of [
    path.join(hubRoot, 'examples', 'workflow-demo'),
    path.join(process.cwd(), 'examples', 'workflow-demo'),
    publicDir,
  ]) {
    if (!fallback) continue;
    try {
      const st = await fs.stat(fallback);
      if (st.isDirectory()) {
        return { targetProject: path.resolve(fallback), isDemoFallback: true };
      }
    } catch {
      // Try next fallback
    }
  }
  return { targetProject: path.resolve(hubRoot), isDemoFallback: true };
}

const DEFAULT_WORKFLOW_RULES = Object.freeze({
  version: 1,
  pinnedSkills: ['impeccable', 'security-review', 'coderabbit-code-review'],
  mustPreserve: ['header', 'nav', 'main'],
  designGuide: 'impeccable',
  includeDirs: ['src', 'app', 'components'],
  routes: ['/'],
  framework: 'auto',
  ignoreChecks: [],
  ignoreSelectors: [],
  interactions: ['Verify primary CTA focus and click state', 'Check responsive navigation layout'],
});

const HUB_SKILL_CATALOG = Object.freeze([
  { id: 'impeccable', label: 'Impeccable UI Craft', category: 'design' },
  { id: 'hallmark', label: 'Hallmark Art Direction', category: 'design' },
  { id: 'website-quality', label: 'Website Quality & Speed', category: 'quality' },
  { id: 'security-review', label: 'Safety & Code Review', category: 'security' },
  { id: 'coderabbit-code-review', label: 'Code Review Checklist', category: 'security' },
  { id: 'coderabbit-autofix', label: 'Automated Fix Suggestions', category: 'security' },
  {
    id: 'vercel-react-best-practices',
    label: 'React & Next.js Best Practices',
    category: 'framework',
  },
  { id: 'web-design-guidelines', label: 'Web Design & Accessibility', category: 'accessibility' },
]);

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
  if (typeof layout?.reportPath === 'string') {
    const resolved = path.resolve(layout.reportPath);
    const base = path.resolve(stateDir);
    if (
      process.platform === 'win32'
        ? resolved.toLowerCase().startsWith(base.toLowerCase())
        : resolved.startsWith(base)
    ) {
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
          ? `${viewports.length} viewport(s) compared (0% perceptual diff).`
          : `${viewports.length} viewport(s) compared · max ${maxMismatchPercentage}% pixel shift across ${totalBoundingBoxes} bounding box(es).`,
  };
}

const ALLOWED_CUSTOM_KINDS = new Set([
  'figma',
  'playwright',
  'seo',
  'graphify',
  'a11y',
  'git',
  'references',
  'custom',
]);
const ALLOWED_CUSTOM_STAGES = new Set(['before-ai', 'after-ai', 'delivery']);
const REMOVABLE_CORE_NODES = new Set([
  'node-context',
  'node-scope',
  'node-visual-qa',
  'node-security-gate',
]);

function sanitizeCustomNodes(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const raw of list.slice(0, 12)) {
    if (!raw || typeof raw !== 'object') continue;
    const id = String(raw.id ?? '')
      .trim()
      .replace(/[^a-zA-Z0-9_-]/g, '')
      .slice(0, 48);
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const kind = ALLOWED_CUSTOM_KINDS.has(raw.kind) ? raw.kind : 'custom';
    const stage = ALLOWED_CUSTOM_STAGES.has(raw.stage)
      ? raw.stage
      : kind === 'figma' || kind === 'references'
        ? 'before-ai'
        : kind === 'git'
          ? 'delivery'
          : 'after-ai';
    const title =
      String(raw.title ?? 'Custom Step')
        .trim()
        .slice(0, 64) || 'Custom Step';
    const subtitle = String(raw.subtitle ?? '')
      .trim()
      .slice(0, 120);
    const rawCfg = raw.config && typeof raw.config === 'object' ? raw.config : {};
    const config = {
      ...(typeof rawCfg.figmaUrl === 'string'
        ? { figmaUrl: rawCfg.figmaUrl.trim().slice(0, 300) }
        : {}),
      ...(typeof rawCfg.figmaMode === 'string'
        ? { figmaMode: rawCfg.figmaMode.trim().slice(0, 40) }
        : {}),
      ...(Array.isArray(rawCfg.viewports)
        ? {
            viewports: rawCfg.viewports
              .map((v) => String(v).trim().slice(0, 24))
              .filter(Boolean)
              .slice(0, 4),
          }
        : {}),
      ...(typeof rawCfg.branchPrefix === 'string'
        ? { branchPrefix: rawCfg.branchPrefix.trim().slice(0, 40) }
        : {}),
      ...(typeof rawCfg.notes === 'string' ? { notes: rawCfg.notes.trim().slice(0, 400) } : {}),
    };
    out.push({
      id,
      kind,
      stage,
      title,
      subtitle,
      enabled: raw.enabled !== false,
      ...(typeof raw.connectorId === 'string' ? { connectorId: raw.connectorId.slice(0, 32) } : {}),
      ...(typeof raw.moduleId === 'string' ? { moduleId: raw.moduleId.slice(0, 32) } : {}),
      config,
    });
  }
  return out;
}

function sanitizeHiddenCoreNodes(list) {
  if (!Array.isArray(list)) return [];
  return Array.from(new Set(list.filter((id) => REMOVABLE_CORE_NODES.has(id))));
}

function sanitizeSavedWorkflows(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  const seen = new Set();
  for (const raw of list.slice(0, 12)) {
    if (!raw || typeof raw !== 'object') continue;
    const id = String(raw.id ?? '')
      .trim()
      .replace(/[^a-zA-Z0-9_-]/g, '')
      .slice(0, 48);
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const name =
      String(raw.name ?? 'Custom Workflow')
        .trim()
        .slice(0, 64) || 'Custom Workflow';
    const profile = ['ui', 'audit', 'seo', 'ai-search', 'architecture'].includes(raw.profile)
      ? raw.profile
      : 'ui';
    out.push({
      id,
      name,
      profile,
      customNodes: sanitizeCustomNodes(raw.customNodes),
      hiddenCoreNodes: sanitizeHiddenCoreNodes(raw.hiddenCoreNodes),
      enabledNodes:
        raw.enabledNodes && typeof raw.enabledNodes === 'object' ? raw.enabledNodes : {},
      positions: raw.positions && typeof raw.positions === 'object' ? raw.positions : {},
      updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : new Date().toISOString(),
    });
  }
  return out;
}

async function collectWorkflowIntegrations({ hubRoot, stateDir }) {
  const [setupInfo, connectorInfo] = await Promise.all([
    inspectSetupModules({ hubRoot, stateDir }).catch(() => ({ modules: [] })),
    readConnectorSettings({ stateDir }).catch(() => ({ externalConnectors: [] })),
  ]);
  const modules = Array.isArray(setupInfo?.modules)
    ? setupInfo.modules.map((m) => ({
        id: m.id,
        name: m.name,
        installed: Boolean(m.installed),
        summary: m.summary ?? '',
      }))
    : [];
  const connectors = Array.isArray(connectorInfo?.externalConnectors)
    ? connectorInfo.externalConnectors.map((c) => ({
        id: c.id,
        name: c.name,
        status: c.status,
        endpointUrl: c.endpointUrl ?? '',
        accountLabel: c.accountLabel ?? '',
      }))
    : [];
  return { modules, connectors };
}

function buildN8nGraphModel({
  rules,
  toolchain,
  canvasState,
  project,
  isDemoFallback,
  rulesExist,
  integrations = { modules: [], connectors: [] },
}) {
  const savedPositions = canvasState?.positions ?? {};
  const enabledMap = canvasState?.enabledNodes ?? {};
  const profile = canvasState?.profile ?? 'ui';
  const minScoreThreshold = Number(canvasState?.minScoreThreshold) || 72;
  const maxOutputTokens = Number(canvasState?.maxOutputTokens) || 16384;
  const maxCostUsd = Number(canvasState?.maxCostUsd) || 0.25;
  const strictDesignSystem =
    typeof canvasState?.strictDesignSystem === 'boolean'
      ? canvasState.strictDesignSystem
      : rules.designGuide === 'project';
  const visualDiffThreshold = Number.isFinite(Number(canvasState?.visualDiffThreshold))
    ? Math.max(0.02, Math.min(0.4, Number(canvasState.visualDiffThreshold)))
    : 0.1;
  const readyScanners = toolchain.scanners.filter((s) => s.status === 'ready').map((s) => s.id);

  const isNonVisualProfile = profile !== 'ui';
  const nodes = [
    {
      id: 'node-intake',
      type: 'trigger',
      category: '1 · Read Project',
      title: 'Read project files',
      subtitle: 'Finds your files, framework, and pages to check.',
      position: savedPositions['node-intake'] ?? { x: 48, y: 180 },
      enabled: true,
      locked: true,
      status: 'ready',
      metrics: [
        { label: 'Config', value: rulesExist ? '.ui-workflow.json' : 'Studio defaults' },
        { label: 'Pages', value: `${(rules.routes ?? ['/']).length} page(s)` },
      ],
      config: {
        framework: rules.framework ?? 'auto',
        profile,
        routes: rules.routes ?? ['/'],
        previewCommand: rules.previewCommand ?? '',
      },
    },
    {
      id: 'node-context',
      type: 'context',
      category: '1 · Read Project',
      title: 'Design direction',
      subtitle: isNonVisualProfile
        ? 'Skipped — only used when redesigning UI.'
        : 'Loads your chosen visual style and design guides.',
      position: savedPositions['node-context'] ?? { x: 350, y: 80 },
      enabled: isNonVisualProfile ? false : enabledMap['node-context'] !== false,
      locked: false,
      status: 'ready',
      metrics: [
        {
          label: 'Style',
          value: isNonVisualProfile ? 'Skipped' : rules.designGuide || 'impeccable',
        },
        { label: 'Guides', value: `${(rules.pinnedSkills ?? []).length}` },
      ],
      config: {
        designGuide: rules.designGuide ?? 'impeccable',
        pinnedSkills: rules.pinnedSkills ?? [],
      },
    },
    {
      id: 'node-scope',
      type: 'guardrail',
      category: '1 · Read Project',
      title: 'Folders & rules',
      subtitle: 'Sets which folders to scan and what must stay working.',
      position: savedPositions['node-scope'] ?? { x: 350, y: 290 },
      enabled: enabledMap['node-scope'] !== false,
      locked: false,
      status: 'ready',
      metrics: [
        { label: 'Folders', value: (rules.includeDirs ?? []).join(', ') || 'Auto' },
        { label: 'Keep working', value: `${(rules.mustPreserve ?? []).length} item(s)` },
      ],
      config: {
        includeDirs: rules.includeDirs ?? [],
        mustPreserve: rules.mustPreserve ?? [],
        ignoreSelectors: rules.ignoreSelectors ?? [],
      },
    },
    {
      id: 'node-engine',
      type: 'agent',
      category: '2 · Run Checks',
      title: 'AI fix handoff',
      subtitle: 'Optional AI limits — local checks run free with no API key.',
      position: savedPositions['node-engine'] ?? { x: 660, y: 180 },
      enabled: true,
      locked: true,
      status: 'ready',
      metrics: [{ label: 'Budget cap', value: `$${maxCostUsd.toFixed(2)}` }],
      config: {
        maxOutputTokens,
        maxCostUsd,
      },
    },
    {
      id: 'node-visual-qa',
      type: 'verification',
      category: '2 · Run Checks',
      title: 'Check layout & screenshots',
      subtitle: 'Checks mobile fit, screenshots, and reusable components.',
      position: savedPositions['node-visual-qa'] ?? { x: 970, y: 80 },
      enabled: enabledMap['node-visual-qa'] !== false,
      locked: false,
      status: 'ready',
      metrics: [
        { label: 'Components', value: strictDesignSystem ? 'Strict' : 'Standard' },
        { label: 'Diff tolerance', value: `${(visualDiffThreshold * 100).toFixed(0)}%` },
      ],
      config: {
        interactions: rules.interactions ?? [],
        ignoreChecks: rules.ignoreChecks ?? [],
        strictDesignSystem,
        visualDiffThreshold,
      },
    },
    {
      id: 'node-security-gate',
      type: 'security',
      category: '2 · Run Checks',
      title: 'Check safety & secrets',
      subtitle: 'Scans for leaked keys, unsafe scripts, and accessibility bugs.',
      position: savedPositions['node-security-gate'] ?? { x: 970, y: 290 },
      enabled: enabledMap['node-security-gate'] !== false,
      locked: false,
      status: 'ready',
      metrics: [{ label: 'Checks', value: `${readyScanners.length} ready` }],
      config: {
        minScoreThreshold,
        scanners: readyScanners,
        nonIgnorableChecks: Array.from(NON_IGNORABLE_SECURITY_CHECKS),
      },
    },
    {
      id: 'node-delivery',
      type: 'output',
      category: '3 · Summary & Next Steps',
      title: 'Prepare report & fix list',
      subtitle: 'Builds your summary, AI fix prompt, and PR checklist.',
      position: savedPositions['node-delivery'] ?? { x: 1280, y: 180 },
      enabled: true,
      locked: true,
      status: 'ready',
      metrics: [
        { label: 'Mode', value: 'Review before Apply' },
        { label: 'Project', value: isDemoFallback ? 'Sample project' : path.basename(project) },
      ],
      config: {
        atomicJournal: true,
        gitBranchExport: true,
      },
    },
  ];

  const edges = [
    { id: 'e-intake-context', source: 'node-intake', target: 'node-context', label: 'style' },
    { id: 'e-intake-scope', source: 'node-intake', target: 'node-scope', label: 'files' },
    { id: 'e-context-engine', source: 'node-context', target: 'node-engine', label: 'guide' },
    { id: 'e-scope-engine', source: 'node-scope', target: 'node-engine', label: 'rules' },
    { id: 'e-engine-visual', source: 'node-engine', target: 'node-visual-qa', label: 'preview' },
    {
      id: 'e-engine-security',
      source: 'node-engine',
      target: 'node-security-gate',
      label: 'code',
    },
    {
      id: 'e-visual-delivery',
      source: 'node-visual-qa',
      target: 'node-delivery',
      label: 'visual',
    },
    {
      id: 'e-security-delivery',
      source: 'node-security-gate',
      target: 'node-delivery',
      label: 'audit',
    },
  ];

  return {
    apiVersion: 1,
    project,
    isDemoFallback,
    rulesExist,
    rules,
    canvasState: {
      profile,
      minScoreThreshold,
      maxOutputTokens,
      maxCostUsd,
      strictDesignSystem,
      visualDiffThreshold,
      positions: {
        ...Object.fromEntries(nodes.map((n) => [n.id, n.position])),
        ...savedPositions,
      },
      enabledNodes: Object.fromEntries(nodes.map((n) => [n.id, n.enabled])),
      customNodes: sanitizeCustomNodes(canvasState?.customNodes),
      hiddenCoreNodes: sanitizeHiddenCoreNodes(canvasState?.hiddenCoreNodes),
      activeWorkflowId:
        typeof canvasState?.activeWorkflowId === 'string'
          ? canvasState.activeWorkflowId
          : 'default',
      savedWorkflows: sanitizeSavedWorkflows(canvasState?.savedWorkflows),
    },
    nodes,
    edges,
    integrations,
    hubCatalog: {
      skills: HUB_SKILL_CATALOG,
      frameworks: ['auto', 'static-html', 'react-vite', 'nextjs-app', 'nextjs-pages'],
      profiles: ['ui', 'audit', 'seo', 'ai-search', 'architecture'],
      designGuides: ['impeccable', 'hallmark', 'project'],
      nonIgnorableChecks: Array.from(NON_IGNORABLE_SECURITY_CHECKS),
    },
    toolchain,
  };
}

export async function handleProjectRoutes({
  req,
  res,
  url,
  route,
  origin,
  stateDir,
  hubRoot,
  defaultProject = null,
  publicDir,
  workspace,
  selectFolder,
  folders,
  references,
  selections,
  uploads,
  isImage,
  activeSseStreams,
  getSourcePreviewServer,
  setSourcePreviewServer,
}) {
  if (req.method === 'POST' && route === '/api/select-folder') {
    const input = await body(req, 8192);
    if (
      input.initialPath !== undefined &&
      (typeof input.initialPath !== 'string' ||
        input.initialPath.length > 1000 ||
        /[\x00-\x1f]/.test(input.initialPath))
    )
      throw Error('Invalid initial folder');
    const disconnected = new AbortController(),
      closed = () => {
        if (!res.writableEnded) disconnected.abort();
      };
    res.once('close', closed);
    try {
      let result;
      try {
        result = await selectFolder({
          stateDir,
          initialPath: input.initialPath ?? '',
          signal: AbortSignal.any([folders.signal, disconnected.signal]),
        });
      } catch (pickerError) {
        if (
          pickerError?.code === 'native-platform' ||
          pickerError?.code === 'native-picker-unavailable'
        ) {
          result = {
            path: null,
            cancelled: false,
            fallbackRequired: true,
            reason:
              pickerError.message ||
              'No graphical folder picker is available on this host. Paste your project folder path below.',
          };
        } else {
          throw pickerError;
        }
      }
      json(res, result);
    } finally {
      res.off('close', closed);
    }
    return true;
  }
  if (req.method === 'POST' && route === '/api/workspace/inspect') {
    const input = await body(req, 4096);
    const { isOsSystemDir } = await import('./studio-server.mjs');
    if (typeof input?.project === 'string' && isOsSystemDir(input.project)) {
      throw Object.assign(
        new Error('That looks like a system folder. Choose a web project folder instead.'),
        { status: 400 },
      );
    }
    json(res, await workspace.inspect(input.project));
    return true;
  }
  if (req.method === 'POST' && route === '/api/workspace/create-project') {
    const input = await body(req, 4096);
    json(res, await createProject(input, { hubRoot, stateDir, publicDir }));
    return true;
  }
  if (req.method === 'POST' && route === '/api/workspace/try-sample') {
    const input = await body(req, 4096);
    if (input.approved !== true) {
      throw Object.assign(
        new Error('Explicit approval is required before creating a disposable sample copy.'),
        { status: 403 },
      );
    }
    const targetName = 'sample-demo-' + randomUUID().slice(0, 8);
    const demoSource = path.join(hubRoot, 'examples', 'workflow-demo');
    let projectPath;
    try {
      await fs.access(path.join(demoSource, 'index.html'));
      const receipt = await importWebsiteSnapshot(
        { sourcePath: demoSource, targetName, approved: true },
        { hubRoot, stateDir },
      );
      projectPath = receipt.project;
    } catch {
      const workDir = path.join(hubRoot, 'work');
      await fs.mkdir(workDir, { recursive: true });
      const created = await createProject(
        { parentPath: workDir, name: targetName, approved: true, template: 'static' },
        { hubRoot, stateDir, publicDir },
      );
      projectPath = created.project;
    }
    const inspection = await workspace.inspect(projectPath);
    json(res, { project: projectPath, inspection });
    return true;
  }
  if (req.method === 'POST' && route === '/api/workspace/install-dependencies') {
    const input = await body(req, 4096);
    if (input.approved !== true) {
      throw Object.assign(
        new Error('Explicit approval is required before installing project dependencies.'),
        { status: 403 },
      );
    }
    const setup = await inspectProjectSetup(input.project);
    if (setup.adapter !== 'react-vite-v1') {
      throw new Error('Dependency installation is only supported for React/Vite/Next projects.');
    }
    const dependencies = await installReactDependencies({
      project: setup.project,
      approved: true,
    });
    const inspection = await workspace.inspect(setup.project);
    json(res, { project: setup.project, dependencies, inspection });
    return true;
  }
  if (req.method === 'POST' && route === '/api/inspect-project') {
    const input = await body(req, 8192);
    json(res, await inspectProjectSetup(input.project));
    return true;
  }
  if (req.method === 'GET' && route === '/api/project-rules') {
    const projectParam = url.searchParams.get('project');
    const loaded = await readProjectRules(projectParam);
    json(res, { apiVersion: 1, ...loaded });
    return true;
  }
  if (req.method === 'POST' && route === '/api/project-rules/import') {
    const input = await body(req, 40 * 1024);
    if (input.rules !== undefined) {
      const safeProject =
        typeof input.project === 'string' &&
        path.isAbsolute(input.project) &&
        !/[\x00-\x1f]/.test(input.project)
          ? path.resolve(input.project)
          : '';
      const rules = validateProjectRules(input.rules);
      json(res, {
        apiVersion: 1,
        exists: true,
        path: safeProject ? path.join(safeProject, '.ui-workflow.json') : '.ui-workflow.json',
        project: safeProject,
        rules,
        sha256: null,
      });
      return true;
    }
    const loaded = await readProjectRules(input.project);
    json(res, { apiVersion: 1, ...loaded });
    return true;
  }
  if (req.method === 'POST' && route === '/api/project-rules/export') {
    const input = await body(req, 40 * 1024);
    const written = await writeProjectRules(input.project, input.rules, {
      approved: input.approved === true,
    });
    json(res, { apiVersion: 1, ...written });
    return true;
  }
  if (req.method === 'POST' && route === '/api/projects/ignore-finding') {
    const input = await body(req, 16 * 1024);
    const { targetProject, isDemoFallback } = await resolveWorkflowTargetDir(
      input.project,
      hubRoot,
      publicDir,
    );
    if (isDemoFallback && !input.project) {
      throw Object.assign(new Error('Select a project folder before ignoring a finding.'), {
        status: 400,
      });
    }
    const targetDir =
      typeof input.project === 'string' && path.isAbsolute(input.project)
        ? path.resolve(input.project)
        : targetProject;
    const rulePayload = {
      code: typeof input.code === 'string' ? input.code : null,
      file: typeof input.file === 'string' ? input.file : null,
      selector: typeof input.selector === 'string' ? input.selector : null,
      reason: typeof input.reason === 'string' ? input.reason : null,
    };
    const updated =
      input.remove === true
        ? await removeIgnoreRuleFromProjectRules(targetDir, rulePayload, { approved: true })
        : await addIgnoreRuleToProjectRules(targetDir, rulePayload, { approved: true });
    json(res, {
      apiVersion: 1,
      ok: true,
      project: targetDir,
      ...updated,
    });
    return true;
  }
  if (req.method === 'GET' && route === '/api/workflow-graph') {
    const projectParam = url.searchParams.get('project') ?? '';
    const { targetProject, isDemoFallback } = await resolveWorkflowTargetDir(
      projectParam,
      hubRoot,
      publicDir,
    );
    const [loaded, setupInfo, history] = await Promise.all([
      readProjectRules(targetProject).catch(() => ({
        exists: false,
        rules: null,
      })),
      inspectProjectSetup(targetProject).catch(() => null),
      listWorkflowRuns({ stateDir, project: targetProject, limit: 12 }).catch(() => ({
        runs: [],
        trend: null,
      })),
    ]);
    const canvasFile = path.join(stateDir, 'workflow-visualizer-state.json');
    const savedCanvas = await readJson(canvasFile).catch(() => null);
    const effectiveRules = loaded.rules ?? savedCanvas?.draftRules ?? DEFAULT_WORKFLOW_RULES;
    const toolchain = detectSecurityToolchain({ hubRoot });
    const integrations = await collectWorkflowIntegrations({ hubRoot, stateDir });
    const detectedStack =
      setupInfo?.detectedModules?.framework === 'nextjs-app'
        ? 'Next.js App'
        : setupInfo?.detectedModules?.framework === 'nextjs-pages'
          ? 'Next.js Pages'
          : setupInfo?.adapter === 'react-vite-v1'
            ? 'React / Vite'
            : setupInfo
              ? 'Static HTML'
              : 'Auto-detect';
    json(res, {
      ...buildN8nGraphModel({
        rules: effectiveRules,
        toolchain,
        canvasState: savedCanvas,
        project: targetProject,
        isDemoFallback,
        rulesExist: Boolean(loaded.exists),
        integrations,
      }),
      detectedStack,
      recipes: listAllWorkflowRecipes(loaded.rules ?? null),
      runHistory: history.runs,
      runTrend: history.trend,
    });
    return true;
  }
  if (req.method === 'GET' && route === '/api/workflow-graph/history') {
    const projectParam = url.searchParams.get('project') ?? '';
    const limit = Number(url.searchParams.get('limit') ?? 15);
    const { targetProject } = await resolveWorkflowTargetDir(projectParam, hubRoot, publicDir);
    const history = await listWorkflowRuns({ stateDir, project: targetProject, limit });
    json(res, { project: targetProject, ...history });
    return true;
  }
  if (req.method === 'POST' && route === '/api/workflow-graph/export-yaml') {
    const input = await body(req, 32 * 1024);
    const { targetProject, isDemoFallback } = await resolveWorkflowTargetDir(
      input.project,
      hubRoot,
      publicDir,
    );
    const loaded = await readProjectRules(targetProject).catch(() => ({ rules: null }));
    const yaml = generateWorkflowGithubActionYaml({
      recipeId: typeof input.recipeId === 'string' ? input.recipeId : 'pr-visual-proof',
      projectRules: loaded.rules ?? null,
      minScoreThreshold: Number(input.minScoreThreshold) || 75,
      routes: Array.isArray(input.routes) ? input.routes : null,
      previewUrl: input.previewUrl === true,
    });
    const relPath = '.github/workflows/ui-workflow-pr.yml';
    let wrotePath = null;
    if (input.writeToProject === true && input.approved === true && !isDemoFallback) {
      const targetFile = path.join(targetProject, '.github', 'workflows', 'ui-workflow-pr.yml');
      await fs.mkdir(path.dirname(targetFile), { recursive: true });
      await fs.writeFile(targetFile, yaml, 'utf8');
      wrotePath = targetFile;
    }
    json(res, {
      recipeId: typeof input.recipeId === 'string' ? input.recipeId : 'pr-visual-proof',
      relativePath: relPath,
      wrotePath,
      yaml,
    });
    return true;
  }
  if (req.method === 'GET' && route === '/api/visual-diff/baselines') {
    const projectParam = url.searchParams.get('project') ?? '';
    const { targetProject, isDemoFallback } = await resolveWorkflowTargetDir(
      projectParam,
      hubRoot,
      publicDir,
    );
    const [baselines, git, devServer, rulesLoaded, detected, hasNodeModules] = await Promise.all([
      listVisualBaselines({ projectDir: targetProject }).catch(() => []),
      inspectGitState(targetProject),
      detectLoopbackDevServer().catch(() => ({ found: false, url: null, port: null, probes: [] })),
      readProjectRules(targetProject).catch(() => ({ rules: null })),
      detectProjectStackAndRoutes(targetProject).catch(() => null),
      fs
        .stat(path.join(targetProject, 'node_modules'))
        .then((s) => s.isDirectory())
        .catch(() => false),
    ]);
    const configuredRoutes =
      Array.isArray(rulesLoaded?.rules?.routes) && rulesLoaded.rules.routes.length > 0
        ? rulesLoaded.rules.routes
        : null;
    const effectiveRoutes =
      configuredRoutes ??
      (Array.isArray(detected?.routes) && detected.routes.length > 0 ? detected.routes : ['/']);
    json(res, {
      project: targetProject,
      isDemoFallback,
      baselines,
      git,
      devServer,
      routes: effectiveRoutes,
      detectedStack: detected?.framework ?? null,
      hasNodeModules,
    });
    return true;
  }
  if (req.method === 'POST' && route === '/api/visual-diff/baseline') {
    const input = await body(req, 16 * 1024);
    const { targetProject } = await resolveWorkflowTargetDir(input.project, hubRoot, publicDir);
    const saved = await saveVisualBaseline({
      projectDir: targetProject,
      name: typeof input.name === 'string' ? input.name : null,
      url: typeof input.url === 'string' && input.url.trim() ? input.url.trim() : null,
      routes: Array.isArray(input.routes) || typeof input.routes === 'string' ? input.routes : null,
      render: input.render !== false,
      trustBuild: input.trustBuild === true,
      stateDir,
    });
    json(res, saved);
    return true;
  }
  if (req.method === 'POST' && route === '/api/visual-diff/compare') {
    const input = await body(req, 32 * 1024);
    const mode = typeof input.mode === 'string' ? input.mode : 'auto';
    const hasUrls =
      typeof input.url === 'string' &&
      input.url.trim() &&
      typeof input.baseUrl === 'string' &&
      input.baseUrl.trim();
    const { targetProject } = hasUrls
      ? { targetProject: null }
      : await resolveWorkflowTargetDir(input.project, hubRoot, publicDir);

    const diffResult = await runVisualDiff({
      projectDir: hasUrls ? null : targetProject,
      baseRef:
        mode === 'git' || (typeof input.baseRef === 'string' && input.baseRef.trim())
          ? input.baseRef || 'main'
          : null,
      baselineName:
        mode === 'baseline' && typeof input.baselineName === 'string' && input.baselineName.trim()
          ? input.baselineName.trim()
          : null,
      url: typeof input.url === 'string' && input.url.trim() ? input.url.trim() : null,
      baseUrl:
        typeof input.baseUrl === 'string' && input.baseUrl.trim() ? input.baseUrl.trim() : null,
      routes: Array.isArray(input.routes) || typeof input.routes === 'string' ? input.routes : null,
      render: input.render !== false,
      trustBuild: input.trustBuild === true,
      threshold: Number.isFinite(Number(input.threshold)) ? Number(input.threshold) : 0.1,
      stateDir,
    });

    const bufferMap = new Map(
      (diffResult._viewportBuffers ?? []).map((entry) => [entry.name, entry]),
    );
    const viewportsWithUrls = (diffResult.visualDiff?.viewports ?? []).map((vp) => {
      const bufs = bufferMap.get(vp.name);
      return {
        ...vp,
        beforeUrl: bufs?.beforeBytes ? storeVisualDiffAsset(bufs.beforeBytes) : '',
        afterUrl: bufs?.afterBytes ? storeVisualDiffAsset(bufs.afterBytes) : '',
      };
    });

    json(res, {
      ...diffResult,
      visualDiff: {
        ...diffResult.visualDiff,
        viewports: viewportsWithUrls,
      },
    });
    return true;
  }
  if (req.method === 'GET' && route.startsWith('/api/visual-diff/asset/')) {
    const token = route.slice('/api/visual-diff/asset/'.length);
    const bytes = visualDiffAssets.get(token);
    if (!bytes) {
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Visual diff screenshot expired or not found.' }));
      return true;
    }
    res.writeHead(200, {
      'content-type': 'image/png',
      'cache-control': 'no-store',
    });
    res.end(bytes);
    return true;
  }
  if (req.method === 'POST' && route === '/api/workflow-graph') {
    const input = await body(req, 128 * 1024);
    const validatedRules = validateProjectRules(input.rules ?? DEFAULT_WORKFLOW_RULES);
    const canvasFile = path.join(stateDir, 'workflow-visualizer-state.json');
    const prevCanvas = (await readJson(canvasFile).catch(() => null)) ?? {};
    const nextCanvas = {
      profile: ['ui', 'audit', 'seo', 'ai-search', 'architecture'].includes(
        input.canvasState?.profile,
      )
        ? input.canvasState.profile
        : (prevCanvas.profile ?? 'ui'),
      minScoreThreshold: Math.max(
        40,
        Math.min(95, Number(input.canvasState?.minScoreThreshold) || 72),
      ),
      maxOutputTokens: Math.max(
        2048,
        Math.min(65536, Number(input.canvasState?.maxOutputTokens) || 16384),
      ),
      maxCostUsd: Math.max(0.01, Math.min(10, Number(input.canvasState?.maxCostUsd) || 0.25)),
      strictDesignSystem:
        typeof input.canvasState?.strictDesignSystem === 'boolean'
          ? input.canvasState.strictDesignSystem
          : Boolean(prevCanvas.strictDesignSystem),
      visualDiffThreshold: Number.isFinite(Number(input.canvasState?.visualDiffThreshold))
        ? Math.max(0.02, Math.min(0.4, Number(input.canvasState.visualDiffThreshold)))
        : (prevCanvas.visualDiffThreshold ?? 0.1),
      positions:
        input.canvasState?.positions && typeof input.canvasState.positions === 'object'
          ? input.canvasState.positions
          : (prevCanvas.positions ?? {}),
      enabledNodes:
        input.canvasState?.enabledNodes && typeof input.canvasState.enabledNodes === 'object'
          ? input.canvasState.enabledNodes
          : (prevCanvas.enabledNodes ?? {}),
      customNodes:
        input.canvasState?.customNodes !== undefined
          ? sanitizeCustomNodes(input.canvasState.customNodes)
          : sanitizeCustomNodes(prevCanvas.customNodes),
      hiddenCoreNodes:
        input.canvasState?.hiddenCoreNodes !== undefined
          ? sanitizeHiddenCoreNodes(input.canvasState.hiddenCoreNodes)
          : sanitizeHiddenCoreNodes(prevCanvas.hiddenCoreNodes),
      activeWorkflowId:
        typeof input.canvasState?.activeWorkflowId === 'string'
          ? input.canvasState.activeWorkflowId.slice(0, 48)
          : (prevCanvas.activeWorkflowId ?? 'default'),
      savedWorkflows:
        input.canvasState?.savedWorkflows !== undefined
          ? sanitizeSavedWorkflows(input.canvasState.savedWorkflows)
          : sanitizeSavedWorkflows(prevCanvas.savedWorkflows),
      draftRules: validatedRules,
      updatedAt: new Date().toISOString(),
    };
    await fs.mkdir(stateDir, { recursive: true });
    await fs.writeFile(canvasFile, JSON.stringify(nextCanvas, null, 2) + '\n', 'utf8');

    const { targetProject, isDemoFallback } = await resolveWorkflowTargetDir(
      input.project,
      hubRoot,
      publicDir,
    );
    let rulesExist = false;
    let wroteProjectFile = false;
    if (input.writeToProject === true && !isDemoFallback) {
      await writeProjectRules(targetProject, validatedRules, { approved: true });
      rulesExist = true;
      wroteProjectFile = true;
    } else if (!isDemoFallback) {
      const check = await readProjectRules(targetProject).catch(() => ({ exists: false }));
      rulesExist = Boolean(check.exists);
    }
    const toolchain = detectSecurityToolchain({ hubRoot });
    const integrations = await collectWorkflowIntegrations({ hubRoot, stateDir });
    json(res, {
      saved: true,
      wroteProjectFile,
      ...buildN8nGraphModel({
        rules: validatedRules,
        toolchain,
        canvasState: nextCanvas,
        project: targetProject,
        isDemoFallback,
        rulesExist,
        integrations,
      }),
    });
    return true;
  }
  if (req.method === 'POST' && route === '/api/workflow/visual-diff') {
    const input = await body(req, 12 * 1024 * 1024);
    const threshold = Number.isFinite(Number(input.threshold))
      ? Math.max(0.02, Math.min(0.4, Number(input.threshold)))
      : 0.1;
    let visualDiff = null;
    if (typeof input.beforePngBase64 === 'string' && typeof input.afterPngBase64 === 'string') {
      visualDiff = await comparePngVisualDiff({
        beforePngBytes: Buffer.from(input.beforePngBase64, 'base64'),
        afterPngBytes: Buffer.from(input.afterPngBase64, 'base64'),
        threshold,
      });
    } else if (
      (input.baselineRgbaBase64 && input.candidateRgbaBase64) ||
      (input.baselineSha256 && input.candidateSha256)
    ) {
      visualDiff = await compareVisualDiff({
        baselineSha256: input.baselineSha256,
        candidateSha256: input.candidateSha256,
        baselineRgbaBase64: input.baselineRgbaBase64 ?? null,
        candidateRgbaBase64: input.candidateRgbaBase64 ?? null,
        width: Number(input.width) || 1280,
        height: Number(input.height) || 800,
        threshold,
      });
    }
    const designSystemLock = input.proposal
      ? verifyDesignSystemProposal(input.proposal, { strict: input.strict === true })
      : null;
    json(res, { visualDiff, designSystemLock });
    return true;
  }
  const wfExecStreamRoute = route.match(
    /^\/api\/workflow-graph\/executions\/([a-f0-9-]{8,64})\/events$/,
  );
  if (req.method === 'GET' && wfExecStreamRoute) {
    const executionId = wfExecStreamRoute[1];
    const execEntry = workflowExecutions.get(executionId);
    if (!execEntry) {
      throw Object.assign(new Error('Workflow execution stream not found or expired.'), {
        status: 404,
      });
    }
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    });
    const sendSse = (event, data) => {
      if (res.destroyed || res.writableEnded) return;
      res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    };
    sendSse('snapshot', {
      apiVersion: 1,
      executionId,
      status: execEntry.status,
      steps: execEntry.steps,
      events: execEntry.events,
    });
    if (execEntry.done) {
      sendSse(execEntry.terminalEvent || 'done', execEntry.terminalPayload);
      res.end();
      return true;
    }
    let closed = false;
    let heartbeat = null;
    const listener = ({ event, data }) => {
      sendSse(event, data);
      if (['done', 'cancelled', 'error'].includes(event)) cleanup();
    };
    const cleanup = () => {
      if (closed) return;
      closed = true;
      if (heartbeat) clearInterval(heartbeat);
      execEntry.listeners.delete(listener);
      activeSseStreams?.delete(res);
      if (!res.destroyed && !res.writableEnded) res.end();
    };
    execEntry.listeners.add(listener);
    activeSseStreams?.add(res);
    heartbeat = setInterval(() => {
      if (!res.destroyed && !res.writableEnded) res.write(': heartbeat\n\n');
    }, 20000);
    heartbeat.unref?.();
    req.once('close', cleanup);
    res.once('close', cleanup);
    return true;
  }
  const wfExecCancelRoute = route.match(
    /^\/api\/workflow-graph\/executions\/([a-f0-9-]{8,64})\/cancel$/,
  );
  if (req.method === 'POST' && wfExecCancelRoute) {
    await body(req, 4096);
    const executionId = wfExecCancelRoute[1];
    const execEntry = workflowExecutions.get(executionId);
    if (!execEntry) {
      throw Object.assign(new Error('Workflow execution not found or already cleaned up.'), {
        status: 404,
      });
    }
    if (!execEntry.done) {
      execEntry.controller.abort(new Error('Cancelled by user'));
      execEntry.status = 'cancelling';
    }
    json(res, {
      executionId,
      cancelled: true,
      status: execEntry.done ? execEntry.status : 'cancelling',
    });
    return true;
  }
  if (req.method === 'POST' && route === '/api/workflow-graph/execute') {
    const input = await body(req, 64 * 1024);
    const { targetProject } = await resolveWorkflowTargetDir(input.project, hubRoot, publicDir);
    const canvasFile = path.join(stateDir, 'workflow-visualizer-state.json');
    const savedCanvas = await readJson(canvasFile).catch(() => null);
    const activeCustomNodes = sanitizeCustomNodes(
      input.customNodes !== undefined ? input.customNodes : savedCanvas?.customNodes,
    );
    const pipelineOptions = {
      projectDir: targetProject,
      stateDir,
      hubRoot,
      recipeId: typeof input.recipeId === 'string' ? input.recipeId : null,
      profile: typeof input.profile === 'string' ? input.profile : null,
      enabledNodes:
        input.enabledNodes && typeof input.enabledNodes === 'object'
          ? input.enabledNodes
          : (savedCanvas?.enabledNodes ?? {}),
      hiddenCoreNodes: Array.isArray(input.hiddenCoreNodes)
        ? sanitizeHiddenCoreNodes(input.hiddenCoreNodes)
        : sanitizeHiddenCoreNodes(savedCanvas?.hiddenCoreNodes),
      customNodes: activeCustomNodes,
      minScoreThreshold: input.minScoreThreshold,
      strictDesignSystem:
        typeof input.strictDesignSystem === 'boolean' ? input.strictDesignSystem : undefined,
      visualDiffThreshold: input.visualDiffThreshold,
      enableExternalScanners: input.enableExternalScanners !== false,
      failFast: input.failFast === true,
      url: typeof input.url === 'string' ? input.url : null,
      baseUrl: typeof input.baseUrl === 'string' ? input.baseUrl : null,
      baseRef: typeof input.baseRef === 'string' ? input.baseRef : null,
      baselineName: typeof input.baselineName === 'string' ? input.baselineName : null,
      routes: Array.isArray(input.routes) || typeof input.routes === 'string' ? input.routes : null,
      render: input.render === true,
      trustBuild: input.trustBuild === true,
      changedOnly: input.changedOnly === true,
      origin,
      persistHistory: true,
    };

    if (input.async === true) {
      const executionId = randomUUID();
      const controller = new AbortController();
      const execEntry = {
        executionId,
        controller,
        status: 'running',
        steps: {},
        events: [],
        listeners: new Set(),
        done: false,
        terminalEvent: null,
        terminalPayload: null,
        createdAt: Date.now(),
      };
      workflowExecutions.set(executionId, execEntry);
      pruneWorkflowExecutions();

      const publish = (event, data) => {
        if (event === 'step' && data?.id) {
          execEntry.steps[data.id] = {
            id: data.id,
            title: data.title,
            stage: data.stage,
            status: data.status,
            durationMs: data.durationMs ?? 0,
            elapsedMs: data.elapsedMs ?? 0,
            summary: data.summary ?? '',
          };
        }
        execEntry.events.push({ event, data });
        if (execEntry.events.length > 200) execEntry.events.shift();
        for (const fn of [...execEntry.listeners]) {
          try {
            fn({ event, data });
          } catch {}
        }
      };

      void (async () => {
        try {
          const rawResult = await executeWorkflowPipeline({
            ...pipelineOptions,
            signal: controller.signal,
            onProgress: (evt) => {
              if (evt.type === 'step') {
                publish('step', { executionId, ...evt });
              }
            },
          });
          const hydrated = await hydrateWorkflowExecutionResult(rawResult);
          execEntry.done = true;
          execEntry.status = hydrated.cancelled ? 'cancelled' : hydrated.status || 'passed';
          execEntry.terminalEvent = hydrated.cancelled ? 'cancelled' : 'done';
          execEntry.terminalPayload = {
            apiVersion: 1,
            executionId,
            status: execEntry.status,
            result: hydrated,
          };
          publish(execEntry.terminalEvent, execEntry.terminalPayload);
        } catch (err) {
          execEntry.done = true;
          const isAbort = Boolean(controller.signal.aborted || err?.name === 'AbortError');
          execEntry.status = isAbort ? 'cancelled' : 'error';
          execEntry.terminalEvent = isAbort ? 'cancelled' : 'error';
          execEntry.terminalPayload = {
            apiVersion: 1,
            executionId,
            status: execEntry.status,
            error: isAbort ? 'Workflow cancelled.' : String(err?.message ?? 'Workflow failed.'),
          };
          publish(execEntry.terminalEvent, execEntry.terminalPayload);
        }
      })();

      json(
        res,
        {
          executionId,
          status: 'running',
          eventsUrl: `/api/workflow-graph/executions/${executionId}/events`,
          cancelUrl: `/api/workflow-graph/executions/${executionId}/cancel`,
        },
        202,
      );
      return true;
    }

    const result = await hydrateWorkflowExecutionResult(
      await executeWorkflowPipeline(pipelineOptions),
    );
    json(res, result);
    return true;
  }
  if (req.method === 'GET' && route === '/api/dev-server/detect') {
    const includeStorybook = url.searchParams.get('includeStorybook') === 'true';
    const probed = await detectLoopbackDevServer({ includeStorybook }).catch(() => ({
      found: false,
      url: null,
      port: null,
      probes: [],
    }));
    json(res, {
      ...probed,
      runningPorts: (probed.probes ?? [])
        .filter((p) => p.ok)
        .map((p) => ({
          port: p.port,
          url: p.url,
        })),
    });
    return true;
  }
  if (req.method === 'GET' && route === '/api/connectors/browser-status') {
    const runtime = await detectBrowserRuntime().catch(() => ({
      available: false,
      packageAvailable: false,
      installed: false,
      engine: null,
      fallbackUsed: false,
      remediation: 'Run `npm i -g playwright` to enable local screenshots.',
    }));
    json(res, {
      available: Boolean(runtime.available),
      packageAvailable: Boolean(runtime.packageAvailable),
      installed: Boolean(runtime.installed),
      engine: runtime.engine ?? null,
      fallbackUsed: Boolean(runtime.fallbackUsed),
      remediation: runtime.remediation ?? null,
    });
    return true;
  }
  if (req.method === 'POST' && route === '/api/project-preview') {
    const input = await body(req, 8192);
    if (input.useDevServer === true) {
      const requestedPort = Number(input.port);
      const probed = await detectLoopbackDevServer(
        Number.isFinite(requestedPort) && requestedPort > 0 ? { ports: [requestedPort] } : {},
      );
      if (!probed.found || !probed.url) {
        throw Object.assign(
          new Error(
            'No running local app found on ports 3000, 5173, 4321, or 3001. Start your dev server first or click Preview to build a read-only copy.',
          ),
          { status: 404 },
        );
      }
      json(res, { url: probed.url, port: probed.port, mode: 'dev-server' });
      return true;
    }
    const setup = await inspectProjectSetup(input.project);
    let root = setup.project,
      files;
    if (setup.adapter === 'react-vite-v1') {
      if (input.trust !== true)
        throw Object.assign(
          new Error(
            'Enable local preview and checks before building a preview of this trusted project.',
          ),
          { status: 403 },
        );
      const inventory = await inspectReactProject(setup.project, {
        editablePaths: [],
        createPaths: [],
      });
      const fingerprint = sha256(
        JSON.stringify(inventory.files.map((file) => [file.path, file.sha256])),
      );
      const checked = await checkReactProject({
        project: setup.project,
        dependencyProject: setup.project,
        stateDir: path.join(stateDir, 'studio-project-previews'),
        expectedFingerprint: fingerprint,
        approved: true,
      });
      if (checked.status !== 'passed') {
        const allowedPaths = new Set(inventory.files.map((file) => file.path));
        const failedStep = (checked.results ?? []).find((r) => r.status === 'failed');
        const firstDiag = failedStep ? sourceDiagnostics(failedStep.output, allowedPaths)[0] : null;
        throw new Error(
          firstDiag
            ? `Preview build failed at ${firstDiag.path}${firstDiag.line ? `:${firstDiag.line}` : ''}: ${firstDiag.message}`
            : 'Preview build failed. Check the project’s build setup and imports and try again.',
        );
      }
      if (!checked.built) throw new Error(checked.preview.reason);
      root = await fs.realpath(checked.built.path);
      files = checked.built.manifest;
    } else {
      const inventory = await inspectProject(setup.project);
      root = await fs.realpath(setup.project);
      files = inventory.files.map(({ path: filePath, sha256: fileHash }) => ({
        path: filePath,
        sha256: fileHash,
      }));
    }
    const started = await startStaticPreviewServer({
      currentServer: getSourcePreviewServer(),
      root,
      files,
      frameAncestorsOrigin: origin,
      allowSameOrigin: true,
      allowLocalData: setup.detectedModules?.framework?.startsWith('nextjs-'),
    });
    setSourcePreviewServer(started.server);
    json(res, { url: started.url });
    return true;
  }
  if (req.method === 'GET' && route === '/api/context') {
    const candidateDemo = path.join(hubRoot, 'examples/workflow-demo');
    const hasDemo = await fs.access(candidateDemo).then(
      () => true,
      () => false,
    );
    json(res, {
      version: 1,
      connectedModel: false,
      demoProject: hasDemo ? candidateDemo : '',
      ...(defaultProject ? { initialProject: defaultProject } : {}),
      stateDir,
      references: await references(),
      adapter: 'static-public-v1',
      adapters: ['static-public-v1', 'react-vite-v1'],
      guidance: 'Adapter-specific preservation v1',
      capabilities: {
        newFiles: 'react-vite-v1-only',
        frameworks: 'react-vite-v1-only',
        applyToOriginal: false,
        mcp: 'local-stdio; external client connection required',
      },
    });
    return true;
  }
  if (req.method === 'GET' && route.startsWith('/api/reference-image/')) {
    const ref = selections.get(route.split('/').at(-1));
    if (!ref?.available) throw new Error('Reference unavailable');
    const bytes = await readBounded(ref.path, 12 * 1024 * 1024);
    if (sha256(bytes) !== ref.sha256) throw new Error('Reference changed');
    res.writeHead(200, {
      'content-type': ref.mimeType,
      'cache-control': 'private, max-age=300',
    });
    res.end(bytes);
    return true;
  }
  if (req.method === 'POST' && route === '/api/references') {
    const input = await body(req, 17 * 1024 * 1024);
    if (
      typeof input.base64 !== 'string' ||
      input.base64.length > 16 * 1024 * 1024 ||
      !/^[a-zA-Z0-9+/]*={0,2}$/.test(input.base64)
    )
      throw new Error('Choose a bounded PNG, JPEG, WebP or AVIF image');
    const bytes = Buffer.from(input.base64, 'base64');
    if (bytes.length > 12 * 1024 * 1024 || !bytes.length) throw new Error('Image exceeds 12 MiB');
    const info = await readImageDimensions(bytes);
    if (!IMAGE_TYPES.has(info.type) || !info.width || !info.height)
      throw new Error('Unsupported reference image');
    const id = 'upload-' + randomUUID(),
      ext = info.type === 'jpg' ? 'jpeg' : info.type,
      filename = `${id}.${ext}`,
      name = String(input.name ?? 'Uploaded image')
        .replace(/[\x00-\x1f]/g, '')
        .slice(0, 160);
    const ref = {
      id,
      title: name,
      filename,
      provenance: `Uploaded locally by operator: ${name}`,
      reuse: 'inspiration-only; verify production rights',
      productionAssetUse: false,
      mimeType: MIME['.' + ext],
      sha256: sha256(bytes),
      width: info.width,
      height: info.height,
      available: true,
      imageURL: `/api/reference-image/${id}`,
    };
    await immutableFile(path.join(uploads, filename), bytes, stateDir);
    await jsonArtifact(path.join(uploads, `${id}.json`), ref, stateDir);
    selections.set(id, { ...ref, path: path.join(uploads, filename) });
    json(res, ref);
    return true;
  }
  if (req.method === 'POST' && route === '/api/projects/stack-advisor') {
    const input = await body(req, 8192);
    const rawProject =
      typeof input.project === 'string' && input.project.trim()
        ? input.project.trim()
        : defaultProject || '';
    if (rawProject && /[\x00-\x1f]/.test(rawProject)) {
      throw Object.assign(new Error('Invalid project path.'), { status: 400 });
    }
    const productDescription =
      typeof input.productDescription === 'string'
        ? input.productDescription.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, '').slice(0, 600)
        : '';
    const advice = await recommendProjectStackAndUi({
      projectDir: rawProject,
      productDescription,
    });
    json(res, advice);
    return true;
  }
  if (req.method === 'GET' && route === '/api/project/autodetect') {
    const rawParam = url.searchParams.get('project') || defaultProject || '';
    if (/[\x00-\x1f]/.test(rawParam)) {
      throw Object.assign(new Error('Invalid project path.'), { status: 400 });
    }
    const detected = await detectProjectRemoteAndDeploy(rawParam);
    json(res, detected);
    return true;
  }
  if (req.method === 'POST' && route === '/api/project/autodetect/vercel-preview') {
    const input = await body(req);
    const projectParam =
      typeof input.project === 'string' && input.project.trim()
        ? input.project.trim()
        : defaultProject || '';
    if (/[\x00-\x1f]/.test(projectParam)) {
      throw Object.assign(new Error('Invalid project path.'), { status: 400 });
    }
    const found = await findLatestVercelPreview({
      projectDir: projectParam,
      approved: input.approved === true,
    });
    json(res, found);
    return true;
  }
  return false;
}
