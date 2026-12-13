#!/usr/bin/env node
/** Standalone CLI for UI Security, Craft & Stack Doctor QA workflows (no Studio GUI required). */
import fs from 'node:fs/promises';
import { existsSync, realpathSync, watch as fsWatch } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { inspectProject, sha256 } from './index.mjs';
import { inspectReactProject } from './react-vite.mjs';
import { inspectProjectSetup, resolveCliProjectTarget } from './studio-settings.mjs';
import { checkReactProject, inspectReactDependencies } from './declared-checks.mjs';
import { sourceDiagnostics } from './safe-diagnostics.mjs';
import {
  auditUiQualityAndSecurity,
  buildAuditFixPrompt,
  exportRedactedAuditSample,
  formatAuditPrMarkdown,
  formatAuditSarif,
  formatCompactAuditReport,
  verifyUiChange,
} from './ui-quality-security.mjs';
import { exportShareableAuditReport } from './report-export.mjs';
import { buildSecurityReviewMarkdown, runSecurityReviewPipeline } from './security-workflow.mjs';
import {
  addIgnoreRuleToProjectRules,
  readProjectRules,
  removeIgnoreRuleFromProjectRules,
} from './project-rules.mjs';
import { listSkillsForMcp, getSkillGuidanceForMcp } from './skills-registry.mjs';
import { getDesignGuide, listDesignGuides, matchesDesignGuideQuery } from './design-blueprints.mjs';
import {
  inspectSetupModules,
  installSetupModules,
  normalizeSetupModuleIds,
  promptInteractiveSetupModules,
} from './setup-modules.mjs';
import { connectAutoMcpClients, connectMcpClient, installAgentRules } from './mcp-connect.mjs';
import { inspectClientMcpConfigs } from './client-integrations.mjs';
import { detectBrowserRuntime, formatBrowserDoctorRemediation } from './layout-capture.mjs';
import {
  captureMultiRouteUrl,
  detectLoopbackDevServer,
  listVisualBaselines,
  resolveRoutes,
  runVisualDiff,
  saveVisualBaseline,
} from './visual-baseline.mjs';
import {
  WORKFLOW_RECIPES,
  executeWorkflowPipeline,
  generateWorkflowGithubActionYaml,
  listAllWorkflowRecipes,
} from './workflow-runner.mjs';
import { initProjectWorkflow } from './project-init.mjs';
import { BRAND } from './brand.mjs';
import {
  MIN_DURABLE_NODE_VERSION,
  isMinimumNodeVersion,
  verifySqliteRuntimeCapability,
} from './ledger.mjs';

export const MIN_CLI_NODE_VERSION = '20.11.0';

export function checkCliNodeVersion(command, nodeVersion = process.versions.node) {
  const isStudio = command === 'studio';
  const minRequired = isStudio ? MIN_DURABLE_NODE_VERSION : MIN_CLI_NODE_VERSION;
  if (isMinimumNodeVersion(nodeVersion, minRequired)) {
    return { ok: true, minRequired, nodeVersion };
  }
  const message = isStudio
    ? `${BRAND.productTitle} needs Node.js >= ${MIN_DURABLE_NODE_VERSION} for local storage (found Node ${nodeVersion}). Upgrade in one line: nvm install 22 && nvm use 22 (or fnm use 22, or download Node 22 LTS from nodejs.org). All CLI and AI editor (MCP) commands already work on Node 20 LTS.`
    : `${BRAND.packageName} CLI requires Node.js >= ${MIN_CLI_NODE_VERSION} (found Node ${nodeVersion}). Upgrade with: nvm install 22 && nvm use 22 (or fnm use 22, or download Node 22 LTS from nodejs.org).`;
  return { ok: false, minRequired, nodeVersion, message };
}

function createCliStyler() {
  const enabled =
    Boolean(process.stdout.isTTY) && !process.env.NO_COLOR && process.env.TERM !== 'dumb';
  const wrap = (code) => (text) => (enabled ? `\x1b[${code}m${text}\x1b[0m` : String(text));
  return {
    enabled,
    bold: wrap('1'),
    dim: wrap('2'),
    red: wrap('31'),
    green: wrap('32'),
    yellow: wrap('33'),
    cyan: wrap('36'),
  };
}

function formatSeverityBadge(severity, styler) {
  const raw = String(severity ?? 'medium').toUpperCase();
  const tag = `[${raw}]`;
  if (raw === 'CRITICAL' || raw === 'HIGH') return styler.red(tag);
  if (raw === 'MEDIUM') return styler.yellow(tag);
  if (raw === 'LOW') return styler.cyan(tag);
  return styler.dim(tag);
}

function dedupeAuditDisplayFindings(report) {
  const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const byKey = new Map();
  const allFindings = [
    ...(Array.isArray(report?.security?.findings) ? report.security.findings : []),
    ...(Array.isArray(report?.craft?.findings) ? report.craft.findings : []),
  ];
  const msgMap = new Map();
  for (const f of allFindings) {
    const loc = f.path ? `${f.path}${f.line ? `:${f.line}` : ''}` : (f.viewport ?? 'project');
    const key = `${f.code}::${loc}`;
    if (!msgMap.has(key)) msgMap.set(key, f);
  }
  for (const h of Array.isArray(report?.repairHints) ? report.repairHints : []) {
    const loc =
      h.location ?? (h.path ? `${h.path}${h.line ? `:${h.line}` : ''}` : (h.viewport ?? 'project'));
    const key = `${h.code}::${loc}`;
    if (byKey.has(key)) continue;
    const f = msgMap.get(key);
    byKey.set(key, {
      severity: String(h.severity ?? f?.severity ?? 'medium').toLowerCase(),
      code: h.code,
      location: loc,
      hint: h.hint || f?.action || f?.message || '',
    });
  }
  return [...byKey.values()].sort(
    (a, b) =>
      (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9) ||
      a.location.localeCompare(b.location),
  );
}

async function resolveProjectWithNotice(rawDir) {
  const resolved = await resolveCliProjectTarget(rawDir);
  if (resolved.autoDetected) {
    const others = resolved.otherCandidates.length
      ? ` Also found: ${resolved.otherCandidates.join(', ')}.`
      : '';
    process.stderr.write(
      `Note: Monorepo root detected — targeting ./${resolved.relativePath} (${resolved.kind}).${others} Pass --project <dir> to pick another folder.\n`,
    );
  }
  return resolved;
}

const execFileAsync = promisify(execFile);

const CLI_COMMANDS = new Set([
  'init',
  'studio',
  'audit',
  'check',
  'watch',
  'ignore',
  'run',
  'baseline',
  'diff',
  'proof',
  'security-review',
  'doctor',
  'skills',
  'design-ref',
  'setup',
  'connect',
  'telemetry',
  'completion',
]);

function parseArgs(argv) {
  const args = argv.slice(2);
  const positionals = [];
  const flags = {
    project: null,
    stateDir: null,
    id: null,
    detail: null,
    query: '',
    includeDirs: [],
    includeDisabled: false,
    render: false,
    trustBuild: false,
    url: null,
    fromUrl: null,
    out: null,
    baseUrl: null,
    baseRef: null,
    baselineName: null,
    routes: null,
    maskSelectors: [],
    deterministic: false,
    newOnly: true,
    allFindings: false,
    changedOnly: false,
    code: null,
    file: null,
    selector: null,
    reason: null,
    remove: false,
    debounceMs: 180,
    rules: null,
    retryOnVisualDiff: true,
    proofUrl: null,
    prProof: false,
    endpoint: null,
    commitSha: null,
    repo: null,
    prNumber: null,
    yes: false,
    ci: false,
    hook: false,
    connect: false,
    agentHooks: false,
    exportYaml: null,
    list: false,
    minScore: null,
    threshold: 0.1,
    failFast: false,
    json: false,
    compact: false,
    redactedExport: false,
    exportReport: null,
    beforeReport: null,
    projectLabel: null,
    format: null,
    fixPrompt: false,
    strict: false,
    interactive: false,
    withModules: [],
    withProvided: false,
    dryRun: false,
    dryRunExplicit: false,
    write: false,
    auto: false,
    all: false,
    standalone: true,
    attach: false,
    clientFile: null,
    configPath: null,
    scope: 'user',
    serverName: 'ui-design-workflow',
    port: null,
    noOpen: false,
    studioAction: null,
    version: false,
    help: false,
  };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--help' || arg === '-h') flags.help = true;
    else if (arg === '--version' || arg === '-v') flags.version = true;
    else if (arg === '--json') flags.json = true;
    else if (arg === '--compact' || arg === '--agent') flags.compact = true;
    else if (arg === '--redacted-export') {
      flags.redactedExport = true;
      flags.format = 'redacted-json';
    } else if (arg === '--export-report' && args[i + 1]) flags.exportReport = args[++i];
    else if (arg.startsWith('--export-report='))
      flags.exportReport = arg.slice('--export-report='.length);
    else if (arg === '--before-report' && args[i + 1]) flags.beforeReport = args[++i];
    else if (arg.startsWith('--before-report='))
      flags.beforeReport = arg.slice('--before-report='.length);
    else if (arg === '--project-label' && args[i + 1]) flags.projectLabel = args[++i];
    else if (arg.startsWith('--project-label='))
      flags.projectLabel = arg.slice('--project-label='.length);
    else if (arg === '--sarif') flags.format = 'sarif';
    else if (arg === '--pr-summary') flags.format = 'markdown';
    else if (arg === '--fix-prompt') flags.fixPrompt = true;
    else if (arg === '--format' && args[i + 1]) flags.format = String(args[++i]).toLowerCase();
    else if (arg.startsWith('--format='))
      flags.format = arg.slice('--format='.length).toLowerCase();
    else if (arg === '--render') flags.render = true;
    else if (arg === '--trust-build') flags.trustBuild = true;
    else if (arg === '--strict') flags.strict = true;
    else if (arg === '--include-disabled') flags.includeDisabled = true;
    else if (arg === '--interactive' || arg === '-i') flags.interactive = true;
    else if (arg === '--dry-run' || arg === '--plan') {
      flags.dryRun = true;
      flags.dryRunExplicit = true;
    } else if (arg === '--write') flags.write = true;
    else if (arg === '--auto') flags.auto = true;
    else if (arg === '--all') flags.all = true;
    else if (arg === '--status') flags.studioAction = 'status';
    else if (arg === '--stop') flags.studioAction = 'stop';
    else if (arg === '--restart') flags.studioAction = 'restart';
    else if (arg === '--drain') flags.studioAction = 'drain';
    else if (arg === '--no-open') flags.noOpen = true;
    else if (arg === '--from-url' && args[i + 1]) flags.fromUrl = args[++i];
    else if (arg.startsWith('--from-url=')) flags.fromUrl = arg.slice('--from-url='.length);
    else if (arg === '--out' && args[i + 1]) flags.out = args[++i];
    else if (arg.startsWith('--out=')) flags.out = arg.slice('--out='.length);
    else if (arg === '--port' && args[i + 1] !== undefined) flags.port = args[++i];
    else if (arg.startsWith('--port=')) flags.port = arg.slice('--port='.length);
    else if (arg === '--standalone') {
      flags.standalone = true;
      flags.attach = false;
    } else if (arg === '--attach') {
      flags.attach = true;
      flags.standalone = false;
    } else if (arg === '--client-file' && args[i + 1]) flags.clientFile = args[++i];
    else if (arg.startsWith('--client-file='))
      flags.clientFile = arg.slice('--client-file='.length);
    else if (arg === '--config-path' && args[i + 1]) flags.configPath = args[++i];
    else if (arg.startsWith('--config-path='))
      flags.configPath = arg.slice('--config-path='.length);
    else if (arg === '--scope' && args[i + 1]) flags.scope = args[++i];
    else if (arg.startsWith('--scope=')) flags.scope = arg.slice('--scope='.length);
    else if (arg === '--server-name' && args[i + 1]) flags.serverName = args[++i];
    else if (arg.startsWith('--server-name='))
      flags.serverName = arg.slice('--server-name='.length);
    else if (arg === '--full-browser') {
      flags.withProvided = true;
      flags.withModules.push('playwright');
    } else if (arg === '--with' && args[i + 1]) {
      flags.withProvided = true;
      flags.withModules.push(
        ...args[++i]
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      );
    } else if (arg.startsWith('--with=')) {
      flags.withProvided = true;
      flags.withModules.push(
        ...arg
          .slice('--with='.length)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      );
    } else if (arg === '--project' && args[i + 1]) flags.project = args[++i];
    else if (arg.startsWith('--project=')) flags.project = arg.slice('--project='.length);
    else if (arg === '--state-dir' && args[i + 1]) flags.stateDir = args[++i];
    else if (arg.startsWith('--state-dir=')) flags.stateDir = arg.slice('--state-dir='.length);
    else if (arg === '--id' && args[i + 1]) flags.id = args[++i];
    else if (arg.startsWith('--id=')) flags.id = arg.slice('--id='.length);
    else if (arg === '--detailed') flags.detail = 'detailed';
    else if (arg === '--efficient' || arg === '--short') flags.detail = 'efficient';
    else if ((arg === '--detail' || arg === '--context') && args[i + 1])
      flags.detail = String(args[++i]).toLowerCase();
    else if (arg.startsWith('--detail='))
      flags.detail = arg.slice('--detail='.length).toLowerCase();
    else if (arg.startsWith('--context='))
      flags.detail = arg.slice('--context='.length).toLowerCase();
    else if (arg === '--query' && args[i + 1]) flags.query = args[++i];
    else if (arg.startsWith('--query=')) flags.query = arg.slice('--query='.length);
    else if (arg === '--include-dirs' && args[i + 1]) {
      flags.includeDirs.push(
        ...args[++i]
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      );
    } else if (arg.startsWith('--include-dirs=')) {
      flags.includeDirs.push(
        ...arg
          .slice('--include-dirs='.length)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      );
    } else if (arg === '--url' && args[i + 1]) flags.url = args[++i];
    else if (arg.startsWith('--url=')) flags.url = arg.slice('--url='.length);
    else if (arg === '--base-url' && args[i + 1]) flags.baseUrl = args[++i];
    else if (arg.startsWith('--base-url=')) flags.baseUrl = arg.slice('--base-url='.length);
    else if (arg === '--base' && args[i + 1]) flags.baseRef = args[++i];
    else if (arg.startsWith('--base=')) flags.baseRef = arg.slice('--base='.length);
    else if ((arg === '--baseline' || arg === '--name') && args[i + 1])
      flags.baselineName = args[++i];
    else if (arg.startsWith('--baseline=')) flags.baselineName = arg.slice('--baseline='.length);
    else if (arg.startsWith('--name=')) flags.baselineName = arg.slice('--name='.length);
    else if (arg === '--routes' && args[i + 1]) flags.routes = args[++i];
    else if (arg.startsWith('--routes=')) flags.routes = arg.slice('--routes='.length);
    else if (arg === '--mask' && args[i + 1]) {
      flags.maskSelectors.push(
        ...args[++i]
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      );
    } else if (arg.startsWith('--mask=')) {
      flags.maskSelectors.push(
        ...arg
          .slice('--mask='.length)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      );
    } else if (arg === '--changed-only') flags.changedOnly = true;
    else if (arg === '--code' && args[i + 1]) flags.code = args[++i];
    else if (arg.startsWith('--code=')) flags.code = arg.slice('--code='.length);
    else if (arg === '--file' && args[i + 1]) flags.file = args[++i];
    else if (arg.startsWith('--file=')) flags.file = arg.slice('--file='.length);
    else if (arg === '--selector' && args[i + 1]) flags.selector = args[++i];
    else if (arg.startsWith('--selector=')) flags.selector = arg.slice('--selector='.length);
    else if (arg === '--reason' && args[i + 1]) flags.reason = args[++i];
    else if (arg.startsWith('--reason=')) flags.reason = arg.slice('--reason='.length);
    else if (arg === '--remove') flags.remove = true;
    else if (arg === '--debounce' && args[i + 1]) flags.debounceMs = Number(args[++i]);
    else if (arg.startsWith('--debounce='))
      flags.debounceMs = Number(arg.slice('--debounce='.length));
    else if (arg === '--rules') flags.rules = true;
    else if (arg === '--no-rules') flags.rules = false;
    else if (arg === '--deterministic') flags.deterministic = true;
    else if (arg === '--new-only') {
      flags.newOnly = true;
      flags.allFindings = false;
    } else if (arg === '--all-findings') {
      flags.newOnly = false;
      flags.allFindings = true;
    } else if (arg === '--no-retry') flags.retryOnVisualDiff = false;
    else if (arg === '--proof-url' && args[i + 1]) flags.proofUrl = args[++i];
    else if (arg.startsWith('--proof-url=')) flags.proofUrl = arg.slice('--proof-url='.length);
    else if (arg === '--endpoint' && args[i + 1]) flags.endpoint = args[++i];
    else if (arg.startsWith('--endpoint=')) flags.endpoint = arg.slice('--endpoint='.length);
    else if (arg === '--commit' && args[i + 1]) flags.commitSha = args[++i];
    else if (arg.startsWith('--commit=')) flags.commitSha = arg.slice('--commit='.length);
    else if (arg === '--repo' && args[i + 1]) flags.repo = args[++i];
    else if (arg.startsWith('--repo=')) flags.repo = arg.slice('--repo='.length);
    else if (arg === '--pr' && args[i + 1]) flags.prNumber = args[++i];
    else if (arg.startsWith('--pr=')) flags.prNumber = arg.slice('--pr='.length);
    else if (arg === '--yes' || arg === '-y') flags.yes = true;
    else if (arg === '--ci') flags.ci = true;
    else if (arg === '--hook') flags.hook = true;
    else if (arg === '--connect') flags.connect = true;
    else if (arg === '--agent-hooks') flags.agentHooks = true;
    else if (arg === '--pr-proof') flags.prProof = true;
    else if (arg === '--list') flags.list = true;
    else if (arg === '--fail-fast') flags.failFast = true;
    else if (arg === '--min-score' && args[i + 1]) flags.minScore = Number(args[++i]);
    else if (arg.startsWith('--min-score='))
      flags.minScore = Number(arg.slice('--min-score='.length));
    else if (arg === '--threshold' && args[i + 1]) flags.threshold = Number(args[++i]);
    else if (arg.startsWith('--threshold='))
      flags.threshold = Number(arg.slice('--threshold='.length));
    else if (arg === '--export-yaml') {
      flags.exportYaml = args[i + 1] && !args[i + 1].startsWith('-') ? args[++i] : true;
    } else if (arg.startsWith('--export-yaml=')) {
      flags.exportYaml = arg.slice('--export-yaml='.length) || true;
    } else if (!arg.startsWith('-')) positionals.push(arg);
    else throw new Error(`Unknown flag: ${arg}`);
  }
  const command = positionals[0] && CLI_COMMANDS.has(positionals[0]) ? positionals[0] : 'audit';
  let targetArg = null;
  if (positionals[0] && !CLI_COMMANDS.has(positionals[0])) {
    targetArg = positionals[0];
  } else if (command === 'run') {
    const candidate = positionals[1];
    const isBuiltinRecipe = Boolean(candidate && WORKFLOW_RECIPES.some((r) => r.id === candidate));
    const looksLikeCustomRecipeId = Boolean(
      candidate &&
      /^[a-z0-9][a-z0-9_-]{1,47}$/.test(candidate) &&
      !candidate.includes('/') &&
      !candidate.includes('\\') &&
      !existsSync(path.resolve(candidate)),
    );
    if (isBuiltinRecipe || looksLikeCustomRecipeId) {
      flags.id = flags.id ?? candidate;
      targetArg = positionals[2] ?? null;
    } else {
      targetArg = positionals[1] ?? null;
    }
  } else if (
    positionals[1] &&
    (command === 'init' ||
      command === 'audit' ||
      command === 'check' ||
      command === 'watch' ||
      command === 'ignore' ||
      command === 'doctor' ||
      command === 'studio' ||
      command === 'baseline' ||
      command === 'diff')
  ) {
    targetArg = positionals[1];
  }
  if (
    !flags.id &&
    positionals[1] &&
    (command === 'skills' ||
      command === 'design-ref' ||
      command === 'connect' ||
      command === 'telemetry' ||
      command === 'proof' ||
      command === 'completion')
  ) {
    flags.id = positionals[1];
    if (command === 'proof' && positionals[2]) {
      targetArg = positionals[2];
    }
  }
  if (
    !flags.url &&
    (command === 'audit' || command === 'baseline' || command === 'diff') &&
    targetArg &&
    /^https?:\/\//i.test(targetArg)
  ) {
    flags.url = targetArg;
    flags.render = true;
  }
  const explicitProject = Boolean(flags.project || (targetArg && !/^https?:\/\//i.test(targetArg)));
  const targetDir =
    flags.project ??
    (targetArg && !/^https?:\/\//i.test(targetArg) ? targetArg : null) ??
    process.cwd();
  return { command, targetDir: path.resolve(targetDir), explicitProject, flags };
}

function usageText() {
  return [
    `${BRAND.cliName} — ${BRAND.tagline}`,
    '',
    'Zero-install quick start (recommended — avoids global npm permission errors):',
    `  npx ${BRAND.packageName} audit                  Check any web app or monorepo root for layout, contrast, a11y & security bugs`,
    `  npx ${BRAND.packageName} studio                 Open ${BRAND.productTitle} locally with the current folder loaded (Node >= 22.13)`,
    `  npx ${BRAND.packageName} diff . --base main     Compare your edits against main (shows only new issues by default)`,
    `  npx ${BRAND.packageName} audit --fix-prompt     Print a ready-to-paste fix list for Cursor, Claude Code, Codex, or Antigravity`,
    '',
    'Optional global install / update:',
    `  npm i -g ${BRAND.packageName}                   Install once so you can run \`${BRAND.cliName}\` directly`,
    `  npm i -g ${BRAND.packageName}@latest            Update a global install to the newest release`,
    '',
    'More everyday commands:',
    `  ${BRAND.cliName} init [dir]                  Auto-detect your stack & pages and create .ui-workflow.json`,
    `  ${BRAND.cliName} check [dir]                 Fast diff-aware verification (auto-checks running dev server)`,
    `  ${BRAND.cliName} watch [dir]                 Re-check UI files automatically on save (<300ms cached)`,
    `  ${BRAND.cliName} ignore --code <CODE>        Save a clean ignore rule in .ui-workflow.json`,
    `  ${BRAND.cliName} audit [dir] --render        Include desktop/mobile/dark browser checks (reuses Chrome, Edge, or Chromium)`,
    `  ${BRAND.cliName} diff [dir] --fix-prompt     Print a ready-to-paste AI fix list for newly introduced issues`,
    `  ${BRAND.cliName} baseline [dir]              Save a local visual snapshot for future comparisons`,
    `  ${BRAND.cliName} run <recipe> [dir]          Run a 1-click check pack or export a GitHub Actions PR workflow`,
    `  ${BRAND.cliName} connect --auto              Detect installed AI editors and wire them safely with backups`,
    `  ${BRAND.cliName} doctor [dir]                Check Node.js, browser engine, stack detection, and connected AI editors`,
    '',
    'All commands & flags:',
    `  ${BRAND.cliName} init [dir] [--yes] [--ci] [--hook] [--connect] [--agent-hooks] [--dry-run] [--json]`,
    `  ${BRAND.cliName} studio [dir] [--port <num>] [--no-open] [--status | --stop | --restart] [--state-dir <dir>] [--json]`,
    `  ${BRAND.cliName} audit [dir|url] [--project <dir>] [--include-dirs a,b] [--routes /,/pricing] [--mask <sel>] [--deterministic] [--render] [--trust-build] [--url <localUrl|auto>] [--export-report <dir>] [--before-report <json>] [--strict] [--compact] [--fix-prompt] [--pr-summary] [--sarif] [--json]`,
    `  ${BRAND.cliName} baseline [dir|url] [--name <name>] [--routes /,/pricing] [--mask <sel>] [--deterministic] [--url <url|auto>] [--render] [--trust-build] [--json]`,
    `  ${BRAND.cliName} diff [dir|url] [--base <ref>] [--baseline <name>] [--url <after|auto>] [--base-url <before>] [--routes /,/pricing] [--mask <sel>] [--deterministic] [--new-only | --all-findings] [--no-retry] [--proof-url <url>] [--render] [--trust-build] [--pr-proof] [--fix-prompt] [--export-report <dir>] [--threshold <0.1>] [--strict] [--json]`,
    `  ${BRAND.cliName} proof pack [dir|url] [--base <ref>] [--baseline <name>] [--render] [--out <dir>] [--json]`,
    `  ${BRAND.cliName} proof view <bundleDir> [--out <file>] [--json]`,
    `  ${BRAND.cliName} proof push <bundleDir> --endpoint <url> [--commit <sha>] [--repo <owner/name>] [--pr <num>] [--json]`,
    `  ${BRAND.cliName} run [recipe-id] [dir] [--list] [--export-yaml [file]] [--min-score <num>] [--routes /,/pricing] [--mask <sel>] [--deterministic] [--url <url|auto>] [--base <ref>] [--fail-fast] [--strict] [--json]`,
    `  ${BRAND.cliName} connect --auto [--write | --dry-run] [--scope user|project] [--json]`,
    `  ${BRAND.cliName} connect <cursor|antigravity|claude|desktop|codex|opencode> [--standalone | --attach --client-file <path>] [--scope user|project] [--config-path <file>] [--dry-run | --write] [--json]`,
    `  ${BRAND.cliName} doctor [dir] [--project <dir>] [--include-dirs a,b] [--json]`,
    `  ${BRAND.cliName} setup [--interactive] [--with=playwright,skills,media] [--dry-run] [--json]`,
    `  ${BRAND.cliName} skills [id] [--project <dir>] [--query <text>] [--json]`,
    `  ${BRAND.cliName} design-ref [id] [--project <dir>] [--query <text>] [--detail efficient|detailed | --detailed] [--from-url <url> [--out <file>]] [--json]`,
    `  ${BRAND.cliName} telemetry [status|on|off|clear] [--json]   Manage opt-in local anonymous telemetry (off by default & in CI)`,
    `  ${BRAND.cliName} completion [powershell|bash|zsh|fish]     Print shell tab-completion script`,
    '',
    'Options:',
    '  -h, --help      Show this help message and exit',
    `  -v, --version   Show ${BRAND.packageName} version and exit`,
    '',
    'Notes:',
    '  - Static checks never execute your repository code or npm scripts.',
    '  - Works on Node.js >= 20.11.0 for all CLI & AI editor commands; local Studio needs Node.js >= 22.13.0.',
    '  - Auto-detects Next.js, React + Vite, Create React App (public/index.html), Static HTML, and monorepo subfolders (frontend/, client/, web/, apps/web/).',
    '  - diff highlights ONLY newly introduced issues by default (--all-findings shows older issues too).',
    '  - --render reuses installed Chrome, Edge, or Chromium. If playwright is missing, static checks still finish cleanly and print `npm i -g playwright`.',
    '  - --url auto safely checks only local ports 3000, 5173, 4321, and 3001.',
  ].join('\n');
}

function formatBrowserEngineLabel(pw) {
  if (!pw?.available) {
    return (
      pw?.remediation ||
      'not found (install Chrome/Edge, set CHROME_PATH, or run: npx playwright install chromium)'
    );
  }
  if (pw.engine === 'playwright-chromium') return 'playwright-chromium (ready)';
  if (pw.engine === 'system-chrome')
    return 'system-chrome (Google Chrome fallback — no Chromium download needed)';
  if (pw.engine === 'system-msedge')
    return 'system-msedge (Microsoft Edge fallback — no Chromium download needed)';
  if (pw.engine === 'custom-chrome') return `custom-chrome (${pw.executable})`;
  return pw.engine || 'ready';
}

async function runDoctor({ targetDir, flags }) {
  const startedAt = Date.now();
  const resolvedProject = await resolveProjectWithNotice(targetDir);
  const effectiveDir = resolvedProject.targetDir;
  const [pw, mcpConfigs] = await Promise.all([
    detectBrowserRuntime(),
    inspectClientMcpConfigs({ project: effectiveDir }).catch(() => ({})),
  ]);
  const cliReady = isMinimumNodeVersion(process.versions.node, MIN_CLI_NODE_VERSION);
  let sqlite = { ok: false, minNodeVersion: MIN_DURABLE_NODE_VERSION, detail: 'unavailable' };
  try {
    const cap = await verifySqliteRuntimeCapability();
    sqlite = {
      ok: true,
      minNodeVersion: cap.minNodeVersion,
      detail: `node:sqlite ready (Node ${cap.nodeVersion} >= ${cap.minNodeVersion})`,
    };
  } catch (error) {
    sqlite = {
      ok: false,
      minNodeVersion: MIN_DURABLE_NODE_VERSION,
      detail: error.message,
    };
  }
  let setup = null;
  let detectionError = null;
  let staticFilesCount = null;
  let dependencies = null;
  try {
    setup = await inspectProjectSetup(effectiveDir, { includeDirs: flags.includeDirs });
    if (setup.adapter === 'static-public-v1') {
      const staticInventory = await inspectProject(effectiveDir);
      staticFilesCount = staticInventory.files.filter((f) => f.kind === 'text').length;
    } else if (setup.adapter === 'react-vite-v1') {
      dependencies =
        setup.dependencies ?? (await inspectReactDependencies(effectiveDir).catch(() => null));
    }
  } catch (error) {
    detectionError = error.message;
  }
  const editableFiles =
    setup?.adapter === 'static-public-v1' && staticFilesCount !== null
      ? staticFilesCount
      : (setup?.files?.length ?? 0);
  const label =
    setup?.detectedLabel ??
    (setup?.adapter === 'static-public-v1' ? 'HTML, CSS and JavaScript' : setup?.adapter);

  const remediations = [];
  if (!sqlite.ok) {
    remediations.push({
      id: 'node-sqlite',
      issue: `UI Design Studio requires Node.js >= ${MIN_DURABLE_NODE_VERSION} (CLI & MCP already work on Node >= ${MIN_CLI_NODE_VERSION}).`,
      command: 'nvm install 22 && nvm use 22  (or: fnm use 22)',
    });
  }
  const browserRemediation = formatBrowserDoctorRemediation(pw);
  if (browserRemediation) {
    remediations.push(browserRemediation);
  }
  if (dependencies && !dependencies.installed) {
    remediations.push({
      id: 'project-dependencies',
      issue: `Project dependencies missing (${(dependencies.missingTools ?? []).join(', ') || 'node_modules'}).`,
      command: dependencies.installCommand || 'npm install --ignore-scripts',
    });
  }
  if (
    setup?.detectedModules?.nextjs?.enabled &&
    setup.detectedModules.nextjs.outputMode !== 'export'
  ) {
    remediations.push({
      id: 'nextjs-preview-mode',
      issue: `Next.js uses "${setup.detectedModules.nextjs.outputMode}" mode (not static export). Prerendered pages are captured automatically; dynamic SSR routes need a local dev server.`,
      command: 'ui-workflow audit --url http://127.0.0.1:3000',
    });
  }
  const detectedClients = Object.entries(mcpConfigs).map(([client, info]) => ({
    client,
    configured: Boolean(info?.configured),
    configFilesFound: Array.isArray(info?.files) ? info.files.length : 0,
    ...(Array.isArray(info?.files) && info.files.length
      ? { paths: info.files.map((f) => f.label) }
      : {}),
  }));
  const anyMcpConfigured = detectedClients.some((c) => c.configured);
  if (!anyMcpConfigured) {
    remediations.push({
      id: 'mcp-connect',
      issue: 'No local AI client has ui-design-workflow configured yet.',
      command: 'ui-workflow connect --auto',
    });
  }

  const loadedRules = await readProjectRules(effectiveDir).catch(() => null);
  const projectRules = loadedRules?.exists ? loadedRules.rules : null;

  const report = {
    version: '1.0',
    command: 'doctor',
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    project: effectiveDir,
    ...(resolvedProject.autoDetected
      ? {
          autoDetectedSubfolder: {
            originalDir: resolvedProject.originalDir,
            relativePath: resolvedProject.relativePath,
            kind: resolvedProject.kind,
            otherCandidates: resolvedProject.otherCandidates,
          },
        }
      : {}),
    cliReady,
    studioReady: sqlite.ok,
    sqlite,
    browserEngine: pw.engine,
    playwright: pw,
    ...(dependencies ? { dependencies } : {}),
    ...(projectRules ? { projectRules } : {}),
    mcpClients: detectedClients,
    remediations,
    timingMs: { totalMs: Date.now() - startedAt },
    detection: setup
      ? {
          status: 'ok',
          adapter: setup.adapter,
          label,
          editableFiles,
          ...(setup.detectedModules ? { detectedModules: setup.detectedModules } : {}),
          ...(setup.suggestedCreateRoots
            ? { suggestedCreateRoots: setup.suggestedCreateRoots }
            : {}),
          ...(setup.workflowModules ? { workflowModules: setup.workflowModules } : {}),
          ...(setup.scoping ? { scoping: setup.scoping } : {}),
        }
      : { status: 'error', reason: detectionError },
  };
  if (flags.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(
      `ui-workflow doctor (Node ${report.node}, ${report.platform}/${report.arch}) [${report.timingMs.totalMs}ms]`,
    );
    console.log(
      `CLI & MCP: ${cliReady ? `ready (Node ${report.node} >= ${MIN_CLI_NODE_VERSION})` : `upgrade needed (requires Node >= ${MIN_CLI_NODE_VERSION})`}`,
    );
    console.log(
      `Local Studio (SQLite): ${sqlite.ok ? `ready (${sqlite.detail})` : `requires Node >= ${MIN_DURABLE_NODE_VERSION} — upgrade: nvm install 22 && nvm use 22 (or fnm use 22)`}`,
    );
    console.log(`Project: ${effectiveDir}`);
    console.log(
      setup
        ? `Stack: ${report.detection.label} (${editableFiles} editable files)`
        : `Stack error: ${detectionError}`,
    );
    if (setup?.detectedModules?.nextjs?.enabled) {
      console.log(
        `Next.js mode: ${setup.detectedModules.nextjs.outputMode}${setup.detectedModules.nextjs.hasServerRoutes ? ' (server/API routes detected)' : ''}`,
      );
    }
    if (dependencies) {
      console.log(
        `Dependencies: ${dependencies.installed ? 'ready' : `missing (${dependencies.missingTools.join(', ')}) — run: ${dependencies.installCommand}`}`,
      );
    }
    if (setup?.scoping?.autoScoped) {
      console.log(
        `Scoping: auto-selected ${setup.scoping.includedFiles}/${setup.scoping.totalCandidates} key files`,
      );
    }
    console.log(`Browser engine: ${formatBrowserEngineLabel(pw)}`);
    const configuredList = detectedClients.filter((c) => c.configured).map((c) => c.client);
    const discoveredList = detectedClients
      .filter((c) => c.configFilesFound > 0)
      .map((c) => c.client);
    console.log(
      `AI clients (MCP): ${configuredList.length ? `connected (${configuredList.join(', ')})` : 'none connected'}${discoveredList.length ? ` | detected: ${discoveredList.join(', ')}` : ''}`,
    );
    if (remediations.length) {
      console.log('Next actions:');
      for (const item of remediations) {
        console.log(`  - [${item.id}] ${item.command}`);
      }
    }
  }
  return setup && cliReady ? 0 : 1;
}

function buildFindingsFromReactCheck(checked, allowedPaths) {
  const findings = [];
  for (const r of (checked.results ?? []).slice(0, 10)) {
    if (r.status !== 'failed') continue;
    const locations = [
      ...String(r.output ?? '').matchAll(
        /^([^\r\n(]+)\((\d{1,6}),(\d{1,6})\): error TS(\d{3,6})/gm,
      ),
    ]
      .map((m) => ({
        path: m[1].replaceAll('\\', '/'),
        line: Number(m[2]),
        column: Number(m[3]),
        code: 'TS' + m[4],
      }))
      .filter((d) => !allowedPaths.size || allowedPaths.has(d.path))
      .slice(0, 10);
    if (locations.length) {
      for (const loc of locations) {
        findings.push({
          id: 'BUILD-TS',
          code: r.name === 'typecheck' ? 'TYPECHECK_FAILED' : 'BUILD_CHECK_FAILED',
          severity: 'high',
          category: 'build',
          path: loc.path,
          line: loc.line,
          message: `${r.name} error ${loc.code} at ${loc.path}:${loc.line}:${loc.column}.`,
          action: `Fix TypeScript error ${loc.code} in ${loc.path}:${loc.line} before re-running render checks.`,
        });
      }
    } else {
      const diags = sourceDiagnostics(r.output, allowedPaths);
      const first = diags[0];
      findings.push({
        id: 'BUILD-FAIL',
        code: r.name === 'typecheck' ? 'TYPECHECK_FAILED' : 'BUILD_CHECK_FAILED',
        severity: 'high',
        category: 'build',
        path: first?.path ?? null,
        line: first?.line ?? null,
        message: first?.message
          ? `${r.name} failed: ${first.message}`
          : `${r.name} failed (exit ${r.exitCode ?? 'unknown'}${r.reason ? `, ${r.reason}` : ''}).`,
        action: first?.message
          ? `Fix ${first.message} before launching browser capture.`
          : `Fix the ${r.name} error before launching browser capture.`,
      });
    }
  }
  return findings;
}

async function runAudit({ targetDir, flags }) {
  const totalStart = Date.now();
  const resolvedProject = flags.url ? null : await resolveProjectWithNotice(targetDir);
  const effectiveDir = resolvedProject ? resolvedProject.targetDir : targetDir;
  const projectRules = (await readProjectRules(effectiveDir).catch(() => null))?.rules ?? null;
  let buildCheckMs = 0;
  let browserCaptureMs = 0;
  let layoutReport = null;
  let buildFindings = [];
  let buildChecks = null;
  let renderSkippedReason = null;
  let browserFallbackHint = null;
  const persistedStateDir = flags.stateDir ? path.resolve(flags.stateDir) : null;
  const tempState = persistedStateDir
    ? persistedStateDir
    : await fs.mkdtemp(path.join(os.tmpdir(), 'ui-workflow-qa-'));
  let buildCacheHit = false;
  try {
    if (persistedStateDir) await fs.mkdir(persistedStateDir, { recursive: true });
    const resolvedRoutes = resolveRoutes({ cliRoutes: flags.routes, projectRules });
    if (flags.url) {
      let targetUrl = flags.url;
      if (targetUrl === 'auto') {
        const probed = await detectLoopbackDevServer();
        if (!probed.found || !probed.url) {
          throw new Error(
            'No local dev server detected on 127.0.0.1 ports 3000, 5173, 4321, or 3001. Start your dev server or pass --url http://127.0.0.1:<port>.',
          );
        }
        targetUrl = probed.url;
      }
      const parsed = new URL(targetUrl);
      if (
        !['http:', 'https:'].includes(parsed.protocol) ||
        !['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname)
      ) {
        throw new Error(
          '--url only permits local http(s):// 127.0.0.1 / localhost preview servers.',
        );
      }
      const captureStart = Date.now();
      const mergedMasks = [...(projectRules?.maskSelectors ?? []), ...(flags.maskSelectors ?? [])];
      if (resolvedRoutes.length > 1 || resolvedRoutes[0] !== '/') {
        layoutReport = await captureMultiRouteUrl({
          baseUrl: targetUrl,
          routes: resolvedRoutes,
          stateDir: tempState,
          projectRules,
          maskSelectors: mergedMasks,
          deterministic: flags.deterministic,
          allowRemoteHttps: false,
        });
      } else {
        const { captureLocalLayout } = await import('./layout-capture.mjs');
        layoutReport = await captureLocalLayout({
          url: targetUrl,
          stateDir: tempState,
          runId: sha256('cli-' + randomUUID()).slice(0, 24),
          mustPreserve: projectRules?.mustPreserve ?? [],
          interactions: projectRules?.interactions ?? [],
          ignoreSelectors: projectRules?.ignoreSelectors ?? [],
          maskSelectors: mergedMasks,
          deterministic: flags.deterministic,
        });
      }
      browserCaptureMs = Date.now() - captureStart;
    } else if (flags.render) {
      const mergedMasks = [...(projectRules?.maskSelectors ?? []), ...(flags.maskSelectors ?? [])];
      const hasPkg = await fs.access(path.join(effectiveDir, 'package.json')).then(
        () => true,
        () => false,
      );
      if (!hasPkg) {
        const { captureDraft } = await import('./draft-preview.mjs');
        const inspected = await inspectProject(effectiveDir);
        const captureStart = Date.now();
        layoutReport = await captureDraft({
          root: inspected.root,
          stateDir: tempState,
          runId: sha256('cli-static-' + randomUUID()).slice(0, 24),
          mustPreserve: projectRules?.mustPreserve ?? [],
          interactions: projectRules?.interactions ?? [],
          ignoreSelectors: projectRules?.ignoreSelectors ?? [],
          maskSelectors: mergedMasks,
          deterministic: flags.deterministic,
        });
        browserCaptureMs = Date.now() - captureStart;
      } else if (flags.trustBuild) {
        const inventory = await inspectReactProject(effectiveDir, {
          editablePaths: [],
          createPaths: [],
        });
        const allowedPaths = new Set(inventory.files.map((f) => f.path));
        const fingerprint = sha256(JSON.stringify(inventory.files.map((f) => [f.path, f.sha256])));
        const buildStart = Date.now();
        const checked = await checkReactProject({
          project: effectiveDir,
          stateDir: tempState,
          expectedFingerprint: fingerprint,
          approved: true,
        });
        buildCheckMs = Date.now() - buildStart;
        buildCacheHit = Boolean(checked.cacheHit);
        buildChecks = (checked.results ?? []).map((r) => ({
          name: r.name,
          status: r.status,
          exitCode: r.exitCode ?? null,
          reason: r.reason ?? null,
          durationMs: r.durationMs ?? null,
        }));
        if (checked.status === 'passed' && checked.built?.path) {
          const { captureDraft } = await import('./draft-preview.mjs');
          const captureStart = Date.now();
          layoutReport = await captureDraft({
            root: checked.built.path,
            stateDir: tempState,
            runId: sha256('cli-react-' + randomUUID()).slice(0, 24),
            mustPreserve: projectRules?.mustPreserve ?? [],
            interactions: projectRules?.interactions ?? [],
            ignoreSelectors: projectRules?.ignoreSelectors ?? [],
            maskSelectors: mergedMasks,
            deterministic: flags.deterministic,
            allowLocalData: Boolean(inventory.projectMetadata?.framework?.startsWith('nextjs-')),
          });
          browserCaptureMs = Date.now() - captureStart;
        } else if (checked.status !== 'passed') {
          // Latency fast-path: skip Chromium startup and return structured build errors + repairHints immediately.
          buildFindings = buildFindingsFromReactCheck(checked, allowedPaths);
          renderSkippedReason =
            'Skipped Playwright browser launch because typecheck/build failed. Fix reported build repairHints first.';
        } else {
          renderSkippedReason = checked.preview?.remediation
            ? `${checked.preview.reason} ${checked.preview.remediation}`
            : checked.preview?.reason ||
              'Build passed but produced no static/prerendered HTML preview.';
        }
      } else {
        throw new Error(
          'Framework rendering requires --trust-build after reviewing the project, or --url with an already running trusted local preview. Source-only audit does not need --render.',
        );
      }
    }

    if (layoutReport?.reportPath) {
      const captured = JSON.parse(await fs.readFile(layoutReport.reportPath, 'utf8'));
      layoutReport = {
        ...layoutReport,
        browserEngine: captured.browserEngine ?? layoutReport.browserEngine ?? null,
        screenshots: captured.screenshots ?? [],
        responsiveWidths: captured.responsiveWidths ?? layoutReport.responsiveWidths ?? [],
        accessibility: captured.accessibility ?? null,
        renderedContrast: captured.renderedContrast ?? null,
        interaction: captured.interaction ?? null,
        preservation: captured.preservation ?? null,
        darkModeTested: Boolean(captured.darkModeTested),
        reducedMotionTested: Boolean(captured.reducedMotionTested),
      };
    }

    if (layoutReport?.status === 'unavailable') {
      const pw = await detectBrowserRuntime().catch(() => null);
      if (pw?.packageAvailable) {
        const detail =
          layoutReport.reason &&
          !/^(?:Installed local|Local) browser checks are unavailable/.test(layoutReport.reason)
            ? ` ${layoutReport.reason}`
            : ' Run `ui-workflow doctor`, then install Google Chrome or Microsoft Edge, set CHROME_PATH, or run `npx playwright install chromium` (plus `npx playwright install-deps chromium` on Linux) before retrying.';
        throw new Error(`Browser checks are unavailable.${detail}`);
      }
      const hasSystemBrowser = Boolean(pw?.executable);
      browserFallbackHint = hasSystemBrowser
        ? 'Static audit completed cleanly. To unlock live screenshots using your installed Chrome, Edge, or Chromium, run: npm i -g playwright'
        : 'Static audit completed cleanly. To unlock live screenshots with Chrome, Edge, or Chromium, run: npm i -g playwright';
      renderSkippedReason = browserFallbackHint;
      layoutReport = null;
    }

    const staticStart = Date.now();
    const report = await auditUiQualityAndSecurity({
      projectDir: effectiveDir,
      includeDirs: flags.includeDirs,
      layoutReport,
      buildFindings,
      buildChecks,
      changedOnly: flags.changedOnly,
      baseRef: flags.baseRef,
    });
    const staticAuditMs = Date.now() - staticStart;
    const timingMs = {
      staticAuditMs,
      ...(buildCheckMs ? { buildCheckMs } : {}),
      ...(buildCacheHit ? { buildCacheHit: true } : {}),
      ...(browserCaptureMs ? { browserCaptureMs } : {}),
      ...(layoutReport?.browserEngine ? { browserEngine: layoutReport.browserEngine } : {}),
      totalMs: Date.now() - totalStart,
      ...(renderSkippedReason ? { browserSkipped: true } : {}),
    };
    const enrichedReport = {
      ...report,
      ...(resolvedProject?.autoDetected
        ? {
            autoDetectedSubfolder: {
              originalDir: resolvedProject.originalDir,
              relativePath: resolvedProject.relativePath,
              kind: resolvedProject.kind,
              otherCandidates: resolvedProject.otherCandidates,
            },
          }
        : {}),
      timingMs,
      ...(layoutReport?.browserEngine ? { browserEngine: layoutReport.browserEngine } : {}),
      ...(buildChecks ? { buildChecks } : {}),
      ...(renderSkippedReason ? { renderSkippedReason } : {}),
      ...(browserFallbackHint ? { browserFallbackHint } : {}),
    };

    let exportedBundle = null;
    if (flags.exportReport) {
      let beforeReport = null;
      if (flags.beforeReport) {
        beforeReport = JSON.parse(await fs.readFile(path.resolve(flags.beforeReport), 'utf8'));
      }
      exportedBundle = await exportShareableAuditReport({
        report: enrichedReport,
        beforeReport,
        outDir: flags.exportReport,
        projectLabel: flags.projectLabel || path.basename(effectiveDir),
        screenshots: layoutReport?.screenshots ?? [],
        timingMs,
      });
    }

    const format = flags.format || (flags.compact ? 'compact' : flags.json ? 'json' : 'text');
    if (flags.fixPrompt) {
      console.log(
        buildAuditFixPrompt(enrichedReport, {
          projectLabel: flags.projectLabel || path.basename(effectiveDir),
        }),
      );
    } else if (format === 'sarif') {
      console.log(JSON.stringify(formatAuditSarif(enrichedReport), null, 2));
    } else if (format === 'redacted-json') {
      console.log(
        JSON.stringify(
          exportRedactedAuditSample(enrichedReport, {
            projectLabel: flags.projectLabel || path.basename(effectiveDir),
            timingMs,
          }),
          null,
          2,
        ),
      );
    } else if (format === 'compact') {
      console.log(
        JSON.stringify(
          {
            ...formatCompactAuditReport(enrichedReport, { timingMs, renderSkippedReason }),
            ...(browserFallbackHint ? { browserFallbackHint } : {}),
            ...(resolvedProject?.autoDetected
              ? { autoDetectedSubfolder: enrichedReport.autoDetectedSubfolder }
              : {}),
            ...(exportedBundle
              ? {
                  exportedReport: {
                    outDir: exportedBundle.outDir,
                    htmlPath: exportedBundle.htmlPath,
                    mdPath: exportedBundle.mdPath,
                    sarifPath: exportedBundle.sarifPath,
                    screenshotsCopied: exportedBundle.screenshotsCopied,
                  },
                }
              : {}),
          },
          null,
          2,
        ),
      );
    } else if (format === 'markdown' || format === 'md' || format === 'pr') {
      process.stdout.write(formatAuditPrMarkdown(enrichedReport));
    } else if (format === 'json') {
      console.log(
        JSON.stringify(
          {
            ...enrichedReport,
            ...(exportedBundle ? { exportedReport: exportedBundle } : {}),
          },
          null,
          2,
        ),
      );
    } else {
      const s = createCliStyler();
      const statusBadge =
        report.status === 'passed'
          ? s.green('PASS')
          : report.status === 'warning'
            ? s.yellow('WARN')
            : s.red('FAIL');
      const checksLabel = layoutReport?.browserEngine
        ? `rendered (${layoutReport.browserEngine})`
        : 'static only';
      const depthNote =
        typeof report.calibratedScore === 'number' && !layoutReport?.browserEngine
          ? ` (depth-calibrated ${report.calibratedScore}/100)`
          : '';
      console.log(
        `${s.bold('ui-workflow audit')}  ${statusBadge}  ${s.bold(`${report.score}/100`)}${depthNote ? s.dim(depthNote) : ''}  ${s.dim(`(${report.summary.framework} · ${report.summary.filesAudited} files · ${timingMs.totalMs}ms${buildCacheHit ? ' · cache hit' : ''})`)}`,
      );
      console.log(
        `  Security: ${report.security.status} (${report.security.findings.length})  |  Craft & A11y: ${report.craft.status} (${report.craft.findings.length})  |  Checks: ${checksLabel}`,
      );
      if (browserFallbackHint) {
        console.log(`  ${s.yellow('Browser note:')} ${browserFallbackHint}`);
      } else if (renderSkippedReason) {
        console.log(`  ${s.dim('Render note:')} ${renderSkippedReason}`);
      }
      if (exportedBundle) {
        console.log(
          `  Report: ${exportedBundle.outDir} (report.html, PR_SUMMARY.md, report.json, report.sarif, ${exportedBundle.screenshotsCopied} screenshot(s))`,
        );
      }
      const displayItems = dedupeAuditDisplayFindings(report);
      if (displayItems.length > 0) {
        console.log('');
        const counts = { critical: 0, high: 0, medium: 0, low: 0 };
        for (const item of displayItems) {
          if (Object.hasOwn(counts, item.severity)) counts[item.severity]++;
          console.log(
            `  ${formatSeverityBadge(item.severity, s)} ${s.bold(item.code)}  ${s.dim(item.location)}`,
          );
          if (item.hint) console.log(`    Fix: ${item.hint}`);
        }
        const parts = Object.entries(counts)
          .filter(([, n]) => n > 0)
          .map(([k, n]) => `${n} ${k}`);
        console.log('');
        console.log(
          `Summary: ${parts.join(', ')} (${displayItems.length} unique issue${displayItems.length === 1 ? '' : 's'})`,
        );
        console.log(
          s.dim('Tip: Run `ui-workflow audit --fix-prompt` for a ready-to-paste AI fix prompt.'),
        );
      }
    }
    if (report.status === 'failed' || (flags.strict && report.status !== 'passed')) return 1;
    return 0;
  } finally {
    if (!persistedStateDir) {
      await fs.rm(tempState, { recursive: true, force: true }).catch(() => {});
    }
  }
}

async function runSkills({ targetDir, flags }) {
  if (flags.id) {
    const guide = await getSkillGuidanceForMcp({
      stateDir: flags.stateDir,
      project: targetDir,
      id: flags.id,
      kind: 'skill',
    });
    if (flags.json) {
      console.log(JSON.stringify(guide, null, 2));
    } else {
      console.log(`${guide.name} [${guide.scope}] (${guide.sourcePath})`);
      console.log(`Trust: ${guide.trust}\n`);
      console.log(guide.content);
    }
    return 0;
  }
  const listing = await listSkillsForMcp({
    stateDir: flags.stateDir,
    project: targetDir,
    includeDisabled: flags.includeDisabled,
    query: flags.query,
  });
  if (flags.json) {
    console.log(JSON.stringify(listing, null, 2));
  } else {
    console.log(`ui-workflow skills (${listing.skills.length} skill(s))`);
    for (const s of listing.skills) {
      console.log(`  - ${s.id} [${s.scope}${s.enabled ? '' : ', disabled'}]: ${s.trigger}`);
    }
    console.log(
      `Design guides (${listing.designGuides.length}): ${listing.designGuides.map((g) => g.id).join(', ')}`,
    );
  }
  return 0;
}

async function runDesignRef({ targetDir, flags }) {
  if (flags.fromUrl) {
    const { extractDesignRefFromUrl } = await import('./design-ref-firecrawl.mjs');
    const extracted = await extractDesignRefFromUrl({ url: flags.fromUrl });
    let writtenPath = null;
    if (flags.out) {
      writtenPath = path.resolve(targetDir, flags.out);
      await fs.mkdir(path.dirname(writtenPath), { recursive: true });
      await fs.writeFile(writtenPath, extracted.designMarkdown, 'utf8');
    }
    if (flags.json) {
      console.log(JSON.stringify({ ...extracted, writtenPath }, null, 2));
    } else {
      if (writtenPath) {
        console.log(`Extracted DESIGN.md tokens from ${extracted.url} -> ${writtenPath}`);
      } else {
        console.log(extracted.designMarkdown);
      }
    }
    return 0;
  }
  if (flags.id) {
    const guide = await getDesignGuide({
      project: targetDir,
      id: flags.id,
      detail: flags.detail ?? 'efficient',
    });
    if (flags.json) {
      console.log(JSON.stringify(guide, null, 2));
    } else {
      console.log(`${guide.name} [${guide.direction} · ${guide.detail}] (${guide.sourcePath})`);
      console.log(`Trust: ${guide.trust}\n`);
      console.log(guide.content);
    }
    return 0;
  }
  const guides = await listDesignGuides({ project: targetDir });
  const needle = String(flags.query ?? '')
    .trim()
    .toLowerCase();
  const filtered = guides.filter((guide) => matchesDesignGuideQuery(guide, needle));
  if (flags.json) {
    console.log(JSON.stringify({ designGuides: filtered }, null, 2));
  } else {
    console.log(`ui-workflow design-ref (${filtered.length} blueprint(s))`);
    for (const g of filtered) {
      console.log(`  - ${g.id} (${g.direction}) | ratio ${g.typographyRatio} | ${g.sourcePath}`);
    }
  }
  return 0;
}

async function runSetup({ targetDir, flags }) {
  const hubRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
  const inspection = await inspectSetupModules({ hubRoot, stateDir: flags.stateDir });
  let selected = normalizeSetupModuleIds(flags.withModules);
  if (
    flags.interactive ||
    (!flags.withProvided && !flags.dryRun && !flags.json && process.stdin.isTTY)
  ) {
    selected = await promptInteractiveSetupModules({
      initialModules: selected,
      inspection,
    });
  }
  const shouldDryRun = flags.dryRun || (!flags.interactive && !flags.withProvided);
  const outcome = await installSetupModules({
    hubRoot,
    stateDir: flags.stateDir,
    modules: selected,
    approved: !shouldDryRun,
    dryRun: shouldDryRun,
  });
  if (flags.json) {
    console.log(JSON.stringify(outcome, null, 2));
  } else {
    console.log(
      `ui-workflow setup (${outcome.dryRun ? 'preview' : 'applied'}): ${outcome.selectedModules.join(', ')}`,
    );
    for (const step of outcome.plan.steps) {
      console.log(`  - [${step.module}] ${step.description}`);
    }
    for (const mod of outcome.inspection.modules) {
      console.log(`  * ${mod.id}: ${mod.installed ? 'ready' : 'not installed'} (${mod.sizeHint})`);
    }
  }
  return 0;
}

async function promptYesNo(question, { input = process.stdin, output = process.stdout } = {}) {
  const rl = readline.createInterface({ input, output });
  try {
    const answer = await rl.question(question);
    return /^y(?:es)?$/i.test(String(answer ?? '').trim());
  } finally {
    rl.close();
  }
}

async function runConnect({ targetDir, flags }, io = {}) {
  const normalizedId = String(flags.id ?? '').toLowerCase();
  const isAuto = flags.auto || flags.all || normalizedId === 'auto' || normalizedId === 'all';
  if (!flags.id && !isAuto) {
    throw new Error(
      'Specify a client or --auto: ui-workflow connect --auto  OR  ui-workflow connect <cursor|antigravity|claude|desktop|codex|opencode>',
    );
  }
  const shouldWrite = flags.write && !flags.dryRun;
  if (isAuto) {
    const baseOpts = {
      mode: flags.attach ? 'attach' : 'standalone',
      scope: flags.scope === 'project' ? 'project' : 'user',
      project: targetDir,
      stateDir: flags.stateDir,
      clientFile: flags.clientFile ?? process.env.STUDIO_CLIENT_FILE ?? null,
      serverName: flags.serverName,
      installRules: flags.rules === true,
      homeDir: io.homeDir,
      env: io.env,
      platform: io.platform,
    };
    let outcome = await connectAutoMcpClients({ ...baseOpts, write: shouldWrite });
    const changedCount = outcome.results.filter((r) => r.changed && !r.error).length;
    const isInteractiveTty =
      Boolean(io.interactive) ||
      (!flags.json &&
        !flags.write &&
        !flags.dryRunExplicit &&
        Boolean(process.stdin.isTTY) &&
        Boolean(process.stdout.isTTY));

    if (!flags.json) {
      console.log(
        `ui-workflow connect --auto (${outcome.dryRun ? 'preview' : 'applied'}): ${outcome.detected.length} client(s) detected`,
      );
      if (outcome.detected.length === 0) {
        console.log(
          'No supported AI client configs were detected yet (Cursor, Antigravity, Claude Code, Claude Desktop, Codex, OpenCode).',
        );
        console.log(
          'To configure a specific client directly, run: ui-workflow connect <cursor|antigravity|claude|desktop|codex|opencode> --write',
        );
        return 0;
      }
      for (const r of outcome.results) {
        if (r.error) {
          console.log(`  - ${r.client}: error — ${r.error}`);
        } else {
          const stateLabel = r.wrote
            ? 'written'
            : r.changed
              ? 'would update'
              : 'already up to date';
          console.log(`  - ${r.client} (${r.mode}, ${stateLabel}): ${r.configPath}`);
          if (r.backupPath) console.log(`    Backup: ${r.backupPath}`);
          if (r.changed && r.diff) console.log(r.diff);
        }
      }
      if (outcome.agentRules?.files?.length) {
        console.log('Agent verification rules:');
        for (const rf of outcome.agentRules.files) {
          console.log(`  - ${rf.id} (${rf.status}): ${rf.path}`);
        }
      }
    }

    if (isInteractiveTty && !shouldWrite && (changedCount > 0 || outcome.agentRules?.changed)) {
      const confirmed = await promptYesNo(
        `Apply these MCP config updates to ${changedCount} detected client(s)? (.bak backups will be created) [y/N]: `,
        io,
      );
      if (confirmed) {
        outcome = await connectAutoMcpClients({ ...baseOpts, write: true });
        for (const r of outcome.results) {
          if (r.wrote) {
            console.log(
              `  Updated ${r.client}: ${r.configPath}${r.backupPath ? ` (backup: ${r.backupPath})` : ''}`,
            );
          } else if (r.error) {
            console.log(`  Failed ${r.client}: ${r.error}`);
          }
        }
        console.log('Done. Reload your AI client(s) to load the ui-design-workflow tools.');
      } else {
        console.log('No files were changed.');
      }
    } else if (!flags.json && !shouldWrite && (changedCount > 0 || outcome.agentRules?.changed)) {
      console.log(
        'Preview only (dry run). Re-run with --write to update all detected clients (.bak backups are created automatically).',
      );
    }

    if (flags.json) {
      console.log(JSON.stringify(outcome, null, 2));
    } else {
      console.log(
        'Tip (optional companion MCP): add Context7 (`npx -y @upstash/context7-mcp`) for version-accurate React, Next.js, and Tailwind v4 docs.',
      );
    }
    return 0;
  }
  const result = await connectMcpClient({
    client: flags.id,
    mode: flags.attach ? 'attach' : 'standalone',
    scope: flags.scope === 'project' ? 'project' : 'user',
    project: targetDir,
    configPath: flags.configPath,
    stateDir: flags.stateDir,
    clientFile: flags.clientFile ?? process.env.STUDIO_CLIENT_FILE ?? null,
    serverName: flags.serverName,
    write: shouldWrite,
    homeDir: io.homeDir,
    env: io.env,
    platform: io.platform,
  });
  if (flags.rules === true) {
    result.agentRules = await installAgentRules({
      projectDir: targetDir,
      clients: [result.client],
      dryRun: !shouldWrite,
      cliName: BRAND.cliName,
    });
  }
  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(
      `ui-workflow connect ${result.client} (${result.mode}, ${result.wrote ? 'written' : 'dry-run'}): ${result.configPath}`,
    );
    if (result.backupPath) console.log(`Backup: ${result.backupPath}`);
    console.log(result.diff);
    if (!result.wrote && result.changed) {
      console.log(
        'Preview only (dry run). Re-run with --write to apply this update (.bak backup created automatically).',
      );
    }
  }
  return 0;
}

async function pathExists(target) {
  try {
    await fs.access(target);
    return true;
  } catch {
    return false;
  }
}

async function repairWindowsRuntimeAcl(stateDir) {
  if (process.platform !== 'win32') return false;
  await fs.mkdir(stateDir, { recursive: true, mode: 0o700 });
  const runtimeDir = path.join(stateDir, 'studio-runtime');
  for (const candidate of [stateDir, runtimeDir]) {
    const stat = await fs.lstat(candidate).catch(() => null);
    if (stat && (!stat.isDirectory() || stat.isSymbolicLink())) return false;
  }
  const script = `$ErrorActionPreference='Stop';
    $priv=$env:STUDIO_STATE_DIR;
    $runtime=[System.IO.Path]::Combine($priv,'studio-runtime');
    $identity=[System.Security.Principal.WindowsIdentity]::GetCurrent();
    $sid=$identity.User;
    $parent=[System.IO.Directory]::GetAccessControl($priv);
    try { $parent.SetOwner($sid); [System.IO.Directory]::SetAccessControl($priv,$parent) } catch {};
    if([System.IO.Directory]::Exists($runtime)) {
      $acl=[System.Security.AccessControl.DirectorySecurity]::new();
      $acl.SetAccessRuleProtection($true,$false);
      foreach($id in @($sid.Value,'S-1-5-18')) {
        $rule=[System.Security.AccessControl.FileSystemAccessRule]::new(
          [System.Security.Principal.SecurityIdentifier]::new($id),'FullControl',
          'ContainerInherit,ObjectInherit','None','Allow'); $acl.AddAccessRule($rule);
      };
      if($identity.Owner -and $identity.Owner.Value -notin @($sid.Value,'S-1-5-18')) {
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
          $identity.Owner,'FullControl','ContainerInherit,ObjectInherit','None','Allow'));
      };
      [System.IO.Directory]::SetAccessControl($runtime,$acl);
    }`;
  await execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
    windowsHide: true,
    timeout: 30000,
    env: { ...process.env, STUDIO_STATE_DIR: stateDir },
  });
  return true;
}

function openBrowserBestEffort(url) {
  if (process.platform === 'win32') {
    void execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', 'Start-Process $env:STUDIO_OPEN_URL'],
      { windowsHide: true, timeout: 8000, env: { ...process.env, STUDIO_OPEN_URL: url } },
    ).catch(() => {});
  } else if (process.platform === 'darwin') {
    void execFileAsync('open', [url], { timeout: 8000 }).catch(() => {});
  } else {
    void execFileAsync('xdg-open', [url], { timeout: 8000 }).catch(() => {});
  }
}

async function resolveStudioRuntimePaths(flags) {
  const coreRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)));
  const candidateHubRoot = path.resolve(coreRoot, '..', '..');
  const inHubRepo =
    (await pathExists(path.join(candidateHubRoot, 'config', 'studio-source-policy.json'))) &&
    (await pathExists(path.join(candidateHubRoot, 'work', 'ui-design-studio', 'package.json')));

  const bundledDist = path.join(coreRoot, 'studio-dist');
  const repoDist = path.join(candidateHubRoot, 'work', 'ui-design-studio', 'dist');
  const publicDir = (await pathExists(path.join(bundledDist, 'index.html')))
    ? bundledDist
    : (await pathExists(path.join(repoDist, 'index.html')))
      ? repoDist
      : null;

  const stateDir = flags.stateDir
    ? path.resolve(flags.stateDir)
    : inHubRepo
      ? path.join(candidateHubRoot, 'work', 'ui-design-studio', '.private')
      : path.join(os.homedir(), '.ui-workflow', 'studio-state');

  const hubRoot = inHubRepo ? candidateHubRoot : coreRoot;
  return { publicDir, stateDir, hubRoot, inHubRepo };
}

async function runStudio({ targetDir, explicitProject = false, flags }) {
  const { controlStudio, startOrAttachStudio, isUnsafeAutoProjectDir } =
    await import('./studio-server.mjs');
  const { publicDir, stateDir, hubRoot, inHubRepo } = await resolveStudioRuntimePaths(flags);

  const rawPort = flags.port !== null ? flags.port : (process.env.STUDIO_PORT ?? '4318');
  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid port "${rawPort}". Use a port number between 0 and 65535.`);
  }

  const runWithAclRecovery = async (fn) => {
    try {
      return await fn();
    } catch (error) {
      if (error?.code === 'STUDIO_AUTHORITY_PRIVATE' && (await repairWindowsRuntimeAcl(stateDir))) {
        return await fn();
      }
      throw error;
    }
  };

  const action = flags.studioAction;
  if (action && action !== 'restart') {
    const result = await runWithAclRecovery(() =>
      controlStudio({ stateDir, action, hubRoot, publicDir: publicDir ?? hubRoot, port }),
    );
    if (flags.json) {
      console.log(JSON.stringify(result));
    } else {
      console.log(`UI Design Studio: ${result.status ?? 'ok'}`);
      if (result.origin) console.log(`  URL: ${result.origin}`);
      if (result.pid) console.log(`  PID: ${result.pid}`);
    }
    return 0;
  }

  if (!publicDir) {
    throw new Error(
      inHubRepo
        ? 'Studio UI bundle is not built yet. Run `npm run build` (or `npm run studio:setup`) and try again.'
        : 'Bundled Studio UI assets (studio-dist/) were not found in this @ui-workflow/core installation. Reinstall the package or run from a built bundle.',
    );
  }

  const skipAutoProject = !explicitProject && isUnsafeAutoProjectDir(targetDir);
  let effectiveProject = skipAutoProject ? null : targetDir;

  if (effectiveProject) {
    let projectStat = null;
    try {
      projectStat = await fs.stat(effectiveProject);
    } catch {
      projectStat = null;
    }
    if (!projectStat || !projectStat.isDirectory()) {
      throw new Error(`Project folder not found: ${effectiveProject}`);
    }
    const resolvedStudioProject = await resolveProjectWithNotice(effectiveProject);
    effectiveProject = resolvedStudioProject.targetDir;
  }

  const runtimeOptions = {
    publicDir,
    stateDir,
    hubRoot,
    defaultProject: effectiveProject,
    port,
    autoRestartStale: true,
  };

  // Persist recent project globally under ~/.ui-workflow/ when running outside the hub repo
  if (!inHubRepo && effectiveProject) {
    const globalRoot = path.join(os.homedir(), '.ui-workflow');
    const recentFile = path.join(globalRoot, 'recent-projects.json');
    try {
      await fs.mkdir(globalRoot, { recursive: true, mode: 0o700 });
      let existing = [];
      try {
        const raw = JSON.parse(await fs.readFile(recentFile, 'utf8'));
        if (Array.isArray(raw?.projects)) existing = raw.projects;
      } catch {}
      const updated = [effectiveProject, ...existing.filter((p) => p !== effectiveProject)].slice(
        0,
        10,
      );
      await fs.writeFile(
        recentFile,
        `${JSON.stringify({ version: 1, projects: updated, updatedAt: new Date().toISOString() }, null, 2)}\n`,
        'utf8',
      );
    } catch {
      // Best-effort global recent-projects tracking
    }
  }

  const server =
    action === 'restart'
      ? await runWithAclRecovery(() => controlStudio({ ...runtimeOptions, action: 'restart' }))
      : await runWithAclRecovery(() => startOrAttachStudio(runtimeOptions));

  const launchUrl = effectiveProject
    ? `${server.origin}/?project=${encodeURIComponent(effectiveProject)}`
    : `${server.origin}/`;
  const payload = {
    ok: true,
    url: launchUrl,
    origin: server.origin,
    project: effectiveProject,
    stateDir: server.stateDir,
    attached: Boolean(server.attached),
    ...(server.restarted ? { restarted: true } : {}),
  };

  if (flags.json) {
    console.log(JSON.stringify(payload));
  } else {
    const stateLabel = payload.restarted
      ? 'Restarted local Studio server'
      : payload.attached
        ? 'Attached to running Studio server'
        : 'Running local Studio server';
    console.log('');
    console.log('  UI Design Studio');
    console.log(`  URL       ${launchUrl}`);
    console.log(
      `  Project   ${effectiveProject ?? '(none selected — pick a web project folder in Studio)'}`,
    );
    console.log(`  Status    ${stateLabel}`);
    console.log(`  Controls  ui-workflow studio --status | --restart | --stop`);
    console.log('');
  }

  if (!flags.noOpen && !flags.json && process.env.CI !== 'true') {
    openBrowserBestEffort(launchUrl);
  }

  if (!server.attached) {
    for (const signal of ['SIGINT', 'SIGTERM']) {
      process.on(signal, async () => {
        await server.close().catch(() => {});
        process.exit(0);
      });
    }
  }
  return 0;
}

async function runSecurityReview({ targetDir, flags }) {
  const hubRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
  const resolvedProject = await resolveProjectWithNotice(targetDir);
  const effectiveDir = resolvedProject.targetDir;
  const report = await runSecurityReviewPipeline({ projectDir: effectiveDir, hubRoot });
  if (flags.format === 'markdown') {
    console.log(buildSecurityReviewMarkdown(report));
  } else if (flags.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(
      `ui-workflow security-review (${report.framework}): ${report.status.toUpperCase()} — score ${report.score}/100 (${report.filesAudited} files)`,
    );
    console.log(`Scanners: ${report.summary.scannersRun.join(', ')}`);
    for (const stage of report.stages) {
      console.log(`  ${stage.order}. ${stage.label} [${stage.status}] — ${stage.detail}`);
    }
    if (report.findings.length) {
      console.log(`Findings (${report.findings.length}):`);
      for (const f of report.findings.slice(0, 15)) {
        const loc = f.path ? `${f.path}${f.line ? ':' + f.line : ''}` : 'project';
        console.log(`  - [${f.severity}] ${f.code} @ ${loc} (${f.scanner}): ${f.action}`);
      }
    }
  }
  return report.status === 'failed' || (flags.strict && report.status !== 'passed') ? 1 : 0;
}

async function runWorkflowRecipe({ targetDir, flags }) {
  const hubRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
  if (flags.list) {
    const projectRules = (await readProjectRules(targetDir).catch(() => null))?.rules ?? null;
    const allRecipes = listAllWorkflowRecipes(projectRules);
    if (flags.json) {
      console.log(JSON.stringify({ recipes: allRecipes }, null, 2));
    } else {
      console.log(`ui-workflow run recipes (${allRecipes.length}):`);
      for (const r of allRecipes) {
        console.log(`  - ${r.id}${r.isCustom ? ' [custom]' : ''}: ${r.name} — ${r.shortDesc}`);
      }
    }
    return 0;
  }

  const resolvedProject = flags.url ? null : await resolveProjectWithNotice(targetDir);
  const effectiveDir = resolvedProject ? resolvedProject.targetDir : targetDir;
  const recipeId = flags.id || 'pr-visual-proof';
  if (flags.exportYaml) {
    const projectRules = (await readProjectRules(effectiveDir).catch(() => null))?.rules ?? null;
    const yaml = generateWorkflowGithubActionYaml({
      recipeId,
      projectRules,
      minScoreThreshold: flags.minScore ?? 75,
      routes: flags.routes,
      previewUrl: Boolean(flags.url || flags.baseUrl),
    });
    if (typeof flags.exportYaml === 'string') {
      const outFile = path.resolve(flags.exportYaml);
      await fs.mkdir(path.dirname(outFile), { recursive: true });
      await fs.writeFile(outFile, yaml, 'utf8');
      if (flags.json) {
        console.log(JSON.stringify({ exported: true, path: outFile, recipeId }, null, 2));
      } else {
        console.log(`Exported GitHub Actions workflow to ${outFile}`);
      }
    } else if (flags.json) {
      console.log(JSON.stringify({ recipeId, yaml }, null, 2));
    } else {
      process.stdout.write(yaml);
    }
    return 0;
  }

  const stateDir = flags.stateDir ? path.resolve(flags.stateDir) : null;
  const result = await executeWorkflowPipeline({
    projectDir: effectiveDir,
    stateDir,
    hubRoot,
    recipeId,
    minScoreThreshold: flags.minScore ?? undefined,
    strictDesignSystem: flags.strict ? true : undefined,
    visualDiffThreshold: flags.threshold,
    failFast: flags.failFast,
    url: flags.url,
    baseUrl: flags.baseUrl,
    baseRef: flags.baseRef,
    baselineName: flags.baselineName,
    routes: flags.routes,
    render: flags.render,
    trustBuild: flags.trustBuild,
    maskSelectors: flags.maskSelectors,
    deterministic: flags.deterministic,
    newOnly: flags.newOnly,
    changedOnly: flags.changedOnly,
    storageMode: 'json',
    persistHistory: Boolean(stateDir),
  });

  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(
      `ui-workflow run [${result.recipeId}] ${result.gatePassed ? 'PASSED' : 'FAILED'} · Score ${result.securityReport.score}/100 · ${result.totalDurationMs}ms`,
    );
    for (const step of result.steps) {
      console.log(
        `  - [${step.status.toUpperCase()}] ${step.title} (${step.durationMs}ms): ${step.summary}`,
      );
    }
    if (result.securityReport.findings.length > 0) {
      console.log(`Top findings (${result.securityReport.findings.length} total):`);
      for (const f of result.securityReport.findings.slice(0, 8)) {
        const loc = f.path ? `${f.path}${f.line ? `:${f.line}` : ''}` : 'project';
        console.log(`  * [${f.severity}] ${f.code} @ ${loc}: ${f.action}`);
      }
    }
  }
  return result.gatePassed ? 0 : 1;
}

async function runBaseline({ targetDir, flags }) {
  const resolvedProject =
    flags.url && !flags.project ? null : await resolveProjectWithNotice(targetDir);
  const effectiveDir = resolvedProject ? resolvedProject.targetDir : targetDir;
  if (flags.list) {
    const baselines = await listVisualBaselines({ projectDir: effectiveDir });
    if (flags.json) {
      console.log(JSON.stringify({ project: effectiveDir, baselines }, null, 2));
    } else if (baselines.length === 0) {
      console.log('No visual baselines saved yet. Run `ui-workflow baseline` to create one.');
    } else {
      console.log(`Saved visual baselines (${baselines.length}):`);
      for (const b of baselines) {
        console.log(
          `  - ${b.name}: score ${b.score}/100 · ${b.screenshotsCount} screenshot(s) · routes ${b.routes.join(', ')} (${b.createdAt})`,
        );
      }
    }
    return 0;
  }
  const saved = await saveVisualBaseline({
    projectDir: effectiveDir,
    name: flags.baselineName,
    url: flags.url,
    routes: flags.routes,
    render: flags.render || Boolean(flags.url),
    trustBuild: flags.trustBuild,
    includeDirs: flags.includeDirs,
    maskSelectors: flags.maskSelectors,
    deterministic: flags.deterministic,
    stateDir: flags.stateDir,
  });
  if (flags.json) {
    console.log(JSON.stringify(saved, null, 2));
  } else {
    console.log(
      `Saved visual baseline "${saved.name}" — score ${saved.score}/100, ${saved.screenshotsCount} screenshot(s), ${saved.landmarksCount} landmark(s)`,
    );
    console.log(`  Path: ${saved.baselineDir}`);
    console.log(`  Routes: ${saved.routes.join(', ')}`);
  }
  return 0;
}

async function runInit({ targetDir, flags }, io = {}) {
  const resolvedProject = await resolveProjectWithNotice(targetDir);
  const effectiveDir = resolvedProject.targetDir;
  const result = await initProjectWorkflow({
    projectDir: effectiveDir,
    yes: flags.yes,
    dryRun: flags.dryRun,
    ci: flags.ci,
    hook: flags.hook,
    connect: flags.connect,
    agentHooks: flags.agentHooks,
    rules: flags.rules !== false,
    homeDir: io.homeDir,
    env: io.env,
    platform: io.platform,
  });
  if (flags.json) {
    console.log(
      JSON.stringify(
        {
          ...result,
          ...(resolvedProject.autoDetected
            ? {
                autoDetectedSubfolder: {
                  originalDir: resolvedProject.originalDir,
                  relativePath: resolvedProject.relativePath,
                  kind: resolvedProject.kind,
                  otherCandidates: resolvedProject.otherCandidates,
                },
              }
            : {}),
        },
        null,
        2,
      ),
    );
    return 0;
  }
  console.log(
    `${BRAND.cliName} init (${result.dryRun ? 'preview' : 'ready'}): ${result.detected.stackLabel}`,
  );
  console.log(
    `  Pages (${result.rules.rules.routes.length}): ${result.rules.rules.routes.join(', ')}`,
  );
  console.log(`  Rules (${result.rules.status}): ${result.rules.path}`);
  if (result.ci) {
    console.log(
      `  GitHub Action (${result.ci.status}): ${result.ci.path}${result.ci.reason ? ` — ${result.ci.reason}` : ''}`,
    );
  }
  if (result.hook) {
    console.log(
      `  Pre-push hook (${result.hook.status}): ${result.hook.path}${result.hook.reason ? ` — ${result.hook.reason}` : ''}`,
    );
  }
  if (result.agentHooks) {
    for (const item of result.agentHooks) {
      console.log(`  AI editor hook [${item.id}] (${item.status}): ${item.path}`);
    }
  }
  if (result.agentRules?.files?.length) {
    for (const item of result.agentRules.files) {
      console.log(`  Agent rules [${item.id}] (${item.status}): ${item.path}`);
    }
  }
  if (result.connect) {
    console.log(
      `  AI editors (${result.connect.dryRun ? 'preview' : 'connected'}): ${result.connect.detected.length} detected`,
    );
  }
  console.log('');
  console.log('Next steps:');
  for (let i = 0; i < result.nextSteps.length; i++) {
    console.log(`  ${i + 1}. ${result.nextSteps[i]}`);
  }
  return 0;
}

async function runDiff({ targetDir, flags }) {
  const hasUrlPair = Boolean(flags.url && flags.baseUrl);
  const resolvedProject = hasUrlPair ? null : await resolveProjectWithNotice(targetDir);
  const effectiveDir = resolvedProject ? resolvedProject.targetDir : targetDir;
  const diffResult = await runVisualDiff({
    projectDir: hasUrlPair ? null : effectiveDir,
    baseRef: flags.baseRef,
    baselineName: flags.baselineName,
    url: flags.url,
    baseUrl: flags.baseUrl,
    routes: flags.routes,
    render: flags.render || Boolean(flags.url),
    trustBuild: flags.trustBuild,
    threshold: flags.threshold,
    includeDirs: flags.includeDirs,
    maskSelectors: flags.maskSelectors,
    deterministic: flags.deterministic,
    newOnly: flags.newOnly,
    retryOnVisualDiff: flags.retryOnVisualDiff,
    proofUrl: flags.proofUrl,
    stateDir: flags.stateDir,
    exportReportDir: flags.exportReport,
    projectLabel: flags.projectLabel,
  });

  if (flags.fixPrompt) {
    console.log(diffResult.aiFixPrompt);
  } else if (flags.prProof || flags.format === 'markdown' || flags.format === 'md') {
    process.stdout.write(diffResult.prProofMarkdown);
  } else if (flags.json) {
    console.log(
      JSON.stringify(
        {
          ...diffResult,
          ...(resolvedProject?.autoDetected
            ? {
                autoDetectedSubfolder: {
                  originalDir: resolvedProject.originalDir,
                  relativePath: resolvedProject.relativePath,
                  kind: resolvedProject.kind,
                  otherCandidates: resolvedProject.otherCandidates,
                },
              }
            : {}),
        },
        null,
        2,
      ),
    );
  } else {
    const s = createCliStyler();
    const scoreSign = diffResult.delta.scoreDelta >= 0 ? '+' : '';
    const statusBadge = diffResult.passed ? s.green('PASS') : s.red('NEEDS REVIEW');
    console.log(
      `${s.bold(`${BRAND.cliName} diff`)}  ${statusBadge}  ${diffResult.comparisonLabel} ${s.dim(`(${diffResult.durationMs}ms)`)}`,
    );
    console.log(
      `  Score: ${diffResult.delta.beforeScore}/100 -> ${diffResult.delta.afterScore}/100 (${scoreSign}${diffResult.delta.scoreDelta})  |  New: ${diffResult.delta.introducedCount}  Fixed: ${diffResult.delta.resolvedCount}  Unchanged: ${diffResult.delta.remainingCount}`,
    );
    console.log(`  Visual: ${diffResult.visualDiff.summary}`);
    if (diffResult.browserFallbackHint) {
      console.log(`  ${s.yellow('Browser note:')} ${diffResult.browserFallbackHint}`);
    }
    if (diffResult.delta.introduced?.length) {
      const seen = new Set();
      console.log('');
      console.log(`  New issues (${diffResult.delta.introducedCount}):`);
      for (const item of diffResult.delta.introduced) {
        const key = `${item.code}::${item.location}`;
        if (seen.has(key)) continue;
        seen.add(key);
        console.log(
          `    ${formatSeverityBadge(item.severity, s)} ${s.bold(item.code)}  ${s.dim(item.location)}`,
        );
        const hint = item.action || item.message;
        if (hint) console.log(`      Fix: ${hint}`);
        if (seen.size >= 10) break;
      }
      console.log('');
      console.log(
        s.dim('Tip: Run `ui-workflow diff --fix-prompt` for a ready-to-paste AI fix prompt.'),
      );
    }
    if (diffResult.delta.layoutShifts?.length) {
      console.log(`  Layout shifts (${diffResult.delta.layoutShifts.length}):`);
      for (const shift of diffResult.delta.layoutShifts.slice(0, 6)) {
        console.log(`    - ${shift.summary}`);
      }
    }
    if (diffResult.exportedReport) {
      console.log(
        `  Interactive report: ${diffResult.exportedReport.htmlPath} (${diffResult.exportedReport.screenshotsCount} screenshot pair(s))`,
      );
    }
  }
  if (!diffResult.passed || (flags.strict && diffResult.delta.introducedCount > 0)) return 1;
  return 0;
}

export function buildCompletionScript(shellInput = '', { platform = process.platform } = {}) {
  const raw = String(shellInput || '')
    .trim()
    .toLowerCase();
  const shell =
    raw === 'pwsh' || raw === 'ps' || raw === 'powershell'
      ? 'powershell'
      : raw === 'bash' || raw === 'zsh' || raw === 'fish'
        ? raw
        : !raw
          ? platform === 'win32'
            ? 'powershell'
            : 'bash'
          : null;
  if (!shell) {
    throw new Error(
      `Unsupported shell "${shellInput}". Supported shells: powershell, bash, zsh, fish.`,
    );
  }

  const cli = BRAND.cliName;
  const commands = [...CLI_COMMANDS];
  const recipes = WORKFLOW_RECIPES.map((r) => r.id);
  const clients = ['cursor', 'antigravity', 'claude', 'desktop', 'codex', 'opencode'];
  const shells = ['powershell', 'bash', 'zsh', 'fish'];
  const commandFlags = {
    init: [
      '--yes',
      '--ci',
      '--hook',
      '--connect',
      '--agent-hooks',
      '--rules',
      '--no-rules',
      '--dry-run',
      '--json',
    ],
    studio: ['--port', '--no-open', '--status', '--stop', '--restart', '--state-dir', '--json'],
    audit: [
      '--project',
      '--include-dirs',
      '--changed-only',
      '--base',
      '--routes',
      '--mask',
      '--deterministic',
      '--render',
      '--trust-build',
      '--url',
      '--export-report',
      '--before-report',
      '--strict',
      '--compact',
      '--fix-prompt',
      '--pr-summary',
      '--sarif',
      '--json',
    ],
    baseline: [
      '--name',
      '--list',
      '--routes',
      '--mask',
      '--deterministic',
      '--url',
      '--render',
      '--trust-build',
      '--json',
    ],
    diff: [
      '--base',
      '--baseline',
      '--url',
      '--base-url',
      '--routes',
      '--mask',
      '--deterministic',
      '--new-only',
      '--all-findings',
      '--no-retry',
      '--proof-url',
      '--render',
      '--trust-build',
      '--pr-proof',
      '--fix-prompt',
      '--export-report',
      '--threshold',
      '--strict',
      '--json',
    ],
    run: [
      ...recipes,
      '--list',
      '--export-yaml',
      '--min-score',
      '--routes',
      '--mask',
      '--deterministic',
      '--url',
      '--base',
      '--fail-fast',
      '--strict',
      '--json',
    ],
    connect: [
      ...clients,
      '--auto',
      '--rules',
      '--write',
      '--dry-run',
      '--standalone',
      '--attach',
      '--client-file',
      '--scope',
      '--config-path',
      '--json',
    ],
    doctor: ['--project', '--include-dirs', '--json'],
    setup: ['--interactive', '--with=', '--dry-run', '--json'],
    skills: ['--project', '--query', '--json'],
    'design-ref': [
      '--project',
      '--query',
      '--detail',
      '--detailed',
      '--from-url',
      '--out',
      '--json',
    ],
    'security-review': ['--project', '--base', '--sarif', '--pr-summary', '--json'],
    proof: [
      'pack',
      'view',
      'push',
      '--project',
      '--base',
      '--baseline',
      '--url',
      '--base-url',
      '--routes',
      '--render',
      '--out',
      '--endpoint',
      '--commit',
      '--repo',
      '--pr',
      '--json',
    ],
    telemetry: ['status', 'on', 'off', 'clear', '--json'],
    completion: shells,
    check: ['--changed-only', '--base', '--url', '--render', '--compact', '--strict', '--json'],
    watch: ['--changed-only', '--base', '--debounce', '--include-dirs'],
    ignore: ['--code', '--file', '--selector', '--reason', '--remove', '--project', '--json'],
  };

  if (shell === 'powershell') {
    const mapEntries = Object.entries(commandFlags)
      .map(([cmd, list]) => `    '${cmd}' = @(${list.map((item) => `'${item}'`).join(', ')})`)
      .join('\n');
    return [
      `# ${cli} PowerShell tab-completion`,
      `# Current session:  ${cli} completion powershell | Invoke-Expression`,
      `# Permanent setup:  Add-Content -Path $PROFILE -Value '${cli} completion powershell | Invoke-Expression'`,
      `Register-ArgumentCompleter -Native -CommandName '${cli}', '${cli}.cmd' -ScriptBlock {`,
      `  param($wordToComplete, $commandAst, $cursorPosition)`,
      `  $commands = @(${commands.map((c) => `'${c}'`).join(', ')}, '--help', '--version')`,
      `  $subMap = @{`,
      mapEntries,
      `  }`,
      `  $elements = @($commandAst.CommandElements | ForEach-Object { $_.Extent.Text })`,
      `  $cmd = if ($elements.Count -ge 2) { $elements[1] } else { '' }`,
      `  $candidates = if ($elements.Count -le 2 -and ($wordToComplete -or $elements.Count -eq 1)) {`,
      `    $commands`,
      `  } elseif ($subMap.ContainsKey($cmd)) {`,
      `    $subMap[$cmd]`,
      `  } else {`,
      `    $commands`,
      `  }`,
      `  $candidates | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {`,
      `    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)`,
      `  }`,
      `}`,
    ].join('\n');
  }

  if (shell === 'bash') {
    const cases = Object.entries(commandFlags)
      .map(([cmd, list]) => `    ${cmd}) opts="${list.join(' ')}" ;;`)
      .join('\n');
    return [
      `# ${cli} Bash tab-completion`,
      `# Enable: eval "$(${cli} completion bash)"`,
      `_ui_workflow_completions() {`,
      `  local cur prev cmd opts`,
      `  cur="\${COMP_WORDS[COMP_CWORD]}"`,
      `  cmd="\${COMP_WORDS[1]}"`,
      `  if [[ \${COMP_CWORD} -eq 1 ]]; then`,
      `    COMPREPLY=( $(compgen -W "${commands.join(' ')} --help --version" -- "$cur") )`,
      `    return 0`,
      `  fi`,
      `  case "$cmd" in`,
      cases,
      `    *) opts="--help --version" ;;`,
      `  esac`,
      `  COMPREPLY=( $(compgen -W "$opts" -- "$cur") )`,
      `}`,
      `complete -o default -F _ui_workflow_completions ${cli}`,
    ].join('\n');
  }

  if (shell === 'zsh') {
    const cases = Object.entries(commandFlags)
      .map(([cmd, list]) => `    ${cmd}) compadd -- ${list.join(' ')} ;;`)
      .join('\n');
    return [
      `#compdef ${cli}`,
      `# ${cli} Zsh tab-completion`,
      `# Enable: eval "$(${cli} completion zsh)"`,
      `_ui_workflow() {`,
      `  if (( CURRENT == 2 )); then`,
      `    compadd -- ${commands.join(' ')} --help --version`,
      `    return`,
      `  fi`,
      `  case "$words[2]" in`,
      cases,
      `    *) compadd -- --help --version ;;`,
      `  esac`,
      `}`,
      `compdef _ui_workflow ${cli}`,
    ].join('\n');
  }

  // fish
  const lines = [
    `# ${cli} Fish tab-completion`,
    `# Enable: ${cli} completion fish | source`,
    `complete -c ${cli} -n "__fish_use_subcommand" -a "${commands.join(' ')}"`,
    ...Object.entries(commandFlags).map(
      ([cmd, list]) =>
        `complete -c ${cli} -n "__fish_seen_subcommand_from ${cmd}" -a "${list.join(' ')}"`,
    ),
  ];
  return lines.join('\n');
}

const WATCH_IGNORE_RE =
  /(?:^|[\\/])(?:\.git|node_modules|\.next|dist|build|coverage|output|outputs|\.ui-workflow|\.private|\.studio-state)(?:[\\/]|$)/i;
const WATCH_SOURCE_EXT_RE = /\.(?:html?|css|scss|sass|less|[cm]?[jt]sx?|svg|json)$/i;

export function formatWatchStatusLine(report, durationMs) {
  const counts = report?.priorityCounts ?? { mustFix: 0, shouldReview: 0, polish: 0 };
  const ms = Math.max(1, Math.round(Number(durationMs) || 1));
  if (counts.mustFix > 0) {
    return `${counts.mustFix} must fix — run with --fix-prompt · ${ms}ms`;
  }
  if (counts.shouldReview > 0) {
    return `Needs review · 0 must fix · ${counts.shouldReview} to review · ${ms}ms`;
  }
  return `Looks good · 0 must fix · ${ms}ms`;
}

export function createDebouncedWatcher({
  dir,
  debounceMs = 180,
  onTrigger,
  watchFn = fsWatch,
  filterFile = (filename) =>
    !filename || (!WATCH_IGNORE_RE.test(filename) && WATCH_SOURCE_EXT_RE.test(filename)),
} = {}) {
  let timer = null;
  let closed = false;
  let pendingFile = null;
  let watcher = null;
  const safeDelay = Math.max(20, Math.min(5000, Number(debounceMs) || 180));

  const scheduleRun = (filename) => {
    if (closed) return;
    if (filename && !filterFile(String(filename))) return;
    pendingFile = filename ? String(filename) : pendingFile;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = null;
      const changedFile = pendingFile;
      pendingFile = null;
      if (!closed && typeof onTrigger === 'function') {
        void onTrigger(changedFile);
      }
    }, safeDelay);
  };

  try {
    watcher = watchFn(
      dir,
      { recursive: process.platform === 'win32' || process.platform === 'darwin' },
      (_eventType, filename) => {
        scheduleRun(filename);
      },
    );
  } catch {
    watcher = watchFn(dir, {}, (_eventType, filename) => {
      scheduleRun(filename);
    });
  }

  return {
    notify: scheduleRun,
    close() {
      closed = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      try {
        watcher?.close?.();
      } catch {}
    },
  };
}

async function runCheck({ targetDir, flags }) {
  const resolvedProject = flags.url ? null : await resolveProjectWithNotice(targetDir);
  const effectiveDir = resolvedProject ? resolvedProject.targetDir : targetDir;
  const packet = await verifyUiChange({
    projectDir: effectiveDir,
    changedOnly: flags.changedOnly || !flags.allFindings,
    baseRef: flags.baseRef,
    url: flags.url,
    render: flags.render ? true : 'auto',
    includeDirs: flags.includeDirs,
    stateDir: flags.stateDir,
  });
  if (flags.compact || flags.json) {
    console.log(JSON.stringify(packet, null, flags.compact ? 0 : 2));
  } else {
    const s = createCliStyler();
    const badge =
      packet.verdict.status === 'passed'
        ? s.green(packet.verdict.label)
        : packet.verdict.status === 'warning'
          ? s.yellow(packet.verdict.label)
          : s.red(packet.verdict.label);
    console.log(
      `${badge} · ${packet.counts.mustFix} must fix · ${packet.counts.shouldReview} to review · ${packet.meta.durationMs}ms`,
    );
    for (const issue of packet.topIssues) {
      const loc = issue.file
        ? `${issue.file}${issue.line ? `:${issue.line}` : ''}`
        : issue.selector || 'page';
      console.log(`  - [${issue.priority}] ${loc}: ${issue.plainReason}`);
    }
    if (packet.nextAction !== 'done') {
      console.log(`Next: ${packet.nextAction}`);
    }
  }
  if (packet.verdict.status === 'failed') return 1;
  if (flags.strict && packet.counts.shouldReview > 0) return 1;
  return 0;
}

async function runIgnore({ targetDir, flags }) {
  const resolvedProject = await resolveProjectWithNotice(targetDir);
  const effectiveDir = resolvedProject.targetDir;
  if (!flags.code && !flags.selector) {
    throw new Error(
      'Pass --code <FINDING_CODE> and/or --selector "<css>" (with optional --file <path> --reason "<why>").',
    );
  }
  const result = flags.remove
    ? await removeIgnoreRuleFromProjectRules(
        effectiveDir,
        { code: flags.code, file: flags.file, selector: flags.selector },
        { approved: true },
      )
    : await addIgnoreRuleToProjectRules(
        effectiveDir,
        {
          code: flags.code,
          file: flags.file,
          selector: flags.selector,
          reason: flags.reason,
        },
        { approved: true },
      );
  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else if (flags.remove) {
    console.log(
      result.removed
        ? `Removed ignore rule from ${result.path}`
        : `No matching ignore rule found in ${result.path}`,
    );
  } else {
    console.log(`Saved ignore rule to ${result.path}`);
  }
  return 0;
}

async function runWatch({ targetDir, flags }) {
  const resolvedProject = await resolveProjectWithNotice(targetDir);
  const effectiveDir = resolvedProject.targetDir;
  let running = false;
  let queued = false;

  const executeOnce = async (changedFile = null) => {
    if (running) {
      queued = true;
      return;
    }
    running = true;
    try {
      const t0 = Date.now();
      const report = await auditUiQualityAndSecurity({
        projectDir: effectiveDir,
        includeDirs: flags.includeDirs,
        changedOnly: flags.changedOnly,
        baseRef: flags.baseRef,
        useCache: true,
      });
      const elapsed = Date.now() - t0;
      const prefix = changedFile ? `[${changedFile}] ` : '';
      console.log(`${prefix}${formatWatchStatusLine(report, elapsed)}`);
    } catch (err) {
      console.error(`Watch check error: ${err?.message ?? String(err)}`);
    } finally {
      running = false;
      if (queued) {
        queued = false;
        void executeOnce();
      }
    }
  };

  console.log(`Watching ${effectiveDir} (Ctrl+C to stop)...`);
  await executeOnce();
  const handle = createDebouncedWatcher({
    dir: effectiveDir,
    debounceMs: flags.debounceMs,
    onTrigger: executeOnce,
  });
  return await new Promise((resolve) => {
    const shutdown = () => {
      handle.close();
      resolve(0);
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
}

async function runProof({ targetDir, flags }) {
  const sub = String(flags.id || 'pack').toLowerCase();
  const { packProofBundle, buildProofViewer, pushProofBundle } = await import('./proof-bundle.mjs');

  if (sub === 'view') {
    const outFile = flags.out ? path.resolve(flags.out) : null;
    const viewed = await buildProofViewer({ bundleDir: targetDir, outFile });
    if (flags.json) {
      console.log(JSON.stringify(viewed, null, 2));
    } else {
      console.log(
        `Generated interactive Proof Viewer -> ${viewed.outFile} (${viewed.screenshotCount} screenshot(s), ${viewed.bytes} bytes, sha256=${viewed.bundleSha256.slice(0, 12)})`,
      );
    }
    return 0;
  }

  if (sub === 'push') {
    const pushed = await pushProofBundle({
      bundleDir: targetDir,
      endpoint: flags.endpoint,
      commitSha: flags.commitSha || process.env.GITHUB_SHA || null,
      repo: flags.repo || process.env.GITHUB_REPOSITORY || null,
      prNumber: flags.prNumber ?? null,
    });
    if (flags.json) {
      console.log(JSON.stringify(pushed, null, 2));
    } else {
      console.log(
        `Uploaded Proof Bundle v1 -> ${pushed.viewerUrl} (sha256=${pushed.bundleSha256.slice(0, 12)}${pushed.expiresAt ? `, expires=${pushed.expiresAt}` : ''})`,
      );
    }
    return 0;
  }

  if (sub !== 'pack') {
    throw new Error(
      `Unsupported proof subcommand "${sub}". Use \`ui-workflow proof pack\`, \`ui-workflow proof view <bundleDir>\`, or \`ui-workflow proof push <bundleDir> --endpoint <url>\`.`,
    );
  }
  const hasUrlPair = Boolean(flags.url && flags.baseUrl);
  const diffResult = await runVisualDiff({
    projectDir: hasUrlPair ? null : targetDir,
    baseRef: flags.baseRef,
    baselineName: flags.baselineName,
    url: flags.url,
    baseUrl: flags.baseUrl,
    routes: flags.routes,
    render: Boolean(flags.render || flags.url),
    newOnly: flags.allFindings ? false : flags.newOnly,
    maskSelectors: flags.maskSelectors,
    deterministic: flags.deterministic,
    stateDir: flags.stateDir,
    proofUrl: flags.proofUrl,
  });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const outDir = flags.out
    ? path.resolve(targetDir, flags.out)
    : path.join(targetDir, '.ui-workflow', 'proof-bundles', stamp);
  const packed = await packProofBundle({
    diffResult,
    outDir,
    projectDir: hasUrlPair ? null : targetDir,
  });
  if (flags.json) {
    console.log(JSON.stringify(packed, null, 2));
  } else {
    console.log(
      `Packed Proof Bundle v1 -> ${packed.outDir} (${packed.manifest.files.length} file(s), ${packed.totalBytes} bytes, sha256=${packed.manifest.bundleSha256.slice(0, 12)})`,
    );
  }
  return 0;
}

async function runTelemetry({ flags }) {
  const {
    isTelemetryEnabled,
    setTelemetryEnabled,
    clearTelemetryLog,
    telemetryConfigPath,
    telemetryLogPath,
    readTelemetryEvents,
  } = await import('./telemetry.mjs');
  const action = String(flags.id || 'status').toLowerCase();
  let payload;
  if (action === 'on' || action === 'enable') {
    payload = await setTelemetryEnabled(true);
  } else if (action === 'off' || action === 'disable') {
    payload = await setTelemetryEnabled(false);
  } else if (action === 'clear') {
    payload = await clearTelemetryLog();
  } else {
    const status = isTelemetryEnabled();
    const events = await readTelemetryEvents();
    payload = {
      enabled: status.enabled,
      reason: status.reason,
      localOnly: true,
      networkSender: false,
      eventCount: events.length,
      configPath: telemetryConfigPath(),
      logPath: telemetryLogPath(),
    };
  }
  if (flags.json) {
    console.log(JSON.stringify(payload, null, 2));
  } else if (action === 'on' || action === 'enable') {
    console.log(
      `Opt-in local telemetry enabled (${payload.logPath}). No data is sent over the network.`,
    );
  } else if (action === 'off' || action === 'disable') {
    console.log('Opt-in local telemetry disabled.');
  } else if (action === 'clear') {
    console.log(`Cleared local telemetry log (${payload.logPath}).`);
  } else {
    console.log(
      `Local anonymous telemetry: ${payload.enabled ? 'enabled' : 'disabled'} (${payload.reason}) · ${payload.eventCount} local event(s) · zero network transmission.`,
    );
  }
  return 0;
}

async function runCompletion({ flags }) {
  console.log(buildCompletionScript(flags.id || ''));
  return 0;
}

export async function runCli(argv = process.argv, io = {}) {
  const { command, targetDir, explicitProject, flags } = parseArgs(argv);
  if (flags.help) {
    console.log(usageText());
    return 0;
  }
  if (flags.version) {
    const pkgPath = fileURLToPath(new URL('./package.json', import.meta.url));
    const pkg = JSON.parse(await fs.readFile(pkgPath, 'utf8'));
    console.log(`${pkg.name} ${pkg.version}`);
    return 0;
  }
  const nodeCheck = checkCliNodeVersion(command);
  if (!nodeCheck.ok) {
    throw new Error(nodeCheck.message);
  }
  const startedAt = Date.now();
  const dispatch = async () => {
    if (command === 'init') return runInit({ targetDir, flags }, io);
    if (command === 'studio') return runStudio({ targetDir, explicitProject, flags });
    if (command === 'check') return runCheck({ targetDir, flags });
    if (command === 'watch') return runWatch({ targetDir, flags });
    if (command === 'ignore') return runIgnore({ targetDir, flags });
    if (command === 'run') return runWorkflowRecipe({ targetDir, flags });
    if (command === 'baseline') return runBaseline({ targetDir, flags });
    if (command === 'diff') return runDiff({ targetDir, flags });
    if (command === 'proof') return runProof({ targetDir, flags });
    if (command === 'setup') return runSetup({ targetDir, flags });
    if (command === 'connect') return runConnect({ targetDir, flags }, io);
    if (command === 'skills') return runSkills({ targetDir, flags });
    if (command === 'design-ref') return runDesignRef({ targetDir, flags });
    if (command === 'security-review') return runSecurityReview({ targetDir, flags });
    if (command === 'telemetry') return runTelemetry({ flags });
    if (command === 'completion') return runCompletion({ flags });
    return command === 'doctor' ? runDoctor({ targetDir, flags }) : runAudit({ targetDir, flags });
  };
  let exitCode = 0;
  try {
    exitCode = await dispatch();
    return exitCode;
  } catch (err) {
    exitCode = 1;
    throw err;
  } finally {
    if (command !== 'telemetry' && command !== 'completion' && command !== 'watch') {
      import('./telemetry.mjs')
        .then(({ recordTelemetryEvent }) =>
          recordTelemetryEvent({
            command,
            durationMs: Date.now() - startedAt,
            exitCode: typeof exitCode === 'number' ? exitCode : 0,
          }),
        )
        .catch(() => {});
    }
  }
}

function isCliEntrypoint() {
  if (!process.argv[1]) return false;
  const selfFile = fileURLToPath(import.meta.url);
  try {
    return realpathSync(path.resolve(process.argv[1])) === realpathSync(selfFile);
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(selfFile);
  }
}

if (isCliEntrypoint()) {
  runCli(process.argv)
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error) => {
      console.error(error?.message ?? String(error));
      process.exitCode = 1;
    });
}
