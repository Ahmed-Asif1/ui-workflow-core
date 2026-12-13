/**
 * 1-command `ui-workflow init [dir]` project setup:
 * Auto-detects stack (Static, React/Vite, Next.js, Tailwind, shadcn/ui) and routes (up to 8),
 * merges `.ui-workflow.json` non-destructively, and optionally installs CI workflow,
 * non-destructive pre-push hook, MCP auto-connect, and AI editor auto-check hooks.
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { readProjectRules, writeProjectRules } from './project-rules.mjs';
import {
  connectAutoMcpClients,
  discoverInstalledMcpClients,
  installAgentRules,
} from './mcp-connect.mjs';
import { BRAND } from './brand.mjs';

const MAX_AUTO_ROUTES = 8;
const PRE_PUSH_MARKER = '# ui-workflow-pre-push-check';
const AGENTS_MD_MARKER = '<!-- ui-workflow:agent-check -->';

async function pathExists(target) {
  try {
    await fs.access(target);
    return true;
  } catch {
    return false;
  }
}

async function readJsonSafe(filePath) {
  try {
    return JSON.parse(await fs.readFile(filePath, 'utf8'));
  } catch {
    return null;
  }
}

async function discoverNextAppRoutes(appDir, prefix = '', depth = 0, out = []) {
  if (depth > 3 || out.length >= MAX_AUTO_ROUTES) return out;
  let entries = [];
  try {
    entries = await fs.readdir(appDir, { withFileTypes: true });
  } catch {
    return out;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  const hasPage = entries.some((e) => e.isFile() && /^page\.(?:tsx|jsx|ts|js|mdx)$/.test(e.name));
  if (hasPage) {
    const route = prefix || '/';
    if (!out.includes(route)) out.push(route);
  }
  for (const entry of entries) {
    if (out.length >= MAX_AUTO_ROUTES) break;
    if (!entry.isDirectory()) continue;
    const name = entry.name;
    if (
      name === 'api' ||
      name.startsWith('_') ||
      name.startsWith('.') ||
      name.startsWith('@') ||
      name.includes('[')
    ) {
      continue;
    }
    const isRouteGroup = name.startsWith('(') && name.endsWith(')');
    const nextPrefix = isRouteGroup ? prefix : `${prefix}/${name}`;
    await discoverNextAppRoutes(path.join(appDir, name), nextPrefix, depth + 1, out);
  }
  return out;
}

async function discoverNextPagesRoutes(pagesDir, prefix = '', depth = 0, out = []) {
  if (depth > 2 || out.length >= MAX_AUTO_ROUTES) return out;
  let entries = [];
  try {
    entries = await fs.readdir(pagesDir, { withFileTypes: true });
  } catch {
    return out;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (out.length >= MAX_AUTO_ROUTES) break;
    const name = entry.name;
    if (name === 'api' || name.startsWith('_') || name.startsWith('.') || name.includes('[')) {
      continue;
    }
    const full = path.join(pagesDir, name);
    if (entry.isDirectory()) {
      await discoverNextPagesRoutes(full, `${prefix}/${name}`, depth + 1, out);
    } else if (entry.isFile() && /\.(?:tsx|jsx|ts|js|mdx)$/.test(name)) {
      const stem = name.replace(/\.(?:tsx|jsx|ts|js|mdx)$/, '');
      if (['404', '500'].includes(stem)) continue;
      const route = stem === 'index' ? prefix || '/' : `${prefix}/${stem}`;
      if (!out.includes(route)) out.push(route);
    }
  }
  return out;
}

async function discoverReactRouterRoutes(projectDir) {
  const routes = ['/'];
  const candidates = [
    'src/App.tsx',
    'src/App.jsx',
    'src/App.ts',
    'src/App.js',
    'src/router.tsx',
    'src/router.ts',
    'src/routes.tsx',
    'src/routes.ts',
    'src/main.tsx',
    'src/main.jsx',
  ];
  for (const rel of candidates) {
    if (routes.length >= MAX_AUTO_ROUTES) break;
    try {
      const content = await fs.readFile(path.join(projectDir, rel), 'utf8');
      const matches = content.matchAll(/\bpath\s*[:=]\s*["'`](\/[a-zA-Z0-9/_-]{1,80})["'`]/g);
      for (const m of matches) {
        const route = m[1].replace(/\/+$/, '') || '/';
        if (!route.includes(':') && !route.includes('*') && !routes.includes(route)) {
          routes.push(route);
          if (routes.length >= MAX_AUTO_ROUTES) break;
        }
      }
    } catch {
      // Optional entry file
    }
  }
  return routes;
}

async function discoverStaticHtmlRoutes(projectDir) {
  const routes = ['/'];
  let entries = [];
  try {
    entries = await fs.readdir(projectDir, { withFileTypes: true });
  } catch {
    return routes;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (routes.length >= MAX_AUTO_ROUTES) break;
    if (!entry.isFile() || !/\.html$/i.test(entry.name)) continue;
    if (entry.name.toLowerCase() === 'index.html') continue;
    const stem = entry.name.replace(/\.html$/i, '');
    if (/^[a-zA-Z0-9_-]{1,64}$/.test(stem)) {
      const route = `/${stem}.html`;
      if (!routes.includes(route)) routes.push(route);
    }
  }
  return routes;
}

export async function detectProjectStackAndRoutes(projectDir) {
  const absProject = path.resolve(projectDir);
  const pkg = await readJsonSafe(path.join(absProject, 'package.json'));
  const allDeps = {
    ...(pkg?.dependencies ?? {}),
    ...(pkg?.devDependencies ?? {}),
  };

  const hasNext = Boolean(allDeps.next);
  const hasVite = Boolean(allDeps.vite);
  const hasReact = Boolean(allDeps.react || allDeps['react-dom']);
  const hasPublicIndex = await pathExists(path.join(absProject, 'public', 'index.html'));
  const hasCra = Boolean(
    !hasNext && !hasVite && hasReact && (allDeps['react-scripts'] || hasPublicIndex),
  );
  const hasTailwind =
    Boolean(
      allDeps.tailwindcss || allDeps['@tailwindcss/vite'] || allDeps['@tailwindcss/postcss'],
    ) ||
    (await pathExists(path.join(absProject, 'tailwind.config.js'))) ||
    (await pathExists(path.join(absProject, 'tailwind.config.ts'))) ||
    (await pathExists(path.join(absProject, 'tailwind.config.mjs')));
  const hasShadcn =
    (await pathExists(path.join(absProject, 'components.json'))) ||
    (await pathExists(path.join(absProject, 'src', 'components', 'ui'))) ||
    (await pathExists(path.join(absProject, 'components', 'ui')));

  let framework = 'static-html';
  let routes = ['/'];
  let previewCommand = null;

  if (hasNext) {
    const appDir = (await pathExists(path.join(absProject, 'src', 'app')))
      ? path.join(absProject, 'src', 'app')
      : (await pathExists(path.join(absProject, 'app')))
        ? path.join(absProject, 'app')
        : null;
    const pagesDir = (await pathExists(path.join(absProject, 'src', 'pages')))
      ? path.join(absProject, 'src', 'pages')
      : (await pathExists(path.join(absProject, 'pages')))
        ? path.join(absProject, 'pages')
        : null;
    if (appDir) {
      framework = 'nextjs-app';
      routes = await discoverNextAppRoutes(appDir);
    } else if (pagesDir) {
      framework = 'nextjs-pages';
      routes = await discoverNextPagesRoutes(pagesDir);
    } else {
      framework = 'nextjs-app';
    }
    if (pkg?.scripts?.dev) previewCommand = 'npm run dev';
  } else if (hasCra) {
    framework = 'react-cra';
    routes = await discoverReactRouterRoutes(absProject);
    if (pkg?.scripts?.start) previewCommand = 'npm run start';
  } else if (hasVite || hasReact) {
    framework = 'react-vite';
    routes = await discoverReactRouterRoutes(absProject);
    if (pkg?.scripts?.dev) previewCommand = 'npm run dev';
    else if (pkg?.scripts?.preview) previewCommand = 'npm run preview';
  } else {
    framework = 'static-html';
    routes = await discoverStaticHtmlRoutes(absProject);
  }

  if (!routes.includes('/')) routes.unshift('/');
  routes = routes.slice(0, MAX_AUTO_ROUTES);

  const stackTags = [];
  if (framework === 'nextjs-app') stackTags.push('Next.js (App Router)');
  else if (framework === 'nextjs-pages') stackTags.push('Next.js (Pages Router)');
  else if (framework === 'react-cra') stackTags.push('React (Create React App)');
  else if (framework === 'react-vite') stackTags.push(hasVite ? 'React + Vite' : 'React');
  else stackTags.push('Static HTML/CSS/JS');
  if (hasTailwind) stackTags.push('Tailwind CSS');
  if (hasShadcn) stackTags.push('shadcn/ui');

  return {
    framework,
    stackLabel: stackTags.join(' + '),
    tailwind: hasTailwind,
    shadcn: hasShadcn,
    routes,
    previewCommand,
  };
}

export function buildSafeCiWorkflowYaml({ routes = ['/'] } = {}) {
  const safeRoutes = (Array.isArray(routes) ? routes : ['/'])
    .map((r) => String(r ?? '').trim())
    .filter((r) => /^\/[a-zA-Z0-9/_.-]{0,120}$/.test(r) && !r.includes('..'));
  const routesEnvValue =
    safeRoutes.length > 1 || (safeRoutes.length === 1 && safeRoutes[0] !== '/')
      ? safeRoutes.join(',')
      : '';
  return `# Generated by ${BRAND.productTitle} (\`${BRAND.cliName} init --ci\`)
# Safe-by-default PR check: uses pull_request (never pull_request_target), minimal permissions,
# passes GitHub expressions via env vars (no shell injection), and highlights only newly introduced issues.

name: UI Check on Pull Requests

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
        description: 'Optional preview URL (Vercel / Netlify / Cloudflare)'
        required: false
        type: string
      base_url:
        description: 'Optional live/base URL to compare against'
        required: false
        type: string

permissions:
  contents: read
  pull-requests: write

concurrency:
  group: ui-workflow-\${{ github.workflow }}-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  ui-check:
    runs-on: ubuntu-latest
    steps:
      - name: Check out repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          fetch-depth: 0

      - name: Set up Node.js
        uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0
        with:
          node-version: '22'

      - name: Run UI check (new issues only)
        id: ui_check
        continue-on-error: true
        env:
          INPUT_PREVIEW_URL: \${{ inputs.preview_url }}
          INPUT_BASE_URL: \${{ inputs.base_url }}
          GITHUB_BASE_REF_DEFAULT: \${{ github.base_ref }}
          UI_WORKFLOW_ROUTES: '${routesEnvValue}'
        run: |
          set -euo pipefail
          ARGS=(diff --new-only --deterministic --pr-proof --export-report ui-workflow-report)
          if [ -n "$UI_WORKFLOW_ROUTES" ]; then
            ARGS+=(--routes "$UI_WORKFLOW_ROUTES")
          fi
          if [ -n "$INPUT_PREVIEW_URL" ] && [ -n "$INPUT_BASE_URL" ]; then
            ARGS+=(--url "$INPUT_PREVIEW_URL" --base-url "$INPUT_BASE_URL")
          else
            ARGS+=(--project . --base "origin/\${GITHUB_BASE_REF_DEFAULT:-main}")
          fi
          npx -y @ui-workflow/core "\${ARGS[@]}" > ui-workflow-proof.md

      - name: Upload interactive Before/After HTML report
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: ui-workflow-proof-report
          path: ui-workflow-report/
          if-no-files-found: ignore
          retention-days: 14

      - name: Post or update PR summary comment
        if: github.event_name == 'pull_request' && always()
        uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799c91a # v7.0.1
        with:
          script: |
            const fs = require('node:fs');
            const marker = '<!-- ui-workflow-pr-proof -->';
            if (!fs.existsSync('ui-workflow-proof.md')) return;
            const body = fs.readFileSync('ui-workflow-proof.md', 'utf8');
            const comments = await github.paginate(github.rest.issues.listComments, {
              owner: context.repo.owner,
              repo: context.repo.repo,
              issue_number: context.issue.number,
              per_page: 100,
            });
            const existing = comments.find((c) => c.body && c.body.includes(marker));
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

      - name: Fail if new blocking issues were introduced
        if: steps.ui_check.outcome == 'failure'
        run: exit 1
`;
}

async function installNonDestructivePrePushHook(projectDir, { dryRun = false } = {}) {
  const gitDir = path.join(projectDir, '.git');
  if (!(await pathExists(gitDir))) {
    return {
      status: 'skipped',
      path: path.join(gitDir, 'hooks', 'pre-push'),
      reason: 'Not a Git repository (no .git folder found).',
    };
  }
  const hookPath = path.join(gitDir, 'hooks', 'pre-push');
  const snippet = [
    '',
    PRE_PUSH_MARKER,
    `if command -v ${BRAND.cliName} >/dev/null 2>&1; then`,
    `  ${BRAND.cliName} audit --compact || exit 1`,
    'elif [ -x ./node_modules/.bin/ui-workflow ]; then',
    '  ./node_modules/.bin/ui-workflow audit --compact || exit 1',
    'fi',
    '',
  ].join('\n');

  let existing = '';
  const existed = await pathExists(hookPath);
  if (existed) {
    existing = await fs.readFile(hookPath, 'utf8');
    if (existing.includes(PRE_PUSH_MARKER)) {
      return { status: 'unchanged', path: hookPath, existed: true };
    }
  }
  const nextContent = existed ? `${existing.trimEnd()}\n${snippet}` : `#!/bin/sh\n${snippet}`;
  if (!dryRun) {
    await fs.mkdir(path.dirname(hookPath), { recursive: true });
    await fs.writeFile(hookPath, nextContent, { encoding: 'utf8', mode: 0o755 });
    if (process.platform !== 'win32') {
      await fs.chmod(hookPath, 0o755).catch(() => {});
    }
  }
  return {
    status: dryRun ? 'would-write' : existed ? 'updated' : 'created',
    path: hookPath,
    existed,
  };
}

async function installAgentHooks(projectDir, { dryRun = false } = {}) {
  const files = [];

  // 1. Cursor rule (.cursor/rules/ui-check.mdc)
  const cursorRulePath = path.join(projectDir, '.cursor', 'rules', 'ui-check.mdc');
  const cursorRuleContent = [
    '---',
    'description: Run a quick UI accessibility, layout, and security check after editing frontend files',
    'globs: "**/*.{tsx,jsx,html,css}"',
    'alwaysApply: false',
    '---',
    '',
    '# UI Check After Frontend Edits',
    '',
    `After editing UI components, pages, or stylesheets, run \`${BRAND.cliName} audit --compact\` (or call the \`audit_ui_quality\` MCP tool) and fix any newly introduced accessibility, contrast, layout, or security issues before finishing.`,
    '',
  ].join('\n');
  const cursorExisted = await pathExists(cursorRulePath);
  if (!cursorExisted) {
    if (!dryRun) {
      await fs.mkdir(path.dirname(cursorRulePath), { recursive: true });
      await fs.writeFile(cursorRulePath, cursorRuleContent, 'utf8');
    }
    files.push({
      id: 'cursor-rule',
      path: cursorRulePath,
      status: dryRun ? 'would-write' : 'created',
    });
  } else {
    files.push({ id: 'cursor-rule', path: cursorRulePath, status: 'unchanged' });
  }

  // 2. Claude Code hook (.claude/settings.json)
  const claudeSettingsPath = path.join(projectDir, '.claude', 'settings.json');
  const existingClaude = (await readJsonSafe(claudeSettingsPath)) ?? {};
  const existingHooks =
    existingClaude.hooks && typeof existingClaude.hooks === 'object' ? existingClaude.hooks : {};
  const postToolUse = Array.isArray(existingHooks.PostToolUse)
    ? [...existingHooks.PostToolUse]
    : [];
  const hookCommand = `${BRAND.cliName} audit --compact`;
  const alreadyHasHook = JSON.stringify(postToolUse).includes(hookCommand);
  if (!alreadyHasHook) {
    postToolUse.push({
      matcher: 'Edit|Write',
      hooks: [
        {
          type: 'command',
          command: hookCommand,
        },
      ],
    });
    const nextClaude = {
      ...existingClaude,
      hooks: {
        ...existingHooks,
        PostToolUse: postToolUse,
      },
    };
    if (!dryRun) {
      await fs.mkdir(path.dirname(claudeSettingsPath), { recursive: true });
      await fs.writeFile(claudeSettingsPath, `${JSON.stringify(nextClaude, null, 2)}\n`, 'utf8');
    }
    files.push({
      id: 'claude-hook',
      path: claudeSettingsPath,
      status: dryRun ? 'would-write' : Object.keys(existingClaude).length ? 'updated' : 'created',
    });
  } else {
    files.push({ id: 'claude-hook', path: claudeSettingsPath, status: 'unchanged' });
  }

  // 3. AGENTS.md snippet
  const agentsPath = path.join(projectDir, 'AGENTS.md');
  const agentsSnippet = [
    '',
    AGENTS_MD_MARKER,
    '## UI Check (Auto-added)',
    '',
    `After editing UI files (HTML, CSS, JSX, TSX), run \`${BRAND.cliName} audit --compact\` to catch new accessibility, contrast, layout, and frontend security issues before opening a PR.`,
    '',
  ].join('\n');
  const agentsExisted = await pathExists(agentsPath);
  const currentAgents = agentsExisted ? await fs.readFile(agentsPath, 'utf8') : '';
  if (!currentAgents.includes(AGENTS_MD_MARKER)) {
    const nextAgents = agentsExisted
      ? `${currentAgents.trimEnd()}\n${agentsSnippet}`
      : `# Project Agent Guide\n${agentsSnippet}`;
    if (!dryRun) {
      await fs.writeFile(agentsPath, nextAgents, 'utf8');
    }
    files.push({
      id: 'agents-md',
      path: agentsPath,
      status: dryRun ? 'would-write' : agentsExisted ? 'updated' : 'created',
    });
  } else {
    files.push({ id: 'agents-md', path: agentsPath, status: 'unchanged' });
  }

  return files;
}

export async function initProjectWorkflow({
  projectDir,
  yes = false,
  dryRun = false,
  ci = false,
  hook = false,
  connect = false,
  agentHooks = false,
  rules = true,
  homeDir,
  env,
  platform,
} = {}) {
  const absProject = path.resolve(projectDir || process.cwd());
  const stat = await fs.stat(absProject).catch(() => null);
  if (!stat || !stat.isDirectory()) {
    throw new Error(`Project folder not found: ${absProject}`);
  }

  const detected = await detectProjectStackAndRoutes(absProject);
  const existingRulesState = await readProjectRules(absProject).catch(() => ({
    exists: false,
    rules: null,
    path: path.join(absProject, '.ui-workflow.json'),
  }));
  const existing = existingRulesState.rules ?? {};

  const mergedRules = {
    version: 1,
    pinnedSkills: existing.pinnedSkills ?? [],
    mustPreserve: existing.mustPreserve ?? [],
    designGuide: existing.designGuide ?? null,
    includeDirs: existing.includeDirs ?? [],
    routes: existing.routes?.length ? existing.routes : detected.routes,
    framework:
      existing.framework && existing.framework !== 'auto' ? existing.framework : detected.framework,
    ...(existing.previewCommand
      ? { previewCommand: existing.previewCommand }
      : detected.previewCommand
        ? { previewCommand: detected.previewCommand }
        : {}),
    ...(existing.ignoreChecks ? { ignoreChecks: existing.ignoreChecks } : {}),
    ...(existing.ignoreRules ? { ignoreRules: existing.ignoreRules } : {}),
    ...(existing.ignoreSelectors ? { ignoreSelectors: existing.ignoreSelectors } : {}),
    ...(existing.maskSelectors ? { maskSelectors: existing.maskSelectors } : {}),
    ...(existing.interactions ? { interactions: existing.interactions } : {}),
  };

  let rulesResult = {
    status: dryRun ? 'would-write' : existingRulesState.exists ? 'merged' : 'created',
    path: path.join(absProject, '.ui-workflow.json'),
    existed: existingRulesState.exists,
    rules: mergedRules,
  };
  if (!dryRun) {
    const written = await writeProjectRules(absProject, mergedRules, { approved: true });
    rulesResult = {
      status: existingRulesState.exists ? 'merged' : 'created',
      path: written.path,
      existed: existingRulesState.exists,
      rules: written.rules,
    };
  }

  let ciResult = null;
  if (ci) {
    const ciPath = path.join(absProject, '.github', 'workflows', 'ui-workflow-pr.yml');
    const ciExisted = await pathExists(ciPath);
    const yaml = buildSafeCiWorkflowYaml({ routes: mergedRules.routes });
    if (!ciExisted) {
      if (!dryRun) {
        await fs.mkdir(path.dirname(ciPath), { recursive: true });
        await fs.writeFile(ciPath, yaml, 'utf8');
      }
      ciResult = { status: dryRun ? 'would-write' : 'created', path: ciPath };
    } else {
      const current = await fs.readFile(ciPath, 'utf8');
      if (
        current.includes(`Generated by ${BRAND.productTitle}`) ||
        current.includes('ui-workflow-pr-proof')
      ) {
        if (!dryRun) {
          await fs.writeFile(ciPath, yaml, 'utf8');
        }
        ciResult = { status: dryRun ? 'would-write' : 'updated', path: ciPath };
      } else {
        ciResult = {
          status: 'skipped',
          path: ciPath,
          reason: 'Existing custom workflow file found; left untouched.',
        };
      }
    }
  }

  let hookResult = null;
  if (hook) {
    hookResult = await installNonDestructivePrePushHook(absProject, { dryRun });
  }

  let agentHooksResult = null;
  if (agentHooks) {
    agentHooksResult = await installAgentHooks(absProject, { dryRun });
  }

  let agentRulesResult = null;
  if (rules) {
    const discovered = await discoverInstalledMcpClients({
      project: absProject,
      homeDir,
      env,
      platform,
    }).catch(() => ({ detected: [] }));
    agentRulesResult = await installAgentRules({
      projectDir: absProject,
      clients: discovered.detected,
      dryRun,
      cliName: BRAND.cliName,
    });
  }

  let connectResult = null;
  if (connect) {
    connectResult = await connectAutoMcpClients({
      project: absProject,
      write: Boolean(yes && !dryRun),
      homeDir,
      env,
      platform,
    });
  }

  const nextSteps = [
    `Run \`${BRAND.cliName} check --changed-only --compact\` (or \`audit --render\`) to check layout, contrast, and browser runtime errors.`,
    `Run \`${BRAND.cliName} diff --base main --pr-proof\` before opening a PR to see only new issues.`,
    `Run \`${BRAND.cliName} studio\` to review before/after visual diffs in the local app.`,
  ];

  return {
    ok: true,
    dryRun: Boolean(dryRun),
    project: absProject,
    detected,
    rules: rulesResult,
    ...(ciResult ? { ci: ciResult } : {}),
    ...(hookResult ? { hook: hookResult } : {}),
    ...(agentHooksResult ? { agentHooks: agentHooksResult } : {}),
    ...(agentRulesResult ? { agentRules: agentRulesResult } : {}),
    ...(connectResult ? { connect: connectResult } : {}),
    nextSteps,
  };
}
