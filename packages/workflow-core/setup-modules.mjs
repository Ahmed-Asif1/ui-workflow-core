/** Tiny-core modular setup catalog, status inspector, planner, and opt-in executor. */
import fs from 'node:fs/promises';
import path from 'node:path';
import readline from 'node:readline';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { listDesignGuides } from './design-blueprints.mjs';
import { listSkillsForMcp } from './skills-registry.mjs';

const execFileAsync = promisify(execFile);
const corePackageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)));
const defaultHubRoot = path.resolve(corePackageRoot, '..', '..');

export const SETUP_MODULE_ORDER = [
  'core',
  'playwright',
  'skills',
  'media',
  'figmasync',
  'visualdiff',
  'designsystemlock',
];

export const SETUP_MODULE_CATALOG = Object.freeze([
  {
    id: 'core',
    label: 'Core Studio & CLI',
    required: true,
    defaultSelected: true,
    estimatedSizeMb: 0,
    sizeHint: 'Included',
    description:
      'Runs local UI checks, Studio workspace, and AI editor integration on your computer.',
  },
  {
    id: 'playwright',
    label: 'Browser Screenshot & QA Engine',
    required: false,
    defaultSelected: false,
    estimatedSizeMb: 220,
    sizeHint: '~200 MB download',
    description:
      'Takes real desktop and mobile screenshots to check contrast, layout overflow, and console errors.',
  },
  {
    id: 'skills',
    label: 'Design Guides & AI Editor Rules',
    required: false,
    defaultSelected: false,
    estimatedSizeMb: 4,
    sizeHint: '~4 MB',
    description:
      'Built-in UI design guides and verification rules for Cursor, Claude, OpenCode, Codex, and Antigravity.',
  },
  {
    id: 'media',
    label: 'Slide Deck & Video Tools',
    required: false,
    defaultSelected: false,
    estimatedSizeMb: 12,
    sizeHint: 'Optional workspace',
    description:
      'Separate local workspaces for creating PowerPoint decks and reviewing motion videos.',
  },
  {
    id: 'figmasync',
    label: 'Figma Design Sync',
    required: false,
    defaultSelected: false,
    estimatedSizeMb: 2,
    sizeHint: '~2 MB',
    description:
      'Imports colors, typography scales, and SVG assets directly from your Figma files.',
  },
  {
    id: 'visualdiff',
    label: 'Visual Diff Engine',
    required: false,
    defaultSelected: false,
    estimatedSizeMb: 8,
    sizeHint: '~8 MB',
    description:
      'Compares before-and-after screenshots pixel by pixel to highlight layout shifts and visual changes.',
  },
  {
    id: 'designsystemlock',
    label: 'Design System Consistency Checker',
    required: false,
    defaultSelected: false,
    estimatedSizeMb: 2,
    sizeHint: '~2 MB',
    description:
      'Checks that colors, spacing, and Tailwind or shadcn/ui components stay consistent across edits.',
  },
]);

const CATALOG_MAP = new Map(SETUP_MODULE_CATALOG.map((entry) => [entry.id, entry]));

async function exists(target) {
  try {
    await fs.access(target);
    return true;
  } catch {
    return false;
  }
}

async function readJsonSafe(target) {
  try {
    return JSON.parse(await fs.readFile(target, 'utf8'));
  } catch {
    return null;
  }
}

async function resolveNodeBundledCli(scriptName) {
  const execDir = path.dirname(process.execPath);
  const candidates = [
    path.join(execDir, 'node_modules', 'npm', 'bin', scriptName),
    path.join(execDir, '..', 'lib', 'node_modules', 'npm', 'bin', scriptName),
  ];
  for (const candidate of candidates) {
    if (await exists(candidate)) return candidate;
  }
  return null;
}

async function resolvePlaywrightCli(hubRoot) {
  const candidates = [
    path.join(hubRoot, 'node_modules', 'playwright', 'cli.js'),
    path.join(corePackageRoot, 'node_modules', 'playwright', 'cli.js'),
  ];
  for (const candidate of candidates) {
    if (await exists(candidate)) return candidate;
  }
  return null;
}

export function normalizeSetupModuleIds(input) {
  const rawList = Array.isArray(input) ? input : typeof input === 'string' ? input.split(',') : [];
  const selected = new Set(['core']);
  for (const item of rawList) {
    const raw = String(item ?? '')
      .trim()
      .toLowerCase();
    if (!raw) continue;
    const id =
      raw === 'figma-sync' || raw === 'figma'
        ? 'figmasync'
        : raw === 'visual-diff' || raw === 'visual_diff'
          ? 'visualdiff'
          : raw === 'design-system-lock' || raw === 'design-system' || raw === 'designsystem'
            ? 'designsystemlock'
            : raw;
    if (!CATALOG_MAP.has(id)) {
      throw Object.assign(
        new Error(
          `Unknown setup module "${id}". Supported modules: ${SETUP_MODULE_ORDER.join(', ')}`,
        ),
        { status: 400 },
      );
    }
    selected.add(id);
  }
  return SETUP_MODULE_ORDER.filter((id) => selected.has(id));
}

export function parseWithModulesFlag(argv = []) {
  const requested = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = String(argv[i] ?? '');
    if (arg === '--full-browser') {
      requested.push('playwright');
    } else if (arg === '--with' && argv[i + 1]) {
      requested.push(...String(argv[++i]).split(','));
    } else if (arg.startsWith('--with=')) {
      requested.push(...arg.slice('--with='.length).split(','));
    }
  }
  return normalizeSetupModuleIds(requested);
}

export async function inspectSetupModules({ hubRoot = defaultHubRoot, stateDir = null } = {}) {
  const resolvedRoot = path.resolve(hubRoot);
  const coreEntryOk =
    (await exists(path.join(corePackageRoot, 'ui-workflow-cli.mjs'))) &&
    (await exists(path.join(corePackageRoot, 'mcp-server.mjs')));
  const studioDistOk = await exists(
    path.join(resolvedRoot, 'work', 'ui-design-studio', 'dist', 'index.html'),
  );

  let playwrightInstalled = false;
  let playwrightExecutable = null;
  let playwrightPackageAvailable = false;
  try {
    const pw = await import('playwright');
    playwrightPackageAvailable = true;
    const exe = pw.chromium?.executablePath?.() || '';
    if (exe) {
      playwrightExecutable = exe;
      playwrightInstalled = await exists(exe);
    }
  } catch {
    playwrightPackageAvailable = false;
  }

  const manifest = await readJsonSafe(path.join(resolvedRoot, 'installed-skill-manifest.json'));
  const capabilities = await readJsonSafe(
    path.join(resolvedRoot, 'config', 'hub-capabilities.json'),
  );
  const restoreScriptExists = await exists(
    path.join(resolvedRoot, 'scripts', 'restore-skills.mjs'),
  );
  const impeccableInstalled = await exists(
    path.join(resolvedRoot, '.claude', 'skills', 'impeccable', 'SKILL.md'),
  );
  const hallmarkInstalled = await exists(
    path.join(resolvedRoot, '.claude', 'skills', 'hallmark', 'SKILL.md'),
  );
  const builtinGuides = await listDesignGuides({ project: resolvedRoot }).catch(() => []);
  const skillListing = await listSkillsForMcp({
    stateDir,
    project: resolvedRoot,
    includeDisabled: false,
  }).catch(() => ({ skills: [] }));
  const hallmarkPin = capabilities?.capabilities?.hallmark?.source ?? null;

  const pptxExists = await exists(path.join(corePackageRoot, 'pptx-mcp.mjs'));
  const videoExists = await exists(path.join(corePackageRoot, 'video-mcp.mjs'));
  const pptxWorkspace = path.join(resolvedRoot, 'work', 'pptx-mcp', 'drafts');
  const videoWorkspace = path.join(resolvedRoot, 'work', 'video-mcp', 'drafts');
  const pptxWorkspaceReady = await exists(pptxWorkspace);
  const videoWorkspaceReady = await exists(videoWorkspace);

  let pptxGenAvailable = false;
  try {
    await import('pptxgenjs');
    pptxGenAvailable = true;
  } catch {
    pptxGenAvailable = false;
  }

  const figmaWorkspace = path.join(resolvedRoot, 'work', 'figma-sync');
  const figmaWorkspaceReady = await exists(figmaWorkspace);
  const figmaConfigured = Boolean(capabilities?.capabilities?.figma);
  const visualDiffAvailable = await exists(path.join(corePackageRoot, 'visual-diff.mjs'));
  const designRulesAvailable =
    (await exists(path.join(corePackageRoot, 'design-blueprints.mjs'))) &&
    (await exists(path.join(corePackageRoot, 'project-rules.mjs')));

  const modules = [
    {
      ...CATALOG_MAP.get('core'),
      installed: coreEntryOk,
      status: coreEntryOk ? 'ready' : 'missing',
      details: {
        packageRoot: corePackageRoot,
        studioDistBuilt: studioDistOk,
      },
    },
    {
      ...CATALOG_MAP.get('playwright'),
      installed: playwrightInstalled,
      status: playwrightInstalled
        ? 'installed'
        : playwrightPackageAvailable
          ? 'not-installed'
          : 'unavailable',
      details: {
        packageAvailable: playwrightPackageAvailable,
        executable: playwrightExecutable,
      },
    },
    {
      ...CATALOG_MAP.get('skills'),
      installed: Boolean(impeccableInstalled || builtinGuides.length > 0),
      status: impeccableInstalled
        ? 'installed'
        : restoreScriptExists
          ? 'partial-builtin-only'
          : 'builtin-only',
      details: {
        restoreScriptAvailable: restoreScriptExists,
        impeccableInstalled,
        hallmarkInstalled,
        hallmarkPin,
        manifestSkillsCount: Array.isArray(manifest?.skills) ? manifest.skills.length : 0,
        activeSkillsCount: skillListing.skills?.length ?? 0,
        designGuidesCount: builtinGuides.length,
      },
    },
    {
      ...CATALOG_MAP.get('media'),
      installed: Boolean(pptxExists && videoExists && (pptxWorkspaceReady || videoWorkspaceReady)),
      status:
        pptxWorkspaceReady || videoWorkspaceReady
          ? 'configured'
          : pptxExists || videoExists
            ? 'available'
            : 'unavailable',
      details: {
        pptxMcpAvailable: pptxExists,
        videoMcpAvailable: videoExists,
        pptxGenAvailable,
        pptxWorkspaceReady,
        videoWorkspaceReady,
      },
    },
    {
      ...CATALOG_MAP.get('figmasync'),
      installed: Boolean(figmaWorkspaceReady || figmaConfigured),
      status: figmaWorkspaceReady || figmaConfigured ? 'configured' : 'available',
      details: {
        workspaceReady: figmaWorkspaceReady,
        endpointConfigured: figmaConfigured,
        apiEndpoint: 'https://api.figma.com/v1',
      },
    },
    {
      ...CATALOG_MAP.get('visualdiff'),
      installed: visualDiffAvailable,
      status: visualDiffAvailable ? 'ready' : 'available',
      details: {
        engineAvailable: visualDiffAvailable,
        algorithm: 'ssim-yiq-delta',
        modes: ['pixel-diff', 'bounding-box-shift'],
      },
    },
    {
      ...CATALOG_MAP.get('designsystemlock'),
      installed: designRulesAvailable,
      status: designRulesAvailable ? 'ready' : 'available',
      details: {
        linterAvailable: designRulesAvailable,
        rulesFile: '.ui-workflow.json',
        frameworks: ['react-vite', 'nextjs-app', 'nextjs-pages', 'static-html'],
      },
    },
  ];

  return {
    apiVersion: 1,
    hubRoot: resolvedRoot,
    modules,
    tinyCoreByDefault: true,
    summary: {
      total: modules.length,
      installedCount: modules.filter((m) => m.installed).length,
      optionalInstalledCount: modules.filter((m) => !m.required && m.installed).length,
    },
  };
}

export async function planSetupModules({
  hubRoot = defaultHubRoot,
  modules = ['core'],
  installPackages = false,
  workspaceRoot = null,
} = {}) {
  const resolvedRoot = path.resolve(hubRoot);
  const selected = normalizeSetupModuleIds(modules);
  const steps = [];
  const capabilities = await readJsonSafe(
    path.join(resolvedRoot, 'config', 'hub-capabilities.json'),
  );

  const npmCli = await resolveNodeBundledCli('npm-cli.js');
  const npxCli = await resolveNodeBundledCli('npx-cli.js');
  const npmCommand = npmCli ? process.execPath : process.platform === 'win32' ? 'npm.cmd' : 'npm';
  const npmArgsPrefix = npmCli ? [npmCli] : [];

  if (installPackages) {
    const policy = await readJsonSafe(
      path.join(resolvedRoot, 'config', 'studio-source-policy.json'),
    );
    const folders = Array.isArray(policy?.packages)
      ? policy.packages
      : ['', 'packages/workflow-core'];
    for (const folder of folders) {
      steps.push({
        module: 'core',
        kind: 'npm',
        cwd: path.join(resolvedRoot, folder),
        command: npmCommand,
        args: [...npmArgsPrefix, 'ci', '--ignore-scripts'],
        description: `Install locked npm dependencies cleanly in ${folder || 'hub root'}`,
      });
    }
    const studioFolder = folders.find((f) => f.includes('ui-design-studio'));
    if (studioFolder) {
      steps.push({
        module: 'core',
        kind: 'npm',
        cwd: path.join(resolvedRoot, studioFolder),
        command: npmCommand,
        args: [...npmArgsPrefix, 'run', 'build'],
        description: 'Build Studio frontend bundle (dist/)',
      });
    }
  } else {
    steps.push({
      module: 'core',
      kind: 'builtin',
      cwd: resolvedRoot,
      command: null,
      args: [],
      description: 'Core CLI & Studio runtime ready (tiny-core requires zero extra downloads)',
    });
  }

  if (selected.includes('playwright')) {
    const pwCli = await resolvePlaywrightCli(resolvedRoot);
    steps.push({
      module: 'playwright',
      kind: pwCli || npxCli ? 'node' : 'npx',
      cwd: resolvedRoot,
      command:
        pwCli || npxCli ? process.execPath : process.platform === 'win32' ? 'npx.cmd' : 'npx',
      args: pwCli
        ? [pwCli, 'install', 'chromium']
        : npxCli
          ? [npxCli, 'playwright', 'install', 'chromium']
          : ['playwright', 'install', 'chromium'],
      description:
        'Download Playwright Chromium browser (~150-300 MB on-demand, never bundled by default)',
    });
  }

  if (selected.includes('skills')) {
    const restoreScript = path.join(resolvedRoot, 'scripts', 'restore-skills.mjs');
    const hasRestore = await exists(restoreScript);
    if (hasRestore) {
      steps.push({
        module: 'skills',
        kind: 'node',
        cwd: resolvedRoot,
        command: process.execPath,
        args: [restoreScript],
        description:
          'Restore & SHA-256 verify pinned Playwright skills + Impeccable skill (Hallmark ref pinned in hub-capabilities.json; DESIGN.md blueprints already built-in)',
        pinInfo: {
          hallmark: capabilities?.capabilities?.hallmark?.source ?? null,
        },
      });
    } else {
      steps.push({
        module: 'skills',
        kind: 'info',
        cwd: resolvedRoot,
        command: null,
        args: [],
        description:
          'Built-in curated DESIGN.md packs are active; restore-skills.mjs is available in a full hub checkout for external skill verification.',
        pinInfo: {
          hallmark: capabilities?.capabilities?.hallmark?.source ?? null,
        },
      });
    }
  }

  if (selected.includes('media')) {
    const mediaBase = path.resolve(workspaceRoot ?? path.join(resolvedRoot, 'work'));
    const pptxMcp = path.join(corePackageRoot, 'pptx-mcp.mjs');
    const videoMcp = path.join(corePackageRoot, 'video-mcp.mjs');
    if (await exists(pptxMcp)) {
      steps.push({
        module: 'media',
        kind: 'node',
        cwd: resolvedRoot,
        command: process.execPath,
        args: [pptxMcp, '--setup', '--workspace', path.join(mediaBase, 'pptx-mcp')],
        description: 'Initialize isolated PPTX workspace (pptx-mcp)',
      });
    }
    if (await exists(videoMcp)) {
      steps.push({
        module: 'media',
        kind: 'node',
        cwd: resolvedRoot,
        command: process.execPath,
        args: [videoMcp, '--setup', '--workspace', path.join(mediaBase, 'video-mcp')],
        description: 'Initialize isolated Video workspace (video-mcp)',
      });
    }
  }

  if (selected.includes('figmasync')) {
    steps.push({
      module: 'figmasync',
      kind: 'setup',
      cwd: resolvedRoot,
      command: null,
      args: [],
      description: 'Initialize Figma Token & Asset Sync workspace and token connector',
      details: {
        workspace: path.join(resolvedRoot, 'work', 'figma-sync'),
      },
    });
  }

  if (selected.includes('visualdiff')) {
    steps.push({
      module: 'visualdiff',
      kind: 'setup',
      cwd: resolvedRoot,
      command: null,
      args: [],
      description: 'Initialize Perceptual Visual Diff Engine (SSIM & YIQ pixel delta comparison)',
    });
  }

  if (selected.includes('designsystemlock')) {
    steps.push({
      module: 'designsystemlock',
      kind: 'setup',
      cwd: resolvedRoot,
      command: null,
      args: [],
      description:
        'Initialize Design System Token Locker & component rule verifier (.ui-workflow.json)',
    });
  }

  return {
    apiVersion: 1,
    hubRoot: resolvedRoot,
    selectedModules: selected,
    steps,
  };
}

async function defaultRunStep(step) {
  if (!step.command) {
    if (step.details?.workspace && typeof step.details.workspace === 'string') {
      await fs.mkdir(step.details.workspace, { recursive: true });
      return {
        module: step.module,
        status: 'completed',
        reason: step.description,
        stdout: `Initialized ${step.details.workspace}`,
        stderr: '',
      };
    }
    return {
      module: step.module,
      status: 'skipped',
      reason: step.description,
      stdout: '',
      stderr: '',
    };
  }
  const { stdout, stderr } = await execFileAsync(step.command, step.args, {
    cwd: step.cwd,
    windowsHide: true,
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
  });
  return {
    module: step.module,
    status: 'completed',
    command: [step.command, ...step.args].join(' '),
    stdout: String(stdout ?? '').trim(),
    stderr: String(stderr ?? '').trim(),
  };
}

export async function installSetupModules({
  hubRoot = defaultHubRoot,
  stateDir = null,
  modules = ['core'],
  installPackages = false,
  workspaceRoot = null,
  approved = false,
  dryRun = true,
  runStep = defaultRunStep,
} = {}) {
  if (!dryRun && approved !== true) {
    throw Object.assign(
      new Error(
        'Installing optional setup modules requires explicit opt-in (approved: true) or dryRun: true preview.',
      ),
      { status: 400 },
    );
  }
  const plan = await planSetupModules({
    hubRoot,
    modules,
    installPackages,
    workspaceRoot,
  });
  if (dryRun) {
    const inspection = await inspectSetupModules({ hubRoot, stateDir });
    return {
      apiVersion: 1,
      ok: true,
      dryRun: true,
      selectedModules: plan.selectedModules,
      plan,
      inspection,
      results: [],
    };
  }
  const results = [];
  for (const step of plan.steps) {
    results.push(await runStep(step));
  }
  const inspection = await inspectSetupModules({ hubRoot, stateDir });
  return {
    apiVersion: 1,
    ok: true,
    dryRun: false,
    selectedModules: plan.selectedModules,
    plan,
    results,
    inspection,
  };
}

export async function promptInteractiveSetupModules({
  initialModules = ['core'],
  inspection = null,
  input = process.stdin,
  output = process.stdout,
} = {}) {
  const initialSet = new Set(normalizeSetupModuleIds(initialModules));
  const items = SETUP_MODULE_CATALOG.map((mod) => {
    const statusEntry = inspection?.modules?.find((m) => m.id === mod.id);
    return {
      ...mod,
      installed: Boolean(statusEntry?.installed),
      selected: mod.required ? true : initialSet.has(mod.id),
    };
  });

  if (input?.isTTY && typeof input.setRawMode === 'function' && output?.isTTY) {
    return await new Promise((resolve) => {
      let cursor = 0;
      const render = () => {
        output.write('\x1Bc');
        output.write(
          'UI Workflow Setup — Select modules (Up/Down move, Space toggle, Enter confirm):\n\n',
        );
        items.forEach((item, index) => {
          const pointer = index === cursor ? '>' : ' ';
          const box = item.selected ? '[x]' : '[ ]';
          const tag = item.required ? '(required)' : `(${item.sizeHint})`;
          const state = item.installed ? ' [installed]' : '';
          output.write(` ${pointer} ${box} ${item.label} ${tag}${state}\n`);
        });
      };
      const cleanup = () => {
        input.removeListener('keypress', onKeypress);
        try {
          input.setRawMode(false);
        } catch {}
        input.pause?.();
      };
      const onKeypress = (_str, key = {}) => {
        if (key.ctrl && key.name === 'c') {
          cleanup();
          resolve(normalizeSetupModuleIds(['core']));
          return;
        }
        if (key.name === 'up' || key.name === 'k') {
          cursor = (cursor - 1 + items.length) % items.length;
          render();
        } else if (key.name === 'down' || key.name === 'j') {
          cursor = (cursor + 1) % items.length;
          render();
        } else if (key.name === 'space') {
          if (!items[cursor].required) items[cursor].selected = !items[cursor].selected;
          render();
        } else if (key.name === 'return' || key.name === 'enter') {
          cleanup();
          output.write('\n');
          resolve(normalizeSetupModuleIds(items.filter((i) => i.selected).map((i) => i.id)));
        }
      };
      readline.emitKeypressEvents(input);
      input.setRawMode(true);
      input.resume();
      input.on('keypress', onKeypress);
      render();
    });
  }

  output.write('UI Workflow Modular Setup (tiny-core by default):\n');
  items.forEach((item, idx) => {
    const box = item.selected ? '[x]' : '[ ]';
    const req = item.required ? ' (required)' : ` (${item.sizeHint})`;
    const state = item.installed ? ' [installed]' : '';
    output.write(`  ${idx + 1}. ${box} ${item.id} — ${item.label}${req}${state}\n`);
  });
  output.write('Enter comma-separated numbers or module IDs to enable (blank keeps selection): ');
  const rl = readline.createInterface({ input, output });
  try {
    const answer = await new Promise((resolve) => rl.question('', resolve));
    const trimmed = String(answer ?? '').trim();
    if (!trimmed) {
      return normalizeSetupModuleIds(items.filter((i) => i.selected).map((i) => i.id));
    }
    const chosen = ['core'];
    for (const token of trimmed.split(/[,\s]+/).filter(Boolean)) {
      const numeric = Number(token);
      if (Number.isInteger(numeric) && numeric >= 1 && numeric <= items.length) {
        chosen.push(items[numeric - 1].id);
      } else {
        chosen.push(token);
      }
    }
    return normalizeSetupModuleIds(chosen);
  } finally {
    rl.close();
  }
}
