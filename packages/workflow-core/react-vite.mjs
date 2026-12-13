/** Narrow trusted-local source adapter. Inspection and staging never execute project code. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { LIMITS, safeRelative, sha256, isWithin, validateRequest } from './index.mjs';
import { hasPossibleSecret } from './sensitive-content.mjs';
import { readBounded, physicalPath, privateDirectory, immutableFile, jsonArtifact } from './run-files.mjs';
import { detectMotionCapabilities } from './workflow-modules.mjs';

const sourceTypes = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.css', '.json', '.svg']);
const assetTypes = new Set(['.png', '.jpg', '.jpeg', '.webp', '.avif', '.gif', '.woff', '.woff2', '.ico']);
const omitted = new Set(['node_modules', 'dist', 'build', 'coverage', 'output', 'outputs', 'out', 'test-results', 'playwright-report']);
const APP_DIRS = new Set(['src', 'app', 'pages', 'components', 'lib', 'hooks', 'styles', 'public']);
const APP_CREATE_ROOTS = ['src', 'app', 'pages', 'components', 'lib', 'hooks', 'styles', 'public'];
const MAX_SCOPED_FILES = 95;
const privateName = /(?:credential|secret|service-account|^env(?:\.|$)|^private$)/i;
const rootText = /^(?:index\.html|package\.json|(?:vite|next|tailwind|postcss|eslint)\.config\.(?:ts|js|mjs|cjs|mts)|components\.json|middleware\.(?:ts|js)|proxy\.(?:ts|js)|next-env\.d\.ts|tsconfig(?:\.[a-z-]+)?\.json|README(?:\.md)?|LICENSE(?:\.md|\.txt)?)$/;
const isLock = name => name === 'package-lock.json';
const objectKeys = (value, allowed) => value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).every(k => allowed.includes(k));
const NEXT_CLIENT_HOOK_RE = /\b(?:useState|useEffect|useLayoutEffect|useReducer|useRef|useImperativeHandle|useContext|useTransition|useOptimistic|useActionState|useFormStatus|useRouter|usePathname|useSearchParams|useParams)\s*\(|\b(?:onClick|onChange|onSubmit|onKeyDown|onInput)\s*=/;

/** Return true when a Next.js App Router file uses client hooks/events without a leading "use client" directive. */
export function hasMissingClientDirective(filePath, content) {
  if (typeof filePath !== 'string' || typeof content !== 'string') return false;
  const norm = filePath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!/^(?:src\/)?app\/.*\.(?:tsx|jsx)$/.test(norm)) return false;
  if (/^(?:src\/)?app\/(?:api\/|.*\/route\.)/.test(norm)) return false;
  const stripped = content.replace(/^\uFEFF/, '').replace(/^(?:\s+|\/\/[^\n]*\n|\/\*[\s\S]*?\*\/)*/g, '');
  if (/^['"]use client['"]\s*(?:;|\r?\n|$)/.test(stripped)) return false;
  const withoutComments = stripped
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/^[ \t]*\/\/[^\n]*/gm, '');
  return NEXT_CLIENT_HOOK_RE.test(withoutComments);
}

export function portablePath(value) {
  safeRelative(value);
  for (const part of value.split('/')) {
    if (/[<>"|?*\x7f]/.test(part) || /[. ]$/.test(part) || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part) || privateName.test(part) || omitted.has(part.toLowerCase())) throw new Error(`Unsupported reserved, generated or private path: ${value}`);
  }
  if (value.length > 200) throw new Error('Project-relative path exceeds portable path limit');
  return value;
}
function kindFor(name) {
  const ext = path.posix.extname(name);
  if (rootText.test(name)) return 'text';
  if (name === 'public/index.html') return 'text';
  if (isLock(name)) return 'asset'; // copied/hash-bound, not placed in model text context
  if (/^(?:src|app|pages|components|lib|hooks|styles)\//.test(name) && sourceTypes.has(ext)) return 'text';
  if (/^(?:src|app|pages|components|public)\//.test(name) && assetTypes.has(ext)) return 'asset';
  if (name.startsWith('public/') && ext === '.svg') return 'text';
  return null;
}
function editable(name) {
  const base = path.posix.basename(name);
  if (/^(?:package(?:-lock)?\.json|tsconfig(?:\..+)?\.json|components\.json|next-env\.d\.ts)$/i.test(base)) return false;
  if (/\.config\.[^.]+$/i.test(base) && !/^tailwind\.config\.(?:ts|js|mjs|cjs)$/i.test(name)) return false;
  return (name === 'index.html' || /^tailwind\.config\.(?:ts|js|mjs|cjs)$/i.test(name) || /^(?:src|app|pages|components|lib|hooks|styles|public)\//.test(name)) && !!kindFor(name);
}
function assertNoAliases(names) {
  const paths = new Set(), spellings = new Map();
  for (const name of names) {
    portablePath(name);
    const folded = name.toLowerCase();
    if (paths.has(folded)) throw new Error('Duplicate or case-colliding path');
    paths.add(folded);
    const parts = name.split('/');
    for (let i = 1; i <= parts.length; i++) {
      const prefix = parts.slice(0, i).join('/'), key = prefix.toLowerCase();
      if (spellings.has(key) && spellings.get(key) !== prefix) throw new Error('Case-colliding path parent');
      spellings.set(key, prefix);
    }
  }
  for (const name of paths) for (const other of paths) if (other.startsWith(name + '/')) throw new Error('File/directory path collision');
}
export function normalizeProjectPolicy(value) {
  if (!objectKeys(value, ['editablePaths', 'createPaths', 'createRoots', 'includeDirs', 'strictBudget']) || !Array.isArray(value.editablePaths) || !Array.isArray(value.createPaths) || value.editablePaths.length > LIMITS.files || value.createPaths.length > LIMITS.changes) throw new Error('Project policy requires bounded editablePaths and createPaths arrays');
  const createRoots = value.createRoots ?? [];
  if (!Array.isArray(createRoots) || createRoots.length > APP_CREATE_ROOTS.length || new Set(createRoots).size !== createRoots.length || createRoots.some(root => !APP_CREATE_ROOTS.includes(root))) throw Error('Only supported app creation roots are permitted');
  let includeDirs;
  if (value.includeDirs !== undefined) {
    if (!Array.isArray(value.includeDirs) || value.includeDirs.length > 16) throw new Error('Project policy includeDirs must be an array of at most 16 directory paths');
    const seen = new Set();
    includeDirs = [];
    for (const rawDir of value.includeDirs) {
      if (typeof rawDir !== 'string') throw new Error('Project policy includeDirs entries must be strings');
      const cleaned = rawDir.trim().replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
      if (!cleaned) continue;
      portablePath(cleaned);
      const lowered = cleaned.toLowerCase();
      if (!seen.has(lowered)) {
        seen.add(lowered);
        includeDirs.push(cleaned);
      }
    }
    includeDirs.sort();
  }
  if (value.strictBudget !== undefined && typeof value.strictBudget !== 'boolean') {
    throw new Error('Project policy strictBudget must be a boolean');
  }
  const names = [...value.editablePaths, ...value.createPaths];
  assertNoAliases(names);
  for (const name of names) if (!editable(name)) throw new Error(`Path policy excludes config/dependency or unsupported changes: ${name}`);
  return {
    editablePaths: [...value.editablePaths].sort(),
    createPaths: [...value.createPaths].sort(),
    ...(createRoots.length ? { createRoots: [...createRoots].sort() } : {}),
    ...(includeDirs?.length ? { includeDirs } : {}),
    ...(value.strictBudget !== undefined ? { strictBudget: value.strictBudget } : {}),
  };
}

const CORE_SHADCN_UI_RE =
  /^(?:src\/)?components\/ui\/(?:button|card|dialog|input|label|badge|tabs|popover|dropdown-menu|sheet|select|separator|tooltip|textarea|switch|checkbox|alert)\.(?:tsx|jsx|ts|js)$/i;

function isPinnedFile(name, editableSet) {
  if (editableSet.has(name)) return true;
  if (rootText.test(name) || name === 'public/index.html' || isLock(name)) return true;
  if (/^(?:src\/)?(?:app\/(?:layout|page|error|not-found)|pages\/(?:_app|_document|index))\.(?:tsx|jsx|ts|js)$/.test(name)) return true;
  if (/^(?:src\/)?(?:main|App)\.(?:tsx|jsx|ts|js)$/.test(name)) return true;
  if (/^(?:src\/)?(?:app\/)?(?:globals?|index)\.css$/.test(name)) return true;
  if (/^(?:src\/)?styles\/.+\.css$/.test(name)) return true;
  if (/^(?:src\/)?lib\/(?:utils|cn)\.(?:ts|js)$/.test(name)) return true;
  return false;
}

function candidatePriority(candidate, editableSet) {
  const { name, kind } = candidate;
  if (isPinnedFile(name, editableSet)) return 0;
  const depth = name.split('/').length;
  if (kind === 'text' && CORE_SHADCN_UI_RE.test(name)) return 40 + depth;
  if (kind === 'text' && /^(?:src\/)?components\/ui\//.test(name)) return 70 + depth;
  if (kind === 'text' && /^(?:src\/)?(?:app|pages)\//.test(name)) return 100 + depth;
  if (kind === 'text' && /^(?:src\/)?components\//.test(name)) return 200 + depth;
  if (kind === 'text' && /\.(?:css|tsx|jsx|svg|html)$/.test(name)) return 300 + depth;
  if (kind === 'text') return 400 + depth;
  return 500 + depth;
}

export async function inspectReactProject(project, policy) {
  policy = normalizeProjectPolicy(policy);
  if ((await fs.lstat(project)).isSymbolicLink()) throw new Error('Linked project roots are unsupported');
  const root = await fs.realpath(project), candidates = [], skipped = [];
  let entriesSeen = 0;
  async function walk(directory, prefix = '', depth = 0) {
    if (depth > 20) throw new Error('Project exceeds directory depth budget');
    let dirEntries;
    try {
      dirEntries = await fs.readdir(directory, { withFileTypes: true });
    } catch (error) {
      if (depth > 0 && (error?.code === 'EPERM' || error?.code === 'EACCES')) {
        skipped.push({ path: prefix.replace(/\/$/, ''), reason: 'permission denied' });
        return;
      }
      throw error;
    }
    for (const entry of dirEntries.sort((a, b) => a.name.localeCompare(b.name))) {
      if (++entriesSeen > 4000) throw new Error('Project exceeds inventory entry budget');
      const name = prefix + entry.name;
      if (entry.isSymbolicLink()) throw new Error(`Linked project path is unsupported: ${name}`);
      if (entry.name === '.ui-workflow') continue;
      if (entry.name.startsWith('.') || omitted.has(entry.name.toLowerCase())) { skipped.push({ path: name, reason: 'private or generated path' }); continue; }
      if (entry.isDirectory() && !prefix && !APP_DIRS.has(entry.name)) {
        skipped.push({ path: name, reason: 'outside active UI source scope' });
        continue;
      }
      portablePath(name);
      if (entry.isDirectory()) {
        await walk(path.join(directory, entry.name), name + '/', depth + 1);
        continue;
      }
      const kind = entry.isFile() ? kindFor(name) : null;
      if (!kind) {
        skipped.push({ path: name, reason: 'outside active UI source scope' });
        continue;
      }
      candidates.push({ name, kind });
    }
  }
  await walk(root);
  const editableSet = new Set(policy.editablePaths);
  const includeDirs = policy.includeDirs ?? [];
  const inIncludeScope = [];
  for (const candidate of candidates) {
    if (!includeDirs.length || isPinnedFile(candidate.name, editableSet) || includeDirs.some(dir => candidate.name === dir || candidate.name.startsWith(dir + '/'))) {
      inIncludeScope.push(candidate);
    } else {
      skipped.push({ path: candidate.name, reason: 'excluded by includeDirs scope' });
    }
  }
  let selected = inIncludeScope;
  let autoScoped = false;
  if (policy.strictBudget === true) {
    if (selected.length > LIMITS.files) throw new Error('Project exceeds source budgets');
  } else if (selected.length > MAX_SCOPED_FILES) {
    autoScoped = true;
    const ranked = [...selected].sort((a, b) => (candidatePriority(a, editableSet) - candidatePriority(b, editableSet)) || a.name.localeCompare(b.name));
    const keptSet = new Set(ranked.slice(0, MAX_SCOPED_FILES).map(c => c.name));
    const dropped = ranked.slice(MAX_SCOPED_FILES);
    for (const item of dropped) skipped.push({ path: item.name, reason: 'auto-scoped to fit 100-file context budget' });
    selected = selected.filter(c => keptSet.has(c.name));
  }
  const files = [];
  let textBytes = 0, totalBytes = 0;
  for (const candidate of selected) {
    const { name, kind } = candidate;
    const perFileLimit = isLock(name) ? 2 * 1024 * 1024 : kind === 'text' ? LIMITS.textFileBytes : LIMITS.assetBytes;
    const candidatePath = path.join(root, name);
    const stat = await fs.lstat(candidatePath);
    if (stat.isSymbolicLink()) throw new Error(`Linked project path is unsupported: ${name}`);
    if (!stat.isFile()) throw new Error('Input must be a regular, bounded file');
    if (stat.size > perFileLimit) {
      if (policy.strictBudget !== true && !editableSet.has(name)) {
        autoScoped = true;
        skipped.push({ path: name, reason: 'auto-scoped: exceeds single-file byte budget' });
        continue;
      }
      throw new Error('Input must be a regular, bounded file');
    }
    const bytes = await readBounded(candidatePath, perFileLimit);
    let content;
    if (kind === 'text' || isLock(name)) {
      const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      if (decoded.includes('\0') || hasPossibleSecret(decoded)) throw new Error(`Possible sensitive or binary content in ${name}`);
      if (kind === 'text') content = decoded;
    }
    const nextTextBytes = textBytes + (kind === 'text' ? bytes.length : 0);
    const nextTotalBytes = totalBytes + bytes.length;
    if (files.length >= LIMITS.files || nextTextBytes > LIMITS.contextBytes || nextTotalBytes > LIMITS.totalBytes) {
      if (policy.strictBudget !== true && !isPinnedFile(name, editableSet)) {
        autoScoped = true;
        skipped.push({ path: name, reason: 'auto-scoped to fit context byte budget' });
        continue;
      }
      throw new Error('Project exceeds source budgets');
    }
    textBytes = nextTextBytes;
    totalBytes = nextTotalBytes;
    files.push({ path: name, kind, sha256: sha256(bytes), bytes: bytes.length, ...(content !== undefined ? { content } : {}) });
  }
  for (const name of policy.editablePaths) if (!files.some(f => f.path === name)) throw new Error(`Editable path must exist with exact spelling: ${name}`);
  for (const name of policy.createPaths) if (candidates.some(c => c.name.toLowerCase() === name.toLowerCase())) throw new Error(`Create path already exists: ${name}`);
  for (const name of policy.createPaths) {
    try { await fs.lstat(path.join(root, name)); }
    catch (error) { if (error.code === 'ENOENT') continue; throw error; }
    throw new Error(`Create path already exists as a file or directory: ${name}`);
  }
  assertNoAliases([...files.map(f => f.path), ...policy.createPaths]);
  const pkgFile = files.find(f => f.path === 'package.json');
  if (!pkgFile) throw new Error('React/Vite or Next.js requires package.json');
  const pkg = JSON.parse(pkgFile.content), deps = { ...pkg.dependencies, ...pkg.devDependencies };
  if (pkg.workspaces || deps['@remix-run/react']) throw new Error('Unsupported framework: workspaces and Remix are not supported in this adapter');
  const hasNext = Boolean(deps.next);
  const hasVite = Boolean(deps.vite);
  const hasReact = Boolean(deps.react && deps['react-dom']);
  const hasPublicIndex = files.some(f => f.path === 'public/index.html');
  const hasSrcDir = candidates.some(c => c.name.startsWith('src/'));
  const hasCra =
    !hasNext &&
    !hasVite &&
    hasReact &&
    (Boolean(deps['react-scripts']) || (hasPublicIndex && hasSrcDir));
  if (hasNext && hasVite) throw new Error('Unsupported framework: mixed Next.js and Vite dependencies in one project are unsupported');
  const hasAppRouter = candidates.some(c => /^(?:src\/)?app\/(?:.*\/)?(?:layout|page)\.(?:tsx|jsx|ts|js)$/.test(c.name));
  const hasPagesRouter = candidates.some(c => /^(?:src\/)?pages\/(?:_app|_document|index)\.(?:tsx|jsx|ts|js)$/.test(c.name));
  if (hasNext) {
    if (!hasReact || (!hasAppRouter && !hasPagesRouter)) {
      throw new Error('Unsupported framework: Next.js project requires react, react-dom, and app/ or pages/ router files');
    }
  } else if (hasCra) {
    if (!hasPublicIndex || !files.some(f => f.path.startsWith('src/'))) {
      throw new Error('Create React App requires package.json, public/index.html, src/, react, and react-dom');
    }
  } else {
    if (!hasReact || !hasVite || !files.some(f => f.path === 'index.html') || !files.some(f => f.path.startsWith('src/'))) {
      throw new Error('React/Vite requires package.json, index.html, src/, react, react-dom, and vite');
    }
  }
  const scripts = pkg.scripts ?? {};
  if (!scripts || typeof scripts !== 'object' || Array.isArray(scripts) || Object.values(scripts).some(s => typeof s !== 'string')) throw new Error('Invalid package scripts metadata');
  const hasLock = files.some(f => isLock(f.path));
  const framework = hasNext ? (hasAppRouter ? 'nextjs-app' : 'nextjs-pages') : hasCra ? 'react-cra' : 'react-vite';
  const router = hasNext ? (hasAppRouter && hasPagesRouter ? 'app+pages' : hasAppRouter ? 'app' : 'pages') : hasCra ? 'cra' : 'vite';
  const tailwindConfig = files.find(f => /^tailwind\.config\.(?:ts|js|mjs|cjs)$/.test(f.path))?.path ?? null;
  const hasTailwindDep = Boolean(deps.tailwindcss || deps['@tailwindcss/postcss'] || deps['@tailwindcss/vite']);
  const hasTailwindCss = files.some(f => f.kind === 'text' && f.path.endsWith('.css') && /@import\s+["']tailwindcss["']|@tailwind\s+(?:base|components|utilities)|@theme\b/.test(f.content ?? ''));
  const hasThemeBlock = files.some(f => f.kind === 'text' && f.path.endsWith('.css') && /@theme\b/.test(f.content ?? ''));
  const tailwindVersion = (deps['@tailwindcss/postcss'] || deps['@tailwindcss/vite'] || /^(?:\^|~)?4\./.test(String(deps.tailwindcss ?? '')) || hasThemeBlock)
    ? 'v4'
    : (hasTailwindDep || tailwindConfig || hasTailwindCss) ? 'v3' : null;
  const animatePackage = deps['tw-animate-css'] ? 'tw-animate-css' : deps['tailwindcss-animate'] ? 'tailwindcss-animate' : null;
  const hasComponentsJson = files.some(f => f.path === 'components.json');
  const hasUiComponents = candidates.some(c => /^(?:src\/)?components\/ui\//.test(c.name));
  const radixPackages = Object.keys(deps).filter(name => name.startsWith('@radix-ui/')).sort();
  const libraries = {
    cva: Boolean(deps['class-variance-authority']),
    clsx: Boolean(deps.clsx),
    tailwindMerge: Boolean(deps['tailwind-merge']),
    lucideReact: Boolean(deps['lucide-react']),
    recharts: Boolean(deps.recharts),
    emblaCarousel: Boolean(deps['embla-carousel-react']),
    tanstackTable: Boolean(deps['@tanstack/react-table']),
  };
  const hasShadcnHelpers = Boolean(libraries.cva || libraries.clsx || libraries.tailwindMerge || libraries.lucideReact);
  const shadcnUiEnabled = hasComponentsJson || (hasUiComponents && (hasShadcnHelpers || radixPackages.length > 0));
  const nextConfigFile = hasNext
    ? files.find(f => /^next\.config\.(?:ts|js|mjs|cjs|mts)$/.test(f.path)) ?? null
    : null;
  const nextConfigText = nextConfigFile?.content ?? '';
  const nextOutputMode = !hasNext
    ? null
    : /\boutput\s*:\s*["']export["']/.test(nextConfigText)
      ? 'export'
      : /\boutput\s*:\s*["']standalone["']/.test(nextConfigText)
        ? 'standalone'
        : 'server';
  const hasServerRoutes =
    hasNext &&
    candidates.some(c =>
      /^(?:src\/)?(?:app\/(?:api\/|.*\/route\.(?:ts|js|mts|mjs))|pages\/api\/)|^(?:middleware|proxy)\.(?:ts|js)$/.test(c.name),
    );
  const hasDynamicRoutes =
    hasNext && candidates.some(c => /^(?:src\/)?(?:app|pages)\/.*\[[^\]]+\]/.test(c.name));
  const usesMetadataApi = hasNext && files.some(f => f.kind === 'text' && /\bexport\s+(?:const\s+metadata|async\s+function\s+generateMetadata)\b/.test(f.content ?? ''));
  const usesNextImage = hasNext && files.some(f => f.kind === 'text' && /from\s+["']next\/image["']/.test(f.content ?? ''));
  const motion = detectMotionCapabilities({ dependencies: deps, files });
  const testing = {
    storybook: Boolean(
      Object.keys(deps).some((k) => k === 'storybook' || k.startsWith('@storybook/')) ||
        candidates.some((c) => /\.stories\.(?:tsx|ts|jsx|js|mdx)$/.test(c.name)),
    ),
    vitest: Boolean(
      deps.vitest ||
        deps['@vitest/browser'] ||
        deps['@chromatic-com/vitest'] ||
        files.some((f) => /^vitest\.config\.(?:ts|js|mjs|mts)$/.test(f.path)),
    ),
    playwright: Boolean(
      deps['@playwright/test'] ||
        deps.playwright ||
        deps['@chromatic-com/playwright'] ||
        files.some((f) => /^playwright\.config\.(?:ts|js|mjs|mts)$/.test(f.path)),
    ),
    cypress: Boolean(
      deps.cypress ||
        deps['@chromatic-com/cypress'] ||
        files.some((f) => /^cypress\.config\.(?:ts|js|mjs|mts)$/.test(f.path)),
    ),
    testingLibrary: Object.keys(deps).some((k) => k.startsWith('@testing-library/')),
  };
  const suggestedCreateRoots =
    framework === 'nextjs-app'
      ? [...(hasSrcDir ? ['src'] : []), 'app', 'components', 'lib', 'styles']
      : framework === 'nextjs-pages'
        ? [...(hasSrcDir ? ['src'] : []), 'pages', 'components', 'lib', 'styles']
        : ['src'];
  const detectedModules = {
    framework,
    router,
    nextjs: {
      enabled: hasNext,
      router,
      hasAppRouter,
      hasPagesRouter,
      outputMode: nextOutputMode,
      ...(nextConfigFile ? { configPath: nextConfigFile.path } : {}),
      hasServerRoutes,
      hasDynamicRoutes,
      usesMetadataApi,
      usesNextImage,
    },
    tailwind: tailwindVersion
      ? {
          enabled: true,
          version: tailwindVersion,
          ...(tailwindConfig ? { configPath: tailwindConfig } : {}),
          hasThemeBlock,
          ...(animatePackage ? { animatePackage } : {}),
        }
      : { enabled: false },
    shadcnUi: {
      enabled: shadcnUiEnabled,
      componentsJson: hasComponentsJson,
      uiDirPresent: hasUiComponents,
      radixPackages,
      helpers: Object.entries(libraries).filter(([, ok]) => ok).map(([key]) => key),
    },
    libraries,
    motion,
    testing,
  };
  return {
    version: '2.0',
    stack: 'react-vite',
    root,
    files,
    skipped,
    textBytes,
    totalBytes,
    projectMetadata: {
      framework,
      scripts,
      dependencies: deps,
      lockfile: hasLock ? 'package-lock.json' : null,
      detectedModules,
      suggestedCreateRoots,
      scoping: { totalCandidates: candidates.length, includedFiles: files.length, autoScoped, includeDirs },
      execution: 'not-authorized',
      svg: 'untrusted-source; raw preview unavailable',
    },
  };
}

export function validateReactProposal(proposal, request) {
  validateRequest(request, { version: '2.0', stack: 'react-vite' });
  const policy = normalizeProjectPolicy(request.projectPolicy);
  if (!objectKeys(proposal, ['version', 'requestId', 'summary', 'changes', 'usage']) || proposal.version !== '2.0' || proposal.requestId !== request.requestId) throw new Error('Proposal version or request ID does not match');
  if (Buffer.byteLength(JSON.stringify(proposal)) > 512*1024) throw new Error('Proposal exceeds output budget');
  if (typeof proposal.summary !== 'string' || !proposal.summary.trim() || proposal.summary.length > 4000 || hasPossibleSecret(proposal.summary)) throw new Error('Proposal needs a bounded summary without detected credentials');
  if (!Array.isArray(proposal.changes) || !proposal.changes.length || proposal.changes.length > LIMITS.changes) throw new Error('Proposal requires 1–30 changes');
  assertNoAliases(proposal.changes.map(c => c.path));
  const staged = new Map(request.files.map(f => [f.path, f]));
  for (const change of proposal.changes) {
    if (!objectKeys(change, ['operation', 'path', 'beforeSha256', 'encoding', 'content'])) throw new Error('Unknown change fields');
    const original = staged.get(change.path), creating = change.operation === 'create';
    if (!['create', 'replace'].includes(change.operation)) throw new Error('Only create/replace operations are permitted');
    if (!policy[creating ? 'createPaths' : 'editablePaths'].includes(change.path)&&!(creating&&policy.createRoots?.some(root=>change.path.startsWith(root+'/')))) throw new Error('Path is not declared in the operation policy');
    if (creating ? original || change.beforeSha256 !== null : !original || original.sha256 !== change.beforeSha256) throw new Error('Create collision or stale source hash');
    const kind = kindFor(change.path);
    if (!editable(change.path) || typeof change.content !== 'string') throw new Error('Unsupported change path or content');
    let bytes;
    if (kind === 'text') {
      if (change.encoding !== 'utf8' || change.content.includes('\0') || hasPossibleSecret(change.content)) throw new Error('Text replacement requires safe UTF-8 content');
      bytes = Buffer.from(change.content);
      if (bytes.toString('utf8') !== change.content || bytes.length > LIMITS.textFileBytes) throw new Error('Text content exceeds budget or is not valid Unicode');
    } else {
      if (change.encoding !== 'base64' || !change.content || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(change.content)) throw new Error('Asset content requires canonical base64');
      bytes = Buffer.from(change.content, 'base64');
      if (bytes.toString('base64') !== change.content || bytes.length > LIMITS.assetBytes) throw new Error('Asset exceeds budget or has invalid encoding');
    }
    if (original && sha256(bytes) === original.sha256) throw new Error('Unchanged replacement');
    if (request.projectMetadata?.framework === 'nextjs-app' && kind === 'text' && hasMissingClientDirective(change.path, change.content)) {
      throw Object.assign(
        new Error(`Next.js App Router component ${change.path} uses client hooks or event handlers without a top-level "use client" directive`),
        { code: 'NEXTJS_CLIENT_BOUNDARY' },
      );
    }
    staged.set(change.path, { path: change.path, kind, bytes: bytes.length });
  }
  const final = [...staged.values()]; assertNoAliases(final.map(f => f.path));
  if (final.length > LIMITS.files || final.reduce((n,f) => n+f.bytes,0) > LIMITS.totalBytes || final.filter(f=>f.kind==='text').reduce((n,f)=>n+f.bytes,0) > LIMITS.contextBytes) throw new Error('Staged project exceeds aggregate budget');
  return proposal;
}

export async function createReactReview({ project, request, proposal, out }) {
  validateReactProposal(proposal, request);
  const current = await inspectReactProject(project, request.projectPolicy);
  if (sha256(JSON.stringify(current.files.map(f => [f.path, f.sha256]))) !== request.sourceFingerprint) throw new Error('Source changed since preparation');
  const destination = await physicalPath(out);
  if (isWithin(current.root, destination) || isWithin(destination, current.root)) throw new Error('Review must be separate from source');
  const staged = new Map();
  for (const file of current.files) {
    const bytes = await readBounded(path.join(current.root, file.path), LIMITS.assetBytes);
    if (sha256(bytes) !== file.sha256) throw new Error('Source changed during staging');
    staged.set(file.path, bytes);
  }
  for (const change of proposal.changes) staged.set(change.path, Buffer.from(change.content, change.encoding === 'base64' ? 'base64' : 'utf8'));
  await fs.mkdir(destination); // exclusive attempt; never replace an earlier tree
  await privateDirectory(destination, path.join(destination, 'project'));
  for (const [name, bytes] of staged) await immutableFile(path.join(destination, 'project', name), bytes, destination);
  await jsonArtifact(path.join(destination, 'review.json'), { version: '2.0', requestId: request.requestId, status: 'awaiting-human-review', changes: proposal.changes.map(c => ({ path: c.path, operation: c.operation, beforeSha256: c.beforeSha256, afterSha256: sha256(staged.get(c.path)) })), checks: { structural: 'passed', build: 'not-run', browser: 'not-run', functional: 'not-run', design: 'not-reviewed' } }, destination);
  await immutableFile(path.join(destination, 'REVIEW.md'), Buffer.from('# React/Vite source review\n\nOnly the declared source contract was checked. No scripts, build or browser ran. Inspect source and SVG before any execution; this copy is not a sandbox. Originals are unchanged.\n'), destination);
}
