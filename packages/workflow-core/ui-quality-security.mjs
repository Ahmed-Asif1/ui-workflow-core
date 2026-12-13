/** Unified standalone UI security, hygiene, accessibility, and craft auditor with agent-ready repair hints. */
import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { LIMITS, inspectProject, safeRelative, sha256 } from './index.mjs';

const execFileAsync = promisify(execFile);
const SAFE_GIT_REF_RE = /^[A-Za-z0-9._/@~^+:-]{1,80}$/;

/**
 * Detect files changed in the current Git working tree and/or branch vs baseRef.
 * Returns normalized project-relative forward-slash paths. Never invokes a shell.
 */
export async function detectChangedGitFiles(projectDir, { baseRef = null } = {}) {
  const absProject = path.resolve(projectDir);
  const runGit = async (args) => {
    try {
      const { stdout } = await execFileAsync('git', args, {
        cwd: absProject,
        timeout: 8000,
        maxBuffer: 2 * 1024 * 1024,
        windowsHide: true,
      });
      return String(stdout ?? '').trim();
    } catch {
      return null;
    }
  };

  const repoRootRaw = await runGit(['rev-parse', '--show-toplevel']);
  if (!repoRootRaw) {
    return { isGitRepo: false, baseRefUsed: null, changedFiles: [] };
  }
  const repoRoot = path.resolve(repoRootRaw);
  const relProjectFromRepo = path.relative(repoRoot, absProject).replace(/\\/g, '/');
  const projectPrefix =
    relProjectFromRepo && !relProjectFromRepo.startsWith('..') && relProjectFromRepo !== '.'
      ? `${relProjectFromRepo}/`
      : '';

  const changedSet = new Set();
  const addLines = (raw) => {
    if (!raw) return;
    for (const line of raw.split(/\r?\n/)) {
      const clean = line.trim().replace(/\\/g, '/');
      if (!clean) continue;
      if (projectPrefix) {
        if (clean.startsWith(projectPrefix)) {
          changedSet.add(clean.slice(projectPrefix.length));
        }
      } else {
        changedSet.add(clean);
      }
    }
  };

  let baseRefUsed = 'HEAD';
  const cleanBase = typeof baseRef === 'string' ? baseRef.trim() : '';
  if (
    cleanBase &&
    !cleanBase.startsWith('-') &&
    !cleanBase.includes('..') &&
    SAFE_GIT_REF_RE.test(cleanBase)
  ) {
    const branchDiff = await runGit(['diff', '--name-only', `${cleanBase}...HEAD`]);
    if (branchDiff !== null) {
      baseRefUsed = cleanBase;
      addLines(branchDiff);
    } else {
      const directDiff = await runGit(['diff', '--name-only', cleanBase]);
      if (directDiff !== null) {
        baseRefUsed = cleanBase;
        addLines(directDiff);
      }
    }
  }

  // Always include uncommitted staged, unstaged, and untracked files in working tree
  addLines(await runGit(['diff', '--name-only', 'HEAD']));
  addLines(await runGit(['diff', '--cached', '--name-only']));
  addLines(await runGit(['ls-files', '--others', '--exclude-standard']));

  // If no explicit baseRef and working tree is clean, fall back to diff against main/master if present
  if (!cleanBase && changedSet.size === 0) {
    for (const candidate of ['main', 'master', 'origin/main', 'origin/master']) {
      const verified = await runGit(['rev-parse', '--verify', candidate]);
      if (verified) {
        const diffOut = await runGit(['diff', '--name-only', `${candidate}...HEAD`]);
        if (diffOut) {
          baseRefUsed = candidate;
          addLines(diffOut);
          break;
        }
      }
    }
  }

  return {
    isGitRepo: true,
    baseRefUsed,
    changedFiles: [...changedSet].sort(),
  };
}
import { hasPossibleSecret } from './sensitive-content.mjs';
import { readBounded } from './run-files.mjs';
import { hasMissingClientDirective, inspectReactProject, portablePath } from './react-vite.mjs';
import { discoverWorkflowModules } from './workflow-modules.mjs';
import { NON_IGNORABLE_SECURITY_CHECKS, readProjectRules } from './project-rules.mjs';

const AUDIT_SKIP_DIRS = new Set([
  'node_modules',
  'vendor',
  '.git',
  '.next',
  'dist',
  'build',
  'coverage',
  'output',
  'outputs',
  'out',
  'test-results',
  'playwright-report',
]);
const VENDOR_DIR_RE = /(?:^|\/)vendor\//i;
function isVendorPath(filePath) {
  return VENDOR_DIR_RE.test(
    String(filePath ?? '')
      .replace(/\\/g, '/')
      .replace(/^\.\//, ''),
  );
}
const AUDIT_TEXT_EXTS = new Set([
  '.html',
  '.htm',
  '.css',
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '.ts',
  '.tsx',
  '.svg',
  '.json',
]);
const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const CATEGORY_RANK = {
  build: 0,
  security: 1,
  runtime: 2,
  layout: 3,
  accessibility: 4,
  framework: 5,
  preservation: 6,
  craft: 7,
};
const SEVERITY_PENALTY = { critical: 25, high: 15, medium: 6, low: 2, info: 0 };

const RULE_REPEAT_MULTIPLIERS = {
  critical: [1, 0.75, 0.5, 0.25, 0.15],
  high: [1, 0.65, 0.4, 0.2, 0.1],
  medium: [1, 0.45, 0.2, 0.1],
  low: [1, 0.35, 0.15],
  info: [0],
};

/** Classify any finding into the 3 plain-English priority buckets: mustFix, shouldReview, polish. */
export function classifyFindingPriority(item) {
  const sev = String(item?.severity ?? 'low').toLowerCase();
  if (sev === 'critical' || sev === 'high') return 'mustFix';
  if (sev === 'medium') return 'shouldReview';
  return 'polish';
}

/** Group findings into plain-English buckets and counts without mutating inputs. */
export function groupFindingsByPriority(findings = []) {
  const buckets = { mustFix: [], shouldReview: [], polish: [] };
  for (const item of Array.isArray(findings) ? findings : []) {
    buckets[classifyFindingPriority(item)].push(item);
  }
  return {
    buckets,
    counts: {
      mustFix: buckets.mustFix.length,
      shouldReview: buckets.shouldReview.length,
      polish: buckets.polish.length,
    },
  };
}

/**
 * Compute diminishing-return penalty load capped per rule code so repeated copies
 * of a single minor or medium suggestion cannot crush an otherwise safe app's score.
 */
export function computeCappedSeverityLoad(
  findings = [],
  weights = { critical: 14, high: 8, medium: 3.5, low: 1.5, info: 0 },
) {
  const seenByCode = new Map();
  let totalLoad = 0;
  for (const item of Array.isArray(findings) ? findings : []) {
    const sev = String(item?.severity ?? 'info').toLowerCase();
    const base = weights[sev] ?? 0;
    if (base <= 0) continue;
    const code = String(item?.code || item?.id || 'UNKNOWN');
    const seen = seenByCode.get(code) ?? 0;
    seenByCode.set(code, seen + 1);
    const curve = RULE_REPEAT_MULTIPLIERS[sev] ?? RULE_REPEAT_MULTIPLIERS.medium;
    const factor =
      seen < curve.length ? curve[seen] : sev === 'critical' ? 0.1 : sev === 'high' ? 0.05 : 0;
    totalLoad += base * factor;
  }
  return totalLoad;
}

function lineNumberAt(text, index) {
  if (!text || index < 0) return 1;
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isCommentOnlyLine(line) {
  const trimmed = line.trim();
  return (
    !trimmed ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('<!--')
  );
}

function isLikelyNonSecretLine(line, filePath) {
  if (isCommentOnlyLine(line)) return true;
  // TypeScript/JS enum or constant self-assignment (e.g. UPDATE_PASSWORD = 'UPDATE_PASSWORD')
  const enumSelf = /\b([A-Z][A-Z0-9_]{3,})\s*[:=]\s*["']([A-Z][A-Z0-9_]{3,})["']/.exec(line);
  if (enumSelf && (enumSelf[1] === enumSelf[2] || /^[A-Z][A-Z0-9_]{3,}$/.test(enumSelf[2]))) {
    return true;
  }
  // Demo/seed placeholder credentials inside seed, fixture, mock, or example files
  const isSeedOrDemoFile =
    /(?:^|\/)(?:seed|seeds|fixtures?|mocks?|examples?|__tests__|__mocks__)(?:\/|\.|$)/i.test(
      filePath,
    );
  if (
    isSeedOrDemoFile &&
    /["'](?:admin123|password123|test1234|changeme|example|placeholder|demo1234|secret123)["']/i.test(
      line,
    )
  ) {
    return true;
  }
  return false;
}

function hasVisibleFocusReplacementInCss(content, matchIndex) {
  const openBrace = content.lastIndexOf('{', matchIndex);
  const closeBrace = content.indexOf('}', matchIndex);
  if (openBrace < 0 || closeBrace < 0) return false;
  const block = content.slice(openBrace + 1, closeBrace);
  const selectorStart = Math.max(content.lastIndexOf('}', openBrace), 0);
  const selector = content.slice(selectorStart, openBrace);
  const isFocusRule = /:focus(?:-within|-visible)?\b/i.test(selector);
  if (
    isFocusRule &&
    /\b(?:box-shadow|border(?:-color)?|background-image|background-color)\s*:\s*(?!none\b|0\b|transparent\b)/i.test(
      block,
    )
  ) {
    return true;
  }
  return false;
}

function isNonInteractiveOverlayContext(contextSnippet) {
  return /\b(?:DialogContent|DialogPrimitive\.(?:Content|Popup)|SheetContent|SheetPrimitive\.(?:Content|Popup)|PopoverContent|PopoverPrimitive\.(?:Content|Popup)|HoverCardContent|HoverCardPrimitive\.(?:Content|Popup)|TooltipContent|TooltipPrimitive\.(?:Content|Popup)|DrawerContent|AlertDialogContent|TabsPrimitive\.Content|TabsContent|ComboboxPrimitive\.(?:Positioner|Popup)|CommandPrimitive\.Input|data-slot=["'](?:dialog|sheet|popover|combobox|tabs)-content["'])/i.test(
    contextSnippet,
  );
}

function finding(entry) {
  return {
    id: entry.id,
    code: entry.code,
    severity: entry.severity,
    category: entry.category,
    path: entry.path ?? null,
    line: entry.line ?? null,
    ...(entry.selector ? { selector: entry.selector } : {}),
    ...(entry.viewport ? { viewport: entry.viewport } : {}),
    message: entry.message,
    action: entry.action,
  };
}

async function collectFallbackTextFiles(projectDir, includeDirs = []) {
  const root = await fs.realpath(projectDir);
  const files = [];
  let entriesSeen = 0;

  async function walk(dir, prefix = '', depth = 0) {
    if (depth > 16 || entriesSeen > 2500 || files.length >= 120) return;
    const entries = (await fs.readdir(dir, { withFileTypes: true })).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      if (++entriesSeen > 2500 || files.length >= 120) break;
      const rel = prefix + entry.name;
      if (entry.isSymbolicLink()) continue;
      if (entry.name.startsWith('.') || AUDIT_SKIP_DIRS.has(entry.name.toLowerCase())) continue;
      try {
        safeRelative(rel);
        portablePath(rel);
      } catch {
        continue;
      }
      if (entry.isDirectory()) {
        await walk(path.join(dir, entry.name), rel + '/', depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = path.posix.extname(entry.name).toLowerCase();
      if (!AUDIT_TEXT_EXTS.has(ext)) continue;
      if (
        includeDirs.length &&
        prefix &&
        !includeDirs.some((dirPrefix) => rel === dirPrefix || rel.startsWith(dirPrefix + '/'))
      ) {
        continue;
      }
      try {
        const bytes = await readBounded(path.join(root, rel), LIMITS.textFileBytes);
        const content = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        if (content.includes('\0')) continue;
        files.push({
          path: rel,
          kind: 'text',
          sha256: sha256(bytes),
          bytes: bytes.length,
          content,
        });
      } catch {
        // Ignore non-UTF-8 or oversized files during fallback security scan.
      }
    }
  }

  await walk(root);
  return { root, files };
}

async function resolveProjectSource(projectDir, includeDirs = []) {
  const pkgPath = path.join(projectDir, 'package.json');
  let hasPkg = false;
  try {
    await fs.access(pkgPath);
    hasPkg = true;
  } catch {}

  let secretScanError = null;
  if (hasPkg) {
    try {
      const inspected = await inspectReactProject(projectDir, {
        editablePaths: [],
        createPaths: [],
        ...(includeDirs.length ? { includeDirs } : {}),
      });
      return {
        root: inspected.root,
        stack: 'react-vite',
        framework: inspected.projectMetadata?.framework ?? 'react-vite',
        detectedModules: inspected.projectMetadata?.detectedModules ?? null,
        scoping: inspected.projectMetadata?.scoping ?? null,
        files: inspected.files.filter((f) => f.kind === 'text' && typeof f.content === 'string'),
        secretScanError: null,
      };
    } catch (error) {
      if (/secret|sensitive|binary/i.test(String(error.message))) {
        secretScanError = error.message;
      }
    }
  } else {
    try {
      const inspected = await inspectProject(projectDir);
      return {
        root: inspected.root,
        stack: 'static-public-v1',
        framework: 'static-html',
        detectedModules: {
          framework: 'static-html',
          router: 'static',
          tailwind: { enabled: false },
          shadcnUi: { enabled: false },
        },
        scoping: {
          totalCandidates: inspected.files.length,
          includedFiles: inspected.files.length,
          autoScoped: false,
          includeDirs,
        },
        files: inspected.files.filter((f) => f.kind === 'text' && typeof f.content === 'string'),
        secretScanError: null,
      };
    } catch (error) {
      if (/secret|sensitive|binary/i.test(String(error.message))) {
        secretScanError = error.message;
      }
    }
  }

  const fallback = await collectFallbackTextFiles(projectDir, includeDirs);
  let fallbackFramework = hasPkg ? 'react-vite' : 'static-html';
  let fallbackModules = {
    framework: fallbackFramework,
    router: hasPkg ? 'react' : 'static',
    tailwind: { enabled: false },
    shadcnUi: { enabled: false },
  };
  if (hasPkg) {
    try {
      const pkgText =
        fallback.files.find((f) => f.path === 'package.json')?.content ??
        (await readBounded(pkgPath, 256 * 1024)).toString('utf8');
      const pkg = JSON.parse(pkgText);
      const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
      const relPaths = new Set(fallback.files.map((f) => f.path));
      const hasNext = typeof deps.next === 'string';
      const hasAppDir = fallback.files.some(
        (f) => f.path.startsWith('app/') || f.path.startsWith('src/app/'),
      );
      const hasPagesDir = fallback.files.some(
        (f) => f.path.startsWith('pages/') || f.path.startsWith('src/pages/'),
      );
      if (hasNext) {
        fallbackFramework = hasAppDir || !hasPagesDir ? 'nextjs-app' : 'nextjs-pages';
      } else if (deps['react-scripts']) {
        fallbackFramework = 'react-cra';
      } else if (!deps.react && !deps.vite) {
        fallbackFramework = 'unknown';
      }
      const tailwindVersion = deps.tailwindcss ?? deps['@tailwindcss/postcss'] ?? null;
      const hasUiComponents = fallback.files.some((f) =>
        /^(?:src\/)?components\/ui\/[^/]+\.(?:tsx|jsx|ts|js)$/i.test(f.path),
      );
      const hasShadcn =
        relPaths.has('components.json') ||
        (hasUiComponents &&
          (Boolean(deps['class-variance-authority']) ||
            Object.keys(deps).some((k) => k.startsWith('@radix-ui/'))));
      fallbackModules = {
        framework: fallbackFramework,
        router: fallbackFramework.startsWith('nextjs') ? 'nextjs' : 'react',
        tailwind: tailwindVersion
          ? { enabled: true, version: String(tailwindVersion) }
          : { enabled: false },
        shadcnUi: { enabled: hasShadcn },
      };
    } catch {}
  }
  return {
    root: fallback.root,
    stack: hasPkg
      ? fallbackFramework.startsWith('nextjs')
        ? 'nextjs'
        : 'react-vite'
      : 'static-fallback',
    framework: fallbackFramework,
    detectedModules: fallbackModules,
    scoping: {
      totalCandidates: fallback.files.length,
      includedFiles: fallback.files.length,
      autoScoped: false,
      includeDirs,
    },
    files: fallback.files,
    secretScanError,
  };
}

const AUDIT_CACHE_VERSION = 3;
const AUDIT_CACHE_REL = path.join('.ui-workflow', 'audit-cache.json');
const MAX_AUDIT_CACHE_ENTRIES = 2000;
const MAX_AUDIT_CACHE_BYTES = 2 * 1024 * 1024;

async function readStaticAuditCache(projectDir) {
  if (!projectDir) return new Map();
  try {
    const realRoot = await fs.realpath(projectDir);
    const cacheDir = path.join(realRoot, '.ui-workflow');
    const dirStat = await fs.lstat(cacheDir).catch(() => null);
    if (!dirStat || dirStat.isSymbolicLink() || !dirStat.isDirectory()) return new Map();
    const cacheFile = path.join(realRoot, AUDIT_CACHE_REL);
    const fileStat = await fs.lstat(cacheFile).catch(() => null);
    if (
      !fileStat ||
      fileStat.isSymbolicLink() ||
      !fileStat.isFile() ||
      fileStat.size > MAX_AUDIT_CACHE_BYTES
    ) {
      return new Map();
    }
    const realFile = await fs.realpath(cacheFile);
    const normRoot = process.platform === 'win32' ? realRoot.toLowerCase() : realRoot;
    const normFile = process.platform === 'win32' ? realFile.toLowerCase() : realFile;
    if (!normFile.startsWith(normRoot + path.sep)) return new Map();
    const raw = (await readBounded(realFile, MAX_AUDIT_CACHE_BYTES)).toString('utf8');
    const parsed = JSON.parse(raw);
    if (
      parsed?.version !== AUDIT_CACHE_VERSION ||
      !parsed.entries ||
      typeof parsed.entries !== 'object'
    ) {
      return new Map();
    }
    const map = new Map();
    for (const [key, val] of Object.entries(parsed.entries)) {
      if (
        val &&
        typeof val === 'object' &&
        Array.isArray(val.securityFindings) &&
        Array.isArray(val.craftFindings)
      ) {
        map.set(key, val);
        if (map.size >= MAX_AUDIT_CACHE_ENTRIES) break;
      }
    }
    return map;
  } catch {
    return new Map();
  }
}

async function writeStaticAuditCache(projectDir, cacheMap) {
  if (!projectDir || !cacheMap || cacheMap.size === 0) return;
  try {
    const realRoot = await fs.realpath(projectDir);
    const cacheDir = path.join(realRoot, '.ui-workflow');
    const existingDir = await fs.lstat(cacheDir).catch(() => null);
    if (existingDir && (existingDir.isSymbolicLink() || !existingDir.isDirectory())) return;
    if (!existingDir) {
      await fs.mkdir(cacheDir, { recursive: true });
    }
    const entries = {};
    const keys = [...cacheMap.keys()].slice(-MAX_AUDIT_CACHE_ENTRIES);
    for (const k of keys) {
      entries[k] = cacheMap.get(k);
    }
    const serialized = `${JSON.stringify({ version: AUDIT_CACHE_VERSION, entries })}\n`;
    if (Buffer.byteLength(serialized, 'utf8') > MAX_AUDIT_CACHE_BYTES) return;
    const cacheFile = path.join(realRoot, AUDIT_CACHE_REL);
    const existingFile = await fs.lstat(cacheFile).catch(() => null);
    if (existingFile && (existingFile.isSymbolicLink() || !existingFile.isFile())) return;
    const tempFile = `${cacheFile}.${randomUUID()}.tmp`;
    await fs.writeFile(tempFile, serialized, { encoding: 'utf8', mode: 0o600 });
    await fs.rename(tempFile, cacheFile).catch(async () => {
      await fs.unlink(tempFile).catch(() => {});
    });
  } catch {
    // Best-effort cache write; read-only directories should never fail audits.
  }
}

function scanSingleFileSecurityAndCraft(filePath, content, { isNextApp, hasShadcn = false }) {
  const securityFindings = [];
  const craftFindings = [];
  let hasFocusVisibleStyle = false;
  let hasReducedMotionStyle = false;
  let hasAnimationUsage = false;
  let isCssMotionTarget = false;
  let isCodeMotionTarget = false;

  const ext = path.posix.extname(filePath).toLowerCase();
  const isCode = ['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx'].includes(ext);
  const isHtml = ext === '.html' || ext === '.htm';
  const isCss = ext === '.css';
  const isSvg = ext === '.svg';

  // Track project-wide motion & focus-visible coverage (CSS rules or Tailwind utility classes).
  if (isCss) {
    if (/:focus-visible\b/.test(content)) hasFocusVisibleStyle = true;
    if (/@media\s*\(\s*prefers-reduced-motion\s*:/i.test(content)) hasReducedMotionStyle = true;
    if (/@keyframes\b|\banimation\s*:|\btransition\s*:/.test(content)) hasAnimationUsage = true;
  }
  if (
    /\.(?:css|scss|sass|less)$/i.test(filePath) &&
    /@keyframes|\banimation\b|\btransition\b/i.test(content)
  ) {
    isCssMotionTarget = true;
  }
  if (/\banimate-[a-z0-9-]+|\btransition-[a-z0-9-]+/i.test(content)) {
    isCodeMotionTarget = true;
  }
  if (isCode || isHtml) {
    if (/\bfocus-visible:/.test(content)) hasFocusVisibleStyle = true;
    if (
      /\bmotion-reduce:|\bmotion-safe:|useReducedMotion\s*\(|prefers-reduced-motion|gsap\.matchMedia\s*\(/i.test(
        content,
      )
    ) {
      hasReducedMotionStyle = true;
    }
    if (
      /\banimate-[a-z0-9-]+|\btransition-[a-z0-9-]+/i.test(content) ||
      /from\s+["'](?:framer-motion|motion(?:\/react)?|gsap|animejs|lenis)["']/.test(content)
    ) {
      hasAnimationUsage = true;
    }
  }

  // Secret pattern detection across all audited files (never echo offending text).
  if (hasPossibleSecret(content)) {
    const secretLines = content.split(/\r?\n/);
    let hitLine = 0;
    for (let i = 0; i < secretLines.length; i++) {
      if (hasPossibleSecret(secretLines[i]) && !isLikelyNonSecretLine(secretLines[i], filePath)) {
        hitLine = i + 1;
        break;
      }
    }
    if (hitLine > 0) {
      securityFindings.push(
        finding({
          id: 'SEC-SECRET',
          code: 'POSSIBLE_SECRET_EXPOSURE',
          severity: 'critical',
          category: 'security',
          path: filePath,
          line: hitLine,
          message: `Possible embedded credential, private key, or API token pattern detected in ${filePath}.`,
          action:
            'Remove hardcoded credentials from source files and load secrets only from server-side environment variables.',
        }),
      );
    }
  }

  // SVG active script / event attribute hygiene.
  if (isSvg) {
    const svgMatch = /<script\b|<foreignObject\b|\bon(?:load|error|click|mouseover)\s*=/i.exec(
      content,
    );
    if (svgMatch) {
      securityFindings.push(
        finding({
          id: 'SEC-SVG-SCRIPT',
          code: 'UNSAFE_SVG_SCRIPT',
          severity: 'critical',
          category: 'security',
          path: filePath,
          line: lineNumberAt(content, svgMatch.index),
          message: `SVG asset ${filePath} contains executable script, inline event handler, or foreignObject markup.`,
          action: 'Strip <script>, foreignObject, and inline on* attributes from SVG assets.',
        }),
      );
    }
  }

  // Line-by-line code & markup checks.
  const lines = content.split(/\r?\n/);
  let fixedWidthHitsInFile = 0;
  let nonSemanticClickableHitsInFile = 0;
  const isStoryOrTestFile =
    /(?:^|\/)(?:__tests__|__mocks__|stories|storybook)\/|(?:\.(?:test|spec|stories))\.[cm]?[jt]sx?$/i.test(
      filePath,
    );
  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i];
    if (isCommentOnlyLine(lineText)) continue;
    const lineNum = i + 1;

    if (isCode) {
      if (
        /\bdangerouslySetInnerHTML\s*[=:]/.test(lineText) ||
        /\.innerHTML\s*=/.test(lineText) ||
        /\.outerHTML\s*=/.test(lineText) ||
        /\bdocument\.write\s*\(/.test(lineText) ||
        /\.insertAdjacentHTML\s*\(/.test(lineText) ||
        /\beval\s*\(/.test(lineText) ||
        /\bnew\s+Function\s*\(/.test(lineText)
      ) {
        const nearby = [lines[i - 1] ?? '', lineText, lines[i + 1] ?? ''].join(' ');
        const hasSanitizer = /\b(?:DOMPurify\.sanitize|sanitizeHtml)\s*\(/.test(nearby);
        const isJsonLd =
          /\bdangerouslySetInnerHTML\b/.test(lineText) &&
          /application\/ld\+json/i.test(nearby) &&
          /JSON\.stringify\s*\(/.test(nearby);
        const isEscapedJsonLd = isJsonLd && /\.replace\(\s*\/<|replaceAll\(\s*["']</.test(nearby);
        if (isEscapedJsonLd || hasSanitizer) {
          // Sanitized HTML or properly escaped JSON-LD script block.
        } else if (isJsonLd) {
          securityFindings.push(
            finding({
              id: 'SEC-JSONLD-ESCAPE',
              code: 'UNESCAPED_JSON_LD_SCRIPT',
              severity: 'medium',
              category: 'security',
              path: filePath,
              line: lineNum,
              message: `JSON-LD dangerouslySetInnerHTML in ${filePath}:${lineNum} does not escape "<" characters.`,
              action:
                'Escape "<" as "\\u003c" (e.g. JSON.stringify(data).replace(/</g, "\\u003c")) to prevent script-tag breakout.',
            }),
          );
        } else {
          securityFindings.push(
            finding({
              id: 'SEC-XSS-SINK',
              code: 'UNSAFE_DOM_HTML_OR_EVAL',
              severity: 'critical',
              category: 'security',
              path: filePath,
              line: lineNum,
              message: `Unsafe HTML injection or dynamic evaluation sink detected in ${filePath}:${lineNum}.`,
              action:
                'Replace dangerouslySetInnerHTML / innerHTML / eval with structured JSX rendering or DOMPurify.sanitize().',
            }),
          );
        }
      }

      // Exposed client-side env var names carrying server secrets (NEXT_PUBLIC_* / VITE_*).
      const clientEnvSecretMatch =
        /\b(?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]*(?:SECRET(?:_KEY)?|PRIVATE_KEY|SERVICE_ROLE(?:_KEY)?|API_SECRET|DB_PASSWORD|DATABASE_PASSWORD|DATABASE_URL|ACCESS_TOKEN|AUTH_TOKEN|SIGNING_KEY|WEBHOOK_SECRET)\b/.exec(
          lineText,
        );
      if (clientEnvSecretMatch) {
        securityFindings.push(
          finding({
            id: 'SEC-CLIENT-ENV',
            code: 'CLIENT_ENV_SECRET_EXPOSURE',
            severity: 'high',
            category: 'security',
            path: filePath,
            line: lineNum,
            message: `Client-bundled env variable ${clientEnvSecretMatch[0]} in ${filePath}:${lineNum} exposes a secret-named value to the browser.`,
            action:
              'Remove the NEXT_PUBLIC_ / VITE_ prefix and read sensitive credentials only on the server (Server Components, Route Handlers, or backend APIs).',
          }),
        );
      }

      // Unresponsive fixed pixel widths (>= 360px) without responsive prefix or max-w-full risk 320px/390px overflow.
      const lineWithoutComments = lineText
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/(^|\s)\/\/.*$/, '');
      const trimmedLine = lineWithoutComments.trim();
      const isCommentLine = !trimmedLine || trimmedLine.startsWith('*');
      const fixedWidthMatch =
        !isCommentLine && !isStoryOrTestFile && fixedWidthHitsInFile < 2
          ? /(?:^|[\s"'`{])(?:min-w|w)-\[(\d{3,4})px\]/.exec(lineWithoutComments)
          : null;
      if (fixedWidthMatch && Number(fixedWidthMatch[1]) >= 360) {
        const prefixIdx = Math.max(0, fixedWidthMatch.index - 8);
        const beforeToken = lineWithoutComments.slice(prefixIdx, fixedWidthMatch.index + 1);
        const nearbyContext = [
          lines[i - 4] ?? '',
          lines[i - 3] ?? '',
          lines[i - 2] ?? '',
          lines[i - 1] ?? '',
          lineWithoutComments,
          lines[i + 1] ?? '',
          lines[i + 2] ?? '',
          lines[i + 3] ?? '',
        ].join(' ');
        // Clamp/hide utilities only protect the element they sit on: use the element's own opening tag
        // (back to the nearest '<' line, forward to the first '>'), not a +-3 line window, so a clamped
        // sibling does not suppress a genuinely fixed-width element next to it.
        let tagStart = i;
        while (tagStart > Math.max(0, i - 4) && !/</.test(lines[tagStart] ?? '')) tagStart--;
        let tagEnd = i;
        while (tagEnd < Math.min(lines.length - 1, i + 3) && !/>/.test(lines[tagEnd] ?? ''))
          tagEnd++;
        const ownTagContext = lines.slice(tagStart, tagEnd + 1).join(' ');
        // An overlay only exempts elements nested after its opening tag and before it closes, never
        // siblings that appear later in the file.
        let overlayOpenAt = -1;
        for (let k = i; k >= Math.max(0, i - 6); k--) {
          if (isNonInteractiveOverlayContext(lines[k] ?? '')) {
            overlayOpenAt = k;
            break;
          }
        }
        const insideOpenOverlay =
          overlayOpenAt >= 0 &&
          !lines
            .slice(overlayOpenAt + 1, i + 1)
            .some((l) => /<\/[\w.]*(?:Content|Popup|Positioner)>/.test(l));
        const hasClampedWidth =
          /\bmax-w-(?:full|screen|\[100%|\[calc\(|\[9\dvw|\[100vw)/i.test(ownTagContext) ||
          /\bhidden\s+(?:sm|md|lg|xl|2xl):(?:block|flex|grid|inline-flex|table)\b/.test(
            ownTagContext,
          ) ||
          isNonInteractiveOverlayContext(ownTagContext) ||
          insideOpenOverlay;
        const insideScrollContainer = /\boverflow-(?:x-)?(?:auto|scroll|clip|hidden)\b/.test(
          nearbyContext,
        );
        const hasResponsivePrefix = /(?:sm|md|lg|xl|2xl|max-sm|max-md):$/.test(beforeToken);
        if (!hasResponsivePrefix && !insideScrollContainer && !hasClampedWidth) {
          fixedWidthHitsInFile++;
          craftFindings.push(
            finding({
              id: 'CRAFT-FIXED-WIDTH',
              code: 'FIXED_WIDTH_OVERFLOW_RISK',
              severity: 'medium',
              category: 'layout',
              path: filePath,
              line: lineNum,
              message: `Fixed width (${fixedWidthMatch[0].trim()}) in ${filePath}:${lineNum} could overflow smaller mobile screens.`,
              action:
                'Add `max-w-full` or apply the width on larger screens only (for example `sm:w-[...] w-full`).',
            }),
          );
        }
      }
    }

    if (isCode || isHtml) {
      if (/\b(?:href|src|action)\s*=\s*[{("'`](?:javascript:|data:text\/html)/i.test(lineText)) {
        securityFindings.push(
          finding({
            id: 'SEC-UNSAFE-URL',
            code: 'UNSAFE_URL_SCHEME',
            severity: 'high',
            category: 'security',
            path: filePath,
            line: lineNum,
            message: `Executable javascript: or data:text/html URL scheme detected in ${filePath}:${lineNum}.`,
            action:
              'Use safe https://, relative, or button action handlers instead of javascript: or data:text/html URLs.',
          }),
        );
      }

      if (
        /http:\/\/(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|www\.w3\.org\/2000\/svg)\b)/i.test(
          lineText,
        )
      ) {
        if (/<script\b|<iframe\b|<link\b|src\s*=\s*["']http:\/\//i.test(lineText)) {
          securityFindings.push(
            finding({
              id: 'SEC-ASSET-HTTP',
              code: 'INSECURE_HTTP_ASSET',
              severity: 'medium',
              category: 'security',
              path: filePath,
              line: lineNum,
              message: `Plaintext http:// external resource reference in ${filePath}:${lineNum}.`,
              action: 'Upgrade external asset URLs to https:// or vendor the asset locally.',
            }),
          );
        }
      }
    }

    if (
      isHtml &&
      /\bon(?:click|error|load|mouseover|submit|input|change)\s*=\s*["']/i.test(lineText)
    ) {
      securityFindings.push(
        finding({
          id: 'SEC-INLINE-EVENT',
          code: 'CSP_INLINE_EVENT_HANDLER',
          severity: 'medium',
          category: 'security',
          path: filePath,
          line: lineNum,
          message: `Inline DOM event attribute in ${filePath}:${lineNum} violates strict Content-Security-Policy script-src rules.`,
          action:
            'Attach event listeners via addEventListener in external module scripts instead of inline HTML on* attributes.',
        }),
      );
    }

    if (
      (isHtml || isCode) &&
      !isStoryOrTestFile &&
      nonSemanticClickableHitsInFile < 3 &&
      /<(?:div|span)\b[^>]*\bon(?:Click|click)\b/.test(lineText)
    ) {
      // Inspect multi-line opening tag context so JSX props like role="button" and tabIndex={0}
      // placed on neighboring lines are recognized accurately.
      const tagContext = [
        lines[i - 3] ?? '',
        lines[i - 2] ?? '',
        lines[i - 1] ?? '',
        lineText,
        lines[i + 1] ?? '',
        lines[i + 2] ?? '',
        lines[i + 3] ?? '',
      ].join(' ');
      const isPureStopPropagation =
        /\bonClick\s*=\s*\{\s*\(?[a-zA-Z_$][\w$]*\)?\s*=>\s*[a-zA-Z_$][\w$]*\.stopPropagation\s*\(\s*\)\s*\}/.test(
          lineText,
        );
      const isHiddenOrDecorative =
        /\b(?:aria-hidden\s*=\s*(?:["']true["']|\{\s*true\s*\})|role\s*=\s*["']presentation["'])\b/.test(
          tagContext,
        );
      const hasSemanticRoleAndTab =
        /\brole\s*=/.test(tagContext) && /\btabIndex\b|\btabindex\b/.test(tagContext);
      if (!isPureStopPropagation && !isHiddenOrDecorative && !hasSemanticRoleAndTab) {
        nonSemanticClickableHitsInFile++;
        craftFindings.push(
          finding({
            id: 'CRAFT-INTERACTIVE-TAG',
            code: 'NON_SEMANTIC_CLICKABLE',
            severity: 'medium',
            category: 'accessibility',
            path: filePath,
            line: lineNum,
            message: `Clickable <div> or <span> in ${filePath}:${lineNum} lacks native button semantics or keyboard focusability.`,
            action:
              'Use a native <button type="button"> or <a href="...">, or add role and keyboard handling.',
          }),
        );
      }
    }
  }

  // Multi-line target="_blank" without rel="noopener" or rel="noreferrer" check.
  if (isHtml || isCode) {
    const scanContent = isCode
      ? content
          .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\r\n]/g, ' '))
          .replace(/^[ \t]*\/\/[^\r\n]*/gm, (m) => ' '.repeat(m.length))
      : content;
    let targetBlankHitsInFile = 0;
    for (const m of scanContent.matchAll(
      /<(?:a|Link)\b[^>]*\btarget\s*=\s*(?:["']_blank["']|\{\s*["']_blank["']\s*\})[^>]*>/gis,
    )) {
      if (targetBlankHitsInFile >= 3) break;
      const tag = m[0];
      if (
        !/\brel\s*=\s*(?:["'][^"']*\b(?:noopener|noreferrer)\b|\{\s*["'][^"']*\b(?:noopener|noreferrer)\b)/i.test(
          tag,
        )
      ) {
        targetBlankHitsInFile++;
        securityFindings.push(
          finding({
            id: 'SEC-TABNABBING',
            code: 'UNSAFE_TARGET_BLANK',
            severity: 'medium',
            category: 'security',
            path: filePath,
            line: lineNumberAt(content, m.index),
            message: `External link with target="_blank" in ${filePath} is missing rel="noopener noreferrer".`,
            action: 'Add rel="noopener noreferrer" to every target="_blank" link.',
          }),
        );
      }
    }

    // Radix / shadcn overlay z-index clipping (low/negative z-index on dialogs, popovers, dropdowns, sheets).
    if (isCode) {
      for (const m of scanContent.matchAll(
        /<(?:DialogContent|PopoverContent|DropdownMenuContent|SelectContent|SheetContent|TooltipContent|ContextMenuContent|HoverCardContent)\b[^>]*\bclassName\s*=\s*(?:["'][^"']*|{[^}]*)\b(?:-z-\d+|z-0|z-10)\b[^>]*>/gis,
      )) {
        craftFindings.push(
          finding({
            id: 'CRAFT-OVERLAY-ZINDEX',
            code: 'OVERLAY_Z_INDEX_CLIPPING',
            severity: 'medium',
            category: 'layout',
            path: filePath,
            line: lineNumberAt(content, m.index),
            message: `Overlay component in ${filePath}:${lineNumberAt(content, m.index)} uses a low or negative z-index that can clip behind sticky headers or modals.`,
            action:
              'Use `z-50` (the shadcn/Radix overlay default) and ensure overlay portals render outside `overflow-hidden` ancestors.',
          }),
        );
      }
    }

    // <img> missing alt attribute check.
    const isJsOrTsOnly = /\.(?:[cm]?js|ts)$/i.test(filePath);
    let missingAltHitsInFile = 0;
    for (const m of scanContent.matchAll(/<img\b([^>]*)>/gis)) {
      if (missingAltHitsInFile >= 3) break;
      const attrs = m[1] ?? '';
      if (
        isJsOrTsOnly &&
        !/\b(?:src|srcset|class|className|style|width|height|loading|id)\s*=/.test(attrs)
      ) {
        continue;
      }
      if (
        !/\.\.\.\s*$/.test(attrs.trim()) &&
        !/\balt\s*=/.test(attrs) &&
        !/aria-hidden\s*=\s*["']true["']/.test(attrs) &&
        !/role\s*=\s*["']presentation["']/.test(attrs) &&
        !/\{\.\.\./.test(attrs)
      ) {
        missingAltHitsInFile++;
        craftFindings.push(
          finding({
            id: 'CRAFT-ALT-TEXT',
            code: 'IMG_MISSING_ALT',
            severity: 'medium',
            category: 'accessibility',
            path: filePath,
            line: lineNumberAt(content, m.index),
            message: `<img> element in ${filePath} is missing an alt attribute.`,
            action: 'Provide descriptive alt text (or alt="" for decorative images).',
          }),
        );
      }
    }
  }

  // Next.js App Router client boundary check.
  if (isNextApp && hasMissingClientDirective(filePath, content)) {
    securityFindings.push(
      finding({
        id: 'SEC-NEXT-CLIENT',
        code: 'NEXTJS_CLIENT_BOUNDARY',
        severity: 'high',
        category: 'framework',
        path: filePath,
        line: 1,
        message: `Next.js App Router file ${filePath} uses client hooks or event handlers without a leading "use client" directive.`,
        action:
          "Add `'use client';` as the first statement in this App Router component or move client state into a child Client Component.",
      }),
    );
  }

  if (isCss && /\boutline\s*:\s*(?:none|0)\b/i.test(content) && !/:focus-visible\b/.test(content)) {
    let unreplacedMatch = null;
    for (const m of content.matchAll(/\boutline\s*:\s*(?:none|0)\b/gi)) {
      if (!hasVisibleFocusReplacementInCss(content, m.index)) {
        unreplacedMatch = m;
        break;
      }
    }
    if (unreplacedMatch) {
      craftFindings.push(
        finding({
          id: 'CRAFT-FOCUS-OUTLINE',
          code: 'FOCUS_OUTLINE_SUPPRESSED',
          severity: 'medium',
          category: 'accessibility',
          path: filePath,
          line: lineNumberAt(content, unreplacedMatch.index),
          message: `Stylesheet ${filePath} removes outline without providing a visible :focus-visible ring.`,
          action:
            'Define a high-contrast :focus-visible outline or ring whenever removing default outlines.',
        }),
      );
    }
  }

  if (
    hasShadcn &&
    isCss &&
    /--background\s*:/.test(content) &&
    /--foreground\s*:/.test(content) &&
    /--primary\s*:|--ring\s*:|--radius\s*:/.test(content)
  ) {
    const missingDark =
      /@import\s+["']tailwindcss["']|:root\b/.test(content) && !/\.dark\b/.test(content);
    const v4MissingThemeMap =
      /@import\s+["']tailwindcss["']/.test(content) &&
      !/@theme(?:\s+inline)?\s*\{[\s\S]*--color-background\b/.test(content);
    if (missingDark || v4MissingThemeMap) {
      craftFindings.push(
        finding({
          id: 'CRAFT-SHADCN-TOKENS',
          code: 'SHADCN_TOKEN_OVERRIDE',
          severity: 'medium',
          category: 'framework',
          path: filePath,
          line: 1,
          message: v4MissingThemeMap
            ? `${filePath} defines Tailwind v4 + shadcn/ui root tokens without mapping --color-background in @theme inline.`
            : `${filePath} overrides shadcn/ui :root tokens (--background/--foreground) without a matching .dark token block.`,
          action: v4MissingThemeMap
            ? 'Bridge shadcn CSS variables into Tailwind v4 using `@theme inline { --color-background: var(--background); --color-foreground: var(--foreground); }`.'
            : 'Pair :root shadcn token overrides with a matching `.dark { --background: ...; --foreground: ...; }` block.',
        }),
      );
    }
  }

  // Tailwind v4 unlayered base-CSS reset conflict check (unlayered h1/p/*/body margin/padding overrides @layer utilities)
  if (isCss && /@import\s+["']tailwindcss["']/.test(content)) {
    const stripped = content
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/@layer\s+[^{]+\{[\s\S]*?\n\}/g, '')
      .replace(/@theme(?:\s+inline)?\s*\{[\s\S]*?\}/g, '');
    const unlayeredResetRe =
      /(?:^|[}\s])((?:\*|html|body|h[1-6]|p|ul|ol|li|button|a|input|section|main)(?:\s*,\s*(?:\*|html|body|h[1-6]|p|ul|ol|li|button|a|input|section|main))*)\s*\{([^}]*\b(?:margin|padding|font-size|line-height)\s*:[^}]*)\}/gi;
    const resetMatch = unlayeredResetRe.exec(stripped);
    if (resetMatch) {
      const selectorPreview = resetMatch[1].replace(/\s+/g, ' ').trim().slice(0, 60);
      const origIdx = content.indexOf(resetMatch[1].trim());
      craftFindings.push(
        finding({
          id: 'CRAFT-TW4-UNLAYERED-RESET',
          code: 'TAILWIND_V4_UNLAYERED_RESET',
          severity: 'high',
          category: 'layout',
          path: filePath,
          line: origIdx >= 0 ? lineNumberAt(content, origIdx) : 1,
          message: `Unlayered base CSS rule (${selectorPreview} { ... }) in ${filePath} overrides Tailwind v4 @layer utilities (such as mt-*, p-*, text-*).`,
          action:
            'Wrap base element resets inside `@layer base { ... }` so Tailwind v4 utility classes retain higher cascade priority.',
        }),
      );
    }
  }

  if (
    isCode &&
    /\boutline-none\b/.test(content) &&
    /(?:@radix-ui\/|from\s+["']@\/components\/ui\/|<(?:button|a|input|select|textarea|Dialog|Popover|DropdownMenu|TabsTrigger|Button)\b)/i.test(
      content,
    )
  ) {
    const codeNoComments = content
      .replace(/\{\/\*[\s\S]*?\*\/\}/g, (m) => m.replace(/[^\n]/g, ' '))
      .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
      .replace(/^[ \t]*\/\/[^\r\n]*/gm, (m) => ' '.repeat(m.length));
    const focusReplacementRe =
      /\b(?:focus-visible:(?:ring|outline-(?!none\b|0\b)|border|bg-|shadow)|focus:(?:ring|outline-(?!none\b|0\b)|border|bg-|shadow)|focus-within:(?:ring|outline-(?!none\b|0\b)|border)|group-focus-visible:(?:ring|outline|border)|aria-selected:bg-|data-\[highlighted\]:bg-)/;
    let unstyledHit = null;
    for (const m of codeNoComments.matchAll(/\b(?:focus:)?outline-none\b/g)) {
      const winStart = Math.max(0, m.index - 360);
      const winEnd = Math.min(codeNoComments.length, m.index + 420);
      const snippet = codeNoComments.slice(winStart, winEnd);
      if (focusReplacementRe.test(snippet)) continue;
      if (isNonInteractiveOverlayContext(snippet)) continue;
      if (/\btabIndex\s*=\s*\{\s*-1\s*\}|\btabindex\s*=\s*["']-1["']/.test(snippet)) continue;
      unstyledHit = m;
      break;
    }
    if (unstyledHit) {
      craftFindings.push(
        finding({
          id: 'CRAFT-RADIX-FOCUS',
          code: 'RADIX_UNSTYLED_FOCUS_RING',
          severity: 'medium',
          category: 'accessibility',
          path: filePath,
          line: lineNumberAt(content, unstyledHit.index),
          message: `Interactive/Radix component ${filePath} uses \`outline-none\` without a paired \`focus-visible:ring-*\` or visible focus indicator.`,
          action:
            'Add `focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring` (or explicit `:focus-visible` outline) so keyboard focus stays visible.',
        }),
      );
    }
  }

  if (isHtml && /<html\b/i.test(content)) {
    if (!/<html\b[^>]*\blang\s*=\s*["'][a-z]{2,}/i.test(content)) {
      craftFindings.push(
        finding({
          id: 'CRAFT-HTML-LANG',
          code: 'MISSING_HTML_LANG',
          severity: 'low',
          category: 'accessibility',
          path: filePath,
          line: 1,
          message: `${filePath} <html> element is missing a valid lang attribute.`,
          action: 'Add lang="en" (or the appropriate BCP-47 language tag) to the <html> tag.',
        }),
      );
    }
    if (!/<title\b[^>]*>[^<]+<\/title>/i.test(content)) {
      craftFindings.push(
        finding({
          id: 'CRAFT-HTML-TITLE',
          code: 'MISSING_PAGE_TITLE',
          severity: 'low',
          category: 'accessibility',
          path: filePath,
          line: 1,
          message: `${filePath} is missing a descriptive <title>.`,
          action: 'Add a concise <title> element inside <head>.',
        }),
      );
    }
  }

  return {
    securityFindings,
    craftFindings,
    hasFocusVisibleStyle,
    hasReducedMotionStyle,
    hasAnimationUsage,
    isCssMotionTarget,
    isCodeMotionTarget,
  };
}

function scanSecurityAndStaticCraft(
  textFiles,
  { framework, detectedModules = null, mustPreserve = [], cacheMap = null } = {},
) {
  const activeFiles = textFiles.filter((f) => !isVendorPath(f.path));
  const securityFindings = [];
  const craftFindings = [];
  let hasFocusVisibleStyle = false;
  let hasReducedMotionStyle = false;
  let hasAnimationUsage = false;
  let firstCssMotionPath = null;
  let firstCssPath = null;
  let firstCodeMotionPath = null;
  let cacheHits = 0;
  let cacheMisses = 0;

  const isNextApp =
    framework === 'nextjs-app' ||
    activeFiles.some((f) =>
      /^(?:src\/)?app\/(?:.*\/)?(?:layout|page)\.(?:tsx|jsx|ts|js)$/.test(f.path),
    );

  const hasShadcn =
    Boolean(detectedModules?.shadcnUi?.enabled) ||
    activeFiles.some((f) => {
      const p = String(f.path ?? '').replace(/\\/g, '/');
      return (
        /(?:^|\/)components\.json$/i.test(p) ||
        /(?:^|\/)(?:src\/)?components\/ui\/[^/]+\.(?:tsx|jsx|ts|js)$/i.test(p)
      );
    });

  for (const file of activeFiles) {
    const filePath = String(file.path ?? '').replace(/\\/g, '/');
    const content = typeof file.content === 'string' ? file.content : '';
    if (!content) continue;

    if (!firstCssPath && /\.(?:css|scss|sass|less)$/i.test(filePath)) {
      firstCssPath = filePath;
    }

    const fileHash = file.sha256 || sha256(Buffer.from(content, 'utf8'));
    const cacheKey = `${AUDIT_CACHE_VERSION}|${isNextApp ? 'next' : 'std'}|${hasShadcn ? 'shadcn' : 'plain'}|${filePath}|${fileHash}`;
    let fileResult = cacheMap?.get(cacheKey) ?? null;
    if (fileResult) {
      cacheHits++;
    } else {
      cacheMisses++;
      fileResult = scanSingleFileSecurityAndCraft(filePath, content, { isNextApp, hasShadcn });
      if (cacheMap) {
        if (cacheMap.has(cacheKey)) cacheMap.delete(cacheKey);
        cacheMap.set(cacheKey, fileResult);
        if (cacheMap.size > MAX_AUDIT_CACHE_ENTRIES) {
          const oldest = cacheMap.keys().next().value;
          if (oldest !== undefined) cacheMap.delete(oldest);
        }
      }
    }

    if (fileResult.hasFocusVisibleStyle) hasFocusVisibleStyle = true;
    if (fileResult.hasReducedMotionStyle) hasReducedMotionStyle = true;
    if (fileResult.hasAnimationUsage) hasAnimationUsage = true;
    if (!firstCssMotionPath && fileResult.isCssMotionTarget) firstCssMotionPath = filePath;
    if (!firstCodeMotionPath && fileResult.isCodeMotionTarget) firstCodeMotionPath = filePath;
    securityFindings.push(...fileResult.securityFindings);
    craftFindings.push(...fileResult.craftFindings);
  }

  if (activeFiles.length > 0 && hasAnimationUsage && !hasReducedMotionStyle) {
    const motionTargetPath =
      firstCssMotionPath ?? firstCssPath ?? firstCodeMotionPath ?? activeFiles[0].path;
    craftFindings.push(
      finding({
        id: 'CRAFT-REDUCED-MOTION',
        code: 'MISSING_REDUCED_MOTION_SUPPORT',
        severity: 'low',
        category: 'craft',
        path: motionTargetPath,
        line: 1,
        message:
          'Animations or transitions are declared without @media (prefers-reduced-motion: reduce) or Tailwind motion-reduce utilities.',
        action:
          'Wrap non-essential motion in @media (prefers-reduced-motion: reduce) or add motion-reduce:transition-none.',
      }),
    );
  }
  if (
    activeFiles.length > 0 &&
    !hasFocusVisibleStyle &&
    activeFiles.some((f) => f.path.endsWith('.css'))
  ) {
    craftFindings.push(
      finding({
        id: 'CRAFT-FOCUS-VISIBLE',
        code: 'MISSING_FOCUS_VISIBLE_STYLING',
        severity: 'low',
        category: 'accessibility',
        path: activeFiles.find((f) => f.path.endsWith('.css'))?.path ?? null,
        line: 1,
        message:
          'Project styles do not declare an explicit :focus-visible or focus-visible: ring rule.',
        action:
          'Add explicit :focus-visible ring styling so keyboard navigation remains clearly visible across themes.',
      }),
    );
  }

  if (Array.isArray(mustPreserve) && mustPreserve.length && !activeFiles.length) {
    craftFindings.push(
      finding({
        id: 'CRAFT-PRESERVE-EMPTY',
        code: 'NO_SOURCE_FOR_PRESERVATION',
        severity: 'low',
        category: 'preservation',
        path: null,
        line: null,
        message: 'No readable source files were available to verify preservation constraints.',
        action: 'Include project source files when running static preservation checks.',
      }),
    );
  }

  return {
    securityFindings,
    craftFindings,
    cacheStats: { hits: cacheHits, misses: cacheMisses, total: cacheHits + cacheMisses },
  };
}

function appendLayoutFindings(layoutReport, craftFindings) {
  if (!layoutReport || layoutReport.status === 'unavailable') return;
  let emittedContrastFailure = false;
  let emittedOverlap = false;
  const overflowWidthsEmitted = new Set();
  for (const state of layoutReport.states ?? []) {
    if (state.overflow) {
      if (state.width) overflowWidthsEmitted.add(Number(state.width));
      craftFindings.push(
        finding({
          id: 'CRAFT-OVERFLOW',
          code: 'HORIZONTAL_OVERFLOW',
          severity: 'high',
          category: 'layout',
          path: null,
          line: null,
          viewport: state.width ? `${state.width}px` : state.name,
          message: `Horizontal scroll overflow detected in ${state.name} viewport (${state.width}px).`,
          action: `Eliminate fixed-width overflow in the ${state.name} (${state.width}px) layout using responsive flex/grid wrapping or overflow-x clamping.`,
        }),
      );
    }
    const pageErrors = state.scriptErrors ?? state.pageErrors ?? 0;
    if (pageErrors > 0) {
      craftFindings.push(
        finding({
          id: 'CRAFT-PAGE-ERROR',
          code: 'RENDERED_PAGE_ERROR',
          severity: 'high',
          category: 'runtime',
          path: null,
          line: null,
          viewport: state.width ? `${state.width}px` : state.name,
          message: `Runtime browser page error triggered in ${state.name} state (${(state.diagnostics ?? []).join('; ') || 'see diagnostics'}).`,
          action: 'Fix client runtime exceptions or missing null checks before shipping.',
        }),
      );
    }
    const contrastFailureCount = state.contrastFailureCount ?? state.contrast?.failureCount ?? 0;
    if (contrastFailureCount > 0) {
      emittedContrastFailure = true;
      const rawFailures =
        state.contrast?.failures ??
        (state.name === 'desktop-dark'
          ? layoutReport.renderedContrast?.darkFailures
          : layoutReport.renderedContrast?.failures) ??
        [];
      const firstContrastTarget = rawFailures[0]?.tag ? String(rawFailures[0].tag) : null;
      const sample = rawFailures
        .slice(0, 3)
        .map((c) => `${c.tag} "${c.text}" (${c.ratio}:1 < ${c.required}:1)`)
        .join(', ');
      craftFindings.push(
        finding({
          id: 'CRAFT-CONTRAST',
          code: 'WCAG_CONTRAST_FAILURE',
          severity: 'high',
          category: 'accessibility',
          path: null,
          line: null,
          viewport: state.name,
          ...(firstContrastTarget ? { selector: firstContrastTarget } : {}),
          message: `${contrastFailureCount} WCAG contrast failure(s) in ${state.name}${sample ? `: ${sample}` : '.'}`,
          action:
            'Adjust foreground/background tokens (use check_color_contrast to compute AA >= 4.5:1 or large-text >= 3.0:1 hex colors).',
        }),
      );
    }
    const overlapCount = state.overlapCount ?? state.contrast?.overlapCount ?? 0;
    if (overlapCount > 0) {
      emittedOverlap = true;
      craftFindings.push(
        finding({
          id: 'CRAFT-OVERLAP',
          code: 'TEXT_OVERLAP',
          severity: 'high',
          category: 'layout',
          path: null,
          line: null,
          viewport: state.width ? `${state.width}px` : state.name,
          message: `${overlapCount} overlapping text region(s) detected in ${state.name} viewport.`,
          action: 'Adjust z-index, positioning, or container spacing so text nodes do not overlap.',
        }),
      );
    }
  }
  for (const probe of layoutReport.responsiveWidths ?? []) {
    const w = Number(probe?.width);
    if (probe?.overflow && w && !overflowWidthsEmitted.has(w)) {
      overflowWidthsEmitted.add(w);
      craftFindings.push(
        finding({
          id: 'CRAFT-OVERFLOW',
          code: 'HORIZONTAL_OVERFLOW',
          severity: 'high',
          category: 'layout',
          path: null,
          line: null,
          viewport: `${w}px`,
          message: `Horizontal scroll overflow detected at ${w}px responsive width${probe.label ? ` (${probe.label})` : ''}.`,
          action: `Eliminate fixed-width overflow at ${w}px using responsive flex/grid wrapping, min-w-0, or max-w-full.`,
        }),
      );
    }
  }
  const renderedContrast = layoutReport.renderedContrast;
  if (renderedContrast && !emittedContrastFailure) {
    const totalContrastFailures =
      (renderedContrast.failureCount ?? 0) + (renderedContrast.darkFailureCount ?? 0);
    if (totalContrastFailures > 0) {
      const sample = [
        ...(renderedContrast.failures ?? []),
        ...(renderedContrast.darkFailures ?? []),
      ]
        .slice(0, 3)
        .map((c) => `${c.tag} "${c.text}" (${c.ratio}:1 < ${c.required}:1)`)
        .join(', ');
      craftFindings.push(
        finding({
          id: 'CRAFT-CONTRAST',
          code: 'WCAG_CONTRAST_FAILURE',
          severity: 'high',
          category: 'accessibility',
          path: null,
          line: null,
          message: `${totalContrastFailures} WCAG contrast failure(s) in rendered output${sample ? `: ${sample}` : '.'}`,
          action:
            'Adjust foreground/background tokens (use check_color_contrast to compute AA >= 4.5:1 or large-text >= 3.0:1 hex colors).',
        }),
      );
    }
  }
  if (renderedContrast && !emittedOverlap && (renderedContrast.overlapCount ?? 0) > 0) {
    craftFindings.push(
      finding({
        id: 'CRAFT-OVERLAP',
        code: 'TEXT_OVERLAP',
        severity: 'high',
        category: 'layout',
        path: null,
        line: null,
        message: `${renderedContrast.overlapCount} overlapping text region(s) detected in rendered output.`,
        action: 'Adjust z-index, positioning, or container spacing so text nodes do not overlap.',
      }),
    );
  }
  if (layoutReport.accessibility && layoutReport.accessibility.passed === false) {
    for (const issue of layoutReport.accessibility.issues ?? []) {
      craftFindings.push(
        finding({
          id: 'CRAFT-DOM-A11Y',
          code: 'DOM_ACCESSIBILITY_ISSUE',
          severity: 'high',
          category: 'accessibility',
          path: null,
          line: null,
          message: `Rendered accessibility check failed: ${issue}`,
          action:
            'Add missing accessible labels, <title>, landmark regions, <h1> hierarchy, or img alt attributes.',
        }),
      );
    }
  }
  if (layoutReport.axe?.available && Array.isArray(layoutReport.axe.violations)) {
    const mapAxeSeverity = (impact) => {
      if (impact === 'critical') return 'critical';
      if (impact === 'serious') return 'high';
      if (impact === 'moderate') return 'medium';
      return 'low';
    };
    for (const v of layoutReport.axe.violations) {
      if (!v?.id) continue;
      if (v.id === 'color-contrast' && emittedContrastFailure) continue;
      const normalizedId = String(v.id)
        .toUpperCase()
        .replace(/[^A-Z0-9]+/g, '_')
        .replace(/^_|_$/g, '');
      const firstNode = Array.isArray(v.nodes) ? v.nodes[0] : null;
      const firstSelector =
        Array.isArray(firstNode?.target) && firstNode.target[0]
          ? String(firstNode.target[0])
          : null;
      const summary = firstNode?.failureSummary
        ? ` — ${String(firstNode.failureSummary).replace(/\s+/g, ' ').trim().slice(0, 180)}`
        : '';
      craftFindings.push(
        finding({
          id: `AXE-${String(v.id).toUpperCase()}`,
          code: `AXE_${normalizedId}`,
          severity: mapAxeSeverity(v.impact),
          category: 'accessibility',
          path: null,
          line: null,
          ...(firstSelector ? { selector: firstSelector } : {}),
          message: `axe-core (${v.id}): ${v.help || v.description || 'Accessibility violation'} (${(v.nodes ?? []).length || 1} element(s)).`,
          action: `${v.description || 'Resolve this WCAG accessibility violation.'}${summary}`,
        }),
      );
    }
  }
  if (
    layoutReport.interaction &&
    (layoutReport.interaction.focusableCount ?? 0) > 0 &&
    layoutReport.interaction.tabAdvanced === false
  ) {
    craftFindings.push(
      finding({
        id: 'CRAFT-TAB-ORDER',
        code: 'KEYBOARD_TAB_STALLED',
        severity: 'medium',
        category: 'accessibility',
        path: null,
        line: null,
        message:
          'Keyboard Tab navigation did not advance across interactive controls on the rendered page.',
        action:
          'Ensure interactive controls are focusable without focus traps or positive tabindex blockers.',
      }),
    );
  }
  if (layoutReport.preservation && layoutReport.preservation.passed === false) {
    const firstSelector = layoutReport.preservation.failedSelectors?.[0] ?? null;
    craftFindings.push(
      finding({
        id: 'CRAFT-PRESERVATION',
        code: 'MUST_PRESERVE_FAILED',
        severity: 'high',
        category: 'preservation',
        path: null,
        line: null,
        ...(firstSelector ? { selector: firstSelector } : {}),
        message: `Preservation checks failed: ${[
          ...(layoutReport.preservation.failedSelectors ?? []),
          ...(layoutReport.preservation.failedBehaviors ?? []),
        ].join(', ')}.`,
        action: 'Restore the required elements, keyboard focus targets, or link destinations.',
      }),
    );
  }
  const rh = layoutReport.runtimeHealth;
  if (rh && typeof rh === 'object') {
    const alreadyHasPageError = craftFindings.some((f) => f.code === 'RENDERED_PAGE_ERROR');
    if (!alreadyHasPageError && Array.isArray(rh.pageErrors) && rh.pageErrors.length > 0) {
      for (const pe of rh.pageErrors.slice(0, 5)) {
        const routeNote = pe.route ? ` on route ${pe.route}` : '';
        craftFindings.push(
          finding({
            id: 'RUNTIME-PAGE-ERROR',
            code: 'RENDERED_PAGE_ERROR',
            severity: 'high',
            category: 'runtime',
            path: null,
            line: null,
            message: `Uncaught page error${routeNote}: ${pe.message || 'runtime exception'}${pe.location ? ` (${pe.location})` : ''}.`,
            action: 'Fix the uncaught browser exception so the page does not crash at runtime.',
          }),
        );
      }
    }
    for (const req of (Array.isArray(rh.failedRequests) ? rh.failedRequests : []).slice(0, 10)) {
      const routeNote = req.route ? ` on ${req.route}` : '';
      const isCritical = Boolean(req.critical);
      craftFindings.push(
        finding({
          id: isCritical ? 'RUNTIME-MAIN-ASSET' : 'RUNTIME-NETWORK',
          code: isCritical ? 'FAILED_MAIN_ASSET' : 'FAILED_NETWORK_REQUEST',
          severity: isCritical ? 'high' : 'medium',
          category: 'runtime',
          path: null,
          line: null,
          message: isCritical
            ? `Broken main ${req.resourceType || 'asset'} failed to load (HTTP ${req.status}): ${req.url}${routeNote}.`
            : `Failed network request (HTTP ${req.status}): ${req.url}${routeNote}.`,
          action: isCritical
            ? 'Fix the broken script, stylesheet, or page asset path so the app loads cleanly.'
            : 'Check the endpoint or asset URL returning an HTTP error status.',
        }),
      );
    }
    for (const img of (Array.isArray(rh.brokenImages) ? rh.brokenImages : []).slice(0, 8)) {
      const routeNote = img.route ? ` on ${img.route}` : '';
      craftFindings.push(
        finding({
          id: 'RUNTIME-BROKEN-IMG',
          code: 'BROKEN_IMAGE',
          severity: 'medium',
          category: 'runtime',
          path: null,
          line: null,
          ...(img.selector ? { selector: img.selector } : {}),
          message: `Broken image failed to load: ${img.src || '(unknown image)'}${routeNote}.`,
          action:
            'Verify the image file exists at that path, is deployed in public/, and returns HTTP 200.',
        }),
      );
    }
    for (const ce of (Array.isArray(rh.consoleErrors) ? rh.consoleErrors : []).slice(0, 5)) {
      const routeNote = ce.route ? ` on ${ce.route}` : '';
      const locNote = ce.source ? ` (${ce.source})` : '';
      craftFindings.push(
        finding({
          id: 'RUNTIME-CONSOLE-ERROR',
          code: 'CONSOLE_ERROR',
          severity: 'medium',
          category: 'runtime',
          path: null,
          line: null,
          message: `Browser console error${routeNote}: ${ce.message}${locNote}.`,
          action: 'Resolve the logged browser console error before shipping.',
        }),
      );
    }
    const lcpMs = rh.vitals?.lcpMs;
    if (typeof lcpMs === 'number' && Number.isFinite(lcpMs) && lcpMs > 2500) {
      const seconds = (lcpMs / 1000).toFixed(1);
      craftFindings.push(
        finding({
          id: 'RUNTIME-SLOW-MAIN-CONTENT',
          code: 'SLOW_LCP',
          severity: 'medium',
          category: 'runtime',
          path: null,
          line: null,
          message: `Slow main image or hero content (${seconds}s — aim for under 2.5s).`,
          action:
            'Preload or compress the hero image, set explicit width/height, and avoid render-blocking scripts.',
        }),
      );
    }
    const cls = rh.vitals?.cls;
    if (typeof cls === 'number' && Number.isFinite(cls) && cls > 0.1) {
      craftFindings.push(
        finding({
          id: 'RUNTIME-LAYOUT-JUMP',
          code: 'HIGH_CLS',
          severity: 'medium',
          category: 'runtime',
          path: null,
          line: null,
          message: `Page jumps while loading (shift score ${cls} — aim for under 0.1).`,
          action:
            'Reserve explicit width/height or aspect-ratio on images, fonts, and dynamic banners so content stays steady while loading.',
        }),
      );
    }
  }
}

function summarizeBucket(list) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const item of list) {
    if (Object.hasOwn(counts, item.severity)) counts[item.severity]++;
  }
  const status =
    counts.critical > 0 || counts.high > 0
      ? 'failed'
      : counts.medium > 0 || counts.low > 0
        ? 'warning'
        : 'passed';
  return { status, counts, findings: list };
}

/**
 * Audit frontend security/hygiene and visual/craft quality across files, project directories, and optional rendered layout checks.
 */
export async function auditUiQualityAndSecurity({
  projectDir = null,
  files = null,
  stack = null,
  framework = null,
  detectedModules: providedDetectedModules = null,
  layoutReport = null,
  buildFindings = [],
  buildChecks = null,
  mustPreserve = [],
  includeDirs = [],
  ignoreChecks = [],
  ignoreRules = [],
  changedOnly = false,
  baseRef = null,
  changedFiles = null,
  useCache = true,
} = {}) {
  let resolvedRoot = projectDir ?? null;
  let resolvedStack = stack;
  let resolvedFramework = framework;
  let detectedModules = providedDetectedModules ?? null;
  let scoping = null;
  let sourceFiles = Array.isArray(files) ? files : [];
  let secretScanError = null;

  let projectRulesSummary = null;
  let effectiveIncludeDirs = Array.isArray(includeDirs) ? includeDirs : [];
  let effectiveMustPreserve = Array.isArray(mustPreserve) ? [...mustPreserve] : [];
  let effectiveIgnoreChecks = Array.isArray(ignoreChecks) ? [...ignoreChecks] : [];
  let effectiveIgnoreRules = Array.isArray(ignoreRules) ? [...ignoreRules] : [];

  if (!Array.isArray(files) && projectDir) {
    const loadedRules = await readProjectRules(projectDir).catch(() => null);
    if (loadedRules?.exists && loadedRules.rules) {
      if (!effectiveIncludeDirs.length && loadedRules.rules.includeDirs?.length) {
        effectiveIncludeDirs = loadedRules.rules.includeDirs;
      }
      if (loadedRules.rules.mustPreserve?.length) {
        effectiveMustPreserve = Array.from(
          new Set([...effectiveMustPreserve, ...loadedRules.rules.mustPreserve]),
        );
      }
      if (loadedRules.rules.ignoreChecks?.length) {
        effectiveIgnoreChecks = Array.from(
          new Set([...effectiveIgnoreChecks, ...loadedRules.rules.ignoreChecks]),
        );
      }
      if (loadedRules.rules.ignoreRules?.length) {
        effectiveIgnoreRules = [...effectiveIgnoreRules, ...loadedRules.rules.ignoreRules];
      }
      if (
        !resolvedFramework &&
        loadedRules.rules.framework &&
        loadedRules.rules.framework !== 'auto'
      ) {
        resolvedFramework = loadedRules.rules.framework;
      }
      projectRulesSummary = {
        path: '.ui-workflow.json',
        designGuide: loadedRules.rules.designGuide,
        pinnedSkills: loadedRules.rules.pinnedSkills,
        mustPreserveCount: loadedRules.rules.mustPreserve.length,
        includeDirs: loadedRules.rules.includeDirs,
        ...(loadedRules.rules.routes?.length ? { routes: loadedRules.rules.routes } : {}),
        ...(loadedRules.rules.framework ? { framework: loadedRules.rules.framework } : {}),
        ...(loadedRules.rules.previewCommand
          ? { previewCommand: loadedRules.rules.previewCommand }
          : {}),
        ...(loadedRules.rules.ignoreChecks?.length
          ? { ignoreChecks: loadedRules.rules.ignoreChecks }
          : {}),
        ...(loadedRules.rules.ignoreRules?.length
          ? { ignoreRules: loadedRules.rules.ignoreRules }
          : {}),
      };
    }
    const resolved = await resolveProjectSource(projectDir, effectiveIncludeDirs);
    resolvedRoot = resolved.root;
    resolvedStack = resolvedStack ?? resolved.stack;
    resolvedFramework = resolvedFramework ?? resolved.framework;
    detectedModules = resolved.detectedModules;
    scoping = resolved.scoping;
    sourceFiles = resolved.files;
    secretScanError = resolved.secretScanError;
  }

  const useDiskCache = Boolean(useCache && !Array.isArray(files) && resolvedRoot);
  const cacheMap = useDiskCache ? await readStaticAuditCache(resolvedRoot) : null;
  const { securityFindings, craftFindings, cacheStats } = scanSecurityAndStaticCraft(sourceFiles, {
    framework: resolvedFramework,
    detectedModules,
    mustPreserve: effectiveMustPreserve,
    cacheMap,
  });
  if (useDiskCache && cacheMap && cacheStats.misses > 0) {
    await writeStaticAuditCache(resolvedRoot, cacheMap);
  }

  if (secretScanError && !securityFindings.some((f) => f.code === 'POSSIBLE_SECRET_EXPOSURE')) {
    const flaggedRel = /in\s+([^\s]+)$/.exec(String(secretScanError))?.[1] ?? '';
    const alreadyAuditedClean =
      flaggedRel &&
      sourceFiles.some(
        (f) =>
          f.path === flaggedRel && typeof f.content === 'string' && !f.content.includes('\u0000'),
      );
    if (!alreadyAuditedClean) {
      securityFindings.push(
        finding({
          id: 'SEC-SECRET',
          code: 'POSSIBLE_SECRET_EXPOSURE',
          severity: 'critical',
          category: 'security',
          path: null,
          line: null,
          message: safeSecretFreeErrorMessage(secretScanError),
          action: 'Remove detected credentials or binary null bytes from project source files.',
        }),
      );
    }
  }

  appendLayoutFindings(layoutReport, craftFindings);

  if (Array.isArray(buildFindings) && buildFindings.length > 0) {
    for (const item of buildFindings.slice(0, 20)) {
      if (!item || typeof item !== 'object') continue;
      craftFindings.push(
        finding({
          id: item.id ?? 'BUILD-CHECK',
          code: item.code ?? 'BUILD_CHECK_FAILED',
          severity: item.severity ?? 'high',
          category: item.category ?? 'build',
          path: item.path ?? null,
          line: item.line ?? null,
          message: String(item.message ?? 'Typecheck or build failed.').slice(0, 300),
          action: String(
            item.action ?? 'Fix the reported compiler/bundler error and re-run verification.',
          ).slice(0, 300),
        }),
      );
    }
  }

  const ignoreSet = new Set(
    effectiveIgnoreChecks
      .map((c) =>
        String(c ?? '')
          .trim()
          .toUpperCase(),
      )
      .filter((c) => c && !NON_IGNORABLE_SECURITY_CHECKS.has(c)),
  );
  const normalizedIgnoreRules = effectiveIgnoreRules
    .filter((r) => r && typeof r === 'object')
    .map((r) => ({
      code: r.code ? String(r.code).trim().toUpperCase() : null,
      file: r.file ? String(r.file).trim().replace(/\\/g, '/').replace(/^\/+/, '') : null,
      selector: r.selector ? String(r.selector).trim() : null,
    }))
    .filter(
      (r) => (r.code || r.selector) && (!r.code || !NON_IGNORABLE_SECURITY_CHECKS.has(r.code)),
    );

  let ignoredFindingsCount = 0;
  const matchesIgnoreRule = (item) => {
    if (NON_IGNORABLE_SECURITY_CHECKS.has(item.code)) return false;
    if (ignoreSet.has(item.code)) return true;
    const itemPath = item.path ? String(item.path).replace(/\\/g, '/').replace(/^\/+/, '') : null;
    for (const rule of normalizedIgnoreRules) {
      if (rule.code && rule.code !== item.code) continue;
      if (rule.file && (!itemPath || itemPath !== rule.file)) continue;
      if (rule.selector && (!item.selector || item.selector !== rule.selector)) continue;
      return true;
    }
    return false;
  };
  const filterIgnored = (list) => {
    if (!ignoreSet.size && !normalizedIgnoreRules.length) return list;
    const kept = [];
    for (const item of list) {
      if (matchesIgnoreRule(item)) {
        ignoredFindingsCount++;
      } else {
        kept.push(item);
      }
    }
    return kept;
  };
  let filteredSecurity = filterIgnored(securityFindings);
  let filteredCraft = filterIgnored(craftFindings);

  let diffScope = null;
  if (changedOnly) {
    let changedList = Array.isArray(changedFiles)
      ? changedFiles.map((f) => String(f).replace(/\\/g, '/').replace(/^\.\//, '')).filter(Boolean)
      : null;
    let baseRefUsed = baseRef || 'HEAD';
    let isGitRepo = Boolean(changedList);
    if (!changedList && resolvedRoot) {
      const gitDetected = await detectChangedGitFiles(resolvedRoot, { baseRef });
      changedList = gitDetected.changedFiles;
      baseRefUsed = gitDetected.baseRefUsed ?? baseRef ?? 'HEAD';
      isGitRepo = gitDetected.isGitRepo;
    }
    if (isGitRepo && Array.isArray(changedList)) {
      const changedSet = new Set(changedList);
      const totalBeforeDiff = filteredSecurity.length + filteredCraft.length;
      const keepInDiff = (item) => {
        if (!item.path) {
          // Keep live browser/runtime findings when rendered checks ran; filter project-wide static nits
          return Boolean(
            layoutReport &&
            layoutReport.status !== 'unavailable' &&
            (item.category === 'runtime' || item.viewport),
          );
        }
        const norm = String(item.path).replace(/\\/g, '/').replace(/^\.\//, '');
        return changedSet.has(norm);
      };
      filteredSecurity = filteredSecurity.filter(keepInDiff);
      filteredCraft = filteredCraft.filter(keepInDiff);
      const totalAfterDiff = filteredSecurity.length + filteredCraft.length;
      diffScope = {
        changedOnly: true,
        isGitRepo: true,
        baseRef: baseRefUsed,
        changedFilesCount: changedSet.size,
        changedFiles: changedList.slice(0, 50),
        totalBaselineFindings: totalBeforeDiff,
        baselineFilteredCount: Math.max(0, totalBeforeDiff - totalAfterDiff),
      };
    } else {
      diffScope = {
        changedOnly: true,
        isGitRepo: false,
        baseRef: baseRef || null,
        changedFilesCount: 0,
        changedFiles: [],
        totalBaselineFindings: filteredSecurity.length + filteredCraft.length,
        baselineFilteredCount: 0,
        note: 'Not a Git repository; scanned all project files.',
      };
    }
  }

  const sortFindings = (a, b) =>
    (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
    (CATEGORY_RANK[a.category] ?? 9) - (CATEGORY_RANK[b.category] ?? 9) ||
    String(a.path ?? '').localeCompare(String(b.path ?? '')) ||
    (a.line ?? 0) - (b.line ?? 0);

  filteredSecurity.sort(sortFindings);
  filteredCraft.sort(sortFindings);

  const allFindings = [...filteredSecurity, ...filteredCraft].sort(sortFindings);

  // Category-weighted smooth diminishing-penalty scoring capped per rule code
  // (clean audited UI = 100/100; repeated copies of one minor/medium suggestion
  // cannot drag an otherwise safe app down to a bogus failing score).
  const SCORE_WEIGHTS = { security: 35, accessibility: 25, layout: 25, craft: 15 };
  const SEVERITY_LOAD = { critical: 14, high: 8, medium: 3.5, low: 1.5, info: 0 };
  const bucketFindings = { security: [], accessibility: [], layout: [], craft: [] };
  for (const item of allFindings) {
    const bucket =
      item.category === 'security'
        ? 'security'
        : item.category === 'accessibility'
          ? 'accessibility'
          : item.category === 'layout' || item.category === 'runtime' || item.category === 'build'
            ? 'layout'
            : 'craft';
    bucketFindings[bucket].push(item);
  }
  const bucketLoads = {
    security: computeCappedSeverityLoad(bucketFindings.security, SEVERITY_LOAD),
    accessibility: computeCappedSeverityLoad(bucketFindings.accessibility, SEVERITY_LOAD),
    layout: computeCappedSeverityLoad(bucketFindings.layout, SEVERITY_LOAD),
    craft: computeCappedSeverityLoad(bucketFindings.craft, SEVERITY_LOAD),
  };
  const bucketCounts = {
    security: bucketFindings.security.filter((f) => (SEVERITY_LOAD[f.severity] ?? 0) > 0).length,
    accessibility: bucketFindings.accessibility.filter((f) => (SEVERITY_LOAD[f.severity] ?? 0) > 0)
      .length,
    layout: bucketFindings.layout.filter((f) => (SEVERITY_LOAD[f.severity] ?? 0) > 0).length,
    craft: bucketFindings.craft.filter((f) => (SEVERITY_LOAD[f.severity] ?? 0) > 0).length,
  };
  const scoreCategory = (max, load, count) => {
    if (count === 0 || load <= 0) return max;
    const raw = Math.round(max * Math.exp(-load / (max * 0.72)));
    return Math.max(0, Math.min(max - 1, raw));
  };
  const scoreBreakdown = {
    security: { score: scoreCategory(35, bucketLoads.security, bucketCounts.security), max: 35 },
    accessibility: {
      score: scoreCategory(25, bucketLoads.accessibility, bucketCounts.accessibility),
      max: 25,
    },
    layout: { score: scoreCategory(25, bucketLoads.layout, bucketCounts.layout), max: 25 },
    craft: { score: scoreCategory(15, bucketLoads.craft, bucketCounts.craft), max: 15 },
  };
  const score =
    scoreBreakdown.security.score +
    scoreBreakdown.accessibility.score +
    scoreBreakdown.layout.score +
    scoreBreakdown.craft.score;
  const prioritySummary = groupFindingsByPriority(allFindings);

  const security = summarizeBucket(filteredSecurity);
  const craft = summarizeBucket(filteredCraft);
  const status =
    security.status === 'failed' || craft.status === 'failed'
      ? 'failed'
      : security.status === 'warning' || craft.status === 'warning'
        ? 'warning'
        : 'passed';

  // Deduplicate repairHints by (code, path, line, selector, viewport) to keep agent guidance crisp.
  const seenHints = new Set();
  const repairHints = [];
  for (const item of allFindings) {
    const key = [
      item.code,
      item.path ?? '',
      item.line ?? '',
      item.selector ?? '',
      item.viewport ?? '',
    ].join('|');
    if (seenHints.has(key)) continue;
    seenHints.add(key);
    repairHints.push({
      code: item.code,
      severity: item.severity,
      category: item.category,
      location: item.path
        ? `${item.path}${item.line ? `:${item.line}` : ''}`
        : item.selector
          ? item.viewport
            ? `${item.selector} (${item.viewport})`
            : item.selector
          : item.viewport || 'project',
      ...(item.path ? { path: item.path } : {}),
      ...(item.line ? { line: item.line } : {}),
      ...(item.selector ? { selector: item.selector } : {}),
      ...(item.viewport ? { viewport: item.viewport } : {}),
      hint: item.action,
    });
    if (repairHints.length >= 20) break;
  }

  const renderChecked = Boolean(layoutReport && layoutReport.status !== 'unavailable');
  const buildFindingCount = filteredCraft.filter((f) => f.category === 'build').length;
  const buildStatus =
    buildFindingCount > 0
      ? 'failed'
      : Array.isArray(buildChecks) && buildChecks.length > 0
        ? buildChecks.every((c) => c.status === 'passed')
          ? 'passed'
          : 'failed'
        : 'not-run';
  const viewportsChecked = renderChecked
    ? Array.from(
        new Set([
          ...(layoutReport.responsiveWidths ?? []).map((w) => Number(w.width)).filter(Boolean),
          ...(layoutReport.states ?? []).map((s) => Number(s.width)).filter(Boolean),
        ]),
      ).sort((a, b) => a - b)
    : [];
  const overflowWidths = renderChecked
    ? Array.from(
        new Set([
          ...(layoutReport.states ?? []).filter((s) => s.overflow).map((s) => Number(s.width)),
          ...(layoutReport.responsiveWidths ?? [])
            .filter((w) => w.overflow)
            .map((w) => Number(w.width)),
        ]),
      )
        .filter(Boolean)
        .sort((a, b) => a - b)
    : [];
  const overlapCount = renderChecked
    ? Math.max(
        layoutReport.renderedContrast?.overlapCount ?? 0,
        ...(layoutReport.states ?? []).map((s) => s.overlapCount ?? s.contrast?.overlapCount ?? 0),
        0,
      )
    : 0;
  const lightContrastFailures = renderChecked
    ? Math.max(
        layoutReport.renderedContrast?.failureCount ?? 0,
        ...(layoutReport.states ?? [])
          .filter((s) => s.name !== 'desktop-dark')
          .map((s) => s.contrastFailureCount ?? s.contrast?.failureCount ?? 0),
        0,
      )
    : 0;
  const darkContrastFailures = renderChecked
    ? Math.max(
        layoutReport.renderedContrast?.darkFailureCount ?? 0,
        ...(layoutReport.states ?? [])
          .filter((s) => s.name === 'desktop-dark')
          .map((s) => s.contrastFailureCount ?? s.contrast?.failureCount ?? 0),
        0,
      )
    : 0;
  const runtimeErrors = renderChecked
    ? Math.max(
        (layoutReport.states ?? []).reduce(
          (sum, s) => sum + Number(s.scriptErrors ?? s.pageErrors ?? 0),
          0,
        ),
        Number(layoutReport.runtimeHealth?.counts?.pageErrors ?? 0),
      )
    : 0;
  const rh = renderChecked ? (layoutReport.runtimeHealth ?? null) : null;
  const criticalFailedRequests = Number(rh?.counts?.criticalFailedRequests ?? 0);
  const failedRequestsCount = Number(rh?.counts?.failedRequests ?? 0);
  const brokenImagesCount = Number(rh?.counts?.brokenImages ?? 0);
  const consoleErrorsCount = Number(rh?.counts?.consoleErrors ?? 0);
  const lcpMs = typeof rh?.vitals?.lcpMs === 'number' ? rh.vitals.lcpMs : null;
  const cls = typeof rh?.vitals?.cls === 'number' ? rh.vitals.cls : null;
  const runtimeHasBlocker = runtimeErrors > 0 || criticalFailedRequests > 0;
  const runtimeHasWarning =
    brokenImagesCount > 0 ||
    failedRequestsCount > 0 ||
    consoleErrorsCount > 0 ||
    (lcpMs !== null && lcpMs > 2500) ||
    (cls !== null && cls > 0.1);
  const a11yStaticCount = filteredCraft.filter(
    (f) =>
      f.category === 'accessibility' &&
      f.code !== 'DOM_ACCESSIBILITY_ISSUE' &&
      f.code !== 'WCAG_CONTRAST_FAILURE',
  ).length;
  const layoutStaticCount = filteredCraft.filter(
    (f) => f.category === 'layout' && f.code !== 'HORIZONTAL_OVERFLOW' && f.code !== 'TEXT_OVERLAP',
  ).length;
  const signals = {
    build: { status: buildStatus, findingCount: buildFindingCount },
    security: {
      status: security.status,
      findingCount: filteredSecurity.length,
      counts: security.counts,
    },
    layout: {
      status:
        overflowWidths.length > 0 || overlapCount > 0
          ? 'failed'
          : layoutStaticCount > 0
            ? 'warning'
            : renderChecked
              ? 'passed'
              : 'static-only',
      viewportsChecked,
      overflowWidths,
      overlapCount,
      staticIssues: layoutStaticCount,
    },
    contrast: {
      status: !renderChecked
        ? 'not-run'
        : lightContrastFailures > 0 || darkContrastFailures > 0
          ? 'failed'
          : 'passed',
      lightFailures: lightContrastFailures,
      darkFailures: darkContrastFailures,
      textOverImageCount: layoutReport?.renderedContrast?.textOverImageCount ?? 0,
    },
    accessibility: {
      status:
        layoutReport?.accessibility?.passed === false
          ? 'failed'
          : a11yStaticCount > 0 ||
              (layoutReport?.interaction?.focusableCount > 0 &&
                layoutReport?.interaction?.tabAdvanced === false)
            ? 'warning'
            : 'passed',
      domIssues: layoutReport?.accessibility?.issueCount ?? 0,
      staticIssues: a11yStaticCount,
      tabAdvanced: layoutReport?.interaction?.tabAdvanced ?? null,
      focusRingVisible: layoutReport?.interaction?.focusRingVisible ?? null,
    },
    runtime: {
      status: !renderChecked
        ? 'not-run'
        : runtimeHasBlocker
          ? 'failed'
          : runtimeHasWarning
            ? 'warning'
            : 'passed',
      scriptErrors: runtimeErrors,
      consoleErrors: consoleErrorsCount,
      failedRequests: failedRequestsCount,
      criticalFailedRequests,
      brokenImages: brokenImagesCount,
      ...(lcpMs !== null ? { lcpMs } : {}),
      ...(cls !== null ? { cls } : {}),
    },
  };

  const workflowModules = discoverWorkflowModules({
    detectedModules:
      detectedModules ?? (resolvedFramework ? { framework: resolvedFramework } : null),
    stack: resolvedStack ?? 'static-public-v1',
    hasRun: false,
  });

  const verificationTier =
    renderChecked && buildStatus === 'passed'
      ? 'rendered-and-built'
      : renderChecked
        ? 'rendered'
        : buildStatus === 'passed'
          ? 'built'
          : 'static-only';
  const depthPoints =
    56 +
    (renderChecked ? 20 : 0) +
    (buildStatus === 'passed' ? 10 : 0) +
    (sourceFiles.length >= 2 ? 6 : sourceFiles.length === 1 ? 3 : 0) +
    (viewportsChecked.length >= 2 ? 4 : viewportsChecked.length === 1 ? 2 : 0) +
    (layoutReport?.renderedContrast &&
    typeof layoutReport.renderedContrast.darkFailureCount === 'number'
      ? 4
      : 0);
  const calibratedScore = Math.max(0, Math.min(100, Math.round((score / 100) * depthPoints)));

  return {
    version: '1.0',
    status,
    score,
    calibratedScore,
    verificationTier,
    scoreBreakdown,
    scoreBasis:
      'Weighted 4-bucket security/a11y/layout/craft score (calibratedScore weights verification depth)',
    designReview: 'manual-required',
    summary: {
      filesAudited: sourceFiles.length,
      stack: resolvedStack ?? 'unknown',
      framework: resolvedFramework ?? 'unknown',
      renderChecked,
      securityFindings: filteredSecurity.length,
      craftFindings: filteredCraft.length,
      ...(useDiskCache ? { auditCache: cacheStats } : {}),
      ...(ignoredFindingsCount ? { ignoredFindingsCount } : {}),
      ...(diffScope ? { baselineFilteredCount: diffScope.baselineFilteredCount } : {}),
    },
    signals,
    ...(diffScope ? { diffScope } : {}),
    ...(resolvedRoot ? { project: resolvedRoot } : {}),
    ...(detectedModules ? { detectedModules } : {}),
    ...(scoping ? { scoping } : {}),
    ...(projectRulesSummary ? { projectRules: projectRulesSummary } : {}),
    ...(layoutReport?.runtimeHealth ? { runtimeHealth: layoutReport.runtimeHealth } : {}),
    ...(Array.isArray(layoutReport?.issuePins) && layoutReport.issuePins.length
      ? { issuePins: layoutReport.issuePins }
      : {}),
    ...(workflowModules.libraryRecipes?.length
      ? { libraryRecipes: workflowModules.libraryRecipes }
      : {}),
    security,
    craft,
    priorityBuckets: prioritySummary.buckets,
    priorityCounts: prioritySummary.counts,
    repairHints,
  };
}

function sarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function formatAuditSarif(report, { toolVersion = '0.1.0' } = {}) {
  const allFindings = [...(report?.security?.findings ?? []), ...(report?.craft?.findings ?? [])];
  const ruleMap = new Map();
  for (const item of allFindings) {
    const ruleId = String(item.code || item.id || 'UI_WORKFLOW_FINDING');
    if (!ruleMap.has(ruleId)) {
      ruleMap.set(ruleId, {
        id: ruleId,
        name: ruleId,
        shortDescription: { text: item.action || item.message },
        fullDescription: { text: item.message },
        defaultConfiguration: { level: sarifLevel(item.severity) },
        properties: {
          category: item.category,
          severity: item.severity,
          findingId: item.id,
        },
      });
    }
  }
  const results = allFindings.map((item) => {
    const ruleId = String(item.code || item.id || 'UI_WORKFLOW_FINDING');
    const relUri = item.path ? String(item.path).replace(/\\/g, '/') : '.';
    return {
      ruleId,
      level: sarifLevel(item.severity),
      message: { text: `${item.message} Repair: ${item.action}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: relUri },
            ...(item.line ? { region: { startLine: item.line } } : {}),
          },
        },
      ],
      properties: {
        category: item.category,
        severity: item.severity,
        findingId: item.id,
      },
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ui-design-workflow',
            semanticVersion: toolVersion,
            informationUri: 'https://github.com/ui-design-tools/ui-workflow',
            rules: Array.from(ruleMap.values()),
          },
        },
        results,
        properties: {
          status: report?.status ?? 'passed',
          score: report?.score ?? 100,
          filesAudited: report?.summary?.filesAudited ?? 0,
          framework: report?.summary?.framework ?? 'unknown',
        },
      },
    ],
  };
}

export function formatAuditPrMarkdown(report) {
  const statusUpper = String(report?.status ?? 'unknown').toUpperCase();
  const score = report?.score ?? 0;
  const summary = report?.summary ?? {};
  const sec = report?.security?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const craft = report?.craft?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const lines = [
    `### UI Workflow Audit — **${statusUpper}** (${score}/100${typeof report?.calibratedScore === 'number' ? ` · Depth-calibrated ${report.calibratedScore}/100` : ''})`,
    '',
    `- **Stack**: \`${summary.framework ?? 'unknown'}\` (\`${summary.stack ?? 'unknown'}\`)`,
    `- **Files audited**: ${summary.filesAudited ?? 0} | **Rendered check**: ${summary.renderChecked ? 'yes' : 'static-only'}${report?.verificationTier ? ` (\`${report.verificationTier}\`)` : ''}${report?.timingMs?.totalMs !== undefined ? ` | **Duration**: ${report.timingMs.totalMs}ms` : ''}`,
    ...(report?.renderSkippedReason ? [`- **Render note**: ${report.renderSkippedReason}`] : []),
    ...(report?.projectRules
      ? [
          `- **Project rules**: \`.ui-workflow.json\`${report.projectRules.designGuide ? ` (guide: \`${report.projectRules.designGuide}\`)` : ''}`,
        ]
      : []),
    '',
    '| Bucket | Critical | High | Medium | Low | Total |',
    '| --- | ---: | ---: | ---: | ---: | ---: |',
    `| Security | ${sec.critical} | ${sec.high} | ${sec.medium} | ${sec.low} | ${summary.securityFindings ?? 0} |`,
    `| Craft & A11y | ${craft.critical} | ${craft.high} | ${craft.medium} | ${craft.low} | ${summary.craftFindings ?? 0} |`,
  ];
  const hints = Array.isArray(report?.repairHints) ? report.repairHints.slice(0, 10) : [];
  if (hints.length > 0) {
    lines.push('', '#### Top Findings', '');
    for (const hint of hints) {
      const loc = hint.path ? `\`${hint.path}${hint.line ? `:${hint.line}` : ''}\`` : '`project`';
      lines.push(`- **[${hint.severity}] \`${hint.code}\`** at ${loc}: ${hint.hint}`);
    }
  } else {
    lines.push('', 'No security or static craft findings reported.');
  }
  return `${lines.join('\n')}\n`;
}

/**
 * Build a deduplicated, ready-to-paste AI fix prompt for Cursor, Claude Code, Codex, or Antigravity
 * from an audit report.
 */
export function buildAuditFixPrompt(report, { projectLabel = 'this project' } = {}) {
  const hints = Array.isArray(report?.repairHints) ? report.repairHints : [];
  const findings = [
    ...(Array.isArray(report?.security?.findings) ? report.security.findings : []),
    ...(Array.isArray(report?.craft?.findings) ? report.craft.findings : []),
  ];
  const findingByKey = new Map();
  for (const f of findings) {
    const loc = f.path ? `${f.path}${f.line ? `:${f.line}` : ''}` : (f.viewport ?? 'project');
    const key = `${f.code}::${loc}`;
    if (!findingByKey.has(key)) findingByKey.set(key, f);
  }

  const deduped = [];
  const seen = new Set();
  for (const h of hints) {
    const loc = h.path ? `${h.path}${h.line ? `:${h.line}` : ''}` : (h.viewport ?? 'project');
    const key = `${h.code}::${loc}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const matched = findingByKey.get(key);
    deduped.push({
      severity: String(h.severity ?? matched?.severity ?? 'medium').toLowerCase(),
      code: h.code,
      location: loc,
      message: matched?.message || '',
      hint: h.hint || matched?.action || '',
    });
  }
  deduped.sort(
    (a, b) =>
      (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
      a.location.localeCompare(b.location),
  );

  const label = String(projectLabel || 'this project').trim();
  const framework = report?.summary?.framework ?? 'web';
  const score = report?.score ?? 0;

  if (deduped.length === 0) {
    return [
      `No UI quality, accessibility, or frontend security issues found in ${label} (${framework}, score ${score}/100).`,
      'No edits needed.',
    ].join('\n');
  }

  const lines = [
    `Fix the UI quality, accessibility, and frontend security issues found in ${label} (${framework}, score ${score}/100):`,
    '',
  ];
  deduped.slice(0, 20).forEach((item, idx) => {
    const badge = item.severity.toUpperCase();
    const detail =
      item.message && item.message !== item.hint ? `${item.message} -> ${item.hint}` : item.hint;
    lines.push(`${idx + 1}. [${badge}] ${item.code} (${item.location})`);
    if (detail) lines.push(`   Fix: ${detail}`);
  });
  if (deduped.length > 20) {
    lines.push(
      '',
      `(${deduped.length - 20} lower-priority item(s) omitted; re-run audit after fixing the list above.)`,
    );
  }
  lines.push(
    '',
    'Keep existing behavior working, maintain WCAG AA text contrast (>= 4.5:1) and visible keyboard focus, and re-run `ui-workflow audit` after editing.',
  );
  return lines.join('\n').trim();
}

export function formatCompactAuditReport(
  report,
  { timingMs = null, renderSkippedReason = null } = {},
) {
  const hints = Array.isArray(report?.repairHints) ? report.repairHints.slice(0, 15) : [];
  const nextActions = [];
  const codes = new Set(hints.map((h) => h.code));
  if (codes.has('TYPECHECK_FAILED') || codes.has('BUILD_CHECK_FAILED')) {
    nextActions.push(
      'Fix reported file:line compiler/build errors first before running browser capture.',
    );
  }
  if (codes.has('WCAG_CONTRAST_FAILURE')) {
    nextActions.push(
      'Use check_color_contrast to compute AA-compliant (>= 4.5:1) replacement hex colors.',
    );
  }
  if (codes.has('NEXTJS_CLIENT_BOUNDARY')) {
    nextActions.push(
      "Add `'use client';` at line 1 of interactive App Router components or extract a client child.",
    );
  }
  if (codes.has('CLIENT_ENV_SECRET_EXPOSURE') || codes.has('POSSIBLE_SECRET_EXPOSURE')) {
    nextActions.push(
      'Move secret values to server-only env vars without NEXT_PUBLIC_ or VITE_ prefixes.',
    );
  }
  if (renderSkippedReason) {
    nextActions.push(renderSkippedReason);
  }
  return {
    version: report?.version ?? '1.0',
    mode: 'compact',
    status: report?.status ?? 'unknown',
    score: report?.score ?? 0,
    ...(typeof report?.calibratedScore === 'number'
      ? { calibratedScore: report.calibratedScore }
      : {}),
    ...(report?.verificationTier ? { verificationTier: report.verificationTier } : {}),
    ...(report?.scoreBreakdown ? { scoreBreakdown: report.scoreBreakdown } : {}),
    framework: report?.summary?.framework ?? 'unknown',
    stack: report?.summary?.stack ?? 'unknown',
    filesAudited: report?.summary?.filesAudited ?? 0,
    renderChecked: Boolean(report?.summary?.renderChecked),
    ...(report?.detectedModules?.nextjs?.outputMode
      ? { nextOutputMode: report.detectedModules.nextjs.outputMode }
      : {}),
    counts: {
      security: report?.security?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 },
      craft: report?.craft?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 },
    },
    ...(report?.signals
      ? {
          signals: Object.fromEntries(
            Object.entries(report.signals).map(([k, v]) => [k, v?.status ?? 'not-run']),
          ),
        }
      : {}),
    ...(report?.diffScope ? { diffScope: report.diffScope } : {}),
    ...(timingMs ? { timingMs } : {}),
    ...(renderSkippedReason ? { renderSkippedReason } : {}),
    repairHints: hints,
    ...(nextActions.length ? { nextActions } : {}),
  };
}

/** Export a clean, path-redacted and secret-screened audit artifact suitable for public showcases or marketing pages. */
export function exportRedactedAuditSample(
  report,
  { projectLabel = 'sample-web-app', timingMs = null, capturedAt = new Date().toISOString() } = {},
) {
  const cleanLabel =
    String(projectLabel || 'sample-web-app')
      .replace(/[^a-zA-Z0-9._ -]/g, '')
      .trim()
      .slice(0, 60) || 'sample-web-app';
  const sanitizeRelPath = (raw) => {
    if (!raw || typeof raw !== 'string') return null;
    const normalized = raw
      .replace(/\\/g, '/')
      .replace(/^[a-zA-Z]:\//, '')
      .replace(/^\/+/, '');
    if (normalized.includes('..') || hasPossibleSecret(normalized)) return '<redacted-path>';
    return normalized.slice(0, 160);
  };
  const sanitizeText = (raw) => {
    const str = String(raw ?? '')
      .replace(/[A-Za-z]:\\[^\s"'`,;)]+/g, '<path>')
      .replace(/\/(?:Users|home|var|tmp|private)\/[^\s"'`,;)]+/g, '<path>');
    return hasPossibleSecret(str) ? 'Message redacted for sensitive content.' : str.slice(0, 240);
  };
  const redactFindings = (list = []) =>
    list.slice(0, 20).map((item) => ({
      code: item.code,
      severity: item.severity,
      category: item.category,
      ...(item.path ? { path: sanitizeRelPath(item.path) } : {}),
      ...(item.line ? { line: item.line } : {}),
      message: sanitizeText(item.message),
      action: sanitizeText(item.action),
    }));
  return {
    schema: 'ui-workflow-redacted-audit-v1',
    redacted: true,
    projectLabel: cleanLabel,
    capturedAt,
    status: report?.status ?? 'unknown',
    score: report?.score ?? 0,
    scoreBasis: report?.scoreBasis ?? 'Automated security and UI lint findings',
    designReview: report?.designReview ?? 'manual-required',
    summary: {
      framework: report?.summary?.framework ?? 'unknown',
      stack: report?.summary?.stack ?? 'unknown',
      filesAudited: report?.summary?.filesAudited ?? 0,
      renderChecked: Boolean(report?.summary?.renderChecked),
      securityFindings: report?.summary?.securityFindings ?? 0,
      craftFindings: report?.summary?.craftFindings ?? 0,
    },
    ...(report?.diffScope ? { diffScope: report.diffScope } : {}),
    ...(timingMs ? { timingMs } : {}),
    ...(report?.signals ? { signals: report.signals } : {}),
    security: {
      status: report?.security?.status ?? 'passed',
      counts: report?.security?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 },
      findings: redactFindings(report?.security?.findings),
    },
    craft: {
      status: report?.craft?.status ?? 'passed',
      counts: report?.craft?.counts ?? { critical: 0, high: 0, medium: 0, low: 0 },
      findings: redactFindings(report?.craft?.findings),
    },
    repairHints: (report?.repairHints ?? []).slice(0, 15).map((hint) => ({
      code: hint.code,
      severity: hint.severity,
      category: hint.category,
      ...(hint.path ? { path: sanitizeRelPath(hint.path) } : {}),
      ...(hint.line ? { line: hint.line } : {}),
      hint: sanitizeText(hint.hint),
    })),
  };
}

function safeSecretFreeErrorMessage(message) {
  return String(message ?? '')
    .slice(0, 220)
    .replace(/\s+/g, ' ');
}

const PLAIN_REASON_BY_CODE = Object.freeze({
  POSSIBLE_SECRET_EXPOSURE: 'Possible secret key or token found in code',
  UNSAFE_DOM_HTML_OR_EVAL: 'Unsafe HTML or script injection pattern',
  UNSAFE_SVG_SCRIPT: 'SVG image contains runnable script',
  UNSAFE_URL_SCHEME: 'Unsafe link URL scheme',
  CLIENT_ENV_SECRET_EXPOSURE: 'Secret env variable exposed to the browser',
  UNSAFE_TARGET_BLANK: 'External link opens in a new tab without noopener protection',
  INSECURE_HTTP_ASSET: 'Insecure http:// asset URL',
  CSP_INLINE_EVENT_HANDLER: 'Inline HTML event handler',
  UNESCAPED_JSON_LD_SCRIPT: 'Unescaped script data block',
  NEXTJS_CLIENT_BOUNDARY: 'Interactive React hook missing "use client" at top of file',
  HORIZONTAL_OVERFLOW: 'Content overflows past screen edge',
  FIXED_WIDTH_OVERFLOW_RISK: 'Fixed width may overflow small mobile screens',
  TEXT_OVERLAP: 'Text elements overlap each other',
  OVERLAY_Z_INDEX_CLIPPING: 'Popup or dialog may clip behind other layers',
  TAILWIND_V4_UNLAYERED_RESET: 'Base CSS reset overrides utility spacing classes',
  WCAG_CONTRAST_FAILURE: 'Text is hard to read against its background',
  DOM_ACCESSIBILITY_ISSUE: 'Missing accessible label, title, or heading structure',
  IMG_MISSING_ALT: 'Image is missing alt text',
  NON_SEMANTIC_CLICKABLE: 'Clickable div/span is not a real button or keyboard-focusable',
  FOCUS_OUTLINE_SUPPRESSED: 'Keyboard focus outline removed without replacement',
  RADIX_UNSTYLED_FOCUS_RING: 'Interactive control hides keyboard focus ring',
  KEYBOARD_TAB_STALLED: 'Keyboard Tab navigation got stuck',
  MISSING_FOCUS_VISIBLE_STYLING: 'No visible keyboard focus style defined',
  MISSING_REDUCED_MOTION_SUPPORT: 'Animations do not respect reduced-motion preference',
  MISSING_HTML_LANG: 'HTML page is missing a language attribute',
  MISSING_PAGE_TITLE: 'HTML page is missing a title',
  RENDERED_PAGE_ERROR: 'Uncaught page crash while loading',
  FAILED_MAIN_ASSET: 'Broken main script or stylesheet failed to load',
  FAILED_NETWORK_REQUEST: 'Network request failed with an HTTP error',
  BROKEN_IMAGE: 'Broken image failed to load',
  CONSOLE_ERROR: 'Browser logged a console error',
  SLOW_LCP: 'Slow main image or hero content',
  HIGH_CLS: 'Page jumps while loading',
  MUST_PRESERVE_FAILED: 'A required element or behavior is missing',
  TYPECHECK_FAILED: 'TypeScript check failed',
  BUILD_CHECK_FAILED: 'Build check failed',
});

export function plainReasonForFinding(item) {
  const code = String(item?.code || '').toUpperCase();
  const base = PLAIN_REASON_BY_CODE[code];
  const msg = String(item?.message || '')
    .replace(/\s+/g, ' ')
    .trim();
  if (!base) return msg.slice(0, 160) || 'UI issue found';
  if (
    code === 'BROKEN_IMAGE' ||
    code === 'FAILED_MAIN_ASSET' ||
    code === 'FAILED_NETWORK_REQUEST' ||
    code === 'SLOW_LCP' ||
    code === 'HIGH_CLS' ||
    code === 'RENDERED_PAGE_ERROR' ||
    code === 'CONSOLE_ERROR'
  ) {
    return msg.slice(0, 160) || base;
  }
  return base;
}

/**
 * Single-call, token-budgeted UI verification for coding agents and `ui-workflow check`.
 * Runs fast SHA-256-cached static checks + optional live browser capture (auto-detecting
 * any running local dev server) and returns a compact packet with zero HTML/base64 bloat.
 */
export async function verifyUiChange({
  projectDir,
  changedOnly = true,
  baseRef = null,
  changedFiles = null,
  url = null,
  render = 'auto',
  includeDirs = [],
  maxIssues = 8,
  stateDir = null,
  probeDevServerFn = null,
  captureLayoutFn = null,
} = {}) {
  const startedAt = Date.now();
  const absProject = path.resolve(projectDir || process.cwd());
  const capIssues = Math.max(1, Math.min(15, Number(maxIssues) || 8));

  let layoutReport = null;
  let devServerUrl = null;
  const shouldAttemptRender = render === true || render === 'auto' || Boolean(url);
  if (shouldAttemptRender) {
    let targetUrl = typeof url === 'string' && url.trim() ? url.trim() : null;
    if (!targetUrl && (render === 'auto' || render === true)) {
      try {
        const probe =
          probeDevServerFn ?? (await import('./visual-baseline.mjs')).detectLoopbackDevServer;
        const detected = await probe();
        if (detected?.found && detected.url) {
          targetUrl = detected.url;
          devServerUrl = detected.url;
        }
      } catch {
        // Ignore dev-server probe errors; stay fast with static checks
      }
    } else if (targetUrl) {
      devServerUrl = targetUrl;
    }

    if (targetUrl) {
      let ownTempDir = null;
      try {
        const os = await import('node:os');
        const effectiveState =
          stateDir || (ownTempDir = await fs.mkdtemp(path.join(os.default.tmpdir(), 'ui-wf-chk-')));
        const capture =
          captureLayoutFn ?? (await import('./layout-capture.mjs')).captureLocalLayout;
        const captured = await capture({
          url: targetUrl,
          stateDir: effectiveState,
          runId: sha256(targetUrl).slice(0, 24),
        });
        if (captured && captured.status !== 'unavailable') {
          layoutReport = captured;
        }
      } catch {
        layoutReport = null;
      } finally {
        if (ownTempDir) {
          await fs.rm(ownTempDir, { recursive: true, force: true }).catch(() => {});
        }
      }
    }
  }

  const report = await auditUiQualityAndSecurity({
    projectDir: absProject,
    includeDirs,
    layoutReport,
    changedOnly: Boolean(changedOnly),
    baseRef,
    changedFiles,
    useCache: true,
  });

  const allFindings = [...(report.security?.findings ?? []), ...(report.craft?.findings ?? [])];
  const counts = report.priorityCounts ?? groupFindingsByPriority(allFindings).counts;

  const seen = new Set();
  const topIssues = [];
  for (const item of allFindings) {
    const file = item.path ? String(item.path).replace(/\\/g, '/') : null;
    const line = typeof item.line === 'number' ? item.line : null;
    const selector = item.selector ? String(item.selector).slice(0, 80) : null;
    const key = `${item.code}|${file ?? ''}|${line ?? ''}|${selector ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    topIssues.push({
      severity: item.severity,
      priority: classifyFindingPriority(item),
      code: item.code,
      file,
      line,
      selector,
      plainReason: plainReasonForFinding(item),
      fixHint: String(item.action || item.message || '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 180),
    });
    if (topIssues.length >= capIssues) break;
  }

  const verdictStatus =
    counts.mustFix > 0 ? 'failed' : counts.shouldReview > 0 ? 'warning' : 'passed';
  const verdictLabel =
    verdictStatus === 'failed'
      ? 'Fix before shipping'
      : verdictStatus === 'warning'
        ? 'Needs review'
        : 'Looks good';
  const verdictSummary =
    verdictStatus === 'failed'
      ? `Found ${counts.mustFix} must-fix issue${counts.mustFix === 1 ? '' : 's'}${counts.shouldReview > 0 ? ` and ${counts.shouldReview} item${counts.shouldReview === 1 ? '' : 's'} to review` : ''}.`
      : verdictStatus === 'warning'
        ? `No blockers found, with ${counts.shouldReview} item${counts.shouldReview === 1 ? '' : 's'} worth reviewing.`
        : counts.polish > 0
          ? `Looks good — 0 blockers (${counts.polish} optional polish suggestion${counts.polish === 1 ? '' : 's'}).`
          : 'Looks good — all checked rules passed.';

  let nextAction = 'done';
  if (counts.mustFix > 0) {
    const first = topIssues.find((i) => i.priority === 'mustFix') ?? topIssues[0];
    const where = first?.file
      ? `${first.file}${first.line ? `:${first.line}` : ''}`
      : first?.selector || 'the page';
    nextAction = `Fix the ${counts.mustFix} must-fix issue${counts.mustFix === 1 ? '' : 's'} starting with ${where} (${first?.plainReason || first?.code}), then re-run verify_ui_change.`;
  } else if (counts.shouldReview > 0) {
    const first = topIssues[0];
    const where = first?.file
      ? `${first.file}${first.line ? `:${first.line}` : ''}`
      : first?.selector || 'the page';
    nextAction = `Review ${counts.shouldReview} warning${counts.shouldReview === 1 ? '' : 's'} starting with ${where} (${first?.plainReason || first?.code}), or ignore intentional patterns in .ui-workflow.json.`;
  }

  return {
    verdict: {
      status: verdictStatus,
      label: verdictLabel,
      summary: verdictSummary,
    },
    counts,
    topIssues,
    nextAction,
    meta: {
      filesAudited: report.summary?.filesAudited ?? 0,
      renderChecked: Boolean(report.summary?.renderChecked),
      ...(devServerUrl ? { devServerUrl } : {}),
      changedOnly: Boolean(changedOnly),
      ...(report.diffScope
        ? {
            changedFilesCount: report.diffScope.changedFilesCount,
            baselineFilteredCount: report.diffScope.baselineFilteredCount,
          }
        : {}),
      ...(report.runtimeHealth?.vitals
        ? {
            lcpMs: report.runtimeHealth.vitals.lcpMs,
            cls: report.runtimeHealth.vitals.cls,
          }
        : {}),
      durationMs: Date.now() - startedAt,
    },
  };
}
