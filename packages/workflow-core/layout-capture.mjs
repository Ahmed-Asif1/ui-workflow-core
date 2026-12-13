/** Lightweight Playwright layout, WCAG contrast, responsive width, and preservation capture. */
import fs from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { sha256 } from './index.mjs';
import { privateDirectory } from './run-files.mjs';
import { safeDiagnosticMessage } from './safe-diagnostics.mjs';
import {
  checkPreservedBehaviors,
  observePageMotion,
  checkExplicitStyleConstraints,
  inspectRenderedStyles,
} from './browser-preservation.mjs';

const defaultAccess = (target) =>
  fs.access(target).then(
    () => true,
    () => false,
  );

let cachedAxeSource;
async function loadAxeCoreSource() {
  if (cachedAxeSource !== undefined) return cachedAxeSource;
  if (process.env.UI_WORKFLOW_DISABLE_AXE === '1') {
    cachedAxeSource = null;
    return null;
  }
  try {
    const mod = await import('axe-core');
    cachedAxeSource =
      typeof mod?.source === 'string'
        ? mod.source
        : typeof mod?.default?.source === 'string'
          ? mod.default.source
          : null;
  } catch {
    cachedAxeSource = null;
  }
  return cachedAxeSource;
}

export async function defaultImportPlaywright() {
  for (const pkgName of ['playwright', 'playwright-core']) {
    try {
      return await import(pkgName);
    } catch {
      // Try next package name or fallback module roots below.
    }
  }
  const searchBases = [];
  try {
    searchBases.push(path.join(process.cwd(), 'package.json'));
  } catch {}
  const candidateModulesDirs = [
    ...(process.env.NODE_PATH ? process.env.NODE_PATH.split(path.delimiter).filter(Boolean) : []),
    ...(process.env.npm_config_prefix
      ? [
          path.join(process.env.npm_config_prefix, 'node_modules'),
          path.join(process.env.npm_config_prefix, 'lib', 'node_modules'),
        ]
      : []),
    path.join(path.dirname(process.execPath), 'node_modules'),
    path.resolve(path.dirname(process.execPath), '..', 'lib', 'node_modules'),
    ...(process.env.APPDATA ? [path.join(process.env.APPDATA, 'npm', 'node_modules')] : []),
    ...(process.env.LOCALAPPDATA
      ? [path.join(process.env.LOCALAPPDATA, 'Yarn', 'Data', 'global', 'node_modules')]
      : []),
    '/usr/local/lib/node_modules',
    '/usr/lib/node_modules',
  ];
  for (const baseFile of searchBases) {
    for (const pkgName of ['playwright', 'playwright-core']) {
      try {
        const req = createRequire(baseFile);
        const entry = req.resolve(pkgName);
        return await import(pathToFileURL(entry).href);
      } catch {}
    }
  }
  for (const modulesDir of candidateModulesDirs) {
    for (const pkgName of ['playwright', 'playwright-core']) {
      try {
        const pkgEntry = path.join(modulesDir, pkgName, 'index.mjs');
        const pkgJson = path.join(modulesDir, pkgName, 'package.json');
        if (existsSync(pkgEntry)) return await import(pathToFileURL(pkgEntry).href);
        if (existsSync(pkgJson)) {
          const req = createRequire(pkgJson);
          return await import(pathToFileURL(req.resolve(pkgName)).href);
        }
      } catch {}
    }
  }
  throw Object.assign(new Error("Cannot find package 'playwright' or 'playwright-core'"), {
    code: 'ERR_MODULE_NOT_FOUND',
  });
}

export async function findCachedPlaywrightChromium({
  platform = process.platform,
  env = process.env,
  homeDir = os.homedir(),
  canAccess = defaultAccess,
} = {}) {
  const roots = [];
  if (env.PLAYWRIGHT_BROWSERS_PATH && env.PLAYWRIGHT_BROWSERS_PATH !== '0') {
    roots.push(env.PLAYWRIGHT_BROWSERS_PATH);
  } else if (platform === 'win32') {
    const local = env.LOCALAPPDATA || path.join(homeDir, 'AppData', 'Local');
    roots.push(path.join(local, 'ms-playwright'));
  } else if (platform === 'darwin') {
    roots.push(path.join(homeDir, 'Library', 'Caches', 'ms-playwright'));
  } else {
    roots.push(path.join(homeDir, '.cache', 'ms-playwright'));
  }

  const relativeExes =
    platform === 'win32'
      ? [
          path.join('chrome-win64', 'chrome.exe'),
          path.join('chrome-win', 'chrome.exe'),
          path.join('chrome-headless-shell-win64', 'chrome-headless-shell.exe'),
          path.join('chrome-headless-shell-win32', 'chrome-headless-shell.exe'),
        ]
      : platform === 'darwin'
        ? [
            path.join(
              'chrome-mac-arm64',
              'Google Chrome for Testing.app',
              'Contents',
              'MacOS',
              'Google Chrome for Testing',
            ),
            path.join(
              'chrome-mac-x64',
              'Google Chrome for Testing.app',
              'Contents',
              'MacOS',
              'Google Chrome for Testing',
            ),
            path.join('chrome-mac', 'Chromium.app', 'Contents', 'MacOS', 'Chromium'),
            path.join('chrome-headless-shell-mac-arm64', 'chrome-headless-shell'),
            path.join('chrome-headless-shell-mac-x64', 'chrome-headless-shell'),
          ]
        : [
            path.join('chrome-linux64', 'chrome'),
            path.join('chrome-linux', 'chrome'),
            path.join('chrome-headless-shell-linux64', 'chrome-headless-shell'),
          ];

  for (const root of [...new Set(roots)]) {
    let entries;
    try {
      entries = await fs.readdir(root, { withFileTypes: true });
    } catch {
      continue;
    }
    const dirs = entries
      .filter((e) => e.isDirectory() && /^chromium(?:_headless_shell)?-\d+$/i.test(e.name))
      .map((e) => {
        const rev = Number(e.name.split('-').pop()) || 0;
        const isFull = /^chromium-\d+$/i.test(e.name);
        return { name: e.name, rev, isFull };
      })
      .sort((a, b) => Number(b.isFull) - Number(a.isFull) || b.rev - a.rev);

    for (const dir of dirs) {
      for (const rel of relativeExes) {
        const candidate = path.join(root, dir.name, rel);
        if (await canAccess(candidate)) return candidate;
      }
    }
  }
  return null;
}

export function systemBrowserCandidates({
  platform = process.platform,
  env = process.env,
  homeDir = os.homedir(),
} = {}) {
  if (platform === 'win32') {
    const pf = env.PROGRAMFILES || 'C:\\Program Files';
    const pf86 = env['PROGRAMFILES(X86)'] || 'C:\\Program Files (x86)';
    const local = env.LOCALAPPDATA || path.join(homeDir, 'AppData', 'Local');
    return {
      chrome: [
        path.join(pf, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(pf86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(local, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      ],
      msedge: [
        path.join(pf86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(pf, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(local, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      ],
      brave: [
        path.join(pf, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
        path.join(pf86, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
        path.join(local, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
      ],
    };
  }
  if (platform === 'darwin') {
    return {
      chrome: [
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        path.join(
          homeDir,
          'Applications',
          'Google Chrome.app',
          'Contents',
          'MacOS',
          'Google Chrome',
        ),
      ],
      msedge: [
        '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
        path.join(
          homeDir,
          'Applications',
          'Microsoft Edge.app',
          'Contents',
          'MacOS',
          'Microsoft Edge',
        ),
      ],
      brave: [
        '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
        path.join(
          homeDir,
          'Applications',
          'Brave Browser.app',
          'Contents',
          'MacOS',
          'Brave Browser',
        ),
      ],
    };
  }
  return {
    chrome: [
      '/usr/bin/google-chrome',
      '/usr/bin/google-chrome-stable',
      '/usr/bin/chromium',
      '/usr/bin/chromium-browser',
    ],
    msedge: ['/usr/bin/microsoft-edge', '/usr/bin/microsoft-edge-stable'],
    brave: ['/usr/bin/brave-browser', '/usr/bin/brave'],
  };
}

export async function detectBrowserRuntime({
  env = process.env,
  platform = process.platform,
  homeDir = os.homedir(),
  importPlaywright = defaultImportPlaywright,
  canAccess = defaultAccess,
} = {}) {
  let packageAvailable = false;
  let playwrightExecutable = null;
  let playwrightInstalled = false;
  try {
    const mod = await importPlaywright();
    packageAvailable = Boolean(mod?.chromium);
    const exe = mod?.chromium?.executablePath?.() || '';
    if (exe && (await canAccess(exe))) {
      playwrightExecutable = exe;
      playwrightInstalled = true;
    } else if (packageAvailable) {
      const cachedExe = await findCachedPlaywrightChromium({ platform, env, homeDir, canAccess });
      if (cachedExe) {
        playwrightExecutable = cachedExe;
        playwrightInstalled = true;
      }
    }
  } catch {
    packageAvailable = false;
  }

  const customChromePath = String(env.CHROME_PATH ?? '').trim();
  const warnings = [];
  if (customChromePath) {
    if (await canAccess(customChromePath)) {
      return {
        available: packageAvailable,
        packageAvailable,
        installed: playwrightInstalled,
        engine: 'custom-chrome',
        channel: null,
        executable: customChromePath,
        fallbackUsed: false,
        browsersPath: env.PLAYWRIGHT_BROWSERS_PATH || null,
        warnings,
        remediation: packageAvailable
          ? null
          : 'Run `npm i -g playwright` to unlock live screenshots using your local Chrome browser.',
      };
    }
    warnings.push(`CHROME_PATH was set but not found on disk: ${customChromePath}`);
  }

  if (playwrightInstalled) {
    return {
      available: true,
      packageAvailable: true,
      installed: true,
      engine: 'playwright-chromium',
      channel: null,
      executable: playwrightExecutable,
      fallbackUsed: false,
      browsersPath: env.PLAYWRIGHT_BROWSERS_PATH || null,
      warnings,
      remediation: null,
    };
  }

  const allowSystemFallback = env.UI_WORKFLOW_NO_SYSTEM_BROWSER !== '1';
  if (allowSystemFallback) {
    const candidates = systemBrowserCandidates({ platform, env, homeDir });
    for (const candidate of candidates.chrome) {
      if (await canAccess(candidate)) {
        return {
          available: packageAvailable,
          packageAvailable,
          installed: false,
          engine: 'system-chrome',
          channel: 'chrome',
          executable: candidate,
          fallbackUsed: true,
          browsersPath: env.PLAYWRIGHT_BROWSERS_PATH || null,
          warnings,
          remediation: packageAvailable
            ? null
            : 'Run `npm i -g playwright` to unlock live screenshots using your installed Google Chrome.',
        };
      }
    }

    for (const candidate of candidates.msedge) {
      if (await canAccess(candidate)) {
        return {
          available: packageAvailable,
          packageAvailable,
          installed: false,
          engine: 'system-msedge',
          channel: 'msedge',
          executable: candidate,
          fallbackUsed: true,
          browsersPath: env.PLAYWRIGHT_BROWSERS_PATH || null,
          warnings,
          remediation: packageAvailable
            ? null
            : 'Run `npm i -g playwright` to unlock live screenshots using your installed Microsoft Edge.',
        };
      }
    }

    for (const candidate of candidates.brave ?? []) {
      if (await canAccess(candidate)) {
        return {
          available: packageAvailable,
          packageAvailable,
          installed: false,
          engine: 'system-brave',
          channel: null,
          executable: candidate,
          fallbackUsed: true,
          browsersPath: env.PLAYWRIGHT_BROWSERS_PATH || null,
          warnings,
          remediation: packageAvailable
            ? null
            : 'Run `npm i -g playwright` to unlock live screenshots using your installed Brave browser.',
        };
      }
    }
  }

  return {
    available: false,
    packageAvailable,
    installed: false,
    engine: null,
    channel: null,
    executable: null,
    fallbackUsed: false,
    browsersPath: env.PLAYWRIGHT_BROWSERS_PATH || null,
    warnings,
    remediation: packageAvailable
      ? 'Install Google Chrome or Microsoft Edge, set CHROME_PATH, or run `npx playwright install chromium`.'
      : 'Run `npm i -g playwright` to unlock live screenshots (uses installed Chrome/Edge automatically).',
  };
}

export function formatBrowserDoctorRemediation(pw) {
  if (!pw || pw.available) return null;
  const hasSystemBrowser = Boolean(pw.engine && pw.executable && !pw.packageAvailable);
  return {
    id: 'browser-runtime',
    issue: hasSystemBrowser
      ? `System browser detected (${pw.engine}); install playwright to enable --render and visual diffs`
      : 'No local browser engine found (required only for --render / --url browser checks).',
    command:
      pw.remediation ||
      'Run `npm i -g playwright` (uses installed Chrome/Edge automatically, or run `npx playwright install chromium`)',
  };
}

export async function launchHeadlessBrowser({
  headless = true,
  env = process.env,
  platform = process.platform,
  homeDir = os.homedir(),
  importPlaywright = defaultImportPlaywright,
  canAccess = defaultAccess,
} = {}) {
  let chromium;
  try {
    const mod = await importPlaywright();
    chromium = mod?.chromium;
  } catch {
    chromium = null;
  }
  if (!chromium) {
    throw Object.assign(
      new Error(
        'Playwright is not installed. Run `npm i -g playwright` to unlock live screenshots using your installed Chrome/Edge.',
      ),
      { code: 'BROWSER_UNAVAILABLE' },
    );
  }

  const detected = await detectBrowserRuntime({
    env,
    platform,
    homeDir,
    importPlaywright: async () => ({ chromium }),
    canAccess,
  });

  const attempts = [];
  const pushAttempt = (engine, launchOptions, executablePath = null, channel = null) => {
    if (
      attempts.some(
        (a) =>
          a.engine === engine && JSON.stringify(a.launchOptions) === JSON.stringify(launchOptions),
      )
    ) {
      return;
    }
    attempts.push({ engine, launchOptions, executablePath, channel });
  };

  if (detected.engine === 'custom-chrome' && detected.executable) {
    pushAttempt(
      'custom-chrome',
      { headless, executablePath: detected.executable },
      detected.executable,
      null,
    );
  }
  if (detected.installed) {
    const defaultExe = chromium.executablePath?.() || '';
    if (detected.executable && detected.executable !== defaultExe) {
      pushAttempt(
        'playwright-chromium',
        { headless, executablePath: detected.executable },
        detected.executable,
        null,
      );
    }
    pushAttempt('playwright-chromium', { headless }, detected.executable, null);
  }
  const allowSystemFallback = env.UI_WORKFLOW_NO_SYSTEM_BROWSER !== '1';
  if (allowSystemFallback) {
    // Automatic system Chrome / Edge / Brave fallbacks so developers skip the 150 MB Chromium download.
    pushAttempt(
      'system-chrome',
      { headless, channel: 'chrome' },
      detected.engine === 'system-chrome' ? detected.executable : null,
      'chrome',
    );
    if (detected.engine === 'system-chrome' && detected.executable) {
      pushAttempt(
        'system-chrome',
        { headless, executablePath: detected.executable },
        detected.executable,
        'chrome',
      );
    }
    pushAttempt(
      'system-msedge',
      { headless, channel: 'msedge' },
      detected.engine === 'system-msedge' ? detected.executable : null,
      'msedge',
    );
    if (detected.engine === 'system-msedge' && detected.executable) {
      pushAttempt(
        'system-msedge',
        { headless, executablePath: detected.executable },
        detected.executable,
        'msedge',
      );
    }
    if (detected.engine === 'system-brave' && detected.executable) {
      pushAttempt(
        'system-brave',
        { headless, executablePath: detected.executable },
        detected.executable,
        null,
      );
    }
  }
  if (!detected.installed) {
    pushAttempt('playwright-chromium', { headless }, null, null);
  }

  const failures = [];
  let missingLib = null;
  for (const attempt of attempts) {
    try {
      const browser = await chromium.launch(attempt.launchOptions);
      return {
        browser,
        engine: attempt.engine,
        channel: attempt.channel,
        executablePath: attempt.executablePath,
      };
    } catch (error) {
      const raw = String(error?.message ?? error);
      const libMatch = /error while loading shared libraries:\s*([^\s:]+)/i.exec(raw);
      if (libMatch && !missingLib) missingLib = libMatch[1];
      failures.push({ engine: attempt.engine, error: safeDiagnosticMessage(raw) });
    }
  }

  const tried = [...new Set(failures.map((f) => f.engine))].join(', ');
  const message = missingLib
    ? `Browser launch failed because system library ${missingLib} is missing (tried: ${tried}). On Linux, run \`npx playwright install-deps chromium\` or install Google Chrome/Edge and retry.`
    : `No local browser could be launched for rendered checks (tried: ${tried}). Install Google Chrome or Microsoft Edge, set CHROME_PATH, or run \`npx playwright install chromium\`.`;
  throw Object.assign(new Error(message), {
    code: 'BROWSER_UNAVAILABLE',
    triedEngines: [...new Set(failures.map((f) => f.engine))],
    failures,
  });
}

const runId = (value) => {
  if (!/^[a-f0-9]{24}$/.test(value ?? '')) throw Error('Invalid workspace revision');
  return value;
};

async function writeLayoutReportJson(stateDir, file, value) {
  await privateDirectory(stateDir, path.dirname(file));
  const temp = file + '.' + randomUUID() + '.tmp';
  await fs.writeFile(temp, JSON.stringify(value, null, 2), { flag: 'wx', mode: 0o600 });
  for (let attempt = 1; ; attempt++) {
    try {
      await fs.rename(temp, file);
      return;
    } catch (error) {
      if (!['EPERM', 'EACCES', 'EBUSY'].includes(error?.code) || attempt >= 8) {
        await fs.unlink(temp).catch(() => {});
        throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, 15 * attempt));
    }
  }
}

// This function is serialized into the local preview page by Playwright.
export function inspectPreservation(requirements, doc = document) {
  const checks = requirements.map((requirement) => {
    const explicit = /^selector:/i.test(requirement);
    const selector = explicit ? requirement.slice('selector:'.length).trim() : requirement.trim();
    if (!explicit && !/^[#.\[]\S+$/.test(selector))
      return { requirement, status: 'manual', matched: false, selectorCheck: false };
    try {
      const matched = !!doc.querySelector(selector);
      return { requirement, status: matched ? 'matched' : 'missing', matched, selectorCheck: true };
    } catch {
      return { requirement, status: 'invalid', matched: false, selectorCheck: false };
    }
  });
  const requirementsWithStatus = (status) =>
    checks.filter((check) => check.status === status).map((check) => check.requirement);
  const failedSelectors = requirementsWithStatus('missing');
  const invalidSelectors = requirementsWithStatus('invalid');
  const manualReview = requirementsWithStatus('manual');
  return {
    passed: failedSelectors.length === 0,
    checkedCount: checks.filter((check) => check.selectorCheck).length,
    matchedCount: requirementsWithStatus('matched').length,
    failedSelectors,
    invalidSelectors,
    manualReview,
    warnings: [...manualReview, ...invalidSelectors],
    checks,
  };
}

const ANTI_FLAKE_STYLE_ID = '__ui_workflow_antiflake_style__';
const ANTI_FLAKE_CSS = `
*, *::before, *::after {
  animation-duration: 0s !important;
  animation-delay: 0s !important;
  animation-iteration-count: 1 !important;
  transition-duration: 0s !important;
  transition-delay: 0s !important;
  scroll-behavior: auto !important;
  caret-color: transparent !important;
}
`;

export function normalizeMaskSelectors(selectors) {
  const list = Array.isArray(selectors)
    ? selectors
    : typeof selectors === 'string'
      ? selectors.split(',')
      : [];
  const seen = new Set();
  const out = [];
  for (const raw of list) {
    const sel = String(raw ?? '').trim();
    if (!sel || sel.length > 140 || /[{}<>`]/.test(sel)) continue;
    if (!seen.has(sel)) {
      seen.add(sel);
      out.push(sel);
      if (out.length >= 16) break;
    }
  }
  return out;
}

export async function withSharedBrowser(
  fn,
  {
    headless = true,
    env = process.env,
    platform = process.platform,
    homeDir = os.homedir(),
    importPlaywright = defaultImportPlaywright,
    canAccess = defaultAccess,
    launchBrowser = launchHeadlessBrowser,
  } = {},
) {
  const launched = await launchBrowser({
    headless,
    env,
    platform,
    homeDir,
    importPlaywright,
    canAccess,
  });
  try {
    return await fn(launched);
  } finally {
    await launched?.browser?.close?.().catch(() => {});
  }
}

export async function runBoundedConcurrency(items, concurrency = 3, worker, { signal } = {}) {
  const list = Array.isArray(items) ? items : [];
  if (list.length === 0) return [];
  const limit = Math.max(1, Math.min(6, Number(concurrency) || 3, list.length));
  const results = new Array(list.length);
  let nextIndex = 0;

  async function runWorker() {
    while (true) {
      signal?.throwIfAborted?.();
      const current = nextIndex++;
      if (current >= list.length) return;
      results[current] = await worker(list[current], current);
    }
  }

  await Promise.all(Array.from({ length: limit }, () => runWorker()));
  return results;
}

const PRIVATE_HOST_RE =
  /^(?:localhost|0\.0\.0\.0|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|169\.254\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|\[?::1\]?|\[?f[cd][0-9a-f]{2}:.*|\[?fe80:.*|.*\.local|.*\.internal)$/i;

const AUTH_WALL_URL_RE =
  /(?:vercel\.com\/(?:sso-api|login)|cloudflareaccess\.com|accounts\.google\.com|login\.microsoftonline\.com|auth0\.com|\/(?:login|signin|sign-in|sso-api|oauth\/authorize)(?:[/?#]|$))/i;

const AUTH_WALL_TEXT_RE =
  /\b(?:log in to vercel|vercel authentication|deployment protection|authentication required|sign in to continue|cloudflare access|access denied|401 unauthorized|403 forbidden)\b/i;

function isLoopbackOrigin(parsedUrl) {
  const host = parsedUrl.hostname.toLowerCase();
  return host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
}

function isSafePublicHttpsSubresource(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === 'data:' || parsed.protocol === 'blob:') return true;
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    if (!host || PRIVATE_HOST_RE.test(host)) return false;
    return true;
  } catch {
    return false;
  }
}

const IGNORABLE_NOISE_PATH_RE =
  /\/(?:favicon(?:\.[^/?#]+)?|apple-touch-icon[^/?#]*|robots\.txt|sitemap\.xml|site\.webmanifest|manifest\.json)$/i;

const IGNORABLE_ANALYTICS_HOST_RE =
  /(?:^|\.)(?:google-analytics\.com|googletagmanager\.com|analytics\.google\.com|doubleclick\.net|plausible\.io|posthog\.com|segment\.io|cdn\.segment\.com|mixpanel\.com|hotjar\.com|clarity\.ms|sentry\.io|ingest\.sentry\.io|intercom\.io|fullstory\.com)$/i;

const CRITICAL_RESOURCE_TYPES = new Set(['document', 'script', 'stylesheet']);

export function sanitizeRuntimeUrl(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || ''));
    return `${parsed.origin}${parsed.pathname}`.slice(0, 200);
  } catch {
    return safeDiagnosticMessage(String(rawUrl || '').split('?')[0]).slice(0, 200);
  }
}

export function isIgnorableFailedRequest({
  url = '',
  status = 0,
  resourceType = '',
  sameOrigin = true,
} = {}) {
  const numStatus = Number(status) || 0;
  if (numStatus < 400) return true;
  const type = String(resourceType || '').toLowerCase();
  const isCritical = CRITICAL_RESOURCE_TYPES.has(type) && sameOrigin;
  if (isCritical) return false;
  try {
    const parsed = new URL(String(url || ''));
    if (IGNORABLE_NOISE_PATH_RE.test(parsed.pathname)) return true;
    if (!sameOrigin && IGNORABLE_ANALYTICS_HOST_RE.test(parsed.hostname.toLowerCase())) return true;
  } catch {
    if (IGNORABLE_NOISE_PATH_RE.test(String(url || ''))) return true;
  }
  return false;
}

export function summarizeRuntimeHealth({
  route = '/',
  pageErrors = [],
  consoleErrors = [],
  failedRequests = [],
  brokenImages = [],
  vitals = null,
} = {}) {
  const normPageErrors = (Array.isArray(pageErrors) ? pageErrors : []).slice(0, 5);
  const normConsoleErrors = (Array.isArray(consoleErrors) ? consoleErrors : []).slice(0, 5);
  const normFailedRequests = (Array.isArray(failedRequests) ? failedRequests : []).slice(0, 10);
  const normBrokenImages = (Array.isArray(brokenImages) ? brokenImages : []).slice(0, 10);
  const lcpMs =
    vitals && Number.isFinite(Number(vitals.lcpMs)) && Number(vitals.lcpMs) >= 0
      ? Math.round(Number(vitals.lcpMs))
      : null;
  const cls =
    vitals && Number.isFinite(Number(vitals.cls)) && Number(vitals.cls) >= 0
      ? Number(Number(vitals.cls).toFixed(3))
      : null;
  const criticalFailedRequests = normFailedRequests.filter((r) => Boolean(r.critical));
  const slowLcp = lcpMs !== null && lcpMs > 2500;
  const highCls = cls !== null && cls > 0.1;

  const hasBlocker = normPageErrors.length > 0 || criticalFailedRequests.length > 0;
  const hasWarning =
    normBrokenImages.length > 0 ||
    normFailedRequests.length > 0 ||
    normConsoleErrors.length > 0 ||
    slowLcp ||
    highCls;

  return {
    route: String(route || '/'),
    status: hasBlocker ? 'failed' : hasWarning ? 'warning' : 'passed',
    pageErrors: normPageErrors,
    consoleErrors: normConsoleErrors,
    failedRequests: normFailedRequests,
    brokenImages: normBrokenImages,
    vitals: {
      lcpMs,
      cls,
      shiftCount: Number(vitals?.shiftCount ?? 0) || 0,
      slowLcp,
      highCls,
    },
    counts: {
      pageErrors: normPageErrors.length,
      consoleErrors: normConsoleErrors.length,
      failedRequests: normFailedRequests.length,
      criticalFailedRequests: criticalFailedRequests.length,
      brokenImages: normBrokenImages.length,
    },
  };
}

export function detectAuthWallSignal({
  requestedUrl,
  finalUrl = '',
  httpStatus = null,
  redirectUrl = '',
  title = '',
  bodySample = '',
} = {}) {
  const reqHost = (() => {
    try {
      return new URL(requestedUrl).hostname.toLowerCase();
    } catch {
      return '';
    }
  })();
  const redir = String(redirectUrl || '');
  const fin = String(finalUrl || '');
  if (redir && AUTH_WALL_URL_RE.test(redir)) {
    const isVercelSso = /vercel\.com\/(?:sso-api|login)/i.test(redir);
    return {
      authBlocked: true,
      authReason: isVercelSso
        ? 'This Vercel preview link has Deployment Protection turned on (redirects to Vercel login).'
        : 'This link redirected to a sign-in page before the app could load.',
    };
  }
  if (fin && fin !== requestedUrl && AUTH_WALL_URL_RE.test(fin)) {
    const isVercelSso = /vercel\.com\/(?:sso-api|login)/i.test(fin);
    return {
      authBlocked: true,
      authReason: isVercelSso
        ? 'This Vercel preview link has Deployment Protection turned on (redirects to Vercel login).'
        : 'This link redirected to a sign-in page before the app could load.',
    };
  }
  if (httpStatus === 401 || httpStatus === 403) {
    const isVercelHost = reqHost.endsWith('.vercel.app');
    return {
      authBlocked: true,
      authReason: isVercelHost
        ? `Vercel returned HTTP ${httpStatus} (Deployment Protection or private preview).`
        : `The server returned HTTP ${httpStatus} (sign-in or access permission required).`,
    };
  }
  const combined = `${title}\n${bodySample}`;
  if (AUTH_WALL_TEXT_RE.test(combined) && bodySample.trim().length < 900) {
    return {
      authBlocked: true,
      authReason: 'The page displayed a sign-in or access-protection screen instead of the app.',
    };
  }
  return { authBlocked: false, authReason: null };
}

export async function captureLocalLayout({
  url,
  stateDir,
  runId: revision,
  mustPreserve = [],
  interactions = [],
  ignoreSelectors = [],
  maskSelectors = [],
  deterministic = false,
  freezeAnimations = true,
  brief = '',
  signal,
  browser: sharedBrowser = null,
  browserEngine: sharedBrowserEngine = null,
  launchBrowser = launchHeadlessBrowser,
}) {
  const startedAt = Date.now();
  const directory = await privateDirectory(
    stateDir,
    path.join(stateDir, 'workspace-checks', runId(revision), randomUUID()),
  );
  const reportPath = path.join(directory, 'layout-' + randomUUID() + '.json');
  const ownsBrowser = !sharedBrowser;
  let browser = sharedBrowser;
  let browserEngine = sharedBrowser ? (sharedBrowserEngine ?? 'shared-chromium') : null;
  let activeContext = null;
  try {
    if (!browser) {
      const launched = await launchBrowser({ headless: true });
      browser = launched.browser;
      browserEngine = launched.engine;
    }
    const stop = () => {
      if (ownsBrowser) {
        browser?.close?.().catch(() => {});
      } else {
        activeContext?.close?.().catch(() => {});
      }
    };
    signal?.addEventListener('abort', stop, { once: true });
    const result = {
      version: 1,
      kind: 'automated-local-layout',
      browserEngine,
      screenshots: [],
      states: [],
      responsiveWidths: [],
      darkModeTested: true,
      reducedMotionTested: true,
      accessibility: null,
      renderedContrast: null,
      interaction: null,
      preservation: null,
      landmarks: [],
      pageLoad: null,
      runtimeHealth: null,
      issuePins: [],
      motion: {},
      limitations: [
        'Motion samples the startup animation timeline; verify hover, scroll and other interaction-triggered motion manually.',
        'Automated checks cover declared browser assertions; visual quality, free-form behavior and external flows require separate review.',
      ],
    };
    const viewports = [
      ['desktop', 1440, 900, 'light', 'reduce'],
      ['mobile', 390, 844, 'light', 'reduce'],
      ['desktop-dark', 1440, 900, 'dark', 'reduce'],
      ['desktop-motion', 1440, 900, 'light', 'no-preference'],
    ];
    const combinedRequirements = [
      ...(Array.isArray(mustPreserve) ? mustPreserve : []),
      ...(Array.isArray(interactions) ? interactions : []),
    ];
    const preserveList = combinedRequirements
      .map((item) => String(item || '').trim())
      .filter((item, idx, list) => Boolean(item) && list.indexOf(item) === idx)
      .slice(0, 30);
    const ignoreList = Array.isArray(ignoreSelectors)
      ? ignoreSelectors
          .map((item) => String(item || '').trim())
          .filter(Boolean)
          .slice(0, 16)
      : [];
    const maskList = normalizeMaskSelectors([
      '[data-visual-mask]',
      '[data-ui-mask]',
      ...(Array.isArray(maskSelectors) ? maskSelectors : []),
    ]);
    result.antiFlake = {
      fontsWaited: true,
      animationsPaused: Boolean(freezeAnimations),
      caretHidden: true,
      deterministic: Boolean(deterministic),
      maskedSelectors: maskList,
    };
    const styleConstraints = checkExplicitStyleConstraints(brief);
    try {
      const context = await browser.newContext({
        viewport: { width: 1440, height: 900 },
        colorScheme: 'light',
        reducedMotion: 'reduce',
      });
      activeContext = context;
      await context.addInitScript(() => {
        window.__uiWorkflowVitals = { lcpMs: null, cls: 0, shiftCount: 0 };
        try {
          if (typeof PerformanceObserver === 'function') {
            const lcpObserver = new PerformanceObserver((list) => {
              const entries = list.getEntries();
              const last = entries[entries.length - 1];
              if (last && typeof last.startTime === 'number') {
                window.__uiWorkflowVitals.lcpMs = Math.round(last.startTime);
              }
            });
            lcpObserver.observe({ type: 'largest-contentful-paint', buffered: true });
          }
        } catch {}
        try {
          if (typeof PerformanceObserver === 'function') {
            const clsObserver = new PerformanceObserver((list) => {
              for (const entry of list.getEntries()) {
                if (!entry.hadRecentInput && typeof entry.value === 'number') {
                  window.__uiWorkflowVitals.cls = Number(
                    (window.__uiWorkflowVitals.cls + entry.value).toFixed(4),
                  );
                  window.__uiWorkflowVitals.shiftCount += 1;
                }
              }
            });
            clsObserver.observe({ type: 'layout-shift', buffered: true });
          }
        } catch {}
      });
      if (deterministic) {
        await context.addInitScript(() => {
          const FIXED_MS = 1768478400000; // 2026-01-15T12:00:00.000Z
          const OrigDate = Date;
          class DeterministicDate extends OrigDate {
            constructor(...args) {
              if (args.length === 0) super(FIXED_MS);
              else super(...args);
            }
            static now() {
              return FIXED_MS;
            }
          }
          DeterministicDate.UTC = OrigDate.UTC;
          DeterministicDate.parse = OrigDate.parse;
          window.Date = DeterministicDate;
          let seed = 133742;
          Math.random = () => {
            seed = (seed * 1664525 + 1013904223) >>> 0;
            return seed / 4294967296;
          };
        });
      }
      const page = await context.newPage();
      const targetParsed = new URL(url);
      const pageRoute = targetParsed.pathname || '/';
      const isRemoteHttps = targetParsed.protocol === 'https:' && !isLoopbackOrigin(targetParsed);
      let errors = 0;
      let diagnostics = [];
      let topHttpStatus = null;
      let blockedRedirectUrl = '';
      let blockedAssetCount = 0;
      const runtimePageErrorsMap = new Map();
      const runtimeConsoleErrorsMap = new Map();
      const runtimeFailedRequestsMap = new Map();
      page.on('pageerror', (error) => {
        errors++;
        const cleanMsg = safeDiagnosticMessage(error?.message || String(error));
        if (diagnostics.length < 5) diagnostics.push(cleanMsg);
        if (runtimePageErrorsMap.size < 5 && !runtimePageErrorsMap.has(cleanMsg)) {
          const stackLine = String(error?.stack || '')
            .split(/\r?\n/)
            .slice(1, 3)
            .map((l) => safeDiagnosticMessage(l.trim()))
            .filter(Boolean)
            .join(' | ')
            .slice(0, 180);
          runtimePageErrorsMap.set(cleanMsg, {
            message: cleanMsg.slice(0, 200),
            ...(stackLine ? { location: stackLine } : {}),
            route: pageRoute,
          });
        }
      });
      page.on('console', (msg) => {
        if (msg.type?.() !== 'error') return;
        const rawText = String(msg.text?.() || '');
        if (!rawText) return;
        // Avoid duplicating raw network 4xx/5xx messages already tracked in failedRequests.
        if (
          /^Failed to load resource: the server responded with a status of \d{3}/i.test(rawText)
        ) {
          return;
        }
        const cleanMsg = safeDiagnosticMessage(rawText).slice(0, 200);
        const loc = msg.location?.();
        const source = loc?.url
          ? `${sanitizeRuntimeUrl(loc.url)}${loc.lineNumber ? `:${loc.lineNumber}` : ''}`
          : null;
        const existing = runtimeConsoleErrorsMap.get(cleanMsg);
        if (existing) {
          existing.count += 1;
        } else if (runtimeConsoleErrorsMap.size < 5) {
          runtimeConsoleErrorsMap.set(cleanMsg, {
            message: cleanMsg,
            ...(source ? { source } : {}),
            route: pageRoute,
            count: 1,
          });
        }
      });
      page.on('response', (response) => {
        const status = response.status?.() ?? 0;
        if (status < 400) return;
        const req = response.request?.();
        const reqUrl = response.url?.() || req?.url?.() || '';
        const resourceType = String(req?.resourceType?.() || '').toLowerCase() || 'other';
        let sameOrigin = false;
        try {
          sameOrigin = new URL(reqUrl).origin === targetParsed.origin;
        } catch {}
        if (isIgnorableFailedRequest({ url: reqUrl, status, resourceType, sameOrigin })) {
          return;
        }
        const cleanUrl = sanitizeRuntimeUrl(reqUrl);
        const key = `${status}|${cleanUrl}`;
        if (!runtimeFailedRequestsMap.has(key) && runtimeFailedRequestsMap.size < 10) {
          const critical =
            (sameOrigin && CRITICAL_RESOURCE_TYPES.has(resourceType)) ||
            (sameOrigin && status >= 500 && resourceType === 'document');
          runtimeFailedRequestsMap.set(key, {
            url: cleanUrl,
            status,
            resourceType,
            route: pageRoute,
            sameOrigin,
            critical,
          });
        }
      });
      await page.route('**/*', (route) => {
        const req = route.request();
        const reqUrl = req.url();
        let reqParsed;
        try {
          reqParsed = new URL(reqUrl);
        } catch {
          return route.abort();
        }
        if (reqParsed.origin === targetParsed.origin) {
          return route.continue();
        }
        const isNav = req.isNavigationRequest?.() || req.resourceType?.() === 'document';
        if (isNav) {
          // Allow www <-> apex redirects on the same root site, otherwise record redirect & abort
          const stripWww = (h) => h.toLowerCase().replace(/^www\./, '');
          if (
            isRemoteHttps &&
            reqParsed.protocol === 'https:' &&
            stripWww(reqParsed.hostname) === stripWww(targetParsed.hostname)
          ) {
            return route.continue();
          }
          if (!blockedRedirectUrl) blockedRedirectUrl = reqUrl;
          return route.abort();
        }
        if (
          isRemoteHttps &&
          (req.method?.() === 'GET' || req.method?.() === 'HEAD') &&
          isSafePublicHttpsSubresource(reqUrl)
        ) {
          return route.continue();
        }
        blockedAssetCount++;
        return route.abort();
      });
      for (const [name, width, height, colorScheme, reducedMotion] of viewports) {
        signal?.throwIfAborted();
        errors = 0;
        diagnostics = [];
        await page.setViewportSize({ width, height });
        await page.emulateMedia({ colorScheme, reducedMotion });
        if (name === 'desktop' || name === 'desktop-motion') {
          let gotoResponse = null;
          let gotoAborted = false;
          try {
            gotoResponse = await page.goto(url, {
              waitUntil: 'domcontentloaded',
              timeout: isRemoteHttps ? 15000 : 10000,
            });
          } catch (navErr) {
            if (blockedRedirectUrl || /ERR_FAILED|ERR_ABORTED/i.test(String(navErr?.message))) {
              gotoAborted = true;
            } else {
              throw navErr;
            }
          }
          if (name === 'desktop' && gotoResponse) {
            topHttpStatus = gotoResponse.status?.() ?? null;
          }
          if (!gotoAborted) {
            result.motion[reducedMotion === 'reduce' ? 'reduced' : 'normal'] =
              await page.evaluate(observePageMotion);
            await page.waitForLoadState('load', { timeout: 10000 }).catch(() => {});
            if (isRemoteHttps) {
              await page.waitForLoadState('networkidle', { timeout: 2500 }).catch(() => {});
            }
          }
        }
        const metrics = await page.evaluate(
          ({ mode, primary, ignoreList: userIgnoreSelectors }) => {
            const doc = document,
              body = doc.body,
              root = doc.documentElement;
            const overflow = root.scrollWidth > innerWidth + 1;
            const allIgnoreSelectors = [
              '[data-visual-ignore]',
              '[data-percy-ignore]',
              ...(Array.isArray(userIgnoreSelectors) ? userIgnoreSelectors : []),
            ];
            let ignoredRegionCount = 0;
            const isIgnoredElement = (el) => {
              for (const sel of allIgnoreSelectors) {
                try {
                  if (el.matches?.(sel) || el.closest?.(sel)) return true;
                } catch {}
              }
              return false;
            };
            const parseColor = (raw) => {
              const m = String(raw || '').match(
                /rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/i,
              );
              return m
                ? [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])]
                : null;
            };
            const blend = (fg, bg) => [
              fg[0] * fg[3] + bg[0] * (1 - fg[3]),
              fg[1] * fg[3] + bg[1] * (1 - fg[3]),
              fg[2] * fg[3] + bg[2] * (1 - fg[3]),
              1,
            ];
            const lum = ([r, g, b]) =>
              [r, g, b].map((v) => {
                const c = v / 255;
                return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
              });
            const cr = (a, b) => {
              const [r1, g1, b1] = lum(a),
                [r2, g2, b2] = lum(b),
                l1 = 0.2126 * r1 + 0.7152 * g1 + 0.0722 * b1,
                l2 = 0.2126 * r2 + 0.7152 * g2 + 0.0722 * b2;
              return Number(((Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05)).toFixed(2));
            };
            const canvasProbe = doc.createElement('span');
            canvasProbe.style.cssText =
              'display:none!important;color-scheme:inherit!important;background-color:Canvas!important';
            root.append(canvasProbe);
            const defaultCanvas = parseColor(getComputedStyle(canvasProbe).backgroundColor) ?? [
              255, 255, 255, 1,
            ];
            canvasProbe.remove();
            const effBg = (el) => {
              const layers = [];
              let cur = el;
              while (cur && cur.nodeType === 1) {
                const c = parseColor(getComputedStyle(cur).backgroundColor);
                if (c && c[3] > 0.02) layers.unshift(c);
                if (c && c[3] >= 0.99) break;
                cur = cur.parentElement;
              }
              let acc = defaultCanvas;
              for (const layer of layers) acc = layer[3] >= 0.99 ? layer : blend(layer, acc);
              return acc;
            };
            const hasBgImg = (el) => {
              let cur = el;
              while (cur && cur.nodeType === 1) {
                const bi = getComputedStyle(cur).backgroundImage;
                if (bi && bi !== 'none' && /url\(/i.test(bi)) return true;
                cur = cur.parentElement;
              }
              return false;
            };
            const visible = (el) => {
              const s = getComputedStyle(el);
              if (s.display === 'none' || s.visibility === 'hidden' || Number(s.opacity) === 0)
                return false;
              const r = el.getBoundingClientRect();
              return r.width > 1 && r.height > 1;
            };
            const textNodes = [];
            if (body) {
              const all = body.querySelectorAll('*');
              for (let i = 0; i < all.length && textNodes.length < 120; i++) {
                const el = all[i];
                if (['SCRIPT', 'STYLE', 'NOSCRIPT', 'SVG'].includes(el.tagName) || !visible(el))
                  continue;
                if (isIgnoredElement(el)) {
                  ignoredRegionCount++;
                  continue;
                }
                const direct = [...el.childNodes].some(
                  (n) => n.nodeType === 3 && n.textContent.trim().length > 0,
                );
                if (!direct) continue;
                textNodes.push(el);
              }
            }
            const imgRects = [...doc.querySelectorAll('img,video,canvas')]
              .filter(visible)
              .map((el) => el.getBoundingClientRect());
            const clippedRect = (el) => {
              const r = el.getBoundingClientRect();
              let left = r.left,
                top = r.top,
                right = r.right,
                bottom = r.bottom;
              let cur = el.parentElement;
              while (cur && cur !== doc.body && cur !== doc.documentElement) {
                const pcs = getComputedStyle(cur);
                if (
                  pcs.overflow === 'hidden' ||
                  pcs.overflow === 'clip' ||
                  pcs.overflowX === 'hidden' ||
                  pcs.overflowX === 'clip' ||
                  pcs.overflowX === 'auto' ||
                  pcs.overflowX === 'scroll' ||
                  pcs.overflowY === 'hidden' ||
                  pcs.overflowY === 'clip'
                ) {
                  const pr = cur.getBoundingClientRect();
                  left = Math.max(left, pr.left);
                  top = Math.max(top, pr.top);
                  right = Math.min(right, pr.right);
                  bottom = Math.min(bottom, pr.bottom);
                }
                cur = cur.parentElement;
              }
              return {
                left,
                top,
                right,
                bottom,
                width: Math.max(0, right - left),
                height: Math.max(0, bottom - top),
              };
            };
            const contrastFailures = [];
            let textOverImageCount = 0;
            const leafRects = [];
            for (const el of textNodes) {
              const cs = getComputedStyle(el),
                fg = parseColor(cs.color),
                rect = clippedRect(el);
              if (rect.width <= 1 || rect.height <= 1) continue;
              leafRects.push({ el, rect, text: el.textContent.trim().slice(0, 40) });
              const overImg =
                hasBgImg(el) ||
                imgRects.some(
                  (ir) =>
                    Math.min(rect.right, ir.right) > Math.max(rect.left, ir.left) + 4 &&
                    Math.min(rect.bottom, ir.bottom) > Math.max(rect.top, ir.top) + 4,
                );
              if (overImg) textOverImageCount++;
              if (!fg || fg[3] < 0.1) continue;
              const bg = effBg(el),
                effectiveFg = fg[3] < 0.99 ? blend(fg, bg) : fg,
                ratio = cr(effectiveFg, bg);
              const size = parseFloat(cs.fontSize) || 16,
                weight = parseInt(cs.fontWeight, 10) || 400,
                isLarge = size >= 24 || (size >= 18.66 && weight >= 700),
                min = isLarge ? 3.0 : 4.5;
              if (ratio < min && !overImg && contrastFailures.length < 8) {
                const elId = el.id ? `#${el.id}` : '';
                const elClass =
                  typeof el.className === 'string' && el.className.trim()
                    ? '.' + el.className.trim().split(/\s+/).slice(0, 2).join('.')
                    : '';
                contrastFailures.push({
                  tag: el.tagName.toLowerCase(),
                  selector: `${el.tagName.toLowerCase()}${elId || elClass}`,
                  text: el.textContent.trim().slice(0, 40),
                  ratio,
                  required: min,
                  fontSize: Math.round(size),
                  rect: {
                    x: Math.round(rect.left),
                    y: Math.round(rect.top),
                    width: Math.round(rect.width),
                    height: Math.round(rect.height),
                  },
                });
              }
            }
            let overlapCount = 0;
            const overlapSamples = [];
            for (let i = 0; i < Math.min(leafRects.length, 60); i++) {
              for (let j = i + 1; j < Math.min(leafRects.length, 60); j++) {
                const a = leafRects[i],
                  b = leafRects[j];
                if (a.el.contains(b.el) || b.el.contains(a.el)) continue;
                const ox =
                  Math.min(a.rect.right, b.rect.right) - Math.max(a.rect.left, b.rect.left);
                const oy =
                  Math.min(a.rect.bottom, b.rect.bottom) - Math.max(a.rect.top, b.rect.top);
                if (ox > 4 && oy > 4) {
                  overlapCount++;
                  if (overlapSamples.length < 5)
                    overlapSamples.push({ first: a.text, second: b.text });
                }
              }
            }
            const overflowBoxes = [];
            if (overflow && body) {
              const allEls = body.querySelectorAll('*');
              for (let i = 0; i < allEls.length && overflowBoxes.length < 6; i++) {
                const el = allEls[i];
                if (['SCRIPT', 'STYLE', 'NOSCRIPT'].includes(el.tagName) || !visible(el)) continue;
                const r = el.getBoundingClientRect();
                if (r.right > innerWidth + 2 && r.width > 10 && r.height > 4) {
                  const tag = el.tagName.toLowerCase();
                  const idPart = el.id ? `#${el.id}` : '';
                  const clsPart =
                    typeof el.className === 'string' && el.className.trim()
                      ? '.' + el.className.trim().split(/\s+/).slice(0, 2).join('.')
                      : '';
                  overflowBoxes.push({
                    selector: `${tag}${idPart || clsPart}`,
                    overflowPx: Math.round(r.right - innerWidth),
                    rect: {
                      x: Math.max(0, Math.round(r.left)),
                      y: Math.max(0, Math.round(r.top)),
                      width: Math.min(innerWidth, Math.round(r.width)),
                      height: Math.round(r.height),
                    },
                  });
                }
              }
            }
            const brokenImages = [];
            if (primary) {
              for (const img of [...doc.querySelectorAll('img')]) {
                if (brokenImages.length >= 10) break;
                const srcAttr = (img.getAttribute('src') || img.currentSrc || '').trim();
                if (!srcAttr) continue;
                if (img.complete && img.naturalWidth === 0) {
                  const r = img.getBoundingClientRect();
                  const idPart = img.id ? `#${img.id}` : '';
                  const clsPart =
                    typeof img.className === 'string' && img.className.trim()
                      ? '.' + img.className.trim().split(/\s+/).slice(0, 2).join('.')
                      : '';
                  brokenImages.push({
                    src: srcAttr.split('?')[0].slice(0, 180),
                    alt: (img.getAttribute('alt') || '').trim().slice(0, 60),
                    selector: `img${idPart || clsPart}`,
                    rect: {
                      x: Math.max(0, Math.round(r.left)),
                      y: Math.max(0, Math.round(r.top)),
                      width: Math.round(r.width),
                      height: Math.round(r.height),
                    },
                  });
                }
              }
            }
            let vitals = null;
            if (primary) {
              const observed = window.__uiWorkflowVitals || { lcpMs: null, cls: 0, shiftCount: 0 };
              let lcpMs = observed.lcpMs;
              if (lcpMs === null) {
                try {
                  const lcpEntries =
                    performance.getEntriesByType?.('largest-contentful-paint') || [];
                  const lastLcp = lcpEntries[lcpEntries.length - 1];
                  if (lastLcp && typeof lastLcp.startTime === 'number') {
                    lcpMs = Math.round(lastLcp.startTime);
                  } else {
                    const navEntries = performance.getEntriesByType?.('navigation') || [];
                    const nav = navEntries[0];
                    if (
                      nav &&
                      typeof nav.domContentLoadedEventEnd === 'number' &&
                      nav.domContentLoadedEventEnd > 0
                    ) {
                      lcpMs = Math.round(nav.domContentLoadedEventEnd);
                    }
                  }
                } catch {}
              }
              let cls = typeof observed.cls === 'number' ? observed.cls : 0;
              let shiftCount = Number(observed.shiftCount ?? 0) || 0;
              if (shiftCount === 0) {
                try {
                  const shiftEntries = performance.getEntriesByType?.('layout-shift') || [];
                  for (const entry of shiftEntries) {
                    if (!entry.hadRecentInput && typeof entry.value === 'number') {
                      cls += entry.value;
                      shiftCount += 1;
                    }
                  }
                } catch {}
              }
              vitals = {
                lcpMs,
                cls: Number(cls.toFixed(3)),
                shiftCount,
              };
            }
            let accessibility = null,
              interaction = null,
              landmarkBoxes = [];
            if (primary) {
              const landmarkCandidates = [
                ...doc.querySelectorAll(
                  'header,nav,[role="navigation"],main,[role="main"],aside,footer,h1,[role="dialog"],[data-visual-landmark]',
                ),
              ].filter((el) => visible(el) && !isIgnoredElement(el));
              landmarkBoxes = landmarkCandidates.slice(0, 16).map((el, idx) => {
                const r = el.getBoundingClientRect();
                const tag = el.tagName.toLowerCase();
                const idPart = el.id ? `#${el.id}` : '';
                const rolePart = el.getAttribute('role')
                  ? `[role="${el.getAttribute('role')}"]`
                  : '';
                const lcs = getComputedStyle(el);
                const lfg = parseColor(lcs.color);
                const lbg = effBg(el);
                const leffFg = lfg && lfg[3] < 0.99 ? blend(lfg, lbg) : lfg;
                const lContrast = leffFg ? cr(leffFg, lbg) : null;
                return {
                  key: `${tag}${idPart}${rolePart}#${idx}`,
                  tag,
                  selector: `${tag}${idPart}${rolePart}`,
                  x: Math.round(r.x),
                  y: Math.round(r.y),
                  width: Math.round(r.width),
                  height: Math.round(r.height),
                  styles: {
                    color: lcs.color || '',
                    backgroundColor: lcs.backgroundColor || '',
                    fontSize: lcs.fontSize || '',
                    fontWeight: lcs.fontWeight || '',
                    display: lcs.display || '',
                    padding: lcs.padding || '',
                    borderRadius: lcs.borderRadius || '',
                    contrastRatio: lContrast,
                  },
                };
              });
              const a11yIssues = [];
              if (!doc.title || !doc.title.trim()) a11yIssues.push('Missing document <title>.');
              const headings = [...doc.querySelectorAll('h1,h2,h3,h4,h5,h6')].filter(visible);
              const h1s = headings.filter((h) => h.tagName === 'H1');
              if (headings.length > 0 && h1s.length === 0)
                a11yIssues.push('Headings exist without a visible <h1>.');
              const landmarks = [
                ...doc.querySelectorAll('main,[role="main"],nav,[role="navigation"],header,footer'),
              ].filter(visible);
              for (const img of [...doc.querySelectorAll('img')].filter(visible)) {
                if (
                  img.getAttribute('alt') === null &&
                  img.getAttribute('aria-hidden') !== 'true' &&
                  img.getAttribute('role') !== 'presentation'
                ) {
                  a11yIssues.push('Visible <img> is missing alt attribute.');
                  break;
                }
              }
              for (const btn of [...doc.querySelectorAll('button,a[href]')].filter(visible)) {
                const label =
                  (btn.textContent || '').trim() ||
                  btn.getAttribute('aria-label') ||
                  btn.getAttribute('aria-labelledby') ||
                  btn.getAttribute('title');
                if (!label && !btn.querySelector('img[alt]:not([alt=""])')) {
                  a11yIssues.push(
                    `Interactive <${btn.tagName.toLowerCase()}> has no accessible label.`,
                  );
                  break;
                }
              }
              for (const inp of [
                ...doc.querySelectorAll('input:not([type="hidden"]),select,textarea'),
              ].filter(visible)) {
                const id = inp.id,
                  hasFor = id && doc.querySelector(`label[for="${CSS.escape(id)}"]`);
                const wrapped = inp.closest('label');
                const label =
                  inp.getAttribute('aria-label') ||
                  inp.getAttribute('aria-labelledby') ||
                  inp.getAttribute('title') ||
                  hasFor ||
                  wrapped;
                if (!label) {
                  a11yIssues.push(
                    `Form control <${inp.tagName.toLowerCase()}> has no associated label.`,
                  );
                  break;
                }
              }
              accessibility = {
                passed: a11yIssues.length === 0,
                issueCount: a11yIssues.length,
                issues: a11yIssues.slice(0, 8),
                summary: {
                  headingCount: headings.length,
                  h1Count: h1s.length,
                  landmarkCount: landmarks.length,
                  missingAltOrLabelCount: a11yIssues.length,
                },
              };
              let hasHoverRules = false,
                hasFocusVisibleRules = false,
                hasReducedMotionRules = false,
                hasDarkModeRules = false;
              const walkRules = (rules) => {
                for (const rule of rules || []) {
                  if (rule.type === CSSRule.MEDIA_RULE) {
                    const m = String(rule.conditionText || rule.media?.mediaText || '');
                    if (/prefers-reduced-motion/i.test(m)) hasReducedMotionRules = true;
                    if (/prefers-color-scheme:\s*dark/i.test(m)) hasDarkModeRules = true;
                    walkRules(rule.cssRules);
                  } else if (rule.selectorText) {
                    if (/:hover\b/.test(rule.selectorText)) hasHoverRules = true;
                    if (/:focus(?:-visible|-within)?\b/.test(rule.selectorText))
                      hasFocusVisibleRules = true;
                  }
                }
              };
              for (const sheet of [...doc.styleSheets]) {
                try {
                  walkRules(sheet.cssRules);
                } catch {}
              }
              const focusableCount = doc.querySelectorAll(
                'a[href],button:not([disabled]),input:not([disabled]):not([type="hidden"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])',
              ).length;
              interaction = {
                focusableCount,
                hasHoverRules,
                hasFocusVisibleRules,
                hasReducedMotionRules,
                hasDarkModeRules,
                tabAdvanced: false,
                focusRingVisible: false,
              };
            }
            const visibleTextSample = (body?.innerText || '').trim().slice(0, 1200);
            const visibleElementCount = body
              ? [...body.querySelectorAll('*')].slice(0, 200).filter(visible).length
              : 0;
            return {
              overflow,
              pageSignals: primary
                ? {
                    title: (doc.title || '').trim().slice(0, 140),
                    visibleTextLength: visibleTextSample.length,
                    visibleTextSample,
                    visibleElementCount,
                    hasMedia: imgRects.length > 0,
                  }
                : null,
              contrast: {
                mode,
                failureCount: contrastFailures.length,
                failures: contrastFailures,
                textOverImageCount,
                overlapCount,
                overlapSamples,
                ignoredRegionCount,
              },
              accessibility,
              interaction,
              landmarkBoxes,
              overflowBoxes,
              brokenImages,
              vitals,
            };
          },
          { mode: colorScheme, primary: name === 'desktop', ignoreList },
        );
        if (name === 'desktop' && metrics.interaction) {
          if (metrics.interaction.focusableCount > 0) {
            try {
              await page.keyboard.press('Tab');
              const tabInfo = await page.evaluate(() => {
                const a = document.activeElement;
                if (!a || a === document.body || a === document.documentElement)
                  return { advanced: false, ring: false };
                const s = getComputedStyle(a);
                return {
                  advanced: true,
                  tag: a.tagName.toLowerCase(),
                  ring:
                    (s.outlineStyle &&
                      s.outlineStyle !== 'none' &&
                      parseFloat(s.outlineWidth || '0') > 0) ||
                    (s.boxShadow && s.boxShadow !== 'none'),
                };
              });
              metrics.interaction.tabAdvanced = tabInfo.advanced;
              metrics.interaction.focusRingVisible = tabInfo.ring;
              await page.evaluate(() => document.activeElement?.blur?.());
            } catch {}
          }
          result.accessibility = metrics.accessibility;
          result.interaction = metrics.interaction;
          const axeSource = await loadAxeCoreSource();
          if (axeSource) {
            const axeStart = Date.now();
            try {
              const hasAxe = await page.evaluate(() => typeof window.axe?.run === 'function');
              if (!hasAxe) {
                await page.addScriptTag({ content: axeSource });
              }
              const axeRaw = await page.evaluate(async () => {
                if (typeof window.axe?.run !== 'function') return null;
                const res = await window.axe.run(document, {
                  runOnly: {
                    type: 'tag',
                    values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'],
                  },
                  resultTypes: ['violations'],
                });
                return (res.violations || []).slice(0, 25).map((v) => ({
                  id: String(v.id || ''),
                  impact: String(v.impact || 'moderate'),
                  help: String(v.help || '').slice(0, 180),
                  description: String(v.description || '').slice(0, 220),
                  helpUrl: String(v.helpUrl || '').slice(0, 220),
                  tags: Array.isArray(v.tags) ? v.tags.slice(0, 8) : [],
                  nodes: (v.nodes || []).slice(0, 5).map((n) => ({
                    target: Array.isArray(n.target) ? n.target.map(String).slice(0, 4) : [],
                    html: String(n.html || '').slice(0, 160),
                    failureSummary: String(n.failureSummary || '').slice(0, 200),
                  })),
                }));
              });
              const violations = Array.isArray(axeRaw) ? axeRaw : [];
              result.axe = {
                available: true,
                durationMs: Date.now() - axeStart,
                violationCount: violations.length,
                violations,
              };
            } catch (axeErr) {
              result.axe = {
                available: false,
                durationMs: Date.now() - axeStart,
                reason: String(axeErr?.message || 'axe-core execution failed').slice(0, 160),
                violations: [],
              };
            }
          } else {
            result.axe = {
              available: false,
              reason: 'optional axe-core dependency not installed',
              violations: [],
            };
          }
          result.landmarks = metrics.landmarkBoxes ?? [];
          result.runtimeHealth = summarizeRuntimeHealth({
            route: pageRoute,
            pageErrors: [...runtimePageErrorsMap.values()],
            consoleErrors: [...runtimeConsoleErrorsMap.values()],
            failedRequests: [...runtimeFailedRequestsMap.values()],
            brokenImages: (metrics.brokenImages ?? []).map((img) => ({
              ...img,
              src: sanitizeRuntimeUrl(img.src),
              route: pageRoute,
            })),
            vitals: metrics.vitals ?? null,
          });
          // Collect clickable screenshot issue pins for desktop viewport
          for (const cf of metrics.contrast?.failures ?? []) {
            if (
              cf.rect &&
              (cf.rect.width > 0 || cf.rect.height > 0) &&
              result.issuePins.length < 16
            ) {
              result.issuePins.push({
                viewport: 'desktop',
                viewportWidth: 1440,
                viewportHeight: 900,
                kind: 'contrast',
                severity: 'high',
                selector: cf.selector || cf.tag || 'text',
                label: 'Hard-to-read text contrast',
                detail: `"${cf.text}" has low contrast (${cf.ratio}:1, needs at least ${cf.required}:1).`,
                fixPrompt: `Increase the text contrast of ${cf.selector || cf.tag} ("${cf.text}") so it reaches at least ${cf.required}:1 against its background.`,
                rect: cf.rect,
              });
            }
          }
          for (const img of metrics.brokenImages ?? []) {
            if (result.issuePins.length < 16) {
              result.issuePins.push({
                viewport: 'desktop',
                viewportWidth: 1440,
                viewportHeight: 900,
                kind: 'broken-image',
                severity: 'medium',
                selector: img.selector || 'img',
                label: 'Broken image',
                detail: `Image "${img.src}" failed to load.`,
                fixPrompt: `Fix the broken image at ${img.selector || 'img'} (src="${img.src}") so it loads cleanly with valid dimensions and descriptive alt text.`,
                rect: img.rect || { x: 16, y: 16, width: 120, height: 80 },
              });
            }
          }
          for (const ob of metrics.overflowBoxes ?? []) {
            if (result.issuePins.length < 16) {
              result.issuePins.push({
                viewport: 'desktop',
                viewportWidth: 1440,
                viewportHeight: 900,
                kind: 'overflow',
                severity: 'high',
                selector: ob.selector || 'element',
                label: 'Element overflows screen',
                detail: `${ob.selector} extends ${ob.overflowPx}px past the right edge.`,
                fixPrompt: `Fix horizontal overflow on ${ob.selector} (extends ${ob.overflowPx}px past the viewport) using max-w-full, min-w-0, or responsive wrapping.`,
                rect: ob.rect,
              });
            }
          }
          const finalUrl = (() => {
            try {
              return page.url?.() || url;
            } catch {
              return url;
            }
          })();
          const hasPageSignals = Boolean(metrics.pageSignals);
          const sig = metrics.pageSignals ?? {
            title: '',
            visibleTextLength: 0,
            visibleTextSample: '',
            visibleElementCount: 0,
            hasMedia: false,
          };
          const authCheck = detectAuthWallSignal({
            requestedUrl: url,
            finalUrl,
            httpStatus: topHttpStatus,
            redirectUrl: blockedRedirectUrl,
            title: sig.title,
            bodySample: sig.visibleTextSample,
          });
          const httpError = Number.isFinite(topHttpStatus) && topHttpStatus >= 400;
          const isBlank =
            hasPageSignals &&
            !authCheck.authBlocked &&
            !httpError &&
            sig.visibleTextLength === 0 &&
            sig.visibleElementCount === 0 &&
            !sig.hasMedia &&
            (isRemoteHttps || !sig.title);
          result.pageLoad = {
            requestedUrl: url,
            finalUrl,
            httpStatus: topHttpStatus,
            title: sig.title,
            redirectedTo: blockedRedirectUrl || (finalUrl !== url ? finalUrl : null),
            authBlocked: authCheck.authBlocked,
            authReason: authCheck.authReason,
            httpError,
            isBlank,
            visibleTextLength: sig.visibleTextLength,
            visibleElementCount: sig.visibleElementCount,
            blockedAssetCount,
          };
        }
        if (name === 'mobile') {
          for (const ob of metrics.overflowBoxes ?? []) {
            if (result.issuePins.length < 24) {
              result.issuePins.push({
                viewport: 'mobile',
                viewportWidth: 390,
                viewportHeight: 844,
                kind: 'overflow',
                severity: 'high',
                selector: ob.selector || 'element',
                label: 'Element overflows mobile screen',
                detail: `${ob.selector} extends ${ob.overflowPx}px past the 390px mobile screen.`,
                fixPrompt: `Fix mobile horizontal overflow on ${ob.selector} (extends ${ob.overflowPx}px past 390px) using max-w-full, min-w-0, or responsive layout wrapping.`,
                rect: ob.rect,
              });
            }
          }
          for (const cf of metrics.contrast?.failures ?? []) {
            if (
              cf.rect &&
              (cf.rect.width > 0 || cf.rect.height > 0) &&
              result.issuePins.length < 24
            ) {
              result.issuePins.push({
                viewport: 'mobile',
                viewportWidth: 390,
                viewportHeight: 844,
                kind: 'contrast',
                severity: 'high',
                selector: cf.selector || cf.tag || 'text',
                label: 'Hard-to-read text contrast on mobile',
                detail: `"${cf.text}" has low contrast (${cf.ratio}:1, needs at least ${cf.required}:1).`,
                fixPrompt: `Increase the mobile text contrast of ${cf.selector || cf.tag} ("${cf.text}") so it reaches at least ${cf.required}:1.`,
                rect: cf.rect,
              });
            }
          }
        }
        if (name === 'desktop') result.renderedContrast = metrics.contrast;
        else if (name === 'desktop-dark' && result.renderedContrast)
          result.renderedContrast = {
            ...result.renderedContrast,
            darkFailureCount: metrics.contrast.failureCount,
            darkFailures: metrics.contrast.failures,
          };
        await page
          .evaluate(
            async ({ styleId, cssText, pauseAnimations }) => {
              if (document.fonts && document.fonts.ready) {
                await Promise.race([
                  document.fonts.ready,
                  new Promise((resolve) => setTimeout(resolve, 3000)),
                ]);
              }
              if (pauseAnimations && !document.getElementById(styleId)) {
                const style = document.createElement('style');
                style.id = styleId;
                style.textContent = cssText;
                (document.head || document.documentElement).appendChild(style);
              }
            },
            {
              styleId: ANTI_FLAKE_STYLE_ID,
              cssText: ANTI_FLAKE_CSS,
              pauseAnimations: Boolean(freezeAnimations),
            },
          )
          .catch(() => {});
        const maskLocators = [];
        for (const selector of maskList) {
          try {
            const count = await page.locator(selector).count();
            if (count > 0) maskLocators.push(page.locator(selector));
          } catch {
            // Skip invalid mask selector rather than aborting capture
          }
        }
        const screenshotPath = path.join(directory, name + '.png');
        const screenshot = await page.screenshot({
          path: screenshotPath,
          fullPage: false,
          animations: freezeAnimations ? 'disabled' : 'allow',
          caret: 'hide',
          ...(maskLocators.length > 0 ? { mask: maskLocators, maskColor: '#94a3b8' } : {}),
        });
        if (freezeAnimations) {
          await page
            .evaluate((styleId) => {
              document.getElementById(styleId)?.remove();
            }, ANTI_FLAKE_STYLE_ID)
            .catch(() => {});
        }
        result.screenshots.push({
          name,
          path: screenshotPath,
          sha256: sha256(screenshot),
          bytes: screenshot.length,
          mimeType: 'image/png',
        });
        if (name === 'desktop-motion') {
          if (styleConstraints.solidFills || styleConstraints.heavyHeading)
            result.designChecks = await page.evaluate(inspectRenderedStyles, styleConstraints);
          if (preserveList.length)
            result.preservation = await checkPreservedBehaviors(
              page,
              preserveList,
              inspectPreservation,
              signal,
            );
        }
        result.states.push({
          name,
          width,
          height,
          colorScheme,
          reducedMotion,
          overflow: metrics.overflow,
          scriptErrors: errors,
          diagnostics,
          contrastFailureCount: metrics.contrast.failureCount,
          textOverImageCount: metrics.contrast.textOverImageCount,
          overlapCount: metrics.contrast.overlapCount,
        });
        if (name === 'desktop')
          result.responsiveWidths.push({
            width: 1440,
            label: 'desktop',
            overflow: metrics.overflow,
          });
        if (name === 'mobile') {
          result.responsiveWidths.push({ width: 390, label: 'mobile', overflow: metrics.overflow });
          for (const [probeWidth, probeHeight, probeLabel] of [
            [320, 667, 'small-phone'],
            [768, 1024, 'tablet'],
          ]) {
            await page.setViewportSize({ width: probeWidth, height: probeHeight });
            const probeOverflow = await page.evaluate(
              () => document.documentElement.scrollWidth > window.innerWidth + 1,
            );
            result.responsiveWidths.push({
              width: probeWidth,
              label: probeLabel,
              overflow: probeOverflow,
            });
          }
        }
      }
      result.responsiveWidths.sort((a, b) => a.width - b.width);
    } finally {
      await activeContext?.close?.().catch(() => {});
      activeContext = null;
      signal?.removeEventListener('abort', stop);
    }
    result.durationMs = Date.now() - startedAt;
    const loadFailed = Boolean(
      result.pageLoad?.authBlocked ||
      result.pageLoad?.httpError ||
      result.pageLoad?.isBlank ||
      (result.runtimeHealth?.counts?.criticalFailedRequests ?? 0) > 0,
    );
    result.status =
      !loadFailed &&
      result.states.every((s) => !s.overflow && !s.scriptErrors) &&
      (!result.preservation || result.preservation.passed !== false) &&
      result.accessibility?.passed !== false &&
      (result.renderedContrast?.failureCount ?? 0) === 0 &&
      (result.renderedContrast?.darkFailureCount ?? 0) === 0
        ? 'passed'
        : 'failed';
    await writeLayoutReportJson(stateDir, reportPath, result);
    return {
      status: result.status,
      browserEngine,
      durationMs: result.durationMs,
      reportPath,
      states: result.states,
      responsiveWidths: result.responsiveWidths,
      accessibility: result.accessibility,
      renderedContrast: result.renderedContrast,
      interaction: result.interaction,
      preservation: result.preservation,
      landmarks: result.landmarks,
      pageLoad: result.pageLoad,
      runtimeHealth: result.runtimeHealth,
      issuePins: result.issuePins,
      motion: result.motion,
      antiFlake: result.antiFlake,
      designChecks: result.designChecks,
      darkModeTested: true,
      reducedMotionTested: true,
    };
  } catch (error) {
    if (signal?.aborted) throw error;
    const rawMsg = String(error?.message ?? '');
    const missingLib = /error while loading shared libraries:\s*([^\s:]+)/i.exec(rawMsg)?.[1];
    const reason =
      error?.code === 'BROWSER_UNAVAILABLE'
        ? rawMsg
        : missingLib
          ? `Local browser failed to launch because system library ${missingLib} is missing. On Linux, run \`npx playwright install-deps chromium\` or install Google Chrome/Edge and retry.`
          : 'Local browser checks are unavailable (install Chrome/Edge, set CHROME_PATH, or run `npx playwright install chromium`). The preview and source remain reviewable.';
    return {
      status: 'unavailable',
      browserEngine: null,
      reason,
    };
  } finally {
    if (ownsBrowser) {
      await browser?.close?.().catch(() => {});
    }
  }
}
