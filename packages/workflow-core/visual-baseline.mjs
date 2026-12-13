/**
 * Git-aware local visual baselines, read-only worktree branch diff, preview-URL diff,
 * multi-route capture, safe loopback dev-server detection, and PR Proof / HTML export.
 */
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFile as execFileCb } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import { inspectProject, sha256 } from './index.mjs';
import { inspectReactProject } from './react-vite.mjs';
import { checkReactProject } from './declared-checks.mjs';
import {
  captureLocalLayout,
  launchHeadlessBrowser,
  normalizeMaskSelectors,
  runBoundedConcurrency,
} from './layout-capture.mjs';
import { captureDraft } from './draft-preview.mjs';
import { auditUiQualityAndSecurity } from './ui-quality-security.mjs';
import { computeAuditDelta, computeLandmarkShifts, computeStyleDeltas } from './report-export.mjs';
import { comparePngVisualDiff } from './visual-diff.mjs';
import { readProjectRules } from './project-rules.mjs';
import { readBounded, readJson } from './run-files.mjs';
import { close as closeHttpServer, startStaticPreviewServer } from './studio-http.mjs';

const execFileAsync = promisify(execFileCb);

export const BASELINES_DIR_REL = '.ui-workflow/baselines';
export const LOOPBACK_DEV_PORTS = Object.freeze([3000, 5173, 4321, 3001]);
export const LOOPBACK_STORYBOOK_PORT = 6006;
export const MAX_DIFF_ROUTES = 8;
export const PR_PROOF_MARKER = '<!-- ui-workflow-pr-proof -->';

const SAFE_BASELINE_NAME_RE = /^[a-zA-Z0-9._-]{1,48}$/;
const SAFE_GIT_REF_RE = /^[A-Za-z0-9._/@~^+:-]{1,120}$/;
const ROUTE_PATH_RE = /^\/[a-zA-Z0-9/_-]{0,120}$/;
const MAX_SCREENSHOT_BYTES = 12 * 1024 * 1024;

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function sanitizeBaselineName(rawName, fallback = 'default') {
  const cleaned = String(rawName ?? '')
    .trim()
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  if (!cleaned || cleaned === '.' || cleaned === '..' || !SAFE_BASELINE_NAME_RE.test(cleaned)) {
    return fallback;
  }
  return cleaned;
}

export function validateGitRef(ref) {
  const value = String(ref ?? '').trim();
  if (
    !value ||
    value.startsWith('-') ||
    value.includes('..') ||
    value.includes('\\') ||
    !SAFE_GIT_REF_RE.test(value)
  ) {
    throw Object.assign(
      new Error(
        `Invalid Git ref "${ref}". Use a branch name, tag, or commit hash like "main" or "HEAD~1".`,
      ),
      { status: 400 },
    );
  }
  return value;
}

export function resolveRoutes({ cliRoutes = null, projectRules = null } = {}) {
  let rawList = [];
  if (typeof cliRoutes === 'string' && cliRoutes.trim()) {
    rawList = cliRoutes.split(',');
  } else if (Array.isArray(cliRoutes) && cliRoutes.length > 0) {
    rawList = cliRoutes;
  } else if (Array.isArray(projectRules?.routes) && projectRules.routes.length > 0) {
    rawList = projectRules.routes;
  } else {
    return ['/'];
  }
  const seen = new Set();
  const routes = [];
  for (const item of rawList) {
    const trimmed = String(item ?? '').trim();
    if (!trimmed) continue;
    const normalized = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
    if (!ROUTE_PATH_RE.test(normalized) || normalized.includes('..') || normalized.includes('//')) {
      throw Object.assign(
        new Error(
          `Invalid route "${item}". Routes must start with "/" and avoid ".." or query strings.`,
        ),
        { status: 400 },
      );
    }
    if (!seen.has(normalized)) {
      seen.add(normalized);
      routes.push(normalized);
      if (routes.length >= MAX_DIFF_ROUTES) break;
    }
  }
  return routes.length ? routes : ['/'];
}

export function routeKey(routePath) {
  const clean = String(routePath ?? '/').trim();
  if (clean === '/' || !clean) return 'root';
  return (
    clean
      .replace(/^\/+|\/+$/g, '')
      .replace(/[^a-zA-Z0-9_-]+/g, '_')
      .slice(0, 64) || 'root'
  );
}

function isBlockedPrivateHost(hostname) {
  const h = String(hostname ?? '')
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (h === '127.0.0.1' || h === 'localhost' || h === '::1') return false;
  if (h === '0.0.0.0' || h === '::') return true;
  if (/^127\./.test(h)) return true;
  if (/^169\.254\./.test(h)) return true;
  if (/^10\./.test(h)) return true;
  if (/^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(h)) return true;
  if (/^192\.168\./.test(h)) return true;
  if (/^172\.(?:1[6-9]|2\d|3[01])\./.test(h)) return true;
  if (/^(?:fc|fd|fe80|::ffff:)/i.test(h)) return true;
  if (/\.internal$|\.local$/i.test(h)) return true;
  return false;
}

function sanitizeProofMarkdownUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  try {
    const parsed = new URL(rawUrl.trim());
    if (!['https:', 'http:'].includes(parsed.protocol)) return null;
    if (
      parsed.protocol === 'http:' &&
      !['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname.toLowerCase())
    ) {
      return null;
    }
    return parsed.href.replace(/\(/g, '%28').replace(/\)/g, '%29').replace(/\s+/g, '');
  } catch {
    return null;
  }
}

export function validateCaptureUrl(rawUrl, { allowRemoteHttps = true } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl ?? '').trim());
  } catch {
    throw Object.assign(new Error(`Invalid URL: "${rawUrl}".`), { status: 400 });
  }
  const isLoopback = ['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname.toLowerCase());
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw Object.assign(new Error('Only http:// and https:// URLs are supported.'), {
      status: 400,
    });
  }
  if (!isLoopback) {
    if (!allowRemoteHttps || parsed.protocol !== 'https:') {
      throw Object.assign(
        new Error(
          'Remote preview URLs must use https:// (http:// is allowed only for localhost / 127.0.0.1).',
        ),
        { status: 400 },
      );
    }
    if (isBlockedPrivateHost(parsed.hostname)) {
      throw Object.assign(
        new Error(
          'Private network or link-local addresses are not permitted for remote preview checks.',
        ),
        { status: 400 },
      );
    }
  }
  return parsed.href;
}

function probeSingleLoopbackPort(port, timeoutMs = 600) {
  return new Promise((resolve) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: '/',
        method: 'GET',
        timeout: timeoutMs,
        headers: { accept: 'text/html,*/*' },
      },
      (res) => {
        res.resume();
        resolve({
          port,
          url: `http://127.0.0.1:${port}`,
          statusCode: res.statusCode ?? 0,
          ok: (res.statusCode ?? 0) >= 200 && (res.statusCode ?? 0) < 500,
        });
      },
    );
    req.on('timeout', () => {
      req.destroy();
      resolve({ port, url: `http://127.0.0.1:${port}`, statusCode: null, ok: false });
    });
    req.on('error', () => {
      resolve({ port, url: `http://127.0.0.1:${port}`, statusCode: null, ok: false });
    });
    req.end();
  });
}

/**
 * Safely probes ONLY 127.0.0.1 ports [3000, 5173, 4321, 3001] for a running local dev server.
 */
export async function detectLoopbackDevServer({
  ports = LOOPBACK_DEV_PORTS,
  includeStorybook = false,
  timeoutMs = 600,
  probeFn = probeSingleLoopbackPort,
} = {}) {
  const allowedSet = new Set(
    includeStorybook ? [...LOOPBACK_DEV_PORTS, LOOPBACK_STORYBOOK_PORT] : LOOPBACK_DEV_PORTS,
  );
  const requested = includeStorybook && ports === LOOPBACK_DEV_PORTS
    ? [...LOOPBACK_DEV_PORTS, LOOPBACK_STORYBOOK_PORT]
    : ports;
  const allowedPorts = requested.filter((p) => allowedSet.has(Number(p)));
  const results = await Promise.all(allowedPorts.map((port) => probeFn(port, timeoutMs)));
  const found = results.find((r) => r.ok) ?? null;
  return {
    found: Boolean(found),
    url: found?.url ?? null,
    port: found?.port ?? null,
    probes: results,
  };
}

async function runSafeGit(projectDir, args, timeout = 15000) {
  const { stdout } = await execFileAsync(
    'git',
    ['-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false', ...args],
    { cwd: projectDir, timeout, windowsHide: true },
  );
  return stdout.trim();
}

export async function inspectGitState(projectDir) {
  try {
    const inside = await runSafeGit(projectDir, ['rev-parse', '--is-inside-work-tree'], 4000);
    if (inside !== 'true') return { isRepo: false };
    const [branch, headSha, statusOut, branchesOut] = await Promise.all([
      runSafeGit(projectDir, ['rev-parse', '--abbrev-ref', 'HEAD'], 4000).catch(() => 'HEAD'),
      runSafeGit(projectDir, ['rev-parse', 'HEAD'], 4000).catch(() => ''),
      runSafeGit(projectDir, ['status', '--porcelain'], 4000).catch(() => ''),
      runSafeGit(projectDir, ['branch', '--format=%(refname:short)'], 4000).catch(() => ''),
    ]);
    const branches = branchesOut ? branchesOut.split(/\r?\n/).filter(Boolean) : [];
    const defaultBase = branches.includes('main')
      ? 'main'
      : branches.includes('master')
        ? 'master'
        : 'HEAD';
    return {
      isRepo: true,
      branch,
      headSha,
      dirtyCount: statusOut ? statusOut.split(/\r?\n/).filter(Boolean).length : 0,
      defaultBase,
      branches: branches.slice(0, 20),
    };
  } catch {
    return { isRepo: false };
  }
}

export function joinRouteUrl(baseUrl, routePath) {
  const base = new URL(baseUrl);
  if (!routePath || routePath === '/') return base.href;
  const trimmedBase = base.pathname.replace(/\/+$/, '');
  const trimmedRoute = routePath.startsWith('/') ? routePath : `/${routePath}`;
  base.pathname = `${trimmedBase}${trimmedRoute}` || '/';
  return base.href;
}

function formatUnavailableBrowserReason(error) {
  const rawMsg = String(error?.message ?? '');
  const missingLib = /error while loading shared libraries:\s*([^\s:]+)/i.exec(rawMsg)?.[1];
  if (error?.code === 'BROWSER_UNAVAILABLE') return rawMsg;
  if (missingLib) {
    return `Local browser failed to launch because system library ${missingLib} is missing. On Linux, run \`npx playwright install-deps chromium\` or install Google Chrome/Edge and retry.`;
  }
  return 'Local browser checks are unavailable (install Chrome/Edge, set CHROME_PATH, or run `npx playwright install chromium`). The preview and source remain reviewable.';
}

function createLazySharedBrowser({ captureFn = captureLocalLayout, launchBrowser = null } = {}) {
  const shouldPool = Boolean(launchBrowser) || captureFn === captureLocalLayout;
  let pending = null;
  let launchedBrowser = null;
  return {
    enabled: shouldPool,
    async acquire() {
      if (!shouldPool) return { browser: null, browserEngine: null, unavailable: null };
      if (!pending) {
        pending = (async () => {
          try {
            const launched = await (launchBrowser ?? launchHeadlessBrowser)({ headless: true });
            launchedBrowser = launched.browser;
            return {
              browser: launched.browser,
              browserEngine: launched.engine ?? 'shared-chromium',
              unavailable: null,
            };
          } catch (error) {
            return {
              browser: null,
              browserEngine: null,
              unavailable: {
                status: 'unavailable',
                browserEngine: null,
                reason: formatUnavailableBrowserReason(error),
              },
            };
          }
        })();
      }
      return pending;
    },
    async close() {
      const b = launchedBrowser;
      launchedBrowser = null;
      pending = null;
      await b?.close?.().catch(() => {});
    },
  };
}

/**
 * Captures one or more routes against a live URL and aggregates screenshots, contrast, a11y, and landmarks.
 * Uses a single shared Chromium instance with isolated browser contexts and bounded parallel concurrency.
 */
export async function captureMultiRouteUrl({
  baseUrl,
  routes = ['/'],
  stateDir,
  projectRules = null,
  maskSelectors = [],
  deterministic = false,
  allowRemoteHttps = false,
  concurrency = 3,
  signal,
  browser = null,
  browserEngine: providedBrowserEngine = null,
  launchBrowser = null,
  captureFn = captureLocalLayout,
}) {
  const safeBase = validateCaptureUrl(baseUrl, { allowRemoteHttps });
  const normalizedRoutes = resolveRoutes({ cliRoutes: routes, projectRules });
  const mergedMasks = normalizeMaskSelectors([
    ...(projectRules?.maskSelectors ?? []),
    ...(Array.isArray(maskSelectors) ? maskSelectors : []),
  ]);

  let sharedBrowser = browser;
  let sharedEngine = providedBrowserEngine;
  let localPool = null;

  try {
    if (!sharedBrowser && (Boolean(launchBrowser) || captureFn === captureLocalLayout)) {
      localPool = createLazySharedBrowser({ captureFn, launchBrowser });
      const acquired = await localPool.acquire();
      if (acquired.unavailable) {
        return acquired.unavailable;
      }
      sharedBrowser = acquired.browser;
      sharedEngine = acquired.browserEngine;
    }

    const rawPerRoute = await runBoundedConcurrency(
      normalizedRoutes,
      concurrency,
      async (route) => {
        const targetUrl = joinRouteUrl(safeBase, route);
        const runId = sha256(`route:${targetUrl}:${randomUUID()}`).slice(0, 24);
        const raw = await captureFn({
          url: targetUrl,
          stateDir,
          runId,
          mustPreserve: projectRules?.mustPreserve ?? [],
          interactions: projectRules?.interactions ?? [],
          ignoreSelectors: projectRules?.ignoreSelectors ?? [],
          maskSelectors: mergedMasks,
          deterministic: Boolean(deterministic),
          ...(signal ? { signal } : {}),
          ...(sharedBrowser ? { browser: sharedBrowser, browserEngine: sharedEngine } : {}),
        });
        if (raw?.status === 'unavailable') {
          return { route, targetUrl, unavailable: raw };
        }
        const hydrated = raw?.reportPath
          ? { ...raw, ...(await readJson(raw.reportPath).catch(() => ({}))) }
          : raw;
        return { route, targetUrl, hydrated, unavailable: null };
      },
      { signal },
    );

    const unavailableEntry = rawPerRoute.find((entry) => entry?.unavailable);
    if (unavailableEntry) {
      return unavailableEntry.unavailable;
    }

    const perRoute = [];
    const allScreenshots = [];
    const allLandmarks = [];
    const allStates = [];
    const allContrastFailures = [];
    const allPageLoads = [];
    const allPageErrors = [];
    const allConsoleErrors = [];
    const allFailedRequests = [];
    const allBrokenImages = [];
    const allIssuePins = [];
    let maxLcpMs = null;
    let maxCls = null;
    let totalShiftCount = 0;
    let darkFailureCount = 0;
    let totalOverlap = 0;
    let browserEngine = sharedEngine ?? null;
    const a11yIssues = [];

    for (const { route, targetUrl, hydrated } of rawPerRoute) {
      browserEngine = hydrated.browserEngine ?? browserEngine;
      if (hydrated.pageLoad) {
        allPageLoads.push({ route, url: targetUrl, ...hydrated.pageLoad });
      }
      if (hydrated.runtimeHealth) {
        const rh = hydrated.runtimeHealth;
        for (const pe of rh.pageErrors ?? []) {
          if (allPageErrors.length < 10) allPageErrors.push({ ...pe, route });
        }
        for (const ce of rh.consoleErrors ?? []) {
          if (allConsoleErrors.length < 10) allConsoleErrors.push({ ...ce, route });
        }
        for (const fr of rh.failedRequests ?? []) {
          if (allFailedRequests.length < 16) allFailedRequests.push({ ...fr, route });
        }
        for (const bi of rh.brokenImages ?? []) {
          if (allBrokenImages.length < 16) allBrokenImages.push({ ...bi, route });
        }
        if (typeof rh.vitals?.lcpMs === 'number') {
          maxLcpMs = maxLcpMs === null ? rh.vitals.lcpMs : Math.max(maxLcpMs, rh.vitals.lcpMs);
        }
        if (typeof rh.vitals?.cls === 'number') {
          maxCls = maxCls === null ? rh.vitals.cls : Math.max(maxCls, rh.vitals.cls);
        }
        totalShiftCount += Number(rh.vitals?.shiftCount ?? 0) || 0;
      }
      if (Array.isArray(hydrated.issuePins) && hydrated.issuePins.length) {
        for (const pin of hydrated.issuePins) {
          if (allIssuePins.length < 32) {
            allIssuePins.push({
              ...pin,
              route,
              viewport:
                normalizedRoutes.length === 1 ? pin.viewport : `${routeKey(route)}__${pin.viewport}`,
            });
          }
        }
      }
      const rKey = routeKey(route);
      const routeShots = (hydrated.screenshots ?? []).map((shot) => ({
        ...shot,
        route,
        routeKey: rKey,
        viewportName: shot.name,
        name: normalizedRoutes.length === 1 ? shot.name : `${rKey}__${shot.name}`,
      }));
      allScreenshots.push(...routeShots);
      const routeLandmarks = (hydrated.landmarks ?? []).map((lm) => ({
        ...lm,
        route,
        selector: normalizedRoutes.length === 1 ? lm.selector : `${route} ${lm.selector}`,
      }));
      allLandmarks.push(...routeLandmarks);
      for (const st of hydrated.states ?? []) {
        allStates.push({ ...st, route });
      }
      if (hydrated.renderedContrast?.failures?.length) {
        allContrastFailures.push(
          ...hydrated.renderedContrast.failures.map((f) => ({ ...f, route })),
        );
      }
      darkFailureCount += hydrated.renderedContrast?.darkFailureCount ?? 0;
      totalOverlap += hydrated.renderedContrast?.overlapCount ?? 0;
      if (hydrated.accessibility?.issues?.length) {
        for (const issue of hydrated.accessibility.issues) {
          a11yIssues.push(normalizedRoutes.length === 1 ? issue : `[${route}] ${issue}`);
        }
      }
      perRoute.push({
        route,
        routeKey: rKey,
        url: targetUrl,
        screenshots: routeShots,
        landmarks: routeLandmarks,
        states: hydrated.states ?? [],
        accessibility: hydrated.accessibility ?? null,
        renderedContrast: hydrated.renderedContrast ?? null,
        pageLoad: hydrated.pageLoad ?? null,
        runtimeHealth: hydrated.runtimeHealth ?? null,
        issuePins: hydrated.issuePins ?? [],
      });
    }

    const worstPageLoad =
      allPageLoads.find((p) => p.authBlocked) ??
      allPageLoads.find((p) => p.httpError) ??
      allPageLoads.find((p) => p.isBlank) ??
      allPageLoads[0] ??
      null;

    const criticalFailedRequests = allFailedRequests.filter((r) => Boolean(r.critical));
    const aggregatedRuntimeHealth = {
      route: normalizedRoutes.join(', '),
      status:
        allPageErrors.length > 0 || criticalFailedRequests.length > 0
          ? 'failed'
          : allBrokenImages.length > 0 ||
              allFailedRequests.length > 0 ||
              allConsoleErrors.length > 0 ||
              (maxLcpMs !== null && maxLcpMs > 2500) ||
              (maxCls !== null && maxCls > 0.1)
            ? 'warning'
            : 'passed',
      pageErrors: allPageErrors,
      consoleErrors: allConsoleErrors,
      failedRequests: allFailedRequests,
      brokenImages: allBrokenImages,
      vitals: {
        lcpMs: maxLcpMs,
        cls: maxCls,
        shiftCount: totalShiftCount,
        slowLcp: maxLcpMs !== null && maxLcpMs > 2500,
        highCls: maxCls !== null && maxCls > 0.1,
      },
      counts: {
        pageErrors: allPageErrors.length,
        consoleErrors: allConsoleErrors.length,
        failedRequests: allFailedRequests.length,
        criticalFailedRequests: criticalFailedRequests.length,
        brokenImages: allBrokenImages.length,
      },
    };

    return {
      status:
        (worstPageLoad &&
          (worstPageLoad.authBlocked || worstPageLoad.httpError || worstPageLoad.isBlank)) ||
        aggregatedRuntimeHealth.status === 'failed'
          ? 'failed'
          : 'passed',
      browserEngine,
      routes: normalizedRoutes,
      perRoute,
      screenshots: allScreenshots,
      landmarks: allLandmarks,
      states: allStates,
      pageLoad: worstPageLoad,
      pageLoads: allPageLoads,
      runtimeHealth: aggregatedRuntimeHealth,
      issuePins: allIssuePins,
      responsiveWidths: perRoute[0]?.states?.map((s) => s.width) ?? [],
      darkModeTested: true,
      reducedMotionTested: true,
      accessibility: {
        passed: a11yIssues.length === 0,
        issueCount: a11yIssues.length,
        issues: a11yIssues.slice(0, 12),
      },
      renderedContrast: {
        mode: 'light+dark',
        failureCount: allContrastFailures.length,
        darkFailureCount,
        overlapCount: totalOverlap,
        failures: allContrastFailures.slice(0, 12),
      },
    };
  } finally {
    await localPool?.close?.();
  }
}

export async function linkProjectNodeModulesIntoWorktree(projectDir, worktreeDir) {
  if (!projectDir || !worktreeDir) return null;
  const mainNodeModules = path.join(projectDir, 'node_modules');
  const worktreeNodeModules = path.join(worktreeDir, 'node_modules');
  try {
    const mainStat = await fs.stat(mainNodeModules);
    if (!mainStat.isDirectory()) return null;
  } catch {
    return null;
  }
  try {
    await fs.lstat(worktreeNodeModules);
    return null; // Already exists in worktree
  } catch {
    // Expected: worktree does not have gitignored node_modules
  }
  try {
    const realMainModules = await fs.realpath(mainNodeModules);
    await fs.symlink(
      realMainModules,
      worktreeNodeModules,
      process.platform === 'win32' ? 'junction' : 'dir',
    );
    return worktreeNodeModules;
  } catch {
    return null;
  }
}

export async function unlinkWorktreeNodeModules(linkPath) {
  if (!linkPath) return false;
  try {
    const st = await fs.lstat(linkPath);
    if (st.isSymbolicLink()) {
      await fs.unlink(linkPath);
      return true;
    }
  } catch {
    // Already removed or absent
  }
  return false;
}

/**
 * Captures a project directory (static or trusted React/Next build) or a URL across routes, plus static audit.
 */
async function captureSnapshot({
  projectDir = null,
  dependencyProject = null,
  url = null,
  routes = null,
  render = false,
  trustBuild = false,
  includeDirs = [],
  maskSelectors = [],
  deterministic = false,
  stateDir,
  allowRemoteHttps = false,
  concurrency = 3,
  signal,
  sharedBrowserPool = null,
  captureFn = captureLocalLayout,
}) {
  const projectRules = projectDir
    ? ((await readProjectRules(projectDir).catch(() => null))?.rules ?? null)
    : null;
  const mergedMasks = normalizeMaskSelectors([
    ...(projectRules?.maskSelectors ?? []),
    ...(Array.isArray(maskSelectors) ? maskSelectors : []),
  ]);
  const resolvedRoutes = resolveRoutes({ cliRoutes: routes, projectRules });
  let effectiveUrl = url;
  let devServerAutoDetected = false;

  if (effectiveUrl === 'auto') {
    const probed = await detectLoopbackDevServer();
    if (!probed.found || !probed.url) {
      throw Object.assign(
        new Error(
          `No local dev server detected on 127.0.0.1 ports ${LOOPBACK_DEV_PORTS.join(', ')}. Start your dev server or pass --url http://127.0.0.1:<port>.`,
        ),
        { status: 400 },
      );
    }
    effectiveUrl = probed.url;
    devServerAutoDetected = true;
  }

  const acquirePooledBrowser = async () => {
    if (!sharedBrowserPool?.enabled) return { browser: null, browserEngine: null, unavailable: null };
    return sharedBrowserPool.acquire();
  };

  let layoutReport = null;
  let previewSrv = null;
  try {
    if (effectiveUrl) {
      const pooled = await acquirePooledBrowser();
      layoutReport = pooled.unavailable
        ? pooled.unavailable
        : await captureMultiRouteUrl({
            baseUrl: effectiveUrl,
            routes: resolvedRoutes,
            stateDir,
            projectRules,
            maskSelectors: mergedMasks,
            deterministic,
            allowRemoteHttps,
            concurrency,
            signal,
            browser: pooled.browser,
            browserEngine: pooled.browserEngine,
            captureFn,
          });
    } else if (render && projectDir) {
      const hasPkg = await fs.access(path.join(projectDir, 'package.json')).then(
        () => true,
        () => false,
      );
      if (!hasPkg) {
        const inspected = await inspectProject(projectDir);
        const pooled = await acquirePooledBrowser();
        if (pooled.unavailable) {
          layoutReport = pooled.unavailable;
        } else if (resolvedRoutes.length === 1 && resolvedRoutes[0] === '/') {
          const raw = await captureDraft({
            root: inspected.root,
            stateDir,
            runId: sha256(`snap-static-${randomUUID()}`).slice(0, 24),
            mustPreserve: projectRules?.mustPreserve ?? [],
            interactions: projectRules?.interactions ?? [],
            ignoreSelectors: projectRules?.ignoreSelectors ?? [],
            maskSelectors: mergedMasks,
            deterministic,
            signal,
            browser: pooled.browser,
            browserEngine: pooled.browserEngine,
            captureFn,
          });
          layoutReport = raw?.reportPath
            ? { ...raw, ...(await readJson(raw.reportPath).catch(() => ({}))), routes: ['/'] }
            : { ...raw, routes: ['/'] };
        } else {
          const realRoot = await fs.realpath(inspected.root);
          const started = await startStaticPreviewServer({
            currentServer: null,
            root: realRoot,
            files: inspected.files.map((f) => ({ path: f.path, sha256: f.sha256 })),
            frameAncestorsOrigin: 'http://127.0.0.1',
            allowSameOrigin: true,
          });
          previewSrv = started.server;
          layoutReport = await captureMultiRouteUrl({
            baseUrl: started.url,
            routes: resolvedRoutes,
            stateDir,
            projectRules,
            maskSelectors: mergedMasks,
            deterministic,
            allowRemoteHttps: false,
            concurrency,
            signal,
            browser: pooled.browser,
            browserEngine: pooled.browserEngine,
            captureFn,
          });
        }
      } else if (trustBuild) {
        const inventory = await inspectReactProject(projectDir, {
          editablePaths: [],
          createPaths: [],
        });
        const fingerprint = sha256(JSON.stringify(inventory.files.map((f) => [f.path, f.sha256])));
        const checked = await checkReactProject({
          project: projectDir,
          dependencyProject: dependencyProject || projectDir,
          stateDir,
          expectedFingerprint: fingerprint,
          approved: true,
        });
        if (checked.status === 'passed' && checked.built?.path) {
          const pooled = await acquirePooledBrowser();
          if (pooled.unavailable) {
            layoutReport = pooled.unavailable;
          } else {
            const builtInv = await inspectProject(checked.built.path);
            const realRoot = await fs.realpath(checked.built.path);
            const started = await startStaticPreviewServer({
              currentServer: null,
              root: realRoot,
              files: builtInv.files.map((f) => ({ path: f.path, sha256: f.sha256 })),
              frameAncestorsOrigin: 'http://127.0.0.1',
              allowSameOrigin: true,
              allowLocalData: Boolean(inventory.projectMetadata?.framework?.startsWith('nextjs-')),
            });
            previewSrv = started.server;
            layoutReport = await captureMultiRouteUrl({
              baseUrl: started.url,
              routes: resolvedRoutes,
              stateDir,
              projectRules,
              maskSelectors: mergedMasks,
              deterministic,
              allowRemoteHttps: false,
              concurrency,
              signal,
              browser: pooled.browser,
              browserEngine: pooled.browserEngine,
              captureFn,
            });
          }
        }
      }
    }
  } finally {
    if (previewSrv) await closeHttpServer(previewSrv).catch(() => {});
  }

  const browserUnavailable = Boolean(layoutReport && layoutReport.status === 'unavailable');
  const browserFallbackHint = browserUnavailable
    ? 'Static check completed cleanly. To unlock live screenshots using your installed Chrome, Edge, or Chromium, run: npm i -g playwright'
    : null;

  let report;
  if (projectDir) {
    report = await auditUiQualityAndSecurity({
      projectDir,
      includeDirs,
      layoutReport: browserUnavailable ? null : layoutReport,
    });
  } else {
    if (browserUnavailable) {
      throw Object.assign(
        new Error(
          'Live URL visual diff requires Playwright. Run `npm i -g playwright` to unlock screenshots using your installed Chrome, Edge, or Chromium.',
        ),
        { status: 400, code: 'BROWSER_UNAVAILABLE' },
      );
    }
    // Pure URL-vs-URL comparison without a local source folder
    const pageLoad = layoutReport?.pageLoad ?? null;
    const loadFindings = [];
    if (pageLoad?.authBlocked) {
      loadFindings.push({
        id: 'URL-AUTH-BLOCKED',
        code: 'PAGE_AUTH_PROTECTED',
        severity: 'critical',
        category: 'availability',
        path: null,
        line: null,
        viewport: pageLoad.route || 'desktop',
        message:
          pageLoad.authReason ||
          'This URL requires a login before the page can load, so the app could not be inspected.',
        action:
          'Use a public live URL (such as https://<project>.vercel.app), compare your running local app against your live site, or disable Deployment Protection for previews.',
      });
    } else if (pageLoad?.httpError) {
      loadFindings.push({
        id: 'URL-HTTP-ERROR',
        code: 'PAGE_HTTP_ERROR',
        severity: 'high',
        category: 'availability',
        path: null,
        line: null,
        viewport: pageLoad.route || 'desktop',
        message: `The page returned HTTP ${pageLoad.httpStatus} instead of loading normally.`,
        action: `Check that ${pageLoad.requestedUrl || effectiveUrl} is deployed and returns HTTP 200.`,
      });
    } else if (pageLoad?.isBlank) {
      loadFindings.push({
        id: 'URL-BLANK-PAGE',
        code: 'PAGE_EMPTY_RENDER',
        severity: 'high',
        category: 'availability',
        path: null,
        line: null,
        viewport: pageLoad.route || 'desktop',
        message: 'The page rendered completely blank with no visible text or elements.',
        action:
          'Check browser console errors, client-side routing, or missing build assets on this URL.',
      });
    }

    const contrastFails = layoutReport?.renderedContrast?.failures ?? [];
    const a11yIssues = layoutReport?.accessibility?.issues ?? [];
    const overflowStates = (layoutReport?.states ?? []).filter((s) => s.overflow);
    const scriptErrorStates = (layoutReport?.states ?? []).filter((s) => (s.scriptErrors ?? 0) > 0);
    const craftFindings = [
      ...loadFindings,
      ...scriptErrorStates.map((st, i) => ({
        id: `URL-SCRIPT-${i}`,
        code: 'RENDERED_PAGE_ERROR',
        severity: 'high',
        category: 'runtime',
        path: null,
        line: null,
        viewport: `${st.name} (${st.width}px)`,
        message: `Page script error on ${st.name}: ${(st.diagnostics?.[0] || `${st.scriptErrors} runtime error(s)`).slice(0, 140)}`,
        action: 'Fix the uncaught browser JavaScript error on this page.',
      })),
      ...contrastFails.map((f, i) => ({
        id: `URL-CONTRAST-${i}`,
        code: 'RENDERED_CONTRAST_FAILURE',
        severity: 'medium',
        category: 'accessibility',
        path: null,
        line: null,
        viewport: f.route || 'desktop',
        message: `Low contrast (${f.ratio}:1 < ${f.required}:1) on <${f.tag}> "${f.text}".`,
        action: `Increase contrast ratio on <${f.tag}> "${f.text}" to at least ${f.required}:1.`,
      })),
      ...a11yIssues.map((msg, i) => ({
        id: `URL-A11Y-${i}`,
        code: 'RENDERED_A11Y_ISSUE',
        severity: 'medium',
        category: 'accessibility',
        path: null,
        line: null,
        viewport: 'desktop',
        message: msg,
        action: `Fix rendered accessibility issue: ${msg}`,
      })),
      ...overflowStates.map((st, i) => ({
        id: `URL-OVERFLOW-${i}`,
        code: 'HORIZONTAL_OVERFLOW',
        severity: 'high',
        category: 'layout',
        path: null,
        line: null,
        viewport: `${st.name} (${st.width}px)`,
        message: `Horizontal overflow detected at ${st.name} (${st.width}px${st.route ? ` on ${st.route}` : ''}).`,
        action: `Prevent horizontal overflow at ${st.width}px viewport width.`,
      })),
    ];
    const pageBlockedOrEmpty = loadFindings.length > 0;
    const penalty =
      overflowStates.length * 12 +
      scriptErrorStates.length * 12 +
      contrastFails.length * 5 +
      a11yIssues.length * 4;
    const score = pageBlockedOrEmpty ? 0 : Math.max(0, Math.min(100, 100 - penalty));
    const reportStatus =
      pageBlockedOrEmpty || overflowStates.length > 0 || scriptErrorStates.length > 0
        ? 'failed'
        : craftFindings.length > 0
          ? 'warning'
          : 'passed';
    report = {
      version: '1.0',
      status: reportStatus,
      score,
      pageLoad,
      summary: {
        framework: 'live-url',
        filesAudited: 0,
        renderChecked: Boolean(layoutReport && layoutReport.status !== 'unavailable'),
        pageLoadBlocked: pageBlockedOrEmpty,
        securityFindings: 0,
        craftFindings: craftFindings.length,
        totalFindings: craftFindings.length,
      },
      security: { status: 'passed', findings: [] },
      craft: {
        status: reportStatus,
        findings: craftFindings,
      },
      repairHints: craftFindings.map((f) => ({
        code: f.code,
        severity: f.severity,
        path: f.path,
        line: f.line,
        hint: f.action,
      })),
      landmarks: layoutReport?.landmarks ?? [],
      runtimeHealth: layoutReport?.runtimeHealth ?? null,
      issuePins: layoutReport?.issuePins ?? [],
    };
  }

  return {
    report: {
      ...report,
      pageLoad: layoutReport?.pageLoad ?? report?.pageLoad ?? null,
      landmarks: layoutReport?.landmarks ?? report?.landmarks ?? [],
      runtimeHealth: layoutReport?.runtimeHealth ?? report?.runtimeHealth ?? null,
      issuePins: layoutReport?.issuePins ?? report?.issuePins ?? [],
    },
    layoutReport,
    pageLoad: layoutReport?.pageLoad ?? null,
    runtimeHealth: layoutReport?.runtimeHealth ?? null,
    issuePins: layoutReport?.issuePins ?? [],
    browserUnavailable,
    browserFallbackHint,
    routes: resolvedRoutes,
    effectiveUrl,
    devServerAutoDetected,
    screenshots: layoutReport?.screenshots ?? [],
    landmarks: layoutReport?.landmarks ?? [],
  };
}

/**
 * Captures and persists a local visual & audit baseline inside `<project>/.ui-workflow/baselines/<name>/`.
 */
export async function saveVisualBaseline({
  projectDir,
  name = null,
  url = null,
  routes = null,
  render = true,
  trustBuild = false,
  includeDirs = [],
  maskSelectors = [],
  deterministic = false,
  stateDir = null,
  captureFn = captureLocalLayout,
}) {
  const absProject = path.resolve(projectDir);
  const git = await inspectGitState(absProject);
  const baselineName = sanitizeBaselineName(name || (git.isRepo ? git.branch : 'default'));
  const tempState = stateDir
    ? path.resolve(stateDir)
    : await fs.mkdtemp(path.join(os.tmpdir(), 'ui-workflow-base-'));
  const ownTemp = !stateDir;
  try {
    if (stateDir) await fs.mkdir(tempState, { recursive: true });
    const snapshot = await captureSnapshot({
      projectDir: absProject,
      url,
      routes,
      render,
      trustBuild,
      includeDirs,
      maskSelectors,
      deterministic,
      stateDir: tempState,
      allowRemoteHttps: Boolean(url && url !== 'auto'),
      captureFn,
    });

    const baselineDir = path.join(absProject, BASELINES_DIR_REL, baselineName);
    const shotsDir = path.join(baselineDir, 'screenshots');
    await fs.rm(shotsDir, { recursive: true, force: true }).catch(() => {});
    await fs.mkdir(shotsDir, { recursive: true });

    const savedShots = [];
    for (const shot of snapshot.screenshots) {
      if (!shot?.path || !shot?.name) continue;
      try {
        const bytes = await readBounded(shot.path, MAX_SCREENSHOT_BYTES);
        const safeName = String(shot.name).replace(/[^a-zA-Z0-9._-]/g, '_');
        const relFile = `screenshots/${safeName}.png`;
        await fs.writeFile(path.join(baselineDir, relFile), bytes);
        savedShots.push({
          name: shot.name,
          route: shot.route ?? '/',
          viewportName: shot.viewportName ?? shot.name,
          relativePath: relFile,
          sha256: sha256(bytes),
          bytes: bytes.length,
        });
      } catch {
        // Skip unreadable shot
      }
    }

    const manifest = {
      version: 1,
      name: baselineName,
      createdAt: new Date().toISOString(),
      gitBranch: git.isRepo ? git.branch : null,
      gitHeadSha: git.isRepo ? git.headSha : null,
      routes: snapshot.routes,
      url: snapshot.effectiveUrl ?? null,
      browserEngine: snapshot.layoutReport?.browserEngine ?? null,
      score: snapshot.report.score,
      status: snapshot.report.status,
      landmarks: snapshot.landmarks,
      screenshots: savedShots,
      report: snapshot.report,
    };
    const manifestPath = path.join(baselineDir, 'baseline.json');
    await fs.writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

    return {
      saved: true,
      name: baselineName,
      baselineDir,
      manifestPath,
      score: manifest.score,
      status: manifest.status,
      routes: manifest.routes,
      screenshotsCount: savedShots.length,
      landmarksCount: manifest.landmarks.length,
      createdAt: manifest.createdAt,
      gitBranch: manifest.gitBranch,
      gitHeadSha: manifest.gitHeadSha,
    };
  } finally {
    if (ownTemp) await fs.rm(tempState, { recursive: true, force: true }).catch(() => {});
  }
}

export async function listVisualBaselines({ projectDir }) {
  const absProject = path.resolve(projectDir);
  const rootDir = path.join(absProject, BASELINES_DIR_REL);
  let entries = [];
  try {
    entries = await fs.readdir(rootDir, { withFileTypes: true });
  } catch {
    return [];
  }
  const items = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || !SAFE_BASELINE_NAME_RE.test(entry.name)) continue;
    const manifestPath = path.join(rootDir, entry.name, 'baseline.json');
    try {
      const data = await readJson(manifestPath);
      items.push({
        name: entry.name,
        createdAt: data.createdAt ?? null,
        score: data.score ?? null,
        status: data.status ?? 'unknown',
        routes: data.routes ?? ['/'],
        screenshotsCount: Array.isArray(data.screenshots) ? data.screenshots.length : 0,
        gitBranch: data.gitBranch ?? null,
        gitHeadSha: data.gitHeadSha ?? null,
        baselineDir: path.join(rootDir, entry.name),
      });
    } catch {
      // Skip malformed baseline
    }
  }
  items.sort((a, b) => String(b.createdAt ?? '').localeCompare(String(a.createdAt ?? '')));
  return items;
}

export async function loadVisualBaseline({ projectDir, name = 'default' }) {
  const absProject = path.resolve(projectDir);
  const safeName = sanitizeBaselineName(name);
  const baselineDir = path.join(absProject, BASELINES_DIR_REL, safeName);
  const manifestPath = path.join(baselineDir, 'baseline.json');
  const data = await readJson(manifestPath);
  const screenshots = (data.screenshots ?? []).map((s) => ({
    ...s,
    path: path.join(baselineDir, s.relativePath),
  }));
  return {
    ...data,
    baselineDir,
    screenshots,
  };
}

export function buildAiFixPromptFromDiff(diffResult) {
  const newOnly = diffResult.newOnly !== false;
  const lines = [
    `Fix the ${newOnly ? 'new ' : ''}UI quality and visual issues found in ${diffResult.projectLabel || 'this project'}:`,
    `Compared: ${diffResult.comparisonLabel} (Score: ${diffResult.delta.beforeScore} -> ${diffResult.delta.afterScore}, max visual change: ${diffResult.visualDiff.maxMismatchPercentage}%).`,
    '',
  ];
  const introduced = diffResult.delta.introduced ?? [];
  if (introduced.length > 0) {
    lines.push('New issues in this PR to fix first:');
    const seenKeys = new Set();
    let shown = 0;
    for (const item of introduced) {
      const key = `${item.code}::${item.location}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
      const detail = item.action || item.message;
      lines.push(
        `- [${String(item.severity ?? 'medium').toUpperCase()}] ${item.code} at ${item.location}${detail ? ` — ${detail}` : ''}`,
      );
      if (++shown >= 12) break;
    }
    lines.push('');
  }
  if (!newOnly) {
    const hints = diffResult.afterReport?.repairHints ?? [];
    if (hints.length > 0) {
      lines.push('All remaining repair hints:');
      for (const h of hints.slice(0, 12)) {
        const loc = h.path ? `${h.path}${h.line ? `:${h.line}` : ''}` : 'project';
        lines.push(`- [${h.severity}] ${h.code} (${loc}): ${h.hint}`);
      }
      lines.push('');
    }
  }
  const shifts = diffResult.delta.layoutShifts ?? [];
  if (shifts.length > 0) {
    lines.push('Layout shifts detected:');
    for (const s of shifts.slice(0, 8)) {
      lines.push(`- ${s.cssHint || s.summary}`);
    }
    lines.push('');
  }
  const styleDeltas = (diffResult.delta.styleDeltas ?? []).filter(
    (d) => Array.isArray(d.styleChanges) && d.styleChanges.length > 0,
  );
  if (styleDeltas.length > 0) {
    lines.push('DOM & computed-style changes (apply exact CSS fixes):');
    for (const d of styleDeltas.slice(0, 8)) {
      const changeSummary = d.styleChanges
        .slice(0, 4)
        .map((c) => `${c.property}: ${c.before} -> ${c.after}`)
        .join(', ');
      lines.push(`- ${d.selector}: ${changeSummary}${d.cssHint ? ` (${d.cssHint})` : ''}`);
    }
    lines.push('');
  }
  const changedShots = (diffResult.visualDiff.viewports ?? []).filter(
    (v) => (v.mismatchPercentage ?? 0) > 0,
  );
  if (changedShots.length > 0) {
    lines.push('Changed visual captures:');
    for (const v of changedShots.slice(0, 8)) {
      lines.push(
        `- ${v.name}: ${v.mismatchPercentage}% visual change across ${v.boundingBoxes.length} area(s).`,
      );
    }
    lines.push('');
  }
  const hasAnything =
    introduced.length > 0 ||
    (!newOnly && (diffResult.afterReport?.repairHints?.length ?? 0) > 0) ||
    shifts.length > 0 ||
    styleDeltas.length > 0 ||
    changedShots.length > 0;
  if (!hasAnything) {
    lines.push(
      'No new issues found in this PR. All checked pages and visual/accessibility/security rules match or improved.',
    );
  } else {
    lines.push(
      'Keep existing behavior intact, preserve keyboard navigation and text contrast (>= 4.5:1), and re-run the check after editing.',
    );
  }
  return lines.join('\n').trim();
}

export function formatPrProofMarkdown(diffResult) {
  const { delta, visualDiff } = diffResult;
  const newOnly = diffResult.newOnly !== false;
  const scoreSign = delta.scoreDelta >= 0 ? '+' : '';
  const statusLabel = diffResult.passed ? 'Passed' : 'Needs review';
  const lines = [
    PR_PROOF_MARKER,
    `### UI Check Summary — ${statusLabel}`,
    '',
    `**Compared**: ${diffResult.comparisonLabel} · **Pages**: \`${diffResult.routes.join(', ')}\``,
  ];

  const proofLinks = [];
  const safeBaseUrl = sanitizeProofMarkdownUrl(diffResult.baseUrl);
  const safeAfterUrl = sanitizeProofMarkdownUrl(diffResult.afterUrl);
  const safeProofUrl = sanitizeProofMarkdownUrl(diffResult.proofUrl);
  if (safeBaseUrl) proofLinks.push(`[Before preview](${safeBaseUrl})`);
  if (safeAfterUrl) proofLinks.push(`[After preview](${safeAfterUrl})`);
  if (safeProofUrl) proofLinks.push(`[Interactive Before/After report](${safeProofUrl})`);
  else if (diffResult.exportedReport?.htmlPath) {
    proofLinks.push('Interactive Before/After report (`diff-report.html` uploaded as CI artifact)');
  }
  if (proofLinks.length > 0) {
    lines.push(`**Proof links**: ${proofLinks.join(' · ')}`);
  }

  lines.push(
    '',
    '| Check | Before | After | Change |',
    '| --- | ---: | ---: | ---: |',
    `| Quality & security score | ${delta.beforeScore}/100 | **${delta.afterScore}/100** | **${scoreSign}${delta.scoreDelta}** |`,
    `| New issues in this PR | — | **${delta.introducedCount}** | ${delta.introducedCount === 0 ? '0' : `+${delta.introducedCount}`} |`,
    `| Fixed existing issues | — | ${delta.resolvedCount} | ${delta.resolvedCount > 0 ? `-${delta.resolvedCount}` : '0'} |`,
    `| Unchanged older issues | ${delta.remainingCount} | ${delta.remainingCount} | 0 |`,
    `| Visual changes | — | ${visualDiff.maxMismatchPercentage}% | ${visualDiff.totalBoundingBoxes} area(s)${visualDiff.retried ? ' (confirmed on retry)' : ''} |`,
  );

  if (delta.resolvedCount > 0) {
    lines.push('', `Fixed **${delta.resolvedCount}** existing issue(s) in this PR.`);
  }

  if (delta.introduced.length > 0) {
    lines.push('', `#### New issues in this PR (${delta.introducedCount})`, '');
    for (const f of delta.introduced.slice(0, 12)) {
      const detail = f.message || f.action;
      lines.push(
        `- **[${f.severity}] \`${f.code}\`** at \`${f.location}\`${detail ? ` — ${detail}` : ''}`,
      );
    }
  } else {
    lines.push('', 'No new visual, accessibility, or security issues found in this PR.');
  }

  if (visualDiff.viewports.length > 0) {
    lines.push(
      '',
      '#### Visual changes by page & screen size',
      '',
      '| Capture | Visual change | Changed areas | Status |',
      '| --- | ---: | ---: | --- |',
    );
    for (const vp of visualDiff.viewports) {
      const pct = vp.mismatchPercentage ?? 0;
      const st = vp.identical
        ? 'No change'
        : pct <= visualDiff.threshold * 100
          ? 'Minor change'
          : 'Changed';
      lines.push(`| \`${vp.name}\` | ${pct}% | ${vp.boundingBoxes.length} | ${st} |`);
    }
  }

  if (delta.layoutShifts?.length) {
    lines.push('', '#### Layout shifts', '');
    for (const s of delta.layoutShifts.slice(0, 8)) {
      lines.push(`- \`${s.selector}\`: ${s.summary}`);
    }
  }
  const styleOnlyDeltas = (delta.styleDeltas ?? []).filter(
    (d) => Array.isArray(d.styleChanges) && d.styleChanges.length > 0,
  );
  if (styleOnlyDeltas.length) {
    lines.push('', '#### Computed-style changes', '');
    for (const d of styleOnlyDeltas.slice(0, 8)) {
      const summary = d.styleChanges
        .slice(0, 3)
        .map((c) => `\`${c.property}\`: ${c.before} → ${c.after}`)
        .join(', ');
      lines.push(`- \`${d.selector}\`: ${summary}`);
    }
  }

  if (delta.resolved.length > 0) {
    lines.push(
      '',
      '<details>',
      `<summary>Fixed ${delta.resolvedCount} existing issue(s)</summary>`,
      '',
    );
    for (const f of delta.resolved.slice(0, 12)) {
      lines.push(`- Fixed **[${f.severity}] \`${f.code}\`** at \`${f.location}\``);
    }
    lines.push('', '</details>');
  }

  if (delta.remainingCount > 0) {
    const remainingItems = delta.remaining ?? [];
    if (newOnly) {
      lines.push(
        '',
        '<details>',
        `<summary>Unchanged older issues (${delta.remainingCount}) — collapsed by default</summary>`,
        '',
      );
      for (const f of remainingItems.slice(0, 15)) {
        lines.push(`- [${f.severity}] \`${f.code}\` at \`${f.location}\``);
      }
      if (delta.remainingCount > remainingItems.slice(0, 15).length) {
        lines.push(
          `- …and ${delta.remainingCount - remainingItems.slice(0, 15).length} more pre-existing issue(s). Run with \`--all-findings\` to show everything.`,
        );
      }
      lines.push('', '</details>');
    } else {
      lines.push('', `#### Unchanged older issues (${delta.remainingCount})`, '');
      for (const f of remainingItems.slice(0, 20)) {
        lines.push(`- [${f.severity}] \`${f.code}\` at \`${f.location}\``);
      }
    }
  }

  lines.push(
    '',
    '<details>',
    '<summary><strong>Fix prompt for your AI editor</strong></summary>',
    '',
    '```text',
    diffResult.aiFixPrompt,
    '```',
    '',
    '</details>',
    '',
  );
  return lines.join('\n');
}

function buildInteractiveDiffHtml(diffResult, embeddedViewports) {
  const { delta, visualDiff } = diffResult;
  const scoreSign = delta.scoreDelta >= 0 ? '+' : '';
  const cardsHtml = embeddedViewports.length
    ? embeddedViewports
        .map(
          (vp, idx) => `<figure class="compare-card" data-mode="slider">
  <figcaption class="compare-head">
    <div><strong>${escapeHtml(vp.name)}</strong> <span class="meta">${vp.mismatchPercentage ?? 0}% shift · ${vp.boundingBoxes.length} region(s)</span></div>
    <div class="mode-btns">
      <button type="button" onclick="this.closest('.compare-card').dataset.mode='slider'">Diff Slider</button>
      <button type="button" onclick="this.closest('.compare-card').dataset.mode='2up'">Side by Side</button>
      <button type="button" onclick="this.closest('.compare-card').dataset.mode='1up'">After Only</button>
    </div>
  </figcaption>
  <div class="slider-stage" style="--split:50%">
    <img src="${escapeHtml(vp.afterSrc)}" alt="${escapeHtml(vp.name)} after" />
    <div class="slider-before"><img src="${escapeHtml(vp.beforeSrc)}" alt="${escapeHtml(vp.name)} before" /></div>
    <input type="range" min="0" max="100" value="50" aria-label="Before and after slider ${idx + 1}" oninput="this.parentElement.style.setProperty('--split',this.value+'%')" />
  </div>
  <div class="pair-stage">
    <div><span>Before</span><img src="${escapeHtml(vp.beforeSrc)}" alt="${escapeHtml(vp.name)} before" /></div>
    <div><span>After</span><img src="${escapeHtml(vp.afterSrc)}" alt="${escapeHtml(vp.name)} after" /></div>
  </div>
</figure>`,
        )
        .join('\n')
    : '<p class="muted">No visual screenshots captured for this diff run. Re-run with <code>--render</code> or <code>--url</code> to capture interactive Before/After sliders.</p>';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Visual Diff Proof — ${escapeHtml(diffResult.projectLabel)}</title>
<style>
:root{color-scheme:light dark;--bg:#f8fafc;--card:#ffffff;--fg:#0f172a;--muted:#475569;--border:#e2e8f0;--accent:#dc2626}
@media(prefers-color-scheme:dark){:root{--bg:#0b0f17;--card:#111827;--fg:#f1f5f9;--muted:#94a3b8;--border:#1e293b;--accent:#f87171}}
*{box-sizing:border-box}body{margin:0;padding:24px;font:15px/1.55 system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:1100px;margin:0 auto;display:grid;gap:16px}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px 20px}
h1{margin:0 0 6px;font-size:22px}h2{margin:0 0 12px;font-size:16px}.meta,.muted{color:var(--muted);font-size:13px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-top:12px}
.kpi{padding:10px 12px;border:1px solid var(--border);border-radius:10px;background:var(--bg)}.kpi strong{display:block;font-size:20px}
.compare-card{margin:0 0 18px;border:1px solid var(--border);border-radius:10px;padding:14px;background:var(--bg)}
.compare-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px}
.mode-btns{display:flex;gap:6px}.mode-btns button{padding:5px 10px;border:1px solid var(--border);border-radius:6px;background:var(--card);color:var(--fg);font-size:12px;font-weight:600;cursor:pointer}
.slider-stage{position:relative;overflow:hidden;border-radius:8px;border:1px solid var(--border)}
.slider-stage img{display:block;width:100%;height:auto}
.slider-before{position:absolute;inset:0;clip-path:inset(0 calc(100% - var(--split,50%)) 0 0);border-right:2px solid var(--accent)}
.slider-stage input[type=range]{position:absolute;inset:0;width:100%;height:100%;margin:0;opacity:0;cursor:ew-resize}
.pair-stage{display:none;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}.pair-stage img{width:100%;height:auto;border:1px solid var(--border);border-radius:8px}
.compare-card[data-mode="2up"] .slider-stage{display:none}.compare-card[data-mode="2up"] .pair-stage{display:grid}
.compare-card[data-mode="1up"] .slider-stage{display:none}.compare-card[data-mode="1up"] .pair-stage{display:grid}.compare-card[data-mode="1up"] .pair-stage>div:first-child{display:none}
pre{margin:0;padding:12px;border-radius:8px;background:#0f172a;color:#e2e8f0;overflow:auto;font-size:13px;white-space:pre-wrap}
.copy-btn{padding:6px 12px;border-radius:7px;border:1px solid var(--border);background:var(--accent);color:#fff;font-weight:600;cursor:pointer}
</style>
</head>
<body>
<main>
  <section class="card">
    <h1>Visual Proof Report — ${escapeHtml(diffResult.projectLabel)}</h1>
    <div class="meta">${escapeHtml(diffResult.comparisonLabel)} · Routes: <code>${escapeHtml(diffResult.routes.join(', '))}</code></div>
    <div class="kpis">
      <div class="kpi"><span class="meta">Score</span><strong>${delta.beforeScore} → ${delta.afterScore} (${scoreSign}${delta.scoreDelta})</strong></div>
      <div class="kpi"><span class="meta">Max Visual Diff</span><strong>${visualDiff.maxMismatchPercentage}%</strong></div>
      <div class="kpi"><span class="meta">New Findings</span><strong>${delta.introducedCount}</strong></div>
      <div class="kpi"><span class="meta">Resolved Findings</span><strong>${delta.resolvedCount}</strong></div>
    </div>
  </section>
  <section class="card">
    <h2>Interactive Before / After Visual Comparison</h2>
    ${cardsHtml}
  </section>
  <section class="card">
    <div class="compare-head">
      <h2>Fix prompt for your AI editor</h2>
      <button type="button" class="copy-btn" onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('ai-fix-prompt').textContent);this.textContent='Copied'">Copy prompt</button>
    </div>
    <pre id="ai-fix-prompt">${escapeHtml(diffResult.aiFixPrompt)}</pre>
  </section>
</main>
</body>
</html>\n`;
}

async function compareScreenshotPairs(beforeShots, afterShots, threshold) {
  const beforeByName = new Map(beforeShots.map((s) => [s.name, s]));
  const viewports = [];
  let maxMismatchPercentage = 0;
  let totalBoundingBoxes = 0;

  for (const afterShot of afterShots) {
    const beforeShot = beforeByName.get(afterShot.name);
    if (!beforeShot?.path || !afterShot?.path) continue;
    try {
      const [beforeBytes, afterBytes] = await Promise.all([
        readBounded(beforeShot.path, MAX_SCREENSHOT_BYTES),
        readBounded(afterShot.path, MAX_SCREENSHOT_BYTES),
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
        route: afterShot.route ?? '/',
        viewportName: afterShot.viewportName ?? afterShot.name,
        beforePath: beforeShot.path,
        afterPath: afterShot.path,
        beforeBytes,
        afterBytes,
        ...diff,
      });
    } catch {
      // Skip unreadable screenshot pair
    }
  }
  return { viewports, maxMismatchPercentage, totalBoundingBoxes };
}

/**
 * Compares Before vs After across one of three modes:
 * 1) Preview URLs (`url` vs `baseUrl`)
 * 2) Read-only temporary `git worktree` (`baseRef`, e.g. `main`) vs current working tree
 * 3) Saved local baseline (`.ui-workflow/baselines/<name>/`) vs current working tree
 */
export async function runVisualDiff({
  projectDir = null,
  baseRef = null,
  baselineName = null,
  url = null,
  baseUrl = null,
  routes = null,
  render = false,
  trustBuild = false,
  threshold = 0.1,
  includeDirs = [],
  maskSelectors = [],
  deterministic = false,
  newOnly = true,
  retryOnVisualDiff = true,
  proofUrl = null,
  stateDir = null,
  exportReportDir = null,
  projectLabel = null,
  concurrency = 3,
  signal,
  launchBrowser = null,
  captureFn = captureLocalLayout,
} = {}) {
  const startedAt = Date.now();
  const absProject = projectDir ? path.resolve(projectDir) : null;
  const tempState = stateDir
    ? path.resolve(stateDir)
    : await fs.mkdtemp(path.join(os.tmpdir(), 'ui-workflow-diff-'));
  const ownTemp = !stateDir;
  let tempWorktreeDir = null;
  let linkedWorktreeNodeModules = null;
  const sharedBrowserPool = createLazySharedBrowser({ captureFn, launchBrowser });

  try {
    if (stateDir) await fs.mkdir(tempState, { recursive: true });

    let mode = 'baseline';
    let comparisonLabel = '';
    let beforeReport = null;
    let beforeShots = [];
    let beforeLandmarks = [];
    let afterSnapshot = null;
    let recaptureAfter = null;

    if (url && baseUrl) {
      mode = 'preview-url';
      comparisonLabel = `${baseUrl} → ${url}`;
      recaptureAfter = () =>
        captureSnapshot({
          projectDir: null,
          url,
          routes,
          render: true,
          maskSelectors,
          deterministic,
          stateDir: tempState,
          allowRemoteHttps: true,
          concurrency,
          signal,
          sharedBrowserPool,
          captureFn,
        });
      const [beforeSnap, afterSnap] = await Promise.all([
        captureSnapshot({
          projectDir: null,
          url: baseUrl,
          routes,
          render: true,
          maskSelectors,
          deterministic,
          stateDir: tempState,
          allowRemoteHttps: true,
          concurrency,
          signal,
          sharedBrowserPool,
          captureFn,
        }),
        recaptureAfter(),
      ]);
      beforeReport = beforeSnap.report;
      beforeShots = beforeSnap.screenshots;
      beforeLandmarks = beforeSnap.landmarks;
      afterSnapshot = afterSnap;
    } else if (baseRef) {
      if (!absProject) {
        throw Object.assign(new Error('--base <ref> requires a local Git repository folder.'), {
          status: 400,
        });
      }
      const safeRef = validateGitRef(baseRef);
      const git = await inspectGitState(absProject);
      if (!git.isRepo) {
        throw Object.assign(new Error(`"${absProject}" is not a Git repository.`), { status: 400 });
      }
      mode = 'git-worktree';
      comparisonLabel = `git:${safeRef} → working tree (${git.branch})`;
      tempWorktreeDir = path.join(os.tmpdir(), `ui-workflow-wt-${randomUUID().slice(0, 12)}`);
      await runSafeGit(
        absProject,
        ['worktree', 'add', '--detach', tempWorktreeDir, safeRef],
        30000,
      );
      const gitPrefix = (
        await runSafeGit(absProject, ['rev-parse', '--show-prefix'], 4000).catch(() => '')
      )
        .replace(/\\/g, '/')
        .replace(/^\/+|\/+$/g, '');
      let beforeWorktreeDir = gitPrefix ? path.join(tempWorktreeDir, gitPrefix) : tempWorktreeDir;
      try {
        const st = await fs.stat(beforeWorktreeDir);
        if (!st.isDirectory()) beforeWorktreeDir = tempWorktreeDir;
      } catch {
        beforeWorktreeDir = tempWorktreeDir;
      }
      linkedWorktreeNodeModules = await linkProjectNodeModulesIntoWorktree(
        absProject,
        beforeWorktreeDir,
      );
      const beforeSnap = await captureSnapshot({
        projectDir: beforeWorktreeDir,
        dependencyProject: absProject,
        url: null,
        routes,
        render,
        trustBuild,
        includeDirs,
        maskSelectors,
        deterministic,
        stateDir: tempState,
        concurrency,
        signal,
        sharedBrowserPool,
        captureFn,
      });
      beforeReport = beforeSnap.report;
      beforeShots = beforeSnap.screenshots;
      beforeLandmarks = beforeSnap.landmarks;

      recaptureAfter = () =>
        captureSnapshot({
          projectDir: absProject,
          url,
          routes,
          render: render || Boolean(url),
          trustBuild,
          includeDirs,
          maskSelectors,
          deterministic,
          stateDir: tempState,
          allowRemoteHttps: Boolean(url && url !== 'auto'),
          concurrency,
          signal,
          sharedBrowserPool,
          captureFn,
        });
      afterSnapshot = await recaptureAfter();
    } else {
      if (!absProject) {
        throw Object.assign(new Error('Provide a project folder or both --url and --base-url.'), {
          status: 400,
        });
      }
      const baselines = await listVisualBaselines({ projectDir: absProject });
      const chosenName = baselineName
        ? sanitizeBaselineName(baselineName)
        : baselines[0]?.name || null;

      if (chosenName) {
        mode = 'baseline';
        const loaded = await loadVisualBaseline({ projectDir: absProject, name: chosenName });
        comparisonLabel = `baseline:${loaded.name} → current`;
        beforeReport = loaded.report;
        beforeShots = loaded.screenshots;
        beforeLandmarks = loaded.landmarks ?? [];
        recaptureAfter = () =>
          captureSnapshot({
            projectDir: absProject,
            url,
            routes: routes ?? loaded.routes,
            render: render || Boolean(url) || beforeShots.length > 0,
            trustBuild,
            includeDirs,
            maskSelectors,
            deterministic,
            stateDir: tempState,
            allowRemoteHttps: Boolean(url && url !== 'auto'),
            concurrency,
            signal,
            sharedBrowserPool,
            captureFn,
          });
        afterSnapshot = await recaptureAfter();
      } else {
        // Automatic fallback to Git HEAD/main if this is a Git repo with commits
        const git = await inspectGitState(absProject);
        if (!git.isRepo || !git.headSha) {
          throw Object.assign(
            new Error(
              'No saved visual baseline found yet. Save one first with `ui-workflow baseline` or compare against a Git ref with `--base main` or two URLs with `--url <after> --base-url <before>`.',
            ),
            { status: 404 },
          );
        }
        const fallbackRef = git.defaultBase || 'HEAD';
        mode = 'git-worktree';
        comparisonLabel = `git:${fallbackRef} → working tree (${git.branch})`;
        tempWorktreeDir = path.join(os.tmpdir(), `ui-workflow-wt-${randomUUID().slice(0, 12)}`);
        await runSafeGit(
          absProject,
          ['worktree', 'add', '--detach', tempWorktreeDir, fallbackRef],
          30000,
        );
        const gitPrefix = (
          await runSafeGit(absProject, ['rev-parse', '--show-prefix'], 4000).catch(() => '')
        )
          .replace(/\\/g, '/')
          .replace(/^\/+|\/+$/g, '');
        let beforeWorktreeDir = gitPrefix
          ? path.join(tempWorktreeDir, gitPrefix)
          : tempWorktreeDir;
        try {
          const st = await fs.stat(beforeWorktreeDir);
          if (!st.isDirectory()) beforeWorktreeDir = tempWorktreeDir;
        } catch {
          beforeWorktreeDir = tempWorktreeDir;
        }
        linkedWorktreeNodeModules = await linkProjectNodeModulesIntoWorktree(
          absProject,
          beforeWorktreeDir,
        );
        const beforeSnap = await captureSnapshot({
          projectDir: beforeWorktreeDir,
          dependencyProject: absProject,
          url: null,
          routes,
          render,
          trustBuild,
          includeDirs,
          maskSelectors,
          deterministic,
          stateDir: tempState,
          concurrency,
          signal,
          sharedBrowserPool,
          captureFn,
        });
        beforeReport = beforeSnap.report;
        beforeShots = beforeSnap.screenshots;
        beforeLandmarks = beforeSnap.landmarks;
        recaptureAfter = () =>
          captureSnapshot({
            projectDir: absProject,
            url,
            routes,
            render: render || Boolean(url),
            trustBuild,
            includeDirs,
            maskSelectors,
            deterministic,
            stateDir: tempState,
            allowRemoteHttps: Boolean(url && url !== 'auto'),
            concurrency,
            signal,
            sharedBrowserPool,
            captureFn,
          });
        afterSnapshot = await recaptureAfter();
      }
    }

    let compared = await compareScreenshotPairs(beforeShots, afterSnapshot.screenshots, threshold);
    let retried = false;
    let retryResolved = false;

    // Anti-flake single retry when visual mismatch exceeds threshold
    if (
      retryOnVisualDiff &&
      recaptureAfter &&
      compared.viewports.length > 0 &&
      compared.maxMismatchPercentage > threshold * 100
    ) {
      retried = true;
      try {
        const retrySnap = await recaptureAfter();
        const retryCompared = await compareScreenshotPairs(
          beforeShots,
          retrySnap.screenshots,
          threshold,
        );
        if (
          retryCompared.viewports.length > 0 &&
          retryCompared.maxMismatchPercentage <= compared.maxMismatchPercentage
        ) {
          afterSnapshot = retrySnap;
          compared = retryCompared;
          retryResolved = compared.maxMismatchPercentage <= threshold * 100;
        }
      } catch {
        // Keep initial capture if retry fails unexpectedly
      }
    }

    const { viewports, maxMismatchPercentage, totalBoundingBoxes } = compared;

    const delta = computeAuditDelta(beforeReport, afterSnapshot.report, {
      beforeLandmarks,
      afterLandmarks: afterSnapshot.landmarks,
    });
    const layoutShifts =
      delta?.layoutShifts ?? computeLandmarkShifts(beforeLandmarks, afterSnapshot.landmarks);
    const styleDeltas =
      delta?.styleDeltas ?? computeStyleDeltas(beforeLandmarks, afterSnapshot.landmarks);

    const beforePageLoad = beforeReport?.pageLoad ?? null;
    const afterPageLoad = afterSnapshot?.pageLoad ?? afterSnapshot?.report?.pageLoad ?? null;
    const beforeBlocked = Boolean(
      beforePageLoad &&
        (beforePageLoad.authBlocked || beforePageLoad.httpError || beforePageLoad.isBlank),
    );
    const afterBlocked = Boolean(
      afterPageLoad &&
        (afterPageLoad.authBlocked || afterPageLoad.httpError || afterPageLoad.isBlank),
    );
    const anyLoadBlocked = beforeBlocked || afterBlocked;

    const browserFallbackHint = afterSnapshot?.browserFallbackHint ?? null;
    const visualDiff = {
      status: anyLoadBlocked
        ? 'blocked'
        : viewports.length === 0
          ? 'no-screenshots'
          : maxMismatchPercentage === 0
            ? 'identical'
            : 'diff-detected',
      threshold,
      maxMismatchPercentage,
      totalBoundingBoxes,
      retried,
      retryResolved,
      viewports: viewports.map(({ beforeBytes: _b, afterBytes: _a, ...rest }) => rest),
      summary: anyLoadBlocked
        ? afterPageLoad?.authReason ||
          beforePageLoad?.authReason ||
          'One or both pages could not load normally, so visual comparison was skipped.'
        : viewports.length === 0
          ? browserFallbackHint || 'No matching screenshots compared (static-only diff).'
          : maxMismatchPercentage === 0
            ? `${viewports.length} screen(s) look identical (0% visual change${retried ? ', confirmed on retry' : ''}).`
            : `${viewports.length} screen(s) compared · ${maxMismatchPercentage}% visual difference across ${totalBoundingBoxes} area(s)${retried ? ' (confirmed on retry)' : ''}.`,
    };

    const afterFindings = [
      ...(afterSnapshot.report?.security?.findings ?? []),
      ...(afterSnapshot.report?.craft?.findings ?? []),
    ];
    const overflowCount = afterFindings.filter((f) => f.code === 'HORIZONTAL_OVERFLOW').length;
    const contrastCount = afterFindings.filter((f) => f.code === 'RENDERED_CONTRAST_FAILURE').length;
    const a11yCount = afterFindings.filter((f) => f.code === 'RENDERED_A11Y_ISSUE').length;
    const scriptErrCount = afterFindings.filter((f) => f.code === 'RENDERED_PAGE_ERROR').length;

    const describeLoad = (labelName, load) => {
      if (!load) return `${labelName} checked`;
      if (load.authBlocked) return `${labelName} needs login`;
      if (load.httpError) return `${labelName} returned HTTP ${load.httpStatus}`;
      if (load.isBlank) return `${labelName} loaded blank`;
      const statusPart = load.httpStatus ? `HTTP ${load.httpStatus}` : 'loaded';
      return load.title ? `${labelName} (${statusPart} · "${load.title.slice(0, 32)}")` : `${labelName} (${statusPart})`;
    };

    const checks = [
      {
        id: 'page-load',
        label: 'Pages loaded',
        status: anyLoadBlocked ? (afterPageLoad?.authBlocked || beforePageLoad?.authBlocked ? 'blocked' : 'failed') : 'passed',
        detail: anyLoadBlocked
          ? afterPageLoad?.authReason ||
            beforePageLoad?.authReason ||
            `${describeLoad('Preview', afterPageLoad)} · ${describeLoad('Live', beforePageLoad)}`
          : mode === 'preview-url'
            ? `${describeLoad('Preview', afterPageLoad)} · ${describeLoad('Live', beforePageLoad)}`
            : 'App rendered normally.',
      },
      {
        id: 'visual-change',
        label: 'Visual difference',
        status: anyLoadBlocked
          ? 'skipped'
          : viewports.length === 0
            ? 'skipped'
            : maxMismatchPercentage > threshold * 100
              ? 'warning'
              : 'passed',
        detail: anyLoadBlocked
          ? 'Skipped — fix page loading first so screenshots are real.'
          : viewports.length === 0
            ? 'Static check only (no screenshots taken).'
            : maxMismatchPercentage === 0
              ? 'Pages look identical across all checked screen sizes.'
              : `${maxMismatchPercentage}% changed across ${totalBoundingBoxes} area${totalBoundingBoxes === 1 ? '' : 's'}.`,
      },
      {
        id: 'layout-fit',
        label: 'Mobile & layout fit',
        status: anyLoadBlocked ? 'skipped' : overflowCount > 0 ? 'failed' : 'passed',
        detail: anyLoadBlocked
          ? 'Could not inspect layout.'
          : overflowCount > 0
            ? `${overflowCount} screen size${overflowCount === 1 ? '' : 's'} have horizontal overflow (content cut off).`
            : 'Fits desktop and mobile without side scrolling.',
      },
      {
        id: 'contrast',
        label: 'Text readability',
        status: anyLoadBlocked ? 'skipped' : contrastCount > 0 ? 'warning' : 'passed',
        detail: anyLoadBlocked
          ? 'Could not inspect text contrast.'
          : contrastCount > 0
            ? `${contrastCount} text element${contrastCount === 1 ? '' : 's'} have low color contrast.`
            : 'All checked text is easy to read.',
      },
      {
        id: 'accessibility',
        label: 'Labels & accessibility',
        status: anyLoadBlocked ? 'skipped' : a11yCount > 0 ? 'warning' : 'passed',
        detail: anyLoadBlocked
          ? 'Could not inspect labels.'
          : a11yCount > 0
            ? `${a11yCount} accessibility issue${a11yCount === 1 ? '' : 's'} found (headings, alt text, or labels).`
            : 'Page title, headings, buttons, and images look good.',
      },
      {
        id: 'runtime-errors',
        label: 'Page errors',
        status: anyLoadBlocked ? 'skipped' : scriptErrCount > 0 ? 'failed' : 'passed',
        detail: anyLoadBlocked
          ? 'Could not inspect runtime errors.'
          : scriptErrCount > 0
            ? `${scriptErrCount} JavaScript error${scriptErrCount === 1 ? '' : 's'} happened while loading.`
            : 'No browser JavaScript errors detected.',
      },
    ];

    const checksPassed = checks.filter((c) => c.status === 'passed').length;
    const checksTotal = checks.length;
    const isAuthBlocked = Boolean(afterPageLoad?.authBlocked || beforePageLoad?.authBlocked);
    const hasBlockingNewFindings = (delta?.introduced ?? []).some(
      (f) => f.severity === 'critical' || f.severity === 'high',
    );
    const passed = anyLoadBlocked
      ? false
      : newOnly
        ? !hasBlockingNewFindings
        : !hasBlockingNewFindings && afterSnapshot.report.status !== 'failed';

    const verdictStatus = anyLoadBlocked
      ? isAuthBlocked
        ? 'blocked'
        : 'failed'
      : !passed
        ? 'failed'
        : checks.some((c) => c.status === 'warning') || (delta?.introducedCount ?? 0) > 0
          ? 'warning'
          : 'passed';

    const verdictLabel =
      verdictStatus === 'blocked'
        ? 'Blocked — login required'
        : verdictStatus === 'failed'
          ? anyLoadBlocked
            ? 'Could not load page'
            : 'Needs fixes'
          : verdictStatus === 'warning'
            ? 'Changes or minor issues to review'
            : 'Looks good';

    const verdictSummary =
      verdictStatus === 'blocked'
        ? afterPageLoad?.authReason ||
          beforePageLoad?.authReason ||
          'One of the URLs redirected to a login screen. Use a public live URL or compare your running local app instead.'
        : verdictStatus === 'failed' && anyLoadBlocked
          ? 'One of the pages returned an error or loaded blank. Check that the URL opens normally in your browser.'
          : verdictStatus === 'failed'
            ? `${checksPassed} of ${checksTotal} checks passed — fix the highlighted issues before shipping.`
            : verdictStatus === 'warning'
              ? `${checksPassed} of ${checksTotal} checks passed — review the visual changes or warnings below.`
              : `All ${checksTotal} checks passed with no problems found.`;

    const verdict = {
      status: verdictStatus,
      label: verdictLabel,
      summary: verdictSummary,
      checksPassed,
      checksTotal,
      checks,
      beforeLoad: beforePageLoad,
      afterLoad: afterPageLoad,
    };

    const label = projectLabel || (absProject ? path.basename(absProject) : new URL(url).hostname);

    const diffResult = {
      version: 1,
      mode,
      newOnly: Boolean(newOnly),
      project: absProject,
      projectLabel: label,
      comparisonLabel,
      baseUrl: baseUrl || null,
      afterUrl: afterSnapshot.effectiveUrl || url || null,
      proofUrl: proofUrl || null,
      routes: afterSnapshot.routes,
      devServerAutoDetected: afterSnapshot.devServerAutoDetected,
      ...(browserFallbackHint ? { browserFallbackHint } : {}),
      passed,
      verdict,
      durationMs: Date.now() - startedAt,
      delta: {
        ...delta,
        layoutShifts,
        ...(styleDeltas.length ? { styleDeltas } : {}),
      },
      visualDiff,
      runtimeHealth: afterSnapshot.runtimeHealth ?? afterSnapshot.report?.runtimeHealth ?? null,
      issuePins: afterSnapshot.issuePins ?? afterSnapshot.report?.issuePins ?? [],
      beforeReport,
      afterReport: afterSnapshot.report,
      aiFixPrompt: '',
      prProofMarkdown: '',
      exportedReport: null,
    };

    diffResult.aiFixPrompt = buildAiFixPromptFromDiff(diffResult);

    if (exportReportDir) {
      const outDir = path.resolve(exportReportDir);
      const shotsOut = path.join(outDir, 'screenshots');
      await fs.mkdir(shotsOut, { recursive: true });
      const embeddedViewports = [];
      for (const vp of viewports) {
        const safe = vp.name.replace(/[^a-zA-Z0-9._-]/g, '_');
        await Promise.all([
          fs.writeFile(path.join(shotsOut, `${safe}-before.png`), vp.beforeBytes),
          fs.writeFile(path.join(shotsOut, `${safe}-after.png`), vp.afterBytes),
        ]);
        embeddedViewports.push({
          ...vp,
          beforeSrc: `data:image/png;base64,${vp.beforeBytes.toString('base64')}`,
          afterSrc: `data:image/png;base64,${vp.afterBytes.toString('base64')}`,
        });
      }
      const htmlPath = path.join(outDir, 'diff-report.html');
      const mdPath = path.join(outDir, 'PR_PROOF.md');
      const jsonPath = path.join(outDir, 'diff-report.json');
      diffResult.exportedReport = {
        outDir,
        htmlPath,
        mdPath,
        jsonPath,
        screenshotsCount: embeddedViewports.length,
      };
      diffResult.prProofMarkdown = formatPrProofMarkdown(diffResult);
      await Promise.all([
        fs.writeFile(htmlPath, buildInteractiveDiffHtml(diffResult, embeddedViewports), 'utf8'),
        fs.writeFile(mdPath, diffResult.prProofMarkdown, 'utf8'),
        fs.writeFile(
          jsonPath,
          `${JSON.stringify({ ...diffResult, exportedReport: null }, null, 2)}\n`,
          'utf8',
        ),
      ]);
    } else {
      diffResult.prProofMarkdown = formatPrProofMarkdown(diffResult);
    }

    // Attach raw buffers for Studio server asset serving if caller requested (stripped from JSON)
    Object.defineProperty(diffResult, '_viewportBuffers', {
      value: viewports.map((v) => ({
        name: v.name,
        beforeBytes: v.beforeBytes,
        afterBytes: v.afterBytes,
      })),
      enumerable: false,
    });

    return diffResult;
  } finally {
    await sharedBrowserPool.close();
    if (linkedWorktreeNodeModules) {
      await unlinkWorktreeNodeModules(linkedWorktreeNodeModules).catch(() => {});
    }
    if (tempWorktreeDir && absProject) {
      await runSafeGit(absProject, ['worktree', 'remove', '--force', tempWorktreeDir], 10000).catch(
        () => {},
      );
      await fs.rm(tempWorktreeDir, { recursive: true, force: true }).catch(() => {});
    }
    if (ownTemp) {
      await fs.rm(tempState, { recursive: true, force: true }).catch(() => {});
    }
  }
}
