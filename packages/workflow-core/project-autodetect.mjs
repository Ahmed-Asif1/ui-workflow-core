/**
 * Zero-paste project remote & deployment auto-detection:
 * - Reads `git remote get-url origin` safely (scrubbing any embedded credentials) -> GitHub/GitLab `owner/repo`.
 * - Detects `.vercel/project.json`, `wrangler.jsonc|json|toml`, and `netlify.toml` safely (bounded, no symlink escape).
 * - Detects installed local deploy CLIs (`vercel`, `wrangler`, `netlify`) and supports explicit user-approved preview deploys.
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { execFile as execFileCb } from 'node:child_process';
import { promisify } from 'node:util';
import { readBounded } from './run-files.mjs';
import { safeDiagnosticMessage } from './safe-diagnostics.mjs';

const execFileAsync = promisify(execFileCb);

const OWNER_REPO_RE = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
const GITLAB_OWNER_REPO_RE = /^[A-Za-z0-9_.-]{1,100}(?:\/[A-Za-z0-9_.-]{1,100}){1,4}$/;
const VERCEL_URL_RE = /https:\/\/[a-z0-9][a-z0-9.-]{2,140}\.vercel\.app\b/gi;
const CLOUDFLARE_URL_RE = /https:\/\/[a-z0-9][a-z0-9.-]{2,140}\.(?:pages|workers)\.dev\b/gi;
const NETLIFY_URL_RE = /https:\/\/[a-z0-9][a-z0-9.-]{2,140}\.netlify\.app\b/gi;
const GENERIC_HTTPS_URL_RE = /https:\/\/[a-z0-9][a-z0-9.-]{2,140}\.[a-z]{2,24}(?:\/[^\s"'<>)]*)?/gi;
const ALLOWED_DEPLOY_PROVIDERS = new Set(['vercel', 'cloudflare', 'netlify']);

export function redactDeployOutput(text) {
  const raw = String(text ?? '');
  const scrubbed = raw
    .replace(
      /([a-zA-Z0-9_-]*(?:api[_-]?key|token|secret|authorization|bearer|password)[a-zA-Z0-9_-]*\s*[:=]\s*)([^\s,;]+)/gi,
      '$1[redacted]',
    )
    .replace(
      /\b(?:ghp|gho|ghu|ghs|ghr|github_pat|glpat|nfp|vercel|cf|sk|AIza)[_-]?[A-Za-z0-9_-]{12,}\b/g,
      '[redacted]',
    )
    .replace(/(https?:\/\/)[^@\s/]+@/gi, '$1[redacted]@');
  return safeDiagnosticMessage(scrubbed);
}

/**
 * Scrubs any embedded credentials from a Git remote URL and parses GitHub owner/repo if applicable.
 */
export function parseGitHubRemote(rawRemoteUrl) {
  const trimmed = String(rawRemoteUrl ?? '').trim();
  if (!trimmed) return null;

  // Strip any embedded basic-auth userinfo from remote URLs before parsing
  const scrubbed = trimmed.replace(/^(https?:\/\/)[^@\s/]+@/i, '$1');

  // SSH form: git@github.com:owner/repo.git or ssh://git@github.com/owner/repo.git
  const sshMatch =
    /^git@github\.com:([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/i.exec(scrubbed) ||
    /^ssh:\/\/(?:[^@\s/]+@)?github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/i.exec(
      scrubbed,
    );
  if (sshMatch) {
    const fullName = `${sshMatch[1]}/${sshMatch[2]}`;
    if (!OWNER_REPO_RE.test(fullName)) return null;
    return {
      host: 'github.com',
      owner: sshMatch[1],
      repo: sshMatch[2],
      fullName,
      webUrl: `https://github.com/${fullName}`,
    };
  }

  // HTTPS form: https://github.com/owner/repo(.git)
  try {
    const parsed = new URL(scrubbed);
    if (!['https:', 'http:'].includes(parsed.protocol)) return null;
    if (parsed.hostname.toLowerCase() !== 'github.com') return null;
    const parts = parsed.pathname
      .replace(/^\/+|\/+$/g, '')
      .replace(/\.git$/i, '')
      .split('/');
    if (parts.length < 2) return null;
    const fullName = `${parts[0]}/${parts[1]}`;
    if (!OWNER_REPO_RE.test(fullName)) return null;
    return {
      host: 'github.com',
      owner: parts[0],
      repo: parts[1],
      fullName,
      webUrl: `https://github.com/${fullName}`,
    };
  } catch {
    return null;
  }
}

/**
 * Scrubs embedded credentials from a Git remote URL and parses GitLab group/repo if applicable.
 */
export function parseGitLabRemote(rawRemoteUrl) {
  const trimmed = String(rawRemoteUrl ?? '').trim();
  if (!trimmed) return null;
  const scrubbed = trimmed.replace(/^(https?:\/\/)[^@\s/]+@/i, '$1');

  const sshMatch =
    /^git@([^:\s/]+):([A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+){1,4}?)(?:\.git)?\/?$/i.exec(scrubbed) ||
    /^ssh:\/\/(?:[^@\s/]+@)?([^/\s:]+)(?::\d+)?\/([A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+){1,4}?)(?:\.git)?\/?$/i.exec(
      scrubbed,
    );
  if (sshMatch) {
    const host = sshMatch[1].toLowerCase();
    if (host !== 'gitlab.com' && !host.startsWith('gitlab.')) return null;
    const fullName = sshMatch[2];
    if (!GITLAB_OWNER_REPO_RE.test(fullName)) return null;
    const segs = fullName.split('/');
    return {
      host,
      owner: segs.slice(0, -1).join('/'),
      repo: segs.at(-1),
      fullName,
      webUrl: `https://${host}/${fullName}`,
      baseUrl: `https://${host}`,
    };
  }

  try {
    const parsed = new URL(scrubbed);
    if (!['https:', 'http:'].includes(parsed.protocol)) return null;
    const host = parsed.hostname.toLowerCase();
    if (host !== 'gitlab.com' && !host.startsWith('gitlab.')) return null;
    const fullName = parsed.pathname.replace(/^\/+|\/+$/g, '').replace(/\.git$/i, '');
    if (!GITLAB_OWNER_REPO_RE.test(fullName)) return null;
    const segs = fullName.split('/');
    return {
      host,
      owner: segs.slice(0, -1).join('/'),
      repo: segs.at(-1),
      fullName,
      webUrl: `${parsed.origin}/${fullName}`,
      baseUrl: parsed.origin,
    };
  } catch {
    return null;
  }
}

async function defaultExec(cmd, args, opts) {
  const { stdout, stderr } = await execFileAsync(cmd, args, {
    windowsHide: true,
    timeout: 4000,
    maxBuffer: 2 * 1024 * 1024,
    ...opts,
  });
  return String(stdout ?? stderr ?? '').trim();
}

async function defaultExecStreams(cmd, args, opts) {
  const { stdout, stderr } = await execFileAsync(cmd, args, {
    windowsHide: true,
    timeout: 12000,
    maxBuffer: 2 * 1024 * 1024,
    ...opts,
  });
  return {
    stdout: String(stdout ?? ''),
    stderr: String(stderr ?? ''),
  };
}

async function runCliStreams(binary, args, opts, execFn = null) {
  if (execFn && execFn !== defaultExec) {
    const out = await execFn(binary, args, opts);
    if (out && typeof out === 'object' && ('stdout' in out || 'stderr' in out)) {
      return {
        stdout: String(out.stdout ?? ''),
        stderr: String(out.stderr ?? ''),
      };
    }
    return { stdout: String(out ?? ''), stderr: '' };
  }
  if (process.platform === 'win32') {
    return defaultExecStreams('cmd.exe', ['/d', '/c', binary, ...args], opts);
  }
  return defaultExecStreams(binary, args, opts);
}

async function readBoundedProjectFile(projectDir, relPath, maxBytes = 32 * 1024) {
  const filePath = path.join(projectDir, relPath);
  try {
    const stat = await fs.lstat(filePath);
    if (stat.isSymbolicLink() || !stat.isFile() || stat.size > maxBytes) return null;
    const realRoot = await fs.realpath(projectDir);
    const realFile = await fs.realpath(filePath);
    const normRoot = process.platform === 'win32' ? realRoot.toLowerCase() : realRoot;
    const normFile = process.platform === 'win32' ? realFile.toLowerCase() : realFile;
    if (!normFile.startsWith(normRoot + path.sep)) return null;
    return (await readBounded(realFile, maxBytes)).toString('utf8');
  } catch {
    return null;
  }
}

async function readVercelProjectJson(projectDir) {
  const raw = await readBoundedProjectFile(projectDir, path.join('.vercel', 'project.json'));
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const projectId =
      typeof parsed.projectId === 'string' ? parsed.projectId.trim().slice(0, 120) : null;
    const orgId = typeof parsed.orgId === 'string' ? parsed.orgId.trim().slice(0, 120) : null;
    const projectName =
      typeof parsed.projectName === 'string'
        ? parsed.projectName.trim().slice(0, 120)
        : path.basename(projectDir);
    if (!projectId && !orgId && !projectName) return null;
    return {
      linked: true,
      configFile: '.vercel/project.json',
      projectId,
      orgId,
      projectName,
    };
  } catch {
    return null;
  }
}

async function readCloudflareWranglerConfig(projectDir) {
  for (const name of ['wrangler.jsonc', 'wrangler.json', 'wrangler.toml']) {
    const raw = await readBoundedProjectFile(projectDir, name);
    if (!raw) continue;
    let projectName = null;
    let pagesOutputDir = null;
    if (name.endsWith('.toml')) {
      projectName = /^\s*name\s*=\s*["']([^"']{1,100})["']/m.exec(raw)?.[1] ?? null;
      pagesOutputDir =
        /^\s*pages_build_output_dir\s*=\s*["']([^"']{1,120})["']/m.exec(raw)?.[1] ?? null;
    } else {
      const stripped = raw.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
      try {
        const parsed = JSON.parse(stripped);
        if (typeof parsed?.name === 'string') projectName = parsed.name.trim().slice(0, 100);
        if (typeof parsed?.pages_build_output_dir === 'string') {
          pagesOutputDir = parsed.pages_build_output_dir.trim().slice(0, 120);
        }
      } catch {
        projectName = /"name"\s*:\s*"([^"]{1,100})"/.exec(raw)?.[1] ?? null;
        pagesOutputDir = /"pages_build_output_dir"\s*:\s*"([^"]{1,120})"/.exec(raw)?.[1] ?? null;
      }
    }
    return {
      linked: true,
      configFile: name,
      projectName: projectName || path.basename(projectDir),
      pagesOutputDir,
    };
  }
  return null;
}

async function readNetlifyConfig(projectDir) {
  const toml = await readBoundedProjectFile(projectDir, 'netlify.toml');
  const stateRaw = await readBoundedProjectFile(projectDir, path.join('.netlify', 'state.json'));
  if (!toml && !stateRaw) return null;
  let publishDir = null;
  let siteId = null;
  if (toml) {
    publishDir = /^\s*publish\s*=\s*["']([^"']{1,120})["']/m.exec(toml)?.[1] ?? null;
  }
  if (stateRaw) {
    try {
      const parsed = JSON.parse(stateRaw);
      if (typeof parsed?.siteId === 'string') siteId = parsed.siteId.trim().slice(0, 120);
    } catch {}
  }
  return {
    linked: true,
    configFile: toml ? 'netlify.toml' : '.netlify/state.json',
    siteId,
    publishDir,
    projectName: path.basename(projectDir),
  };
}

async function runCliLiteral(binary, args, opts, execFn = defaultExec) {
  if (execFn !== defaultExec) {
    return execFn(binary, args, opts);
  }
  if (process.platform === 'win32') {
    return execFn('cmd.exe', ['/d', '/c', binary, ...args], opts);
  }
  return execFn(binary, args, opts);
}

async function checkCliAvailable(binary, execFn = defaultExec) {
  try {
    const out = await runCliLiteral(binary, ['--version'], { timeout: 2500 }, execFn);
    return { installed: true, version: out.split(/\r?\n/)[0]?.trim().slice(0, 64) || 'installed' };
  } catch {
    return { installed: false, version: null };
  }
}

async function detectStaticBuildDir(projectDir, preferred = null) {
  const candidates = [preferred, 'dist', 'out', 'build', '.'].filter(Boolean);
  for (const rel of candidates) {
    const clean =
      String(rel)
        .replace(/\\/g, '/')
        .replace(/^\/+|\/+$/g, '') || '.';
    if (clean.includes('..') || clean.startsWith('-')) continue;
    const full = path.join(projectDir, clean);
    try {
      const st = await fs.lstat(full);
      if (!st.isSymbolicLink() && st.isDirectory()) {
        if (clean === '.') {
          const hasIndex = await fs.access(path.join(full, 'index.html')).then(
            () => true,
            () => false,
          );
          if (hasIndex) return '.';
        } else {
          return clean;
        }
      }
    } catch {}
  }
  return 'dist';
}

export function extractPreviewUrlFromOutput(output, provider = 'auto') {
  const text = String(output ?? '');
  const urls = [];
  const pushUnique = (raw) => {
    try {
      const parsed = new URL(raw.replace(/[.,);]+$/, ''));
      if (parsed.protocol !== 'https:') return;
      const host = parsed.hostname.toLowerCase();
      if (['localhost', '127.0.0.1', '::1'].includes(host)) return;
      if (host.includes('app.netlify.com') || host.includes('dash.cloudflare.com')) return;
      const normalized = parsed.pathname === '/' ? parsed.origin : parsed.href.replace(/\/+$/, '');
      if (!urls.includes(normalized)) urls.push(normalized);
    } catch {}
  };

  if (provider === 'netlify') {
    const draftMatch =
      /(?:Website Draft URL|Unique Deploy URL|Live Draft URL)\s*[:=]\s*(https:\/\/[^\s"'<>]+)/i.exec(
        text,
      );
    if (draftMatch?.[1]) pushUnique(draftMatch[1]);
    for (const m of text.match(NETLIFY_URL_RE) ?? []) pushUnique(m);
  } else if (provider === 'cloudflare') {
    for (const m of text.match(CLOUDFLARE_URL_RE) ?? []) pushUnique(m);
  } else if (provider === 'vercel') {
    for (const m of text.match(VERCEL_URL_RE) ?? []) pushUnique(m);
  } else {
    for (const m of text.match(VERCEL_URL_RE) ?? []) pushUnique(m);
    for (const m of text.match(CLOUDFLARE_URL_RE) ?? []) pushUnique(m);
    for (const m of text.match(NETLIFY_URL_RE) ?? []) pushUnique(m);
  }

  if (urls.length === 0) {
    for (const m of text.match(GENERIC_HTTPS_URL_RE) ?? []) {
      if (!/vercel\.com\/|github\.com\/|docs\.|npmjs\.com/i.test(m)) {
        pushUnique(m);
      }
    }
  }
  return {
    previewUrl: urls[0] ?? null,
    urls: urls.slice(0, 10),
  };
}

/**
 * Safely auto-detects GitHub/GitLab remote (credentials scrubbed) and local deploy providers
 * (Vercel, Cloudflare Pages/Workers, Netlify).
 */
export async function detectProjectRemoteAndDeploy(
  projectDir,
  { execFn = defaultExec, checkVercelCli = true, checkDeployClis = checkVercelCli } = {},
) {
  const emptyDeployProviders = [
    {
      id: 'vercel',
      name: 'Vercel',
      linked: false,
      configFile: null,
      cliInstalled: false,
      cliVersion: null,
      ready: false,
      commandPreview: 'vercel deploy --yes',
      projectName: null,
    },
    {
      id: 'cloudflare',
      name: 'Cloudflare Pages',
      linked: false,
      configFile: null,
      cliInstalled: false,
      cliVersion: null,
      ready: false,
      commandPreview: 'wrangler pages deploy dist',
      projectName: null,
    },
    {
      id: 'netlify',
      name: 'Netlify',
      linked: false,
      configFile: null,
      cliInstalled: false,
      cliVersion: null,
      ready: false,
      commandPreview: 'netlify deploy',
      projectName: null,
    },
  ];

  const hasValidDir = Boolean(projectDir && typeof projectDir === 'string');
  const absProject = hasValidDir ? path.resolve(projectDir) : null;
  const stat = absProject ? await fs.stat(absProject).catch(() => null) : null;
  const isDir = Boolean(stat && stat.isDirectory());

  if (!isDir) {
    const [vercelCli, wranglerCli, netlifyCli] = checkDeployClis
      ? await Promise.all([
          checkCliAvailable('vercel', execFn),
          checkCliAvailable('wrangler', execFn),
          checkCliAvailable('netlify', execFn),
        ])
      : [
          { installed: false, version: null },
          { installed: false, version: null },
          { installed: false, version: null },
        ];
    const vercel = {
      linked: false,
      configFile: null,
      projectId: null,
      orgId: null,
      projectName: null,
      cliInstalled: Boolean(vercelCli.installed),
      cliVersion: vercelCli.version ?? null,
    };
    const cloudflare = {
      linked: false,
      configFile: null,
      projectName: null,
      pagesOutputDir: 'dist',
      cliInstalled: Boolean(wranglerCli.installed),
      cliVersion: wranglerCli.version ?? null,
    };
    const netlify = {
      linked: false,
      configFile: null,
      siteId: null,
      publishDir: null,
      projectName: null,
      cliInstalled: Boolean(netlifyCli.installed),
      cliVersion: netlifyCli.version ?? null,
    };
    return {
      project: absProject,
      github: null,
      gitlab: null,
      remote: null,
      vercel,
      cloudflare,
      netlify,
      deployProviders: emptyDeployProviders.map((p) =>
        p.id === 'vercel'
          ? {
              ...p,
              cliInstalled: vercel.cliInstalled,
              cliVersion: vercel.cliVersion,
              ready: vercel.cliInstalled,
            }
          : p.id === 'cloudflare'
            ? {
                ...p,
                cliInstalled: cloudflare.cliInstalled,
                cliVersion: cloudflare.cliVersion,
                ready: cloudflare.cliInstalled,
              }
            : {
                ...p,
                cliInstalled: netlify.cliInstalled,
                cliVersion: netlify.cliVersion,
                ready: netlify.cliInstalled,
              },
      ),
    };
  }

  let github = null;
  let gitlab = null;
  try {
    const remoteUrl = await execFn(
      'git',
      [
        '-c',
        'core.hooksPath=/dev/null',
        '-c',
        'core.fsmonitor=false',
        'remote',
        'get-url',
        'origin',
      ],
      { cwd: absProject, timeout: 3000 },
    );
    github = parseGitHubRemote(remoteUrl);
    if (!github) gitlab = parseGitLabRemote(remoteUrl);
  } catch {
    github = null;
    gitlab = null;
  }

  const [vercelProject, cfConfig, netlifyConfig, vercelCli, wranglerCli, netlifyCli] =
    await Promise.all([
      readVercelProjectJson(absProject),
      readCloudflareWranglerConfig(absProject),
      readNetlifyConfig(absProject),
      checkDeployClis
        ? checkCliAvailable('vercel', execFn)
        : Promise.resolve({ installed: false, version: null }),
      checkDeployClis
        ? checkCliAvailable('wrangler', execFn)
        : Promise.resolve({ installed: false, version: null }),
      checkDeployClis
        ? checkCliAvailable('netlify', execFn)
        : Promise.resolve({ installed: false, version: null }),
    ]);

  const cfOutDir = await detectStaticBuildDir(absProject, cfConfig?.pagesOutputDir);

  const vercel = {
    linked: Boolean(vercelProject?.linked),
    configFile: vercelProject?.configFile ?? null,
    projectId: vercelProject?.projectId ?? null,
    orgId: vercelProject?.orgId ?? null,
    projectName: vercelProject?.projectName ?? null,
    cliInstalled: Boolean(vercelCli.installed),
    cliVersion: vercelCli.version ?? null,
  };
  const cloudflare = {
    linked: Boolean(cfConfig?.linked),
    configFile: cfConfig?.configFile ?? null,
    projectName: cfConfig?.projectName ?? null,
    pagesOutputDir: cfConfig?.pagesOutputDir ?? cfOutDir,
    cliInstalled: Boolean(wranglerCli.installed),
    cliVersion: wranglerCli.version ?? null,
  };
  const netlify = {
    linked: Boolean(netlifyConfig?.linked),
    configFile: netlifyConfig?.configFile ?? null,
    siteId: netlifyConfig?.siteId ?? null,
    publishDir: netlifyConfig?.publishDir ?? null,
    projectName: netlifyConfig?.projectName ?? null,
    cliInstalled: Boolean(netlifyCli.installed),
    cliVersion: netlifyCli.version ?? null,
  };

  const deployProviders = [
    {
      id: 'vercel',
      name: 'Vercel',
      linked: vercel.linked,
      configFile: vercel.configFile,
      cliInstalled: vercel.cliInstalled,
      cliVersion: vercel.cliVersion,
      ready: vercel.cliInstalled,
      commandPreview: 'vercel deploy --yes',
      projectName: vercel.projectName,
    },
    {
      id: 'cloudflare',
      name: 'Cloudflare Pages',
      linked: cloudflare.linked,
      configFile: cloudflare.configFile,
      cliInstalled: cloudflare.cliInstalled,
      cliVersion: cloudflare.cliVersion,
      ready: cloudflare.cliInstalled,
      commandPreview: `wrangler pages deploy ${cloudflare.pagesOutputDir || 'dist'}`,
      projectName: cloudflare.projectName,
    },
    {
      id: 'netlify',
      name: 'Netlify',
      linked: netlify.linked,
      configFile: netlify.configFile,
      cliInstalled: netlify.cliInstalled,
      cliVersion: netlify.cliVersion,
      ready: netlify.cliInstalled,
      commandPreview: 'netlify deploy',
      projectName: netlify.projectName,
    },
  ].sort(
    (a, b) =>
      Number(b.linked && b.cliInstalled) - Number(a.linked && a.cliInstalled) ||
      Number(b.cliInstalled) - Number(a.cliInstalled),
  );

  const remote = github
    ? { provider: 'github', ...github }
    : gitlab
      ? { provider: 'gitlab', ...gitlab }
      : null;

  return {
    project: absProject,
    github,
    gitlab,
    remote,
    vercel,
    cloudflare,
    netlify,
    deployProviders,
  };
}

/**
 * Opt-in helper: runs a preview deploy (never production!) using a detected local CLI
 * (`vercel`, `wrangler`, or `netlify`) only after explicit user confirmation (`approved: true`).
 */
export async function runLocalDeployPreview({
  projectDir,
  provider = 'vercel',
  approved = false,
  execFn = defaultExec,
} = {}) {
  if (approved !== true) {
    throw Object.assign(
      new Error('Deploying a preview requires explicit confirmation (approved: true).'),
      { status: 403, code: 'DEPLOY_APPROVAL_REQUIRED' },
    );
  }
  const cleanProvider = String(provider ?? '')
    .trim()
    .toLowerCase();
  if (!ALLOWED_DEPLOY_PROVIDERS.has(cleanProvider)) {
    throw Object.assign(
      new Error('Supported preview deploy providers are vercel, cloudflare, and netlify.'),
      { status: 400 },
    );
  }
  if (!projectDir || typeof projectDir !== 'string' || !path.isAbsolute(projectDir)) {
    throw Object.assign(
      new Error('An absolute project folder path is required to deploy a preview.'),
      {
        status: 400,
      },
    );
  }
  const absProject = path.resolve(projectDir);
  const st = await fs.lstat(absProject).catch(() => null);
  if (!st || st.isSymbolicLink() || !st.isDirectory()) {
    throw Object.assign(new Error('Project folder must be a regular directory (not a symlink).'), {
      status: 400,
    });
  }

  let binary = 'vercel';
  let args = ['deploy', '--yes'];
  let providerName = 'Vercel';

  if (cleanProvider === 'cloudflare') {
    const cfConfig = await readCloudflareWranglerConfig(absProject);
    const outDir = await detectStaticBuildDir(absProject, cfConfig?.pagesOutputDir);
    binary = 'wrangler';
    args = ['pages', 'deploy', outDir];
    providerName = 'Cloudflare Pages';
  } else if (cleanProvider === 'netlify') {
    binary = 'netlify';
    args = ['deploy'];
    providerName = 'Netlify';
  }

  const commandPreview = `${binary} ${args.join(' ')}`;
  let rawOutput = '';
  try {
    rawOutput = await runCliLiteral(binary, args, { cwd: absProject, timeout: 120_000 }, execFn);
  } catch (err) {
    const detail = redactDeployOutput(err?.stderr || err?.stdout || err?.message || 'CLI failed');
    throw Object.assign(
      new Error(
        `Could not deploy preview with ${providerName} (${detail}). Make sure the ${binary} CLI is installed and signed in locally.`,
      ),
      { status: 502, code: 'DEPLOY_PREVIEW_FAILED' },
    );
  }

  const { previewUrl, urls } = extractPreviewUrlFromOutput(rawOutput, cleanProvider);
  const redactedSummary = redactDeployOutput(rawOutput).slice(0, 600);
  if (!previewUrl) {
    throw Object.assign(
      new Error(
        `${providerName} finished, but no https:// preview URL was found in the output. Check your ${binary} project setup and try again.`,
      ),
      { status: 502, code: 'DEPLOY_URL_NOT_FOUND' },
    );
  }

  return {
    ok: true,
    provider: cleanProvider,
    providerName,
    commandPreview,
    previewUrl,
    urls,
    outputSummary: redactedSummary,
    deployedAt: new Date().toISOString(),
  };
}

/**
 * Parses `vercel project ls` stdout/stderr into structured projects with canonical production URLs.
 */
export function parseVercelProjectLsOutput(stdout = '', stderr = '') {
  const combined = `${stderr}\n${stdout}`;
  const scopeMatch = /Projects found under\s+([^\s[\r\n]+)/i.exec(combined);
  const scope = scopeMatch?.[1]?.trim() || null;
  const projects = [];
  const seen = new Set();

  for (const rawLine of String(stdout || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || /^project\s+name\b/i.test(line)) continue;
    const cols = line.includes('\t') ? line.split('\t').map((c) => c.trim()) : line.split(/\s{2,}/);
    if (cols.length < 2) continue;
    const name = cols[0].replace(/^[^a-zA-Z0-9._-]+/, '').trim();
    if (!name || name.length > 100 || !/^[a-zA-Z0-9._-]+$/.test(name)) continue;
    let productionUrl = null;
    for (const col of cols.slice(1)) {
      const m = /https:\/\/[a-z0-9][a-z0-9.-]{2,180}(?:\/[^\s]*)?/i.exec(col);
      if (m) {
        try {
          productionUrl = new URL(m[0]).origin;
          break;
        } catch {}
      }
    }
    const updatedAt = cols[2] && /\d{4}-\d{2}-\d{2}/.test(cols[2]) ? cols[2] : null;
    if (!seen.has(name)) {
      seen.add(name);
      projects.push({
        name,
        productionUrl,
        updatedAt,
      });
    }
  }
  return { scope, projects };
}

/**
 * Parses `vercel ls` stdout & stderr into structured deployments with project, status, and environment.
 */
export function parseVercelLsOutput(stdout = '', stderr = '') {
  const deployments = [];
  const seen = new Set();
  const scopeMatch = /Deployments under\s+([^\s[\r\n]+)/i.exec(`${stderr}\n${stdout}`);
  const scope = scopeMatch?.[1]?.trim() || null;

  const inferProjectFromUrl = (urlStr) => {
    try {
      const host = new URL(urlStr).hostname.toLowerCase();
      const sub = host.replace(/\.vercel\.app$/, '');
      // Strip Vercel random deployment hash + team slug tail if present (e.g. my-app-a1b2c3d4e-team)
      const parts = sub.split('-');
      if (parts.length >= 3) {
        const hashIdx = parts.findIndex((p, idx) => idx > 0 && /^[a-z0-9]{9}$/.test(p));
        if (hashIdx > 0) return parts.slice(0, hashIdx).join('-');
      }
      return sub;
    } catch {
      return '';
    }
  };

  // First parse rich table rows (normally on stderr, or in stdout if combined by a mock)
  for (const rawLine of `${stderr}\n${stdout}`.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || !line.includes('https://')) continue;
    const urlMatch = VERCEL_URL_RE.exec(line);
    VERCEL_URL_RE.lastIndex = 0;
    if (!urlMatch) continue;
    let normalizedUrl;
    try {
      normalizedUrl = new URL(urlMatch[0]).origin;
    } catch {
      continue;
    }
    // Check if this is a rich table row (has columns before/after the URL)
    const beforeUrl = line.slice(0, urlMatch.index).trim();
    const afterUrl = line.slice(urlMatch.index + urlMatch[0].length).trim();
    if (!beforeUrl && !afterUrl) continue;

    const beforeParts = beforeUrl.split(/\s+/).filter(Boolean);
    const age = beforeParts[0] || null;
    const rawProject = beforeParts.length >= 2 ? beforeParts[beforeParts.length - 1] : '';
    const projectName = rawProject.includes('/')
      ? rawProject.split('/').at(-1)
      : rawProject || inferProjectFromUrl(normalizedUrl);

    const status = /\bError\b/i.test(afterUrl)
      ? 'error'
      : /\bBuilding\b|\bQueued\b|\bInitializing\b/i.test(afterUrl)
        ? 'building'
        : /\bCanceled\b|\bCancelled\b/i.test(afterUrl)
          ? 'canceled'
          : /\bReady\b/i.test(afterUrl)
            ? 'ready'
            : 'unknown';
    const environment = /\bPreview\b/i.test(afterUrl)
      ? 'preview'
      : /\bProduction\b/i.test(afterUrl)
        ? 'production'
        : 'unknown';

    if (!seen.has(normalizedUrl)) {
      seen.add(normalizedUrl);
      deployments.push({
        url: normalizedUrl,
        projectName: projectName || null,
        fullProject: rawProject || null,
        status,
        environment,
        age,
      });
    }
  }

  // Fallback for plain URL-per-line output (stdout when stderr table wasn't present)
  for (const raw of `${stdout}\n${stderr}`.match(VERCEL_URL_RE) ?? []) {
    try {
      const normalizedUrl = new URL(raw).origin;
      if (seen.has(normalizedUrl)) continue;
      seen.add(normalizedUrl);
      deployments.push({
        url: normalizedUrl,
        projectName: inferProjectFromUrl(normalizedUrl) || null,
        fullProject: null,
        status: 'ready',
        environment: 'unknown',
        age: null,
      });
    } catch {}
  }

  return { scope, deployments };
}

/**
 * Opt-in helper: reads signed-in Vercel account, projects, and ready deployments via local `vercel` CLI.
 * Groups deployments strictly by project so unrelated apps are never mixed together, and filters out errored builds.
 */
export async function listVercelProjectsAndDeployments({
  projectDir = '',
  approved = false,
  execFn = null,
} = {}) {
  if (approved !== true) {
    throw Object.assign(
      new Error('Loading Vercel projects requires an explicit click or approved: true.'),
      { status: 400 },
    );
  }
  let validCwd = undefined;
  let linkedProject = null;
  if (projectDir && typeof projectDir === 'string' && path.isAbsolute(projectDir)) {
    const absProject = path.resolve(projectDir);
    const st = await fs.stat(absProject).catch(() => null);
    if (st?.isDirectory()) {
      validCwd = absProject;
      linkedProject = await readVercelProjectJson(absProject);
    }
  }
  const runOpts = validCwd ? { cwd: validCwd, timeout: 15000 } : { timeout: 15000 };

  const [whoamiRes, projectLsRes, lsRes] = await Promise.allSettled([
    runCliStreams('vercel', ['whoami'], { ...runOpts, timeout: 8000 }, execFn),
    runCliStreams('vercel', ['project', 'ls'], runOpts, execFn),
    runCliStreams('vercel', ['ls'], runOpts, execFn),
  ]);

  if (
    whoamiRes.status === 'rejected' &&
    projectLsRes.status === 'rejected' &&
    lsRes.status === 'rejected'
  ) {
    const firstErr = lsRes.reason || projectLsRes.reason || whoamiRes.reason;
    throw Object.assign(
      new Error(
        `Could not run the Vercel CLI (${redactDeployOutput(firstErr?.message || 'not installed or not signed in')}). Sign in with \`vercel login\` or paste your URLs directly.`,
      ),
      { status: 400 },
    );
  }

  const account =
    whoamiRes.status === 'fulfilled'
      ? whoamiRes.value.stdout
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l && !l.startsWith('>') && !/^vercel cli/i.test(l))
          .at(-1) || null
      : null;

  const parsedProjects =
    projectLsRes.status === 'fulfilled'
      ? parseVercelProjectLsOutput(projectLsRes.value.stdout, projectLsRes.value.stderr)
      : { scope: null, projects: [] };
  const parsedDeployments =
    lsRes.status === 'fulfilled'
      ? parseVercelLsOutput(lsRes.value.stdout, lsRes.value.stderr)
      : { scope: null, deployments: [] };

  const scope = parsedProjects.scope || parsedDeployments.scope || null;
  const projectMap = new Map();

  for (const proj of parsedProjects.projects) {
    projectMap.set(proj.name.toLowerCase(), {
      name: proj.name,
      productionUrl: proj.productionUrl,
      updatedAt: proj.updatedAt,
      deployments: [],
    });
  }

  // Group ONLY ready/unknown deployments (skip error/canceled/building) into their matching project
  for (const dep of parsedDeployments.deployments) {
    if (dep.status === 'error' || dep.status === 'canceled' || dep.status === 'building') continue;
    const rawKey = (dep.projectName || '').toLowerCase();
    let entry = rawKey ? projectMap.get(rawKey) : null;
    if (!entry && rawKey) {
      // Match by prefix when deployment host shortened the project name
      for (const [k, v] of projectMap.entries()) {
        if (k.startsWith(rawKey) || rawKey.startsWith(k)) {
          entry = v;
          break;
        }
      }
    }
    if (!entry) {
      const fallbackName = dep.projectName || 'vercel-project';
      const key = fallbackName.toLowerCase();
      entry = projectMap.get(key) ?? {
        name: fallbackName,
        productionUrl: null,
        updatedAt: null,
        deployments: [],
      };
      projectMap.set(key, entry);
    }
    entry.deployments.push(dep);
  }

  const projects = [...projectMap.values()].map((entry) => {
    const readyPreviews = entry.deployments.filter((d) => d.environment === 'preview');
    const readyProds = entry.deployments.filter((d) => d.environment === 'production');
    const productionUrl =
      entry.productionUrl ||
      readyProds[0]?.url ||
      (entry.deployments.length > 1
        ? entry.deployments[entry.deployments.length - 1]?.url
        : entry.deployments[0]?.url) ||
      null;
    const latestPreviewUrl =
      readyPreviews[0]?.url ||
      entry.deployments.find((d) => d.url !== productionUrl)?.url ||
      entry.deployments[0]?.url ||
      productionUrl ||
      null;
    return {
      name: entry.name,
      productionUrl,
      latestPreviewUrl,
      hasDedicatedPreview: readyPreviews.length > 0,
      updatedAt: entry.updatedAt,
      deployments: entry.deployments.slice(0, 8),
    };
  });

  const linkedName = linkedProject?.projectName || null;
  const selected =
    (linkedName && projects.find((p) => p.name.toLowerCase() === linkedName.toLowerCase())) ||
    projects[0] ||
    null;

  const urls = selected
    ? [
        ...new Set(
          [
            selected.latestPreviewUrl,
            selected.productionUrl,
            ...selected.deployments.map((d) => d.url),
          ].filter(Boolean),
        ),
      ].slice(0, 10)
    : [];

  return {
    ok: projects.length > 0 || Boolean(account),
    account,
    scope,
    linkedProjectName: linkedName,
    selectedProject: selected?.name ?? null,
    projects,
    latestPreviewUrl: selected?.latestPreviewUrl ?? null,
    productionCandidateUrl: selected?.productionUrl ?? null,
    urls,
    message:
      projects.length > 0
        ? `Loaded ${projects.length} Vercel project${projects.length === 1 ? '' : 's'}${account ? ` for ${account}` : ''}.`
        : account
          ? `Signed in to Vercel as ${account}, but no deployed projects were found yet.`
          : 'No Vercel projects or deployments were returned. Sign in with `vercel login` first.',
  };
}

/**
 * Opt-in helper: finds Vercel projects and latest preview/live URLs via local `vercel` CLI.
 * Only invoke when the user explicitly clicks "Find latest Vercel preview" or "Load Vercel projects".
 */
export async function findLatestVercelPreview({
  projectDir = '',
  approved = false,
  execFn = null,
} = {}) {
  return listVercelProjectsAndDeployments({ projectDir, approved, execFn });
}
