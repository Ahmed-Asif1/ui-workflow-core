/** Safe repository listing (GitHub/GitLab), local project discovery, and non-executing git clone/pull into work/repos/. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { isWithin, sameProjectPath } from './index.mjs';
import { safeDiagnosticMessage } from './safe-diagnostics.mjs';
import { normalizeGitLabBaseUrl } from './studio-auth.mjs';
import { runSecurityReviewPipeline } from './security-workflow.mjs';
import {
  extractPreviewUrlFromOutput,
  parseGitHubRemote,
  parseGitLabRemote,
} from './project-autodetect.mjs';

const execFileAsync = promisify(execFile);

const REPO_PROVIDERS = new Set(['github', 'gitlab']);
const SLUG_SEGMENT_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$/;
const BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$/;
const RESERVED_WIN_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

function repoError(code, message, status = 400) {
  return Object.assign(new Error(message), { code, status });
}

export function validateRepoSegment(segment, label = 'name') {
  if (
    typeof segment !== 'string' ||
    !segment ||
    segment.length > 100 ||
    segment.includes('..') ||
    segment.startsWith('-') ||
    segment.startsWith('.') ||
    segment.endsWith('.') ||
    RESERVED_WIN_RE.test(segment) ||
    !SLUG_SEGMENT_RE.test(segment)
  ) {
    throw repoError(
      'REPO_SLUG_INVALID',
      `Invalid repository ${label}. Use letters, numbers, dots, underscores, or hyphens without path traversal.`,
      400,
    );
  }
  return segment;
}

export function validateRepoSlug({ provider, owner, repo }) {
  if (typeof provider !== 'string' || !REPO_PROVIDERS.has(provider)) {
    throw repoError('REPO_PROVIDER_INVALID', 'Repository provider must be GitHub or GitLab.', 400);
  }
  if (typeof owner !== 'string' || !owner.trim() || owner.includes('\\') || owner.length > 160) {
    throw repoError('REPO_SLUG_INVALID', 'Invalid repository owner or group.', 400);
  }
  const ownerSegments = owner.trim().split('/');
  if (
    ownerSegments.length < 1 ||
    ownerSegments.length > (provider === 'gitlab' ? 4 : 1) ||
    ownerSegments.some((seg) => !seg)
  ) {
    throw repoError(
      'REPO_SLUG_INVALID',
      provider === 'github'
        ? 'GitHub repository owner must be a single username or organization.'
        : 'GitLab group path must have 1 to 4 valid segments.',
      400,
    );
  }
  for (const seg of ownerSegments) {
    validateRepoSegment(seg, 'owner');
  }
  const cleanRepo = typeof repo === 'string' ? repo.trim().replace(/\.git$/i, '') : '';
  validateRepoSegment(cleanRepo, 'repository name');
  return {
    provider,
    owner: ownerSegments.join('/'),
    ownerSegments,
    repo: cleanRepo,
    fullName: `${ownerSegments.join('/')}/${cleanRepo}`,
  };
}

export function validateBranchName(branch) {
  if (branch === undefined || branch === null || branch === '') return '';
  if (
    typeof branch !== 'string' ||
    !BRANCH_RE.test(branch) ||
    branch.includes('..') ||
    branch.includes('//') ||
    branch.endsWith('/') ||
    branch.endsWith('.lock') ||
    branch.startsWith('-')
  ) {
    throw repoError('REPO_BRANCH_INVALID', 'Invalid Git branch name.', 400);
  }
  return branch;
}

export function parseRemoteRepoUrl(rawUrl, { gitlabBaseUrl = 'https://gitlab.com' } = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim() || rawUrl.length > 500) {
    throw repoError('REPO_URL_INVALID', 'Paste a valid https:// GitHub or GitLab repository URL.');
  }
  const trimmed = rawUrl.trim();
  if (trimmed.startsWith('-')) {
    throw repoError('REPO_URL_INVALID', 'Repository URL cannot start with a hyphen.');
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw repoError('REPO_URL_INVALID', 'Paste a valid https:// GitHub or GitLab repository URL.');
  }
  if (parsed.protocol !== 'https:') {
    throw repoError(
      'REPO_URL_PROTOCOL',
      'Only https:// GitHub and GitLab repository URLs are supported.',
    );
  }
  if (parsed.username || parsed.password) {
    throw repoError(
      'REPO_URL_CREDENTIALS',
      'Remove embedded credentials from the repository URL; sign in via Studio Account instead.',
    );
  }
  const host = parsed.hostname.toLowerCase();
  const normalizedGitLab = normalizeGitLabBaseUrl(gitlabBaseUrl);
  const gitlabHost = new URL(normalizedGitLab).hostname.toLowerCase();
  let provider;
  let baseUrl;
  if (host === 'github.com') {
    provider = 'github';
    baseUrl = 'https://github.com';
  } else if (host === 'gitlab.com' || host === gitlabHost || host.startsWith('gitlab.')) {
    provider = 'gitlab';
    baseUrl = parsed.origin;
  } else {
    throw repoError(
      'REPO_HOST_UNSUPPORTED',
      'Only github.com and GitLab HTTPS repositories are supported.',
    );
  }
  const rawSegments = parsed.pathname.split('/').filter(Boolean);
  if (rawSegments.length < 2) {
    throw repoError('REPO_URL_INVALID', 'Repository URL must include owner and repository name.');
  }
  const rawRepo = decodeURIComponent(rawSegments.at(-1)).replace(/\.git$/i, '');
  const rawOwner = rawSegments
    .slice(0, -1)
    .map((s) => decodeURIComponent(s))
    .join('/');
  const validated = validateRepoSlug({ provider, owner: rawOwner, repo: rawRepo });
  const cloneUrl = `${baseUrl}/${validated.owner}/${validated.repo}.git`;
  return {
    ...validated,
    baseUrl,
    cloneUrl,
    htmlUrl: `${baseUrl}/${validated.owner}/${validated.repo}`,
  };
}

export async function assertNoSymlinkChain(root, targetPath) {
  const resolvedRoot = path.resolve(root);
  const resolvedTarget = path.resolve(targetPath);
  if (!isWithin(resolvedRoot, resolvedTarget)) {
    throw repoError('REPO_PATH_TRAVERSAL', 'Repository destination escaped work/repos/.', 400);
  }
  const rel = path.relative(resolvedRoot, resolvedTarget);
  const parts = rel ? rel.split(path.sep).filter(Boolean) : [];
  let current = resolvedRoot;
  // Check root itself if it exists.
  try {
    const rootStat = await fs.lstat(current);
    if (rootStat.isSymbolicLink()) {
      throw repoError('REPO_SYMLINK_REJECTED', 'Symlinked workspace directories are not allowed.');
    }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  for (const part of parts) {
    current = path.join(current, part);
    try {
      const stat = await fs.lstat(current);
      if (stat.isSymbolicLink()) {
        throw repoError(
          'REPO_SYMLINK_REJECTED',
          'Refusing to clone or pull into a symlinked directory.',
        );
      }
      if (!stat.isDirectory()) {
        throw repoError('REPO_PATH_CONFLICT', 'Destination path already exists as a file.');
      }
    } catch (error) {
      if (error.code === 'ENOENT') break;
      throw error;
    }
  }
  return resolvedTarget;
}

export async function resolveSafeRepoTarget({ hubRoot, provider, owner, repo }) {
  const slug = validateRepoSlug({ provider, owner, repo });
  const reposRoot = path.resolve(hubRoot, 'work', 'repos');
  const targetDir = path.resolve(reposRoot, slug.provider, ...slug.ownerSegments, slug.repo);
  if (!isWithin(reposRoot, targetDir)) {
    throw repoError('REPO_PATH_TRAVERSAL', 'Repository path escaped work/repos/.', 400);
  }
  await assertNoSymlinkChain(path.resolve(hubRoot, 'work'), targetDir);
  return { ...slug, reposRoot, targetDir };
}

export function buildSafeCloneArgs({ cloneUrl, targetDir, branch = '' }) {
  if (typeof cloneUrl !== 'string' || !/^https:\/\//i.test(cloneUrl) || cloneUrl.startsWith('-')) {
    throw repoError('REPO_URL_INVALID', 'Clone URL must be an https:// URL.');
  }
  const safeBranch = validateBranchName(branch);
  return [
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.symlinks=false',
    '-c',
    'protocol.file.allow=never',
    'clone',
    '--depth',
    '1',
    ...(safeBranch ? ['--branch', safeBranch] : []),
    '--',
    cloneUrl,
    targetDir,
  ];
}

export function buildSafePullArgs({ targetDir, branch = '' }) {
  const safeBranch = validateBranchName(branch);
  return [
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.symlinks=false',
    '-c',
    'protocol.file.allow=never',
    '-C',
    targetDir,
    'pull',
    '--ff-only',
    '--depth',
    '1',
    ...(safeBranch ? ['origin', safeBranch] : []),
  ];
}

export function buildSafePushArgs({ targetDir, branchName }) {
  const safeBranch = validateBranchName(branchName);
  if (!safeBranch) {
    throw repoError('REPO_BRANCH_INVALID', 'A review branch name is required to push.', 400);
  }
  if (['main', 'master'].includes(safeBranch.toLowerCase())) {
    throw repoError(
      'REPO_PROTECTED_BRANCH',
      'Refusing to push directly to main or master. Push a separate review branch instead.',
      400,
    );
  }
  return [
    '-c',
    'core.hooksPath=/dev/null',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.symlinks=false',
    '-c',
    'protocol.file.allow=never',
    '-C',
    targetDir,
    'push',
    '-u',
    'origin',
    safeBranch,
  ];
}

function buildSafeGitEnv({ provider, cloneUrl, token }) {
  const env = {
    ...process.env,
    GIT_TERMINAL_PROMPT: '0',
    GIT_ASKPASS: 'echo',
  };
  if (token && cloneUrl) {
    const origin = new URL(cloneUrl).origin;
    const basicUser = provider === 'gitlab' ? 'oauth2' : 'x-access-token';
    const encoded = Buffer.from(`${basicUser}:${token}`, 'utf8').toString('base64');
    env.GIT_CONFIG_COUNT = '1';
    env.GIT_CONFIG_KEY_0 = `http.${origin}/.extraHeader`;
    env.GIT_CONFIG_VALUE_0 = `Authorization: Basic ${encoded}`;
  }
  return env;
}

async function defaultExecGit(args, { env, timeout = 60_000 } = {}) {
  const result = await execFileAsync('git', args, {
    windowsHide: true,
    timeout,
    maxBuffer: 4 * 1024 * 1024,
    encoding: 'utf8',
    env,
  });
  return { stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

function stripRepoCopySuffix(name) {
  return String(name ?? '')
    .trim()
    .toLowerCase()
    .replace(
      /(?:[-_\s]+studio[-_\s]?copy|[-_\s]+copy|\s*\(copy\)|[-_\s]+worktree)(?:[-_\s]*\d+)?$/i,
      '',
    )
    .trim();
}

async function readOriginRepoIdentity(dir) {
  try {
    const configPath = path.join(dir, '.git', 'config');
    const stat = await fs.lstat(configPath).catch(() => null);
    if (!stat || stat.isSymbolicLink() || !stat.isFile() || stat.size > 64 * 1024) return null;
    const raw = await fs.readFile(configPath, 'utf8');
    const originBlock = raw.match(/\[remote\s+"origin"\]([\s\S]*?)(?:\n\[|$)/i);
    const urlMatch = (originBlock?.[1] ?? raw).match(/^\s*url\s*=\s*(.+)$/m);
    if (!urlMatch) return null;
    const rawUrl = urlMatch[1].trim().replace(/\.git$/i, '');
    const sshMatch = rawUrl.match(/^git@[^:]+:(.+)$/i);
    if (sshMatch) return sshMatch[1].replace(/^\/+|\/+$/g, '').toLowerCase();
    try {
      const parsed = new URL(rawUrl);
      return parsed.pathname.replace(/^\/+|\/+$/g, '').toLowerCase() || null;
    } catch {
      return null;
    }
  } catch {
    return null;
  }
}

async function inspectLocalRepoState(targetDir) {
  try {
    const stat = await fs.lstat(targetDir);
    if (stat.isSymbolicLink() || !stat.isDirectory()) return { exists: false, isGit: false };
    const gitStat = await fs.lstat(path.join(targetDir, '.git')).catch(() => null);
    const isGit = Boolean(gitStat && !gitStat.isSymbolicLink());
    return { exists: true, isGit };
  } catch {
    return { exists: false, isGit: false };
  }
}

export class StudioRepositories {
  #hubRoot;
  #auth;
  #fetch;
  #execGit;
  #remoteCache = null;

  constructor({ hubRoot, auth, fetchImpl = fetch, execGit = defaultExecGit } = {}) {
    if (!hubRoot) throw repoError('REPO_HUB_ROOT', 'Hub root directory is required.');
    this.#hubRoot = path.resolve(hubRoot);
    this.#auth = auth;
    this.#fetch = fetchImpl;
    this.#execGit = execGit;
  }

  async #fetchGitHubRepos(token) {
    const response = await this.#fetch(
      'https://api.github.com/user/repos?sort=updated&per_page=100&affiliation=owner,collaborator,organization_member',
      {
        method: 'GET',
        headers: {
          authorization: `Bearer ${token}`,
          accept: 'application/vnd.github+json',
          'x-github-api-version': '2022-11-28',
          'user-agent': 'ui-design-studio',
        },
        signal: AbortSignal.timeout(15_000),
      },
    );
    if (!response.ok) {
      throw repoError(
        'REPO_REMOTE_LIST_FAILED',
        `GitHub could not list repositories (HTTP ${response.status}). Check token scopes or sign in again.`,
        response.status === 401 ? 401 : 502,
      );
    }
    const items = await response.json();
    if (!Array.isArray(items)) return [];
    const results = [];
    for (const item of items) {
      try {
        const owner = String(item?.owner?.login ?? '');
        const repo = String(item?.name ?? '');
        const slug = validateRepoSlug({ provider: 'github', owner, repo });
        results.push({
          id: `github:${slug.fullName}`,
          provider: 'github',
          fullName: slug.fullName,
          owner: slug.owner,
          name: slug.repo,
          defaultBranch:
            typeof item.default_branch === 'string' && BRANCH_RE.test(item.default_branch)
              ? item.default_branch
              : 'main',
          private: Boolean(item.private),
          description:
            typeof item.description === 'string' ? item.description.trim().slice(0, 180) : '',
          updatedAt: item.updated_at || item.pushed_at || null,
          htmlUrl: `https://github.com/${slug.owner}/${slug.repo}`,
          cloneUrl: `https://github.com/${slug.owner}/${slug.repo}.git`,
        });
      } catch {
        // Omit repos with unsafe slugs.
      }
    }
    return results;
  }

  async #fetchGitLabRepos(token, baseUrl, { userId = '', username = '' } = {}) {
    const normalized = normalizeGitLabBaseUrl(baseUrl);
    let response = await this.#fetch(
      `${normalized}/api/v4/projects?membership=true&order_by=updated_at&sort=desc&per_page=100&simple=true`,
      {
        method: 'GET',
        headers: {
          authorization: `Bearer ${token}`,
          accept: 'application/json',
          'user-agent': 'ui-design-studio',
        },
        signal: AbortSignal.timeout(15_000),
      },
    );
    if (!response.ok && response.status === 403 && (userId || username)) {
      const targetUser = encodeURIComponent(userId || username);
      response = await this.#fetch(
        `${normalized}/api/v4/users/${targetUser}/projects?order_by=updated_at&sort=desc&per_page=100&simple=true`,
        {
          method: 'GET',
          headers: {
            accept: 'application/json',
            'user-agent': 'ui-design-studio',
          },
          signal: AbortSignal.timeout(15_000),
        },
      );
    }
    if (!response.ok) {
      throw repoError(
        'REPO_REMOTE_LIST_FAILED',
        `GitLab could not list repositories (HTTP ${response.status}). Check token scopes or sign in again.`,
        response.status === 401 ? 401 : 502,
      );
    }
    const items = await response.json();
    if (!Array.isArray(items)) return [];
    const results = [];
    for (const item of items) {
      try {
        const pathWithNamespace = String(item?.path_with_namespace ?? '');
        const parts = pathWithNamespace.split('/').filter(Boolean);
        if (parts.length < 2) continue;
        const repo = parts.at(-1);
        const owner = parts.slice(0, -1).join('/');
        const slug = validateRepoSlug({ provider: 'gitlab', owner, repo });
        results.push({
          id: `gitlab:${slug.fullName}`,
          provider: 'gitlab',
          fullName: slug.fullName,
          owner: slug.owner,
          name: slug.repo,
          defaultBranch:
            typeof item.default_branch === 'string' && BRANCH_RE.test(item.default_branch)
              ? item.default_branch
              : 'main',
          private: item.visibility !== 'public',
          description:
            typeof item.description === 'string' ? item.description.trim().slice(0, 180) : '',
          updatedAt: item.last_activity_at || null,
          htmlUrl: `${normalized}/${slug.owner}/${slug.repo}`,
          cloneUrl: `${normalized}/${slug.owner}/${slug.repo}.git`,
        });
      } catch {
        // Omit projects with unsafe slugs.
      }
    }
    return results;
  }

  async #scanClonedRepos() {
    const reposRoot = path.join(this.#hubRoot, 'work', 'repos');
    const found = [];
    const walk = async (dir, provider, parts = [], depth = 0) => {
      if (depth > 5) return;
      let entries;
      try {
        entries = await fs.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        if (entry.isSymbolicLink() || !entry.isDirectory() || entry.name.startsWith('.')) continue;
        const nextPath = path.join(dir, entry.name);
        const gitDir = path.join(nextPath, '.git');
        const gitStat = await fs.lstat(gitDir).catch(() => null);
        if (gitStat && !gitStat.isSymbolicLink()) {
          if (parts.length >= 1) {
            const owner = parts.join('/');
            const repo = entry.name;
            const stat = await fs.stat(nextPath).catch(() => null);
            found.push({
              id: `local-clone:${provider}:${owner}/${repo}`,
              provider,
              fullName: `${owner}/${repo}`,
              owner,
              name: repo,
              defaultBranch: 'main',
              localStatus: 'synced',
              localPath: nextPath,
              updatedAt: stat ? new Date(stat.mtimeMs).toISOString() : null,
            });
          }
          continue;
        }
        await walk(nextPath, provider, [...parts, entry.name], depth + 1);
      }
    };
    for (const provider of ['github', 'gitlab']) {
      await walk(path.join(reposRoot, provider), provider, [], 0);
    }
    return found;
  }

  async list({ query = '', page = 1, perPage = 10, forceSync = false, recentProjects = [] } = {}) {
    const creds = await this.#auth.resolveActiveCredentials();
    const accountProvider = creds?.provider ?? null;
    const canListRemote = accountProvider === 'github' || accountProvider === 'gitlab';
    let remoteItems = [];
    let syncedAt = this.#remoteCache?.syncedAt ?? null;
    let remoteError = null;

    if (canListRemote) {
      const cacheKey = `${creds.provider}:${creds.username}:${creds.baseUrl ?? ''}`;
      const cacheFresh =
        !forceSync &&
        this.#remoteCache &&
        this.#remoteCache.key === cacheKey &&
        Date.now() - this.#remoteCache.syncedAt < 60_000;
      if (cacheFresh) {
        remoteItems = this.#remoteCache.items;
      } else {
        try {
          remoteItems =
            creds.provider === 'github'
              ? await this.#fetchGitHubRepos(creds.token)
              : await this.#fetchGitLabRepos(creds.token, creds.baseUrl, {
                  userId: creds.id,
                  username: creds.username,
                });
          syncedAt = Date.now();
          this.#remoteCache = { key: cacheKey, syncedAt, items: remoteItems };
        } catch (error) {
          remoteError = safeDiagnosticMessage(error?.message || 'Could not sync repositories.');
          remoteItems = this.#remoteCache?.key === cacheKey ? this.#remoteCache.items : [];
        }
      }
    } else {
      this.#remoteCache = null;
    }

    const enrichedRemote = await Promise.all(
      remoteItems.map(async (repo) => {
        const targetDir = path.resolve(
          this.#hubRoot,
          'work',
          'repos',
          repo.provider,
          ...repo.owner.split('/'),
          repo.name,
        );
        const local = await inspectLocalRepoState(targetDir);
        return {
          ...repo,
          localStatus: local.isGit ? 'synced' : 'not-cloned',
          localPath: local.isGit ? targetDir : null,
        };
      }),
    );

    const clonedOnDisk = await this.#scanClonedRepos();
    const remoteLocalPaths = new Set(
      enrichedRemote.map((r) => r.localPath?.toLowerCase()).filter(Boolean),
    );
    const remoteFullNames = new Set(enrichedRemote.map((r) => r.fullName.toLowerCase()));
    const remoteShortNames = new Set(enrichedRemote.map((r) => stripRepoCopySuffix(r.name)));

    const seenPaths = new Set();
    const seenOrigins = new Set(remoteFullNames);
    const seenBaseNames = new Set(remoteShortNames);
    const seenAllLocalPaths = new Set();
    const localProjects = [];
    const allLocalProjects = [];

    for (const cloned of clonedOnDisk) {
      const lowerPath = cloned.localPath.toLowerCase();
      const lowerFull = cloned.fullName.toLowerCase();
      seenPaths.add(lowerPath);
      seenOrigins.add(lowerFull);
      seenBaseNames.add(stripRepoCopySuffix(cloned.name));
      const localEntry = {
        id: cloned.id,
        name: cloned.fullName,
        path: cloned.localPath,
        provider: cloned.provider,
        defaultBranch: cloned.defaultBranch,
        localStatus: 'synced',
        updatedAt: cloned.updatedAt,
      };
      if (!seenAllLocalPaths.has(lowerPath)) {
        seenAllLocalPaths.add(lowerPath);
        allLocalProjects.push(localEntry);
      }
      // Do not duplicate a cloned repo in localProjects when already in the remote list.
      if (remoteLocalPaths.has(lowerPath) || remoteFullNames.has(lowerFull)) continue;
      localProjects.push(localEntry);
    }

    // Sort non-copy folders ahead of *-studio-copy working copies so originals always win dedup.
    const sortedRecent = [...recentProjects].sort((a, b) => {
      const aName = typeof a === 'string' ? path.basename(a) : '';
      const bName = typeof b === 'string' ? path.basename(b) : '';
      const aIsCopy = stripRepoCopySuffix(aName) !== aName.trim().toLowerCase();
      const bIsCopy = stripRepoCopySuffix(bName) !== bName.trim().toLowerCase();
      return Number(aIsCopy) - Number(bIsCopy);
    });

    for (const rawPath of sortedRecent) {
      if (typeof rawPath !== 'string' || !path.isAbsolute(rawPath)) continue;
      const resolved = path.resolve(rawPath);
      const lowerPath = resolved.toLowerCase();
      if (seenPaths.has(lowerPath)) continue;
      const stat = await fs.lstat(resolved).catch(() => null);
      if (!stat || stat.isSymbolicLink() || !stat.isDirectory()) continue;

      const folderName = path.basename(resolved);
      const baseName = stripRepoCopySuffix(folderName);
      const isStudioCopy = baseName !== folderName.trim().toLowerCase();
      const originSlug = await readOriginRepoIdentity(resolved);

      const localEntry = {
        id: `local:${resolved}`,
        name: folderName,
        path: resolved,
        provider: 'local',
        defaultBranch: 'local',
        localStatus: 'local',
        updatedAt: new Date(stat.mtimeMs).toISOString(),
      };
      if (!seenAllLocalPaths.has(lowerPath) && !isStudioCopy) {
        seenAllLocalPaths.add(lowerPath);
        allLocalProjects.push(localEntry);
      }

      if (seenPaths.has(lowerPath) || remoteLocalPaths.has(lowerPath)) continue;
      // Deduplicate in localProjects when a local folder or *-studio-copy belongs to an already-listed synced/local repo.
      if (originSlug && seenOrigins.has(originSlug)) {
        seenPaths.add(lowerPath);
        continue;
      }
      if (isStudioCopy && baseName && seenBaseNames.has(baseName)) {
        seenPaths.add(lowerPath);
        continue;
      }

      seenPaths.add(lowerPath);
      if (originSlug) seenOrigins.add(originSlug);
      if (baseName) seenBaseNames.add(baseName);
      localProjects.push(localEntry);
    }

    const q = typeof query === 'string' ? query.trim().toLowerCase() : '';
    const filteredRemote = q
      ? enrichedRemote.filter((r) =>
          [r.fullName, r.description, r.defaultBranch, r.provider]
            .join(' ')
            .toLowerCase()
            .includes(q),
        )
      : enrichedRemote;
    const filteredLocal = q
      ? localProjects.filter((p) =>
          [p.name, p.path, p.provider].join(' ').toLowerCase().includes(q),
        )
      : localProjects;
    const filteredAllLocal = q
      ? allLocalProjects.filter((p) =>
          [p.name, p.path, p.provider].join(' ').toLowerCase().includes(q),
        )
      : allLocalProjects;

    const safePerPage = Math.max(5, Math.min(50, Number(perPage) || 10));
    const total = filteredRemote.length;
    const totalPages = Math.max(1, Math.ceil(total / safePerPage));
    const safePage = Math.max(1, Math.min(totalPages, Number(page) || 1));
    const pagedRemote = filteredRemote.slice((safePage - 1) * safePerPage, safePage * safePerPage);

    return {
      authenticated: Boolean(creds),
      accountProvider,
      canListRemote,
      remoteError,
      syncedAt,
      remoteRepos: pagedRemote,
      localProjects: filteredLocal,
      allLocalProjects: filteredAllLocal,
      pagination: {
        page: safePage,
        perPage: safePerPage,
        total,
        totalPages,
      },
    };
  }

  async cloneOrPull({ provider, owner, repo, branch = '', cloneUrl = '', approved = false }) {
    if (approved !== true) {
      throw repoError(
        'REPO_APPROVAL_REQUIRED',
        'Explicit user action is required before cloning or pulling a repository.',
        403,
      );
    }
    const target = await resolveSafeRepoTarget({
      hubRoot: this.#hubRoot,
      provider,
      owner,
      repo,
    });
    const safeBranch = validateBranchName(branch);
    const creds = await this.#auth.resolveActiveCredentials();
    const matchingToken = creds && creds.provider === target.provider ? creds.token : '';
    const defaultBase =
      target.provider === 'github'
        ? 'https://github.com'
        : normalizeGitLabBaseUrl(
            creds?.provider === 'gitlab' ? creds.baseUrl : 'https://gitlab.com',
          );
    const resolvedUrl = cloneUrl
      ? parseRemoteRepoUrl(cloneUrl, { gitlabBaseUrl: defaultBase }).cloneUrl
      : `${defaultBase}/${target.owner}/${target.repo}.git`;

    const state = await inspectLocalRepoState(target.targetDir);
    const gitEnv = buildSafeGitEnv({
      provider: target.provider,
      cloneUrl: resolvedUrl,
      token: matchingToken,
    });

    const scrub = (msg) => {
      let clean = String(msg || 'Git operation failed.');
      if (matchingToken) clean = clean.replaceAll(matchingToken, '[redacted]');
      return safeDiagnosticMessage(clean);
    };

    if (state.exists && state.isGit) {
      const pullArgs = buildSafePullArgs({ targetDir: target.targetDir, branch: safeBranch });
      try {
        await this.#execGit(pullArgs, { env: gitEnv });
      } catch (error) {
        throw repoError(
          'REPO_PULL_FAILED',
          `Could not fast-forward pull ${target.fullName}: ${scrub(error.stderr || error.message)}`,
          502,
        );
      }
      return {
        action: 'pulled',
        provider: target.provider,
        fullName: target.fullName,
        owner: target.owner,
        repo: target.repo,
        localPath: target.targetDir,
      };
    }
    if (state.exists && !state.isGit) {
      throw repoError(
        'REPO_PATH_CONFLICT',
        `Folder ${target.fullName} already exists without a valid Git checkout.`,
        409,
      );
    }

    await fs.mkdir(path.dirname(target.targetDir), { recursive: true });
    await assertNoSymlinkChain(path.resolve(this.#hubRoot, 'work'), target.targetDir);
    const cloneArgs = buildSafeCloneArgs({
      cloneUrl: resolvedUrl,
      targetDir: target.targetDir,
      branch: safeBranch,
    });
    try {
      await this.#execGit(cloneArgs, { env: gitEnv });
    } catch (error) {
      // Remove any half-created directory if clone failed.
      await fs.rm(target.targetDir, { recursive: true, force: true }).catch(() => {});
      throw repoError(
        'REPO_CLONE_FAILED',
        `Could not clone ${target.fullName}: ${scrub(error.stderr || error.message)}`,
        502,
      );
    }
    // Verify cloned checkout is not a symlinked root.
    await assertNoSymlinkChain(path.resolve(this.#hubRoot, 'work'), target.targetDir);
    return {
      action: 'cloned',
      provider: target.provider,
      fullName: target.fullName,
      owner: target.owner,
      repo: target.repo,
      localPath: target.targetDir,
    };
  }

  async addByUrl({ url, branch = '', approved = false }) {
    const creds = await this.#auth.resolveActiveCredentials();
    const parsed = parseRemoteRepoUrl(url, {
      gitlabBaseUrl: creds?.provider === 'gitlab' ? creds.baseUrl : 'https://gitlab.com',
    });
    return this.cloneOrPull({
      provider: parsed.provider,
      owner: parsed.owner,
      repo: parsed.repo,
      branch,
      cloneUrl: parsed.cloneUrl,
      approved,
    });
  }

  async quickQa({ project }) {
    if (typeof project !== 'string' || !path.isAbsolute(project) || /[\x00-\x1f]/.test(project)) {
      throw repoError('REPO_PROJECT_INVALID', 'Provide a valid local project folder for Quick QA.');
    }
    const resolved = path.resolve(project);
    const stat = await fs.lstat(resolved).catch(() => null);
    if (!stat || stat.isSymbolicLink() || !stat.isDirectory()) {
      throw repoError('REPO_PROJECT_INVALID', 'Project folder does not exist or is a symlink.');
    }
    const report = await runSecurityReviewPipeline({
      projectDir: resolved,
      hubRoot: this.#hubRoot,
    });
    return {
      project: resolved,
      status: report.status,
      score: report.score,
      summary: {
        securityFindings: report.summary.securityCount,
        craftFindings: Math.max(0, report.summary.total - report.summary.securityCount),
        totalFindings: report.summary.total,
        critical: report.summary.critical,
        high: report.summary.high,
        medium: report.summary.medium,
        low: report.summary.low,
        scannersRun: report.summary.scannersRun,
        escalationRequired: report.summary.escalationRequired,
      },
      stages: report.stages,
      signals: report.signals ?? null,
      findings: (report.findings ?? []).slice(0, 12),
      repairHints: (report.findings ?? []).slice(0, 12).map((f) => ({
        code: f.code,
        severity: f.severity,
        category: f.category,
        path: f.path ?? undefined,
        line: f.line ?? undefined,
        hint: f.action || f.message,
      })),
      checkedAt: new Date().toISOString(),
    };
  }

  async pushBranchAndOpenPr({
    projectDir,
    branchName,
    baseBranch = '',
    title = '',
    bodyText = '',
    approved = false,
  }) {
    if (approved !== true) {
      throw repoError(
        'SHIP_APPROVAL_REQUIRED',
        'Explicit confirmation is required before pushing a branch or opening a pull request.',
        403,
      );
    }
    if (
      typeof projectDir !== 'string' ||
      !path.isAbsolute(projectDir) ||
      /[\x00-\x1f]/.test(projectDir)
    ) {
      throw repoError('REPO_PROJECT_INVALID', 'Provide a valid local Git project folder.', 400);
    }
    const resolvedDir = path.resolve(projectDir);
    const stat = await fs.lstat(resolvedDir).catch(() => null);
    if (!stat || stat.isSymbolicLink() || !stat.isDirectory()) {
      throw repoError(
        'REPO_PROJECT_INVALID',
        'Project folder does not exist or is a symlink.',
        400,
      );
    }
    const safeBranch = validateBranchName(branchName);
    if (!safeBranch) {
      throw repoError('REPO_BRANCH_INVALID', 'A valid review branch name is required.', 400);
    }
    if (['main', 'master'].includes(safeBranch.toLowerCase())) {
      throw repoError(
        'REPO_PROTECTED_BRANCH',
        'Refusing to push directly to main or master. Push a review branch instead.',
        400,
      );
    }

    const remoteRes = await this.#execGit(
      [
        '-c',
        'core.hooksPath=/dev/null',
        '-c',
        'core.fsmonitor=false',
        '-C',
        resolvedDir,
        'remote',
        'get-url',
        'origin',
      ],
      { timeout: 5000 },
    ).catch(() => ({ stdout: '' }));
    const rawOrigin = String(remoteRes?.stdout ?? '').trim();
    const gh = parseGitHubRemote(rawOrigin);
    const gl = gh ? null : parseGitLabRemote(rawOrigin);
    const remote = gh
      ? { provider: 'github', ...gh, cloneUrl: `https://github.com/${gh.fullName}.git` }
      : gl
        ? { provider: 'gitlab', ...gl, cloneUrl: `${gl.baseUrl}/${gl.fullName}.git` }
        : null;

    let resolvedBase = validateBranchName(baseBranch);
    if (!resolvedBase) {
      const symRef = await this.#execGit(
        [
          '-c',
          'core.hooksPath=/dev/null',
          '-c',
          'core.fsmonitor=false',
          '-C',
          resolvedDir,
          'symbolic-ref',
          '--short',
          'refs/remotes/origin/HEAD',
        ],
        { timeout: 4000 },
      ).catch(() => ({ stdout: '' }));
      const detectedBase = String(symRef?.stdout ?? '')
        .trim()
        .replace(/^origin\//, '');
      resolvedBase = detectedBase && BRANCH_RE.test(detectedBase) ? detectedBase : 'main';
    }

    const creds = await this.#auth?.resolveActiveCredentials?.().catch(() => null);
    const matchingToken = remote && creds && creds.provider === remote.provider ? creds.token : '';

    const scrub = (msg) => {
      let clean = String(msg || 'Git operation failed.');
      if (matchingToken) clean = clean.replaceAll(matchingToken, '[redacted]');
      clean = clean
        .replace(/(https?:\/\/)[^@\s/]+@/gi, '$1[redacted]@')
        .replace(/\b(?:ghp|gho|ghu|ghs|ghr|github_pat|glpat)_[A-Za-z0-9_-]{8,}\b/g, '[redacted]');
      return safeDiagnosticMessage(clean);
    };

    const gitEnv = buildSafeGitEnv({
      provider: remote?.provider ?? 'github',
      cloneUrl: remote?.cloneUrl ?? '',
      token: matchingToken,
    });

    const pushArgs = buildSafePushArgs({ targetDir: resolvedDir, branchName: safeBranch });
    try {
      await this.#execGit(pushArgs, { env: gitEnv, timeout: 60_000 });
    } catch (error) {
      throw repoError(
        'REPO_PUSH_FAILED',
        `Could not push branch "${safeBranch}": ${scrub(error.stderr || error.message)}`,
        502,
      );
    }

    const prTitle =
      String(title || `UI Studio review: ${safeBranch}`)
        .trim()
        .slice(0, 140) || `UI Studio review: ${safeBranch}`;
    const prBody = String(bodyText || 'Reviewed UI changes prepared locally in UI Design Studio.')
      .trim()
      .slice(0, 8000);

    let prCreated = false;
    let prNumber = null;
    let prUrl = null;
    let openPrUrl = remote
      ? remote.provider === 'github'
        ? `${remote.webUrl}/compare/${encodeURIComponent(resolvedBase)}...${encodeURIComponent(safeBranch)}?expand=1&title=${encodeURIComponent(prTitle)}`
        : `${remote.webUrl}/-/merge_requests/new?merge_request%5Bsource_branch%5D=${encodeURIComponent(safeBranch)}&merge_request%5Btarget_branch%5D=${encodeURIComponent(resolvedBase)}`
      : null;

    if (remote?.provider === 'github' && matchingToken) {
      const ghHeaders = {
        authorization: `Bearer ${matchingToken}`,
        accept: 'application/vnd.github+json',
        'content-type': 'application/json',
        'x-github-api-version': '2022-11-28',
        'user-agent': 'ui-design-studio',
      };
      const prResp = await this.#fetch(
        `https://api.github.com/repos/${remote.owner}/${remote.repo}/pulls`,
        {
          method: 'POST',
          headers: ghHeaders,
          body: JSON.stringify({
            title: prTitle,
            head: safeBranch,
            base: resolvedBase,
            body: prBody,
          }),
          signal: AbortSignal.timeout(15_000),
        },
      );
      if (prResp.ok) {
        const created = await prResp.json();
        prCreated = true;
        prNumber = created?.number ?? null;
        prUrl = created?.html_url ?? openPrUrl;
      } else if (prResp.status === 422) {
        const listResp = await this.#fetch(
          `https://api.github.com/repos/${remote.owner}/${remote.repo}/pulls?head=${encodeURIComponent(`${remote.owner}:${safeBranch}`)}&state=open`,
          {
            method: 'GET',
            headers: ghHeaders,
            signal: AbortSignal.timeout(10_000),
          },
        ).catch(() => null);
        if (listResp?.ok) {
          const existing = await listResp.json().catch(() => []);
          if (Array.isArray(existing) && existing[0]?.html_url) {
            prCreated = true;
            prNumber = existing[0].number ?? null;
            prUrl = existing[0].html_url;
          }
        }
      }
    } else if (remote?.provider === 'gitlab' && matchingToken) {
      const base = normalizeGitLabBaseUrl(remote.baseUrl || 'https://gitlab.com');
      const projectEnc = encodeURIComponent(remote.fullName);
      const mrResp = await this.#fetch(`${base}/api/v4/projects/${projectEnc}/merge_requests`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${matchingToken}`,
          accept: 'application/json',
          'content-type': 'application/json',
          'user-agent': 'ui-design-studio',
        },
        body: JSON.stringify({
          source_branch: safeBranch,
          target_branch: resolvedBase,
          title: prTitle,
          description: prBody,
        }),
        signal: AbortSignal.timeout(15_000),
      });
      if (mrResp.ok) {
        const created = await mrResp.json();
        prCreated = true;
        prNumber = created?.iid ?? null;
        prUrl = created?.web_url ?? openPrUrl;
      }
    }

    const previewStatus = await this.getPullRequestPreviewStatus({
      projectDir: resolvedDir,
      branchName: safeBranch,
      prNumber,
    }).catch(() => ({ previewUrl: null, state: 'pending' }));

    return {
      ok: true,
      pushed: true,
      provider: remote?.provider ?? 'git',
      repoFullName: remote?.fullName ?? null,
      branchName: safeBranch,
      baseBranch: resolvedBase,
      prCreated,
      prNumber,
      prUrl: prUrl || openPrUrl,
      openPrUrl,
      previewUrl: previewStatus.previewUrl ?? null,
      previewState: previewStatus.state ?? 'pending',
      statusMessage: prCreated
        ? `Pushed "${safeBranch}" and opened pull request${prNumber ? ` #${prNumber}` : ''}.`
        : `Pushed "${safeBranch}". Open the link below to finish creating your pull request.`,
    };
  }

  async getPullRequestPreviewStatus({ projectDir, branchName, prNumber = null }) {
    if (typeof projectDir !== 'string' || !path.isAbsolute(projectDir)) {
      return { previewUrl: null, state: 'unknown' };
    }
    const resolvedDir = path.resolve(projectDir);
    const safeBranch = validateBranchName(branchName);
    if (!safeBranch) return { previewUrl: null, state: 'unknown' };

    const remoteRes = await this.#execGit(
      [
        '-c',
        'core.hooksPath=/dev/null',
        '-c',
        'core.fsmonitor=false',
        '-C',
        resolvedDir,
        'remote',
        'get-url',
        'origin',
      ],
      { timeout: 4000 },
    ).catch(() => ({ stdout: '' }));
    const gh = parseGitHubRemote(String(remoteRes?.stdout ?? '').trim());
    const creds = await this.#auth?.resolveActiveCredentials?.().catch(() => null);
    if (!gh || creds?.provider !== 'github' || !creds.token) {
      return { previewUrl: null, state: 'pending' };
    }

    const headers = {
      authorization: `Bearer ${creds.token}`,
      accept: 'application/vnd.github+json',
      'x-github-api-version': '2022-11-28',
      'user-agent': 'ui-design-studio',
    };

    // Check commit statuses (Vercel, Cloudflare Pages, Netlify post target_url here)
    const statusResp = await this.#fetch(
      `https://api.github.com/repos/${gh.owner}/${gh.repo}/commits/${encodeURIComponent(safeBranch)}/status`,
      { method: 'GET', headers, signal: AbortSignal.timeout(10_000) },
    ).catch(() => null);
    if (statusResp?.ok) {
      const payload = await statusResp.json().catch(() => null);
      const statuses = Array.isArray(payload?.statuses) ? payload.statuses : [];
      for (const st of statuses) {
        const candidate = String(st?.target_url ?? '');
        const extracted = extractPreviewUrlFromOutput(candidate, 'auto');
        if (extracted.previewUrl) {
          return {
            previewUrl: extracted.previewUrl,
            state: st.state === 'success' ? 'ready' : st.state || 'pending',
            context: st.context || null,
          };
        }
      }
    }

    // Fallback: check PR comments for preview bot URLs (Vercel / Cloudflare / Netlify bots)
    if (prNumber && Number.isFinite(Number(prNumber))) {
      const commentsResp = await this.#fetch(
        `https://api.github.com/repos/${gh.owner}/${gh.repo}/issues/${Number(prNumber)}/comments?per_page=10`,
        { method: 'GET', headers, signal: AbortSignal.timeout(10_000) },
      ).catch(() => null);
      if (commentsResp?.ok) {
        const comments = await commentsResp.json().catch(() => []);
        for (const c of Array.isArray(comments) ? comments : []) {
          const extracted = extractPreviewUrlFromOutput(c?.body ?? '', 'auto');
          if (extracted.previewUrl) {
            return { previewUrl: extracted.previewUrl, state: 'ready', context: 'pr-comment' };
          }
        }
      }
    }

    return { previewUrl: null, state: 'pending' };
  }
}

export function clearRepoPathsEqual(a, b) {
  return sameProjectPath(a, b);
}
