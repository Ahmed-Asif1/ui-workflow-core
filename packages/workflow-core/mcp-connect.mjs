/** Safe one-command MCP client config merger (Cursor, Antigravity, Claude Code, Claude Desktop, Codex, OpenCode). */
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const corePackageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)));
const mcpServerEntry = path.join(corePackageRoot, 'mcp-server.mjs');
const MAX_CONFIG_BYTES = 2 * 1024 * 1024;
const SUPPORTED_CLIENTS = new Set([
  'cursor',
  'antigravity',
  'claude',
  'desktop',
  'codex',
  'opencode',
]);
const SERVER_NAME_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;

/** Strip JSONC comments and trailing commas outside string literals so opencode.jsonc parses cleanly. */
export function stripJsoncComments(raw) {
  return String(raw ?? '')
    .replace(/"(?:\\.|[^"\\])*"|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (match) =>
      match.startsWith('"') ? match : '',
    )
    .replace(/,\s*([}\]])/g, '$1');
}

async function exists(target) {
  try {
    await fs.access(target);
    return true;
  } catch {
    return false;
  }
}

/** Discover candidate Claude Desktop config locations in priority order (existing active config first). */
export async function discoverDesktopConfigCandidates({
  homeDir = os.homedir(),
  env = process.env,
  platform = process.platform,
} = {}) {
  if (platform === 'win32') {
    const localAppData = env.LOCALAPPDATA || path.join(homeDir, 'AppData', 'Local');
    const appData = env.APPDATA || path.join(homeDir, 'AppData', 'Roaming');
    const candidates = [];
    const claudeDataDir = path.join(localAppData, 'Claude-Data');
    try {
      const entries = await fs.readdir(claudeDataDir, { withFileTypes: true });
      for (const entry of entries
        .filter((item) => item.isDirectory() && /^claude_[a-z0-9]+$/i.test(item.name))
        .sort((a, b) => a.name.localeCompare(b.name))) {
        const file = path.join(claudeDataDir, entry.name, 'claude_desktop_config.json');
        candidates.push({
          label: `%LOCALAPPDATA%\\Claude-Data\\${entry.name}\\claude_desktop_config.json`,
          file,
          dirExists: true,
        });
      }
    } catch {}
    const packagesDir = path.join(localAppData, 'Packages');
    try {
      const entries = await fs.readdir(packagesDir, { withFileTypes: true });
      for (const entry of entries
        .filter((item) => item.isDirectory() && /^Claude_[a-z0-9]+$/i.test(item.name))
        .sort((a, b) => a.name.localeCompare(b.name))) {
        const file = path.join(
          packagesDir,
          entry.name,
          'LocalCache',
          'Roaming',
          'Claude',
          'claude_desktop_config.json',
        );
        candidates.push({
          label: `%LOCALAPPDATA%\\Packages\\${entry.name}\\LocalCache\\Roaming\\Claude\\claude_desktop_config.json`,
          file,
          dirExists: false,
        });
      }
    } catch {}
    candidates.push({
      label: '%APPDATA%\\Claude\\claude_desktop_config.json',
      file: path.join(appData, 'Claude', 'claude_desktop_config.json'),
      dirExists: false,
    });
    return candidates;
  }
  const baseDir =
    platform === 'darwin'
      ? path.join(homeDir, 'Library', 'Application Support')
      : env.XDG_CONFIG_HOME || path.join(homeDir, '.config');
  return [
    {
      label:
        platform === 'darwin'
          ? '~/Library/Application Support/Claude/claude_desktop_config.json'
          : '~/.config/Claude/claude_desktop_config.json',
      file: path.join(baseDir, 'Claude', 'claude_desktop_config.json'),
      dirExists: false,
    },
  ];
}

async function assertNotSymlink(target) {
  // Also reject a symlinked immediate parent directory so we never write outside explicit client paths.
  const parent = path.dirname(target);
  try {
    const parentStat = await fs.lstat(parent);
    if (parentStat.isSymbolicLink()) {
      throw Object.assign(
        new Error(`Refusing to write inside symlinked MCP config directory: ${parent}`),
        { status: 400 },
      );
    }
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }
  try {
    const stat = await fs.lstat(target);
    if (stat.isSymbolicLink()) {
      throw Object.assign(new Error(`Refusing to modify symlinked MCP config: ${target}`), {
        status: 400,
      });
    }
    if (!stat.isFile()) {
      throw Object.assign(new Error(`Target MCP config is not a regular file: ${target}`), {
        status: 400,
      });
    }
    if (stat.size > MAX_CONFIG_BYTES) {
      throw Object.assign(
        new Error(`Target MCP config exceeds ${MAX_CONFIG_BYTES} bytes: ${target}`),
        {
          status: 400,
        },
      );
    }
    return stat;
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

export async function resolveClientConfigPath({
  client,
  scope = 'user',
  project = process.cwd(),
  configPath = null,
  homeDir = os.homedir(),
  env = process.env,
  platform = process.platform,
} = {}) {
  const clientId = String(client ?? '')
    .trim()
    .toLowerCase();
  if (!SUPPORTED_CLIENTS.has(clientId)) {
    throw Object.assign(
      new Error(
        `Unsupported client "${client}". Use one of: cursor, antigravity, claude, desktop, codex, opencode`,
      ),
      { status: 400 },
    );
  }
  if (configPath) {
    const resolved = path.resolve(configPath);
    return {
      client: clientId,
      scope,
      configPath: resolved,
      format: clientId === 'codex' ? 'toml' : clientId === 'opencode' ? 'opencode-json' : 'json',
    };
  }
  const normalizedScope = scope === 'project' ? 'project' : 'user';
  const projectDir = path.resolve(project || process.cwd());
  if (clientId === 'cursor') {
    const file =
      normalizedScope === 'project'
        ? path.join(projectDir, '.cursor', 'mcp.json')
        : path.join(homeDir, '.cursor', 'mcp.json');
    return { client: clientId, scope: normalizedScope, configPath: file, format: 'json' };
  }
  if (clientId === 'antigravity') {
    if (normalizedScope === 'project') {
      return {
        client: clientId,
        scope: 'project',
        configPath: path.join(projectDir, '.agents', 'mcp_config.json'),
        format: 'json',
      };
    }
    const primary = path.join(homeDir, '.gemini', 'config', 'mcp_config.json');
    const secondary = path.join(homeDir, '.gemini', 'antigravity', 'mcp_config.json');
    const chosen = (await exists(primary))
      ? primary
      : (await exists(secondary))
        ? secondary
        : primary;
    return { client: clientId, scope: 'user', configPath: chosen, format: 'json' };
  }
  if (clientId === 'claude') {
    const file =
      normalizedScope === 'project'
        ? path.join(projectDir, '.mcp.json')
        : path.join(homeDir, '.claude.json');
    return { client: clientId, scope: normalizedScope, configPath: file, format: 'json' };
  }
  if (clientId === 'desktop') {
    const candidates = await discoverDesktopConfigCandidates({ homeDir, env, platform });
    let chosen = null;
    for (const candidate of candidates) {
      if (await exists(candidate.file)) {
        chosen = candidate.file;
        break;
      }
    }
    if (!chosen) {
      chosen = candidates.find((candidate) => candidate.dirExists)?.file ?? candidates[0].file;
    }
    return {
      client: clientId,
      scope: 'user',
      configPath: chosen,
      format: 'json',
    };
  }
  if (clientId === 'opencode') {
    if (normalizedScope === 'project') {
      const jsonc = path.join(projectDir, 'opencode.jsonc');
      const json = path.join(projectDir, 'opencode.json');
      const chosen = (await exists(jsonc)) ? jsonc : json;
      return { client: clientId, scope: 'project', configPath: chosen, format: 'opencode-json' };
    }
    const configBase =
      platform !== 'win32' && env.XDG_CONFIG_HOME
        ? path.resolve(env.XDG_CONFIG_HOME)
        : path.join(homeDir, '.config');
    const jsonc = path.join(configBase, 'opencode', 'opencode.jsonc');
    const json = path.join(configBase, 'opencode', 'opencode.json');
    const chosen = (await exists(jsonc)) ? jsonc : (await exists(json)) ? json : jsonc;
    return { client: clientId, scope: 'user', configPath: chosen, format: 'opencode-json' };
  }
  // codex
  const codexHome = env.CODEX_HOME ? path.resolve(env.CODEX_HOME) : path.join(homeDir, '.codex');
  const file =
    normalizedScope === 'project'
      ? path.join(projectDir, '.codex', 'config.toml')
      : path.join(codexHome, 'config.toml');
  return { client: clientId, scope: normalizedScope, configPath: file, format: 'toml' };
}

export function buildMcpServerDefinition({
  client,
  mode = 'standalone',
  stateDir,
  clientFile = null,
  nodeExecutable = process.execPath,
  serverScript = mcpServerEntry,
} = {}) {
  const clientId = String(client ?? '')
    .trim()
    .toLowerCase();
  if (!SUPPORTED_CLIENTS.has(clientId)) {
    throw Object.assign(new Error(`Unsupported client "${client}".`), { status: 400 });
  }
  const normalizedMode = mode === 'attach' ? 'attach' : 'standalone';
  const resolvedStateDir = path.resolve(
    stateDir || path.resolve(corePackageRoot, '..', '..', 'work', 'ui-design-studio', '.private'),
  );
  const args = [
    serverScript,
    normalizedMode === 'attach' ? '--attach' : '--standalone',
    resolvedStateDir,
  ];
  let envBlock = null;
  if (normalizedMode === 'attach') {
    if (!clientFile || !path.isAbsolute(String(clientFile))) {
      throw Object.assign(
        new Error(
          '--attach mode requires an absolute --client-file <path> (or STUDIO_CLIENT_FILE).',
        ),
        { status: 400 },
      );
    }
    envBlock = { STUDIO_CLIENT_FILE: path.resolve(String(clientFile)) };
  }
  if (clientId === 'opencode') {
    const entry = {
      type: 'local',
      command: [nodeExecutable, ...args],
      enabled: true,
      ...(envBlock ? { environment: envBlock } : {}),
    };
    return { mode: normalizedMode, stateDir: resolvedStateDir, entry };
  }
  const entry = {
    ...(clientId === 'cursor' ? { type: 'stdio' } : {}),
    command: nodeExecutable,
    args,
    ...(envBlock ? { env: envBlock } : {}),
  };
  return { mode: normalizedMode, stateDir: resolvedStateDir, entry };
}

function escapeTomlString(value) {
  return `"${String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function renderCodexTomlSection(serverName, entry) {
  const lines = [
    `[mcp_servers.${/^[A-Za-z0-9_-]+$/.test(serverName) ? serverName : escapeTomlString(serverName)}]`,
    `command = ${escapeTomlString(entry.command)}`,
    `args = [${entry.args.map(escapeTomlString).join(', ')}]`,
  ];
  if (entry.env && Object.keys(entry.env).length > 0) {
    const keyPart = /^[A-Za-z0-9_-]+$/.test(serverName) ? serverName : escapeTomlString(serverName);
    lines.push(`[mcp_servers.${keyPart}.env]`);
    for (const [k, v] of Object.entries(entry.env)) {
      lines.push(`${k} = ${escapeTomlString(v)}`);
    }
  }
  return lines.join('\n');
}

const STALE_HASHED_SERVER_RE = /^ui-design-workflow-[a-f0-9]{8}$/;

export function mergeCodexTomlConfig(existingText, serverName, entry) {
  const lines = existingText ? existingText.replace(/\r\n/g, '\n').split('\n') : [];
  const headerPattern = /^\s*\[([^\]]+)\]\s*(?:#.*)?$/;
  const escapedName = serverName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const ownTablePattern = new RegExp(
    `^mcp_servers\\.(?:"${escapedName}"|${escapedName})(?:\\.env)?$`,
  );
  const shouldPruneStale = serverName === 'ui-design-studio' || serverName === 'ui-design-workflow';
  const staleTablePattern =
    /^mcp_servers\.(?:"(ui-design-workflow-[a-f0-9]{8})"|(ui-design-workflow-[a-f0-9]{8}))(?:\.env)?$/;

  const kept = [];
  let skipping = false;
  let insertAt = -1;
  for (const line of lines) {
    const match = line.match(headerPattern);
    if (match) {
      const tableName = match[1].trim();
      if (
        ownTablePattern.test(tableName) ||
        (shouldPruneStale && staleTablePattern.test(tableName))
      ) {
        if (insertAt === -1) insertAt = kept.length;
        skipping = true;
        continue;
      }
      skipping = false;
    }
    if (!skipping) kept.push(line);
  }
  const sectionLines = renderCodexTomlSection(serverName, entry).split('\n');
  if (insertAt !== -1) {
    const before = kept.slice(0, insertAt);
    const after = kept.slice(insertAt);
    while (after.length > 0 && after[0].trim() === '') after.shift();
    const combined = [...before, ...sectionLines, ...(after.length > 0 ? ['', ...after] : [])];
    while (combined.length > 0 && combined[combined.length - 1].trim() === '') combined.pop();
    return `${combined.join('\n')}\n`;
  }
  while (kept.length > 0 && kept[kept.length - 1].trim() === '') kept.pop();
  const section = sectionLines.join('\n');
  const body = kept.length > 0 ? `${kept.join('\n')}\n\n${section}\n` : `${section}\n`;
  return body;
}

export function mergeJsonMcpConfig(existingText, serverName, entry) {
  let parsed = {};
  if (existingText && existingText.trim()) {
    try {
      parsed = JSON.parse(existingText);
    } catch (error) {
      throw Object.assign(
        new Error(
          `Existing MCP JSON config has invalid syntax (${error.message}); left unmodified.`,
        ),
        { status: 400 },
      );
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw Object.assign(new Error('Existing MCP JSON root must be a JSON object.'), {
        status: 400,
      });
    }
  }
  const existingServers =
    parsed.mcpServers && typeof parsed.mcpServers === 'object' && !Array.isArray(parsed.mcpServers)
      ? parsed.mcpServers
      : {};
  const shouldPruneStale = serverName === 'ui-design-studio' || serverName === 'ui-design-workflow';
  const cleanedServers = shouldPruneStale
    ? Object.fromEntries(
        Object.entries(existingServers).filter(
          ([key]) => key === serverName || !STALE_HASHED_SERVER_RE.test(key),
        ),
      )
    : existingServers;
  const next = {
    ...parsed,
    mcpServers: {
      ...cleanedServers,
      [serverName]: entry,
    },
  };
  return `${JSON.stringify(next, null, 2)}\n`;
}

export function mergeOpenCodeJsonConfig(existingText, serverName, entry) {
  let parsed = {};
  if (existingText && existingText.trim()) {
    try {
      parsed = JSON.parse(stripJsoncComments(existingText));
    } catch (error) {
      throw Object.assign(
        new Error(
          `Existing OpenCode MCP JSON/JSONC config has invalid syntax (${error.message}); left unmodified.`,
        ),
        { status: 400 },
      );
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw Object.assign(new Error('Existing OpenCode config root must be a JSON object.'), {
        status: 400,
      });
    }
  }
  const existingMcp =
    parsed.mcp && typeof parsed.mcp === 'object' && !Array.isArray(parsed.mcp) ? parsed.mcp : {};
  const shouldPruneStale = serverName === 'ui-design-studio' || serverName === 'ui-design-workflow';
  const cleanedMcp = shouldPruneStale
    ? Object.fromEntries(
        Object.entries(existingMcp).filter(
          ([key]) => key === serverName || !STALE_HASHED_SERVER_RE.test(key),
        ),
      )
    : existingMcp;
  const next = {
    ...parsed,
    mcp: {
      ...cleanedMcp,
      [serverName]: entry,
    },
  };
  return `${JSON.stringify(next, null, 2)}\n`;
}

function redactDiffLine(line) {
  let out = String(line ?? '');
  // Redact sensitive JSON/TOML key-value pairs (API keys, auth headers, tokens, secrets)
  out = out.replace(
    /((?:["']?[A-Za-z0-9_.-]*(?:api[-_]?key|secret|token|password|passwd|auth(?:orization)?|cookie|credential)[A-Za-z0-9_.-]*["']?)\s*[:=]\s*["'])([^"']+)(["'])/gi,
    '$1[REDACTED]$3',
  );
  // Redact recognizable provider key prefixes even under non-obvious key names
  out = out.replace(
    /\b(sk-(?:ant|proj|or)-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{20,}|gsk_[0-9A-Za-z_-]{20,}|gh[pousr]_[0-9A-Za-z]{20,}|AQ\.[0-9A-Za-z_-]{16,})\b/g,
    '[REDACTED]',
  );
  return out;
}

export function createUnifiedDiff(beforeText, afterText, filePath) {
  const beforeNorm = beforeText ? beforeText.replace(/\r\n/g, '\n').replace(/\n$/, '') : '';
  const afterNorm = afterText ? afterText.replace(/\r\n/g, '\n').replace(/\n$/, '') : '';
  const beforeLines = beforeNorm ? beforeNorm.split('\n') : [];
  const afterLines = afterNorm ? afterNorm.split('\n') : [];
  if (beforeText === afterText) return `--- ${filePath}\n+++ ${filePath}\n(no changes)\n`;
  if (beforeNorm === afterNorm)
    return `--- a/${path.basename(filePath)}\n+++ b/${path.basename(filePath)}\n(trailing newline normalized)\n`;
  const m = beforeLines.length;
  const n = afterLines.length;
  const prefix = [];
  let p = 0;
  while (p < m && p < n && beforeLines[p] === afterLines[p]) {
    prefix.push(` ${redactDiffLine(beforeLines[p])}`);
    p++;
  }
  let s = 0;
  while (s < m - p && s < n - p && beforeLines[m - 1 - s] === afterLines[n - 1 - s]) {
    s++;
  }
  const removed = beforeLines.slice(p, m - s).map((l) => `-${redactDiffLine(l)}`);
  const added = afterLines.slice(p, n - s).map((l) => `+${redactDiffLine(l)}`);
  const suffix = beforeLines.slice(m - s).map((l) => ` ${redactDiffLine(l)}`);
  const header = [
    `--- a/${path.basename(filePath)}`,
    `+++ b/${path.basename(filePath)}`,
    `@@ -${p + 1},${m - p - s} +${p + 1},${n - p - s} @@`,
  ];
  const trimmedPrefix = prefix.slice(-3);
  const trimmedSuffix = suffix.slice(0, 3);
  return [...header, ...trimmedPrefix, ...removed, ...added, ...trimmedSuffix, ''].join('\n');
}

export async function connectMcpClient({
  client,
  mode = 'standalone',
  scope = 'user',
  project = process.cwd(),
  configPath = null,
  stateDir = null,
  clientFile = process.env.STUDIO_CLIENT_FILE || null,
  serverName = 'ui-design-workflow',
  nodeExecutable = process.execPath,
  serverScript = mcpServerEntry,
  write = false,
  homeDir = os.homedir(),
  env = process.env,
  platform = process.platform,
} = {}) {
  if (!SERVER_NAME_PATTERN.test(String(serverName ?? ''))) {
    throw Object.assign(new Error(`Invalid server name "${serverName}".`), { status: 400 });
  }
  const target = await resolveClientConfigPath({
    client,
    scope,
    project,
    configPath,
    homeDir,
    env,
    platform,
  });
  const def = buildMcpServerDefinition({
    client: target.client,
    mode,
    stateDir,
    clientFile,
    nodeExecutable,
    serverScript,
  });
  const stat = await assertNotSymlink(target.configPath);
  const existed = stat !== null;
  const beforeText = existed
    ? (await fs.readFile(target.configPath, 'utf8')).replace(/^\uFEFF/, '')
    : '';
  const afterText =
    target.format === 'toml'
      ? mergeCodexTomlConfig(beforeText, serverName, def.entry)
      : target.format === 'opencode-json'
        ? mergeOpenCodeJsonConfig(beforeText, serverName, def.entry)
        : mergeJsonMcpConfig(beforeText, serverName, def.entry);
  const changed = beforeText !== afterText;
  const diff = createUnifiedDiff(beforeText, afterText, target.configPath);
  const backupPath = existed ? `${target.configPath}.bak` : null;

  let wrote = false;
  if (write && changed) {
    await fs.mkdir(path.dirname(target.configPath), { recursive: true, mode: 0o700 });
    if (existed && backupPath) {
      try {
        const bakStat = await fs.lstat(backupPath);
        if (bakStat.isSymbolicLink()) {
          throw new Error(`Refusing to overwrite symlinked backup file: ${backupPath}`);
        }
      } catch (error) {
        if (error?.code !== 'ENOENT') throw error;
      }
      await fs.copyFile(target.configPath, backupPath);
    }
    const tempFile = `${target.configPath}.tmp-${process.pid}-${Date.now()}`;
    await fs.writeFile(tempFile, afterText, { encoding: 'utf8', mode: 0o600 });
    await fs.rename(tempFile, target.configPath);
    wrote = true;
  }

  return {
    apiVersion: 1,
    client: target.client,
    scope: target.scope,
    format: target.format,
    mode: def.mode,
    serverName,
    configPath: target.configPath,
    existed,
    changed,
    dryRun: !write,
    wrote,
    backupPath: wrote && existed ? backupPath : null,
    entry: def.entry,
    diff,
  };
}

const AUTO_CLIENT_ORDER = ['cursor', 'antigravity', 'claude', 'desktop', 'codex', 'opencode'];

async function isRegularDirectoryOrFile(target) {
  try {
    const stat = await fs.lstat(target);
    if (stat.isSymbolicLink()) return false;
    return stat.isDirectory() || stat.isFile();
  } catch {
    return false;
  }
}

/** Discover which supported local AI clients are installed on this machine. */
export async function discoverInstalledMcpClients({
  scope = 'user',
  project = process.cwd(),
  homeDir = os.homedir(),
  env = process.env,
  platform = process.platform,
} = {}) {
  const normalizedScope = scope === 'project' ? 'project' : 'user';
  const projectDir = path.resolve(project || process.cwd());
  const clients = [];

  for (const clientId of AUTO_CLIENT_ORDER) {
    const target = await resolveClientConfigPath({
      client: clientId,
      scope: normalizedScope,
      project: projectDir,
      homeDir,
      env,
      platform,
    });
    const configExists = await isRegularDirectoryOrFile(target.configPath);
    let dirExists = false;
    if (!configExists && normalizedScope === 'user') {
      if (clientId === 'cursor') {
        dirExists = await isRegularDirectoryOrFile(path.join(homeDir, '.cursor'));
      } else if (clientId === 'antigravity') {
        dirExists =
          (await isRegularDirectoryOrFile(path.join(homeDir, '.gemini', 'config'))) ||
          (await isRegularDirectoryOrFile(path.join(homeDir, '.gemini', 'antigravity')));
      } else if (clientId === 'claude') {
        dirExists = await isRegularDirectoryOrFile(path.join(homeDir, '.claude'));
      } else if (clientId === 'desktop') {
        const candidates = await discoverDesktopConfigCandidates({ homeDir, env, platform });
        for (const candidate of candidates) {
          if (
            (await isRegularDirectoryOrFile(candidate.file)) ||
            (await isRegularDirectoryOrFile(path.dirname(candidate.file)))
          ) {
            dirExists = true;
            break;
          }
        }
      } else if (clientId === 'codex') {
        const codexHome = env.CODEX_HOME
          ? path.resolve(env.CODEX_HOME)
          : path.join(homeDir, '.codex');
        dirExists = await isRegularDirectoryOrFile(codexHome);
      } else if (clientId === 'opencode') {
        dirExists = await isRegularDirectoryOrFile(path.dirname(target.configPath));
      }
    }
    clients.push({
      client: clientId,
      scope: target.scope,
      format: target.format,
      configPath: target.configPath,
      configExists,
      installed: configExists || dirExists,
    });
  }

  return {
    apiVersion: 1,
    scope: normalizedScope,
    detected: clients.filter((c) => c.installed).map((c) => c.client),
    clients,
  };
}

export const AGENT_RULES_START_MARKER = '<!-- ui-workflow:agent-rules:start -->';
export const AGENT_RULES_END_MARKER = '<!-- ui-workflow:agent-rules:end -->';

export function buildAgentRuleSnippet({ cliName = 'ui-workflow' } = {}) {
  return [
    AGENT_RULES_START_MARKER,
    '## UI Verification Loop (UI Design Studio)',
    '',
    'After editing any UI, CSS, HTML, JSX, or TSX file:',
    `1. Call the \`verify_ui_change\` MCP tool (or run \`${cliName} check --changed-only --compact\`) to run fast diff-aware safety, layout, contrast, accessibility, and live browser health checks in one call.`,
    '2. If `counts.mustFix > 0`, fix each reported item using its exact `file`, `line`, `selector`, and `fixHint`.',
    '3. Re-run `verify_ui_change` until `verdict.status === "passed"` (or only intentional warnings remain).',
    '4. For intentional exceptions, suppress cleanly in `.ui-workflow.json` (`ignoreRules`) instead of weakening checks.',
    AGENT_RULES_END_MARKER,
  ].join('\n');
}

export function upsertMarkedAgentRulesBlock(
  existingText,
  blockContent,
  defaultHeading = '# Project Agent Guide',
) {
  const normalizedExisting = String(existingText ?? '').replace(/\r\n/g, '\n');
  const startIdx = normalizedExisting.indexOf(AGENT_RULES_START_MARKER);
  const endIdx = normalizedExisting.indexOf(AGENT_RULES_END_MARKER);
  if (startIdx !== -1 && endIdx !== -1 && endIdx >= startIdx) {
    const before = normalizedExisting.slice(0, startIdx);
    const after = normalizedExisting.slice(endIdx + AGENT_RULES_END_MARKER.length);
    const combined = `${before}${blockContent}${after}`;
    return combined.endsWith('\n') ? combined : `${combined}\n`;
  }
  if (!normalizedExisting.trim()) {
    return `${defaultHeading}\n\n${blockContent}\n`;
  }
  return `${normalizedExisting.trimEnd()}\n\n${blockContent}\n`;
}

/**
 * Install or cleanly update concise, non-destructive agent verification rules for detected clients:
 * - `.cursor/rules/ui-workflow.mdc` (Cursor)
 * - `CLAUDE.md` (Claude Code)
 * - `AGENTS.md` (Codex, Antigravity, OpenCode, generic agents)
 */
export async function installAgentRules({
  projectDir = process.cwd(),
  clients = [],
  dryRun = false,
  cliName = 'ui-workflow',
} = {}) {
  const absProject = path.resolve(projectDir);
  const clientSet = new Set(
    (Array.isArray(clients) ? clients : []).map((c) =>
      String(c ?? '')
        .trim()
        .toLowerCase(),
    ),
  );
  const snippet = buildAgentRuleSnippet({ cliName });
  const files = [];

  const cursorDirExists = await isRegularDirectoryOrFile(path.join(absProject, '.cursor'));
  const wantCursor = clientSet.size === 0 || clientSet.has('cursor') || cursorDirExists;
  if (wantCursor) {
    const cursorPath = path.join(absProject, '.cursor', 'rules', 'ui-workflow.mdc');
    const stat = await assertNotSymlink(cursorPath);
    const existed = stat !== null;
    const beforeText = existed
      ? (await fs.readFile(cursorPath, 'utf8')).replace(/^\uFEFF/, '').replace(/\r\n/g, '\n')
      : '';
    const cursorContent = [
      '---',
      'description: Verify UI edits for layout, contrast, accessibility, and browser runtime errors',
      'globs: "**/*.{tsx,jsx,html,css,scss,vue,svelte}"',
      'alwaysApply: false',
      '---',
      '',
      snippet,
      '',
    ].join('\n');
    const changed = beforeText !== cursorContent;
    if (!dryRun && changed) {
      await fs.mkdir(path.dirname(cursorPath), { recursive: true });
      await fs.writeFile(cursorPath, cursorContent, 'utf8');
    }
    files.push({
      id: 'cursor-rules',
      path: cursorPath,
      existed,
      changed,
      status: !changed ? 'unchanged' : dryRun ? 'would-write' : existed ? 'updated' : 'created',
      diff: createUnifiedDiff(beforeText, cursorContent, cursorPath),
    });
  }

  const claudeMdPath = path.join(absProject, 'CLAUDE.md');
  const claudeExists = await isRegularDirectoryOrFile(claudeMdPath);
  const wantClaude = clientSet.has('claude') || claudeExists;
  if (wantClaude) {
    const stat = await assertNotSymlink(claudeMdPath);
    const existed = stat !== null;
    const beforeText = existed
      ? (await fs.readFile(claudeMdPath, 'utf8')).replace(/^\uFEFF/, '').replace(/\r\n/g, '\n')
      : '';
    const afterText = upsertMarkedAgentRulesBlock(
      beforeText,
      snippet,
      '# Claude Project Instructions',
    );
    const changed = beforeText !== afterText;
    if (!dryRun && changed) {
      await fs.writeFile(claudeMdPath, afterText, 'utf8');
    }
    files.push({
      id: 'claude-md',
      path: claudeMdPath,
      existed,
      changed,
      status: !changed ? 'unchanged' : dryRun ? 'would-write' : existed ? 'updated' : 'created',
      diff: createUnifiedDiff(beforeText, afterText, claudeMdPath),
    });
  }

  const agentsMdPath = path.join(absProject, 'AGENTS.md');
  const agentsExists = await isRegularDirectoryOrFile(agentsMdPath);
  const wantAgents =
    clientSet.size === 0 ||
    agentsExists ||
    clientSet.has('codex') ||
    clientSet.has('antigravity') ||
    clientSet.has('opencode') ||
    clientSet.has('claude');
  if (wantAgents) {
    const stat = await assertNotSymlink(agentsMdPath);
    const existed = stat !== null;
    const beforeText = existed
      ? (await fs.readFile(agentsMdPath, 'utf8')).replace(/^\uFEFF/, '').replace(/\r\n/g, '\n')
      : '';
    const afterText = upsertMarkedAgentRulesBlock(beforeText, snippet, '# Project Agent Guide');
    const changed = beforeText !== afterText;
    if (!dryRun && changed) {
      await fs.writeFile(agentsMdPath, afterText, 'utf8');
    }
    files.push({
      id: 'agents-md',
      path: agentsMdPath,
      existed,
      changed,
      status: !changed ? 'unchanged' : dryRun ? 'would-write' : existed ? 'updated' : 'created',
      diff: createUnifiedDiff(beforeText, afterText, agentsMdPath),
    });
  }

  return {
    dryRun: Boolean(dryRun),
    changed: files.some((f) => f.changed),
    wrote: !dryRun && files.some((f) => f.status === 'created' || f.status === 'updated'),
    files,
  };
}

/** Discover installed local AI clients, preview secret-redacted diffs, and optionally merge them in one command. */
export async function connectAutoMcpClients({
  mode = 'standalone',
  scope = 'user',
  project = process.cwd(),
  stateDir = null,
  clientFile = process.env.STUDIO_CLIENT_FILE || null,
  serverName = 'ui-design-workflow',
  nodeExecutable = process.execPath,
  serverScript = mcpServerEntry,
  write = false,
  installRules = false,
  homeDir = os.homedir(),
  env = process.env,
  platform = process.platform,
} = {}) {
  const discovery = await discoverInstalledMcpClients({
    scope,
    project,
    homeDir,
    env,
    platform,
  });
  const results = [];
  for (const clientId of discovery.detected) {
    try {
      // Never pass an arbitrary configPath; let resolveClientConfigPath enforce the explicit client config boundary.
      results.push(
        await connectMcpClient({
          client: clientId,
          mode,
          scope,
          project,
          stateDir,
          clientFile,
          serverName,
          nodeExecutable,
          serverScript,
          write,
          homeDir,
          env,
          platform,
        }),
      );
    } catch (error) {
      results.push({
        apiVersion: 1,
        client: clientId,
        ok: false,
        changed: false,
        wrote: false,
        dryRun: !write,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }
  let agentRules = null;
  if (installRules) {
    agentRules = await installAgentRules({
      projectDir: project,
      clients: discovery.detected,
      dryRun: !write,
    });
  }
  return {
    apiVersion: 1,
    mode: mode === 'attach' ? 'attach' : 'standalone',
    scope: discovery.scope,
    dryRun: !write,
    wrote: results.some((r) => r.wrote) || Boolean(agentRules?.wrote),
    detected: discovery.detected,
    clients: discovery.clients,
    results,
    ...(agentRules ? { agentRules } : {}),
  };
}
