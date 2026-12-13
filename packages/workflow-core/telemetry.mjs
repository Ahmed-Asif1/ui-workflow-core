/**
 * Opt-in anonymous local telemetry (local JSONL event log only — zero network transmission).
 * Records ONLY allowlisted anonymous metadata: command, version, durationMs, exitCode,
 * platform, nodeMajor, and finding category counts. Never records file paths, repo names,
 * URLs, prompts, credentials, or finding messages.
 */
import fs from 'node:fs/promises';
import { existsSync, readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const TELEMETRY_SCHEMA_VERSION = 'ui-workflow.telemetry.v1';

const PKG_VERSION = (() => {
  try {
    const pkgPath = fileURLToPath(new URL('./package.json', import.meta.url));
    return JSON.parse(readFileSync(pkgPath, 'utf8')).version || '0.0.0';
  } catch {
    return '0.0.0';
  }
})();

export function resolveTelemetryDir({ baseDir = null, homeDir = os.homedir() } = {}) {
  return baseDir ? path.resolve(baseDir) : path.join(homeDir, '.ui-workflow');
}

export function telemetryConfigPath(opts = {}) {
  return path.join(resolveTelemetryDir(opts), 'telemetry-config.json');
}

export function telemetryLogPath(opts = {}) {
  return path.join(resolveTelemetryDir(opts), 'telemetry-events.jsonl');
}

export function isCiEnvironment(env = process.env) {
  const ci = String(env.CI ?? '').trim().toLowerCase();
  return (
    ci === 'true' ||
    ci === '1' ||
    Boolean(env.GITHUB_ACTIONS) ||
    Boolean(env.GITLAB_CI) ||
    Boolean(env.CIRCLECI) ||
    Boolean(env.BUILDKITE)
  );
}

export function readTelemetryConfig(opts = {}) {
  const cfgPath = telemetryConfigPath(opts);
  if (!existsSync(cfgPath)) return { enabled: false, source: 'default' };
  try {
    const parsed = JSON.parse(readFileSync(cfgPath, 'utf8'));
    return {
      enabled: parsed?.enabled === true,
      updatedAt: typeof parsed?.updatedAt === 'string' ? parsed.updatedAt : null,
      source: 'config',
    };
  } catch {
    return { enabled: false, source: 'default' };
  }
}

export function isTelemetryEnabled({ env = process.env, baseDir = null, homeDir = os.homedir() } = {}) {
  const dnt = String(env.DO_NOT_TRACK ?? '').trim().toLowerCase();
  if (dnt === '1' || dnt === 'true') return { enabled: false, reason: 'DO_NOT_TRACK' };

  const flag = String(env.UI_WORKFLOW_TELEMETRY ?? '').trim().toLowerCase();
  if (flag === '0' || flag === 'false' || flag === 'off') {
    return { enabled: false, reason: 'env-disabled' };
  }
  if (isCiEnvironment(env)) {
    return { enabled: false, reason: 'ci-default-off' };
  }
  if (flag === '1' || flag === 'true' || flag === 'on') {
    return { enabled: true, reason: 'env-enabled' };
  }
  const cfg = readTelemetryConfig({ baseDir, homeDir });
  return cfg.enabled
    ? { enabled: true, reason: 'config-enabled' }
    : { enabled: false, reason: 'opt-in-default-off' };
}

export async function setTelemetryEnabled(enabled, opts = {}) {
  const dir = resolveTelemetryDir(opts);
  await fs.mkdir(dir, { recursive: true });
  const cfgPath = telemetryConfigPath(opts);
  const payload = {
    schema: TELEMETRY_SCHEMA_VERSION,
    enabled: Boolean(enabled),
    localOnly: true,
    updatedAt: new Date().toISOString(),
  };
  await fs.writeFile(cfgPath, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
  return { ...payload, configPath: cfgPath, logPath: telemetryLogPath(opts) };
}

export async function clearTelemetryLog(opts = {}) {
  const logPath = telemetryLogPath(opts);
  await fs.rm(logPath, { force: true });
  return { cleared: true, logPath };
}

function sanitizeCategoryCounts(raw) {
  if (!raw || typeof raw !== 'object') return {};
  const out = {};
  for (const [key, val] of Object.entries(raw)) {
    const cleanKey = String(key || '')
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '')
      .slice(0, 32);
    const num = Number(val);
    if (cleanKey && Number.isFinite(num) && num >= 0) {
      out[cleanKey] = Math.round(num);
    }
  }
  return out;
}

export async function recordTelemetryEvent(
  {
    command,
    durationMs = 0,
    exitCode = 0,
    findingCategories = null,
    version = PKG_VERSION,
  } = {},
  { env = process.env, baseDir = null, homeDir = os.homedir() } = {},
) {
  const status = isTelemetryEnabled({ env, baseDir, homeDir });
  if (!status.enabled) return { recorded: false, reason: status.reason };

  const cleanCommand = String(command || 'unknown')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '')
    .slice(0, 32);

  const event = {
    schema: TELEMETRY_SCHEMA_VERSION,
    timestamp: new Date().toISOString(),
    command: cleanCommand || 'unknown',
    version: String(version || PKG_VERSION).slice(0, 32),
    durationMs: Math.max(0, Math.round(Number(durationMs) || 0)),
    exitCode: Number.isInteger(exitCode) ? exitCode : 0,
    platform: process.platform,
    nodeMajor: Number(process.versions.node.split('.')[0]) || 0,
    ...(findingCategories ? { findingCategories: sanitizeCategoryCounts(findingCategories) } : {}),
  };

  try {
    const dir = resolveTelemetryDir({ baseDir, homeDir });
    await fs.mkdir(dir, { recursive: true });
    const logPath = telemetryLogPath({ baseDir, homeDir });
    await fs.appendFile(logPath, `${JSON.stringify(event)}\n`, 'utf8');
    return { recorded: true, event, logPath };
  } catch {
    return { recorded: false, reason: 'write-failed' };
  }
}

export async function readTelemetryEvents(opts = {}) {
  const logPath = telemetryLogPath(opts);
  if (!existsSync(logPath)) return [];
  const raw = await fs.readFile(logPath, 'utf8');
  return raw
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line) => {
      try {
        return JSON.parse(line);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}
