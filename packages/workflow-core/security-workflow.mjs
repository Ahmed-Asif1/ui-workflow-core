/** Commercial 4-stage deterministic Security & Code Review workflow with optional local CLI scanners (Gitleaks, OSV-Scanner, Semgrep) and Context7 / skill detection. */
import { existsSync } from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  auditUiQualityAndSecurity,
  computeCappedSeverityLoad,
  groupFindingsByPriority,
} from './ui-quality-security.mjs';
import { readBounded } from './run-files.mjs';

const execFileAsync = promisify(execFile);
const DEFAULT_HUB_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const LOCKFILE_CANDIDATES = [
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'requirements.txt',
  'poetry.lock',
  'Cargo.lock',
  'go.mod',
];
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const RISKY_SCRIPT_RE =
  /\b(?:curl|wget|powershell|pwsh|invoke-webrequest|iwr|bash\s+-c|sh\s+-c|certutil|bitsadmin)\b|https?:\/\//i;

function sanitizedToolEnv() {
  const env = {};
  for (const key of [
    'PATH',
    'Path',
    'SYSTEMROOT',
    'SystemRoot',
    'TEMP',
    'TMP',
    'HOME',
    'USERPROFILE',
    'COMSPEC',
  ]) {
    if (process.env[key]) env[key] = process.env[key];
  }
  return env;
}

function resolveLocalBinary(hubRoot, names) {
  const binDir = path.join(hubRoot, '.tools', 'security-bin');
  for (const name of names) {
    const candidate = path.join(binDir, name);
    if (existsSync(candidate)) return { found: true, source: 'hub-tools', path: candidate };
  }
  const pathEnv = process.env.PATH || process.env.Path || '';
  for (const dir of pathEnv.split(path.delimiter).filter(Boolean)) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      if (existsSync(candidate)) return { found: true, source: 'system-path', path: candidate };
    }
  }
  return { found: false, source: null, path: null };
}

const TOOLCHAIN_CACHE = new Map();
const TOOLCHAIN_TTL_MS = 60_000;

/**
 * Inspect locally installed deterministic security scanners, Context7 doc grounding, and review skills.
 */
export function detectSecurityToolchain({ hubRoot = DEFAULT_HUB_ROOT } = {}) {
  const root = path.resolve(hubRoot);
  const cached = TOOLCHAIN_CACHE.get(root);
  if (cached && Date.now() - cached.at < TOOLCHAIN_TTL_MS) return cached.result;
  const gitleaks = resolveLocalBinary(root, ['gitleaks.exe', 'gitleaks']);
  const osvScanner = resolveLocalBinary(root, ['osv-scanner.exe', 'osv-scanner']);
  const semgrep = resolveLocalBinary(root, ['semgrep.exe', 'semgrep']);
  const context7Installed = existsSync(
    path.join(root, '.tools', 'context7', 'node_modules', '@upstash', 'context7-mcp'),
  );
  const installedSkills = [
    {
      id: 'security-review',
      name: 'First-Party 4-Stage Security & Review Skill',
      license: 'First-party',
      path: path.join(root, 'skills', 'security-review', 'SKILL.md'),
    },
    {
      id: 'coderabbit-code-review',
      name: 'CodeRabbit Code Review Skill',
      license: 'MIT (coderabbitai/skills)',
      path: path.join(root, '.claude', 'skills', 'coderabbit-code-review', 'SKILL.md'),
    },
    {
      id: 'coderabbit-autofix',
      name: 'CodeRabbit Autofix Skill',
      license: 'MIT (coderabbitai/skills)',
      path: path.join(root, '.claude', 'skills', 'coderabbit-autofix', 'SKILL.md'),
    },
    {
      id: 'coderabbit-coderabbit-config',
      name: 'CodeRabbit Config Skill',
      license: 'MIT (coderabbitai/skills)',
      path: path.join(root, '.claude', 'skills', 'coderabbit-coderabbit-config', 'SKILL.md'),
    },
  ].map((item) => ({
    id: item.id,
    name: item.name,
    license: item.license,
    installed: existsSync(item.path),
  }));

  const result = {
    scanners: [
      {
        id: 'builtin-sast-secrets',
        name: 'Studio Deterministic SAST, Secrets & Policy Gate',
        category: 'sast',
        status: 'ready',
        source: 'built-in',
        license: 'First-party',
        detail:
          'Zero-dependency XSS, secret pattern, CSP, unsafe link, Next.js boundary, dependency hygiene, and WCAG/layout checks.',
      },
      {
        id: 'gitleaks',
        name: 'Gitleaks Secret Scanner',
        category: 'secrets',
        status: gitleaks.found ? 'ready' : 'optional',
        source: gitleaks.source ?? 'not-installed',
        license: 'MIT',
        detail: gitleaks.found
          ? 'Installed locally. Runs read-only (--no-git --redact=100) secret scanning before review.'
          : 'Optional CLI binary (.tools/security-bin/gitleaks) for deep secret & token detection.',
        installCommand: 'winget install Gitleaks.Gitleaks',
      },
      {
        id: 'osv-scanner',
        name: 'Google OSV-Scanner (Dependency / SCA)',
        category: 'sca',
        status: osvScanner.found ? 'ready' : 'optional',
        source: osvScanner.source ?? 'not-installed',
        license: 'Apache-2.0',
        detail: osvScanner.found
          ? 'Installed locally. Scans lockfiles against OSV vulnerability advisories without executing scripts.'
          : 'Optional CLI binary (.tools/security-bin/osv-scanner) for lockfile CVE/SCA auditing.',
        installCommand: 'winget install Google.OSVScanner',
      },
      {
        id: 'semgrep',
        name: 'Semgrep SAST Engine',
        category: 'sast',
        status: semgrep.found ? 'ready' : 'optional',
        source: semgrep.source ?? 'not-installed',
        license: 'LGPL-2.1',
        detail: semgrep.found
          ? 'Installed locally for multi-language semantic SAST rules.'
          : 'Optional CLI (pip/uv install semgrep) for multi-language taint & data-flow rules.',
        installCommand: 'uv tool install semgrep',
      },
      {
        id: 'context7',
        name: 'Context7 Library Docs MCP',
        category: 'context',
        status: context7Installed ? 'ready' : 'optional',
        source: context7Installed ? 'hub-tools' : 'not-installed',
        license: 'MIT',
        detail: context7Installed
          ? 'Installed locally (.tools/context7). Grounds AI clients in version-accurate framework docs.'
          : 'Install @upstash/context7-mcp for version-specific library documentation grounding.',
        installCommand: 'npx -y @upstash/context7-mcp',
      },
      {
        id: 'test-integrity-auditor',
        name: 'Anti-Tautology & Test Integrity Auditor',
        category: 'quality',
        status: 'ready',
        source: 'built-in',
        license: 'First-party',
        detail:
          'Audits test suites for tautological assertions, source-string mirroring, vacuous cases, and adversarial/negative coverage.',
      },
    ],
    skills: installedSkills,
    binaryPaths: {
      gitleaks: gitleaks.path,
      osvScanner: osvScanner.path,
      semgrep: semgrep.path,
    },
  };
  TOOLCHAIN_CACHE.set(root, { at: Date.now(), result });
  return result;
}

/**
 * Safe read-only dependency manifest & lockfile policy check (never executes scripts or network calls).
 */
export async function runBuiltInScaAndPolicy(projectDir) {
  const findings = [];
  const pkgPath = path.join(projectDir, 'package.json');
  if (!existsSync(pkgPath)) return { findings, lockfiles: [] };

  const lockfiles = LOCKFILE_CANDIDATES.filter((name) => existsSync(path.join(projectDir, name)));
  let pkg = null;
  try {
    const raw = (await readBounded(pkgPath, 256 * 1024)).toString('utf8');
    pkg = JSON.parse(raw);
  } catch {
    return { findings, lockfiles };
  }

  const scripts = pkg?.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
  for (const hookName of ['preinstall', 'install', 'postinstall', 'prepare']) {
    const cmd = typeof scripts[hookName] === 'string' ? scripts[hookName] : '';
    if (cmd && RISKY_SCRIPT_RE.test(cmd)) {
      findings.push({
        id: `sca-script-${hookName}`,
        code: 'PACKAGE_RISKY_LIFECYCLE_SCRIPT',
        severity: 'high',
        category: 'security',
        domain: 'Dependencies & Policy',
        path: 'package.json',
        line: null,
        message: `Lifecycle script "${hookName}" invokes a network or shell downloader pattern.`,
        action: `Audit package.json scripts.${hookName} carefully before running npm install or trusted checks.`,
        proof: 'deterministic-verified',
        scanner: 'builtin-sca',
      });
    }
  }

  const depGroups = [
    ['dependencies', pkg?.dependencies],
    ['devDependencies', pkg?.devDependencies],
    ['optionalDependencies', pkg?.optionalDependencies],
  ];
  let depCount = 0;
  for (const [group, deps] of depGroups) {
    if (!deps || typeof deps !== 'object') continue;
    for (const [name, version] of Object.entries(deps)) {
      depCount++;
      const spec = String(version ?? '').trim();
      if (/^(?:http:|git\+http:)/i.test(spec)) {
        findings.push({
          id: `sca-dep-http-${name}`,
          code: 'UNPINNED_INSECURE_DEPENDENCY',
          severity: 'high',
          category: 'security',
          domain: 'Dependencies & Policy',
          path: 'package.json',
          line: null,
          message: `Dependency "${name}" in ${group} uses unencrypted HTTP transport.`,
          action: `Pin "${name}" to a verified HTTPS registry version in package.json.`,
          proof: 'deterministic-verified',
          scanner: 'builtin-sca',
        });
      } else if (spec === '*' || spec === 'latest') {
        findings.push({
          id: `sca-dep-wildcard-${name}`,
          code: 'UNPINNED_WILDCARD_DEPENDENCY',
          severity: 'medium',
          category: 'security',
          domain: 'Dependencies & Policy',
          path: 'package.json',
          line: null,
          message: `Dependency "${name}" in ${group} uses an unpinned "${spec}" range.`,
          action: `Pin "${name}" to an explicit semver range and commit the lockfile.`,
          proof: 'deterministic-verified',
          scanner: 'builtin-sca',
        });
      }
    }
  }

  if (depCount > 0 && lockfiles.length === 0) {
    findings.push({
      id: 'sca-missing-lockfile',
      code: 'MISSING_LOCKFILE',
      severity: 'low',
      category: 'security',
      domain: 'Dependencies & Policy',
      path: 'package.json',
      line: null,
      message: `Project declares ${depCount} package dependencies without a committed lockfile.`,
      action: 'Generate and commit package-lock.json / pnpm-lock.yaml for reproducible SCA audits.',
      proof: 'deterministic-verified',
      scanner: 'builtin-sca',
    });
  }

  return { findings, lockfiles };
}

const TEST_FILE_RE = /\.(?:test|spec)\.(?:[cm]?[jt]sx?)$/i;
const SKIP_WALK_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'output',
  '.next',
  '.turbo',
  'coverage',
  '.tools',
  '.claude',
  '.private',
  '.studio-state',
]);

async function collectProjectTestFiles(rootDir, maxFiles = 64) {
  const results = [];
  async function walk(current, depth) {
    if (depth > 4 || results.length >= maxFiles) return;
    let entries = [];
    try {
      entries = await fs.readdir(current, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (results.length >= maxFiles) break;
      if (entry.name.startsWith('.') && entry.name !== '.ui-workflow.json') continue;
      const full = path.join(current, entry.name);
      const rel = path.relative(rootDir, full).replace(/\\/g, '/');
      if (entry.isDirectory()) {
        if (SKIP_WALK_DIRS.has(entry.name)) continue;
        // At hub root, skip nested `work/` subprojects when scanning the hub itself,
        // unless `rootDir` is already inside `work/`.
        if (depth === 0 && entry.name === 'work') continue;
        await walk(full, depth + 1);
      } else if (
        entry.isFile() &&
        (TEST_FILE_RE.test(entry.name) ||
          rel.startsWith('tests/') ||
          rel.startsWith('test/') ||
          rel.includes('/__tests__/')) &&
        /\.[cm]?[jt]sx?$/i.test(entry.name)
      ) {
        results.push({ full, rel });
      }
    }
  }
  await walk(rootDir, 0);
  return results;
}

/**
 * Deterministic Anti-Tautology & Test Integrity Auditor.
 * Detects rubber-stamp agent tests (tautological assertions like `assert.ok(true)`,
 * source-file regex mirroring instead of runtime execution, vacuous 0-assertion tests,
 * and 100% happy-path suites lacking negative/adversarial/rejection checks).
 */
export async function analyzeTestIntegrity(projectDir) {
  const testFiles = await collectProjectTestFiles(projectDir);
  const findings = [];
  let totalTests = 0;
  let totalAssertions = 0;
  let totalAdversarial = 0;
  let tautologyCount = 0;
  let sourceMirrorFiles = 0;
  let vacuousFiles = 0;
  let missingAdversarialFiles = 0;
  let skippedCount = 0;

  let declaredChecksCount = 0;
  let declaredCheckSteps = 0;
  const wfConfigPath = path.join(projectDir, '.ui-workflow.json');
  if (existsSync(wfConfigPath)) {
    try {
      const wfRaw = JSON.parse((await readBounded(wfConfigPath, 128 * 1024)).toString('utf8'));
      const checks = Array.isArray(wfRaw?.checks) ? wfRaw.checks : [];
      declaredChecksCount = checks.length;
      for (const c of checks) {
        declaredCheckSteps += Array.isArray(c?.steps) ? c.steps.length : 1;
      }
    } catch {
      // Ignore malformed .ui-workflow.json here (handled by workflow config validator)
    }
  }

  for (const file of testFiles) {
    let text = '';
    try {
      text = (await readBounded(file.full, 256 * 1024)).toString('utf8');
    } catch {
      continue;
    }
    const lines = text.split(/\r?\n/);
    const testMatches = text.match(/\b(?:test|it)\s*\(/g) ?? [];
    const fileTests = testMatches.length;
    if (fileTests === 0) continue;
    totalTests += fileTests;

    const assertionMatches =
      text.match(
        /\b(?:assert\s*\.\s*(?:equal|strictEqual|deepEqual|deepStrictEqual|ok|match|doesNotMatch|throws|rejects|notEqual|notDeepEqual|fail)|assert\s*\(|expect\s*\([^)]*\)\s*\.\s*(?:not\.)?(?:toBe|toEqual|toStrictEqual|toMatch|toContain|toThrow|toBeTruthy|toBeFalsy|toBeDefined|toHaveLength|toHaveProperty|toBeVisible|toHaveText|rejects|resolves))\b/g,
      ) ?? [];
    const fileAssertions = assertionMatches.length;
    totalAssertions += fileAssertions;

    const adversarialMatches =
      text.match(
        /\b(?:assert\s*\.\s*(?:rejects|throws|doesNotMatch|notEqual|notDeepEqual)|assert(?:\.ok)?\s*\(\s*!|expect\s*\([^)]*\)\s*\.\s*(?:rejects|not\.|toThrow))\b|(?:status\s*,\s*(?:400|401|403|404|409|422|429|500|502|503)|(?:400|401|403|404|409|500|502|503)\s*\))|\b(?:tamper|invalid|reject|rejected|denied|expired|mismatch|unauthorized|forbidden|rollback|rolled-back|conflict|malformed|replay|redacted|unsupported|stale|drift|missing|problems\.some|issues\.some|remediations\.some|escape|unsafe)\b/gi,
      ) ?? [];
    const fileAdversarial = adversarialMatches.length;
    totalAdversarial += fileAdversarial;

    // 1. Check for literal tautologies line-by-line
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (
        /\b(?:assert(?:\.ok)?\s*\(\s*(?:true|1|'[^']+'|"[^"]+")\s*\)|expect\s*\(\s*(?:true|1|'[^']+'|"[^"]+")\s*\)\s*\.\s*(?:toBe\s*\(\s*(?:true|1|'[^']+'|"[^"]+")\s*\)|toBeTruthy\s*\(\s*\))|assert\.(?:equal|strictEqual)\s*\(\s*([A-Za-z0-9_$.]+)\s*,\s*\1\s*\)|expect\s*\(\s*([A-Za-z0-9_$.]+)\s*\)\s*\.\s*(?:toBe|toEqual)\s*\(\s*\2\s*\))/.test(
          line,
        )
      ) {
        tautologyCount++;
        findings.push({
          id: `test-tautology-${file.rel}-${i + 1}`,
          code: 'TEST_TAUTOLOGY_ASSERTION',
          severity: 'high',
          category: 'quality',
          domain: 'Logic & Edge Cases',
          path: file.rel,
          line: i + 1,
          message:
            'Tautological assertion compares a constant or identical variable to itself, validating nothing.',
          action:
            'Replace the tautology with a behavioral assertion on actual function/API output and invariants.',
          proof: 'deterministic-verified',
          scanner: 'test-integrity-auditor',
        });
      }
      if (/\b(?:test|it|describe)\.skip\s*\(/.test(line)) {
        skippedCount++;
        findings.push({
          id: `test-skipped-${file.rel}-${i + 1}`,
          code: 'TEST_SKIPPED_OR_DISABLED',
          severity: 'low',
          category: 'quality',
          domain: 'Logic & Edge Cases',
          path: file.rel,
          line: i + 1,
          message: 'Skipped test case bypasses verification coverage.',
          action: 'Fix and re-enable the skipped test or remove obsolete dead test code.',
          proof: 'deterministic-verified',
          scanner: 'test-integrity-auditor',
        });
      }
    }

    // 2. Check for vacuous test files (fewer assertions than test cases)
    if (fileAssertions < fileTests) {
      vacuousFiles++;
      findings.push({
        id: `test-vacuous-${file.rel}`,
        code: 'TEST_VACUOUS_OR_SHALLOW_SUITE',
        severity: 'medium',
        category: 'quality',
        domain: 'Logic & Edge Cases',
        path: file.rel,
        line: 1,
        message: `Test file defines ${fileTests} test(s) but only ${fileAssertions} explicit assertion(s).`,
        action:
          'Ensure every test case asserts concrete output values, state transitions, and error boundaries.',
        proof: 'deterministic-verified',
        scanner: 'test-integrity-auditor',
      });
    }

    // 3. Check for source-string mirror tests (reading source code as text to grep implementation details instead of executing behavior)
    const sourceReads = (
      text.match(/readFile(?:Sync)?\s*\([^)]*\.(?:tsx|jsx|ts|js|mjs|css|html)['"`)]/g) ?? []
    ).length;
    const regexMatchesOnText = (text.match(/\b(?:assert\.match|\.toMatch|\.includes)\s*\(/g) ?? [])
      .length;
    const executesRuntime =
      /\b(?:fetch|createLocalStudio|startRun|resumeRun|spawn|execFile|playwright|chromium|render|await\s+[a-zA-Z0-9_$]+\s*\()/i.test(
        text,
      );
    if (
      sourceReads >= 2 &&
      regexMatchesOnText >= Math.ceil(fileAssertions * 0.7) &&
      !executesRuntime
    ) {
      sourceMirrorFiles++;
      findings.push({
        id: `test-mirror-${file.rel}`,
        code: 'TEST_SOURCE_STRING_MIRROR',
        severity: 'medium',
        category: 'quality',
        domain: 'Logic & Edge Cases',
        path: file.rel,
        line: 1,
        message:
          'Test file primarily greps raw source files for strings instead of executing runtime behavior.',
        action:
          'Invoke the actual module, API route, or rendered DOM and assert behavioral outcomes rather than source text.',
        proof: 'deterministic-verified',
        scanner: 'test-integrity-auditor',
      });
    }

    // 4. Check for 100% happy-path confirmation bias (no negative/rejection/boundary checks in a substantial test file)
    if (fileTests >= 2 && fileAssertions >= 4 && fileAdversarial === 0) {
      missingAdversarialFiles++;
      findings.push({
        id: `test-happy-only-${file.rel}`,
        code: 'TEST_MISSING_ADVERSARIAL_COVERAGE',
        severity: 'low',
        category: 'quality',
        domain: 'Logic & Edge Cases',
        path: file.rel,
        line: 1,
        message: `Test suite (${fileTests} tests, ${fileAssertions} assertions) only validates happy-path outputs with 0 negative or boundary checks.`,
        action:
          'Add adversarial assertions (assert.rejects / invalid input / unauthorized / boundary conditions) to prove correctness under failure.',
        proof: 'deterministic-verified',
        scanner: 'test-integrity-auditor',
      });
    }
  }

  const assertionsPerTest = totalTests > 0 ? Number((totalAssertions / totalTests).toFixed(2)) : 0;
  const adversarialRatio =
    totalAssertions > 0 ? Number((totalAdversarial / totalAssertions).toFixed(2)) : 0;

  return {
    testFilesCount: testFiles.length,
    totalTests,
    totalAssertions,
    totalAdversarial,
    assertionsPerTest,
    adversarialRatio,
    declaredChecksCount,
    declaredCheckSteps,
    tautologyCount,
    sourceMirrorFiles,
    vacuousFiles,
    missingAdversarialFiles,
    skippedCount,
    findings,
  };
}

/**
 * Compute a calibrated, non-binary 4-pillar quality & security score (0-100) from positive evidence + findings.
 * Prevents the "0 lint hits = 100/100" fallacy when a project lacks tests, adversarial checks, or deep verification.
 */
export function computeCalibratedScore({
  counts,
  securityFindings,
  uiFindings = [],
  uiFindingsCount,
  logicFindingsCount,
  filesAudited,
  lockfilesCount,
  gitleaksRan,
  osvRan,
  renderChecked = false,
  positiveCraftSignals = null,
  testIntegrity,
}) {
  // 1. Security & Exploit Surface (0 - 30 pts)
  let securityEarned = filesAudited > 0 ? 18 : 8;
  if (gitleaksRan) securityEarned += 6;
  else if (securityFindings.length === 0 && filesAudited > 0) securityEarned += 3;
  else if (securityFindings.length === 0) securityEarned += 1;
  if (osvRan) securityEarned += 6;
  else if (lockfilesCount > 0) securityEarned += 3;
  else if (filesAudited > 0) securityEarned += 5;
  else securityEarned += 2;
  securityEarned = Math.min(30, securityEarned);

  const secLoad = computeCappedSeverityLoad(securityFindings, {
    critical: 12,
    high: 7,
    medium: 2.5,
    low: 1,
    info: 0,
  });
  const securityPenalty =
    secLoad > 0 ? Math.max(1, Math.round(securityEarned * (1 - Math.exp(-secLoad / 22)))) : 0;
  const securitySurface = Math.max(0, Math.min(30, securityEarned - securityPenalty));

  // 2. Test Integrity & Anti-Tautology (0 - 25 pts)
  // Apps without a test folder yet receive a neutral baseline (12/25) instead of being
  // punished as if they failed tests. Real behavioral + adversarial tests earn up to 25/25,
  // while tautological or vacuous tests drop below neutral down to 0/25.
  const hasAnyTests = testIntegrity.testFilesCount > 0 || testIntegrity.declaredChecksCount > 0;
  let testIntegrityScore = 12;
  if (hasAnyTests) {
    const basePts =
      testIntegrity.totalAssertions > 0 || testIntegrity.declaredCheckSteps > 0 ? 12 : 4;
    const presencePts = Math.min(
      4,
      testIntegrity.testFilesCount * 2 + (testIntegrity.declaredChecksCount > 0 ? 2 : 0),
    );
    const effectiveAssertions =
      testIntegrity.totalAssertions + testIntegrity.declaredCheckSteps * 2;
    const assertionPts =
      effectiveAssertions > 0
        ? Math.min(4, Math.max(1, Math.round(4 * (1 - Math.exp(-effectiveAssertions / 4)))))
        : 0;
    const adversarialPts =
      testIntegrity.totalAdversarial > 0
        ? Math.min(
            3,
            Math.max(1, Math.round(3 * (1 - Math.exp(-testIntegrity.totalAdversarial / 1.8)))),
          )
        : 0;
    const depthPts =
      testIntegrity.assertionsPerTest >= 2.5
        ? 2
        : testIntegrity.assertionsPerTest >= 1.5 || testIntegrity.declaredCheckSteps >= 3
          ? 1
          : 0;
    const antiTautologyPenalty =
      testIntegrity.tautologyCount * 8 +
      testIntegrity.sourceMirrorFiles * 5 +
      testIntegrity.vacuousFiles * 4 +
      testIntegrity.missingAdversarialFiles * 2 +
      testIntegrity.skippedCount * 2;
    testIntegrityScore = Math.max(
      0,
      Math.min(
        25,
        basePts + presencePts + assertionPts + adversarialPts + depthPts - antiTautologyPenalty,
      ),
    );
  }

  // 3. UI Craft, Accessibility & Structure (0 - 25 pts)
  // Computed strictly from non-test UI/A11y/layout findings with per-rule penalty capping.
  let uiEarned = filesAudited >= 2 ? 16 : filesAudited === 1 ? 14 : 8;
  if (filesAudited > 0) {
    const hasFocusHygiene = positiveCraftSignals
      ? positiveCraftSignals.hasFocusVisibleStyle !== false
      : uiFindingsCount === 0;
    const hasMotionHygiene = positiveCraftSignals
      ? positiveCraftSignals.hasReducedMotionStyle !== false ||
        !positiveCraftSignals.hasAnimationUsage
      : uiFindingsCount === 0;
    const hasCleanMarkup = uiFindingsCount === 0 && logicFindingsCount === 0;
    if (hasFocusHygiene) uiEarned += 2;
    if (hasMotionHygiene) uiEarned += 2;
    if (hasCleanMarkup) uiEarned += 2;
  }
  if (renderChecked) uiEarned += 3;
  uiEarned = Math.min(25, uiEarned);

  const nonTestUiFindings = Array.isArray(uiFindings) ? uiFindings : [];
  let uiLoad = 0;
  if (nonTestUiFindings.length > 0) {
    uiLoad = computeCappedSeverityLoad(nonTestUiFindings, {
      critical: 10,
      high: 6,
      medium: 2.5,
      low: 1,
      info: 0,
    });
  } else if (uiFindingsCount > 0) {
    uiLoad = Math.min(uiFindingsCount, 4) * 2.5;
  }
  const craftPenalty =
    uiLoad > 0 ? Math.max(1, Math.round(uiEarned * (1 - Math.exp(-uiLoad / 20)))) : 0;
  const uiCraftAndA11y = Math.max(0, Math.min(25, uiEarned - craftPenalty));

  // 4. Verification Depth & Provenance (0 - 20 pts)
  let verificationDepth = 6; // Built-in safety + layout/accessibility checks
  verificationDepth += 3; // Built-in dependency & policy checks
  if (gitleaksRan) verificationDepth += 3;
  if (osvRan) verificationDepth += 3;
  else if (lockfilesCount === 0 && filesAudited > 0) verificationDepth += 1;
  if (renderChecked) verificationDepth += 3;
  if (testIntegrity.testFilesCount > 0 && testIntegrity.totalAssertions >= 4) {
    verificationDepth += 2;
  } else if (testIntegrity.testFilesCount > 0 || testIntegrity.declaredChecksCount > 0) {
    verificationDepth += 1;
  }
  verificationDepth = Math.max(0, Math.min(20, verificationDepth));

  const totalScore = Math.max(
    0,
    Math.min(100, securitySurface + testIntegrityScore + uiCraftAndA11y + verificationDepth),
  );
  const grade =
    totalScore >= 90
      ? 'A'
      : totalScore >= 78
        ? 'B'
        : totalScore >= 65
          ? 'C'
          : totalScore >= 50
            ? 'D'
            : 'F';
  const confidence = verificationDepth >= 15 ? 'high' : verificationDepth >= 10 ? 'medium' : 'low';

  const missingEvidence = [];
  if (testIntegrity.testFilesCount === 0 && testIntegrity.declaredChecksCount === 0) {
    missingEvidence.push('no test folder yet');
  } else if (testIntegrity.totalAdversarial === 0) {
    missingEvidence.push('no negative/edge-case test checks yet');
  }
  if (!renderChecked) missingEvidence.push('no live browser check');
  if (!gitleaksRan) missingEvidence.push('optional Gitleaks scan not run');
  if (!osvRan && lockfilesCount > 0)
    missingEvidence.push('optional dependency advisory scan not run');

  const calibrationNote =
    missingEvidence.length > 0
      ? `Calibrated score (${totalScore}/100, Grade ${grade}): some bonus points withheld for ${missingEvidence.join('; ')}.`
      : `Full verification completed (${totalScore}/100, Grade ${grade}) across safety, live browser checks, dependencies, and ${testIntegrity.totalAssertions} test checks.`;

  return {
    score: totalScore,
    grade,
    confidence,
    calibrationNote,
    breakdown: {
      securitySurface: {
        score: securitySurface,
        max: 30,
        label: 'Safety & Secrets',
        detail: `${securityFindings.length} safety finding(s) · ${gitleaksRan ? 'Deep secret scan verified' : 'Built-in safety check'}`,
      },
      testIntegrity: {
        score: testIntegrityScore,
        max: 25,
        label: 'Tests',
        detail: hasAnyTests
          ? `${testIntegrity.testFilesCount} test file(s), ${testIntegrity.totalAssertions} check(s) (${testIntegrity.totalAdversarial} edge-case)`
          : 'No test folder found yet (neutral baseline — add tests to raise confidence)',
      },
      uiCraftAndA11y: {
        score: uiCraftAndA11y,
        max: 25,
        label: 'Layout & Accessibility',
        detail: `${nonTestUiFindings.length || uiFindingsCount} layout/accessibility finding(s) across ${filesAudited} file(s)${renderChecked ? ' · live browser checked' : ''}`,
      },
      verificationDepth: {
        score: verificationDepth,
        max: 20,
        label: 'Check Coverage',
        detail: `${2 + Number(gitleaksRan) + Number(osvRan) + Number(renderChecked) + Number(hasAnyTests)} check categories ran`,
      },
    },
  };
}

/**
 * Run Gitleaks read-only secret scanner (--no-git --redact=100) and return strictly redacted findings.
 */
export async function runExternalGitleaks(
  projectDir,
  { binPath, timeoutMs = 12000, execTool = execFileAsync } = {},
) {
  if (!binPath) return { ran: false, findings: [], skippedReason: 'not-installed' };
  const uid = randomUUID();
  const reportFile = path.join(os.tmpdir(), `studio-gitleaks-${uid}.json`);
  const hasHeavyDeps = existsSync(path.join(projectDir, 'node_modules'));
  const sourceTargets = hasHeavyDeps
    ? [
        'src',
        'app',
        'pages',
        'components',
        'lib',
        'packages',
        'scripts',
        'public',
        'server.mjs',
        'index.html',
      ]
        .map((rel) => path.join(projectDir, rel))
        .filter((candidate) => existsSync(candidate))
    : [projectDir];
  const scanTarget =
    sourceTargets.length === 1 ? sourceTargets[0] : (sourceTargets[0] ?? projectDir);
  const targetsToScan =
    hasHeavyDeps && sourceTargets.length > 0 ? sourceTargets.slice(0, 6) : [projectDir];
  try {
    const allEntries = [];
    for (const target of targetsToScan) {
      const args = [
        'dir',
        target,
        '--redact=100',
        '--report-format',
        'json',
        '--report-path',
        reportFile,
        '--exit-code',
        '0',
        '--no-banner',
      ];
      await execTool(binPath, args, {
        timeout: timeoutMs,
        maxBuffer: 2 * 1024 * 1024,
        windowsHide: true,
        env: sanitizedToolEnv(),
      });
      if (existsSync(reportFile)) {
        const raw = (await readBounded(reportFile, 1024 * 1024)).toString('utf8').trim();
        const parsed = raw ? JSON.parse(raw) : [];
        if (Array.isArray(parsed)) allEntries.push(...parsed);
      }
    }
    const findings = allEntries.slice(0, 40).map((item, idx) => {
      const baseForRel = existsSync(String(item?.File ?? ''))
        ? path.resolve(String(item.File))
        : path.resolve(scanTarget, String(item?.File ?? ''));
      const rel = item?.File ? path.relative(projectDir, baseForRel).replace(/\\/g, '/') : null;
      const ruleId = String(item?.RuleID || 'secret-pattern').slice(0, 64);
      const desc = String(item?.Description || 'Potential hardcoded secret detected').slice(0, 140);
      return {
        id: `gitleaks-${idx}-${ruleId}`,
        code: `GITLEAKS_${ruleId.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`,
        severity: 'critical',
        category: 'security',
        domain: 'Security & Auth',
        path: rel && !rel.startsWith('..') ? rel : null,
        line: Number.isInteger(item?.StartLine) ? item.StartLine : null,
        message: `${desc} (value redacted by Gitleaks).`,
        action:
          'Remove the secret from source, rotate the credential immediately, and load it from an environment or OS vault.',
        proof: 'deterministic-verified',
        scanner: 'gitleaks',
      };
    });
    return { ran: true, findings };
  } catch (error) {
    return {
      ran: false,
      findings: [],
      skippedReason: error?.code === 'ETIMEDOUT' ? 'timeout' : 'exec-error',
    };
  } finally {
    await fs.rm(reportFile, { force: true }).catch(() => {});
  }
}

/**
 * Run Google OSV-Scanner on detected lockfiles (read-only, bounded timeout).
 */
export async function runExternalOsvScanner(
  projectDir,
  { binPath, lockfiles = [], timeoutMs = 15000, execTool = execFileAsync } = {},
) {
  if (!binPath) return { ran: false, findings: [], skippedReason: 'not-installed' };
  const targetLockfile = lockfiles.find((name) => existsSync(path.join(projectDir, name)));
  if (!targetLockfile) return { ran: false, findings: [], skippedReason: 'no-lockfile' };
  const lockPath = path.join(projectDir, targetLockfile);
  try {
    let stdout = '';
    try {
      const res = await execTool(binPath, ['scan', 'source', '--format', 'json', '-L', lockPath], {
        timeout: timeoutMs,
        maxBuffer: 4 * 1024 * 1024,
        windowsHide: true,
        env: sanitizedToolEnv(),
      });
      stdout = String(res?.stdout ?? '');
    } catch (err) {
      // OSV-Scanner exits with code 1 when vulnerabilities are found; stdout still holds JSON.
      stdout = String(err?.stdout ?? '');
      if (!stdout.trim().startsWith('{')) {
        return { ran: false, findings: [], skippedReason: 'offline-or-unavailable' };
      }
    }
    const parsed = JSON.parse(stdout || '{}');
    const results = Array.isArray(parsed?.results) ? parsed.results : [];
    const findings = [];
    for (const res of results) {
      for (const pkgGroup of Array.isArray(res?.packages) ? res.packages : []) {
        const pkgName = String(pkgGroup?.package?.name ?? 'package').slice(0, 80);
        const pkgVer = String(pkgGroup?.package?.version ?? '').slice(0, 40);
        for (const vuln of Array.isArray(pkgGroup?.vulnerabilities)
          ? pkgGroup.vulnerabilities
          : []) {
          if (findings.length >= 25) break;
          const vulnId = String(vuln?.id || 'OSV-ADVISORY').slice(0, 48);
          const dbSeverity = String(vuln?.database_specific?.severity || '').toUpperCase();
          const severity =
            dbSeverity === 'CRITICAL'
              ? 'critical'
              : dbSeverity === 'HIGH'
                ? 'high'
                : dbSeverity === 'MODERATE' || dbSeverity === 'MEDIUM'
                  ? 'medium'
                  : 'medium';
          findings.push({
            id: `osv-${vulnId}-${pkgName}`,
            code: vulnId,
            severity,
            category: 'security',
            domain: 'Dependencies & Policy',
            path: targetLockfile,
            line: null,
            message: `${pkgName}${pkgVer ? '@' + pkgVer : ''}: ${String(vuln?.summary || vulnId).slice(0, 140)}`,
            action: `Upgrade ${pkgName} to a patched release addressing ${vulnId} and regenerate ${targetLockfile}.`,
            proof: 'deterministic-verified',
            scanner: 'osv-scanner',
          });
        }
      }
    }
    return { ran: true, findings };
  } catch {
    return { ran: false, findings: [], skippedReason: 'parse-error' };
  }
}

function classifySpecialistDomain(finding) {
  if (finding.domain) return finding.domain;
  if (finding.category === 'security') return 'Security & Auth';
  if (
    finding.category === 'build' ||
    finding.category === 'runtime' ||
    finding.category === 'framework'
  ) {
    return 'Logic & Edge Cases';
  }
  return 'UI, A11y & Performance';
}

/**
 * Execute the 4-stage commercial Security & Code Review workflow over a project or staged revision copy.
 * Never executes project scripts or npm install.
 */
export async function runSecurityReviewPipeline({
  projectDir,
  changedPaths = [],
  changedOnly = false,
  baseRef = null,
  hubRoot = DEFAULT_HUB_ROOT,
  enableExternalScanners = true,
  renderChecked = false,
  layoutReport = null,
  execTool = execFileAsync,
} = {}) {
  const root = await fs.realpath(projectDir);
  const toolchain = detectSecurityToolchain({ hubRoot });
  const scopedChanged = new Set(
    (Array.isArray(changedPaths) ? changedPaths : [])
      .map((p) => String(p).replace(/\\/g, '/').replace(/^\.\//, ''))
      .filter(Boolean),
  );

  // Stage 1 + Stage 2: Scope & Deterministic Gate First
  const [uiAudit, scaBuiltIn, testIntegrity] = await Promise.all([
    auditUiQualityAndSecurity({
      projectDir: root,
      includeDirs: [],
      layoutReport,
      changedOnly: Boolean(changedOnly),
      baseRef,
      ...(scopedChanged.size > 0 ? { changedFiles: [...scopedChanged] } : {}),
    }),
    runBuiltInScaAndPolicy(root),
    analyzeTestIntegrity(root),
  ]);

  const gitleaksResult = enableExternalScanners
    ? await runExternalGitleaks(root, {
        binPath: toolchain.binaryPaths.gitleaks,
        execTool,
      })
    : { ran: false, findings: [], skippedReason: 'disabled' };

  const osvResult = enableExternalScanners
    ? await runExternalOsvScanner(root, {
        binPath: toolchain.binaryPaths.osvScanner,
        lockfiles: scaBuiltIn.lockfiles,
        execTool,
      })
    : { ran: false, findings: [], skippedReason: 'disabled' };

  const scannersRun = ['builtin-sast-secrets', 'builtin-sca', 'test-integrity-auditor'];
  if (gitleaksResult.ran) scannersRun.push('gitleaks');
  if (osvResult.ran) scannersRun.push('osv-scanner');

  const rawFindings = [
    ...(uiAudit.security?.findings ?? []).map((f) => ({
      ...f,
      domain: classifySpecialistDomain(f),
      proof: 'deterministic-verified',
      scanner: 'builtin-sast-secrets',
    })),
    ...(uiAudit.craft?.findings ?? []).map((f) => ({
      ...f,
      domain: classifySpecialistDomain(f),
      proof: 'deterministic-verified',
      scanner: 'builtin-sast-secrets',
    })),
    ...scaBuiltIn.findings,
    ...testIntegrity.findings,
    ...gitleaksResult.findings,
    ...osvResult.findings,
  ];

  // Deduplicate by code + path + line
  const deduped = [];
  const seen = new Set();
  for (const item of rawFindings) {
    const key = `${item.code}|${item.path ?? ''}|${item.line ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push({
      ...item,
      inChangedScope: scopedChanged.size > 0 ? scopedChanged.has(String(item.path ?? '')) : true,
    });
  }
  deduped.sort((a, b) => {
    const scopeDiff = Number(b.inChangedScope) - Number(a.inChangedScope);
    if (scopeDiff !== 0) return scopeDiff;
    return (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
  });

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  const domains = {
    'Security & Auth': 0,
    'Logic & Edge Cases': 0,
    'UI, A11y & Performance': 0,
    'Dependencies & Policy': 0,
  };
  for (const item of deduped) {
    if (item.severity in counts) counts[item.severity]++;
    const d = classifySpecialistDomain(item);
    domains[d] = (domains[d] ?? 0) + 1;
  }

  const securityFindings = deduped.filter((f) => f.category === 'security');
  const uiFindings = deduped.filter(
    (f) => f.category !== 'security' && f.scanner !== 'test-integrity-auditor',
  );
  const escalationRequired = securityFindings.some(
    (f) => f.severity === 'critical' || f.severity === 'high',
  );
  const filesAudited = uiAudit.summary?.filesAudited ?? uiAudit.filesAudited ?? 0;
  const effectiveRenderChecked = Boolean(renderChecked || uiAudit.summary?.renderChecked);
  const calibrated = computeCalibratedScore({
    counts,
    securityFindings,
    uiFindings,
    uiFindingsCount: domains['UI, A11y & Performance'] ?? 0,
    logicFindingsCount: domains['Logic & Edge Cases'] ?? 0,
    filesAudited,
    lockfilesCount: scaBuiltIn.lockfiles.length,
    gitleaksRan: gitleaksResult.ran,
    osvRan: osvResult.ran,
    renderChecked: effectiveRenderChecked,
    positiveCraftSignals: {
      hasFocusVisibleStyle: uiAudit.signals?.accessibility?.staticIssues === 0,
      hasReducedMotionStyle: !(uiAudit.craft?.findings ?? []).some(
        (f) => f.code === 'MISSING_REDUCED_MOTION_SUPPORT',
      ),
      hasAnimationUsage: false,
    },
    testIntegrity,
  });
  const score = calibrated.score;
  const status =
    escalationRequired || counts.critical > 0
      ? 'failed'
      : counts.high > 0 || counts.medium > 0
        ? 'warning'
        : 'passed';

  const detectedFramework =
    uiAudit.summary?.framework ??
    uiAudit.summary?.stack ??
    uiAudit.framework ??
    uiAudit.stack ??
    'web';
  const stages = [
    {
      id: 'scope-context',
      order: 1,
      label: 'Scope & Context',
      status: 'passed',
      detail: `${filesAudited} files inspected (${detectedFramework})${scopedChanged.size ? ` · ${scopedChanged.size} changed in diff` : ''}`,
    },
    {
      id: 'deterministic-gate',
      order: 2,
      label: 'Deterministic Gate',
      status: securityFindings.some((f) => f.severity === 'critical' || f.severity === 'high')
        ? 'failed'
        : securityFindings.length > 0
          ? 'warning'
          : 'passed',
      scannersRun,
      detail: `${scannersRun.join(', ')} · ${securityFindings.length} security finding(s)`,
    },
    {
      id: 'specialist-review',
      order: 3,
      label: 'Specialist & Test Integrity Review',
      status:
        deduped.length === 0 && testIntegrity.tautologyCount === 0
          ? 'passed'
          : escalationRequired
            ? 'failed'
            : 'warning',
      domains,
      detail: `${deduped.length} finding(s) across 4 review domains · ${testIntegrity.totalAssertions} test assertion(s) (${testIntegrity.totalAdversarial} adversarial)`,
    },
    {
      id: 'verification-escalation',
      order: 4,
      label: 'Verification & Escalation',
      status: escalationRequired ? 'escalation-required' : 'passed',
      escalationRequired,
      isolated: true,
      detail: escalationRequired
        ? 'High/critical deterministic security finding requires explicit human review before Apply.'
        : calibrated.calibrationNote,
    },
  ];

  const { findings: _tiFindings, ...testIntegrityMetrics } = testIntegrity;
  const prioritySummary = groupFindingsByPriority(deduped);

  return {
    version: '1.1',
    framework: detectedFramework,
    filesAudited,
    status,
    score,
    grade: calibrated.grade,
    confidence: calibrated.confidence,
    calibrationNote: calibrated.calibrationNote,
    scoreBreakdown: calibrated.breakdown,
    testIntegrity: testIntegrityMetrics,
    priorityCounts: prioritySummary.counts,
    priorityBuckets: {
      mustFix: prioritySummary.buckets.mustFix.slice(0, 30),
      shouldReview: prioritySummary.buckets.shouldReview.slice(0, 30),
      polish: prioritySummary.buckets.polish.slice(0, 30),
    },
    stages,
    summary: {
      ...counts,
      total: deduped.length,
      securityCount: securityFindings.length,
      verifiedDeterministic: deduped.filter((f) => f.proof === 'deterministic-verified').length,
      escalationRequired,
      scannersRun,
      isolation: 'read-only-no-scripts',
    },
    domains,
    findings: deduped.slice(0, 60),
    signals: {
      ...(uiAudit.signals ?? {}),
      security: {
        ...(typeof uiAudit.signals?.security === 'object' && uiAudit.signals.security
          ? uiAudit.signals.security
          : {}),
        status: escalationRequired ? 'failed' : securityFindings.length > 0 ? 'warning' : 'passed',
        findings: securityFindings.length,
        detail: `${scannersRun.join(', ')} · ${securityFindings.length} security finding(s)`,
      },
    },
    toolchain: {
      scanners: toolchain.scanners,
      skills: toolchain.skills,
    },
  };
}

/** Build a concise CodeRabbit-style PR Review Markdown report from a pipeline run. */
export function buildSecurityReviewMarkdown(
  report,
  { title = 'Studio Security & UI Review' } = {},
) {
  const bd = report.scoreBreakdown;
  const lines = [
    `## ${title}`,
    '',
    `- **Status**: \`${report.status}\` · **Calibrated Score**: \`${report.score}/100\` · **Files audited**: ${report.filesAudited}`,
    ...(report.calibrationNote ? [`- **Calibration**: ${report.calibrationNote}`] : []),
    ...(bd
      ? [
          `- **4-Pillar Rubric**: Security \`${bd.securitySurface.score}/${bd.securitySurface.max}\` · Test Integrity \`${bd.testIntegrity.score}/${bd.testIntegrity.max}\` · UI & A11y \`${bd.uiCraftAndA11y.score}/${bd.uiCraftAndA11y.max}\` · Verification Depth \`${bd.verificationDepth.score}/${bd.verificationDepth.max}\``,
        ]
      : []),
    `- **Deterministic scanners**: ${(report.summary?.scannersRun ?? []).join(', ') || 'built-in'}`,
    `- **Escalation gate**: ${report.summary?.escalationRequired ? 'HUMAN REVIEW REQUIRED (critical/high security findings)' : 'Clear (0 critical/high security findings)'}`,
    '',
    '### 4-Stage Pipeline',
    ...report.stages.map((s) => `- **${s.order}. ${s.label}** (\`${s.status}\`): ${s.detail}`),
    '',
  ];
  if (!report.findings?.length) {
    lines.push('No deterministic security, dependency, or UI craft issues found.');
  } else {
    lines.push('### Findings');
    for (const f of report.findings.slice(0, 25)) {
      const loc = f.path ? ` \`${f.path}${f.line ? ':' + f.line : ''}\`` : '';
      lines.push(
        `- **[${String(f.severity).toUpperCase()}]** \`${f.code}\`${loc} (${f.scanner}) — ${f.message} *Fix:* ${f.action}`,
      );
    }
  }
  return lines.join('\n') + '\n';
}
