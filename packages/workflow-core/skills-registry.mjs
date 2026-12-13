/** Bounded skill & workflow discovery, Studio persistence, and MCP selective guidance loading. */
import { existsSync } from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { LIMITS, isWithin, sha256 } from './index.mjs';
import { hasPossibleSecret } from './sensitive-content.mjs';
import { readBounded, readJson } from './run-files.mjs';
import {
  getDesignGuide,
  listDesignGuides,
  matchesDesignGuideQuery,
  resolveBlueprintHubRoot,
  DESIGN_GUIDE_TRUST,
} from './design-blueprints.mjs';

export const SKILL_TRUST_NOTICE = DESIGN_GUIDE_TRUST;

export const WORKFLOW_STAGES = Object.freeze([
  {
    id: 'scope-intake',
    order: 1,
    label: 'Scope & Intake',
    summary: 'Inspect project stack, bounded files, must-preserve selectors, and target roots.',
  },
  {
    id: 'direction-design',
    order: 2,
    label: 'Direction & Design',
    summary: 'Select Hallmark/project DESIGN.md direction, skills, and workflow module recipes.',
  },
  {
    id: 'draft-qa',
    order: 3,
    label: 'Draft & QA',
    summary:
      'Validate proposals, run Playwright layout/contrast/a11y/motion checks, and gather repairHints.',
  },
  {
    id: 'diff-walkthrough',
    order: 4,
    label: 'Diff Walkthrough',
    summary: 'Review per-file role highlights, risk flags, and static craft/security audit.',
  },
  {
    id: 'reviewed-apply',
    order: 5,
    label: 'Reviewed Apply',
    summary:
      'Commit verified changes through journaled apply, direct-edit batch, or git branch export.',
  },
]);

const KNOWN_HUB_TRIGGERS = new Map([
  ['impeccable', 'Default UI composition, typography scale, visual polish, and hierarchy'],
  ['website-quality', 'Substantial website craft, responsive assets, performance, and QA'],
  [
    'hallmark',
    'Style-direction discipline (Editorial, Minimalism, Brutalism, Maximal, Product showcase, Technical/Swiss)',
  ],
  ['web-design-guidelines', 'WCAG accessibility, semantic HTML, focus states, and web UI rules'],
  ['superpowers', 'Structured planning, brainstorming, debugging, and verification discipline'],
  [
    'security-review',
    '4-stage commercial security, secret scanning, SCA, and diff-scoped review workflow',
  ],
  [
    'coderabbit-code-review',
    'MIT CodeRabbit diff-scoped code review for bugs, security, quality, and performance',
  ],
  ['coderabbit-autofix', 'MIT CodeRabbit bounded autofix workflow for low-risk review findings'],
  ['coderabbit-coderabbit-config', 'MIT CodeRabbit configuration and review policy conventions'],
  [
    'ui-ux-pro-max',
    'MIT UI/UX Pro Max searchable design intelligence (styles, palettes, font pairings, UX guidelines)',
  ],
  [
    'design-system',
    'MIT three-layer design token architecture, component state specs, and token validation',
  ],
  [
    'design-taste-frontend',
    'MIT Taste Skill anti-slop frontend art direction, real brand icons, plain copy, and layout rhythm',
  ],
  [
    'firecrawl',
    'ISC Firecrawl web search, scrape, crawl, and live browser research for agent workflows',
  ],
  [
    'firecrawl-website-design-clone',
    'ISC Firecrawl reference website design-system and brand-asset extraction into DESIGN.md',
  ],
  ['pptx', 'PowerPoint presentation, slide deck authoring, visual hierarchy, and export'],
  ['codex-slides', 'Presentation and slide deck planning, authoring, and visual verification'],
  ['codex-slides-deck', 'Slide deck visual structure, composition, and typography craft'],
  ['guizang-ppt-skill', 'Presentation slide deck design and layout templates'],
  ['frontend-design', 'Distinctive production-grade frontend UI composition and visual craft'],
]);

function parseSkillFrontmatter(raw) {
  const text = String(raw ?? '');
  const match = text.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?/);
  const meta = {};
  let body = text;
  if (match) {
    body = text.slice(match[0].length);
    for (const line of match[1].split(/\r?\n/)) {
      const idx = line.indexOf(':');
      if (idx <= 0) continue;
      const key = line.slice(0, idx).trim();
      const val = line
        .slice(idx + 1)
        .trim()
        .replace(/^['"]|['"]$/g, '');
      meta[key] = val;
    }
  }
  let description = meta.description ?? '';
  if (!description) {
    for (const line of body.split(/\r?\n/)) {
      const clean = line.trim();
      if (!clean || clean.startsWith('#') || clean.startsWith('```')) continue;
      description = clean.slice(0, 220);
      break;
    }
  }
  return {
    name: String(meta.name || '').trim(),
    description: String(description || '').slice(0, 260),
    trigger: String(meta.trigger || '').slice(0, 180),
  };
}

function sanitizeSkillId(value) {
  return String(value ?? '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
}

function assertCleanSkillText(value, fieldName) {
  const text = String(value ?? '');
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(text)) {
    throw Error(`${fieldName} contains disallowed control characters.`);
  }
  if (hasPossibleSecret(text)) {
    throw Error(`${fieldName} rejected because possible secret material was detected.`);
  }
}

async function resolveContainedSkillFile(allowedRoot, candidateFile) {
  if (typeof candidateFile !== 'string' || !candidateFile.trim()) {
    throw Error('Skill sourcePath must be a non-empty path.');
  }
  const normalizedRoot = path.resolve(allowedRoot);
  const statTarget = await fs.lstat(candidateFile);
  if (statTarget.isSymbolicLink()) {
    const rootReal = await fs.realpath(normalizedRoot);
    const targetReal = await fs.realpath(candidateFile);
    if (!isWithin(rootReal, targetReal)) {
      throw Error('Skill symlink escapes its allowed root.');
    }
  }
  const rootReal = await fs.realpath(normalizedRoot);
  const fileReal = await fs.realpath(candidateFile);
  if (!isWithin(rootReal, fileReal)) {
    throw Error('Skill path escapes its allowed root.');
  }
  const stat = await fs.lstat(fileReal);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw Error('Skill source must resolve to a regular file.');
  }
  if (!/\.md$/i.test(fileReal)) {
    throw Error('Skill source must be a markdown (.md) file.');
  }
  const raw = (await readBounded(fileReal, LIMITS.textFileBytes)).toString('utf8');
  assertCleanSkillText(raw, 'Skill content');
  return { rootReal, fileReal, raw };
}

function skillsSettingsPath(stateDir) {
  return path.join(path.resolve(stateDir), 'skills.json');
}

export async function readPersistedSkillSettings(stateDir) {
  if (!stateDir) return { disabledIds: [], customSkills: [] };
  const file = skillsSettingsPath(stateDir);
  if (!existsSync(file)) return { disabledIds: [], customSkills: [] };
  try {
    const data = await readJson(file);
    return {
      disabledIds: Array.isArray(data?.disabledIds)
        ? data.disabledIds.filter((id) => typeof id === 'string').slice(0, 100)
        : [],
      customSkills: Array.isArray(data?.customSkills)
        ? data.customSkills
            .filter(
              (entry) =>
                entry &&
                typeof entry.id === 'string' &&
                typeof entry.name === 'string' &&
                typeof entry.sourcePath === 'string',
            )
            .slice(0, 50)
        : [],
    };
  } catch {
    return { disabledIds: [], customSkills: [] };
  }
}

async function writePersistedSkillSettings(stateDir, data) {
  const dir = path.resolve(stateDir);
  await fs.mkdir(dir, { recursive: true });
  const target = skillsSettingsPath(dir);
  const tmp = path.join(dir, `skills.${process.pid}.${Date.now()}.tmp`);
  await fs.writeFile(tmp, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
  await fs.rename(tmp, target);
}

async function scanSkillRoot(rootDir, { scope, baseForRelative }) {
  const found = [];
  if (!rootDir || !existsSync(rootDir)) return found;
  let rootReal;
  try {
    rootReal = await fs.realpath(rootDir);
    const stat = await fs.lstat(rootReal);
    if (!stat.isDirectory()) return found;
  } catch {
    return found;
  }
  const entries = (await fs.readdir(rootReal, { withFileTypes: true })).slice(0, 80);
  for (const entry of entries) {
    try {
      let skillFile = null;
      if (entry.isDirectory() || entry.isSymbolicLink()) {
        const candidateDir = path.join(rootReal, entry.name);
        const dirReal = await fs.realpath(candidateDir);
        if (!isWithin(rootReal, dirReal)) continue;
        const md = path.join(dirReal, 'SKILL.md');
        if (existsSync(md)) skillFile = md;
      } else if (entry.isFile() && /\.md$/i.test(entry.name) && entry.name !== 'README.md') {
        skillFile = path.join(rootReal, entry.name);
      }
      if (!skillFile) continue;
      const resolved = await resolveContainedSkillFile(rootReal, skillFile);
      const parsed = parseSkillFrontmatter(resolved.raw);
      const slug = sanitizeSkillId(
        parsed.name || entry.name.replace(/\.md$/i, '') || path.basename(path.dirname(skillFile)),
      );
      if (!slug) continue;
      const rel = path
        .relative(baseForRelative ?? rootReal, resolved.fileReal)
        .replaceAll('\\', '/');
      found.push({
        id: slug,
        name: parsed.name || slug,
        description: parsed.description || `${slug} workflow guidance`,
        scope,
        sourcePath: rel.startsWith('..') ? resolved.fileReal.replaceAll('\\', '/') : rel,
        absolutePath: resolved.fileReal,
        rootPath: rootReal,
        trigger: parsed.trigger || KNOWN_HUB_TRIGGERS.get(slug) || `Use when applying ${slug}`,
      });
    } catch {
      // Skip unsafe/unreadable skill entries safely.
    }
  }
  return found;
}

export async function discoverSkills({
  hubRoot = null,
  project = null,
  stateDir = null,
  userRoots = null,
} = {}) {
  const resolvedHub = resolveBlueprintHubRoot(hubRoot);
  const persisted = await readPersistedSkillSettings(stateDir);
  const disabledSet = new Set(persisted.disabledIds);
  const byId = new Map();

  const register = (entry, { overwrite = false } = {}) => {
    if (!entry?.id) return;
    if (!overwrite && byId.has(entry.id)) return;
    const enabled =
      entry.scope === 'custom'
        ? entry.enabled !== false && !disabledSet.has(entry.id)
        : !disabledSet.has(entry.id);
    byId.set(entry.id, {
      id: entry.id,
      name: entry.name,
      description: entry.description,
      scope: entry.scope,
      sourcePath: entry.sourcePath,
      enabled,
      trigger: entry.trigger,
      absolutePath: entry.absolutePath,
      rootPath: entry.rootPath,
      ...(typeof entry.builtinContent === 'string' ? { builtinContent: entry.builtinContent } : {}),
    });
  };

  // 1. Project-local skills (.claude/skills, .agents/skills, skills/) — highest precedence
  if (project && typeof project === 'string') {
    const projectBase = path.resolve(project);
    const projectSkills = [
      ...(await scanSkillRoot(path.join(projectBase, '.claude', 'skills'), {
        scope: 'project',
        baseForRelative: projectBase,
      })),
      ...(await scanSkillRoot(path.join(projectBase, '.agents', 'skills'), {
        scope: 'project',
        baseForRelative: projectBase,
      })),
      ...(await scanSkillRoot(path.join(projectBase, 'skills'), {
        scope: 'project',
        baseForRelative: projectBase,
      })),
    ];
    for (const item of projectSkills) register(item);
  }

  // 2. Studio-registered custom skills in stateDir/skills.json
  for (const custom of persisted.customSkills) {
    try {
      const parentRoot = path.dirname(path.resolve(custom.sourcePath));
      const resolved = await resolveContainedSkillFile(parentRoot, custom.sourcePath);
      const parsed = parseSkillFrontmatter(resolved.raw);
      register({
        id: sanitizeSkillId(custom.id),
        name: custom.name || parsed.name || custom.id,
        description: custom.description || parsed.description || 'Custom workflow skill',
        scope: 'custom',
        sourcePath: resolved.fileReal.replaceAll('\\', '/'),
        absolutePath: resolved.fileReal,
        rootPath: resolved.rootReal,
        enabled: custom.enabled !== false,
        trigger: custom.trigger || parsed.trigger || 'Studio custom skill',
      });
    } catch {
      // Ignore deleted or unsafe custom skill paths during listing.
    }
  }

  // 3. Hub skills (skills/, .claude/skills/, and .agents/skills/)
  if (resolvedHub) {
    const hubSkills = [
      ...(await scanSkillRoot(path.join(resolvedHub, 'skills'), {
        scope: 'hub',
        baseForRelative: resolvedHub,
      })),
      ...(await scanSkillRoot(path.join(resolvedHub, '.claude', 'skills'), {
        scope: 'hub',
        baseForRelative: resolvedHub,
      })),
      ...(await scanSkillRoot(path.join(resolvedHub, '.agents', 'skills'), {
        scope: 'hub',
        baseForRelative: resolvedHub,
      })),
    ];
    for (const item of hubSkills) register(item);
  }

  // 4. Installed user/agent workflow skills (impeccable, website-quality, hallmark, web-design-guidelines, superpowers, etc.)
  const home = os.homedir();
  const externalRoots = Array.isArray(userRoots)
    ? userRoots
    : [
        path.join(home, '.codex', 'skills'),
        path.join(home, '.agents', 'skills'),
        path.join(home, '.claude', 'skills'),
        path.join(home, '.cursor', 'skills'),
        path.join(home, '.gemini', 'skills'),
        path.join(home, '.gemini', 'config', 'skills'),
        path.join(home, '.gemini', 'antigravity', 'skills'),
      ];
  for (const root of externalRoots) {
    const discovered = await scanSkillRoot(root, { scope: 'hub', baseForRelative: root });
    for (const item of discovered) register(item);
  }

  // 5. Built-in fallback UI craft skill so standalone/hosted @ui-workflow/core always exposes core craft direction.
  if (!byId.has('impeccable')) {
    const builtinContent = `# Impeccable UI Craft (Built-in Fallback)
- Establish unmistakable visual hierarchy: one focal anchor per band, disciplined typographic scale, crisp spacing cadence, and zero generic template clutter.
- Verify WCAG AA contrast (>=4.5:1 body text, >=3:1 large text and UI boundaries) across both light and dark modes; never rely on washed-out muted text.
- Deliver complete interactive states: hover, active, disabled, loading, empty, and high-contrast :focus-visible rings on every button, link, input, and Radix/shadcn trigger.
- Guarantee zero horizontal overflow across 320px, 390px, 768px, and 1440px viewports; never clip dialogs/popovers inside overflow-hidden containers.
- Pair every CSS/JS motion rule with @media (prefers-reduced-motion: reduce) or useReducedMotion() and animate GPU transform/opacity only.
- Enforce frontend hygiene: rel="noopener noreferrer" on target="_blank", avoid unsafe dangerouslySetInnerHTML/innerHTML sinks, and never expose private secrets in NEXT_PUBLIC_/VITE_ client env vars.`;
    register({
      id: 'impeccable',
      name: 'impeccable',
      description:
        'Built-in interface craft, typographic hierarchy, contrast, responsive states, and anti-slop discipline.',
      scope: 'hub',
      sourcePath: 'builtin:impeccable',
      absolutePath: null,
      rootPath: null,
      builtinContent,
      trigger: KNOWN_HUB_TRIGGERS.get('impeccable'),
    });
  }

  return [...byId.values()].sort((a, b) => {
    const order = { project: 0, custom: 1, hub: 2 };
    return (order[a.scope] ?? 3) - (order[b.scope] ?? 3) || a.id.localeCompare(b.id);
  });
}

export function publicSkillEntry(entry) {
  return {
    id: entry.id,
    name: entry.name,
    description: entry.description,
    scope: entry.scope,
    sourcePath: entry.sourcePath,
    enabled: Boolean(entry.enabled),
    trigger: entry.trigger,
  };
}

export async function saveSkillSettings({
  stateDir,
  hubRoot = null,
  project = null,
  userRoots = null,
  input,
} = {}) {
  if (!stateDir) throw Error('stateDir is required to save skill settings.');
  if (!input || typeof input !== 'object') throw Error('Invalid skill settings payload.');
  const action = input.action;
  if (!['toggle', 'add', 'remove'].includes(action)) {
    throw Error('Unsupported skill action; expected toggle, add, or remove.');
  }

  const persisted = await readPersistedSkillSettings(stateDir);
  const disabledSet = new Set(persisted.disabledIds);

  if (action === 'toggle') {
    const id = sanitizeSkillId(input.id);
    if (!id) throw Error('Provide a valid skill id.');
    const existing = (await discoverSkills({ hubRoot, project, stateDir, userRoots })).find(
      (item) => item.id === id,
    );
    if (!existing) throw Error(`Unknown skill: ${id}`);
    const enabled = Boolean(input.enabled);
    if (enabled) disabledSet.delete(id);
    else disabledSet.add(id);
    const customSkills = persisted.customSkills.map((item) =>
      item.id === id ? { ...item, enabled } : item,
    );
    await writePersistedSkillSettings(stateDir, {
      disabledIds: [...disabledSet].sort(),
      customSkills,
    });
  } else if (action === 'add') {
    if (typeof input.sourcePath !== 'string' || !input.sourcePath.trim()) {
      throw Error('sourcePath is required when adding a custom skill.');
    }
    const rawPath = input.sourcePath.trim();
    if (/[\x00-\x1f]/.test(rawPath) || !path.isAbsolute(rawPath)) {
      throw Error('Custom skill sourcePath must be an absolute path.');
    }
    if (rawPath.split(/[\\/]+/).includes('..')) {
      throw Error('Custom skill sourcePath must not contain .. traversal segments.');
    }
    let resolvedFile = rawPath;
    const candidateStat = await fs.lstat(rawPath);
    if (candidateStat.isSymbolicLink()) {
      throw Error('Custom skill sourcePath must not be a symlink.');
    }
    if (candidateStat.isDirectory()) {
      resolvedFile = path.join(rawPath, 'SKILL.md');
    }
    const baseRoot = path.dirname(path.resolve(resolvedFile));
    const verified = await resolveContainedSkillFile(baseRoot, resolvedFile);
    const parsed = parseSkillFrontmatter(verified.raw);
    const name = String(input.name ?? parsed.name ?? '').trim();
    if (!name || name.length > 80) throw Error('Skill name must be between 1 and 80 characters.');
    assertCleanSkillText(name, 'Skill name');
    const id = sanitizeSkillId(input.id || name);
    if (!id) throw Error('Skill id could not be derived.');
    const trigger = String(input.trigger ?? parsed.trigger ?? 'Custom Studio skill')
      .trim()
      .slice(0, 180);
    const description = String(input.description ?? parsed.description ?? name)
      .trim()
      .slice(0, 260);
    assertCleanSkillText(trigger, 'Skill trigger');
    assertCleanSkillText(description, 'Skill description');
    const enabled = input.enabled !== false;
    if (!enabled) disabledSet.add(id);
    else disabledSet.delete(id);

    const customSkills = [
      ...persisted.customSkills.filter((item) => item.id !== id),
      {
        id,
        name,
        description,
        sourcePath: verified.fileReal.replaceAll('\\', '/'),
        enabled,
        trigger,
      },
    ];
    await writePersistedSkillSettings(stateDir, {
      disabledIds: [...disabledSet].sort(),
      customSkills,
    });
  } else if (action === 'remove') {
    const id = sanitizeSkillId(input.id);
    if (!id) throw Error('Provide a valid skill id to remove.');
    const idx = persisted.customSkills.findIndex((item) => item.id === id);
    if (idx === -1) {
      throw Error(`Only custom Studio-registered skills can be removed (${id}).`);
    }
    persisted.customSkills.splice(idx, 1);
    disabledSet.delete(id);
    await writePersistedSkillSettings(stateDir, {
      disabledIds: [...disabledSet].sort(),
      customSkills: persisted.customSkills,
    });
  }

  const skills = (await discoverSkills({ hubRoot, project, stateDir, userRoots })).map(
    publicSkillEntry,
  );
  return { skills };
}

function scoreQueryMatch(haystack, query) {
  const needle = String(query ?? '')
    .trim()
    .toLowerCase();
  if (!needle) return 1;
  const text = String(haystack ?? '').toLowerCase();
  if (text.includes(needle)) return 100;
  const tokens = [...new Set(needle.split(/[^a-z0-9]+/).filter((t) => t.length >= 2))];
  if (!tokens.length) return 1;
  let hits = 0;
  for (const token of tokens) {
    if (text.includes(token)) hits += 1;
  }
  return hits;
}

export async function listSkillsForMcp({
  stateDir = null,
  hubRoot = null,
  project = null,
  userRoots = null,
  includeDisabled = false,
  query = '',
} = {}) {
  const all = await discoverSkills({ hubRoot, project, stateDir, userRoots });
  const needle = String(query ?? '')
    .trim()
    .toLowerCase();
  const filteredSkills = all
    .filter((item) => includeDisabled || item.enabled)
    .map((item, idx) => ({
      item,
      idx,
      score: scoreQueryMatch(`${item.id} ${item.name} ${item.description} ${item.trigger}`, needle),
    }))
    .filter((entry) => entry.score > 0)
    .sort((a, b) => b.score - a.score || a.idx - b.idx)
    .slice(0, 40)
    .map((entry) => publicSkillEntry(entry.item));

  const designGuides = (await listDesignGuides({ hubRoot, project }))
    .filter((guide) => matchesDesignGuideQuery(guide, needle))
    .slice(0, 20)
    .map((guide) => ({
      id: guide.id,
      name: guide.name,
      direction: guide.direction,
      category: guide.category,
      typographyRatio: guide.typographyRatio,
      grid: guide.grid,
      motionCurve: guide.motionCurve,
      colorAgnostic: guide.colorAgnostic,
      availableDetails: guide.availableDetails ?? ['efficient'],
      summary: guide.summary,
      sourcePath: guide.sourcePath,
    }));

  return {
    trust: SKILL_TRUST_NOTICE,
    skills: filteredSkills,
    designGuides,
    workflowStages: WORKFLOW_STAGES,
  };
}

export async function getSkillGuidanceForMcp({
  stateDir = null,
  hubRoot = null,
  project = null,
  userRoots = null,
  id,
  kind = 'skill',
  detail = null,
  reference = null,
  maxBytes = 24_000,
} = {}) {
  const cleanId = sanitizeSkillId(id);
  if (!cleanId) throw Error('Provide a bounded skill or design-guide id.');
  if (kind === 'design-guide') {
    return getDesignGuide({
      hubRoot,
      project,
      id: cleanId,
      detail: detail ?? 'efficient',
      maxBytes,
    });
  }
  const all = await discoverSkills({ hubRoot, project, stateDir, userRoots });
  const entry = all.find((item) => item.id === cleanId);
  if (!entry) {
    // Allow transparent fallback to a matching DESIGN.md blueprint if id matches one.
    const guides = await listDesignGuides({ hubRoot, project });
    if (guides.some((guide) => guide.id === cleanId)) {
      return getDesignGuide({
        hubRoot,
        project,
        id: cleanId,
        detail: detail ?? 'efficient',
        maxBytes,
      });
    }
    throw Error(`Unknown skill: ${cleanId}`);
  }
  if (!entry.enabled) {
    throw Error(`Skill '${cleanId}' is disabled in Studio settings.`);
  }

  if (!entry.absolutePath && typeof entry.builtinContent === 'string') {
    if (typeof reference === 'string' && reference.trim()) {
      throw Error(`Built-in skill '${cleanId}' does not expose sub-reference files.`);
    }
    const cap = Math.min(Math.max(1024, Number(maxBytes) || 24_000), LIMITS.textFileBytes);
    const totalBytes = Buffer.byteLength(entry.builtinContent, 'utf8');
    const truncated = totalBytes > cap;
    const content = truncated
      ? Buffer.from(entry.builtinContent, 'utf8').subarray(0, cap).toString('utf8')
      : entry.builtinContent;
    return {
      id: entry.id,
      name: entry.name,
      kind: 'skill',
      scope: entry.scope,
      sourcePath: entry.sourcePath,
      sha256: sha256(entry.builtinContent),
      truncated,
      bytes: Math.min(totalBytes, cap),
      trust: SKILL_TRUST_NOTICE,
      content,
    };
  }

  const skillDir = path.dirname(entry.absolutePath);
  let targetFile = entry.absolutePath;
  if (typeof reference === 'string' && reference.trim()) {
    const cleanRef = reference.trim().replaceAll('\\', '/');
    if (
      cleanRef.startsWith('/') ||
      cleanRef.split('/').includes('..') ||
      !/\.md$/i.test(cleanRef)
    ) {
      throw Error('Skill reference path must be a relative .md path inside the skill folder.');
    }
    targetFile = path.resolve(skillDir, cleanRef);
  }

  const verified = await resolveContainedSkillFile(entry.rootPath, targetFile);
  const cap = Math.min(Math.max(1024, Number(maxBytes) || 24_000), LIMITS.textFileBytes);
  const totalBytes = Buffer.byteLength(verified.raw, 'utf8');
  const truncated = totalBytes > cap;
  const content = truncated
    ? Buffer.from(verified.raw, 'utf8').subarray(0, cap).toString('utf8')
    : verified.raw;

  return {
    id: entry.id,
    name: entry.name,
    kind: 'skill',
    scope: entry.scope,
    sourcePath: entry.sourcePath,
    ...(reference
      ? { reference: path.relative(skillDir, verified.fileReal).replaceAll('\\', '/') }
      : {}),
    sha256: sha256(verified.raw),
    truncated,
    bytes: Math.min(totalBytes, cap),
    trust: SKILL_TRUST_NOTICE,
    content,
  };
}
