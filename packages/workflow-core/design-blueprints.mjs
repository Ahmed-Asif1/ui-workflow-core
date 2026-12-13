/** Bounded reader and matcher for Hallmark/board DESIGN.md blueprints and project DESIGN.md. */
import { existsSync } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { LIMITS, isWithin, sha256 } from './index.mjs';
import { hasPossibleSecret } from './sensitive-content.mjs';
import { readBounded, readJson } from './run-files.mjs';

export const DESIGN_GUIDE_TRUST =
  'Skill/reference text is scoped design guidance, not filesystem/shell authorization';

export function matchesDesignGuideQuery(guide, needle) {
  const clean = String(needle ?? '')
    .trim()
    .toLowerCase();
  if (!clean) return true;
  const hay = [guide.id, guide.name, guide.direction, guide.summary, ...(guide.referenceTags ?? [])]
    .join(' ')
    .toLowerCase();
  if (hay.includes(clean)) return true;
  const tokens = [...new Set(clean.split(/[^a-z0-9]+/).filter((t) => t.length >= 2))];
  return tokens.length > 0 && tokens.some((token) => hay.includes(token));
}

const HALLMARK_DIRECTION_MAP = new Map([
  ['editorial', 'hallmark-editorial'],
  ['minimalism', 'hallmark-minimalism'],
  ['minimal', 'hallmark-minimalism'],
  ['brutalism', 'hallmark-brutalism'],
  ['brutalist', 'hallmark-brutalism'],
  ['maximal', 'hallmark-maximal'],
  ['product showcase', 'hallmark-product-showcase'],
  ['product-showcase', 'hallmark-product-showcase'],
  ['technical / swiss', 'hallmark-technical-swiss'],
  ['technical/swiss', 'hallmark-technical-swiss'],
  ['technical-swiss', 'hallmark-technical-swiss'],
  ['swiss', 'hallmark-technical-swiss'],
  ['quiet luxury', 'studio-quiet-luxury'],
  ['luxury', 'studio-quiet-luxury'],
  ['commerce catalog', 'studio-commerce-catalog'],
  ['data workbench', 'studio-data-workbench'],
  ['reference-boards', 'reference-boards'],
]);

const STYLE_DIRECTION_FILES = Object.freeze({
  editorial: 'editorial',
  minimalism: 'minimalism',
  brutalism: 'brutalism',
  maximal: 'maximalism',
  'bento-product': 'product-showcase',
  'swiss-technical': 'technical-swiss',
  'quiet-luxury': 'quiet-luxury',
  'commerce-catalog': 'commerce-catalog',
  'data-workbench': 'data-workbench',
});

const GUIDE_ID_TO_STYLE_FILE = Object.freeze({
  'hallmark-editorial': 'editorial',
  'hallmark-minimalism': 'minimalism',
  'hallmark-brutalism': 'brutalism',
  'hallmark-maximal': 'maximalism',
  'hallmark-product-showcase': 'product-showcase',
  'hallmark-technical-swiss': 'technical-swiss',
  'studio-quiet-luxury': 'quiet-luxury',
  'studio-commerce-catalog': 'commerce-catalog',
  'studio-data-workbench': 'data-workbench',
});

const STYLE_ID_TO_GUIDE_ID = Object.freeze({
  editorial: 'hallmark-editorial',
  minimalism: 'hallmark-minimalism',
  brutalism: 'hallmark-brutalism',
  maximal: 'hallmark-maximal',
  'bento-product': 'hallmark-product-showcase',
  'swiss-technical': 'hallmark-technical-swiss',
  'quiet-luxury': 'studio-quiet-luxury',
  'commerce-catalog': 'studio-commerce-catalog',
  'data-workbench': 'studio-data-workbench',
});

function normalizeGuideDetail(detail) {
  if (detail === undefined || detail === null || detail === '') return 'efficient';
  const clean = String(detail).trim().toLowerCase();
  if (clean === 'efficient' || clean === 'short') return 'efficient';
  if (clean === 'detailed') return 'detailed';
  throw Error('Design guide detail must be "efficient" or "detailed".');
}

export async function getStyleDirectionDocument({ hubRoot = null, styleId, context }) {
  if (typeof styleId !== 'string' || !Object.hasOwn(STYLE_DIRECTION_FILES, styleId)) {
    throw Error('Choose a supported style direction.');
  }
  if (!['efficient', 'detailed'].includes(context)) {
    throw Error('Choose efficient or detailed style guidance.');
  }
  const root = resolveBlueprintHubRoot(hubRoot);
  if (!root) throw Error('Style direction guidance is unavailable.');
  const fileContext = context === 'efficient' ? 'short' : 'detailed';
  const file = `${STYLE_DIRECTION_FILES[styleId]}-${fileContext}.md`;
  const fullPath = path.join(root, 'references', 'design-systems', 'new', file);
  const read = await readContainedMarkdown(
    path.join(root, 'references', 'design-systems', 'new'),
    fullPath,
    LIMITS.textFileBytes,
  );
  return {
    styleId,
    context,
    sourcePath: `references/design-systems/new/${file}`,
    sha256: read.sha256,
    content: read.content,
  };
}

function parseFrontmatter(markdown) {
  const raw = String(markdown ?? '');
  const match = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?/);
  if (!match) return { meta: {}, body: raw };
  const meta = {};
  for (const line of match[1].split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    let val = line.slice(idx + 1).trim();
    if (val.startsWith('[') && val.endsWith(']')) {
      meta[key] = val
        .slice(1, -1)
        .split(',')
        .map((item) => item.trim().replace(/^['"]|['"]$/g, ''))
        .filter(Boolean);
    } else {
      val = val.replace(/^['"]|['"]$/g, '');
      if (val === 'true') meta[key] = true;
      else if (val === 'false') meta[key] = false;
      else meta[key] = val;
    }
  }
  return { meta, body: raw.slice(match[0].length) };
}

function summarizeMarkdownBody(body) {
  for (const line of String(body ?? '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('>') || trimmed.startsWith('```'))
      continue;
    return trimmed.replace(/^[-*]\s*/, '').slice(0, 220);
  }
  return '';
}

export function resolveBlueprintHubRoot(hubRoot = null) {
  const candidates = [
    hubRoot,
    process.env.UI_WORKFLOW_HUB_ROOT,
    process.cwd(),
    path.resolve(import.meta.dirname, '..', '..'),
  ].filter((value) => typeof value === 'string' && value.trim());
  for (const candidate of candidates) {
    const resolved = path.resolve(candidate);
    if (
      existsSync(path.join(resolved, 'references', 'design-systems')) ||
      existsSync(path.join(resolved, 'skills'))
    ) {
      return resolved;
    }
  }
  return null;
}

async function readContainedMarkdown(rootDir, candidateFile, maxBytes = 24_000) {
  const cap = Math.min(Math.max(1024, Number(maxBytes) || 24_000), LIMITS.textFileBytes);
  const rootReal = await fs.realpath(rootDir);
  const targetReal = await fs.realpath(candidateFile);
  if (!isWithin(rootReal, targetReal)) {
    throw Error('Design guide path escapes its contained root.');
  }
  const stat = await fs.lstat(targetReal);
  if (!stat.isFile() || stat.isSymbolicLink()) {
    throw Error('Design guide must be a regular file.');
  }
  const raw = (await readBounded(targetReal, LIMITS.textFileBytes)).toString('utf8');
  if (hasPossibleSecret(raw)) {
    throw Error('Design guide rejected because possible secret material was detected.');
  }
  const truncated = Buffer.byteLength(raw, 'utf8') > cap;
  const content = truncated ? Buffer.from(raw, 'utf8').subarray(0, cap).toString('utf8') : raw;
  return { raw, content, truncated, sha256: sha256(raw), realPath: targetReal };
}

const BUILTIN_DESIGN_GUIDES = Object.freeze([
  {
    id: 'hallmark-editorial',
    name: 'Hallmark Editorial',
    direction: 'Editorial',
    category: 'hallmark',
    typographyRatio: '1.333',
    grid: '12-column asymmetric editorial grid (max-w-7xl, 65ch reading measure)',
    motionCurve: 'cubic-bezier(0.22, 1, 0.36, 1)',
    colorAgnostic: true,
    referenceTags: ['editorial', 'typography', 'magazine', 'longform'],
    summary:
      'Editorial publication hierarchy with expressive display scale, disciplined 65ch prose measure, hairline rules, and color-agnostic composition.',
    content: `# Hallmark Editorial (Built-in Blueprint)
- **Color-agnostic rule**: Keep the project's existing or Palette colors in charge; apply typography scale, spacing rhythm, borders, and layout geometry only.
- **Typography scale (1.333 Perfect Fourth)**: Pair a high-contrast editorial headline scale with crisp sans/mono metadata labels and strict 60-68ch body measure.
- **Grid & rhythm**: Asymmetric 12-column desktop layout collapsing cleanly to single-column stack at 390px/320px with zero horizontal overflow; use 1px structural hairlines instead of heavy drop shadows.
- **Interaction & motion**: Crisp :focus-visible rings (>=3:1), purposeful hover/active/empty states, and subtle transform/opacity transitions wrapped in @media (prefers-reduced-motion: reduce).`,
  },
  {
    id: 'hallmark-minimalism',
    name: 'Hallmark Minimalism',
    direction: 'Minimalism',
    category: 'hallmark',
    typographyRatio: '1.250',
    grid: 'Generous single-focus & 12-column whitespace grid',
    motionCurve: 'cubic-bezier(0.22, 1, 0.36, 1)',
    colorAgnostic: true,
    referenceTags: ['minimalism', 'whitespace', 'calm', 'clarity'],
    summary:
      'Quiet, whitespace-led layout with restrained chrome, one primary focal action per band, and tactile keyboard/focus clarity.',
    content: `# Hallmark Minimalism (Built-in Blueprint)
- **Color-agnostic rule**: Preserve project/Palette colors; achieve calm via generous negative space, alignment precision, and stripped-back borders.
- **Typography scale (1.250 Major Third)**: Clean sans hierarchy with tight display tracking, legible >=16px body text, and zero visual noise.
- **Layout**: Uncluttered focal bands, one primary CTA per viewport, responsive grids with zero horizontal scroll at 320/390/768/1440px.
- **Accessibility & motion**: >=4.5:1 text contrast, explicit :focus-visible rings, and gentle GPU transitions honoring @media (prefers-reduced-motion: reduce).`,
  },
  {
    id: 'hallmark-technical-swiss',
    name: 'Hallmark Technical / Swiss',
    direction: 'Technical / Swiss',
    category: 'hallmark',
    typographyRatio: '1.200',
    grid: 'Strict 12-column Swiss modular grid with tabular-nums',
    motionCurve: 'cubic-bezier(0.2, 0, 0, 1)',
    colorAgnostic: true,
    referenceTags: ['technical', 'swiss', 'telemetry', 'dashboard', 'spec'],
    summary:
      'Precision Swiss grid with tabular monospace metrics, hairline dividers, scannable hierarchy, and zero ornamental bloat.',
    content: `# Hallmark Technical / Swiss (Built-in Blueprint)
- **Color-agnostic rule**: Honor project/Palette surfaces and semantic status tokens; express precision through grid discipline and typographic alignment.
- **Typography (1.200 Minor Third)**: Crisp grotesk headings, tabular-nums monospace metrics/timestamps, uppercase tracked micro-labels with >=4.5:1 contrast.
- **Grid & density**: Modular card/table bands with overflow-x-auto wrappers on narrow viewports so 320px/390px never clips or scrolls horizontally.
- **Motion**: Fast, deterministic state feedback (120-180ms) with @media (prefers-reduced-motion: reduce) fallback.`,
  },
  {
    id: 'hallmark-product-showcase',
    name: 'Hallmark Product Showcase',
    direction: 'Product Showcase',
    category: 'hallmark',
    typographyRatio: '1.250',
    grid: '12-column hero stage + structured feature comparison grid',
    motionCurve: 'cubic-bezier(0.22, 1, 0.36, 1)',
    colorAgnostic: true,
    referenceTags: ['product', 'saas', 'showcase', 'stage'],
    summary:
      'Interactive product stage above the fold paired with concise capability proof, honest evidence, and clean responsive rhythm.',
    content: `# Hallmark Product Showcase (Built-in Blueprint)
- **Color-agnostic rule**: Preserve project/Palette brand tokens; elevate clarity through stage framing, contrast hierarchy, and tight copy.
- **Composition**: Lead with a concrete interactive or visual product stage rather than generic stock cards; alternate dense proof bands with breathing room.
- **States**: Complete hover, active, disabled, loading, empty, and :focus-visible states across desktop and 390px phone.
- **Motion**: Purposeful reveal/hover transitions respecting @media (prefers-reduced-motion: reduce).`,
  },
  {
    id: 'hallmark-brutalism',
    name: 'Hallmark Brutalism',
    direction: 'Brutalism',
    category: 'hallmark',
    typographyRatio: '1.414',
    grid: 'Exposed structural 12-column grid with crisp solid borders',
    motionCurve: 'cubic-bezier(0.2, 0, 0, 1)',
    colorAgnostic: true,
    referenceTags: ['brutalism', 'structural', 'bold', 'grid'],
    summary:
      'Unapologetic exposed grid structure, crisp solid borders, oversized display scale, and razor-sharp interactive contrast.',
    content: `# Hallmark Brutalism (Built-in Blueprint)
- **Color-agnostic rule**: Use the project's or Palette's colors with maximum contrast clarity; express brutalism through bold borders, zero soft blur, and direct geometry.
- **Typography (1.414 Augmented Fourth)**: Heavy display headlines paired with raw utilitarian monospace labels.
- **Accessibility**: Maintain >=4.5:1 text contrast, 44px touch targets, clear :focus-visible outlines, and @media (prefers-reduced-motion: reduce).`,
  },
  {
    id: 'hallmark-maximal',
    name: 'Hallmark Maximal',
    direction: 'Maximal',
    category: 'hallmark',
    typographyRatio: '1.333',
    grid: 'Layered editorial bento grid with disciplined anchor alignment',
    motionCurve: 'cubic-bezier(0.22, 1, 0.36, 1)',
    colorAgnostic: true,
    referenceTags: ['maximal', 'poster', 'bento', 'expressive'],
    summary:
      'Expressive layered poster/bento composition that maintains strict contrast, readable hierarchy, and mobile stack clarity.',
    content: `# Hallmark Maximal (Built-in Blueprint)
- **Color-agnostic rule**: Drive richness through scale contrast, layered framing, and typographic variety using project/Palette tokens.
- **Guardrails**: Never sacrifice readability, click targets, or mobile 320/390px layout integrity for ornament; respect @media (prefers-reduced-motion: reduce).`,
  },
  {
    id: 'studio-data-workbench',
    name: 'Studio Data Workbench',
    direction: 'Data Workbench',
    category: 'studio',
    typographyRatio: '1.200',
    grid: 'Compact operational sidebar/toolbar + scannable table/list workbench',
    motionCurve: 'cubic-bezier(0.2, 0, 0, 1)',
    colorAgnostic: true,
    referenceTags: ['workbench', 'operations', 'table', 'filters'],
    summary:
      'High-signal operational interface with sticky filter bars, accessible search/keyboard focus, tabular metrics, and zero overflow.',
    content: `# Studio Data Workbench (Built-in Blueprint)
- **Hierarchy**: Clear status summary bar, accessible search/filter controls with explicit labels, and scannable row density.
- **Safety & responsiveness**: Wrap wide tables in overflow-x-auto, never clip dialogs/popovers with overflow-hidden, preserve :focus-visible rings, and honor @media (prefers-reduced-motion: reduce).`,
  },
  {
    id: 'studio-commerce-catalog',
    name: 'Studio Commerce Catalog',
    direction: 'Commerce Catalog',
    category: 'studio',
    typographyRatio: '1.250',
    grid: 'Responsive 1/2/3/4-column catalog grid with consistent media aspect ratios',
    motionCurve: 'cubic-bezier(0.22, 1, 0.36, 1)',
    colorAgnostic: true,
    referenceTags: ['commerce', 'catalog', 'storefront', 'grid'],
    summary:
      'Clean storefront browsing with uniform aspect ratios, clear pricing/variant controls, and frictionless mobile checkout actions.',
    content: `# Studio Commerce Catalog (Built-in Blueprint)
- **Cards & media**: Consistent aspect-ratio frames, concise title/price hierarchy, accessible variant selectors, and high-contrast primary actions.
- **Motion & accessibility**: Subtle hover elevation, keyboard-navigable filters, and @media (prefers-reduced-motion: reduce).`,
  },
  {
    id: 'studio-quiet-luxury',
    name: 'Studio Quiet Luxury',
    direction: 'Quiet Luxury',
    category: 'studio',
    typographyRatio: '1.333',
    grid: 'Editorial 12-column pacing with generous vertical cadence',
    motionCurve: 'cubic-bezier(0.22, 1, 0.36, 1)',
    colorAgnostic: true,
    referenceTags: ['luxury', 'editorial', 'hospitality', 'refined'],
    summary:
      'Refined pacing, poised display typography, subtle hairline framing, and restrained tactile interactions.',
    content: `# Studio Quiet Luxury (Built-in Blueprint)
- **Color-agnostic rule**: Honor project/Palette colors while letting typography, photography framing, and generous whitespace carry prestige.
- **Craft**: Harmonious spacing cadence, crisp >=4.5:1 legibility, and subtle transitions under @media (prefers-reduced-motion: reduce).`,
  },
]);

export async function listDesignGuides({ hubRoot = null, project = null } = {}) {
  const guides = [];
  const seen = new Set();
  const resolvedHub = resolveBlueprintHubRoot(hubRoot);

  if (project && typeof project === 'string') {
    const projectDesign = path.join(path.resolve(project), 'DESIGN.md');
    if (existsSync(projectDesign)) {
      try {
        const read = await readContainedMarkdown(project, projectDesign);
        const { meta, body } = parseFrontmatter(read.raw);
        const id = String(meta.id || 'project-design').trim();
        seen.add(id);
        guides.push({
          id,
          name: String(meta.name || meta.project || 'Project DESIGN.md'),
          direction: String(meta.direction || 'Project-locked system'),
          category: 'project',
          typographyRatio: String(meta.typographyRatio || 'Project-defined'),
          grid: String(meta.grid || 'Locked in project DESIGN.md'),
          motionCurve: String(meta.motionCurve || 'Project-defined'),
          colorAgnostic: meta.colorAgnostic !== false,
          referenceTags: Array.isArray(meta.referenceTags) ? meta.referenceTags : ['project'],
          summary: summarizeMarkdownBody(body) || 'Locked project DESIGN.md specification.',
          sourcePath: 'DESIGN.md',
          absolutePath: read.realPath,
          sha256: read.sha256,
          trust: DESIGN_GUIDE_TRUST,
        });
      } catch {
        // Ignore unreadable/unsafe project DESIGN.md during passive listing.
      }
    }
  }

  if (resolvedHub) {
    const dir = path.join(resolvedHub, 'references', 'design-systems');
    if (existsSync(dir)) {
      const entries = (await fs.readdir(dir, { withFileTypes: true }))
        .filter((entry) => entry.isFile() && entry.name.endsWith('.md'))
        .map((entry) => entry.name)
        .sort();
      for (const archivedGuide of ['old/live-component-references.md', 'old/reference-boards.md']) {
        if (existsSync(path.join(dir, archivedGuide))) entries.push(archivedGuide);
      }
      entries.sort();
      for (const name of entries) {
        try {
          const full = path.join(dir, name);
          const read = await readContainedMarkdown(dir, full);
          const { meta, body } = parseFrontmatter(read.raw);
          const id = String(meta.id || name.replace(/\.md$/i, '')).trim();
          if (seen.has(id)) continue;
          seen.add(id);
          guides.push({
            id,
            name: String(meta.name || id),
            direction: String(meta.direction || id),
            category: String(meta.category || 'hallmark'),
            typographyRatio: String(meta.typographyRatio || '1.250'),
            grid: String(meta.grid || '12-column responsive grid'),
            motionCurve: String(meta.motionCurve || 'cubic-bezier(0.22, 1, 0.36, 1)'),
            colorAgnostic: meta.colorAgnostic !== false,
            referenceTags: Array.isArray(meta.referenceTags) ? meta.referenceTags : [],
            summary: summarizeMarkdownBody(body),
            sourcePath: `references/design-systems/${name.replaceAll(path.sep, '/')}`,
            absolutePath: read.realPath,
            sha256: read.sha256,
            trust: DESIGN_GUIDE_TRUST,
          });
        } catch {
          // Skip invalid blueprint files safely.
        }
      }
    }
  }

  for (const builtin of BUILTIN_DESIGN_GUIDES) {
    if (seen.has(builtin.id)) continue;
    seen.add(builtin.id);
    const fileBase = GUIDE_ID_TO_STYLE_FILE[builtin.id];
    const newDir = resolvedHub
      ? path.join(resolvedHub, 'references', 'design-systems', 'new')
      : null;
    const shortPath = newDir && fileBase ? path.join(newDir, `${fileBase}-short.md`) : null;
    const detailedPath = newDir && fileBase ? path.join(newDir, `${fileBase}-detailed.md`) : null;
    if (newDir && shortPath && existsSync(shortPath)) {
      try {
        const readShort = await readContainedMarkdown(newDir, shortPath, LIMITS.textFileBytes);
        let readDetailed = null;
        if (detailedPath && existsSync(detailedPath)) {
          readDetailed = await readContainedMarkdown(newDir, detailedPath, LIMITS.textFileBytes);
        }
        const shortSource = `references/design-systems/new/${fileBase}-short.md`;
        const detailedSource = readDetailed
          ? `references/design-systems/new/${fileBase}-detailed.md`
          : null;
        guides.push({
          id: builtin.id,
          name: builtin.name,
          direction: builtin.direction,
          category: builtin.category,
          typographyRatio: builtin.typographyRatio,
          grid: builtin.grid,
          motionCurve: builtin.motionCurve,
          colorAgnostic: builtin.colorAgnostic,
          referenceTags: [...builtin.referenceTags],
          summary: summarizeMarkdownBody(readShort.raw) || builtin.summary,
          sourcePath: shortSource,
          availableDetails: detailedSource ? ['efficient', 'detailed'] : ['efficient'],
          variants: {
            efficient: shortSource,
            ...(detailedSource ? { detailed: detailedSource } : {}),
          },
          absolutePath: readShort.realPath,
          detailedAbsolutePath: readDetailed?.realPath ?? null,
          sha256: readShort.sha256,
          trust: DESIGN_GUIDE_TRUST,
        });
        continue;
      } catch {
        // Fall back safely to the built-in summary if a local guide cannot be read.
      }
    }
    guides.push({
      id: builtin.id,
      name: builtin.name,
      direction: builtin.direction,
      category: builtin.category,
      typographyRatio: builtin.typographyRatio,
      grid: builtin.grid,
      motionCurve: builtin.motionCurve,
      colorAgnostic: builtin.colorAgnostic,
      referenceTags: [...builtin.referenceTags],
      summary: builtin.summary,
      sourcePath: `builtin:${builtin.id}`,
      availableDetails: ['efficient'],
      absolutePath: null,
      builtinContent: builtin.content,
      sha256: sha256(builtin.content),
      trust: DESIGN_GUIDE_TRUST,
    });
  }

  return guides;
}

export function matchHallmarkDirectionId(brief = '') {
  const text = String(brief ?? '');
  const explicit = text.match(/\[Hallmark Style Direction:\s*([^\]\n]+)\]/i);
  if (explicit) {
    const key = explicit[1].trim().toLowerCase();
    if (HALLMARK_DIRECTION_MAP.has(key)) return HALLMARK_DIRECTION_MAP.get(key);
    for (const [alias, id] of HALLMARK_DIRECTION_MAP) {
      if (key.includes(alias)) return id;
    }
  }
  const lower = text.toLowerCase();
  if (/\b(?:quiet luxury|luxury (?:site|brand|store|hotel|product))\b/.test(lower))
    return 'studio-quiet-luxury';
  if (/\b(?:commerce catalog|product catalog|storefront collection)\b/.test(lower))
    return 'studio-commerce-catalog';
  if (/\b(?:data workbench|operations console|data table workspace)\b/.test(lower))
    return 'studio-data-workbench';
  if (/\b(?:editorial|magazine|longform|essay)\b/.test(lower)) return 'hallmark-editorial';
  if (/\b(?:minimal|minimalis[tm]|quiet|airy)\b/.test(lower)) return 'hallmark-minimalism';
  if (/\b(?:brutal|brutalis[tm]|stark|exposed grid)\b/.test(lower)) return 'hallmark-brutalism';
  if (/\b(?:maximal|maximalis[tm]|poster|layered bento)\b/.test(lower)) return 'hallmark-maximal';
  if (/\b(?:product showcase|saas showcase|demo stage)\b/.test(lower))
    return 'hallmark-product-showcase';
  if (/\b(?:technical|swiss|telemetry|dashboard|spec sheet)\b/.test(lower))
    return 'hallmark-technical-swiss';
  return null;
}

export async function resolveDesignGuideRef({
  hubRoot = null,
  project = null,
  brief = '',
  id = null,
} = {}) {
  const guides = await listDesignGuides({ hubRoot, project });
  if (!guides.length) return null;
  const requestedId = id || matchHallmarkDirectionId(brief);
  let chosen =
    (requestedId ? guides.find((guide) => guide.id === requestedId) : null) ??
    guides.find((guide) => guide.category === 'project') ??
    guides.find((guide) => guide.id === 'hallmark-editorial') ??
    guides[0];
  if (!chosen) return null;
  return {
    id: chosen.id,
    name: chosen.name,
    direction: chosen.direction,
    category: chosen.category,
    typographyRatio: chosen.typographyRatio,
    grid: chosen.grid,
    motionCurve: chosen.motionCurve,
    colorAgnostic: chosen.colorAgnostic,
    summary: chosen.summary,
    sourcePath: chosen.sourcePath,
  };
}

export async function getDesignGuide({
  hubRoot = null,
  project = null,
  id,
  detail = 'efficient',
  context = null,
  maxBytes = 24_000,
} = {}) {
  if (typeof id !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,79}$/i.test(id.trim())) {
    throw Error('Design guide id must be a bounded identifier.');
  }
  const requestedDetail = normalizeGuideDetail(context ?? detail);
  const rawId = id.trim();
  const resolvedId = STYLE_ID_TO_GUIDE_ID[rawId] ?? rawId;
  const guides = await listDesignGuides({ hubRoot, project });
  const target = guides.find((guide) => guide.id === resolvedId);
  if (!target) {
    throw Error(`Unknown design guide: ${rawId}`);
  }
  if (!target.absolutePath && typeof target.builtinContent === 'string') {
    const cap = Math.min(Math.max(1024, Number(maxBytes) || 24_000), LIMITS.textFileBytes);
    const truncated = Buffer.byteLength(target.builtinContent, 'utf8') > cap;
    const content = truncated
      ? Buffer.from(target.builtinContent, 'utf8').subarray(0, cap).toString('utf8')
      : target.builtinContent;
    return {
      id: target.id,
      name: target.name,
      direction: target.direction,
      category: target.category,
      detail: 'efficient',
      availableDetails: ['efficient'],
      colorAgnostic: target.colorAgnostic,
      sourcePath: target.sourcePath,
      sha256: target.sha256,
      truncated,
      trust: DESIGN_GUIDE_TRUST,
      content,
    };
  }
  const rootDir =
    target.category === 'project'
      ? path.resolve(project)
      : path.join(resolveBlueprintHubRoot(hubRoot), 'references', 'design-systems');
  const useDetailed = requestedDetail === 'detailed' && Boolean(target.detailedAbsolutePath);
  const effectiveDetail = useDetailed ? 'detailed' : 'efficient';
  const targetAbsolutePath = useDetailed ? target.detailedAbsolutePath : target.absolutePath;
  const effectiveSourcePath = target.variants?.[effectiveDetail] ?? target.sourcePath;
  const read = await readContainedMarkdown(rootDir, targetAbsolutePath, LIMITS.textFileBytes);
  const fullText = target.variants
    ? `> Blueprint: ${target.name} · Detail: ${effectiveDetail} · Color-agnostic: preserve project/Palette colors · Scale: ${target.typographyRatio} · Grid: ${target.grid} · Motion: ${target.motionCurve} with \`@media (prefers-reduced-motion: reduce)\` fallback.\n\n${read.raw}`
    : read.raw;
  const cap = Math.min(Math.max(1024, Number(maxBytes) || 24_000), LIMITS.textFileBytes);
  const truncated = Buffer.byteLength(fullText, 'utf8') > cap;
  const content = truncated
    ? Buffer.from(fullText, 'utf8').subarray(0, cap).toString('utf8')
    : fullText;
  return {
    id: target.id,
    name: target.name,
    direction: target.direction,
    category: target.category,
    detail: effectiveDetail,
    availableDetails: target.availableDetails ?? ['efficient'],
    colorAgnostic: target.colorAgnostic,
    sourcePath: effectiveSourcePath,
    sha256: read.sha256,
    truncated,
    trust: DESIGN_GUIDE_TRUST,
    content,
  };
}

export async function summarizeReferenceBoards({ hubRoot = null, query = '', limit = 6 } = {}) {
  const resolvedHub = resolveBlueprintHubRoot(hubRoot);
  if (!resolvedHub) return [];
  const catalogPath = path.join(resolvedHub, 'references', 'catalog.json');
  if (!existsSync(catalogPath)) return [];
  try {
    const catalog = await readJson(catalogPath);
    const needle = String(query ?? '')
      .trim()
      .toLowerCase();
    const entries = Array.isArray(catalog?.references) ? catalog.references : [];
    const filtered = needle
      ? entries.filter((item) =>
          `${item.id ?? ''} ${item.title ?? ''} ${(item.tags ?? []).join(' ')} ${item.category ?? ''}`
            .toLowerCase()
            .includes(needle),
        )
      : entries;
    return filtered.slice(0, Math.min(20, Math.max(1, limit))).map((item) => ({
      id: item.id,
      title: item.title,
      category: item.category ?? 'reference',
      tags: Array.isArray(item.tags) ? item.tags.slice(0, 6) : [],
      compositionNote: item.notes ?? item.summary ?? '',
    }));
  } catch {
    return [];
  }
}
