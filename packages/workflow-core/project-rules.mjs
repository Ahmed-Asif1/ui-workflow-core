/** Bounded, strictly data-only `.ui-workflow.json` portable project rules reader/writer. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { sha256 } from './index.mjs';
import { hasPossibleSecret } from './sensitive-content.mjs';
import { portablePath } from './react-vite.mjs';
import { readBounded } from './run-files.mjs';

export const PROJECT_RULES_FILENAME = '.ui-workflow.json';
export const MAX_PROJECT_RULES_BYTES = 32 * 1024;
const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'version',
  'pinnedSkills',
  'mustPreserve',
  'designGuide',
  'includeDirs',
  'routes',
  'framework',
  'previewCommand',
  'ignoreChecks',
  'ignoreRules',
  'ignoreSelectors',
  'maskSelectors',
  'interactions',
  'recipes',
]);
export const ALLOWED_RECIPE_STEP_KINDS = Object.freeze([
  'audit',
  'visual-diff',
  'security-gate',
  'deploy-preview',
  'export-report',
  'notify-slack',
]);
const ALLOWED_RECIPE_STEP_KIND_SET = new Set(ALLOWED_RECIPE_STEP_KINDS);
const RECIPE_ID_RE = /^[a-z0-9][a-z0-9_-]{1,47}$/;
const ALLOWED_RECIPE_KEYS = new Set([
  'id',
  'name',
  'description',
  'shortDesc',
  'steps',
  'minScoreThreshold',
  'strictDesignSystem',
  'routes',
  'profile',
]);
const ALLOWED_RECIPE_STEP_KEYS = new Set([
  'kind',
  'title',
  'render',
  'strict',
  'minScore',
  'threshold',
  'baseRef',
  'provider',
  'outDir',
]);
const FORBIDDEN_EXEC_KEYS = new Set(['cmd', 'command', 'exec', 'run', 'script', 'shell', 'sh']);
const ALLOWED_DEPLOY_PROVIDERS = new Set(['auto', 'vercel', 'cloudflare', 'netlify']);
const ALLOWED_RECIPE_PROFILES = new Set(['ui', 'audit', 'seo', 'ai-search', 'architecture']);
const SKILL_ID_RE = /^[a-z0-9][a-z0-9._:-]{0,79}$/i;
const ALLOWED_FRAMEWORKS = new Set([
  'auto',
  'static-html',
  'react-vite',
  'react-cra',
  'nextjs-app',
  'nextjs-pages',
]);
const ROUTE_PATH_RE = /^\/[a-zA-Z0-9/_-]{0,120}$/;
const PREVIEW_COMMAND_RE =
  /^(?:npm run (?:dev|preview|start)|npx (?:vite|next dev|next start))(?:\s+--(?:port|host|hostname)(?:=|\s+)[a-zA-Z0-9.:-]+)*$/;
const CHECK_CODE_RE = /^[A-Z][A-Z0-9_]{2,60}$/;
export const NON_IGNORABLE_SECURITY_CHECKS = Object.freeze(
  new Set([
    'POSSIBLE_SECRET_EXPOSURE',
    'UNSAFE_DOM_HTML_OR_EVAL',
    'UNSAFE_SVG_SCRIPT',
    'UNSAFE_URL_SCHEME',
    'CLIENT_ENV_SECRET_EXPOSURE',
  ]),
);

function assertSafeString(value, field, maxLen) {
  if (typeof value !== 'string') {
    throw Object.assign(new Error(`${field} entries must be strings.`), { status: 400 });
  }
  const trimmed = value.trim();
  if (!trimmed) {
    throw Object.assign(new Error(`${field} entries must not be empty.`), { status: 400 });
  }
  if (trimmed.length > maxLen) {
    throw Object.assign(new Error(`${field} entry exceeds ${maxLen} characters.`), { status: 400 });
  }
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(trimmed)) {
    throw Object.assign(new Error(`${field} contains unsupported control characters.`), {
      status: 400,
    });
  }
  if (hasPossibleSecret(trimmed)) {
    throw Object.assign(new Error(`Rejected secret-like pattern inside ${field}.`), {
      status: 400,
    });
  }
  return trimmed;
}

export function validateProjectRules(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw Object.assign(new Error('.ui-workflow.json root must be a plain JSON object.'), {
      status: 400,
    });
  }
  for (const key of Object.keys(input)) {
    if (!ALLOWED_TOP_LEVEL_KEYS.has(key)) {
      throw Object.assign(
        new Error(
          `Unsupported .ui-workflow.json key "${key}". Allowed keys: ${Array.from(ALLOWED_TOP_LEVEL_KEYS).join(', ')}.`,
        ),
        { status: 400 },
      );
    }
  }
  const version = input.version === undefined ? 1 : Number(input.version);
  if (version !== 1) {
    throw Object.assign(new Error('.ui-workflow.json version must be 1.'), { status: 400 });
  }

  let pinnedSkills = [];
  if (input.pinnedSkills !== undefined) {
    if (!Array.isArray(input.pinnedSkills) || input.pinnedSkills.length > 12) {
      throw Object.assign(new Error('pinnedSkills must be an array of at most 12 items.'), {
        status: 400,
      });
    }
    const seen = new Set();
    for (const raw of input.pinnedSkills) {
      const id = assertSafeString(raw, 'pinnedSkills', 80);
      if (!SKILL_ID_RE.test(id)) {
        throw Object.assign(new Error(`Invalid pinnedSkills identifier: "${id}".`), {
          status: 400,
        });
      }
      if (!seen.has(id)) {
        seen.add(id);
        pinnedSkills.push(id);
      }
    }
  }

  let mustPreserve = [];
  if (input.mustPreserve !== undefined) {
    if (!Array.isArray(input.mustPreserve) || input.mustPreserve.length > 16) {
      throw Object.assign(new Error('mustPreserve must be an array of at most 16 items.'), {
        status: 400,
      });
    }
    const seen = new Set();
    for (const raw of input.mustPreserve) {
      const text = assertSafeString(raw, 'mustPreserve', 240);
      if (!seen.has(text)) {
        seen.add(text);
        mustPreserve.push(text);
      }
    }
  }

  let designGuide = null;
  if (input.designGuide !== undefined && input.designGuide !== null) {
    const guide = assertSafeString(input.designGuide, 'designGuide', 80);
    if (!SKILL_ID_RE.test(guide)) {
      throw Object.assign(new Error(`Invalid designGuide identifier: "${guide}".`), {
        status: 400,
      });
    }
    designGuide = guide;
  }

  let includeDirs = [];
  if (input.includeDirs !== undefined) {
    if (!Array.isArray(input.includeDirs) || input.includeDirs.length > 16) {
      throw Object.assign(new Error('includeDirs must be an array of at most 16 items.'), {
        status: 400,
      });
    }
    const seen = new Set();
    for (const raw of input.includeDirs) {
      const str = assertSafeString(raw, 'includeDirs', 160)
        .replace(/\\/g, '/')
        .replace(/^\/+|\/+$/g, '');
      const normalized = portablePath(str);
      if (!seen.has(normalized)) {
        seen.add(normalized);
        includeDirs.push(normalized);
      }
    }
  }

  let routes;
  if (input.routes !== undefined) {
    if (!Array.isArray(input.routes) || input.routes.length > 8) {
      throw Object.assign(new Error('routes must be an array of at most 8 route paths.'), {
        status: 400,
      });
    }
    const seen = new Set();
    routes = [];
    for (const raw of input.routes) {
      const route = assertSafeString(raw, 'routes', 120);
      if (!ROUTE_PATH_RE.test(route) || route.includes('..') || route.includes('//')) {
        throw Object.assign(
          new Error(
            `Invalid route "${route}". Routes must be relative URL paths starting with "/" without traversal or queries.`,
          ),
          { status: 400 },
        );
      }
      if (!seen.has(route)) {
        seen.add(route);
        routes.push(route);
      }
    }
  }

  let framework;
  if (input.framework !== undefined && input.framework !== null) {
    const fw = assertSafeString(input.framework, 'framework', 32).toLowerCase();
    if (!ALLOWED_FRAMEWORKS.has(fw)) {
      throw Object.assign(
        new Error(
          `Unsupported framework "${fw}". Allowed values: ${Array.from(ALLOWED_FRAMEWORKS).join(', ')}.`,
        ),
        { status: 400 },
      );
    }
    framework = fw;
  }

  let previewCommand;
  if (input.previewCommand !== undefined && input.previewCommand !== null) {
    const cmd = assertSafeString(input.previewCommand, 'previewCommand', 120);
    if (/[;|&`$<>]/.test(cmd) || !PREVIEW_COMMAND_RE.test(cmd)) {
      throw Object.assign(
        new Error(
          'previewCommand only allows reviewed static presets ("npm run dev|preview|start" or "npx vite|next dev|next start" with optional --port/--host). Arbitrary shell commands are rejected.',
        ),
        { status: 400 },
      );
    }
    previewCommand = cmd;
  }

  let ignoreChecks;
  if (input.ignoreChecks !== undefined) {
    if (!Array.isArray(input.ignoreChecks) || input.ignoreChecks.length > 16) {
      throw Object.assign(new Error('ignoreChecks must be an array of at most 16 finding codes.'), {
        status: 400,
      });
    }
    const seen = new Set();
    ignoreChecks = [];
    for (const raw of input.ignoreChecks) {
      const code = assertSafeString(raw, 'ignoreChecks', 64).toUpperCase();
      if (!CHECK_CODE_RE.test(code)) {
        throw Object.assign(new Error(`Invalid ignoreChecks finding code: "${code}".`), {
          status: 400,
        });
      }
      if (NON_IGNORABLE_SECURITY_CHECKS.has(code)) {
        throw Object.assign(
          new Error(`Critical security check "${code}" cannot be disabled via ignoreChecks.`),
          { status: 400 },
        );
      }
      if (!seen.has(code)) {
        seen.add(code);
        ignoreChecks.push(code);
      }
    }
  }

  let ignoreRules;
  if (input.ignoreRules !== undefined) {
    if (!Array.isArray(input.ignoreRules) || input.ignoreRules.length > 48) {
      throw Object.assign(
        new Error('ignoreRules must be an array of at most 48 suppression entries.'),
        { status: 400 },
      );
    }
    const seenKeys = new Set();
    ignoreRules = [];
    for (const raw of input.ignoreRules) {
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        throw Object.assign(new Error('Each ignoreRules entry must be a JSON object.'), {
          status: 400,
        });
      }
      const allowedRuleKeys = new Set(['code', 'file', 'selector', 'reason']);
      for (const rk of Object.keys(raw)) {
        if (!allowedRuleKeys.has(rk)) {
          throw Object.assign(
            new Error(
              `Unsupported ignoreRules key "${rk}". Allowed keys: code, file, selector, reason.`,
            ),
            { status: 400 },
          );
        }
      }
      const entry = {};
      if (raw.code !== undefined && raw.code !== null && String(raw.code).trim() !== '') {
        const code = assertSafeString(String(raw.code), 'ignoreRules[].code', 64).toUpperCase();
        if (!CHECK_CODE_RE.test(code)) {
          throw Object.assign(new Error(`Invalid ignoreRules finding code: "${code}".`), {
            status: 400,
          });
        }
        if (NON_IGNORABLE_SECURITY_CHECKS.has(code)) {
          throw Object.assign(
            new Error(`Critical security check "${code}" cannot be ignored in .ui-workflow.json.`),
            { status: 400 },
          );
        }
        entry.code = code;
      }
      if (raw.file !== undefined && raw.file !== null && String(raw.file).trim() !== '') {
        const fileStr = assertSafeString(String(raw.file), 'ignoreRules[].file', 200)
          .replace(/\\/g, '/')
          .replace(/^\/+/, '');
        entry.file = portablePath(fileStr);
      }
      if (
        raw.selector !== undefined &&
        raw.selector !== null &&
        String(raw.selector).trim() !== ''
      ) {
        const sel = assertSafeString(String(raw.selector), 'ignoreRules[].selector', 140);
        if (/[{}<>`]/.test(sel)) {
          throw Object.assign(new Error(`Invalid CSS selector in ignoreRules: "${sel}".`), {
            status: 400,
          });
        }
        entry.selector = sel;
      }
      if (raw.reason !== undefined && raw.reason !== null && String(raw.reason).trim() !== '') {
        entry.reason = assertSafeString(String(raw.reason), 'ignoreRules[].reason', 180);
      }
      if (!entry.code && !entry.selector) {
        throw Object.assign(
          new Error('Each ignoreRules entry must specify at least a code or selector.'),
          { status: 400 },
        );
      }
      const dedupeKey = `${entry.code ?? ''}|${entry.file ?? ''}|${entry.selector ?? ''}`;
      if (!seenKeys.has(dedupeKey)) {
        seenKeys.add(dedupeKey);
        ignoreRules.push(entry);
      }
    }
  }

  let ignoreSelectors;
  if (input.ignoreSelectors !== undefined) {
    if (!Array.isArray(input.ignoreSelectors) || input.ignoreSelectors.length > 16) {
      throw Object.assign(
        new Error('ignoreSelectors must be an array of at most 16 CSS selectors.'),
        { status: 400 },
      );
    }
    const seen = new Set();
    ignoreSelectors = [];
    for (const raw of input.ignoreSelectors) {
      const sel = assertSafeString(raw, 'ignoreSelectors', 140);
      if (/[{}<>`]/.test(sel)) {
        throw Object.assign(new Error(`Invalid CSS selector in ignoreSelectors: "${sel}".`), {
          status: 400,
        });
      }
      if (!seen.has(sel)) {
        seen.add(sel);
        ignoreSelectors.push(sel);
      }
    }
  }

  let maskSelectors;
  if (input.maskSelectors !== undefined) {
    if (!Array.isArray(input.maskSelectors) || input.maskSelectors.length > 16) {
      throw Object.assign(
        new Error('maskSelectors must be an array of at most 16 CSS selectors.'),
        { status: 400 },
      );
    }
    const seen = new Set();
    maskSelectors = [];
    for (const raw of input.maskSelectors) {
      const sel = assertSafeString(raw, 'maskSelectors', 140);
      if (/[{}<>`]/.test(sel)) {
        throw Object.assign(new Error(`Invalid CSS selector in maskSelectors: "${sel}".`), {
          status: 400,
        });
      }
      if (!seen.has(sel)) {
        seen.add(sel);
        maskSelectors.push(sel);
      }
    }
  }

  let interactions;
  if (input.interactions !== undefined) {
    if (!Array.isArray(input.interactions) || input.interactions.length > 16) {
      throw Object.assign(
        new Error('interactions must be an array of at most 16 interaction steps.'),
        { status: 400 },
      );
    }
    const seen = new Set();
    interactions = [];
    for (const raw of input.interactions) {
      const step = assertSafeString(raw, 'interactions', 240);
      if (!seen.has(step)) {
        seen.add(step);
        interactions.push(step);
      }
    }
  }

  let recipes;
  if (input.recipes !== undefined) {
    if (!Array.isArray(input.recipes) || input.recipes.length > 8) {
      throw Object.assign(new Error('recipes must be an array of at most 8 custom recipes.'), {
        status: 400,
      });
    }
    const seenIds = new Set();
    recipes = [];
    for (const rawRecipe of input.recipes) {
      if (!rawRecipe || typeof rawRecipe !== 'object' || Array.isArray(rawRecipe)) {
        throw Object.assign(new Error('Each recipe in .ui-workflow.json must be a JSON object.'), {
          status: 400,
        });
      }
      for (const rk of Object.keys(rawRecipe)) {
        if (FORBIDDEN_EXEC_KEYS.has(rk.toLowerCase())) {
          throw Object.assign(
            new Error(
              `Custom recipe key "${rk}" is rejected. Recipes are strictly data-only and cannot execute shell commands.`,
            ),
            { status: 400 },
          );
        }
        if (!ALLOWED_RECIPE_KEYS.has(rk)) {
          throw Object.assign(
            new Error(
              `Unsupported recipe key "${rk}". Allowed keys: ${Array.from(ALLOWED_RECIPE_KEYS).join(', ')}.`,
            ),
            { status: 400 },
          );
        }
      }
      const id = assertSafeString(rawRecipe.id, 'recipes[].id', 48).toLowerCase();
      if (!RECIPE_ID_RE.test(id)) {
        throw Object.assign(
          new Error(
            `Invalid recipe id "${id}". Use 2-48 lowercase letters, numbers, hyphens, or underscores.`,
          ),
          { status: 400 },
        );
      }
      if (seenIds.has(id)) {
        throw Object.assign(new Error(`Duplicate custom recipe id "${id}".`), { status: 400 });
      }
      seenIds.add(id);
      const name = assertSafeString(rawRecipe.name ?? id, `recipes[${id}].name`, 64);
      const descRaw = rawRecipe.description ?? rawRecipe.shortDesc;
      const description =
        descRaw !== undefined && descRaw !== null
          ? assertSafeString(descRaw, `recipes[${id}].description`, 180)
          : `Custom project recipe (${id}).`;

      if (
        !Array.isArray(rawRecipe.steps) ||
        rawRecipe.steps.length === 0 ||
        rawRecipe.steps.length > 12
      ) {
        throw Object.assign(
          new Error(
            `recipes[${id}].steps must be a non-empty array of at most 12 built-in step kinds.`,
          ),
          { status: 400 },
        );
      }
      const normalizedSteps = [];
      for (const rawStep of rawRecipe.steps) {
        if (typeof rawStep === 'string') {
          const kind = assertSafeString(rawStep, `recipes[${id}].steps[]`, 32).toLowerCase();
          if (!ALLOWED_RECIPE_STEP_KIND_SET.has(kind)) {
            throw Object.assign(
              new Error(
                `Unsupported step kind "${kind}" in recipe "${id}". Allowed built-in step kinds: ${ALLOWED_RECIPE_STEP_KINDS.join(', ')}. Shell commands are not allowed.`,
              ),
              { status: 400 },
            );
          }
          normalizedSteps.push({ kind });
        } else if (rawStep && typeof rawStep === 'object' && !Array.isArray(rawStep)) {
          for (const sk of Object.keys(rawStep)) {
            if (FORBIDDEN_EXEC_KEYS.has(sk.toLowerCase())) {
              throw Object.assign(
                new Error(
                  `Step key "${sk}" in recipe "${id}" is rejected. Custom recipes cannot execute arbitrary shell commands.`,
                ),
                { status: 400 },
              );
            }
            if (!ALLOWED_RECIPE_STEP_KEYS.has(sk)) {
              throw Object.assign(
                new Error(
                  `Unsupported step key "${sk}" in recipe "${id}". Allowed keys: ${Array.from(ALLOWED_RECIPE_STEP_KEYS).join(', ')}.`,
                ),
                { status: 400 },
              );
            }
          }
          const kind = assertSafeString(
            rawStep.kind,
            `recipes[${id}].steps[].kind`,
            32,
          ).toLowerCase();
          if (!ALLOWED_RECIPE_STEP_KIND_SET.has(kind)) {
            throw Object.assign(
              new Error(
                `Unsupported step kind "${kind}" in recipe "${id}". Allowed built-in step kinds: ${ALLOWED_RECIPE_STEP_KINDS.join(', ')}. Shell commands are not allowed.`,
              ),
              { status: 400 },
            );
          }
          const stepObj = { kind };
          if (rawStep.title !== undefined) {
            stepObj.title = assertSafeString(rawStep.title, `recipes[${id}].steps[].title`, 64);
          }
          if (typeof rawStep.render === 'boolean') stepObj.render = rawStep.render;
          if (typeof rawStep.strict === 'boolean') stepObj.strict = rawStep.strict;
          if (rawStep.minScore !== undefined) {
            const ms = Number(rawStep.minScore);
            if (!Number.isFinite(ms) || ms < 40 || ms > 95) {
              throw Object.assign(
                new Error(`recipes[${id}] step minScore must be between 40 and 95.`),
                {
                  status: 400,
                },
              );
            }
            stepObj.minScore = Math.round(ms);
          }
          if (rawStep.threshold !== undefined) {
            const th = Number(rawStep.threshold);
            if (!Number.isFinite(th) || th < 0.01 || th > 0.5) {
              throw Object.assign(
                new Error(`recipes[${id}] step threshold must be between 0.01 and 0.5.`),
                {
                  status: 400,
                },
              );
            }
            stepObj.threshold = th;
          }
          if (rawStep.baseRef !== undefined) {
            const ref = assertSafeString(rawStep.baseRef, `recipes[${id}].steps[].baseRef`, 80);
            if (ref.startsWith('-') || ref.includes('..') || !/^[A-Za-z0-9._/@~^+:-]+$/.test(ref)) {
              throw Object.assign(new Error(`Invalid baseRef "${ref}" in recipe "${id}".`), {
                status: 400,
              });
            }
            stepObj.baseRef = ref;
          }
          if (rawStep.provider !== undefined) {
            const prov = assertSafeString(
              rawStep.provider,
              `recipes[${id}].steps[].provider`,
              24,
            ).toLowerCase();
            if (!ALLOWED_DEPLOY_PROVIDERS.has(prov)) {
              throw Object.assign(
                new Error(
                  `Unsupported deploy provider "${prov}" in recipe "${id}". Allowed: ${Array.from(ALLOWED_DEPLOY_PROVIDERS).join(', ')}.`,
                ),
                { status: 400 },
              );
            }
            stepObj.provider = prov;
          }
          if (rawStep.outDir !== undefined) {
            const relOut = assertSafeString(rawStep.outDir, `recipes[${id}].steps[].outDir`, 120)
              .replace(/\\/g, '/')
              .replace(/^\/+|\/+$/g, '');
            if (relOut.startsWith('.ui-workflow/')) {
              const sub = portablePath(relOut.slice('.ui-workflow/'.length));
              stepObj.outDir = `.ui-workflow/${sub}`;
            } else {
              stepObj.outDir = portablePath(relOut);
            }
          }
          normalizedSteps.push(stepObj);
        } else {
          throw Object.assign(
            new Error(`Each step in recipe "${id}" must be a built-in step kind string or object.`),
            { status: 400 },
          );
        }
      }

      let recipeRoutes;
      if (rawRecipe.routes !== undefined) {
        if (!Array.isArray(rawRecipe.routes) || rawRecipe.routes.length > 8) {
          throw Object.assign(new Error(`recipes[${id}].routes must have at most 8 routes.`), {
            status: 400,
          });
        }
        recipeRoutes = [];
        for (const r of rawRecipe.routes) {
          const cleanR = assertSafeString(r, `recipes[${id}].routes`, 120);
          if (!ROUTE_PATH_RE.test(cleanR) || cleanR.includes('..') || cleanR.includes('//')) {
            throw Object.assign(new Error(`Invalid route "${cleanR}" in recipe "${id}".`), {
              status: 400,
            });
          }
          if (!recipeRoutes.includes(cleanR)) recipeRoutes.push(cleanR);
        }
      }

      let recipeProfile;
      if (rawRecipe.profile !== undefined) {
        const pr = assertSafeString(rawRecipe.profile, `recipes[${id}].profile`, 24).toLowerCase();
        if (!ALLOWED_RECIPE_PROFILES.has(pr)) {
          throw Object.assign(new Error(`Unsupported profile "${pr}" in recipe "${id}".`), {
            status: 400,
          });
        }
        recipeProfile = pr;
      }

      let recipeMinScore;
      if (rawRecipe.minScoreThreshold !== undefined) {
        const ms = Number(rawRecipe.minScoreThreshold);
        if (!Number.isFinite(ms) || ms < 40 || ms > 95) {
          throw Object.assign(
            new Error(`recipes[${id}].minScoreThreshold must be between 40 and 95.`),
            {
              status: 400,
            },
          );
        }
        recipeMinScore = Math.round(ms);
      }

      recipes.push({
        id,
        name,
        description,
        steps: normalizedSteps,
        ...(recipeMinScore !== undefined ? { minScoreThreshold: recipeMinScore } : {}),
        ...(typeof rawRecipe.strictDesignSystem === 'boolean'
          ? { strictDesignSystem: rawRecipe.strictDesignSystem }
          : {}),
        ...(recipeRoutes ? { routes: recipeRoutes } : {}),
        ...(recipeProfile ? { profile: recipeProfile } : {}),
      });
    }
  }

  const normalized = {
    version: 1,
    pinnedSkills,
    mustPreserve,
    designGuide,
    includeDirs,
    ...(routes !== undefined ? { routes } : {}),
    ...(framework !== undefined ? { framework } : {}),
    ...(previewCommand !== undefined ? { previewCommand } : {}),
    ...(ignoreChecks !== undefined ? { ignoreChecks } : {}),
    ...(ignoreRules !== undefined ? { ignoreRules } : {}),
    ...(ignoreSelectors !== undefined ? { ignoreSelectors } : {}),
    ...(maskSelectors !== undefined ? { maskSelectors } : {}),
    ...(interactions !== undefined ? { interactions } : {}),
    ...(recipes !== undefined ? { recipes } : {}),
  };
  const serialized = `${JSON.stringify(normalized, null, 2)}\n`;
  if (Buffer.byteLength(serialized, 'utf8') > MAX_PROJECT_RULES_BYTES) {
    throw Object.assign(new Error('.ui-workflow.json exceeds 32 KiB limit.'), { status: 400 });
  }
  if (hasPossibleSecret(serialized)) {
    throw Object.assign(new Error('Rejected possible secret inside .ui-workflow.json.'), {
      status: 400,
    });
  }
  return normalized;
}

async function resolveVerifiedProjectRoot(projectDir) {
  if (typeof projectDir !== 'string' || !projectDir.trim() || !path.isAbsolute(projectDir)) {
    throw Object.assign(new Error('Project path must be an absolute directory path.'), {
      status: 400,
    });
  }
  const resolved = path.resolve(projectDir);
  const stat = await fs.lstat(resolved);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw Object.assign(new Error('Project path must be a regular directory (not a symlink).'), {
      status: 400,
    });
  }
  return await fs.realpath(resolved);
}

export async function readProjectRules(projectDir) {
  const realRoot = await resolveVerifiedProjectRoot(projectDir);
  const rulesPath = path.join(realRoot, PROJECT_RULES_FILENAME);
  let stat;
  try {
    stat = await fs.lstat(rulesPath);
  } catch (error) {
    if (error?.code === 'ENOENT') {
      return { exists: false, path: rulesPath, project: realRoot, rules: null, sha256: null };
    }
    throw error;
  }
  if (stat.isSymbolicLink() || !stat.isFile() || stat.nlink !== 1) {
    throw Object.assign(new Error('Refusing symlinked or hard-linked .ui-workflow.json.'), {
      status: 400,
    });
  }
  const realRulesPath = await fs.realpath(rulesPath);
  if (!realRulesPath.startsWith(realRoot + path.sep)) {
    throw Object.assign(new Error('.ui-workflow.json escapes the project directory.'), {
      status: 400,
    });
  }
  const bytes = await readBounded(realRulesPath, MAX_PROJECT_RULES_BYTES);
  const raw = bytes.toString('utf8').replace(/^\uFEFF/, '');
  if (raw.includes('\0')) {
    throw Object.assign(new Error('Binary null byte in .ui-workflow.json.'), { status: 400 });
  }
  if (hasPossibleSecret(raw)) {
    throw Object.assign(new Error('Secret-like token found in .ui-workflow.json.'), {
      status: 400,
    });
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw Object.assign(new Error(`Invalid JSON in .ui-workflow.json: ${error.message}`), {
      status: 400,
    });
  }
  const rules = validateProjectRules(parsed);
  return {
    exists: true,
    path: realRulesPath,
    project: realRoot,
    rules,
    sha256: sha256(bytes),
  };
}

export async function writeProjectRules(projectDir, rulesInput, { approved = false } = {}) {
  if (approved !== true) {
    throw Object.assign(
      new Error('Writing .ui-workflow.json requires explicit approval (approved: true).'),
      { status: 400 },
    );
  }
  const realRoot = await resolveVerifiedProjectRoot(projectDir);
  const rulesPath = path.join(realRoot, PROJECT_RULES_FILENAME);
  try {
    const stat = await fs.lstat(rulesPath);
    if (stat.isSymbolicLink() || !stat.isFile() || stat.nlink !== 1) {
      throw Object.assign(
        new Error('Refusing to overwrite symlinked or hard-linked .ui-workflow.json.'),
        {
          status: 400,
        },
      );
    }
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }
  const rules = validateProjectRules(rulesInput);
  const serialized = `${JSON.stringify(rules, null, 2)}\n`;
  const tempPath = path.join(realRoot, `.ui-workflow.json.tmp-${process.pid}-${Date.now()}`);
  await fs.writeFile(tempPath, serialized, { encoding: 'utf8', mode: 0o644 });
  await fs.rename(tempPath, rulesPath);
  const digest = sha256(Buffer.from(serialized, 'utf8'));
  return {
    exists: true,
    wrote: true,
    path: rulesPath,
    project: realRoot,
    rules,
    sha256: digest,
  };
}

export async function addIgnoreRuleToProjectRules(
  projectDir,
  { code = null, file = null, selector = null, reason = null } = {},
  { approved = false } = {},
) {
  const existingState = await readProjectRules(projectDir);
  const base = existingState.rules ?? {
    version: 1,
    pinnedSkills: [],
    mustPreserve: [],
    designGuide: null,
    includeDirs: [],
  };
  const newRule = {
    ...(code ? { code: String(code).trim().toUpperCase() } : {}),
    ...(file ? { file: String(file).trim().replace(/\\/g, '/').replace(/^\/+/, '') } : {}),
    ...(selector ? { selector: String(selector).trim() } : {}),
    ...(reason ? { reason: String(reason).trim() } : {}),
  };
  const nextRulesInput = {
    ...base,
    ignoreRules: [...(Array.isArray(base.ignoreRules) ? base.ignoreRules : []), newRule],
  };
  if (newRule.selector && !newRule.code && !newRule.file) {
    nextRulesInput.ignoreSelectors = [
      ...(Array.isArray(base.ignoreSelectors) ? base.ignoreSelectors : []),
      newRule.selector,
    ];
  }
  const written = await writeProjectRules(projectDir, nextRulesInput, { approved });
  return { ...written, rule: newRule, removed: false };
}

export async function removeIgnoreRuleFromProjectRules(
  projectDir,
  { code = null, file = null, selector = null } = {},
  { approved = false } = {},
) {
  const existingState = await readProjectRules(projectDir);
  if (!existingState.exists || !existingState.rules) {
    return { ...existingState, wrote: false, removed: false };
  }
  const normCode = code ? String(code).trim().toUpperCase() : null;
  const normFile = file ? String(file).trim().replace(/\\/g, '/').replace(/^\/+/, '') : null;
  const normSel = selector ? String(selector).trim() : null;
  const currentRules = Array.isArray(existingState.rules.ignoreRules)
    ? existingState.rules.ignoreRules
    : [];
  const filteredRules = currentRules.filter((r) => {
    const sameCode = (r.code ?? null) === normCode;
    const sameFile = (r.file ?? null) === normFile;
    const sameSel = (r.selector ?? null) === normSel;
    return !(sameCode && sameFile && sameSel);
  });
  const currentChecks = Array.isArray(existingState.rules.ignoreChecks)
    ? existingState.rules.ignoreChecks
    : [];
  const filteredChecks =
    normCode && !normFile && !normSel ? currentChecks.filter((c) => c !== normCode) : currentChecks;
  const removed =
    filteredRules.length !== currentRules.length || filteredChecks.length !== currentChecks.length;
  const nextRulesInput = {
    ...existingState.rules,
    ignoreRules: filteredRules,
    ...(existingState.rules.ignoreChecks !== undefined ? { ignoreChecks: filteredChecks } : {}),
  };
  const written = await writeProjectRules(projectDir, nextRulesInput, { approved });
  return { ...written, removed };
}
