/** Silent workflow & motion/UI library module discovery with compact MCP/Studio recipes. */

export const WORKFLOW_CAPABILITIES = Object.freeze({
  hallmark: { title: 'Hallmark style direction', mode: 'guidance' },
  impeccable: { title: 'Impeccable interface guidance', mode: 'guidance' },
  playwright: { title: 'Playwright draft checks', mode: 'trusted-check' },
  gsap: { title: 'GSAP web motion', mode: 'source' },
  ffmpeg: { title: 'FFmpeg video rendering', mode: 'video-mcp' },
  figmasync: { title: 'Figma token and asset sync', mode: 'token-sync' },
  visualdiff: { title: 'Perceptual visual diff engine', mode: 'trusted-check' },
  designsystemlock: { title: 'Design system and component lock', mode: 'audit' },
});

export function workflowCapability({
  id,
  runId,
  tools,
  skills = [],
  designGuides = [],
  recommendedGuide,
  checksApproved,
  motionEngines = [],
  videoEnabled = false,
}) {
  const capability = { id, ...WORKFLOW_CAPABILITIES[id] };
  const invoke = (tool, args = {}, requiredArguments) => ({
    tool,
    arguments: { runId, ...args },
    ...(requiredArguments ? { requiredArguments } : {}),
  });
  if (id === 'hallmark' || id === 'impeccable') {
    const skill = skills.find((entry) => entry.id === id);
    const actions = tools.has('get_skill_guidance')
      ? [
          ...(skill?.enabled ? [invoke('get_skill_guidance', { id })] : []),
          ...designGuides.map((guide) =>
            invoke('get_skill_guidance', { id: guide.id, kind: 'design-guide' }),
          ),
        ]
      : [];
    return {
      ...capability,
      status: actions.length ? 'ready' : skill && !skill.enabled ? 'disabled' : 'unavailable',
      ...(recommendedGuide && tools.has('get_skill_guidance') ? { recommendedGuide } : {}),
      actions: [
        ...actions,
        ...(tools.has('list_skills')
          ? [invoke('list_skills', { query: id, includeDisabled: true })]
          : []),
      ],
      guidance:
        id === 'hallmark'
          ? 'Select one style guide for the composition, spacing and typography. Keep the project or Palette colors.'
          : 'Use the enabled skill for composition, typography, responsive behavior and interaction states. If unavailable, use the run’s interface guidance in get_workflow.',
      references: [
        id === 'hallmark' ? 'docs/workflow-hallmark-styles.md' : 'docs/workflow-ui-guidance.md',
      ],
    };
  }
  if (id === 'playwright') {
    const canCheck = tools.has('check_proposal');
    const canQueue = tools.has('start_draft_check') && tools.has('get_draft_check');
    return {
      ...capability,
      status: !canCheck ? 'unavailable' : checksApproved ? 'approved' : 'trust-required',
      actions:
        checksApproved && canCheck
          ? [
              ...(canQueue
                ? [
                    invoke('start_draft_check', {}, ['proposal', 'key']),
                    invoke('get_draft_check', {}, ['jobId']),
                  ]
                : []),
              invoke('check_proposal', {}, ['proposal']),
              ...(tools.has('read_check_screenshot')
                ? [
                    ...(canQueue
                      ? [invoke('read_check_screenshot', {}, ['jobId', 'name', 'sha256'])]
                      : []),
                    invoke('read_check_screenshot', {}, ['proposalHash', 'name', 'sha256']),
                  ]
                : []),
            ]
          : [],
      guidance:
        'Studio must trust this exact project snapshot. Attached clients need a design-edit enrollment. Use a queued draft check when available or run the synchronous check, then read the diagnostics and screenshots. Chromium runtime availability is determined when the check runs.',
      references: ['docs/studio-client-distribution.md#start-and-recover-a-trusted-draft-check'],
    };
  }
  if (id === 'gsap') {
    return {
      ...capability,
      detected: motionEngines.some((engine) => engine === 'gsap' || engine === '@gsap/react'),
      guidance:
        'Author scoped timelines in permitted source. Use gsap.context() or useGSAP cleanup and gsap.matchMedia() for reduced motion. Revert on teardown and test repeat, interruption and reduced motion. Dependency changes require the host workflow.',
      actions: [invoke('get_workflow', { capability: 'playwright' })],
      references: [
        'docs/motion-toolkit.md#gsap-authored-web-timelines',
        'scripts/motion-workflow.md',
      ],
    };
  }
  if (id === 'figmasync') {
    return {
      ...capability,
      status: 'ready',
      actions: tools.has('get_run_context') ? [invoke('get_run_context', { compact: true })] : [],
      guidance:
        'Synchronize Figma variables (colors, typography, spacing, border radii) or inspect design tokens. Map imported tokens to CSS custom properties and Tailwind themes.',
      references: ['docs/figma-token-workflow.md'],
    };
  }
  if (id === 'visualdiff') {
    return {
      ...capability,
      status: 'ready',
      actions: tools.has('read_check_screenshot')
        ? [invoke('read_check_screenshot', {}, ['name', 'sha256'])]
        : [],
      guidance:
        'Perform perceptual SSIM/YIQ visual comparison between baseline and candidate screenshots. Flags layout shifts, component displacement, and color regressions.',
      references: ['docs/visual-diff-workflow.md'],
    };
  }
  if (id === 'designsystemlock') {
    return {
      ...capability,
      status: 'ready',
      actions: tools.has('audit_ui_quality') ? [invoke('audit_ui_quality', {})] : [],
      guidance:
        'Verify proposals against locked component manifests and design system rules (.ui-workflow.json). Enforces shadcn/ui and Radix primitives over raw HTML elements.',
      references: ['docs/design-system-lock.md'],
    };
  }
  return {
    ...capability,
    onThisConnection: videoEnabled,
    ...(videoEnabled ? { actions: [{ tool: 'get_video_workflow', arguments: {} }] } : {}),
    videoTools: [
      'get_video_workflow',
      'save_video_spec',
      'render_video_preview',
      'inspect_video_frames',
      'export_video',
    ],
    setupCommand: 'npm run video:mcp:setup',
    guidance:
      'The video MCP connection renders bounded scene specs using local Playwright Chromium and FFmpeg with libx264. Use the preview and frame inspection before MP4 export. Standalone workflow MCP can load it through VIDEO_WORKSPACE.',
    references: ['docs/video-mcp-workflow.md'],
  };
}

export const MOTION_PACKAGES = Object.freeze([
  'framer-motion',
  'motion',
  'gsap',
  '@gsap/react',
  'animejs',
  'lenis',
  '@studio-freight/lenis',
  '@react-spring/web',
  'tailwindcss-animate',
  'tw-animate-css',
]);

export function detectMotionCapabilities({ dependencies = {}, files = [] } = {}) {
  const deps = dependencies && typeof dependencies === 'object' ? dependencies : {};
  const textFiles = Array.isArray(files)
    ? files.filter((file) => file && typeof file.content === 'string')
    : [];

  const engines = [];
  for (const pkg of MOTION_PACKAGES) {
    if (Object.hasOwn(deps, pkg)) engines.push(pkg);
  }

  let cssKeyframes = false;
  let cssTransitions = false;
  let viewTransitions = false;
  let hasReducedMotion = false;
  let hasReducedMotionHook = false;
  let hasGsapContext = false;

  for (const file of textFiles) {
    const content = file.content;
    if (/@keyframes\b/.test(content)) cssKeyframes = true;
    if (
      /\btransition\s*:|\banimation\s*:|\btransition-[a-z0-9-]+|\banimate-[a-z0-9-]+/i.test(content)
    ) {
      cssTransitions = true;
    }
    if (/startViewTransition\b|@view-transition\b|view-transition-name\s*:/i.test(content)) {
      viewTransitions = true;
    }
    if (
      /@media\s*\(\s*prefers-reduced-motion\s*:\s*reduce\s*\)/i.test(content) ||
      /\bmotion-reduce:|\bmotion-safe:/i.test(content) ||
      /\bprefers-reduced-motion\b/i.test(content)
    ) {
      hasReducedMotion = true;
    }
    if (/\buseReducedMotion\s*\(|\bMotionConfig\s+[^>]*reducedMotion/i.test(content)) {
      hasReducedMotion = true;
      hasReducedMotionHook = true;
    }
    if (/\bgsap\.(?:context|matchMedia)\s*\(/i.test(content)) {
      hasGsapContext = true;
    }
  }

  if (cssKeyframes && !engines.includes('css-keyframes')) engines.push('css-keyframes');
  if (viewTransitions && !engines.includes('view-transitions')) engines.push('view-transitions');
  const cssTransitionsOrAnimate = files.some(
    (f) =>
      typeof f?.content === 'string' &&
      (/\b(?:transition|animation)\s*:\s*[^;]{3,}/i.test(f.content) ||
        /\banimate-(?:spin|ping|pulse|bounce|fade|slide|in|out)\b/.test(f.content)),
  );
  if (cssTransitionsOrAnimate && !engines.includes('css-transitions')) {
    engines.push('css-transitions');
  }

  const animatePkg = Object.hasOwn(deps, 'tw-animate-css')
    ? 'tw-animate-css'
    : Object.hasOwn(deps, 'tailwindcss-animate')
      ? 'tailwindcss-animate'
      : null;

  return {
    engines,
    hasMotion: engines.length > 0,
    hasReducedMotion,
    features: {
      cssKeyframes,
      cssTransitions,
      viewTransitions,
      reducedMotionHook: hasReducedMotionHook,
      gsapContext: hasGsapContext,
      lenisSmoothScroll: Boolean(deps.lenis || deps['@studio-freight/lenis']),
      tailwindAnimate: animatePkg,
    },
  };
}

function buildLibraryRecipes({ framework, detectedModules }) {
  const recipes = [];
  const next = detectedModules?.nextjs;
  const tw = detectedModules?.tailwind;
  const shadcn = detectedModules?.shadcnUi;
  const libs = detectedModules?.libraries ?? {};
  const motion = detectedModules?.motion;
  const engines = motion?.engines ?? [];

  if (framework === 'nextjs-app' || framework === 'nextjs-pages' || next?.enabled) {
    const routerKind =
      next?.router === 'app+pages'
        ? 'App + Pages Router'
        : framework === 'nextjs-pages' || next?.router === 'pages'
          ? 'Pages Router'
          : 'App Router';
    recipes.push({
      library: 'nextjs',
      detected: routerKind,
      recipe:
        routerKind === 'Pages Router'
          ? 'Use next/head or Next SEO helpers, next/image with explicit sizes, and avoid client-only globals during SSR.'
          : "Keep layout/page modules as Server Components by default; isolate hooks/event/motion logic into `'use client';` leaf modules, export Metadata API objects, and pass sizes to next/image.",
      checks: ["'use client' boundaries", 'Metadata API / <title>', 'next/image alt & sizing'],
    });
  }

  if (tw?.enabled) {
    const isV4 = tw.version === 'v4';
    const anim = tw.animatePackage ? ` + ${tw.animatePackage}` : '';
    recipes.push({
      library: `tailwind-${tw.version ?? 'css'}`,
      detected: `Tailwind ${tw.version ?? 'CSS'}${anim}`,
      recipe: isV4
        ? 'Tailwind v4 uses CSS-first @import "tailwindcss"; map semantic variables inside @theme inline { --color-background: var(--background); } and pair motion-reduce: utilities on transitions.'
        : `Tailwind v3 uses ${tw.configPath ?? 'tailwind.config.*'}; define semantic theme.extend tokens synced with CSS variables and use focus-visible:ring-* utilities.`,
      checks: [
        isV4 ? '@theme token bridge' : 'tailwind.config.* token map',
        'focus-visible: ring',
        'motion-reduce: utilities',
      ],
    });
  }

  if (shadcn?.enabled || (shadcn?.radixPackages?.length ?? 0) > 0 || libs.cva) {
    const subLibs = [
      shadcn?.componentsJson ? 'components.json' : null,
      shadcn?.radixPackages?.length ? `${shadcn.radixPackages.length} Radix primitives` : null,
      libs.cva ? 'cva' : null,
      libs.clsx || libs.tailwindMerge ? 'cn()' : null,
    ]
      .filter(Boolean)
      .join(', ');
    recipes.push({
      library: 'shadcn-radix',
      detected: subLibs || 'shadcn/ui',
      recipe:
        'Keep :root and .dark semantic CSS variable pairs synced (and @theme inline tokens for Tailwind v4), compose variants via cva() + cn(), and keep focus-visible:ring-2 whenever using outline-none on Radix triggers.',
      checks: [
        ':root + .dark token pairing',
        'Radix focus-visible rings',
        'Keyboard Dialog/Menu Escape & Tab',
      ],
    });
  }

  const companion = [];
  if (libs.lucideReact)
    companion.push(
      'lucide-react (pass aria-hidden="true" on decorative icons inside labeled buttons)',
    );
  if (libs.recharts)
    companion.push(
      'recharts (bind stroke/fill to chart CSS tokens with >=3:1 contrast & ResponsiveContainer)',
    );
  if (libs.emblaCarousel)
    companion.push(
      'embla-carousel-react (expose prev/next buttons with aria-label and skip continuous autoplay on reduced motion)',
    );
  if (libs.tanstackTable)
    companion.push(
      '@tanstack/react-table (wrap <table> in overflow-x-auto and render semantic <thead>/<th scope="col">)',
    );
  if (companion.length) {
    recipes.push({
      library: 'ui-companions',
      detected: companion.map((entry) => entry.split(' ')[0]).join(', '),
      recipe: companion.join('; '),
      checks: ['SVG aria-hidden hygiene', 'Tabular semantics & overflow-x clamping'],
    });
  }

  if (motion?.hasMotion) {
    const engineList = [];
    if (engines.includes('framer-motion') || engines.includes('motion')) {
      engineList.push(
        'motion/framer-motion: guard springs/reveals with useReducedMotion(), use AnimatePresence for mount/unmount continuity, and limit to transform/opacity/layout props',
      );
    }
    if (engines.includes('gsap') || engines.includes('@gsap/react')) {
      engineList.push(
        'gsap: scope timelines with gsap.context(..., ref) cleanup and wrap reveals in gsap.matchMedia().add("(prefers-reduced-motion: reduce)", ...)',
      );
    }
    if (engines.includes('animejs')) {
      engineList.push(
        'animejs: cancel/revert active instances on effect unmount and honor prefers-reduced-motion',
      );
    }
    if (engines.includes('lenis') || engines.includes('@studio-freight/lenis')) {
      engineList.push(
        'lenis: destroy RAF loop on cleanup and skip smooth scroll when prefers-reduced-motion: reduce',
      );
    }
    if (
      engines.includes('css-keyframes') ||
      engines.includes('view-transitions') ||
      engines.includes('css-transitions')
    ) {
      engineList.push(
        'CSS/View Transitions: animate GPU transform/opacity only and pair @media (prefers-reduced-motion: reduce)',
      );
    }
    recipes.push({
      library: 'motion-engines',
      detected: engines.join(', '),
      recipe: engineList.join(' | '),
      checks: ['@media (prefers-reduced-motion: reduce)', 'GPU transform/opacity properties only'],
    });
  }

  return recipes;
}

export function discoverWorkflowModules({
  detectedModules = null,
  stack = 'static-public-v1',
  hasRun = false,
} = {}) {
  const framework =
    detectedModules?.framework ?? (stack === 'react-vite' ? 'react-vite' : 'static-html');
  const motionEngines = detectedModules?.motion?.engines ?? [];
  const hasMotion = Boolean(detectedModules?.motion?.hasMotion || motionEngines.length);
  const libraryRecipes = buildLibraryRecipes({ framework, detectedModules });

  const modules = [
    {
      id: 'ui-quality-security',
      name: 'UI Quality & Security Audit',
      active: true,
      summary:
        'Checks rendered WCAG contrast, overlap, focus-visible rings, secrets, XSS sinks, and responsive states.',
      recipe:
        'Run audit_ui_quality or ui-workflow audit [--render] and resolve repairHints before submit_revision.',
    },
    {
      id: 'studio-change-review',
      name: 'Change Walkthrough',
      active: hasRun,
      summary:
        'Generates per-file change roles, structural diffs, risk levels, and targeted repairHints.',
      recipe: 'Inspect reviewSummary per changed file and verify high-risk warnings.',
    },
    {
      id: 'framework-adapter',
      name:
        framework === 'nextjs-app'
          ? 'Next.js App Router'
          : framework === 'nextjs-pages'
            ? 'Next.js Pages Router'
            : framework === 'react-vite'
              ? 'React + Vite'
              : 'Static HTML/CSS/JS',
      active: true,
      summary: `Framework boundary and token rules tailored for ${framework}.`,
      recipe:
        libraryRecipes.find((r) => r.library === 'nextjs' || r.library.startsWith('tailwind-'))
          ?.recipe ??
        'Keep semantic landmarks, CSS custom properties (--bg/--surface/--fg/--border/--accent), and zero inline scripts.',
    },
    {
      id: 'design-system-tokens',
      name: 'Tailwind + shadcn/ui Tokens',
      active: Boolean(detectedModules?.tailwind?.enabled || detectedModules?.shadcnUi?.enabled),
      summary:
        'Validates Tailwind v3/v4 @theme bridges, shadcn :root/.dark pairs, and Radix focus rings.',
      recipe:
        libraryRecipes.find((r) => r.library === 'shadcn-radix')?.recipe ??
        libraryRecipes.find((r) => r.library.startsWith('tailwind-'))?.recipe ??
        'Preserve project CSS token variables across light and dark modes.',
    },
    {
      id: 'motion-helpers',
      name: 'Motion & Reduced-Motion Craft',
      active: hasMotion,
      summary: hasMotion
        ? `Detected ${motionEngines.join(', ')} (${detectedModules?.motion?.hasReducedMotion ? 'reduced-motion detected' : 'missing reduced-motion guard'}).`
        : 'Detects Motion/GSAP/Anime/Lenis/View Transitions and enforces reduced-motion support.',
      recipe:
        libraryRecipes.find((r) => r.library === 'motion-engines')?.recipe ??
        'Use subtle transform/opacity transitions under @media (prefers-reduced-motion: reduce).',
    },
    {
      id: 'figma-token-sync',
      name: 'Figma Token & Asset Sync',
      active: true,
      summary:
        'Syncs Figma variables, typography, and SVG assets directly into Tailwind/CSS variables.',
      recipe:
        'Inspect linked Figma variables and map tokens to theme CSS custom properties before editing.',
    },
    {
      id: 'perceptual-visual-diff',
      name: 'Perceptual Visual Diff Engine',
      active: true,
      summary: 'SSIM and NTSC YIQ pixel-level comparison between baseline and proposal renders.',
      recipe:
        'Compare desktop and phone screenshots against baseline to detect unintended layout shifts.',
    },
    {
      id: 'design-system-lock',
      name: 'Design System & Component Token Locker',
      active: true,
      summary:
        'Enforces component library primitives (shadcn/ui, Radix) and prevents arbitrary Tailwind classes.',
      recipe:
        'Verify proposals against design system component manifests and resolve unapproved raw primitives.',
    },
  ];

  return {
    framework,
    modules,
    activeModules: modules.filter((m) => m.active).map((m) => m.id),
    libraryRecipes,
  };
}
