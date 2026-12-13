/** Optional Graphify AST analysis over an exact copied text snapshot. Never invoke its installer/hooks or model stages. */
import fs from 'node:fs/promises';import path from 'node:path';import {randomUUID} from 'node:crypto';
import {Ledger} from './ledger.mjs';import {prepareRun} from './run-spec.mjs';import {statusRun} from './runner.mjs';import {readJson,readBounded,privateDirectory,immutableFile,jsonArtifact} from './run-files.mjs';import {isWithin,safeRelative,sha256} from './index.mjs';import {buildProjectMap} from './workflow-profiles.mjs';import {runBounded} from './declared-checks.mjs';import {detectProjectStackAndRoutes} from './project-init.mjs';
export function normalizeGraphify(graph,request,workspace){
 if(!graph||!Array.isArray(graph.nodes)||graph.nodes.length>5000||graph.links&&graph.edges)throw Error('Unsupported or oversized Graphify graph');
 const links=graph.links??graph.edges;if(!Array.isArray(links)||links.length>20000)throw Error('Unsupported Graphify link budget');
 const known=new Set(request.files.filter(f=>f.kind==='text').map(f=>f.path)),nodes=[],ids=new Set();
 for(const n of graph.nodes){if(typeof n.id!=='string'||n.id.length>300||ids.has(n.id))throw Error('Invalid or duplicate graph node ID');ids.add(n.id);if(typeof n.source_file!=='string')continue;let file=n.source_file;if(path.isAbsolute(file)){if(!isWithin(workspace,file))continue;file=path.relative(workspace,file);}file=file.replaceAll('\\','/');try{safeRelative(file);}catch{continue;}if(!known.has(file))continue;if(nodes.length>=1000)throw Error('Scoped graph node budget exceeded');nodes.push({id:n.id,label:String(n.label??n.id).slice(0,160),path:file,location:typeof n.source_location==='string'?n.source_location.slice(0,40):null});}
 const granted=new Set(nodes.map(n=>n.id));const edges=[];for(const l of links){if(granted.has(l.source)&&granted.has(l.target)){if(edges.length>=5000)throw Error('Scoped graph edge budget exceeded');edges.push({source:l.source,target:l.target,relation:String(l.relation??'related').slice(0,60)});}}
 const report={version:1,engine:'graphify-code-only',graphifyVersion:'0.9.97',requestId:request.requestId,sourceFingerprint:request.sourceFingerprint,sourceManifest:request.files.filter(f=>f.kind==='text').map(f=>({path:f.path,sha256:f.sha256})),nodes,edges,omittedNodes:graph.nodes.length-nodes.length,limits:['AST code relationships only; no model calls, semantic documents or code execution','Only the prepared snapshot is analyzed; large repositories still require a supported selection']};if(Buffer.byteLength(JSON.stringify(report))>512*1024)throw Error('Normalized graph exceeds output budget');return report;
}
export async function getProjectMap({stateDir,runId}){const run=await statusRun({stateDir,runId});if(run.integrity!=='checked'||['invalidated','cancelled','cancelling'].includes(run.status))throw Error('Project map needs a current snapshot');const record=run.artifacts.filter(a=>a.role==='project-map'&&a.valid).at(-1);return record?readJson(record.path):buildProjectMap((await readJson(run.requestPath)).files);}
export async function analyzeProject({stateDir,runId,hubRoot,expectedInputHash}){
 const run=await statusRun({stateDir,runId});if(run.integrity!=='checked'||run.inputHash!==expectedInputHash||!['waiting-external-response','awaiting-human-review'].includes(run.status))throw Error('Project analysis requires a current active snapshot');
 const existing=run.artifacts.find(a=>a.role==='project-map'&&a.valid);if(existing)return readJson(existing.path);
 const executable=path.join(hubRoot,'work/ui-design-studio/.tools/graphify/Scripts/python.exe');try{await fs.access(executable);}catch{throw Error('Optional local Graphify runtime is unavailable. See Settings → Workflows.');}
 const ledger=await Ledger.open(stateDir);let attempt,timer;const controller=new AbortController();
 try{
  ledger.claim();const current=ledger.getRun(runId);if(current.input_hash!==expectedInputHash||!['waiting-external-response','awaiting-human-review'].includes(current.status)||current.cancel_requested)throw Error('Run changed before analysis');
  if(ledger.attempts(runId).filter(a=>a.stage==='analysis').length>=current.spec.limits.maxAttempts)throw Error('Analysis attempt limit reached');
  attempt=ledger.beginAttempt(runId,'analysis',expectedInputHash);timer=setInterval(()=>{ledger.heartbeat();if(ledger.getRun(runId).cancel_requested)controller.abort();},100);
  const request=await readJson(run.requestPath),directory=await privateDirectory(stateDir,path.join(stateDir,'analysis',randomUUID())),workspace=await privateDirectory(stateDir,path.join(directory,'source'));
  for(const file of request.files.filter(f=>f.kind==='text')){if(controller.signal.aborted)throw Error('Analysis cancelled');if(sha256(Buffer.from(file.content))!==file.sha256)throw Error('Snapshot text identity mismatch');await immutableFile(path.join(workspace,file.path),Buffer.from(file.content),stateDir);}
  const result=await runBounded(executable,['-m','graphify','extract',workspace,'--code-only','--no-cluster','--no-dedup','--no-gitignore','--max-workers','2'],{cwd:workspace,timeoutMs:60000,maxOutputBytes:128*1024,signal:controller.signal});
  await immutableFile(path.join(directory,'execution.txt'),Buffer.from(result.output),stateDir);if(result.status!=='passed')throw Error('Graphify analysis failed ('+(result.reason??result.exitCode)+'); private log retained');
  const raw=JSON.parse((await readBounded(path.join(workspace,'graphify-out/graph.json'),4*1024*1024)).toString('utf8')),report=normalizeGraphify(raw,request,workspace),record=await jsonArtifact(path.join(directory,'map.json'),report,stateDir);
  if((await prepareRun(current.spec,{stateDir})).inputHash!==expectedInputHash){const error=Error('Source changed during analysis');error.stale=true;throw error;}
  ledger.transaction(()=>{const now=ledger.getRun(runId);if(now.cancel_requested||now.status!=='running'||now.input_hash!==expectedInputHash)throw Error('Run changed during analysis');ledger.addArtifact(runId,attempt.id,'project-map',record);ledger.db.prepare("UPDATE stages SET status='passed',finished_at=? WHERE id=?").run(Date.now(),attempt.id);ledger.setStatus(runId,current.status);ledger.event(runId,'project-map','Graphify code-only snapshot analysis committed');});return report;
 }catch(error){if(attempt){ledger.failAttempt(runId,attempt,error);if(error.stale)ledger.invalidate(runId,error.message);else if(!ledger.getRun(runId).cancel_requested)ledger.setStatus(runId,run.status);}throw error;}finally{clearInterval(timer);ledger.close();}
}
export function queryProjectMap(map,query='',limit=30){if(typeof query!=='string'||query.length>100||!Number.isSafeInteger(limit)||limit<1||limit>100)throw Error('Invalid bounded project-map query');const needle=query.toLowerCase(),all=map.nodes.map(n=>typeof n==='string'?{id:n,label:n,path:n}:n),nodes=all.filter(n=>!needle||`${n.id} ${n.label} ${n.path}`.toLowerCase().includes(needle)).slice(0,limit),ids=new Set(nodes.map(n=>n.id));return{engine:map.engine,nodes,edges:map.edges.filter(e=>ids.has(e.source)||ids.has(e.target)).slice(0,300),totalNodes:all.length,truncated:all.length>nodes.length,limits:map.limits};}


const PRODUCT_ARCHETYPES = [
  {
    id: 'b2b-saas',
    label: 'B2B SaaS & Analytics',
    keywords: /\b(saas|analytics|dashboard|b2b|crm|admin|metrics|kpi|billing|enterprise|ops|workspace|console|monitoring|reporting)\b/i,
    summary: 'High-clarity workspace for scanning metrics, filtering tables, and taking fast actions.',
    uiDirection: {
      layout: 'Collapsible left sidebar navigation, sticky filter bar, compact KPI strip, and scannable data tables.',
      typography: 'Clean neutral sans-serif with tabular numerals (font-variant-numeric: tabular-nums) so numbers align vertically.',
      density: 'Compact and scannable — clear 1px hairlines over heavy drop shadows.',
      colorStrategy: 'Quiet neutral surfaces with a single primary accent and semantic status badges (green, amber, red).',
      guardrails: [
        'Keep tables horizontally scrollable inside their container on 390px screens.',
        'Maintain at least 4.5:1 contrast on secondary labels and muted metric captions.',
        'Include clear empty, loading, and error states for every chart and table.',
      ],
    },
  },
  {
    id: 'streaming-media',
    label: 'Mobile-First Streaming & Media',
    keywords: /\b(stream|streaming|video|audio|music|podcast|media|player|watch|listen|playlist|episode|cinema|tv)\b/i,
    summary: 'Artwork-forward interface with effortless playback controls and thumb-reachable mobile navigation.',
    uiDirection: {
      layout: 'Full-bleed artwork hero, horizontal content rails with smooth scroll snapping, and a persistent bottom mini-player on mobile.',
      typography: 'Expressive display titles paired with crisp legible metadata for durations, artists, and chapters.',
      density: 'Touch-friendly — minimum 44px tap targets and generous breathing room around artwork.',
      colorStrategy: 'Deep dark-first canvas so cover art and video thumbnails stand out, with a calm high-contrast light option.',
      guardrails: [
        'Keep primary play/pause and bottom navigation comfortably within thumb reach on 390px viewports.',
        'Use aspect-ratio containers on every thumbnail so images never cause layout shift while loading.',
        'Respect prefers-reduced-motion on hover previews and rail transitions.',
      ],
    },
  },
  {
    id: 'ecommerce',
    label: 'E-Commerce & Storefront',
    keywords: /\b(ecommerce|e-commerce|storefront|shop|store|cart|checkout|catalog|product|retail|fashion|merch|marketplace|shopify)\b/i,
    summary: 'Conversion-focused storefront where product photography, pricing, and trust cues stay effortless to scan.',
    uiDirection: {
      layout: 'Clean sticky header with search and cart badge, responsive product grid (2-up mobile, 4-up desktop), and a distraction-free checkout summary.',
      typography: 'Confident editorial headings with unmistakable price, variant, and availability hierarchy.',
      density: 'Balanced — generous photography space with compact, scannable specs and shipping details.',
      colorStrategy: 'Warm or crisp neutral canvas so product photography stays true-to-color, with one high-contrast primary Buy/Add-to-Cart button.',
      guardrails: [
        'Keep price, variant selector, and Add to Cart visible above the fold on both desktop and mobile.',
        'Never hide critical product info behind hover-only interactions on touch devices.',
        'Ensure focus rings and keyboard navigation work cleanly across filters, size selectors, and cart drawers.',
      ],
    },
  },
  {
    id: 'dev-docs',
    label: 'Developer Docs & Reference',
    keywords: /\b(docs|documentation|api reference|sdk|cli|developer|changelog|guide|handbook|wiki|knowledge base)\b/i,
    summary: 'Fast, readable reference experience with clear hierarchy, copyable code blocks, and instant navigation.',
    uiDirection: {
      layout: 'Three-column reading layout: collapsible left section tree, 68ch centered prose column, and right on-this-page table of contents.',
      typography: 'Highly legible sans-serif prose paired with a crisp monospace font for commands, endpoints, and code snippets.',
      density: 'Comfortable reading rhythm with clear spacing before headings and callouts.',
      colorStrategy: 'High-contrast light and dark reading themes with syntax highlighting that passes WCAG contrast.',
      guardrails: [
        'Wrap or scroll long code blocks cleanly inside their container without widening the page on mobile.',
        'Provide 1-click Copy buttons on every code snippet and deep-link anchors on headings.',
        'Keep navigation drawers keyboard-accessible with visible focus indicators.',
      ],
    },
  },
  {
    id: 'ai-workspace',
    label: 'AI Chat & Agent Workspace',
    keywords: /\b(ai|chat|agent|copilot|assistant|prompt|llm|workflow|studio|canvas|ide|editor)\b/i,
    summary: 'Calm, focused workspace that keeps the prompt composer, streaming output, and review actions clear.',
    uiDirection: {
      layout: 'Focused central canvas or conversation thread, anchored bottom composer with progressive disclosure for advanced options, and an optional side inspector.',
      typography: 'Clean readable sans-serif for responses paired with monospace for diffs, tool output, and code.',
      density: 'Calm and progressive — hide secondary settings until needed so the primary action stays obvious.',
      colorStrategy: 'Restrained neutral surfaces in light and dark mode, reserving accent color for active states and primary actions.',
      guardrails: [
        'Keep the composer and primary submit action clearly reachable without scrolling on desktop and mobile.',
        'Show plain-English status indicators for running, ready, and error states.',
        'Keep review diffs and before/after comparisons readable on narrow viewports.',
      ],
    },
  },
  {
    id: 'marketing-portfolio',
    label: 'Landing Page & Portfolio',
    keywords: /\b(landing|marketing|portfolio|agency|brand|launch|waitlist|showcase|personal site|blog|startup)\b/i,
    summary: 'Distinctive editorial presentation with clear value proposition, strong visual pacing, and a single primary CTA.',
    uiDirection: {
      layout: 'Focused hero with clear value proposition and primary CTA, alternating proof/feature sections, and a concise footer.',
      typography: 'Expressive display typography with tight tracking paired with clean, readable body copy.',
      density: 'Airy and deliberate — generous vertical rhythm and clear section breaks.',
      colorStrategy: 'Intentional brand palette (1 dominant canvas, 1 strong accent) avoiding generic purple-on-white gradients.',
      guardrails: [
        'Keep hero headline, subcopy, and primary CTA visible above the fold on 1440px and 390px.',
        'Optimize hero images with explicit width/height or aspect-ratio to protect LCP and CLS.',
        'Keep subtle motion respectful of prefers-reduced-motion.',
      ],
    },
  },
];

const GENERAL_ARCHETYPE = {
  id: 'general-web',
  label: 'Web app or site',
  summary: 'Clean, accessible, responsive interface built around clear visual hierarchy and fast performance.',
  uiDirection: {
    layout: 'Clear top navigation, focused main content container with consistent max-width, and responsive card or split grids.',
    typography: 'Crisp sans-serif with a clear 3-step scale (display heading, section heading, readable 15–16px body).',
    density: 'Balanced — consistent 8px spacing rhythm and uncluttered cards.',
    colorStrategy: 'Neutral light and dark surfaces with 1 primary action color and high-contrast text tokens.',
    guardrails: [
      'Test every view at 390px mobile and 1440px desktop with zero horizontal overflow.',
      'Meet WCAG AA contrast (4.5:1 for body text, 3:1 for large text and controls).',
      'Support keyboard focus rings and prefers-reduced-motion everywhere.',
    ],
  },
};

function classifyProductArchetype(text) {
  const clean = String(text ?? '').trim();
  if (!clean) return GENERAL_ARCHETYPE;
  for (const archetype of PRODUCT_ARCHETYPES) {
    if (archetype.keywords.test(clean)) return archetype;
  }
  return GENERAL_ARCHETYPE;
}

function frameworkDisplayLabel(framework) {
  switch (framework) {
    case 'nextjs-app':
      return 'Next.js (App Router)';
    case 'nextjs-pages':
      return 'Next.js (Pages Router)';
    case 'react-vite':
      return 'React + Vite';
    case 'create-react-app':
      return 'React (CRA)';
    case 'astro':
      return 'Astro';
    case 'sveltekit':
      return 'SvelteKit';
    case 'vue-vite':
      return 'Vue + Vite';
    case 'nuxt':
      return 'Nuxt';
    case 'static-html':
      return 'Static HTML / CSS / JS';
    default:
      return 'Not selected yet';
  }
}

/**
 * Local deterministic Stack & UI Advisor (zero API key, zero code execution).
 * Inspects package.json + detected framework/styling/components and/or a short product description
 * and returns stack-respecting recommendations, UI direction, and a compact AI editor prompt.
 */
export async function recommendProjectStackAndUi({ projectDir = '', productDescription = '' } = {}) {
  const cleanDesc = String(productDescription ?? '').trim().slice(0, 600);
  let pkg = null;
  let detected = null;
  let projectName = '';
  const hasProjectDir = Boolean(String(projectDir ?? '').trim());

  if (hasProjectDir) {
    const absDir = path.resolve(projectDir);
    projectName = path.basename(absDir);
    try {
      const rawPkg = await fs.readFile(path.join(absDir, 'package.json'), 'utf8');
      pkg = JSON.parse(rawPkg);
    } catch {
      pkg = null;
    }
    try {
      detected = await detectProjectStackAndRoutes(absDir);
    } catch {
      detected = null;
    }
  }

  const allDeps = {
    ...(pkg?.dependencies ?? {}),
    ...(pkg?.devDependencies ?? {}),
  };

  let framework = detected?.framework ?? (hasProjectDir ? 'static-html' : 'none');
  if (framework === 'static-html' && pkg) {
    if (allDeps.astro) framework = 'astro';
    else if (allDeps['@sveltejs/kit']) framework = 'sveltekit';
    else if (allDeps.nuxt) framework = 'nuxt';
    else if (allDeps.vue && allDeps.vite) framework = 'vue-vite';
  }

  const hasTailwindV4 = Boolean(
    allDeps['@tailwindcss/vite'] ||
      allDeps['@tailwindcss/postcss'] ||
      String(allDeps.tailwindcss ?? '').match(/^[\^~]?4\b/),
  );
  const hasTailwind = Boolean(detected?.hasTailwind || allDeps.tailwindcss || hasTailwindV4);
  const hasSass = Boolean(allDeps.sass || allDeps['node-sass']);
  const hasStyledComponents = Boolean(allDeps['styled-components'] || allDeps['@emotion/react']);
  const styling = hasTailwindV4
    ? 'Tailwind CSS v4'
    : hasTailwind
      ? 'Tailwind CSS'
      : hasStyledComponents
        ? 'CSS-in-JS'
        : hasSass
          ? 'Sass / SCSS'
          : hasProjectDir
            ? 'Plain CSS / CSS Custom Properties'
            : 'Tailwind CSS v4 or CSS Custom Properties';

  const hasShadcn = Boolean(detected?.hasShadcn);
  const hasRadix = Object.keys(allDeps).some((k) => k.startsWith('@radix-ui/'));
  const hasMui = Boolean(allDeps['@mui/material']);
  const hasChakra = Boolean(allDeps['@chakra-ui/react']);
  const hasMantine = Boolean(allDeps['@mantine/core']);
  const hasHeadlessUi = Boolean(allDeps['@headlessui/react']);
  const componentLibrary = hasShadcn
    ? 'shadcn/ui'
    : hasRadix
      ? 'Radix UI'
      : hasMui
        ? 'Material UI'
        : hasChakra
          ? 'Chakra UI'
          : hasMantine
            ? 'Mantine'
            : hasHeadlessUi
              ? 'Headless UI'
              : 'None detected';

  const router =
    framework === 'nextjs-app'
      ? 'Next.js App Router'
      : framework === 'nextjs-pages'
        ? 'Next.js Pages Router'
        : allDeps['@tanstack/react-router']
          ? 'TanStack Router'
          : allDeps['react-router-dom'] || allDeps['react-router']
            ? 'React Router'
            : framework === 'static-html'
              ? 'Multi-page static HTML'
              : 'Single-view / custom';

  const typescript = Boolean(allDeps.typescript || allDeps['@types/react']);
  const hasIcons = Boolean(allDeps['lucide-react'] || allDeps['@heroicons/react'] || allDeps['@tabler/icons-react']);
  const hasMotion = Boolean(allDeps.motion || allDeps['framer-motion']);
  const hasCharts = Boolean(allDeps.recharts || allDeps['chart.js'] || allDeps['@tremor/react'] || allDeps.echarts);
  const hasTable = Boolean(allDeps['@tanstack/react-table']);

  const classificationInput = [cleanDesc, pkg?.name, pkg?.description].filter(Boolean).join(' ');
  const archetype = classifyProductArchetype(classificationInput);

  const stackRecommendations = [];

  if (framework === 'none') {
    stackRecommendations.push({
      title:
        archetype.id === 'ecommerce' || archetype.id === 'dev-docs' || archetype.id === 'marketing-portfolio'
          ? 'Next.js (App Router) + TypeScript + Tailwind CSS v4'
          : 'React + Vite + TypeScript + Tailwind CSS v4',
      reason:
        archetype.id === 'ecommerce' || archetype.id === 'dev-docs' || archetype.id === 'marketing-portfolio'
          ? 'Fast server rendering, clean URLs, built-in SEO metadata, and strong image optimization.'
          : 'Instant local dev server, zero-friction bundling, and clean component composition.',
      fit: 'Recommended starting stack',
    });
  }

  if (hasTailwind && (framework.startsWith('nextjs') || framework === 'react-vite' || framework === 'create-react-app')) {
    if (!hasShadcn && !hasRadix && !hasHeadlessUi) {
      stackRecommendations.push({
        title: 'Add ready-to-use UI components (shadcn/ui)',
        reason: 'Gives you clean dialogs, dropdowns, tabs, and keyboard focus that fit right into your existing Tailwind setup.',
        fit: 'Clean fit for Tailwind + React',
      });
    } else {
      stackRecommendations.push({
        title: `Keep ${componentLibrary} as your single component system`,
        reason: 'Standardize spacing, focus rings, and surface tokens in your theme CSS instead of mixing a second UI kit.',
        fit: 'Matches existing stack',
      });
    }
  } else if (styling === 'Plain CSS / CSS Custom Properties') {
    stackRecommendations.push({
      title: 'Keep plain CSS with semantic design tokens',
      reason: 'Use CSS custom properties (--surface, --ink, --muted, --accent) and @layer rules instead of introducing a heavy framework rewrite.',
      fit: 'Zero-dependency fit',
    });
  } else if (hasMui || hasChakra || hasMantine) {
    stackRecommendations.push({
      title: `Extend your ${componentLibrary} theme tokens`,
      reason: 'Refine typography scale, surface elevation, and spacing inside the existing theme provider rather than adding competing utility CSS.',
      fit: 'Respects existing UI kit',
    });
  }

  if (!hasIcons && framework !== 'static-html' && framework !== 'none') {
    stackRecommendations.push({
      title: 'Standardize icons with lucide-react',
      reason: 'Consistent stroke weight, tiny tree-shaken bundle, and crisp alignment next to 13–15px UI labels.',
      fit: 'Lightweight addition',
    });
  }

  if (archetype.id === 'b2b-saas') {
    if (!hasTable && framework !== 'static-html') {
      stackRecommendations.push({
        title: 'Use TanStack Table for sortable, filterable data views',
        reason: 'Headless table state works seamlessly with your existing styling and keeps keyboard and responsive layouts under your control.',
        fit: 'Tailored for B2B SaaS',
      });
    }
    if (!hasCharts && framework !== 'static-html') {
      stackRecommendations.push({
        title: 'Use Recharts (or lightweight SVG sparklines) for metrics',
        reason: 'Clean responsive charts with custom tooltips and accessible color palettes that match dark and light modes.',
        fit: 'Tailored for analytics',
      });
    }
  } else if (archetype.id === 'streaming-media' || archetype.id === 'marketing-portfolio') {
    if (!hasMotion && framework !== 'static-html') {
      stackRecommendations.push({
        title: 'Use subtle CSS transitions (or Motion) with reduced-motion support',
        reason: 'Keep transitions fast (150–220ms) for tactile polish while honoring prefers-reduced-motion.',
        fit: 'Tailored for interactive feel',
      });
    }
  } else if (archetype.id === 'ecommerce') {
    stackRecommendations.push({
      title: 'Standardize responsive product cards and sticky cart drawer',
      reason: 'Consistent image aspect ratios (4:5 or 1:1) and clear price/CTA hierarchy lift mobile conversion without extra dependencies.',
      fit: 'Tailored for storefronts',
    });
  } else if (archetype.id === 'dev-docs') {
    stackRecommendations.push({
      title: 'Use clear 3-column docs navigation + copyable code blocks',
      reason: 'Keeps long guides scannable with a 68ch reading column, heading anchors, and mobile drawer navigation.',
      fit: 'Tailored for docs',
    });
  }

  const detectedStack = {
    projectName: projectName || (cleanDesc ? 'New product concept' : 'Current workspace'),
    framework,
    frameworkLabel: frameworkDisplayLabel(framework),
    styling,
    componentLibrary,
    router,
    typescript,
    routes: detected?.routes ?? ['/'],
    summary:
      framework === 'none'
        ? 'No project folder selected yet — recommendations are tailored to your product description.'
        : `${frameworkDisplayLabel(framework)} · ${styling}${componentLibrary !== 'None detected' ? ` · ${componentLibrary}` : ''}${typescript ? ' · TypeScript' : ''}`,
  };

  const editorPrompt = [
    `You are improving the UI for ${detectedStack.projectName} (${archetype.label}).`,
    `Detected stack: ${detectedStack.summary}. Respect this stack and do not introduce competing frameworks.`,
    cleanDesc ? `Product goal: ${cleanDesc}` : '',
    `Layout direction: ${archetype.uiDirection.layout}`,
    `Typography & color: ${archetype.uiDirection.typography} ${archetype.uiDirection.colorStrategy}`,
    `Quality bar: ${archetype.uiDirection.guardrails.join(' ')}`,
    'After editing UI files, run UI Design Studio checks (verify_ui_change or ui-workflow check --changed-only) to verify layout, contrast, and browser health.',
  ]
    .filter(Boolean)
    .join('\n');

  const briefSnippet = [
    `Refine the UI for a ${archetype.label.toLowerCase()} experience${cleanDesc ? ` (${cleanDesc})` : ''}, staying native to ${detectedStack.framework === 'none' ? 'a clean modern web stack' : detectedStack.summary}.`,
    `Layout: ${archetype.uiDirection.layout}`,
    `Typography & colors: ${archetype.uiDirection.typography} ${archetype.uiDirection.colorStrategy}`,
  ].join(' ');

  return {
    apiVersion: 1,
    localOnly: true,
    detectedStack,
    productArchetype: {
      id: archetype.id,
      label: archetype.label,
      summary: archetype.summary,
    },
    stackRecommendations: stackRecommendations.slice(0, 4),
    uiDirection: archetype.uiDirection,
    editorPrompt,
    briefSnippet,
  };
}
