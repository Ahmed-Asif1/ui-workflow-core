import fs from 'node:fs/promises';
import path from 'node:path';
import { isWithin } from './index.mjs';
import { readBounded } from './run-files.mjs';
import { installReactDependencies } from './declared-checks.mjs';

const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="A starting point for your website.">
  <title>New website</title>
  <link rel="stylesheet" href="styles.css">
</head>
<body>
  <main>
    <p class="eyebrow">Your next idea</p>
    <h1>Make something meaningful.</h1>
    <p>This is your starting point. Add your content and shape the experience to fit your project.</p>
    <a href="#next">Explore the possibilities <span aria-hidden="true">→</span></a>
    <section id="next"><h2>Start here</h2><p>Describe what you want to build and make this space your own.</p></section>
  </main>
</body>
</html>
`;
export const starterStyles = `:root { font-family: system-ui, sans-serif; color: #202a29; background: #f4f3ee; line-height: 1.6; }
* { box-sizing: border-box; }
body { margin: 0; }
main { width: min(100% - 3rem, 64rem); margin: auto; padding: clamp(4rem, 12vw, 9rem) 0; }
.eyebrow { text-transform: uppercase; letter-spacing: .15em; font-size: .8rem; font-weight: 700; }
h1 { max-width: 12ch; font-size: clamp(3rem, 8vw, 6rem); line-height: 1; letter-spacing: -.045em; margin: 1rem 0; }
main > p:not(.eyebrow) { max-width: 38rem; font-size: 1.15rem; }
a { display: inline-block; margin-top: 1rem; color: inherit; font-weight: 700; text-underline-offset: .3em; }
section { margin-top: 8rem; padding-top: 2rem; border-top: 1px solid #a8b4ae; }
`;

async function writeStaticStarter(project) {
  await fs.writeFile(path.join(project,'index.html'),html,{flag:'wx'});
  await fs.writeFile(path.join(project,'styles.css'),starterStyles,{flag:'wx'});
  return 'static-public-v1';
}

const reactHtml = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta name="description" content="A starting point for your website." />
    <title>New website</title>
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/src/main.tsx"></script>
  </body>
</html>
`;

const reactMain = `import { createRoot } from 'react-dom/client';
import App from './App';
import './styles.css';

const root = document.getElementById('root');
if (!root) throw Error('The app root is missing.');
createRoot(root).render(<App />);
`;

const reactApp = `export default function App() {
  return (
    <main>
      <h1>Make something meaningful.</h1>
      <p>Add your content and shape the experience to fit your project.</p>
      <a href="#next">Explore the possibilities <span aria-hidden="true">→</span></a>
      <section id="next">
        <h2>Start here</h2>
        <p>Describe what you want to build and make this space your own.</p>
      </section>
    </main>
  );
}
`;

export async function prepareReactStarter(hubRoot) {
  const pinned = path.join(hubRoot, 'work', 'ui-design-studio');
  let studio, lock, tsconfig, viteEnv;
  try {
    [studio, lock, tsconfig, viteEnv] = await Promise.all([
      readBounded(path.join(pinned, 'package.json')).then(JSON.parse),
      readBounded(path.join(pinned, 'package-lock.json')).then(JSON.parse),
      readBounded(path.join(pinned, 'tsconfig.json'), 32 * 1024),
      readBounded(path.join(pinned, 'src', 'vite-env.d.ts'), 1024),
    ]);
  } catch (error) {
    if (error?.code === 'ENOENT') {
      throw new Error('React/Vite starter requires a local Studio hub checkout with work/ui-design-studio pins.');
    }
    throw error;
  }
  const packageRoot = lock.packages?.[''];
  const matches = (key) => {
    const declared = Object.entries(studio[key] ?? {}).sort();
    return (
      JSON.stringify(declared) === JSON.stringify(Object.entries(packageRoot?.[key] ?? {}).sort())
    );
  };
  if (!packageRoot || !matches('dependencies') || !matches('devDependencies'))
    throw Error('Studio dependency pins and lockfile must agree before creating a React starter');
  const name = 'workflow-react-site';
  const manifest = {
    name,
    private: true,
    type: 'module',
    scripts: { dev: 'vite --host 127.0.0.1', build: 'vite build', typecheck: 'tsc --noEmit' },
    engines: studio.engines,
    dependencies: studio.dependencies,
    devDependencies: studio.devDependencies,
  };
  lock.name = name;
  packageRoot.name = name;
  const json = (value) => JSON.stringify(value, null, 2) + '\n';
  const files = {
    'index.html': reactHtml,
    'package.json': json(manifest),
    'package-lock.json': json(lock),
    'tsconfig.json': tsconfig,
    'src/main.tsx': reactMain,
    'src/App.tsx': reactApp,
    'src/styles.css': starterStyles,
    'src/vite-env.d.ts': viteEnv,
  };
  return {
    adapter: 'react-vite-v1',
    files: Object.keys(files).filter((item) => item === 'index.html' || item.startsWith('src/')),
    async writeStarter(project) {
      await fs.mkdir(path.join(project, 'src'));
      await fs.mkdir(path.join(project, 'node_modules'));
      await fs.mkdir(path.join(project, 'dist'));
      for (const [item, bytes] of Object.entries(files))
        await fs.writeFile(path.join(project, item), bytes, { flag: 'wx' });
      return 'react-vite-v1';
    },
  };
}

const nextConfigTs = `import type { NextConfig } from 'next';

const nextConfig: NextConfig = {};

export default nextConfig;
`;

const nextPostcssConfig = `const config = {
  plugins: {
    '@tailwindcss/postcss': {},
  },
};

export default config;
`;

const nextTsconfig = `{
  "compilerOptions": {
    "target": "ES2022",
    "lib": ["dom", "dom.iterable", "esnext"],
    "allowJs": true,
    "skipLibCheck": true,
    "strict": true,
    "noEmit": true,
    "esModuleInterop": true,
    "module": "esnext",
    "moduleResolution": "bundler",
    "resolveJsonModule": true,
    "isolatedModules": true,
    "jsx": "preserve",
    "incremental": true,
    "plugins": [{ "name": "next" }],
    "paths": {
      "@/*": ["./*"]
    }
  },
  "include": ["next-env.d.ts", "**/*.ts", "**/*.tsx", ".next/types/**/*.ts"],
  "exclude": ["node_modules"]
}
`;

const nextGlobalsCss = `@import "tailwindcss";

:root {
  --background: #f8fafc;
  --foreground: #0f172a;
  --card: #ffffff;
  --border: #cbd5e1;
  --secondary: #e2e8f0;
  --accent: #0284c7;
  --primary: #1d4ed8;
}

@media (prefers-color-scheme: dark) {
  :root {
    --background: #0b0e14;
    --foreground: #f1f5f9;
    --card: #131823;
    --border: #273244;
    --secondary: #1e293b;
    --accent: #38bdf8;
    --primary: #60a5fa;
  }
}

@theme inline {
  --color-background: var(--background);
  --color-foreground: var(--foreground);
  --color-card: var(--card);
  --color-border: var(--border);
  --color-secondary: var(--secondary);
  --color-accent: var(--accent);
  --color-primary: var(--primary);
}

body {
  background: var(--background);
  color: var(--foreground);
  font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
}

@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
    scroll-behavior: auto !important;
  }
}
`;

const nextLayoutTsx = `import type { Metadata } from 'next';
import type { ReactNode } from 'react';
import './globals.css';

export const metadata: Metadata = {
  title: 'New Next.js App',
  description: 'Next.js App Router + Tailwind CSS v4 starting point.',
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-[var(--background)] text-[var(--foreground)] antialiased">
        {children}
      </body>
    </html>
  );
}
`;

const nextPageTsx = `export default function HomePage() {
  return (
    <main className="mx-auto flex min-h-screen max-w-4xl flex-col justify-center gap-8 px-6 py-16">
      <div className="space-y-4">
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-[var(--primary)]">
          Next.js App Router · Tailwind v4
        </p>
        <h1 className="max-w-xl text-4xl font-semibold tracking-tight sm:text-6xl">
          Build something clear and responsive.
        </h1>
        <p className="max-w-2xl text-base leading-7 opacity-85 sm:text-lg">
          This starter is preconfigured with App Router, TypeScript, Tailwind CSS v4, and semantic
          theme tokens ready for Studio revisions and QA checks.
        </p>
      </div>
      <div className="flex flex-wrap gap-3">
        <a
          href="#start"
          className="inline-flex items-center rounded-md bg-[var(--primary)] px-4 py-2.5 text-sm font-semibold text-white transition hover:opacity-90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--primary)]"
        >
          Start building
        </a>
      </div>
      <section
        id="start"
        className="rounded-xl border border-[var(--border)] bg-[var(--card)] p-6 shadow-xs"
      >
        <h2 className="text-lg font-semibold">Ready for scoped UI revisions</h2>
        <p className="mt-2 text-sm leading-6 opacity-85">
          Edit files inside <code className="font-mono">app/</code> or add components under{' '}
          <code className="font-mono">components/</code>. Run{' '}
          <code className="font-mono">npm install --ignore-scripts</code> when you are ready for
          local builds and browser preview.
        </p>
      </section>
    </main>
  );
}
`;

export function prepareNextStarter() {
  const manifest = {
    name: 'workflow-nextjs-app',
    private: true,
    scripts: {
      dev: 'next dev --hostname 127.0.0.1',
      build: 'next build',
      start: 'next start --hostname 127.0.0.1',
      typecheck: 'tsc --noEmit',
    },
    dependencies: {
      next: '^16.0.0',
      react: '^19.0.0',
      'react-dom': '^19.0.0',
    },
    devDependencies: {
      '@tailwindcss/postcss': '^4.0.0',
      '@types/node': '^22.0.0',
      '@types/react': '^19.0.0',
      '@types/react-dom': '^19.0.0',
      tailwindcss: '^4.0.0',
      typescript: '^5.8.0',
    },
  };
  const files = {
    'package.json': JSON.stringify(manifest, null, 2) + '\n',
    'next.config.ts': nextConfigTs,
    'postcss.config.mjs': nextPostcssConfig,
    'tsconfig.json': nextTsconfig,
    'app/globals.css': nextGlobalsCss,
    'app/layout.tsx': nextLayoutTsx,
    'app/page.tsx': nextPageTsx,
  };
  return {
    adapter: 'react-vite-v1',
    framework: 'nextjs-app',
    files: Object.keys(files).filter((item) => item.startsWith('app/')),
    async writeStarter(project) {
      await fs.mkdir(path.join(project, 'app'));
      await fs.mkdir(path.join(project, 'public'));
      for (const [item, bytes] of Object.entries(files))
        await fs.writeFile(path.join(project, item), bytes, { flag: 'wx' });
      return 'react-vite-v1';
    },
  };
}

async function unlinkedDirectory(input) {
  if(typeof input !== 'string' || !path.isAbsolute(input) || /[\x00-\x1f]/.test(input)) throw new Error('Choose an absolute existing parent folder');
  const resolved=path.resolve(input), parsed=path.parse(resolved);
  let current=parsed.root;
  for(const part of resolved.slice(parsed.root.length).split(path.sep).filter(Boolean)) {
    if(part.startsWith('.')) throw new Error('Private or hidden parent folders are not supported');
    current=path.join(current,part);
    const info=await fs.lstat(current);
    if(info.isSymbolicLink() || !info.isDirectory()) throw new Error('Parent must be a real directory without linked paths');
  }
  return await fs.realpath(resolved);
}

export async function createProject({parentPath,name,approved,template='static',installDependencies=false}={}, {hubRoot,stateDir,publicDir,writeStarter}={}) {
  if(approved!==true) throw new Error('Project creation requires approval');
  const normalizedTemplate = template === 'nextjs' ? 'nextjs-app' : template;
  if(normalizedTemplate!=='static' && normalizedTemplate!=='react-vite' && normalizedTemplate!=='nextjs-app') throw new Error('Choose template static, react-vite, or nextjs-app');
  if(typeof name!=='string' || !name || name.length>120 || name==='.' || name==='..' || /[<>:"/\\|?*\x00-\x1f]/.test(name) || /[. ]$/.test(name) || /^\s/.test(name) || name.startsWith('.') || /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(name)) throw new Error('Choose a safe folder name');
  const parent=await unlinkedDirectory(parentPath);
  const hub=await fs.realpath(hubRoot), state=await fs.realpath(stateDir);
  const studioRoot=publicDir&&await fs.realpath(path.basename(publicDir)==='dist'?path.dirname(publicDir):publicDir);
  if(isWithin(state,parent) || (studioRoot && isWithin(studioRoot,parent))) throw new Error('Choose a parent outside private state and Studio files');
  if(isWithin(hub,parent) && !['work','projects'].some(dir=>isWithin(path.join(hub,dir),parent))) throw new Error('Choose a parent outside hub files, or within work or projects');
  const writer = writeStarter ?? (
    normalizedTemplate==='react-vite'
      ? (await prepareReactStarter(hubRoot)).writeStarter
      : normalizedTemplate==='nextjs-app'
        ? prepareNextStarter().writeStarter
        : writeStaticStarter
  );
  const project=path.join(parent,name);
  await fs.mkdir(project);
  let adapter;
  try {
    if((await unlinkedDirectory(parentPath))!==parent || (await fs.lstat(project)).isSymbolicLink()) throw new Error('Parent changed during creation');
    adapter = await writer(project);
  } catch(error) {
    throw new Error(`Project creation was incomplete; inspect the new folder at ${project}. ${error.message}`,{cause:error});
  }
  const framework = normalizedTemplate === 'nextjs-app' ? 'nextjs-app' : normalizedTemplate === 'react-vite' ? 'react-vite' : 'static-html';
  if (adapter === 'react-vite-v1' && installDependencies === true) {
    try {
      const installed = await installReactDependencies({ project, approved: true });
      return { project, adapter, template: normalizedTemplate, framework, dependenciesInstalled: installed.installed };
    } catch (error) {
      return { project, adapter, template: normalizedTemplate, framework, dependenciesInstalled: false, dependencyInstallError: error.message };
    }
  }
  return { project, adapter, template: normalizedTemplate, framework };
}
