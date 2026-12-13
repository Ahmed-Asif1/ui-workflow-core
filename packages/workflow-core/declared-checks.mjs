/** Reviewed trusted-local checks only. A subprocess and copied folder are NOT hostile-code isolation. */
import fs from 'node:fs/promises';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {createHash,randomUUID} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {inspectReactProject} from './react-vite.mjs';
import {sha256,isWithin} from './index.mjs';
import {readBounded,readJson,privateDirectory,immutableFile,treeArtifact,jsonArtifact,physicalPath,verifyArtifact} from './run-files.mjs';

export function runBounded(executable, args, { cwd, timeoutMs = 60000, maxOutputBytes = 128 * 1024, signal, envMode = 'check' } = {}) {
  return new Promise((resolve, reject) => {
    const env = {};
    const allowedKeys = envMode === 'npm'
      ? ['SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'USERPROFILE', 'HOME', 'APPDATA', 'LOCALAPPDATA', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'no_proxy']
      : ['SystemRoot', 'WINDIR', 'TEMP', 'TMP'];
    for (const key of allowedKeys) if (process.env[key]) env[key] = process.env[key];
    if (envMode === 'npm') {
      env.npm_config_audit = 'false';
      env.npm_config_fund = 'false';
    }
    env.PYTHONIOENCODING = 'utf-8';
    env.PYTHONUTF8 = '1';
    env.NEXT_TELEMETRY_DISABLED = '1';
    const basePathEntries =
      process.platform === 'win32'
        ? [path.dirname(process.execPath), process.env.SystemRoot ? path.join(process.env.SystemRoot, 'System32') : '']
        : [path.dirname(process.execPath), '/usr/local/bin', '/usr/bin', '/bin'];
    env.PATH = basePathEntries.filter(Boolean).join(path.delimiter);
    const guardian = fileURLToPath(new URL('./check-child.mjs', import.meta.url));
    const child = spawn(process.execPath, [guardian, String(process.pid), executable, ...args], {
      cwd,
      env,
      windowsHide: true,
      detached: process.platform !== 'win32',
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    });
    let output = Buffer.alloc(0);
    let reason = null;
    let fallback;
    let forceStop;

    function stop(why) {
      if (reason) return;
      reason = why;
      // The guardian can identify and stop the real check even if cancellation arrives during startup.
      if (child.connected) child.send('stop', () => {});
      fallback = setTimeout(() => {
        if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
        if (process.platform !== 'win32') {
          try {
            process.kill(-child.pid, 'SIGKILL');
          } catch {}
          try {
            child.kill('SIGKILL');
          } catch {}
          return;
        }
        const killer = spawn(
          path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe'),
          ['/PID', String(child.pid), '/T', '/F'],
          { windowsHide: true, stdio: 'ignore' },
        );
        killer.once('error', () => child.kill());
        killer.once('exit', (code) => {
          if (code !== 0) child.kill();
        });
        forceStop = setTimeout(() => child.kill(), 1000).unref();
      }, 5000).unref();
    }
    function collect(bytes) {
      const remaining = maxOutputBytes - output.length;
      output = Buffer.concat([output, bytes.subarray(0, Math.max(remaining, 0))]);
      if (bytes.length > remaining) stop('output-limit');
    }
    function cleanUp() {
      clearTimeout(timer);
      clearTimeout(fallback);
      clearTimeout(forceStop);
      signal?.removeEventListener('abort', abort);
    }
    child.stdout.on('data', collect);
    child.stderr.on('data', collect);
    const timer = setTimeout(() => stop('timeout'), timeoutMs);
    const abort = () => stop('cancelled');
    signal?.addEventListener('abort', abort, { once: true });
    if (signal?.aborted) abort();
    child.once('error', (error) => {
      cleanUp();
      reject(error);
    });
    child.once('close', (code) => {
      cleanUp();
      resolve({ status: code === 0 && !reason ? 'passed' : 'failed', exitCode: code, reason, output: output.toString('utf8') });
    });
  });
}

async function exists(target) {
  try {
    await fs.access(target);
    return true;
  } catch {
    return false;
  }
}

async function resolveNpmCli() {
  const execDir = path.dirname(process.execPath);
  const candidates = [
    path.join(execDir, 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    path.join(execDir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
  ];
  for (const candidate of candidates) {
    if (await exists(candidate)) return candidate;
  }
  throw new Error('npm CLI was not found next to the active Node runtime.');
}

/** Detect whether a React/Vite/Next project actually uses TypeScript (tsconfig, .ts/.tsx files, tsc scripts, or typescript dependency). */
export function projectUsesTypeScript(inventory) {
  const files = Array.isArray(inventory?.files) ? inventory.files : [];
  if (
    files.some(
      (file) =>
        /(?:^|\/)tsconfig(?:\.[a-z0-9_-]+)?\.json$/i.test(file.path) ||
        /\.(?:tsx?|mts|cts)$/i.test(file.path),
    )
  ) {
    return true;
  }
  const scripts = inventory?.projectMetadata?.scripts ?? {};
  if (
    /\btsc\b/i.test(String(scripts.typecheck ?? '')) ||
    /\btsc\b/i.test(String(scripts.build ?? ''))
  ) {
    return true;
  }
  const deps = inventory?.projectMetadata?.dependencies ?? {};
  const devDeps = inventory?.projectMetadata?.devDependencies ?? {};
  if (Object.hasOwn(deps, 'typescript') || Object.hasOwn(devDeps, 'typescript')) {
    return true;
  }
  return false;
}

/** Read-only check of whether a React/Vite/Next project's local toolchain dependencies are installed. */
export async function inspectReactDependencies(project) {
  const inventory = await inspectReactProject(project, { editablePaths: [], createPaths: [] });
  const root = inventory.root;
  const isNext = inventory.projectMetadata.framework?.startsWith('nextjs');
  const isCra = inventory.projectMetadata.framework === 'react-cra';
  const usesTypeScript = projectUsesTypeScript(inventory);
  const hasLockfile = inventory.files.some((file) => file.path === 'package-lock.json');
  const installCommand = hasLockfile ? 'npm ci --ignore-scripts' : 'npm install --ignore-scripts';
  const modulesCandidate = path.join(root, 'node_modules');
  let hasNodeModules = false;
  let modules = null;
  try {
    const stat = await fs.lstat(modulesCandidate);
    if (stat.isSymbolicLink()) {
      throw new Error('Linked external dependency tree is unsupported');
    }
    if (stat.isDirectory()) {
      modules = await fs.realpath(modulesCandidate);
      if (!isWithin(root, modules)) {
        throw new Error('Linked external dependency tree is unsupported');
      }
      hasNodeModules = true;
    }
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }
  const missingTools = [];
  if (usesTypeScript && (!modules || !(await exists(path.join(modules, 'typescript', 'bin', 'tsc'))))) {
    missingTools.push('typescript');
  }
  const builderBinary = isNext
    ? path.join('next', 'dist', 'bin', 'next')
    : isCra
      ? path.join('react-scripts', 'bin', 'react-scripts.js')
      : path.join('vite', 'bin', 'vite.js');
  if (!modules || !(await exists(path.join(modules, builderBinary)))) {
    missingTools.push(isNext ? 'next' : isCra ? 'react-scripts' : 'vite');
  }
  return {
    adapter: 'react-vite-v1',
    usesTypeScript,
    hasLockfile,
    hasNodeModules,
    installed: hasNodeModules && missingTools.length === 0,
    missingTools,
    installCommand,
  };
}

/** Install pinned dependencies for an operator-approved React/Vite/Next project using --ignore-scripts. */
export async function installReactDependencies({ project, approved = false, signal } = {}) {
  if (approved !== true) {
    throw new Error('Explicit approval is required before installing project dependencies.');
  }
  const before = await inspectReactDependencies(project);
  const root = await fs.realpath(project);
  const npmCli = await resolveNpmCli();
  const subcommand = before.hasLockfile ? 'ci' : 'install';
  const result = await runBounded(
    process.execPath,
    [npmCli, subcommand, '--ignore-scripts', '--no-audit', '--no-fund'],
    { cwd: root, timeoutMs: 180_000, maxOutputBytes: 256 * 1024, signal, envMode: 'npm' },
  );
  if (result.status !== 'passed') {
    const tail = result.output.trim().split(/\r?\n/).slice(-6).join(' ').slice(0, 400);
    throw new Error(
      `Dependency install (${before.installCommand}) ${result.reason ?? `exited with code ${result.exitCode ?? 'unknown'}`}.${tail ? ` ${tail}` : ''}`,
    );
  }
  const after = await inspectReactDependencies(root);
  if (!after.installed) {
    throw new Error(
      `Dependencies finished installing, but required tools are still missing (${after.missingTools.join(', ')}). Check package.json and package-lock.json.`,
    );
  }
  return { ...after, status: 'installed', output: result.output };
}

const NEXT_PRERENDER_STATIC_EXTS = new Set([
  '.html', '.css', '.js', '.mjs', '.json', '.txt', '.svg',
  '.png', '.jpg', '.jpeg', '.webp', '.avif', '.gif', '.ico', '.woff', '.woff2',
]);

async function copyBoundedTree(srcDir, destDir, stateRoot, { allowedExts = NEXT_PRERENDER_STATIC_EXTS, maxFiles = 600, maxBytes = 64 * 1024 * 1024 } = {}, budget = { files: 0, bytes: 0 }) {
  if (!(await exists(srcDir))) return;
  const walk = async (curSrc, curDest, depth = 0) => {
    if (depth > 16 || budget.files >= maxFiles || budget.bytes >= maxBytes) return;
    const entries = (await fs.readdir(curSrc, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (budget.files >= maxFiles || budget.bytes >= maxBytes) break;
      if (entry.isSymbolicLink()) continue;
      const from = path.join(curSrc, entry.name);
      const to = path.join(curDest, entry.name);
      if (entry.isDirectory()) {
        await walk(from, to, depth + 1);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (allowedExts && !allowedExts.has(ext)) continue;
        const stat = await fs.lstat(from);
        if (stat.size > 12 * 1024 * 1024 || budget.bytes + stat.size > maxBytes) continue;
        const bytes = await readBounded(from, 12 * 1024 * 1024);
        await immutableFile(to, bytes, stateRoot);
        budget.files++;
        budget.bytes += bytes.length;
      }
    }
  };
  await walk(srcDir, destDir);
}

/** Assemble a safe read-only static preview snapshot from Next.js prerendered .next/server HTML + .next/static + public/. */
async function assembleNextPrerenderPreview({ workspace, directory, stateRoot }) {
  const appServerDir = path.join(workspace, '.next', 'server', 'app');
  const pagesServerDir = path.join(workspace, '.next', 'server', 'pages');
  const hasAppIndex = await exists(path.join(appServerDir, 'index.html'));
  const hasPagesIndex = await exists(path.join(pagesServerDir, 'index.html'));
  if (!hasAppIndex && !hasPagesIndex) return null;
  const snapshotDir = await privateDirectory(stateRoot, path.join(directory, 'next-prerender-preview'));
  const budget = { files: 0, bytes: 0 };
  if (hasAppIndex) {
    await copyBoundedTree(appServerDir, snapshotDir, stateRoot, { allowedExts: new Set(['.html']) }, budget);
  }
  if (hasPagesIndex) {
    await copyBoundedTree(pagesServerDir, snapshotDir, stateRoot, { allowedExts: new Set(['.html']) }, budget);
  }
  await copyBoundedTree(
    path.join(workspace, '.next', 'static'),
    path.join(snapshotDir, '_next', 'static'),
    stateRoot,
    { allowedExts: NEXT_PRERENDER_STATIC_EXTS },
    budget,
  );
  await copyBoundedTree(
    path.join(workspace, 'public'),
    snapshotDir,
    stateRoot,
    { allowedExts: NEXT_PRERENDER_STATIC_EXTS },
    budget,
  );
  try {
    const tree = await treeArtifact(snapshotDir);
    if (tree.manifest.some((file) => file.path === 'index.html')) return tree;
  } catch {}
  return null;
}

const CONFIG_AND_LOCK_RE =
  /^(?:package\.json|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|\.ui-workflow\.json|components\.json|(?:ts|js)config(?:\.[a-z0-9_-]+)?\.json|[a-z0-9._-]+\.config\.[a-z]+)$/i;

const DEPENDENCY_HASH_EXTS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.mts',
  '.cts',
  '.jsx',
  '.tsx',
  '.json',
  '.css',
]);

async function safeHashFile(filePath, maxBytes = 4 * 1024 * 1024) {
  try {
    const stat = await fs.lstat(filePath);
    if (stat.isSymbolicLink() || !stat.isFile()) return null;
    if (stat.size > maxBytes) return `oversize:${stat.size}:${Math.trunc(stat.mtimeMs)}`;
    return sha256(await readBounded(filePath, maxBytes));
  } catch {
    return null;
  }
}

async function computeDependencyAndConfigFingerprint({ projectRoot, dependencyRoot, modulesDir }) {
  const hash = createHash('sha256');
  const roots = [
    ['project', projectRoot],
    ...(dependencyRoot !== projectRoot ? [['deps', dependencyRoot]] : []),
  ];
  for (const [label, dir] of roots) {
    const names = (await fs.readdir(dir).catch(() => []))
      .filter((name) => CONFIG_AND_LOCK_RE.test(name))
      .sort();
    for (const name of names) {
      const digest = await safeHashFile(path.join(dir, name));
      if (digest) hash.update(`cfg:${label}:${name}:${digest}\n`);
    }
  }
  for (const metaFile of ['.package-lock.json', '.modules.yaml', '.yarn-state.yml']) {
    const digest = await safeHashFile(path.join(modulesDir, metaFile), 8 * 1024 * 1024);
    if (digest) hash.update(`meta:${metaFile}:${digest}\n`);
  }
  // Recursively fingerprint all installed packages and nested node_modules inside modulesDir.
  const MAX_TOTAL_ENTRIES = 150_000;
  const MAX_HASHED_FILES = 2500;
  const MAX_HASHED_BYTES = 32 * 1024 * 1024;
  const MAX_SINGLE_FILE_BYTES = 128 * 1024;
  const SKIP_DIRS = new Set(['.cache', '.vite', '.turbo']);
  const visitedDirs = new Set();
  const state = { entries: 0, hashedFiles: 0, hashedBytes: 0, truncated: false };

  const walk = async (dir, relBase, depth = 0) => {
    if (state.truncated || depth > 24) return;
    let realDir;
    try {
      realDir = await fs.realpath(dir);
    } catch {
      hash.update(`err:${relBase}\n`);
      return;
    }
    if (!isWithin(dependencyRoot, realDir)) {
      hash.update(`ext:${relBase}:${realDir}\n`);
      return;
    }
    if (visitedDirs.has(realDir)) {
      hash.update(`ref:${relBase}:${path.relative(dependencyRoot, realDir)}\n`);
      return;
    }
    visitedDirs.add(realDir);

    let dirents;
    try {
      dirents = (await fs.readdir(dir, { withFileTypes: true })).sort((a, b) =>
        a.name.localeCompare(b.name),
      );
    } catch {
      hash.update(`unreadable:${relBase}\n`);
      return;
    }

    for (const entry of dirents) {
      if (state.entries >= MAX_TOTAL_ENTRIES) {
        state.truncated = true;
        return;
      }
      if (entry.isDirectory() && SKIP_DIRS.has(entry.name)) continue;
      state.entries++;
      const fullPath = path.join(dir, entry.name);
      const relPath = relBase ? `${relBase}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        hash.update(`d:${relPath}\n`);
        await walk(fullPath, relPath, depth + 1);
      } else if (entry.isSymbolicLink()) {
        let linkTarget = '';
        try {
          linkTarget = await fs.readlink(fullPath);
        } catch {}
        hash.update(`l:${relPath}->${linkTarget}\n`);
        try {
          const targetStat = await fs.stat(fullPath);
          if (targetStat.isDirectory()) {
            await walk(fullPath, relPath, depth + 1);
          } else if (targetStat.isFile()) {
            hash.update(
              `lf:${relPath}:${targetStat.size}:${Math.trunc(targetStat.mtimeMs)}:${Math.trunc(targetStat.ctimeMs)}\n`,
            );
          }
        } catch {
          hash.update(`lbroken:${relPath}\n`);
        }
      } else if (entry.isFile()) {
        let stat;
        try {
          stat = await fs.lstat(fullPath);
        } catch {
          hash.update(`ferr:${relPath}\n`);
          continue;
        }
        const ext = path.extname(entry.name).toLowerCase();
        const isManifest = entry.name === 'package.json';
        let contentHash = '';
        if (
          (isManifest || DEPENDENCY_HASH_EXTS.has(ext)) &&
          stat.size <= MAX_SINGLE_FILE_BYTES &&
          (isManifest ||
            (state.hashedFiles < MAX_HASHED_FILES &&
              state.hashedBytes + stat.size <= MAX_HASHED_BYTES))
        ) {
          try {
            const bytes = await readBounded(fullPath, MAX_SINGLE_FILE_BYTES);
            contentHash = `:${sha256(bytes)}`;
            if (!isManifest) {
              state.hashedFiles++;
              state.hashedBytes += bytes.length;
            }
          } catch {}
        }
        hash.update(
          `f:${relPath}:${stat.size}:${Math.trunc(stat.mtimeMs)}:${Math.trunc(stat.ctimeMs)}:${stat.ino}${contentHash}\n`,
        );
      }
    }
  };

  await walk(modulesDir, '', 0);
  if (state.truncated) return `uncacheable:${randomUUID()}`;
  return hash.digest('hex');
}

export async function checkReactProject({project,dependencyProject=project,stateDir,expectedFingerprint,approved=false,useCache=true,signal}) {
 if(approved!==true)throw new Error('Explicit approval of the trusted project and declared checks is required');
 const checkStartedMs=Date.now();
 const inventory=await inspectReactProject(project,{editablePaths:[],createPaths:[]});
 const fingerprint=sha256(JSON.stringify(inventory.files.map(f=>[f.path,f.sha256])));
 if(expectedFingerprint!==fingerprint)throw new Error('Check source changed after approval');
 const scripts=inventory.projectMetadata.scripts;
 const isNext=inventory.projectMetadata.framework?.startsWith('nextjs');
 const isCra=inventory.projectMetadata.framework==='react-cra';
 const nextOutputMode=inventory.projectMetadata.detectedModules?.nextjs?.outputMode??null;
 const buildCmd=String(scripts.build??'').trim();
 const hasForbiddenShell=/[;|`$<>]/.test(buildCmd);
 const validBuild=!hasForbiddenShell&&(isNext
   ?/^(?:npx\s+)?next\s+build(?:\s+--[a-zA-Z0-9_-]+(?:=[a-zA-Z0-9._-]+)?)*$/.test(buildCmd)
   :isCra
     ?/^(?:(?:npx\s+)?tsc(?:\s+(?:-b|--noEmit))?\s*&&\s*)?(?:npx\s+)?react-scripts\s+build(?:\s+--[a-zA-Z0-9_-]+(?:=[a-zA-Z0-9._-]+)?)*$/.test(buildCmd)
     :/^(?:(?:npx\s+)?tsc(?:\s+(?:-b|--noEmit))?\s*&&\s*)?(?:npx\s+)?vite\s+build(?:\s+--[a-zA-Z0-9_-]+(?:=[a-zA-Z0-9._-]+)?)*$/.test(buildCmd));
 const validTypecheck=!scripts.typecheck||(/^tsc\s+--noEmit\b/.test(scripts.typecheck)&&!/[;|&`$<>]/.test(scripts.typecheck));
 if(!validBuild||!validTypecheck||Object.keys(scripts).some(k=>/^(pre|post)(build|typecheck)$/.test(k)))throw new Error('Only reviewed Vite/CRA/Next.js build and tsc --noEmit scripts without lifecycle hooks are supported');
 const dependencyRoot=await fs.realpath(dependencyProject);
 const lockEntry=inventory.files.find(f=>f.path==='package-lock.json');
 const sourceLock=lockEntry?.sha256??null;
 if(sourceLock&&sha256(await readBounded(path.join(dependencyRoot,'package-lock.json'),2*1024*1024))!==sourceLock)throw new Error('Dependency lock does not match the checked project');
 const installCommand=sourceLock?'npm ci --ignore-scripts':'npm install --ignore-scripts';
 const modulesPath=path.join(dependencyRoot,'node_modules');
 if(!(await exists(modulesPath))){
  throw Object.assign(new Error(`Project dependencies are not installed in node_modules. Install dependencies in Studio or run "${installCommand}" in the project folder.`),{code:'DEPENDENCIES_MISSING'});
 }
 const modules=await fs.realpath(modulesPath);
 if(!isWithin(dependencyRoot,modules))throw new Error('Linked external dependency tree is unsupported');
 const usesTypeScript=projectUsesTypeScript(inventory);
 const compiler=path.join(modules,'typescript','bin','tsc');
 const hasCompiler=usesTypeScript&&(await exists(compiler));
 const builder=isNext?path.join(modules,'next','dist','bin','next'):isCra?path.join(modules,'react-scripts','bin','react-scripts.js'):path.join(modules,'vite','bin','vite.js');
 const missingTools=[];
 if(usesTypeScript&&!hasCompiler)missingTools.push('typescript');
 if(!(await exists(builder)))missingTools.push(isNext?'next':isCra?'react-scripts':'vite');
 if(missingTools.length){
  throw Object.assign(new Error(`Project dependencies are missing (${missingTools.join(', ')}). Install dependencies in Studio or run "${installCommand}" in the project folder.`),{code:'DEPENDENCIES_MISSING'});
 }
 const dependencyFingerprint=await computeDependencyAndConfigFingerprint({projectRoot:inventory.root,dependencyRoot,modulesDir:modules,inventory});
 const tools={node:process.version,compiler:hasCompiler?sha256(await readBounded(compiler)):null,builder:sha256(await readBounded(builder)),lockfile:sourceLock,dependencies:dependencyFingerprint};
 const root=await physicalPath(stateDir);
 if(isWithin(inventory.root,root))throw new Error('Check state must be outside source');
 await fs.mkdir(root,{recursive:true});
 const cacheKey=sha256(JSON.stringify({version:1,sourceFingerprint:fingerprint,tools,isNext,nextOutputMode,usesTypeScript}));
 const cacheIndexPath=path.join(root,'check-cache',cacheKey+'.json');
 if(useCache&&!signal?.aborted){
  try{
   const entry=await readJson(cacheIndexPath);
   if(entry?.reportPath&&isWithin(root,entry.reportPath)){
    const cached=await readJson(entry.reportPath);
    const sameTools=JSON.stringify(cached?.tools)===JSON.stringify(tools);
    const builtOk=!cached?.built||(await verifyArtifact(cached.built,root).catch(()=>false));
    if(cached?.version===1&&cached.sourceFingerprint===fingerprint&&sameTools&&builtOk){
     return {...cached,reportPath:entry.reportPath,cacheHit:true,totalDurationMs:Date.now()-checkStartedMs};
    }
   }
  }catch{}
 }
 const directory=await privateDirectory(root,path.join(root,'checks',randomUUID())),workspace=await privateDirectory(root,path.join(directory,'workspace'));
 if(isWithin(inventory.root,directory)||isWithin(directory,inventory.root))throw new Error('Check workspace must be separate from source');
 for(const file of inventory.files){const bytes=await readBounded(path.join(inventory.root,file.path),12*1024*1024);if(sha256(bytes)!==file.sha256)throw new Error('Source changed while copying check workspace');await immutableFile(path.join(workspace,file.path),bytes,root);}
 // The only linked path is task-owned dependency reuse. It is removed after execution and never exported.
 const link=path.join(workspace,'node_modules');await fs.symlink(modules,link,process.platform==='win32'?'junction':'dir');
 const startedAt=new Date().toISOString();let results;
 const steps=hasCompiler
  ?[['typecheck',compiler,['--noEmit','--project',workspace]],['build',builder,isCra?['build']:['build',workspace]]]
  :[['build',builder,isCra?['build']:['build',workspace]]];
 try{
  results=[];
  for(const [name,entry,args] of steps){
   if(signal?.aborted){results.push({name,status:'failed',reason:'cancelled',durationMs:0});break;}
   // Fast-path latency optimization: skip slow Vite/Next build when TypeScript typecheck already failed.
   if(name==='build'&&results.some(r=>r.name==='typecheck'&&r.status==='failed')){
    results.push({name:'build',status:'not-run',exitCode:null,reason:'skipped-after-typecheck-failure',output:'',durationMs:0});
    break;
   }
   const stepStart=Date.now();
   let outcome=await runBounded(process.execPath,[entry,...args],{cwd:workspace,signal});
   // Next.js 16 defaults to Turbopack, which refuses symlinked node_modules outside its workspace root;
   // retry once with --webpack inside the isolated check workspace so real Next.js 16 projects build cleanly.
   if(
    isNext&&
    name==='build'&&
    outcome.status==='failed'&&
    !outcome.reason&&
    /Turbopack build failed|files outside of the workspace root|Could not find the Next\.js package/i.test(outcome.output??'')
   ){
    const fallbackOutcome=await runBounded(process.execPath,[entry,'build','--webpack',workspace],{cwd:workspace,signal});
    if(fallbackOutcome.status==='passed'||fallbackOutcome.reason){
     outcome=fallbackOutcome;
    }else{
     outcome={...fallbackOutcome,output:`${outcome.output}\n\n[webpack fallback]\n${fallbackOutcome.output}`.slice(0,128*1024)};
    }
   }
   results.push({name,...outcome,durationMs:Date.now()-stepStart});
   if(results.at(-1).reason)break;
  }
 }finally{await fs.unlink(link);}
 const after=await inspectReactProject(project,{editablePaths:[],createPaths:[]});
 if(sha256(JSON.stringify(after.files.map(f=>[f.path,f.sha256])))!==fingerprint)throw new Error('Source changed during checks; results are stale');
 const build=results.find(r=>r.name==='build');
 let built=null;
 let preview={status:'unavailable',reason:'A successful build is required for browser preview.'};
 if(build?.status==='passed'){
  const outDir=path.join(workspace,isNext?'out':isCra?'build':'dist');
  try{
   const tree=await treeArtifact(outDir);
   if(tree.manifest.some(file=>file.path==='index.html'))built=tree;
  }catch{}
  if(built){
   preview={status:'available',mode:isNext?'static-export':'vite-dist',...(isNext?{outputMode:nextOutputMode}:{})};
  }else if(isNext){
   const prerendered=await assembleNextPrerenderPreview({workspace,directory,stateRoot:root});
   if(prerendered){
    built=prerendered;
    preview={
     status:'available',
     mode:'prerendered-next',
     outputMode:nextOutputMode,
     note:'Captured from prerendered Next.js build output (.next/server + _next/static). Dynamic server/API routes are not executed; use --url with a running local dev server or output: "export" for interactive SSR routes.',
    };
   }else{
    preview={
     status:'unavailable',
     mode:'dynamic-server-only',
     outputMode:nextOutputMode,
     reason:'Next.js built successfully. Browser preview requires a static export (output: "export") with out/index.html or prerendered .next/server HTML.',
     remediation:'Run your local dev server (e.g. `npm run dev`) and audit with `ui-workflow audit --url http://127.0.0.1:3000`, or configure `output: "export"` in next.config.*.',
    };
   }
  }else{
   preview={status:'unavailable',mode:'missing-dist',reason:'The Vite build did not produce dist/index.html for browser preview.'};
  }
 }
 const report={version:1,sourceFingerprint:fingerprint,startedAt,finishedAt:new Date().toISOString(),totalDurationMs:Date.now()-checkStartedMs,cacheHit:false,tools,results,status:results.length===steps.length&&results.every(r=>r.status==='passed')?'passed':'failed',built,preview,limitations:['Trusted local execution only; no hostile-code isolation','No browser, accessibility or visual verdict','Pinned lock and local dependencies are operator-trusted; no network isolation claimed']};
 const artifact=await jsonArtifact(path.join(directory,'report.json'),report,root);
 if(useCache&&report.status==='passed'&&!results.some(r=>r.reason==='cancelled'||r.reason==='timeout')){
  try{
   await privateDirectory(root,path.dirname(cacheIndexPath));
   const tmpCache=cacheIndexPath+'.'+randomUUID()+'.tmp';
   await fs.writeFile(tmpCache,JSON.stringify({reportPath:artifact.path,sourceFingerprint:fingerprint,cachedAt:Date.now()}),{flag:'wx',mode:0o600});
   await fs.rename(tmpCache,cacheIndexPath);
  }catch{}
 }
 return {...report,reportPath:artifact.path};
}

if(process.argv[1]===fileURLToPath(import.meta.url)){
 try{const input=JSON.parse(await readBounded(process.argv[2]));const result=await checkReactProject(input);console.log(JSON.stringify(result,null,2));if(result.status!=='passed')process.exitCode=1;}catch(error){console.error(error.message);process.exitCode=1;}
}
