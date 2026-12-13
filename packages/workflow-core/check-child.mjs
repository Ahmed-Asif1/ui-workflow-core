/** Task-owned subprocess guardian and decoupled runner seam. End child tree if its orchestration owner disappears. */
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export function createLocalCheckRunner({ spawnImpl = spawn } = {}) {
  return {
    kind: 'local-child-process',
    async run(executable, args = [], { cwd = process.cwd(), env = process.env, signal } = {}) {
      return await new Promise((resolve, reject) => {
        const child = spawnImpl(executable, args, {
          cwd,
          env,
          windowsHide: true,
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let stdout = '';
        let stderr = '';
        child.stdout?.on('data', (chunk) => {
          stdout += chunk.toString('utf8');
        });
        child.stderr?.on('data', (chunk) => {
          stderr += chunk.toString('utf8');
        });
        const onAbort = () => {
          try {
            child.kill('SIGTERM');
          } catch {}
        };
        signal?.addEventListener('abort', onAbort, { once: true });
        child.once('error', (error) => {
          signal?.removeEventListener('abort', onAbort);
          reject(error);
        });
        child.once('close', (code) => {
          signal?.removeEventListener('abort', onAbort);
          resolve({ code: code ?? 1, stdout, stderr });
        });
      });
    },
  };
}

function runGuardianProcess() {
  const [owner, executable, ...args] = process.argv.slice(2);
  const child = spawn(executable, args, {
    cwd: process.cwd(),
    env: process.env,
    windowsHide: true,
    detached: process.platform !== 'win32',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  // Keep the orchestrator's report handles inside the guardian, including during forced cancellation.
  child.stdout.pipe(process.stdout, { end: false });
  child.stderr.pipe(process.stderr, { end: false });

  let stopping = false;
  function stop() {
    if (stopping || !child.pid || child.exitCode !== null || child.signalCode !== null) return;
    stopping = true;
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
      path.join(process.env.SystemRoot, 'System32', 'taskkill.exe'),
      ['/PID', String(child.pid), '/T', '/F'],
      { windowsHide: true, stdio: 'ignore' },
    );
    killer.once('error', () => child.kill());
    killer.once('exit', (code) => {
      if (code !== 0) child.kill();
    });
  }

  const timer = setInterval(() => {
    try {
      process.kill(Number(owner), 0);
    } catch {
      stop();
    }
  }, 250);
  process.on('message', (message) => {
    if (message === 'stop') stop();
  });
  process.on('disconnect', stop);
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
  child.once('close', (code) => {
    clearInterval(timer);
    if (process.connected) process.disconnect();
    process.exitCode = code ?? 1;
  });
  child.once('error', () => {
    process.exitCode = 1;
  });
}

if (
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
) {
  runGuardianProcess();
}
