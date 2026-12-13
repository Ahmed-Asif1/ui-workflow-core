/** Same-user Studio discovery, not an MCP transport or a workflow capability. */
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import {
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
  timingSafeEqual,
  generateKeyPairSync,
  sign,
} from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { physicalPath } from './run-files.mjs';
import { toolIdentity } from './run-spec.mjs';

const execute = promisify(execFile);
const route = '/.studio/authority';
const fail = (code, message) => Object.assign(new Error(message), { code });
const hash = (value) => createHash('sha256').update(value).digest('hex');
const verifiedRuntimes = new Map();
const serviceFileHashes = new Map();
const proof = (secret, ...parts) =>
  createHmac('sha256', secret).update(JSON.stringify(parts)).digest('hex');
function equal(a, b) {
  return (
    typeof a === 'string' &&
    /^[a-f0-9]{64}$/.test(a) &&
    timingSafeEqual(Buffer.from(a), Buffer.from(b))
  );
}
function alive(record) {
  if (record.hostname !== os.hostname()) return true;
  try {
    process.kill(record.pid, 0);
    return true;
  } catch (error) {
    return error.code !== 'ESRCH';
  }
}
function loopback(origin) {
  const url = new URL(origin);
  if (
    url.protocol !== 'http:' ||
    url.hostname !== '127.0.0.1' ||
    !url.port ||
    url.origin !== origin
  )
    throw fail('STUDIO_AUTHORITY_INVALID', 'Studio discovery requires an exact loopback origin.');
  return url;
}
async function privateRuntime(stateDir, create) {
  const root = await physicalPath(stateDir),
    directory = path.join(root, 'studio-runtime');
  if (create) await fs.mkdir(root, { recursive: true, mode: 0o700 });
  let created = false;
  if (create) {
    try {
      await fs.mkdir(directory, { mode: 0o700 });
      created = true;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
  }
  let stat;
  try {
    stat = await fs.lstat(directory);
  } catch (error) {
    if (!create && error.code === 'ENOENT') return null;
    throw error;
  }
  if (!stat.isDirectory() || stat.isSymbolicLink())
    throw fail('STUDIO_AUTHORITY_PRIVATE', 'Studio runtime must be a private regular directory.');
  if (process.platform === 'win32') {
    const aclFingerprint = async () => {
      const rootStat = await fs.lstat(root);
      const dirStat = await fs.lstat(directory);
      return `${rootStat.ino}:${rootStat.ctimeMs}|${dirStat.ino}:${dirStat.ctimeMs}`;
    };
    const beforeFingerprint = !created ? await aclFingerprint().catch(() => null) : null;
    if (beforeFingerprint && verifiedRuntimes.get(directory) === beforeFingerprint) {
      // Verified ACL metadata for parent, runtime directory and existing runtime files is unchanged.
    } else {
      // Only this new directory is modified. Existing directories must pass the same audit.
      const script = `$ErrorActionPreference='Stop';
        $p=$env:STUDIO_AUTHORITY_DIRECTORY;
        $identity=[System.Security.Principal.WindowsIdentity]::GetCurrent();
        $sid=$identity.User;
        $owners=@($sid.Value);
        if($identity.Owner -and $identity.Owner.Value -notin $owners) { $owners += $identity.Owner.Value };
        foreach($group in $identity.Groups) {
          if($group.Value -eq 'S-1-5-32-544' -and $group.Value -notin $owners) { $owners += $group.Value }
        };
        $parent=[System.IO.Directory]::GetAccessControl([System.IO.Directory]::GetParent($p).FullName);
        if($parent.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $owners) { throw 'Runtime parent must belong to the current user' };
        $allowed=@($sid.Value,'S-1-5-18');
        if($identity.Owner -and $identity.Owner.Value -notin $allowed) { $allowed += $identity.Owner.Value };
        $sandboxRules=@();
        foreach($rule in $parent.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])) {
          if($rule.AccessControlType -eq 'Deny') { throw 'Runtime parent has unsupported deny rules; preserve its ACL and launch from the owner session' };
          $id=$rule.IdentityReference.Value;
          if($rule.AccessControlType -eq 'Allow' -and [int]$rule.InheritanceFlags -eq 3 -and ([int]$rule.PropagationFlags -band 1) -eq 0 -and $id -match '^S-1-15-[23]-(?:[0-9]+-){7,}[0-9]+$') {
            $allowed += $id; $sandboxRules += $rule
          }
        };
        if($env:STUDIO_AUTHORITY_CREATED -eq '1') {
          $acl=[System.Security.AccessControl.DirectorySecurity]::new();
          $acl.SetAccessRuleProtection($true,$false);
          foreach($id in @($sid.Value,'S-1-5-18')) {
            $rule=[System.Security.AccessControl.FileSystemAccessRule]::new(
              [System.Security.Principal.SecurityIdentifier]::new($id),'FullControl',
              'ContainerInherit,ObjectInherit','None','Allow'); $acl.AddAccessRule($rule);
          };
          if($identity.Owner -and $identity.Owner.Value -notin @($sid.Value,'S-1-5-18')) {
            $rule=[System.Security.AccessControl.FileSystemAccessRule]::new(
              $identity.Owner,'FullControl','ContainerInherit,ObjectInherit','None','Allow');
            $acl.AddAccessRule($rule);
          };
          foreach($source in $sandboxRules) {
            $rule=[System.Security.AccessControl.FileSystemAccessRule]::new($source.IdentityReference,$source.FileSystemRights,'ContainerInherit,ObjectInherit','None','Allow');
            $acl.AddAccessRule($rule);
          };
          [System.IO.Directory]::SetAccessControl($p,$acl);
          try {
            $ownerAcl=[System.IO.Directory]::GetAccessControl($p);
            if($ownerAcl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $sid.Value) {
              $ownerAcl.SetOwner($sid);
              [System.IO.Directory]::SetAccessControl($p,$ownerAcl);
            }
          } catch {};
        };
        foreach($name in @('','authority.sqlite','authority.sqlite-journal','authority.sqlite-wal','authority.sqlite-shm','clients.sqlite','clients.sqlite-journal','clients.sqlite-wal','clients.sqlite-shm')) {
          if($name -eq '') { $acl=[System.IO.Directory]::GetAccessControl($p); if(!$acl.AreAccessRulesProtected) { throw 'Private runtime inheritance is invalid' } }
          else { $file=[System.IO.Path]::Combine($p,$name); if(![System.IO.File]::Exists($file)) { continue }; $acl=[System.IO.File]::GetAccessControl($file) };
          if($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $owners) { throw 'Private runtime owner is invalid' };
          foreach($rule in $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])) {
            $ruleId=$rule.IdentityReference.Value;
            if($rule.AccessControlType -eq 'Allow' -and $ruleId -notin $allowed -and $ruleId -notin $owners) { throw 'Private runtime permits another identity' }
            if($rule.AccessControlType -eq 'Allow' -and $ruleId -notin @($sid.Value,'S-1-5-18') -and $ruleId -notin $owners) {
              $permitted=[long]0;
              foreach($source in $sandboxRules) { if($source.IdentityReference.Value -eq $ruleId) { $permitted=$permitted -bor [long]$source.FileSystemRights } };
              if(([long]$rule.FileSystemRights -band (-bnot $permitted)) -ne 0) { throw 'Runtime sandbox rights exceed its parent grant' }
            }
          }
        };
        Write-Output 'private';`;
      try {
        const result = await execute(
          'powershell.exe',
          ['-NoProfile', '-NonInteractive', '-Command', script],
          {
            windowsHide: true,
            timeout: 30000,
            maxBuffer: 65536,
            env: {
              ...process.env,
              STUDIO_AUTHORITY_DIRECTORY: directory,
              STUDIO_AUTHORITY_CREATED: created ? '1' : '0',
            },
          },
        );
        if (result.stdout.trim().split(/\r?\n/).pop()?.trim() !== 'private') throw Error();
        const afterFingerprint = await aclFingerprint().catch(() => null);
        if (afterFingerprint) verifiedRuntimes.set(directory, afterFingerprint);
      } catch (error) {
        if (created) await fs.rm(directory, { recursive: true, force: true }).catch(() => {});
        verifiedRuntimes.delete(directory);
        throw Object.assign(
          fail(
            'STUDIO_AUTHORITY_PRIVATE',
            'Studio runtime per-user ACL protection could not be verified.',
          ),
          {
            cause: new Error(
              error.stderr?.trim() || error.message || 'Unexpected ACL audit output',
            ),
          },
        );
      }
    }
  } else if (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0) {
    throw fail(
      'STUDIO_AUTHORITY_PRIVATE',
      'Studio runtime requires current-user ownership and mode 0700.',
    );
  }
  const file = path.join(directory, 'authority.sqlite');
  for (const candidate of [file, file + '-journal', file + '-wal', file + '-shm'])
    try {
      const entry = await fs.lstat(candidate);
      if (
        !entry.isFile() ||
        entry.isSymbolicLink() ||
        (process.platform !== 'win32' &&
          (entry.uid !== process.getuid() || (entry.mode & 0o077) !== 0))
      )
        throw fail(
          'STUDIO_AUTHORITY_PRIVATE',
          'Studio runtime database must be a private regular file.',
        );
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  return { root, directory, file };
}
function open(file, readOnly = false) {
  const db = new DatabaseSync(file, { readOnly });
  try {
    db.exec('PRAGMA busy_timeout=3000;');
    if (!readOnly) {
      db.exec('PRAGMA synchronous=FULL;');
      if (db.prepare('PRAGMA user_version').get().user_version > 1)
        throw Error('Newer runtime schema');
      db.exec(
        'CREATE TABLE IF NOT EXISTS authority (id INTEGER PRIMARY KEY CHECK(id=1), record TEXT NOT NULL); PRAGMA user_version=1;',
      );
    } else if (db.prepare('PRAGMA user_version').get().user_version !== 1)
      throw Error('Unsupported runtime schema');
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}
function read(db) {
  const row = db.prepare('SELECT record FROM authority WHERE id=1').get();
  if (!row) return null;
  if (row.record.length > 8192) throw Error('Oversized runtime descriptor');
  const record = JSON.parse(row.record);
  if (
    !Number.isSafeInteger(record.pid) ||
    record.pid < 1 ||
    typeof record.hostname !== 'string' ||
    !/^[a-f0-9]{64}$/.test(record.secret) ||
    typeof record.instanceId !== 'string' ||
    !/^[a-f0-9]{64}$/.test(record.stateId) ||
    record.protocolVersion !== 1 ||
    typeof record.engineIdentity !== 'string'
  )
    throw fail(
      'STUDIO_AUTHORITY_INVALID',
      'Studio runtime descriptor is invalid; preserve it for recovery.',
    );
  return record;
}
export async function studioServiceIdentity(core = path.dirname(fileURLToPath(import.meta.url))) {
  const names = (await fs.readdir(core)).filter((name) => name.endsWith('.mjs'));
  try {
    names.push(
      ...(await fs.readdir(path.join(core, 'providers')))
        .filter((name) => name.endsWith('.mjs'))
        .map((name) => 'providers/' + name),
    );
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  for (const name of ['package.json', 'package-lock.json']) {
    try {
      await fs.access(path.join(core, name));
      names.push(name);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
  const sources = await Promise.all(
    names.sort().map(async (name) => {
      const full = path.join(core, name);
      const stat = await fs.stat(full);
      const cached = serviceFileHashes.get(full);
      if (cached && cached.size === stat.size && cached.mtimeMs === stat.mtimeMs) {
        return [name, cached.digest];
      }
      const digest = hash(await fs.readFile(full));
      serviceFileHashes.set(full, { size: stat.size, mtimeMs: stat.mtimeMs, digest });
      return [name, digest];
    }),
  );
  return hash(
    JSON.stringify({
      sources,
      node: process.versions.node,
      platform: process.platform,
      arch: process.arch,
    }),
  );
}
async function identities(root) {
  const stateId = hash(process.platform === 'win32' ? root.toLowerCase() : root);
  return {
    stateId,
    engineIdentity: hash(JSON.stringify(await toolIdentity())),
    serviceIdentity: await studioServiceIdentity(),
    protocolVersion: 1,
  };
}
function visible(record) {
  const {
    stateId,
    instanceId,
    pid,
    startedAt,
    protocolVersion,
    engineIdentity,
    serviceIdentity,
    origin,
    clientPublicKey,
  } = record;
  return {
    stateId,
    instanceId,
    pid,
    startedAt,
    protocolVersion,
    engineIdentity,
    serviceIdentity,
    origin,
    clientPublicKey,
    ready: true,
  };
}
function transaction(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}
async function refuseLegacyOwner(root) {
  const file = path.join(root, 'ledger.sqlite');
  try {
    await fs.access(file);
  } catch (error) {
    if (error.code === 'ENOENT') return;
    throw error;
  }
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    db.exec('PRAGMA busy_timeout=3000');
    if (!db.prepare("SELECT name FROM sqlite_master WHERE name='dispatcher_ownership'").get())
      return;
    const previous = db.prepare('SELECT pid,hostname FROM dispatcher_ownership WHERE id=1').get();
    if (previous && alive(previous))
      throw fail(
        'STUDIO_AUTHORITY_BUSY',
        'An earlier Studio dispatcher is active. Inspect that service before restarting.',
      );
  } finally {
    db.close();
  }
}

export async function claimStudioAuthority({ stateDir }) {
  const runtime = await privateRuntime(stateDir, true);
  // Create with exclusive mode before SQLite opens it; the directory protects Windows children.
  try {
    await fs.writeFile(runtime.file, '', { flag: 'wx', mode: 0o600 });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  const identity = await identities(runtime.root),
    db = open(runtime.file);
  const clientKeys = generateKeyPairSync('ed25519');
  const record = {
    ...identity,
    instanceId: randomUUID(),
    pid: process.pid,
    hostname: os.hostname(),
    startedAt: new Date().toISOString(),
    origin: null,
    secret: randomBytes(32).toString('hex'),
    clientPublicKey: clientKeys.publicKey
      .export({ type: 'spki', format: 'der' })
      .toString('base64'),
  };
  try {
    transaction(db, () => {
      const previous = read(db);
      if (previous && alive(previous))
        throw fail(
          'STUDIO_AUTHORITY_BUSY',
          'A Studio authority is already active; attach or inspect it before restarting.',
        );
      db.prepare('INSERT OR REPLACE INTO authority VALUES(1,?)').run(JSON.stringify(record));
    });
  } catch (error) {
    db.close();
    throw error;
  }
  let closed = false,
    controlHandler = null;
  const lease = {
    clientIdentity: {
      stateId: record.stateId,
      instanceId: record.instanceId,
      clientPublicKey: record.clientPublicKey,
    },
    setControlHandler(handler) {
      controlHandler = handler;
    },
    signClientChallenge(message) {
      return sign(null, Buffer.from(message), clientKeys.privateKey).toString('base64');
    },
    async publish(origin) {
      loopback(origin);
      if (closed) throw Error('Studio authority is closed');
      transaction(db, () => {
        if (read(db)?.instanceId !== record.instanceId)
          throw Error('Studio authority ownership changed');
        record.origin = origin;
        db.prepare('UPDATE authority SET record=? WHERE id=1').run(JSON.stringify(record));
      });
      return visible(record);
    },
    handle(req, res) {
      if (new URL(req.url, record.origin).pathname !== route) return false;
      const nonce = req.headers['x-studio-nonce'];
      const action = req.headers['x-studio-action'];
      if (
        !closed &&
        req.method === 'POST' &&
        req.url === route &&
        record.origin &&
        req.headers.host === new URL(record.origin).host &&
        !req.headers.origin &&
        req.headers['x-studio-instance'] === record.instanceId &&
        (action === 'drain' || action === 'stop') &&
        typeof nonce === 'string' &&
        /^[a-f0-9]{64}$/.test(nonce) &&
        equal(
          req.headers['x-studio-proof'],
          proof(record.secret, 'control:' + action, record.instanceId, nonce),
        )
      ) {
        const result = {
          status: action === 'stop' ? 'stopping' : 'draining',
          instanceId: record.instanceId,
        };
        res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        res.end(
          JSON.stringify({
            result,
            proof: proof(record.secret, 'control-response:' + action, nonce, result),
          }),
        );
        controlHandler?.(action);
        return true;
      }
      if (
        closed ||
        req.method !== 'GET' ||
        req.url !== route ||
        !record.origin ||
        req.headers.host !== new URL(record.origin).host ||
        req.headers.origin ||
        req.headers['x-studio-instance'] !== record.instanceId ||
        typeof nonce !== 'string' ||
        !/^[a-f0-9]{64}$/.test(nonce) ||
        !equal(
          req.headers['x-studio-proof'],
          proof(record.secret, 'request', record.instanceId, nonce),
        )
      ) {
        res.writeHead(403, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        res.end('{"error":"Local authority authentication required"}');
        return true;
      }
      const status = visible(record);
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify({ status, proof: proof(record.secret, 'response', nonce, status) }));
      return true;
    },
    async close() {
      if (closed) return;
      closed = true;
      try {
        transaction(db, () => {
          if (read(db)?.instanceId === record.instanceId)
            db.exec('DELETE FROM authority WHERE id=1');
        });
      } finally {
        db.close();
      }
    },
  };
  try {
    await refuseLegacyOwner(runtime.root);
  } catch (error) {
    await lease.close();
    throw error;
  }
  return lease;
}

export async function discoverStudioAuthority({ stateDir, allowIncompatible = false }) {
  const runtime = await privateRuntime(stateDir, false);
  if (!runtime) return null;
  let db;
  try {
    db = open(runtime.file, true);
  } catch (error) {
    if (error.code === 'ERR_SQLITE_ERROR' && !(await fs.stat(runtime.file).catch(() => null)))
      return null;
    throw error;
  }
  let record;
  try {
    record = read(db);
  } finally {
    db.close();
  }
  if (!record) return null;
  if (!alive(record)) {
    try {
      const writable = open(runtime.file, false);
      try {
        transaction(writable, () => {
          const current = read(writable);
          if (current && current.instanceId === record.instanceId && !alive(current)) {
            writable.exec('DELETE FROM authority WHERE id=1');
          }
        });
      } finally {
        writable.close();
      }
    } catch {
      // Best-effort cleanup of dead owner record; discovery remains null.
    }
    return null;
  }
  const expected = await identities(runtime.root);
  if (
    record.stateId !== expected.stateId ||
    (!allowIncompatible &&
      (record.engineIdentity !== expected.engineIdentity ||
        record.serviceIdentity !== expected.serviceIdentity ||
        record.protocolVersion !== expected.protocolVersion))
  )
    throw Object.assign(
      fail(
        'STUDIO_AUTHORITY_INCOMPATIBLE',
        'The active Studio authority has a different engine or protocol version. Run `npm run studio -- --restart` (or stop the running Studio terminal and run `npm run studio`), then reload your client.',
      ),
      { recoveryCommand: 'npm run studio -- --restart' },
    );
  if (record.hostname !== os.hostname() || !record.origin)
    throw Object.assign(
      fail(
        'STUDIO_AUTHORITY_UNAVAILABLE',
        'An advertised Studio authority is not ready locally. Check status with `npm run studio -- --status` or restart with `npm run studio -- --restart`.',
      ),
      { recoveryCommand: 'npm run studio -- --restart' },
    );
  loopback(record.origin);
  const nonce = randomBytes(32).toString('hex');
  try {
    const payload = await new Promise((resolve, reject) => {
      const request = http.get(
        record.origin + route,
        {
          agent: false,
          headers: {
            'x-studio-instance': record.instanceId,
            'x-studio-nonce': nonce,
            'x-studio-proof': proof(record.secret, 'request', record.instanceId, nonce),
          },
        },
        (response) => {
          let bytes = 0;
          const chunks = [];
          response.on('data', (chunk) => {
            bytes += chunk.length;
            if (bytes > 8192) request.destroy(Error('Oversized authority response'));
            else chunks.push(chunk);
          });
          response.on('error', reject);
          response.on('end', () => {
            try {
              if (response.statusCode !== 200) throw Error('Authority refused authentication');
              resolve(JSON.parse(Buffer.concat(chunks)));
            } catch (error) {
              reject(error);
            }
          });
        },
      );
      const timer = setTimeout(() => request.destroy(Error('Authority discovery deadline')), 3000);
      request.once('close', () => clearTimeout(timer));
      request.once('error', reject);
    });
    if (
      JSON.stringify(payload.status) !== JSON.stringify(visible(record)) ||
      !equal(payload.proof, proof(record.secret, 'response', nonce, payload.status))
    )
      throw Error('Authority proof mismatch');
    return payload.status;
  } catch {
    throw fail(
      'STUDIO_AUTHORITY_UNAVAILABLE',
      'The advertised Studio authority could not be authenticated or reached. No replacement was started.',
    );
  }
}

export async function controlStudioAuthority({ stateDir, action = 'status' }) {
  if (action === 'status') {
    const active = await discoverStudioAuthority({ stateDir });
    return { status: active ? 'running' : 'stopped', authority: active };
  }
  if (action !== 'drain' && action !== 'stop') {
    throw Error('Unsupported Studio authority action');
  }
  const active = await discoverStudioAuthority({ stateDir, allowIncompatible: true });
  if (!active) return { status: 'stopped', authority: null };
  const runtime = await privateRuntime(stateDir, false);
  const db = open(runtime.file, true);
  let record;
  try {
    record = read(db);
  } finally {
    db.close();
  }
  if (!record || record.instanceId !== active.instanceId) {
    return { status: 'stopped', authority: null };
  }
  const nonce = randomBytes(32).toString('hex');
  const payload = await new Promise((resolve, reject) => {
    const request = http.request(
      record.origin + route,
      {
        method: 'POST',
        agent: false,
        headers: {
          'x-studio-action': action,
          'x-studio-instance': record.instanceId,
          'x-studio-nonce': nonce,
          'x-studio-proof': proof(record.secret, 'control:' + action, record.instanceId, nonce),
        },
      },
      (response) => {
        let bytes = 0;
        const chunks = [];
        response.on('data', (chunk) => {
          bytes += chunk.length;
          if (bytes > 8192) request.destroy(Error('Oversized authority response'));
          else chunks.push(chunk);
        });
        response.on('error', reject);
        response.on('end', () => {
          try {
            if (response.statusCode !== 200) throw Error('Authority refused control request');
            resolve(JSON.parse(Buffer.concat(chunks)));
          } catch (error) {
            reject(error);
          }
        });
      },
    );
    const timer = setTimeout(() => request.destroy(Error('Authority control deadline')), 3000);
    request.once('close', () => clearTimeout(timer));
    request.once('error', reject);
    request.end();
  });
  if (
    !payload?.result ||
    !equal(payload.proof, proof(record.secret, 'control-response:' + action, nonce, payload.result))
  ) {
    throw Error('Authority control proof mismatch');
  }
  return { ...payload.result, origin: record.origin, pid: record.pid };
}
