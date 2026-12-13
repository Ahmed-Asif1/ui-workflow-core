/** SQLite adapter: short transactions and one local orchestration owner. */
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { randomUUID } from 'node:crypto';
import { physicalPath } from './run-files.mjs';

export const MIN_DURABLE_NODE_VERSION = '22.13.0';

function parseSemver(version) {
  const parts = String(version ?? '')
    .replace(/^v/i, '')
    .split('.')
    .map((n) => Number.parseInt(n, 10));
  return [parts[0] || 0, parts[1] || 0, parts[2] || 0];
}

export function isMinimumNodeVersion(nodeVersion = process.versions.node, minVersion = MIN_DURABLE_NODE_VERSION) {
  const [maj, min, pat] = parseSemver(nodeVersion);
  const [reqMaj, reqMin, reqPat] = parseSemver(minVersion);
  if (maj !== reqMaj) return maj > reqMaj;
  if (min !== reqMin) return min > reqMin;
  return pat >= reqPat;
}

let cachedSqliteCheck = null;

export async function verifySqliteRuntimeCapability({
  nodeVersion = process.versions.node,
  importSqlite = () => import('node:sqlite'),
} = {}) {
  const isDefaultCheck = nodeVersion === process.versions.node && arguments.length === 0;
  if (isDefaultCheck && cachedSqliteCheck) return cachedSqliteCheck;
  if (!isMinimumNodeVersion(nodeVersion)) {
    throw new Error(
      `Durable runs require Node >=${MIN_DURABLE_NODE_VERSION} with node:sqlite DatabaseSync (tested 26.7.0); found ${nodeVersion}`,
    );
  }
  let sqliteModule;
  try {
    sqliteModule = await importSqlite();
  } catch (error) {
    throw new Error(
      `Durable runs require node:sqlite DatabaseSync support (tested 26.7.0); import failed on Node ${nodeVersion}: ${error?.message ?? error}`,
    );
  }
  if (typeof sqliteModule?.DatabaseSync !== 'function') {
    throw new Error(
      `Durable runs require node:sqlite DatabaseSync support (tested 26.7.0); DatabaseSync export missing on Node ${nodeVersion}`,
    );
  }
  const result = {
    ok: true,
    nodeVersion,
    minNodeVersion: MIN_DURABLE_NODE_VERSION,
    databaseSync: true,
  };
  if (isDefaultCheck) cachedSqliteCheck = result;
  return result;
}

export class Ledger {
  static async open(directory) {
    await verifySqliteRuntimeCapability();
    const stateDir = await physicalPath(directory);
    await fs.mkdir(stateDir, { recursive: true, mode: 0o700 });
    const databaseFile = path.join(stateDir, 'ledger.sqlite');
    try { if ((await fs.lstat(databaseFile)).isSymbolicLink()) throw new Error('Linked ledger is unsupported'); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    const { DatabaseSync } = await import('node:sqlite');
    const db = new DatabaseSync(databaseFile);
    try {
      db.exec('PRAGMA busy_timeout=3000; PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');
      const version = db.prepare('PRAGMA user_version').get().user_version;
      if (version > 2) throw new Error('Ledger schema is newer than this engine; do not downgrade');
      if (version === 0) {
        db.exec(`BEGIN IMMEDIATE;
          CREATE TABLE IF NOT EXISTS runs (
            id TEXT PRIMARY KEY, request_key TEXT UNIQUE NOT NULL, spec_hash TEXT NOT NULL,
            input_hash TEXT NOT NULL, spec_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'ready',
            error TEXT, cancel_requested INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
          );
          CREATE TABLE IF NOT EXISTS stages (
            id INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), stage TEXT NOT NULL,
            attempt INTEGER NOT NULL, status TEXT NOT NULL, input_hash TEXT NOT NULL,
            started_at INTEGER NOT NULL, finished_at INTEGER, error TEXT,
            UNIQUE(run_id, stage, attempt)
          );
          CREATE TABLE IF NOT EXISTS artifacts (
            id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), stage_id INTEGER REFERENCES stages(id),
            role TEXT NOT NULL, record_json TEXT NOT NULL, valid INTEGER NOT NULL DEFAULT 1
          );
          CREATE TABLE IF NOT EXISTS revisions (
            id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), review_artifact TEXT NOT NULL REFERENCES artifacts(id),
            export_artifact TEXT REFERENCES artifacts(id), decision TEXT, reason TEXT, decided_at INTEGER, valid INTEGER NOT NULL DEFAULT 1
          );
          CREATE TABLE IF NOT EXISTS evidence (
            id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), revision_id TEXT NOT NULL REFERENCES revisions(id),
            kind TEXT NOT NULL, outcome TEXT NOT NULL, note TEXT NOT NULL, artifact_id TEXT NOT NULL REFERENCES artifacts(id),
            valid INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL
          );
          CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, run_id TEXT REFERENCES runs(id), type TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);
          CREATE TABLE IF NOT EXISTS ownership (id INTEGER PRIMARY KEY CHECK(id=1), token TEXT NOT NULL, pid INTEGER NOT NULL, hostname TEXT NOT NULL, expires_at INTEGER NOT NULL);
          PRAGMA user_version=1; COMMIT;`);
      }
      if(version<2){
        db.exec(`BEGIN IMMEDIATE;
          CREATE TABLE IF NOT EXISTS project_memory (
            project_id TEXT NOT NULL, project_path TEXT NOT NULL, version INTEGER NOT NULL,
            content_hash TEXT NOT NULL, file_path TEXT NOT NULL, created_at INTEGER NOT NULL,
            PRIMARY KEY(project_id,version)
          );
          CREATE TABLE IF NOT EXISTS local_jobs (
            id TEXT PRIMARY KEY, idempotency_key TEXT UNIQUE NOT NULL, payload_hash TEXT NOT NULL,
            kind TEXT NOT NULL, payload_json TEXT NOT NULL, run_id TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
            cancel_requested INTEGER NOT NULL DEFAULT 0, owner_token TEXT, error TEXT,
            created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
          );
          CREATE TABLE IF NOT EXISTS local_job_attempts (
            id INTEGER PRIMARY KEY, job_id TEXT NOT NULL REFERENCES local_jobs(id), attempt INTEGER NOT NULL,
            status TEXT NOT NULL, started_at INTEGER NOT NULL, finished_at INTEGER, error TEXT,
            UNIQUE(job_id,attempt)
          );
          CREATE TABLE IF NOT EXISTS dispatcher_ownership (
            id INTEGER PRIMARY KEY CHECK(id=1), token TEXT NOT NULL, pid INTEGER NOT NULL,
            hostname TEXT NOT NULL, heartbeat_at INTEGER NOT NULL
          );
          CREATE INDEX IF NOT EXISTS local_jobs_ready ON local_jobs(status,created_at);
          PRAGMA user_version=2; COMMIT;`);
      }
      return new Ledger(db, stateDir);
    } catch (e) { try { db.exec('ROLLBACK'); } catch {} db.close(); throw e; }
  }
  constructor(db, stateDir) { this.db = db; this.stateDir = stateDir; this.owner = null; }
  transaction(fn) {
    this.db.exec('BEGIN IMMEDIATE');
    try { const result = fn(); this.db.exec('COMMIT'); return result; }
    catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }
  event(runId, type, detail) { this.db.prepare('INSERT INTO events(run_id,type,detail,created_at) VALUES(?,?,?,?)').run(runId, type, detail, Date.now()); }
  getRun(id) {
    const row = this.db.prepare('SELECT * FROM runs WHERE id=?').get(id);
    if (!row) throw new Error(`Unknown run: ${id}`);
    return { ...row, spec: JSON.parse(row.spec_json) };
  }
  findKey(key) { return this.db.prepare('SELECT id,spec_hash FROM runs WHERE request_key=?').get(key); }
  createRun({ id, requestKey, specHash, inputHash, spec }) {
    return this.transaction(() => {
      const existing = this.findKey(requestKey);
      if (existing) {
        if (existing.spec_hash !== specHash) throw new Error('Duplicate requestKey has a different specification; choose a new requestKey');
        return existing.id;
      }
      const now = Date.now();
      this.db.prepare('INSERT INTO runs(id,request_key,spec_hash,input_hash,spec_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?)').run(id, requestKey, specHash, inputHash, JSON.stringify(spec), now, now);
      this.event(id, 'created', 'Run specification recorded; preflight not yet passed');
      return id;
    });
  }
  claim() {
    const token = randomUUID();
    this.transaction(() => {
      const previous = this.db.prepare('SELECT * FROM ownership WHERE id=1').get();
      if (previous) {
        let alive = true;
        if (previous.hostname === os.hostname()) {
          try { process.kill(previous.pid, 0); } catch (e) { if (e.code === 'ESRCH') alive = false; }
        }
        if (alive) throw new Error('Local orchestration owner is busy; wait or stop that task-owned process before retrying');
      }
      // A process can end after committing its last stage, before publishing the
      // run transition. Reconcile orphaned runs as well as unfinished attempts.
      const interrupted = this.db.prepare("SELECT id AS run_id FROM runs WHERE status IN ('running','cancelling') UNION SELECT run_id FROM stages WHERE status='running'").all();
      this.db.prepare("UPDATE stages SET status='interrupted',finished_at=?,error='Owner process ended before stage commit' WHERE status='running'").run(Date.now());
      for (const row of interrupted) {
        this.db.prepare("UPDATE runs SET status=CASE WHEN cancel_requested=1 THEN 'cancelled' ELSE 'ready' END,updated_at=? WHERE id=?").run(Date.now(), row.run_id);
        this.event(row.run_id, 'recovered', 'Orphaned run recovered; committed stages retained and unfinished attempts interrupted');
      }
      this.db.prepare('INSERT OR REPLACE INTO ownership VALUES(1,?,?,?,?)').run(token, process.pid, os.hostname(), Date.now() + 30000);
    });
    this.owner = token;
    return token;
  }
  heartbeat() {
    if (!this.owner || this.db.prepare('UPDATE ownership SET expires_at=? WHERE token=?').run(Date.now()+30000, this.owner).changes !== 1) throw new Error('Orchestration ownership lost');
  }
  release(token = this.owner) { if (token) this.db.prepare('DELETE FROM ownership WHERE token=?').run(token); this.owner = null; }
  close() { this.release(); this.db.close(); }
  setStatus(id, status, error = null) {
    this.db.prepare("UPDATE runs SET status=CASE WHEN cancel_requested=1 AND ? NOT IN ('cancelled','cancelling','invalidated') THEN 'cancelled' ELSE ? END,error=?,updated_at=? WHERE id=?").run(status,status,error,Date.now(),id);
    const actual=this.getRun(id).status;
    this.event(id, actual, error ?? actual);
  }
  cancel(id) {
    this.transaction(() => {
      const run = this.getRun(id);
      if (['accepted','rejected','invalidated'].includes(run.status)) throw new Error(`Cannot cancel a ${run.status} run`);
      this.db.prepare("UPDATE runs SET cancel_requested=1,status=CASE WHEN status='running' THEN 'cancelling' ELSE 'cancelled' END,updated_at=? WHERE id=?").run(Date.now(), id);
      this.event(id, 'cancel-requested', 'Outputs retained; owner will stop at next stage checkpoint');
    });
  }
  beginAttempt(runId, stage, inputHash) {
    return this.transaction(() => {
      const run = this.getRun(runId);
      if (run.cancel_requested) throw new Error('Run is cancelled');
      const attempt = this.db.prepare('SELECT count(*) AS n FROM stages WHERE run_id=? AND stage=?').get(runId, stage).n + 1;
      const result = this.db.prepare("INSERT INTO stages(run_id,stage,attempt,status,input_hash,started_at) VALUES(?,?,?,'running',?,?)").run(runId, stage, attempt, inputHash, Date.now());
      this.setStatus(runId, 'running');
      return { id: Number(result.lastInsertRowid), attempt, stage };
    });
  }
  attempts(id) { return this.db.prepare('SELECT id,stage,attempt,status,input_hash AS inputHash,started_at AS startedAt,finished_at AS finishedAt,error FROM stages WHERE run_id=? ORDER BY id').all(id).map(r => ({ ...r })); }
  stageArtifact(runId, role) {
    const row = this.db.prepare('SELECT id,record_json FROM artifacts WHERE run_id=? AND role=? AND valid=1 ORDER BY rowid DESC LIMIT 1').get(runId, role);
    return row ? { id: row.id, ...JSON.parse(row.record_json) } : null;
  }
  artifacts(runId) { return this.db.prepare('SELECT id,role,record_json,valid FROM artifacts WHERE run_id=?').all(runId).map(r => ({ id:r.id, role:r.role, valid:!!r.valid, ...JSON.parse(r.record_json) })); }
  addArtifact(runId, stageId, role, record) {
    const id = randomUUID();
    this.db.prepare('INSERT INTO artifacts(id,run_id,stage_id,role,record_json) VALUES(?,?,?,?,?)').run(id, runId, stageId, role, JSON.stringify(record));
    return id;
  }
  completeAttempt(runId, attempt, role, record) {
    return this.transaction(() => {
      if (this.getRun(runId).cancel_requested) throw new Error('Run is cancelled');
      const artifactId = this.addArtifact(runId, attempt.id, role, record);
      this.db.prepare("UPDATE stages SET status='passed',finished_at=? WHERE id=? AND status='running'").run(Date.now(), attempt.id);
      this.event(runId, 'stage-passed', `${attempt.stage}: artifact ${artifactId}`);
      return artifactId;
    });
  }
  failAttempt(id, attempt, error) {
    this.transaction(() => {
      this.db.prepare("UPDATE stages SET status='failed',finished_at=?,error=? WHERE id=?").run(Date.now(), error.message, attempt.id);
      this.setStatus(id, this.getRun(id).cancel_requested ? 'cancelled' : 'failed', error.message);
    });
  }
  invalidate(id, reason) {
    this.transaction(() => {
      this.db.prepare('UPDATE artifacts SET valid=0 WHERE run_id=?').run(id);
      this.db.prepare('UPDATE evidence SET valid=0 WHERE run_id=?').run(id);
      this.db.prepare('UPDATE revisions SET valid=0 WHERE run_id=?').run(id);
      this.db.prepare("UPDATE stages SET status='invalidated' WHERE run_id=? AND status='passed'").run(id);
      this.setStatus(id, 'invalidated', reason);
    });
  }
  revision(runId) { const r = this.db.prepare('SELECT * FROM revisions WHERE run_id=? ORDER BY rowid DESC LIMIT 1').get(runId); return r ? {...r, valid:!!r.valid} : null; }
  evidence(runId) { return this.db.prepare('SELECT id,revision_id AS revisionId,kind,outcome,note,artifact_id AS artifactId,valid FROM evidence WHERE run_id=? ORDER BY rowid').all(runId).map(r => ({...r,valid:!!r.valid})); }
  events(runId) { return this.db.prepare('SELECT type,detail,created_at AS createdAt FROM events WHERE run_id=? ORDER BY id').all(runId).map(r => ({...r})); }
}

/** Storage adapter seam: SQLite locally today; future Postgres/hosted store swaps via customStoreFactory. */
export async function createLedgerStore(
  directory,
  { backend = 'sqlite', customStoreFactory = null } = {},
) {
  if (typeof customStoreFactory === 'function') {
    return await customStoreFactory(directory, { backend });
  }
  if (backend !== 'sqlite') {
    throw new Error(`Unsupported ledger backend "${backend}". Supply a customStoreFactory for remote stores.`);
  }
  return await Ledger.open(directory);
}
