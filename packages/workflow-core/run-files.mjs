/** Private immutable artifacts. Local trusted filesystem; no imported code execution. */
import fs from 'node:fs/promises';
import path from 'node:path';
import { constants } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { isWithin, sha256, safeRelative } from './index.mjs';

export async function readBounded(file, limit = 2 * 1024 * 1024) {
  const stat = await fs.lstat(file);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > limit) throw new Error('Input must be a regular, bounded file');
  const bytes = await fs.readFile(file);
  if (bytes.length > limit) throw new Error('Input exceeds byte budget');
  return bytes;
}
export async function readJson(file) { return JSON.parse((await readBounded(file)).toString('utf8')); }

// Resolve nonexistent output descendants against their actual existing ancestor.
export async function physicalPath(input) {
  const absolute = path.resolve(input);
  let current = absolute; const tail = [];
  for (;;) {
    try { return path.join(await fs.realpath(current), ...tail.reverse()); }
    catch (e) { if (e.code !== 'ENOENT') throw e; tail.push(path.basename(current)); const parent = path.dirname(current); if (parent === current) throw e; current = parent; }
  }
}
export async function privateDirectory(root, target) {
  const boundary=await fs.realpath(root), absolute=path.resolve(target);
  if(!isWithin(boundary,absolute)) throw new Error('Artifact path is outside private state');
  let current=boundary;
  for(const part of path.relative(boundary,absolute).split(path.sep).filter(Boolean)) {
    current=path.join(current,part);
    try {await fs.mkdir(current,{mode:0o700});}catch(error){if(error.code!=='EEXIST')throw error;}
    const stat=await fs.lstat(current);
    if(stat.isSymbolicLink() || !stat.isDirectory() || !isWithin(boundary,await fs.realpath(current))) throw new Error('Linked or escaping artifact parent is unsupported');
  }
  return absolute;
}
export async function immutableFile(file, bytes, root) {
  await privateDirectory(root,path.dirname(file));
  const temporary = `${file}.${randomUUID()}.tmp`;
  await fs.writeFile(temporary, bytes, { flag: 'wx', mode: 0o600 });
  // Exclusive copy works on restricted Windows filesystems too. A crash during
  // this copy leaves an uncommitted attempt, never a passed stage or reusable file.
  await fs.copyFile(temporary, file, constants.COPYFILE_EXCL);
  await fs.unlink(temporary);
  return { path: file, sha256: sha256(bytes), bytes: bytes.length, kind: 'file' };
}
export async function jsonArtifact(file, value, root) { return immutableFile(file, Buffer.from(JSON.stringify(value, null, 2) + '\n'),root); }

export async function treeManifest(root) {
  if ((await fs.lstat(root)).isSymbolicLink()) throw new Error('Linked artifact root is unsupported');
  const files = [];
  async function walk(directory, prefix = '') {
    for (const entry of (await fs.readdir(directory, { withFileTypes: true })).sort((a,b) => a.name.localeCompare(b.name))) {
      const rel = prefix + entry.name; safeRelative(rel);
      if (entry.isSymbolicLink()) throw new Error('Linked artifact is unsupported');
      if (entry.isDirectory()) await walk(path.join(directory, entry.name), rel + '/');
      else if (entry.isFile()) { const bytes = await readBounded(path.join(root, rel), 48 * 1024 * 1024); files.push({ path: rel, sha256: sha256(bytes), bytes: bytes.length }); }
      else throw new Error('Nonregular artifact is unsupported');
    }
  }
  await walk(root);
  return files;
}
export async function treeArtifact(root) {
  const manifest = await treeManifest(root);
  return { path: root, kind: 'tree', sha256: sha256(JSON.stringify(manifest)), bytes: manifest.reduce((n,f) => n + f.bytes, 0), manifest };
}
export async function verifyArtifact(artifact, stateDir) {
  try {
    const actual = await physicalPath(artifact.path);
    if (!isWithin(stateDir, actual)) return false;
    if (artifact.kind === 'tree') return (await treeArtifact(artifact.path)).sha256 === artifact.sha256;
    return sha256(await readBounded(artifact.path, 48 * 1024 * 1024)) === artifact.sha256;
  } catch { return false; }
}
