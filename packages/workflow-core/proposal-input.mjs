/** Pure input translation. Snapshot permissions and complete-file validation remain authoritative. */
import { validateProposal, validateRequest } from './index.mjs';
import { hasPossibleSecret } from './sensitive-content.mjs';
import { validateReactProposal } from './react-vite.mjs';

const OUTPUT_BYTES = 512 * 1024;
const NOTE_FIELDS = ['assumptions', 'uncertainties', 'checksNotRun'];
const CHANGE_FIELDS = new Set(['operation', 'path', 'beforeSha256', 'encoding', 'content', 'edits']);
const own = (value, key) => Object.hasOwn(value, key);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);

export function canonicalJsonValue(value) {
  if (Array.isArray(value)) return value.map(canonicalJsonValue);
  if (value && typeof value === 'object')
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((key) => [key, canonicalJsonValue(value[key])]),
    );
  return value;
}

/** Some tool providers double-encode arrays. Decode JSON once; never infer file edits. */
export function decodeProposalChangeArray(changes) {
  if (Array.isArray(changes)) return changes;
  if (typeof changes === 'string' && Buffer.byteLength(changes) <= OUTPUT_BYTES) {
    try {
      const decoded = JSON.parse(changes);
      if (Array.isArray(decoded)) return decoded;
    } catch { /* Fixed diagnostic below, never echo model text. */ }
  }
  throw Object.assign(new Error('Proposal changes must be an array of 1–30 change objects. Put file text in a change content field, not in changes.'), { code: 'PROPOSAL_CHANGES_TYPE' });
}

/** Fixed user-facing explanations only: never echo rejected model text or raw errors. */
export function describeProposalFailure(error){
 const message=String(error?.message??'');
 if(error?.code==='PROPOSAL_CHANGES_TYPE')return 'The changes field must be an array of file-change objects; file text belongs in each change content field.';
 if(error?.code==='PROPOSAL_VERSION_MISMATCH')return 'The model used the wrong proposal version.';
 if(error?.code==='PROPOSAL_REQUEST_MISMATCH')return 'The model used a request ID that does not match this revision.';
 if(error?.code==='UNSUPPORTED_PROPOSAL_FIELDS'||message==='Unknown change fields')return 'The model included fields outside the proposal contract.';
 if(/Create collision or stale source hash|mismatched source file|matching source hash/.test(message))return 'A proposed file did not match its original source hash, or a new file conflicted with the snapshot.';
 if(/Path is not declared|Unsupported change path|relative path|traversal|aliases/i.test(message))return 'The model proposed a file outside the permitted project paths.';
 if(/Only create\/replace/.test(message))return 'A file change was missing a valid create or replace operation.';
 if(/UTF-8|encoding|base64/.test(message))return 'A file change was missing the required encoding or contained invalid encoded content.';
 if(/unchanged replacement/i.test(message))return 'The model submitted a replacement with no changes.';
 if(/exactly once|anchor not found|matched \d+ times/i.test(message))return 'A text edit did not match exactly one place in the original file.';
 if(/summary/i.test(message))return 'The model did not supply a valid, bounded change summary.';
 if(/1–30|nonempty edits|mutually exclusive/.test(message))return 'The model did not supply a valid set of file changes.';
 if(/budget|output limit|oversized/.test(message))return 'The proposed changes exceeded the permitted output size or content limits.';
 if(error?.code==='NEXTJS_CLIENT_BOUNDARY'||/use client/i.test(message))return 'A Next.js App Router component using client hooks requires a top-of-file "use client" directive.';
 return 'The model did not supply a complete proposal matching this revision’s contract.';
}

// Reject non-JSON values rather than silently dropping fields during serialization.
function jsonBytes(value) {
  const ancestors = new Set();
  function visit(item) {
    if (item === null || typeof item === 'string' || typeof item === 'boolean') return;
    if (typeof item === 'number' && Number.isFinite(item)) return;
    if (typeof item !== 'object' || ancestors.has(item)) throw new Error('Proposal must contain only JSON values');
    const prototype = Object.getPrototypeOf(item);
    if (!Array.isArray(item) && prototype !== Object.prototype && prototype !== null) throw new Error('Proposal must contain only plain JSON objects');
    ancestors.add(item);
    for (const entry of Object.values(item)) visit(entry);
    ancestors.delete(item);
  }
  visit(value);
  const encoded = JSON.stringify(value);
  if (Buffer.byteLength(encoded) > OUTPUT_BYTES) throw new Error('Proposal exceeds the 512 KiB output budget');
  return encoded;
}

/**
 * Accept complete-file v1/v2 proposals or exact sequential text replacements.
 * Return the existing canonical proposal plus separately retained model notes.
 * Does not read files, mutate inputs, stage output, or execute proposed content.
 */
export function normalizeProposalInput(proposal, request) {
  if (!object(proposal)) throw new Error('Proposal must be a JSON object');
  const canonical = JSON.parse(jsonBytes(proposal));
  if(request?.version==='2.0'){
    const allowed=['version','requestId','summary','changes','usage',...NOTE_FIELDS];
    const unknown=Object.keys(canonical).filter(key=>!allowed.includes(key));
    if(unknown.length){const names=unknown.slice(0,10).map(key=>/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(key)&&!hasPossibleSecret(key)?key:'<unrecognized field>');throw Object.assign(new Error('Unsupported top-level proposal field(s): '+names.join(', ')+'. Send only version, requestId, summary, changes and optional usage, assumptions, uncertainties, checksNotRun. Context fields such as sourceFingerprint do not belong in a proposal.'),{code:'UNSUPPORTED_PROPOSAL_FIELDS'});}
    if(canonical.version!=='2.0')throw Object.assign(new Error('Proposal version must be the string "2.0" for this request.'),{code:'PROPOSAL_VERSION_MISMATCH'});
    if(canonical.requestId!==request.requestId)throw Object.assign(new Error('Proposal requestId must equal the top-level requestId returned by get_run_context for this grant.'),{code:'PROPOSAL_REQUEST_MISMATCH'});
  }
  canonical.changes = decodeProposalChangeArray(canonical.changes);
  if(typeof canonical.summary==='string'&&hasPossibleSecret(canonical.summary))throw new Error('Proposal summary may contain a credential');
  const notes = {}, suppliedNotes = {};
  for (const field of NOTE_FIELDS) {
    const entries = own(canonical, field) ? canonical[field] : [];
    if (!Array.isArray(entries) || entries.length > 12 || entries.some(entry => typeof entry !== 'string' || !entry.trim() || entry.length > 600 || hasPossibleSecret(entry))) {
      throw new Error(`Model notes ${field} must contain at most 12 nonempty strings of at most 600 characters without detected credentials`);
    }
    notes[field] = entries;
    if (own(canonical, field)) suppliedNotes[field] = entries;
    delete canonical[field];
  }
  const react = request?.version === '2.0';
  validateRequest(request, react ? { version: '2.0', stack: 'react-vite' } : undefined);
  if (Array.isArray(canonical.changes)) {
    for (const change of canonical.changes) {
      if (!object(change)) throw new Error('Each change must be a JSON object');
      if (
        typeof change.path === 'string' &&
        change.path.startsWith('./') &&
        !change.path.startsWith('./.') &&
        !change.path.includes('..') &&
        !change.path.includes('\\')
      ) {
        change.path = change.path.slice(2);
      }
      if (react) {
        if (!own(change, 'operation')) {
          change.operation = change.beforeSha256 === null ? 'create' : 'replace';
        }
        if (!own(change, 'encoding')) {
          const originalMeta = request.files.find((file) => file.path === change.path);
          if (
            originalMeta?.kind === 'text' ||
            own(change, 'edits') ||
            (typeof change.path === 'string' &&
              /\.(?:[cm]?[jt]sx?|css|html|json|svg|md)$/i.test(change.path))
          ) {
            change.encoding = 'utf8';
          }
        }
      }
      if (!own(change, 'edits')) continue;
      if (own(change, 'content')) throw new Error('Text edits and complete content are mutually exclusive');
      if (Object.keys(change).some(key => !CHANGE_FIELDS.has(key))) throw new Error('Unknown text-edit change fields');
      if ((react || own(change, 'operation')) && change.operation !== 'replace') throw new Error('Text edits require a replace operation');
      if ((react || own(change, 'encoding')) && change.encoding !== 'utf8') throw new Error('Text edits require UTF-8 encoding');
      const original = request.files.find(file => file.path === change.path);
      if (!original || original.kind !== 'text' || typeof original.content !== 'string' || original.sha256 !== change.beforeSha256) {
        throw new Error('Text edits require an existing text snapshot with the matching source hash');
      }
      if (!Array.isArray(change.edits) || !change.edits.length) throw new Error('Text edits require a nonempty edits array');
      let content = original.content;
      const usesCrlf = content.includes('\r\n');
      for (let editIdx = 0; editIdx < change.edits.length; editIdx++) {
        const edit = change.edits[editIdx];
        if (!object(edit) || Object.keys(edit).length !== 2 || !own(edit, 'old_str') || !own(edit, 'new_str') || typeof edit.old_str !== 'string' || !edit.old_str.length || typeof edit.new_str !== 'string') {
          throw new Error('Each text edit requires only nonempty old_str and string new_str');
        }
        const at = content.indexOf(edit.old_str);
        if (at !== -1) {
          if (content.indexOf(edit.old_str, at + 1) !== -1) {
            throw new Error(
              `Text edit #${editIdx + 1} on ${change.path}: old_str matched multiple times; include 1–2 surrounding lines so it matches exactly once.`,
            );
          }
          content = content.slice(0, at) + edit.new_str + content.slice(at + edit.old_str.length);
          continue;
        }
        // Fallback: normalize CRLF/LF line endings for matching while preserving the file's original line-ending style
        const normContent = content.replace(/\r\n/g, '\n');
        const normOld = edit.old_str.replace(/\r\n/g, '\n');
        const normAt = normContent.indexOf(normOld);
        if (normAt === -1) {
          throw new Error(
            `Text edit #${editIdx + 1} on ${change.path}: old_str anchor not found (0 matches; CRLF/LF line endings were normalized). Re-read the target lines with read_granted_file or get_run_context({ paths }) and check indentation/whitespace.`,
          );
        }
        if (normContent.indexOf(normOld, normAt + 1) !== -1) {
          throw new Error(
            `Text edit #${editIdx + 1} on ${change.path}: old_str matched multiple times after line-ending normalization; include 1–2 surrounding lines so it matches exactly once.`,
          );
        }
        const normNew = edit.new_str.replace(/\r\n/g, '\n');
        const updatedNorm =
          normContent.slice(0, normAt) + normNew + normContent.slice(normAt + normOld.length);
        content = usesCrlf ? updatedNorm.replace(/\n/g, '\r\n') : updatedNorm;
      }
      change.content = content;
      delete change.edits;
    }
  }
  // Notes remain part of the output budget even though the older validators do not accept them.
  if (canonical.changes.some(change => change.encoding !== 'base64' && typeof change.content === 'string' && hasPossibleSecret(change.content)))
    throw new Error('Proposal content may contain a credential');
  jsonBytes({ ...canonical, ...suppliedNotes });
  (react ? validateReactProposal : validateProposal)(canonical, request);
  return { proposal: canonicalJsonValue(canonical), notes: canonicalJsonValue(notes) };
}

/** Opaque sRGB pair arithmetic only; does not evaluate a rendered page. */
export function checkColorContrast(foreground, background) {
  function luminance(color) {
    if (typeof color !== 'string' || !/^#[0-9a-fA-F]{6}$/.test(color) || color.length !== 7) throw new Error('Contrast colors must be opaque #RRGGBB sRGB values');
    const linear = [1, 3, 5].map(at => {
      const channel = Number.parseInt(color.slice(at, at + 2), 16) / 255;
      return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
    });
    return linear[0] * 0.2126 + linear[1] * 0.7152 + linear[2] * 0.0722;
  }
  const first = luminance(foreground), second = luminance(background);
  const ratio = (Math.max(first, second) + 0.05) / (Math.min(first, second) + 0.05);
  return { ratio, normalAA: ratio >= 4.5, largeAA: ratio >= 3 };
}

/** Safe, non-echoing structural repair hints when proposal validation fails. */
export function buildProposalRepairHints(error, input, request) {
  const hints = [];
  const message = String(error?.message ?? '');
  const code = error?.code ?? '';
  if (code === 'PROPOSAL_REQUEST_MISMATCH' || /request id/i.test(message)) {
    hints.push({
      code: 'SET_EXACT_REQUEST_ID',
      field: 'requestId',
      hint: request?.requestId
        ? `Set proposal.requestId to exact top-level requestId "${request.requestId}" (never use sourceFingerprint or echo-request-id).`
        : 'Copy the top-level requestId returned by get_run_context.',
    });
  }
  if (code === 'PROPOSAL_VERSION_MISMATCH' || /version/i.test(message)) {
    hints.push({
      code: 'SET_EXACT_VERSION',
      field: 'version',
      hint: `Set proposal.version to "${request?.version ?? '1.0'}".`,
    });
  }
  if (code === 'UNSUPPORTED_PROPOSAL_FIELDS') {
    hints.push({
      code: 'ALLOWED_PROPOSAL_FIELDS',
      field: 'proposal',
      hint: 'Send only version, requestId, summary, changes and optional usage, assumptions, uncertainties, checksNotRun.',
    });
  }
  if (code === 'PROPOSAL_CHANGES_TYPE') {
    hints.push({
      code: 'CHANGES_ARRAY_FORMAT',
      field: 'changes',
      hint: 'Format proposal.changes as an array of change objects with path, beforeSha256, and either edits:[{old_str,new_str}] or full content.',
    });
  }
  if (/Text edit old_str must match/i.test(message)) {
    hints.push({
      code: 'UNIQUE_EDIT_ANCHOR',
      field: 'changes[].edits',
      hint: 'Include 1-3 surrounding context lines in old_str so it matches the file once, or send complete file content without edits.',
    });
  }
  if (/Text edits and complete content are mutually exclusive/i.test(message)) {
    hints.push({
      code: 'CHOOSE_EDITS_OR_CONTENT',
      field: 'changes[]',
      hint: 'Use either surgical edits:[{old_str,new_str}] OR full-file content on a change entry, never both.',
    });
  }
  if (code === 'NEXTJS_CLIENT_BOUNDARY' || /use client/i.test(message)) {
    hints.push({
      code: 'ADD_USE_CLIENT_DIRECTIVE',
      field: 'changes[].content',
      hint: "Add `'use client';` as the first statement in Next.js App Router files that use React state/effect/navigation hooks.",
    });
  }
  if (/hash|beforeSha256/i.test(message)) {
    hints.push({
      code: 'COPY_ORIGINAL_HASH',
      field: 'changes[].beforeSha256',
      hint: 'Copy the exact 64-hex beforeSha256 from get_run_context files[] or read_granted_file for existing files, or null when creating a new permitted file.',
    });
  }
  if (!hints.length && object(input) && request?.requestId && input.requestId !== request.requestId) {
    hints.push({
      code: 'SET_EXACT_REQUEST_ID',
      field: 'requestId',
      hint: `Ensure proposal.requestId equals "${request.requestId}".`,
    });
  }
  if (!hints.length) {
    hints.push({
      code: 'SURGICAL_EDITS_TIP',
      field: 'changes[]',
      hint: 'Prefer changes[].edits:[{old_str,new_str}] with the original beforeSha256 for small or targeted file updates.',
    });
  }
  return hints.slice(0, 4);
}
