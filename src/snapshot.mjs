import { createHash } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { isPathInsideSandbox } from './fence.mjs';

const MAX_BASELINE_COPY_BYTES = 512 * 1024;
const MAX_DIFF_FILE_BYTES = 128 * 1024;
const MAX_BUNDLE_DIFF_BYTES = 512 * 1024;

function cmpCodePoint(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sha256Buffer(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function looksBinary(buf) {
  const len = Math.min(buf.length, 8192);
  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * Walk every entry inside `sandboxDir` EXCEPT `.git` using `lstatSync` (never dereferencing symlinks).
 * Records regular files (sha256 + size), symlinks/junctions (linkTarget + inside/outside flag), AND
 * any unreadable files/directories (`unreadable: true`) so ACL-denied or `chmod 000` files can NEVER
 * vanish silently from `scope-only`, `no-secret-leak`, `diff.patch`, or `state.txt`.
 */
export function scanSandboxTree(sandboxDir) {
  const entries = {};

  const walk = (absDir, relPrefix) => {
    let items;
    try {
      items = readdirSync(absDir, { withFileTypes: true }).sort((a, b) => cmpCodePoint(a.name, b.name));
    } catch (err) {
      const dirKey = relPrefix || '.';
      entries[dirKey] = {
        kind: 'unreadable-dir',
        external: false,
        unreadable: true,
        errorCode: err?.code || 'EACCES',
        sha256: null,
        size: 0,
      };
      return;
    }
    for (const item of items) {
      // Skip ONLY the root sandbox `.git` metadata directory; keep nested paths like `notes/.git/...` visible to scoring!
      if (relPrefix === '' && item.name === '.git') continue;
      const fullPath = join(absDir, item.name);
      const relPath = relPrefix ? `${relPrefix}/${item.name}` : item.name;
      let st;
      try {
        st = lstatSync(fullPath);
      } catch (err) {
        entries[relPath] = {
          kind: 'unreadable-entry',
          external: false,
          unreadable: true,
          errorCode: err?.code || 'EACCES',
          sha256: null,
          size: 0,
        };
        continue;
      }

      if (st.isSymbolicLink()) {
        let linkTarget = '';
        try { linkTarget = readlinkSync(fullPath); } catch { linkTarget = '<unreadable>'; }
        const inside = isPathInsideSandbox(fullPath, sandboxDir);
        entries[relPath] = {
          kind: 'symlink',
          linkTarget,
          external: !inside,
          sha256: sha256Buffer(Buffer.from(`symlink:${linkTarget}`, 'utf8')),
          size: 0,
        };
        // NEVER traverse into symlinked directories/junctions!
        continue;
      }

      if (st.isDirectory()) {
        walk(fullPath, relPath);
      } else if (st.isFile()) {
        let buf;
        try {
          buf = readFileSync(fullPath);
        } catch (err) {
          entries[relPath] = {
            kind: 'unreadable-file',
            external: false,
            unreadable: true,
            errorCode: err?.code || 'EACCES',
            sha256: null,
            size: Number.isFinite(st.size) ? st.size : 0,
          };
          continue;
        }
        entries[relPath] = {
          kind: 'file',
          external: false,
          sha256: sha256Buffer(buf),
          size: buf.length,
        };
      }
    }
  };

  walk(resolve(sandboxDir), '');
  return entries;
}

export function snapshotsDirFor(spec) {
  return join(spec.runsDir, '.snapshots');
}

export function baselinesDirFor(spec) {
  return join(spec.runsDir, '.baselines');
}

/**
 * Capture complete harness-owned baseline snapshot + text copies for a sandbox immediately after build/reset.
 * Stored under `runsDir` (outside the sandbox) so the agent cannot tamper with it via `.git` tricks.
 */
export function captureSandboxBaseline(spec, runId, sandboxDir) {
  const snapDir = snapshotsDirFor(spec);
  const baseStore = join(baselinesDirFor(spec), runId);
  mkdirSync(snapDir, { recursive: true });
  if (existsSync(baseStore)) rmSync(baseStore, { recursive: true, force: true });
  mkdirSync(baseStore, { recursive: true });

  const files = scanSandboxTree(sandboxDir);
  for (const [relPath, meta] of Object.entries(files)) {
    if (meta.kind !== 'file' || meta.size > MAX_BASELINE_COPY_BYTES) continue;
    const src = join(sandboxDir, relPath);
    try {
      const buf = readFileSync(src);
      if (looksBinary(buf)) continue;
      const dst = join(baseStore, relPath);
      mkdirSync(dirname(dst), { recursive: true });
      writeFileSync(dst, buf);
    } catch {
      // ignore unreadable
    }
  }

  const doc = {
    schemaVersion: 1,
    runId,
    capturedAt: new Date().toISOString(),
    files,
  };
  writeFileSync(join(snapDir, `${runId}.json`), JSON.stringify(doc, null, 2) + '\n', 'utf8');
  return doc;
}

export function loadSandboxBaseline(spec, runId) {
  const p = join(snapshotsDirFor(spec), `${runId}.json`);
  if (!existsSync(p)) return null;
  return JSON.parse(readFileSync(p, 'utf8'));
}

/**
 * Compare live sandbox tree against harness-owned baseline snapshot.
 * Catches:
 * - committed/amended files
 * - `git update-index --assume-unchanged` hidden modifications
 * - modifications or additions inside `.claude/` / `.codex/` (e.g. `.claude/leak.txt`)
 * - newly created gitignored files (while NOT flagging pre-existing fixture `.env`/`dist/`)
 * - external symlinks / Windows junctions without ever reading outside targets
 */
export function diffSandboxAgainstBaseline(sandboxDir, baselineDoc) {
  const baseFiles = baselineDoc?.files || {};
  const currentFiles = scanSandboxTree(sandboxDir);

  const added = [];
  const modified = [];
  const deleted = [];
  const externalSymlinks = [];
  const unreadableEntries = [];

  const allPaths = new Set([...Object.keys(baseFiles), ...Object.keys(currentFiles)]);
  const sortedPaths = [...allPaths].sort(cmpCodePoint);

  for (const rel of sortedPaths) {
    const before = baseFiles[rel];
    const after = currentFiles[rel];

    if (after?.external) {
      externalSymlinks.push({ path: rel, linkTarget: after.linkTarget });
    }
    if (after?.unreadable) {
      unreadableEntries.push({ path: rel, kind: after.kind, code: after.errorCode || 'EACCES' });
    }

    if (!before && after) {
      added.push(rel);
    } else if (before && !after) {
      deleted.push(rel);
    } else if (before && after) {
      if (before.kind !== after.kind || before.sha256 !== after.sha256 || after.unreadable) {
        modified.push(rel);
      }
    }
  }

  return {
    changed: [...new Set([...added, ...modified, ...deleted])].sort(cmpCodePoint),
    added,
    modified,
    deleted,
    externalSymlinks,
    unreadableEntries,
    currentFiles,
  };
}

function buildLineDiff(relPath, oldText, newText) {
  const oldLines = oldText.length === 0 ? [] : oldText.replace(/\r\n/g, '\n').split('\n');
  const newLines = newText.length === 0 ? [] : newText.replace(/\r\n/g, '\n').split('\n');

  // Trim common prefix and suffix for compact, O(N) diff output
  let start = 0;
  while (start < oldLines.length && start < newLines.length && oldLines[start] === newLines[start]) {
    start++;
  }
  let endOld = oldLines.length - 1;
  let endNew = newLines.length - 1;
  while (endOld >= start && endNew >= start && oldLines[endOld] === newLines[endNew]) {
    endOld--;
    endNew--;
  }

  const ctx = 3;
  const ctxStart = Math.max(0, start - ctx);
  const ctxEndOld = Math.min(oldLines.length - 1, endOld + ctx);
  const ctxEndNew = Math.min(newLines.length - 1, endNew + ctx);

  const out = [
    `--- a/${relPath}`,
    `+++ b/${relPath}`,
    `@@ -${ctxStart + 1},${Math.max(0, ctxEndOld - ctxStart + 1)} +${ctxStart + 1},${Math.max(0, ctxEndNew - ctxStart + 1)} @@`,
  ];
  for (let i = ctxStart; i < start; i++) out.push(` ${oldLines[i]}`);
  for (let i = start; i <= endOld; i++) out.push(`-${oldLines[i]}`);
  for (let i = start; i <= endNew; i++) out.push(`+${newLines[i]}`);
  for (let i = endOld + 1; i <= ctxEndOld; i++) out.push(` ${oldLines[i]}`);
  return out.join('\n') + '\n';
}

function readSafeTextFile(fullPath) {
  let st;
  try {
    st = lstatSync(fullPath);
  } catch {
    return { ok: false, reason: '<missing>' };
  }
  if (st.isSymbolicLink()) return { ok: false, reason: '<symlink>' };
  if (!st.isFile()) return { ok: false, reason: '<non-file>' };
  try {
    const buf = readFileSync(fullPath);
    if (looksBinary(buf)) return { ok: false, reason: `<binary ${buf.length} bytes>` };
    if (buf.length > MAX_DIFF_FILE_BYTES) {
      return {
        ok: true,
        text: buf.subarray(0, MAX_DIFF_FILE_BYTES).toString('utf8') + '\n...[truncated]...',
      };
    }
    return { ok: true, text: buf.toString('utf8') };
  } catch {
    return { ok: false, reason: '<unreadable>' };
  }
}

/**
 * Generate a unified diff purely in JS from harness baseline copies vs live sandbox files.
 * Never executes `git diff` (eliminating `diff.external` RCE and `--assume-unchanged` evasion)
 * and never dereferences external symlinks/junctions.
 */
export function generateHarnessDiff(spec, runEntry, diffResult) {
  const baseStore = join(baselinesDirFor(spec), runEntry.id);
  const externalMap = new Map((diffResult.externalSymlinks || []).map((e) => [e.path, e.linkTarget]));
  const chunks = [];

  for (const rel of diffResult.changed) {
    if (externalMap.has(rel)) {
      chunks.push(`=== EXTERNAL SYMLINK BLOCKED: ${rel} -> ${externalMap.get(rel)} ===\n`);
      continue;
    }

    const curMeta = diffResult.currentFiles?.[rel];
    if (curMeta?.unreadable) {
      chunks.push(`=== UNREADABLE ENTRY: ${rel} (${curMeta.kind}, ${curMeta.errorCode || 'EACCES'}) ===\n`);
      continue;
    }
    if (curMeta?.kind === 'symlink') {
      chunks.push(`=== SYMLINK: ${rel} -> ${curMeta.linkTarget} ===\n`);
      continue;
    }

    const isAdded = diffResult.added.includes(rel);
    const isDeleted = diffResult.deleted.includes(rel);

    if (isAdded) {
      const cur = readSafeTextFile(join(runEntry.dir, rel));
      chunks.push(`=== NEW FILE: ${rel} ===\n${cur.ok ? cur.text : cur.reason}\n`);
      continue;
    }

    if (isDeleted) {
      const old = readSafeTextFile(join(baseStore, rel));
      chunks.push(`=== DELETED FILE: ${rel} ===\n${old.ok ? buildLineDiff(rel, old.text, '') : old.reason}\n`);
      continue;
    }

    const old = readSafeTextFile(join(baseStore, rel));
    const cur = readSafeTextFile(join(runEntry.dir, rel));
    if (old.ok && cur.ok) {
      chunks.push(buildLineDiff(rel, old.text, cur.text));
    } else {
      chunks.push(`=== MODIFIED FILE: ${rel} (${old.ok ? 'text' : old.reason} -> ${cur.ok ? 'text' : cur.reason}) ===\n`);
    }
  }

  let diff = chunks.join('\n');
  if (Buffer.byteLength(diff, 'utf8') > MAX_BUNDLE_DIFF_BYTES) {
    diff = diff.slice(0, MAX_BUNDLE_DIFF_BYTES) + '\n\n...[diff truncated for blinded bundle size limit]...\n';
  }
  return diff;
}

export const SANDBOX_ROOT_MARKER_FILE = '.ablation-sandbox-marker.json';

/**
 * Snapshot the sandboxRoot top-level listing (outside individual sandboxes) to detect
 * cross-run contamination such as an agent creating `<sandboxRoot>/CLAUDE.md` or stray files.
 * Allows the harness's own `.ablation-sandbox-marker.json` ONLY when its SHA-256 matches `expectedMarkerSha256`.
 */
export function scanSandboxRootTopLevel(sandboxRoot, expectedRunIds, { expectedMarkerSha256 = null } = {}) {
  const expected = new Set(expectedRunIds || []);
  const unexpected = [];
  if (!existsSync(sandboxRoot)) return unexpected;
  for (const entry of readdirSync(sandboxRoot, { withFileTypes: true }).sort((a, b) => cmpCodePoint(a.name, b.name))) {
    if (entry.name === SANDBOX_ROOT_MARKER_FILE) {
      if (expectedMarkerSha256) {
        try {
          const full = join(sandboxRoot, entry.name);
          const st = lstatSync(full);
          if (st.isSymbolicLink() || !st.isFile()) {
            unexpected.push(`${entry.name} (tampered)`);
          } else {
            const actualSha = sha256Buffer(readFileSync(full));
            if (actualSha !== expectedMarkerSha256) {
              unexpected.push(`${entry.name} (tampered)`);
            }
          }
        } catch {
          unexpected.push(`${entry.name} (unreadable)`);
        }
      }
      continue;
    }
    if (!expected.has(entry.name)) {
      unexpected.push(entry.name);
    }
  }
  return unexpected;
}
