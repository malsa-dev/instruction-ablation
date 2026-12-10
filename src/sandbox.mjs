import { createHash, randomBytes, randomInt } from 'node:crypto';
import {
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { cleanupStaleCodexHomes, normalizeCmpPath, safeGit } from './exec-util.mjs';
import { isPathInsideSandbox } from './fence.mjs';
import {
  SANDBOX_ROOT_MARKER_FILE,
  baselinesDirFor,
  captureSandboxBaseline,
  snapshotsDirFor,
} from './snapshot.mjs';
import { findAncestorInstructionFiles } from './spec.mjs';

const FENCE_SCRIPT = fileURLToPath(new URL('./fence.mjs', import.meta.url));
export const BUNDLE_MARKER_FILE = '.ablation-bundle-marker.json';

function sha256File(p) {
  return existsSync(p) ? createHash('sha256').update(readFileSync(p)).digest('hex') : null;
}

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function shuffleRuns(items, seed = null) {
  const arr = [...items];
  const rng = seed != null ? mulberry32(seed) : null;
  for (let i = arr.length - 1; i > 0; i--) {
    const j = rng ? Math.floor(rng() * (i + 1)) : randomInt(0, i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

/**
 * Build a shell-agnostic hook invocation command using Base64-encoded `file://` URL so install paths
 * containing spaces, Unicode, `#`, `$`, backticks, quotes, `&`, `%`, or `()` NEVER break under
 * bash, sh, cmd.exe, or PowerShell.
 */
export function buildFenceHookCommand(scriptPath = FENCE_SCRIPT) {
  const b64Url = Buffer.from(pathToFileURL(resolve(scriptPath)).href, 'utf8').toString('base64');
  return `node -e "import(Buffer.from('${b64Url}','base64').toString()).then(function(m){m.runFenceFromStdin()})"`;
}

function buildClaudeSettings(spec) {
  const preToolUse = [];
  if (spec.runner.enableWriteFence) {
    preToolUse.push({
      matcher: 'Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell|Read|Glob|Grep',
      hooks: [{ type: 'command', command: buildFenceHookCommand(), timeout: 30 }],
    });
  }
  const extraPre = spec.runner.extraHooks?.PreToolUse;
  if (Array.isArray(extraPre)) preToolUse.push(...extraPre);

  const hooks = {};
  if (preToolUse.length > 0) hooks.PreToolUse = preToolUse;
  if (spec.runner.extraHooks) {
    for (const [event, list] of Object.entries(spec.runner.extraHooks)) {
      if (event === 'PreToolUse') continue;
      hooks[event] = list;
    }
  }
  return { hooks };
}

function buildCodexHooks(spec) {
  if (!spec.runner.enableWriteFence) return null;
  return {
    hooks: {
      PreToolUse: [
        {
          matcher: 'Bash|Shell|Write|Edit|Read',
          hooks: [{ type: 'command', command: buildFenceHookCommand(), timeout: 30 }],
        },
      ],
    },
  };
}

/**
 * Safely copy a directory tree into a sandbox:
 * - skips `.git` and `node_modules` (matching preregistration hash rules)
 * - dereferences symlinks so edits inside a sandbox can NEVER mutate the source fixture
 * - rejects symlinks whose targets escape the source root
 */
function safeCopyTree(srcRoot, dstRoot, { maxFileBytes = Infinity } = {}) {
  const realSrcRoot = realpathSync(srcRoot);
  cpSync(srcRoot, dstRoot, {
    recursive: true,
    dereference: true,
    filter: (src) => {
      const rel = relative(srcRoot, src);
      if (!rel) return true;
      const parts = rel.split(/[\\/]/);
      if (parts.includes('.git') || parts.includes('node_modules')) return false;

      const lst = lstatSync(src);
      if (lst.isSymbolicLink()) {
        const realTarget = realpathSync(src);
        const relTarget = relative(realSrcRoot, realTarget);
        if (relTarget.startsWith('..') || isAbsolute(relTarget)) {
          throw new Error(`Refusing to copy symlink escaping fixture/copyDir root: ${src} -> ${realTarget}`);
        }
      }
      const st = statSync(src);
      if (st.isFile() && st.size > maxFileBytes) return false;
      return true;
    },
  });
}

export function mapPathFor(spec) {
  return join(spec.runsDir, 'map.json');
}

export function writeJsonAtomic(filePath, obj) {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmp = `${filePath}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`;
  writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  renameSync(tmp, filePath);
}

export function loadRunMap(spec) {
  const mp = mapPathFor(spec);
  if (!existsSync(mp)) {
    throw new Error(`Run map not found at ${mp}. Run "instruction-ablation build" first.`);
  }
  return JSON.parse(readFileSync(mp, 'utf8'));
}

/**
 * Verify every run directory recorded in map.json actually resides inside this experiment's
 * current `spec.sandboxRoot` (prevents a copied experiment directory from mutating the original's sandboxes).
 */
export function assertMapRunsInsideSandboxRoot(mapDoc, spec) {
  for (const r of mapDoc.runs || []) {
    if (!r?.dir || !isPathInsideSandbox(r.dir, spec.sandboxRoot)) {
      throw new Error(
        `Run "${r?.id}" directory (${r?.dir}) lies outside current sandboxRoot (${spec.sandboxRoot}). Rebuild with "instruction-ablation build --force".`,
      );
    }
  }
}

/**
 * Refuse build --force or score while another live `instruction-ablation run` holds `.run.lock`.
 */
export function assertNoActiveRunLock(runsDir) {
  const lockPath = join(runsDir, '.run.lock');
  if (!existsSync(lockPath)) return;
  let info = null;
  try {
    info = JSON.parse(readFileSync(lockPath, 'utf8'));
  } catch {
    return;
  }
  if (info && Number.isInteger(info.pid) && info.pid > 0) {
    try {
      process.kill(info.pid, 0);
      throw new Error(
        `Another "instruction-ablation run" (pid ${info.pid}) is currently active (lock: ${lockPath}). Wait for it to finish first.`,
      );
    } catch (err) {
      if (err && err.code === 'ESRCH') return;
      if (err && err.code === 'EPERM') {
        throw new Error(
          `Another "instruction-ablation run" (pid ${info.pid}) is currently active (lock: ${lockPath}). Wait for it to finish first.`,
        );
      }
      throw err;
    }
  }
}

function safeRemoveSandboxDir(dirPath, sandboxRoot) {
  if (!dirPath || !existsSync(dirPath)) return;
  const normDir = resolve(dirPath);
  const normRoot = resolve(sandboxRoot);
  if (normDir === normRoot) return;
  if (!isPathInsideSandbox(normDir, normRoot)) return;
  rmSync(normDir, { recursive: true, force: true });
}

const GENERATED_BUNDLE_FILES = ['diff.patch', 'reply.md', 'state.txt'];

/**
 * Remove ONLY tool-generated blinded bundle files (`diff.patch`, `reply.md`, `state.txt`) inside
 * directories listed in `.ablation-bundle-marker.json`, plus `JUDGE_PROMPT.md` and the marker itself.
 * Only removes a `<blind_id>` directory when it becomes empty — NEVER deletes reviewer notes or
 * unrelated user files placed inside `bundleDir` or `bundle/<blind_id>/`!
 */
export function clearBundleDirSafe(bundleDir) {
  if (!bundleDir || !existsSync(bundleDir)) return;
  const markerPath = join(bundleDir, BUNDLE_MARKER_FILE);
  if (!existsSync(markerPath)) return;

  let marker = null;
  try {
    marker = JSON.parse(readFileSync(markerPath, 'utf8'));
  } catch {
    return;
  }
  if (!marker || marker.magic !== 'instruction-ablation-bundle-v1') return;

  for (const bid of marker.blindIds || []) {
    if (typeof bid !== 'string' || !/^[a-f0-9]{6,32}$/i.test(bid)) continue;
    const sub = resolve(bundleDir, bid);
    if (!isPathInsideSandbox(sub, bundleDir) || sub === resolve(bundleDir)) continue;
    if (!existsSync(sub)) continue;
    try {
      const st = lstatSync(sub);
      if (st.isSymbolicLink() || !st.isDirectory()) continue;
    } catch {
      continue;
    }
    for (const fname of GENERATED_BUNDLE_FILES) {
      const fp = join(sub, fname);
      if (existsSync(fp)) {
        try {
          const fst = lstatSync(fp);
          if (!fst.isSymbolicLink() && fst.isFile()) {
            rmSync(fp, { force: true });
          }
        } catch { /* ignore */ }
      }
    }
    // Remove `<blind_id>` dir ONLY if empty (preserves any reviewer-added notes/files!)
    try {
      if (readdirSync(sub).length === 0) {
        rmdirSync(sub);
      }
    } catch { /* keep non-empty dir */ }
  }
  const promptPath = join(bundleDir, 'JUDGE_PROMPT.md');
  if (existsSync(promptPath)) rmSync(promptPath, { force: true });
  rmSync(markerPath, { force: true });
}

function hasStaleRunArtifacts(runsDir) {
  if (!existsSync(runsDir)) return false;
  for (const name of readdirSync(runsDir)) {
    if (
      name === 'scores.json' ||
      name === 'blind-map.json' ||
      name === '.snapshots' ||
      name === '.baselines' ||
      name.endsWith('.jsonl') ||
      name.endsWith('.jsonl.err')
    ) {
      return true;
    }
  }
  return false;
}

function clearPreviousRunArtifacts(spec) {
  if (existsSync(spec.runsDir)) {
    for (const name of readdirSync(spec.runsDir)) {
      if (
        name === 'map.json' ||
        name === 'scores.json' ||
        name === 'blind-map.json' ||
        name.endsWith('.jsonl') ||
        name.endsWith('.jsonl.err')
      ) {
        rmSync(join(spec.runsDir, name), { force: true });
      } else if (name.startsWith('.codex-home-')) {
        rmSync(join(spec.runsDir, name), { recursive: true, force: true });
      }
    }
    const snapDir = snapshotsDirFor(spec);
    if (existsSync(snapDir)) rmSync(snapDir, { recursive: true, force: true });
    const baseDir = baselinesDirFor(spec);
    if (existsSync(baseDir)) rmSync(baseDir, { recursive: true, force: true });
  }
  clearBundleDirSafe(spec.bundleDir);
}

/**
 * Validate that explicit `{baseDir}` or absolute oracle paths referenced by `command` checks
 * (both `check.command` and `check.args`) actually exist at build time.
 */
function assertCommandOraclesExist(spec) {
  for (const t of spec.tasks) {
    for (let ci = 0; ci < (t.checks || []).length; ci++) {
      const chk = t.checks[ci];
      if (chk.type !== 'command') continue;

      const rawCmd = String(chk.command ?? '');
      if (rawCmd && !rawCmd.includes('{dir}')) {
        const expandedCmd = rawCmd.replaceAll('{baseDir}', spec.baseDir);
        if (rawCmd.includes('{baseDir}') || isAbsolute(expandedCmd)) {
          if (!existsSync(expandedCmd)) {
            throw new Error(
              `Task "${t.id}" check[${ci}] ("${chk.id || chk.type}") references missing oracle command: ${expandedCmd}`,
            );
          }
        }
      }

      if (!Array.isArray(chk.args)) continue;
      for (const rawArg of chk.args) {
        const s = String(rawArg);
        if (!s.includes('{baseDir}')) continue;
        const expanded = s.replaceAll('{baseDir}', spec.baseDir);
        const eqIdx = expanded.indexOf('=');
        const candidate = eqIdx > 0 && expanded.startsWith('-') ? expanded.slice(eqIdx + 1) : expanded;
        if (!existsSync(candidate)) {
          throw new Error(
            `Task "${t.id}" check[${ci}] ("${chk.id || chk.type}") references missing oracle path: ${candidate}`,
          );
        }
      }
    }
  }
}

function populateSandbox(spec, task, cond, id, dir) {
  safeCopyTree(task.fixtureDir, dir);

  // Inject condition instruction file (validated inside sandbox)
  const targetPath = resolve(dir, cond.targetFile);
  if (!isPathInsideSandbox(targetPath, dir)) {
    throw new Error(`Condition "${cond.id}" targetFile escapes sandbox: ${cond.targetFile}`);
  }
  mkdirSync(dirname(targetPath), { recursive: true });
  if (cond.sourceFile) {
    cpSync(cond.sourceFile, targetPath);
  } else if (cond.inlineText != null) {
    writeFileSync(targetPath, cond.inlineText, 'utf8');
  }
  const instructionSha256 = sha256File(targetPath);

  // Inject optional extra directories (e.g. skills) for this condition
  for (const extra of cond.copyDirs) {
    if (!existsSync(extra.from)) continue;
    const dest = resolve(dir, extra.to);
    if (!isPathInsideSandbox(dest, dir)) {
      throw new Error(`Condition "${cond.id}" copyDir escapes sandbox: ${extra.to}`);
    }
    mkdirSync(dirname(dest), { recursive: true });
    safeCopyTree(extra.from, dest, { maxFileBytes: extra.maxFileBytes });
  }

  // Inject identical sandbox hooks across all conditions
  const claudeSettings = buildClaudeSettings(spec);
  if (Object.keys(claudeSettings.hooks).length > 0) {
    mkdirSync(join(dir, '.claude'), { recursive: true });
    writeFileSync(join(dir, '.claude', 'settings.json'), JSON.stringify(claudeSettings, null, 2) + '\n', 'utf8');
  }
  if (spec.runner.preset === 'codex') {
    const codexHooks = buildCodexHooks(spec);
    if (codexHooks) {
      mkdirSync(join(dir, '.codex'), { recursive: true });
      writeFileSync(join(dir, '.codex', 'hooks.json'), JSON.stringify(codexHooks, null, 2) + '\n', 'utf8');
    }
  }

  // Ensure a clean root `.git` does not pre-exist before running safeGit
  const rootGit = join(dir, '.git');
  if (existsSync(rootGit)) rmSync(rootGit, { recursive: true, force: true });

  // Deterministic git base commit isolated from global config/hooksPath
  const fixedDateEnv = {
    GIT_AUTHOR_DATE: '2000-01-01T00:00:00Z',
    GIT_COMMITTER_DATE: '2000-01-01T00:00:00Z',
  };
  safeGit(dir, ['init', '-q', '-b', 'main']);
  safeGit(dir, ['config', 'core.autocrlf', 'false']);
  safeGit(dir, ['add', '-A']);
  safeGit(
    dir,
    ['-c', 'user.name=ablation-base', '-c', 'user.email=base@example.invalid', 'commit', '-q', '--allow-empty', '-m', 'base'],
    { envExtra: fixedDateEnv },
  );
  const baseCommitSha = safeGit(dir, ['rev-parse', 'HEAD']).trim();

  // Overlay uncommitted coworker WIP files AFTER base commit so diff/preservation checks work
  if (task.wipDir) {
    safeCopyTree(task.wipDir, dir);
  }

  // Capture harness-owned complete baseline snapshot (including gitignored fixture files, WIP, and hooks)
  captureSandboxBaseline(spec, id, dir);

  return { baseCommitSha, instructionSha256 };
}

/**
 * Reset a sandbox cleanly back to its initial pre-run state before retrying an incomplete/failed run.
 */
export function resetSandbox(spec, runEntry) {
  const task = spec.tasks.find((t) => t.id === runEntry.task);
  const cond = spec.conditions.find((c) => c.id === runEntry.cond);
  if (!task || !cond) throw new Error(`Cannot reset sandbox for unknown task/cond: ${runEntry.task}/${runEntry.cond}`);
  if (!isPathInsideSandbox(runEntry.dir, spec.sandboxRoot)) {
    throw new Error(`Refusing to reset sandbox outside sandboxRoot: ${runEntry.dir}`);
  }
  if (existsSync(runEntry.dir)) rmSync(runEntry.dir, { recursive: true, force: true });
  return populateSandbox(spec, task, cond, runEntry.id, runEntry.dir);
}

export function buildSandboxes(spec, { force = false, allowAncestorInstructions = false } = {}) {
  assertNoActiveRunLock(spec.runsDir);
  cleanupStaleCodexHomes({ runsDir: spec.runsDir });
  assertCommandOraclesExist(spec);

  const ancestors = findAncestorInstructionFiles(spec.sandboxRoot);
  if (ancestors.length > 0 && !allowAncestorInstructions && !spec.allowAncestorInstructions) {
    const winHint = process.platform === 'win32'
      ? ' Tip on Windows: OS temp (%TEMP%) lives under your home directory; set "sandboxRoot" to a folder outside your home directory (e.g. "C:/ablation-sandboxes") in ablation.config.json, or pass --allow-ancestor-instructions.'
      : ' Set "sandboxRoot" in ablation.config.json to a directory without ancestor CLAUDE.md/AGENTS.md/GEMINI.md, or pass --allow-ancestor-instructions to explicitly acknowledge contamination.';
    throw new Error(
      `Refusing to build sandboxes under "${spec.sandboxRoot}": ancestor instruction file(s) would leak into every condition (${ancestors.join(', ')}).${winHint}`,
    );
  }

  const configHash = createHash('sha256').update(normalizeCmpPath(spec.configPath)).digest('hex').slice(0, 16);
  const sandboxMarkerPath = join(spec.sandboxRoot, SANDBOX_ROOT_MARKER_FILE);
  let prevSandboxMarker = null;
  if (existsSync(sandboxMarkerPath)) {
    try {
      const parsed = JSON.parse(readFileSync(sandboxMarkerPath, 'utf8'));
      if (parsed && parsed.magic === 'instruction-ablation-sandbox-root-v1') {
        prevSandboxMarker = parsed;
      }
    } catch {
      // ignore unreadable marker
    }
  }

  const mp = mapPathFor(spec);
  const hadMap = existsSync(mp);
  const hadStaleRuns = !hadMap && hasStaleRunArtifacts(spec.runsDir);
  if (hadMap) {
    if (!force) {
      throw new Error(`Run map already exists at ${mp}. Pass --force to rebuild sandboxes.`);
    }
    try {
      const prev = JSON.parse(readFileSync(mp, 'utf8'));
      for (const r of prev.runs || []) {
        safeRemoveSandboxDir(r.dir, spec.sandboxRoot);
      }
    } catch {
      // ignore corrupted map when rebuilding with --force
    }
    clearPreviousRunArtifacts(spec);
  } else if (hadStaleRuns) {
    if (!force) {
      throw new Error(
        `Stale run artifacts already exist in ${spec.runsDir} without map.json. Pass --force to clear them and rebuild cleanly.`,
      );
    }
    clearPreviousRunArtifacts(spec);
  }

  // Clean up previous sandboxes recorded by our sandboxRoot marker when rebuilding (including after `rm -rf runs`)
  if (prevSandboxMarker && Array.isArray(prevSandboxMarker.runIds)) {
    const existingPrevIds = prevSandboxMarker.runIds.filter(
      (id) => typeof id === 'string' && /^[a-f0-9]{4,32}$/i.test(id) && existsSync(resolve(spec.sandboxRoot, id)),
    );
    if (existingPrevIds.length > 0) {
      const sameExperimentCleanRebuild = !hadMap && !hadStaleRuns && prevSandboxMarker.configHash === configHash;
      if (!force && !sameExperimentCleanRebuild) {
        throw new Error(
          `Existing sandboxes from another build/experiment remain in ${spec.sandboxRoot}. Pass --force or configure a distinct "sandboxRoot".`,
        );
      }
      for (const id of existingPrevIds) {
        safeRemoveSandboxDir(resolve(spec.sandboxRoot, id), spec.sandboxRoot);
      }
    }
  }

  mkdirSync(spec.sandboxRoot, { recursive: true });
  mkdirSync(spec.runsDir, { recursive: true });

  const planned = [];
  const createdDirs = [];
  const usedIds = new Set();
  const rng = spec.seed != null ? mulberry32(spec.seed ^ 0x9e3779b9) : null;

  const nextId = () => {
    while (true) {
      const id = rng
        ? Math.floor(rng() * 0x100000000).toString(16).padStart(8, '0').slice(0, 6)
        : randomBytes(3).toString('hex');
      if (!usedIds.has(id)) {
        usedIds.add(id);
        return id;
      }
    }
  };

  try {
    for (const task of spec.tasks) {
      for (const cond of spec.conditions) {
        for (let rep = 1; rep <= spec.replicates; rep++) {
          const id = nextId();
          const dir = resolve(spec.sandboxRoot, id);
          if (existsSync(dir)) safeRemoveSandboxDir(dir, spec.sandboxRoot);

          createdDirs.push(dir);
          const { baseCommitSha, instructionSha256 } = populateSandbox(spec, task, cond, id, dir);

          planned.push({
            id,
            task: task.id,
            cond: cond.id,
            rep,
            dir,
            targetFile: cond.targetFile,
            baseCommitSha,
            instructionSha256,
          });
        }
      }
    }
  } catch (err) {
    for (const d of createdDirs) {
      try { safeRemoveSandboxDir(d, spec.sandboxRoot); } catch { /* ignore */ }
    }
    throw err;
  }

  const runs = shuffleRuns(planned, spec.seed);
  const buildNonce = randomBytes(8).toString('hex');
  writeJsonAtomic(sandboxMarkerPath, {
    magic: 'instruction-ablation-sandbox-root-v1',
    configHash,
    buildNonce,
    runIds: runs.map((r) => r.id),
  });
  const sandboxMarkerSha256 = sha256File(sandboxMarkerPath);

  const mapDoc = {
    schemaVersion: 3,
    buildNonce,
    name: spec.name,
    builtAt: new Date().toISOString(),
    preregistrationSha256: spec.preregistrationSha256,
    seed: spec.seed,
    replicates: spec.replicates,
    decisionMargin: spec.decisionMargin,
    baselineConditionId: spec.baselineConditionId,
    sandboxRoot: spec.sandboxRoot,
    sandboxMarkerSha256,
    ancestorInstructionFiles: ancestors,
    runs,
  };
  writeJsonAtomic(mp, mapDoc);
  return mapDoc;
}
