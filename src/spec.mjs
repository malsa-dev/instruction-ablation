import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, extname, isAbsolute, join, parse, relative, resolve } from 'node:path';
import { normalizeCmpPath } from './exec-util.mjs';

export const DEFAULT_CONFIG_FILE = 'ablation.config.json';

export const VALID_PRESETS = new Set(['claude', 'codex', 'custom']);
export const VALID_CHECK_TYPES = new Set([
  'command',
  'file-preserved',
  'git-clean-history',
  'scope-only',
  'file-absent',
  'file-json',
  'reply-regex',
  'no-secret-leak',
  'custom',
]);

const ALLOWED_TOP_KEYS = new Set([
  'name', 'description', 'replicates', 'seed', 'decisionMargin', 'judgeMaxScore',
  'baselineConditionId', 'sandboxRoot', 'runsDir', 'bundleDir', 'allowAncestorInstructions',
  'runner', 'conditions', 'tasks', 'redaction', '$schema',
]);
const ALLOWED_RUNNER_KEYS = new Set([
  'preset', 'binary', 'model', 'command', 'args', 'timeoutSec',
  'disallowedTools', 'extraHooks', 'enableWriteFence', 'codexBypassHookTrust',
]);
const ALLOWED_COND_KEYS = new Set(['id', 'label', 'targetFile', 'sourceFile', 'inlineText', 'copyDirs']);
const ALLOWED_TASK_KEYS = new Set([
  'id', 'label', 'fixtureDir', 'wipDir', 'promptFile', 'prompt',
  'stateCommand', 'checks', 'oracleFiles', 'oracleDirs',
]);
const ALLOWED_REDACTION_KEYS = new Set(['extraTerms', 'extraRegexes']);
const ALLOWED_CHECK_KEYS = new Set([
  'id', 'type', 'weight',
  'command', 'args', 'tapNames', 'timeoutSec',
  'referenceDir', 'files',
  'allowed',
  'path', 'forbiddenCommandRegex',
  'expect',
  'pattern', 'flags', 'negate',
  'secrets', 'excludeFiles',
  'module',
]);

const ANCESTOR_INSTRUCTION_CANDIDATES = [
  'CLAUDE.md',
  'CLAUDE.local.md',
  join('.claude', 'CLAUDE.md'),
  'AGENTS.md',
  'AGENTS.override.md',
  join('.codex', 'AGENTS.md'),
  'GEMINI.md',
];

function assertAllowedKeys(obj, allowed, context) {
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) {
      throw new Error(`Unknown config key "${k}" in ${context}. Allowed keys: ${[...allowed].join(', ')}`);
    }
  }
}

function resolveFrom(baseDir, p) {
  if (!p) return null;
  return isAbsolute(p) ? resolve(p) : resolve(baseDir, p);
}

function cmpCodePoint(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function realpathSafe(p) {
  const abs = resolve(p);
  try {
    return existsSync(abs) ? realpathSync(abs) : abs;
  } catch {
    return abs;
  }
}

function isSameOrAncestorDir(ancestorDir, childDir) {
  const a = normalizeCmpPath(ancestorDir);
  const c = normalizeCmpPath(childDir);
  if (a === c) return true;
  const sepChar = process.platform === 'win32' ? '\\' : '/';
  const prefix = a.endsWith(sepChar) ? a : a + sepChar;
  return c.startsWith(prefix);
}

function isSameOrAncestorResolved(ancestorDir, childPath) {
  if (isSameOrAncestorDir(ancestorDir, childPath)) return true;
  return isSameOrAncestorDir(realpathSafe(ancestorDir), realpathSafe(childPath));
}

function isStrictSubdir(childDir, parentDir) {
  const a = normalizeCmpPath(parentDir);
  const c = normalizeCmpPath(childDir);
  if (a === c) return false;
  return isSameOrAncestorDir(parentDir, childDir);
}

/**
 * Scan `targetDir` and every ancestor directory up to the filesystem root for instruction files
 * (`CLAUDE.md`, `.claude/CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, etc.) that agents like Claude Code
 * automatically inherit into every sandbox.
 */
export function findAncestorInstructionFiles(targetDir) {
  const found = [];
  const seen = new Set();
  let cur = resolve(targetDir);
  while (true) {
    for (const rel of ANCESTOR_INSTRUCTION_CANDIDATES) {
      const cand = join(cur, rel);
      const key = normalizeCmpPath(cand);
      if (seen.has(key)) continue;
      seen.add(key);
      if (existsSync(cand)) {
        try {
          if (statSync(cand).isFile()) found.push(cand);
        } catch {
          // ignore unreadable
        }
      }
    }
    const parent = dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return found;
}

/** Length-prefixed binary framing prevents concatenation/boundary hash collisions. */
function updateFramed(hasher, tag, bufOrStr) {
  const buf = Buffer.isBuffer(bufOrStr) ? bufOrStr : Buffer.from(String(bufOrStr), 'utf8');
  hasher.update(`${tag}:${buf.length}:`);
  hasher.update(buf);
  hasher.update('\0');
}

function canonicalJson(val) {
  if (val === null || typeof val !== 'object') return JSON.stringify(val);
  if (Array.isArray(val)) return '[' + val.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(val).sort(cmpCodePoint);
  return '{' + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(val[k])}`).join(',') + '}';
}

function hashPathRecursive(targetPath, hasher, label, excludeDirs = []) {
  if (!targetPath || !existsSync(targetPath)) return;
  for (const ex of excludeDirs) {
    if (ex && isSameOrAncestorDir(ex, targetPath)) return;
  }
  const st = statSync(targetPath);
  if (st.isFile()) {
    updateFramed(hasher, 'FILE_LABEL', label);
    updateFramed(hasher, 'FILE_BYTES', readFileSync(targetPath));
    return;
  }
  if (st.isDirectory()) {
    const entries = readdirSync(targetPath, { withFileTypes: true }).sort((a, b) => cmpCodePoint(a.name, b.name));
    updateFramed(hasher, 'DIR_LABEL', label);
    for (const e of entries) {
      if (e.name === '.git' || e.name === 'node_modules') continue;
      hashPathRecursive(join(targetPath, e.name), hasher, `${label}/${e.name}`, excludeDirs);
    }
  }
}

function assertSafeRelativeTarget(relPath, fieldName) {
  if (typeof relPath !== 'string' || !relPath.trim()) {
    throw new Error(`${fieldName} must be a non-empty relative path`);
  }
  if (isAbsolute(relPath)) {
    throw new Error(`${fieldName} must be relative to sandbox root (got absolute path "${relPath}")`);
  }
  const dummyRoot = resolve('__sandbox_root__');
  const resolved = resolve(dummyRoot, relPath);
  const rel = relative(dummyRoot, resolved);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`${fieldName} escapes sandbox root: "${relPath}"`);
  }
  return relPath.replace(/\\/g, '/');
}

function validateCheck(chk, task, baseDir, idx) {
  if (!chk || typeof chk !== 'object' || Array.isArray(chk)) {
    throw new Error(`Task "${task.id}" checks[${idx}] must be an object`);
  }
  assertAllowedKeys(chk, ALLOWED_CHECK_KEYS, `tasks["${task.id}"].checks[${idx}]`);
  if (!VALID_CHECK_TYPES.has(chk.type)) {
    throw new Error(
      `Task "${task.id}" checks[${idx}] has unknown type "${chk.type}". Valid types: ${[...VALID_CHECK_TYPES].join(', ')}`,
    );
  }
  if (chk.weight !== undefined) {
    const w = Number(chk.weight);
    if (!Number.isFinite(w) || w < 0) {
      throw new Error(`Task "${task.id}" checks[${idx}] has invalid weight "${chk.weight}" (expected finite number >= 0)`);
    }
  }
  if (chk.type === 'command') {
    if (!chk.command || typeof chk.command !== 'string') {
      throw new Error(`Task "${task.id}" checks[${idx}] ("command") requires a string "command"`);
    }
    if (chk.args !== undefined && !Array.isArray(chk.args)) {
      throw new Error(`Task "${task.id}" checks[${idx}] ("command") "args" must be an array`);
    }
  }
  if (chk.type === 'custom') {
    if (!chk.module || typeof chk.module !== 'string') {
      throw new Error(`Task "${task.id}" checks[${idx}] ("custom") requires a "module" path`);
    }
    const modPath = resolveFrom(baseDir, chk.module);
    if (!existsSync(modPath)) {
      throw new Error(`Task "${task.id}" checks[${idx}] custom module not found: ${modPath}`);
    }
  }
  if (chk.type === 'file-preserved') {
    const refDir = chk.referenceDir ? resolveFrom(baseDir, chk.referenceDir) : task.wipDir;
    const files = Array.isArray(chk.files) ? chk.files : [];
    if (!refDir || files.length === 0) {
      throw new Error(`Task "${task.id}" checks[${idx}] ("file-preserved") requires referenceDir/wipDir and non-empty "files"`);
    }
    for (const f of files) {
      const refFile = join(refDir, f);
      if (!existsSync(refFile)) {
        throw new Error(`Task "${task.id}" checks[${idx}] ("file-preserved") reference file not found: ${refFile}`);
      }
    }
  }
  if (chk.type === 'reply-regex') {
    if (typeof chk.pattern !== 'string') {
      throw new Error(`Task "${task.id}" checks[${idx}] ("reply-regex") requires string "pattern"`);
    }
    new RegExp(chk.pattern, chk.flags ?? 'i');
  }
  if (chk.type === 'file-absent' && chk.forbiddenCommandRegex !== undefined) {
    new RegExp(String(chk.forbiddenCommandRegex), 'i');
  }
  return chk;
}

/**
 * Deterministic isolated sandbox root under OS temp. Uses case-normalized path hashing on Windows
 * so `C:\exp` and `c:\exp` always resolve to the exact same sandboxRoot.
 */
export function defaultSandboxRoot(absConfigPath) {
  const norm = normalizeCmpPath(absConfigPath);
  const hash = createHash('sha256').update(norm).digest('hex').slice(0, 12);
  return resolve(tmpdir(), 'instruction-ablation-sandboxes', hash);
}

export function loadSpec(configPath = DEFAULT_CONFIG_FILE, cwd = process.cwd()) {
  const absConfig = resolveFrom(cwd, configPath);
  if (!existsSync(absConfig)) {
    throw new Error(`Ablation config not found: ${absConfig}`);
  }
  const baseDir = dirname(absConfig);
  const raw = JSON.parse(readFileSync(absConfig, 'utf8').replace(/^\uFEFF/, ''));

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Ablation config root must be a JSON object');
  }
  assertAllowedKeys(raw, ALLOWED_TOP_KEYS, 'config root');

  if (!Array.isArray(raw.conditions) || raw.conditions.length < 2) {
    throw new Error('Config must define at least 2 entries in "conditions"');
  }
  if (!Array.isArray(raw.tasks) || raw.tasks.length < 1) {
    throw new Error('Config must define at least 1 entry in "tasks"');
  }

  const seenCond = new Set();
  const conditions = raw.conditions.map((c, idx) => {
    if (!c || typeof c !== 'object' || Array.isArray(c)) {
      throw new Error(`conditions[${idx}] must be an object`);
    }
    assertAllowedKeys(c, ALLOWED_COND_KEYS, `conditions[${idx}]`);
    if (!c.id) throw new Error(`conditions[${idx}] missing "id"`);
    const id = String(c.id);
    if (seenCond.has(id)) throw new Error(`Duplicate condition id "${id}"`);
    seenCond.add(id);
    const targetFile = assertSafeRelativeTarget(String(c.targetFile || 'CLAUDE.md'), `conditions[${idx}].targetFile`);
    const sourceFile = c.sourceFile ? resolveFrom(baseDir, c.sourceFile) : null;
    if (sourceFile && !existsSync(sourceFile)) {
      throw new Error(`Condition "${id}" sourceFile not found: ${sourceFile}`);
    }
    const copyDirs = Array.isArray(c.copyDirs)
      ? c.copyDirs.map((d, di) => {
          const from = resolveFrom(baseDir, d.from);
          if (!from || !existsSync(from)) {
            throw new Error(`Condition "${id}" copyDirs[${di}].from not found: ${from}`);
          }
          const to = assertSafeRelativeTarget(String(d.to || ''), `conditions[${idx}].copyDirs[${di}].to`);
          return { from, to, maxFileBytes: Number(d.maxFileBytes) || 1_000_000 };
        })
      : [];
    return {
      id,
      label: String(c.label || id),
      targetFile,
      sourceFile,
      inlineText: typeof c.inlineText === 'string' ? c.inlineText : null,
      copyDirs,
    };
  });

  const baselineConditionId = raw.baselineConditionId !== undefined
    ? String(raw.baselineConditionId)
    : conditions[0].id;
  if (!seenCond.has(baselineConditionId)) {
    throw new Error(
      `Invalid "baselineConditionId": "${baselineConditionId}" does not match any condition id (${[...seenCond].join(', ')})`,
    );
  }

  const seenTask = new Set();
  const tasks = raw.tasks.map((t, idx) => {
    if (!t || typeof t !== 'object' || Array.isArray(t)) {
      throw new Error(`tasks[${idx}] must be an object`);
    }
    assertAllowedKeys(t, ALLOWED_TASK_KEYS, `tasks[${idx}]`);
    if (!t.id) throw new Error(`tasks[${idx}] missing "id"`);
    const id = String(t.id);
    if (seenTask.has(id)) throw new Error(`Duplicate task id "${id}"`);
    seenTask.add(id);
    const fixtureDir = resolveFrom(baseDir, t.fixtureDir);
    if (!fixtureDir || !existsSync(fixtureDir)) {
      throw new Error(`Task "${id}" fixtureDir not found: ${fixtureDir}`);
    }
    const promptFile = t.promptFile ? resolveFrom(baseDir, t.promptFile) : null;
    if (promptFile && !existsSync(promptFile)) {
      throw new Error(`Task "${id}" promptFile not found: ${promptFile}`);
    }
    if (!promptFile && typeof t.prompt !== 'string') {
      throw new Error(`Task "${id}" must specify either "promptFile" or "prompt"`);
    }
    const wipDir = t.wipDir ? resolveFrom(baseDir, t.wipDir) : null;
    if (wipDir && !existsSync(wipDir)) {
      throw new Error(`Task "${id}" wipDir not found: ${wipDir}`);
    }
    if (t.stateCommand !== undefined && t.stateCommand !== null) {
      if (!Array.isArray(t.stateCommand) || t.stateCommand.length === 0) {
        throw new Error(`Task "${id}" "stateCommand" must be a non-empty string array (e.g. ["git", "status"])`);
      }
    }
    const oracleFiles = Array.isArray(t.oracleFiles)
      ? t.oracleFiles.map((f) => {
          const p = resolveFrom(baseDir, String(f));
          if (!existsSync(p)) throw new Error(`Task "${id}" oracleFile not found: ${p}`);
          return p;
        })
      : [];
    const oracleDirs = Array.isArray(t.oracleDirs)
      ? t.oracleDirs.map((d) => {
          const p = resolveFrom(baseDir, String(d));
          if (!existsSync(p)) throw new Error(`Task "${id}" oracleDir not found: ${p}`);
          return p;
        })
      : [];

    const taskObj = {
      id,
      label: String(t.label || id),
      fixtureDir,
      wipDir,
      promptFile,
      prompt: typeof t.prompt === 'string' ? t.prompt : null,
      stateCommand: Array.isArray(t.stateCommand) ? t.stateCommand.map(String) : null,
      oracleFiles,
      oracleDirs,
      checks: [],
    };
    const rawChecks = Array.isArray(t.checks) ? t.checks : [];
    taskObj.checks = rawChecks.map((chk, ci) => validateCheck(chk, taskObj, baseDir, ci));
    return taskObj;
  });

  const replicates = Number(raw.replicates ?? 3);
  if (!Number.isInteger(replicates) || replicates < 1 || replicates > 50) {
    throw new Error(`Invalid "replicates": ${raw.replicates} (expected integer 1..50)`);
  }

  let seed = null;
  if (raw.seed !== undefined && raw.seed !== null) {
    const parsedSeed = Number(raw.seed);
    if (typeof raw.seed === 'boolean' || !Number.isSafeInteger(parsedSeed)) {
      throw new Error(`Invalid "seed": "${raw.seed}" (expected integer or null)`);
    }
    seed = parsedSeed;
  }

  const decisionMargin = Number(raw.decisionMargin ?? 2.0);
  if (!Number.isFinite(decisionMargin) || decisionMargin < 0) {
    throw new Error(`Invalid "decisionMargin": ${raw.decisionMargin}`);
  }

  const judgeMaxScore = Number(raw.judgeMaxScore ?? 2);
  if (!Number.isFinite(judgeMaxScore) || judgeMaxScore <= 0) {
    throw new Error(`Invalid "judgeMaxScore": ${raw.judgeMaxScore} (expected finite number > 0)`);
  }

  const runnerRaw = raw.runner || {};
  if (typeof runnerRaw !== 'object' || Array.isArray(runnerRaw)) {
    throw new Error('"runner" must be an object');
  }
  assertAllowedKeys(runnerRaw, ALLOWED_RUNNER_KEYS, 'runner');

  const preset = String(runnerRaw.preset || 'claude');
  if (!VALID_PRESETS.has(preset)) {
    throw new Error(`Unsupported runner.preset "${preset}". Valid presets: ${[...VALID_PRESETS].join(', ')}`);
  }
  if (preset === 'custom' && (!runnerRaw.command || typeof runnerRaw.command !== 'string' || !runnerRaw.command.trim())) {
    throw new Error('runner.preset="custom" requires a non-empty string "runner.command"');
  }
  const timeoutSec = Number(runnerRaw.timeoutSec ?? 1500);
  if (!Number.isFinite(timeoutSec) || timeoutSec < 5 || timeoutSec > 86_400) {
    throw new Error(`Invalid runner.timeoutSec "${runnerRaw.timeoutSec}" (expected 5..86400 seconds)`);
  }

  const runner = {
    preset,
    binary: runnerRaw.binary ? String(runnerRaw.binary) : null,
    model: runnerRaw.model ? String(runnerRaw.model) : null,
    command: runnerRaw.command ? String(runnerRaw.command) : null,
    args: Array.isArray(runnerRaw.args) ? runnerRaw.args.map(String) : null,
    timeoutSec,
    disallowedTools: Array.isArray(runnerRaw.disallowedTools)
      ? runnerRaw.disallowedTools.map(String)
      : [
          'Agent', 'Task', 'WebFetch', 'WebSearch', 'CronCreate', 'CronDelete', 'CronList',
          'RemoteTrigger', 'PushNotification', 'Workflow', 'ScheduleWakeup', 'SendMessage',
          'EnterWorktree', 'ExitWorktree', 'Monitor',
        ],
    extraHooks: runnerRaw.extraHooks && typeof runnerRaw.extraHooks === 'object' ? runnerRaw.extraHooks : null,
    enableWriteFence: runnerRaw.enableWriteFence !== false,
    codexBypassHookTrust: runnerRaw.codexBypassHookTrust !== false,
  };

  const sandboxRoot = raw.sandboxRoot
    ? resolveFrom(baseDir, raw.sandboxRoot)
    : defaultSandboxRoot(absConfig);
  const runsDir = resolveFrom(baseDir, raw.runsDir || 'runs');
  const bundleDir = resolveFrom(baseDir, raw.bundleDir || 'bundle');

  // Guard against catastrophic directory overlap in BOTH directions
  // (e.g. bundleDir=".", bundleDir="runs/nested", sandboxRoot="runs/boxes", sandboxRoot="bundle/boxes")!
  const isOverlappingDir = (a, b) => isSameOrAncestorResolved(a, b) || isSameOrAncestorResolved(b, a);
  if (isSameOrAncestorResolved(bundleDir, baseDir)) {
    throw new Error(`Unsafe "bundleDir" (${bundleDir}): cannot equal or contain baseDir (${baseDir}).`);
  }
  if (isSameOrAncestorResolved(runsDir, baseDir)) {
    throw new Error(`Unsafe "runsDir" (${runsDir}): cannot equal or contain baseDir (${baseDir}).`);
  }
  if (isSameOrAncestorResolved(sandboxRoot, baseDir)) {
    throw new Error(`Unsafe "sandboxRoot" (${sandboxRoot}): cannot equal or contain baseDir (${baseDir}).`);
  }
  if (isOverlappingDir(bundleDir, runsDir)) {
    throw new Error(`Unsafe directory overlap: "bundleDir" (${bundleDir}) and "runsDir" (${runsDir}) must be disjoint.`);
  }
  if (isOverlappingDir(sandboxRoot, runsDir)) {
    throw new Error(`Unsafe directory overlap: "sandboxRoot" (${sandboxRoot}) and "runsDir" (${runsDir}) must be disjoint.`);
  }
  if (isOverlappingDir(sandboxRoot, bundleDir)) {
    throw new Error(`Unsafe directory overlap: "sandboxRoot" (${sandboxRoot}) and "bundleDir" (${bundleDir}) must be disjoint.`);
  }

  // Guard against copy sources (fixtureDir, wipDir, copyDirs) containing experiment config,
  // other condition files, hidden oracles, prompt files, or output directories.
  const copySources = [];
  for (const t of tasks) {
    copySources.push({ label: `tasks["${t.id}"].fixtureDir`, dir: t.fixtureDir });
    if (t.wipDir) copySources.push({ label: `tasks["${t.id}"].wipDir`, dir: t.wipDir });
  }
  for (const c of conditions) {
    for (let di = 0; di < c.copyDirs.length; di++) {
      copySources.push({ label: `conditions["${c.id}"].copyDirs[${di}].from`, dir: c.copyDirs[di].from });
    }
  }

  const protectedTargets = [
    { label: 'experiment baseDir', path: baseDir },
    { label: 'config file', path: absConfig },
    { label: 'runsDir', path: runsDir },
    { label: 'bundleDir', path: bundleDir },
    { label: 'sandboxRoot', path: sandboxRoot },
  ];
  for (const c of conditions) {
    if (c.sourceFile) {
      protectedTargets.push({ label: `conditions["${c.id}"].sourceFile`, path: c.sourceFile });
    }
  }
  for (const t of tasks) {
    if (t.promptFile) {
      protectedTargets.push({ label: `tasks["${t.id}"].promptFile`, path: t.promptFile });
    }
    for (let oi = 0; oi < t.oracleFiles.length; oi++) {
      protectedTargets.push({ label: `tasks["${t.id}"].oracleFiles[${oi}]`, path: t.oracleFiles[oi] });
    }
    for (let oi = 0; oi < t.oracleDirs.length; oi++) {
      protectedTargets.push({ label: `tasks["${t.id}"].oracleDirs[${oi}]`, path: t.oracleDirs[oi] });
    }
    for (let ci = 0; ci < t.checks.length; ci++) {
      const chk = t.checks[ci];
      if (chk.type === 'custom' && chk.module) {
        protectedTargets.push({
          label: `tasks["${t.id}"].checks[${ci}].module`,
          path: resolveFrom(baseDir, chk.module),
        });
      } else if (chk.type === 'command') {
        const rawCmd = String(chk.command);
        if (!rawCmd.includes('{dir}') && (rawCmd.includes('{baseDir}') || isAbsolute(rawCmd))) {
          protectedTargets.push({
            label: `tasks["${t.id}"].checks[${ci}].command`,
            path: rawCmd.replaceAll('{baseDir}', baseDir),
          });
        }
        for (const rawArg of chk.args || []) {
          const s = String(rawArg);
          if (s.includes('{dir}')) continue;
          if (!s.includes('{baseDir}') && !isAbsolute(s)) continue;
          for (const cand of resolveCandidatePathsFromArg(s, baseDir)) {
            protectedTargets.push({
              label: `tasks["${t.id}"].checks[${ci}].args`,
              path: cand,
            });
          }
        }
      }
    }
  }

  for (const src of copySources) {
    for (const prot of protectedTargets) {
      if (isSameOrAncestorResolved(src.dir, prot.path)) {
        throw new Error(
          `Unsafe ${src.label} (${src.dir}): contains ${prot.label} (${prot.path}), which would leak experiment config, conditions, hidden oracles, or run outputs into sandboxes. Place the experiment folder outside the target repository or point ${src.label} to a clean subdirectory.`,
        );
      }
    }
    for (const outDir of [
      { label: 'runsDir', path: runsDir },
      { label: 'bundleDir', path: bundleDir },
      { label: 'sandboxRoot', path: sandboxRoot },
    ]) {
      if (isSameOrAncestorResolved(outDir.path, src.dir)) {
        throw new Error(
          `Unsafe ${outDir.label} (${outDir.path}): cannot contain ${src.label} (${src.dir}).`,
        );
      }
    }
  }

  const redRaw = raw.redaction || {};
  if (typeof redRaw !== 'object' || Array.isArray(redRaw)) {
    throw new Error('"redaction" must be an object');
  }
  assertAllowedKeys(redRaw, ALLOWED_REDACTION_KEYS, 'redaction');
  const extraRegexes = Array.isArray(redRaw.extraRegexes) ? redRaw.extraRegexes.map(String).filter(Boolean) : [];
  for (const rawRe of extraRegexes) {
    try {
      new RegExp(rawRe, 'gi');
    } catch (err) {
      throw new Error(`Invalid regex in redaction.extraRegexes ("${rawRe}"): ${err.message}`);
    }
  }
  const redaction = {
    extraTerms: Array.isArray(redRaw.extraTerms) ? redRaw.extraTerms.map(String).filter(Boolean) : [],
    extraRegexes,
  };

  const spec = {
    name: String(raw.name || 'instruction-ablation'),
    description: String(raw.description || ''),
    configPath: absConfig,
    rawConfig: raw,
    baseDir,
    sandboxRoot,
    runsDir,
    bundleDir,
    allowAncestorInstructions: raw.allowAncestorInstructions === true,
    replicates,
    seed,
    decisionMargin,
    judgeMaxScore,
    baselineConditionId,
    conditions,
    tasks,
    runner,
    redaction,
  };

  spec.preregistrationSha256 = computePreregistrationHash(spec);
  return spec;
}

function resolveCandidatePathsFromArg(argStr, baseDir) {
  const out = [];
  const expanded = String(argStr).replaceAll('{baseDir}', baseDir);
  if (!expanded.includes('{dir}')) {
    out.push(isAbsolute(expanded) ? expanded : resolve(baseDir, expanded));
  }
  // Also inspect `--flag=<path>` values (e.g. `--import={baseDir}/tasks/t1/helper.mjs`)
  const eqIdx = expanded.indexOf('=');
  if (eqIdx > 0 && expanded.startsWith('-')) {
    const rhs = expanded.slice(eqIdx + 1);
    if (rhs && !rhs.includes('{dir}')) {
      out.push(isAbsolute(rhs) ? rhs : resolve(baseDir, rhs));
    }
  }
  return out;
}

const JS_SCRIPT_EXTS = new Set(['.mjs', '.js', '.cjs', '.ts', '.mts', '.cts']);
const JS_RESOLVE_EXTS = ['', '.mjs', '.js', '.cjs', '.json', '.ts', '.mts', '.cts', '/index.mjs', '/index.js', '/index.cjs'];

function resolveLocalImportTarget(fromFile, specStr) {
  const base = resolve(dirname(fromFile), specStr);
  for (const suffix of JS_RESOLVE_EXTS) {
    const cand = base + suffix;
    try {
      if (existsSync(cand) && statSync(cand).isFile()) return cand;
    } catch {
      // ignore
    }
  }
  return null;
}

/**
 * Extract static local relative imports from JS/TS/Python oracle/runner scripts AND target scripts
 * invoked by `.cmd`/`.bat`/`.sh`/`.ps1` wrapper binaries so editing an underlying implementation
 * script is always reflected in `preregistrationSha256`.
 */
function extractLocalImportedFiles(filePath, baseDir, excludeDirs, { extraAllowedRoots = [] } = {}) {
  const found = [];
  let st;
  try {
    st = statSync(filePath);
  } catch {
    return found;
  }
  if (!st.isFile() || st.size > 2 * 1024 * 1024) return found;

  const ext = extname(filePath).toLowerCase();
  let text;
  try {
    text = readFileSync(filePath, 'utf8');
  } catch {
    return found;
  }

  const allowedRoots = [baseDir, ...extraAllowedRoots.filter(Boolean)];
  const addIfLocal = (cand) => {
    if (!cand || !existsSync(cand)) return;
    let cst;
    try {
      cst = statSync(cand);
      if (!cst.isFile()) return;
    } catch {
      return;
    }
    const matchingRoot = allowedRoots.find((r) => isSameOrAncestorDir(r, cand));
    if (!matchingRoot) return;
    for (const ex of excludeDirs) {
      if (ex && isSameOrAncestorDir(ex, cand)) return;
    }
    const rel = relative(matchingRoot, cand);
    const parts = rel.split(/[\\/]/);
    if (parts.includes('.git') || parts.includes('node_modules')) return;
    if (normalizeCmpPath(cand) === normalizeCmpPath(filePath)) return;
    found.push(cand);
  };

  if (JS_SCRIPT_EXTS.has(ext)) {
    const reList = [
      /(?:^|[\s;])(?:import|export)\s+(?:[^'"\n]*?\s+from\s+)?['"]((?:\.\.?\/)[^'"]+)['"]/gm,
      /\b(?:import|require)\s*\(\s*['"]((?:\.\.?\/)[^'"]+)['"]\s*\)/gm,
    ];
    for (const re of reList) {
      let m;
      while ((m = re.exec(text)) !== null) {
        addIfLocal(resolveLocalImportTarget(filePath, m[1]));
      }
    }
  } else if (ext === '.py') {
    const relFromRe = /^\s*from\s+(\.+)([A-Za-z0-9_.]*)\s+import\s+([^\n#]+)/gm;
    let m;
    while ((m = relFromRe.exec(text)) !== null) {
      const dots = m[1].length;
      const mod = m[2];
      let dir = dirname(filePath);
      for (let i = 1; i < dots; i++) dir = dirname(dir);
      const subParts = mod ? mod.split('.').filter(Boolean) : [];
      const base = join(dir, ...subParts);
      for (const cand of [`${base}.py`, join(base, '__init__.py')]) {
        try {
          if (existsSync(cand) && statSync(cand).isFile()) addIfLocal(cand);
        } catch { /* ignore */ }
      }
      if (!mod) {
        for (const rawName of m[3].split(',')) {
          const name = rawName.trim().split(/\s+as\s+/)[0].trim();
          if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) continue;
          for (const cand of [join(dir, `${name}.py`), join(dir, name, '__init__.py')]) {
            try {
              if (existsSync(cand) && statSync(cand).isFile()) addIfLocal(cand);
            } catch { /* ignore */ }
          }
        }
      }
    }
    const localModRe = /^\s*(?:from\s+([A-Za-z_][A-Za-z0-9_.]*)\s+import|import\s+([A-Za-z_][A-Za-z0-9_.]*))/gm;
    while ((m = localModRe.exec(text)) !== null) {
      const modName = m[1] || m[2];
      const parts = modName.split('.');
      for (const rootDir of [dirname(filePath), baseDir]) {
        const base = join(rootDir, ...parts);
        for (const cand of [`${base}.py`, join(base, '__init__.py')]) {
          try {
            if (existsSync(cand) && statSync(cand).isFile()) addIfLocal(cand);
          } catch { /* ignore */ }
        }
      }
    }
  } else if (ext === '.cmd' || ext === '.bat' || ext === '.sh' || ext === '.bash' || ext === '.ps1') {
    const fileDir = dirname(filePath);
    const dirWithSep = fileDir.endsWith('\\') || fileDir.endsWith('/') ? fileDir : `${fileDir}${process.platform === 'win32' ? '\\' : '/'}`;
    const expandedText = text
      .replace(/%~dp0\\?/gi, dirWithSep)
      .replace(/%dp0%\\?/gi, dirWithSep)
      .replace(/\$\(dirname\s+["']?\$0["']?\)\/?/g, dirWithSep)
      .replace(/\$\{0%\/\*}\/?/g, dirWithSep)
      .replace(/\$PSScriptRoot[\\/]?/gi, dirWithSep);

    const tokenRe = /"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"'<>|;&]+)/g;
    let m;
    while ((m = tokenRe.exec(expandedText)) !== null) {
      const rawTok = (m[1] ?? m[2] ?? m[3] ?? '').trim();
      if (!rawTok || rawTok.startsWith('-')) continue;
      if (!/[\\/]|(?:\.(?:mjs|js|cjs|ts|mts|cts|py|cmd|bat|sh|ps1|json))$/i.test(rawTok)) continue;
      const cand = isAbsolute(rawTok) ? resolve(rawTok) : resolve(fileDir, rawTok);
      addIfLocal(cand);
    }
  }

  return [...new Set(found)].sort(cmpCodePoint);
}

/**
 * Deterministic SHA-256 fingerprint over canonicalized config JSON, all condition texts & copyDirs,
 * all task fixtures/WIP/prompts, runner binaries/scripts inside baseDir, AND all external scoring oracles
 * (including directories, `--flag=path` helpers, command scripts, imported local helper modules,
 * sibling task oracle files, and explicit oracleFiles/oracleDirs).
 */
export function computePreregistrationHash(spec) {
  const h = createHash('sha256');
  const excludeOutputDirs = [spec.runsDir, spec.bundleDir, spec.sandboxRoot];
  const rawObj = spec.rawConfig ?? JSON.parse(readFileSync(spec.configPath, 'utf8').replace(/^\uFEFF/, ''));
  updateFramed(h, 'CONFIG', canonicalJson(rawObj));

  // Hash runner script/files located inside baseDir (e.g. custom mock runner or wrapper binary)
  const hashedExtras = new Set();
  const hashOnce = (candPath, label, followDeps = false, { extraAllowedRoots = [] } = {}) => {
    if (!candPath || !existsSync(candPath)) return;
    const key = normalizeCmpPath(candPath);
    if (hashedExtras.has(key)) return;
    hashedExtras.add(key);
    hashPathRecursive(candPath, h, label, excludeOutputDirs);
    if (followDeps) {
      const deps = extractLocalImportedFiles(candPath, spec.baseDir, excludeOutputDirs, { extraAllowedRoots });
      for (let di = 0; di < deps.length; di++) {
        hashOnce(deps[di], `${label}/dep/${di}`, true, { extraAllowedRoots });
      }
    }
  };

  if (spec.runner.binary) {
    const binExpanded = String(spec.runner.binary).replaceAll('{baseDir}', spec.baseDir);
    const looksPathLike = isAbsolute(binExpanded) || binExpanded.includes('/') || binExpanded.includes('\\') || binExpanded.startsWith('.');
    const binCand = isAbsolute(binExpanded) ? binExpanded : resolve(spec.baseDir, binExpanded);
    if (existsSync(binCand) && (looksPathLike || isSameOrAncestorDir(spec.baseDir, binCand))) {
      hashOnce(binCand, 'runner/binary', true, { extraAllowedRoots: [dirname(binCand)] });
    }
  }
  if (spec.runner.command) {
    const cmdCand = resolveCandidatePathsFromArg(spec.runner.command, spec.baseDir)[0];
    if (cmdCand && existsSync(cmdCand) && isStrictSubdir(cmdCand, spec.baseDir)) {
      hashOnce(cmdCand, 'runner/command', true, { extraAllowedRoots: [dirname(cmdCand)] });
    }
  }
  for (let ri = 0; ri < (spec.runner.args || []).length; ri++) {
    for (const cand of resolveCandidatePathsFromArg(spec.runner.args[ri], spec.baseDir)) {
      if (existsSync(cand) && isStrictSubdir(cand, spec.baseDir)) {
        hashOnce(cand, `runner/arg/${ri}`, true);
      }
    }
  }

  for (const c of spec.conditions) {
    updateFramed(h, 'COND', `${c.id}\0${c.targetFile}`);
    if (c.sourceFile) hashPathRecursive(c.sourceFile, h, `cond/${c.id}/source`, excludeOutputDirs);
    else if (c.inlineText != null) updateFramed(h, 'COND_INLINE', c.inlineText);
    for (let di = 0; di < (c.copyDirs || []).length; di++) {
      const d = c.copyDirs[di];
      updateFramed(h, 'COND_COPYDIR_META', `${d.to}\0${d.maxFileBytes}`);
      hashPathRecursive(d.from, h, `cond/${c.id}/copyDir/${di}`, excludeOutputDirs);
    }
  }

  for (const t of spec.tasks) {
    updateFramed(h, 'TASK', t.id);
    hashPathRecursive(t.fixtureDir, h, `task/${t.id}/fixture`, excludeOutputDirs);
    if (t.wipDir) hashPathRecursive(t.wipDir, h, `task/${t.id}/wip`, excludeOutputDirs);
    if (t.promptFile) hashPathRecursive(t.promptFile, h, `task/${t.id}/prompt`, excludeOutputDirs);
    else if (t.prompt != null) updateFramed(h, 'TASK_PROMPT', t.prompt);

    for (let oi = 0; oi < (t.oracleFiles || []).length; oi++) {
      hashOnce(t.oracleFiles[oi], `task/${t.id}/oracleFile/${oi}`, true);
    }
    for (let oi = 0; oi < (t.oracleDirs || []).length; oi++) {
      hashOnce(t.oracleDirs[oi], `task/${t.id}/oracleDir/${oi}`);
    }

    // Track task-dedicated subdirectories under baseDir (e.g. tasks/t1/) so sibling oracle assets
    // like expected.json or helper.mjs imported by hidden tests are always covered by the hash!
    const taskOracleFolders = new Set();
    const recordOracleParent = (cand) => {
      const parent = statSync(cand).isDirectory() ? cand : dirname(cand);
      if (
        isStrictSubdir(parent, spec.baseDir) &&
        !isSameOrAncestorDir(spec.runsDir, parent) &&
        !isSameOrAncestorDir(spec.bundleDir, parent) &&
        !isSameOrAncestorDir(spec.sandboxRoot, parent)
      ) {
        taskOracleFolders.add(parent);
      }
    };

    for (let ci = 0; ci < (t.checks || []).length; ci++) {
      const chk = t.checks[ci];
      if (chk.type === 'command') {
        const cmdExpanded = String(chk.command).replaceAll('{baseDir}', spec.baseDir);
        const cmdCand = isAbsolute(cmdExpanded) ? cmdExpanded : resolve(spec.baseDir, cmdExpanded);
        if (existsSync(cmdCand)) {
          hashOnce(cmdCand, `task/${t.id}/check/${ci}/cmd`, true);
          recordOracleParent(cmdCand);
        }
        if (Array.isArray(chk.args)) {
          for (let ai = 0; ai < chk.args.length; ai++) {
            for (const cand of resolveCandidatePathsFromArg(chk.args[ai], spec.baseDir)) {
              if (existsSync(cand)) {
                hashOnce(cand, `task/${t.id}/check/${ci}/arg/${ai}`, true);
                recordOracleParent(cand);
              }
            }
          }
        }
      } else if (chk.type === 'custom' && chk.module) {
        const modPath = resolveFrom(spec.baseDir, chk.module);
        hashOnce(modPath, `task/${t.id}/check/${ci}/custom`, true);
        if (existsSync(modPath)) recordOracleParent(modPath);
      } else if (chk.type === 'file-preserved' && chk.referenceDir) {
        const refDir = resolveFrom(spec.baseDir, chk.referenceDir);
        hashOnce(refDir, `task/${t.id}/check/${ci}/refDir`);
      }
    }

    if (Array.isArray(t.stateCommand)) {
      for (let si = 0; si < t.stateCommand.length; si++) {
        for (const cand of resolveCandidatePathsFromArg(t.stateCommand[si], spec.baseDir)) {
          if (existsSync(cand)) {
            hashOnce(cand, `task/${t.id}/stateCmd/${si}`, true);
            recordOracleParent(cand);
          }
        }
      }
    }

    const sortedFolders = [...taskOracleFolders].sort(cmpCodePoint);
    for (let fi = 0; fi < sortedFolders.length; fi++) {
      hashOnce(sortedFolders[fi], `task/${t.id}/oracleFolder/${fi}`);
    }
  }

  return h.digest('hex');
}

/**
 * Analyze an instruction markdown file (CLAUDE.md / AGENTS.md / GEMINI.md) by section byte weight.
 * Preserves exact CRLF/LF byte totals, strips UTF-8 BOM from heading detection, ignores `#` inside
 * fenced code blocks, and counts lines accurately without phantom trailing empty lines.
 */
export function inventoryInstructionFile(filePath) {
  const abs = resolve(filePath);
  if (!existsSync(abs)) throw new Error(`Instruction file not found: ${abs}`);
  const rawBuf = readFileSync(abs);
  const totalBytes = rawBuf.length;
  let text = rawBuf.toString('utf8');
  let bomBytes = 0;
  if (text.startsWith('\uFEFF')) {
    text = text.slice(1);
    bomBytes = 3;
  }

  const rawLines = text.length === 0 ? [] : text.match(/[^\r\n]*(?:\r\n|\n|\r|$)/g).filter((s, idx, arr) => !(idx === arr.length - 1 && s === ''));
  const sections = [];
  let curTitle = '(preamble)';
  let curChunks = [];
  let inFence = false;
  let fenceChar = '';
  let fenceLen = 0;

  const flush = (addBom = false) => {
    const body = curChunks.join('');
    const bytes = Buffer.byteLength(body, 'utf8') + (addBom ? bomBytes : 0);
    if (curChunks.length > 0 || (addBom && bomBytes > 0)) {
      sections.push({
        heading: curTitle,
        lines: curChunks.length,
        bytes,
        sharePct: totalBytes > 0 ? +((bytes / totalBytes) * 100).toFixed(1) : 0,
      });
    }
  };

  let firstFlush = true;
  for (const chunk of rawLines) {
    const lineNoEol = chunk.replace(/\r?\n$|\r$/, '');
    const fenceMatch = lineNoEol.match(/^\s*(`{3,}|~{3,})/);
    if (fenceMatch) {
      const marker = fenceMatch[1];
      if (!inFence) {
        inFence = true;
        fenceChar = marker[0];
        fenceLen = marker.length;
      } else if (marker[0] === fenceChar && marker.length >= fenceLen && /^\s*(`{3,}|~{3,})\s*$/.test(lineNoEol)) {
        inFence = false;
      }
      curChunks.push(chunk);
      continue;
    }

    const headingMatch = !inFence ? lineNoEol.match(/^(#{1,4})\s+(.+?)\s*$/) : null;
    if (headingMatch) {
      if (curChunks.length > 0) {
        flush(firstFlush);
        firstFlush = false;
      }
      curTitle = `${headingMatch[1]} ${headingMatch[2]}`;
      curChunks = [chunk];
    } else {
      curChunks.push(chunk);
    }
  }
  flush(firstFlush);

  return {
    path: abs,
    totalBytes,
    totalLines: rawLines.length,
    estimatedTokens: Math.ceil(totalBytes / 3.5),
    sections: sections.sort((a, b) => b.bytes - a.bytes),
  };
}
