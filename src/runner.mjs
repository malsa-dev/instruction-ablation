import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  chmodSync,
  copyFileSync,
  createWriteStream,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import {
  cleanupStaleCodexHomes as cleanupStaleCodexHomesBase,
  defaultCodexHomesRoot,
  resolveSpawnSpec,
  tryRemoveEmptyCodexHomesRoot,
} from './exec-util.mjs';
import {
  assertMapRunsInsideSandboxRoot,
  loadRunMap,
  mapPathFor,
  resetSandbox,
  writeJsonAtomic,
} from './sandbox.mjs';
import { scanSandboxRootTopLevel } from './snapshot.mjs';
import { isTranscriptComplete, summarizeTranscript } from './transcript.mjs';

const CLAUDE_CODE_KEEP = new Set([
  'CLAUDE_CODE_OAUTH_TOKEN',
  'CLAUDE_CODE_USE_BEDROCK',
  'CLAUDE_CODE_USE_VERTEX',
  'CLAUDE_CODE_USE_FOUNDRY',
  'CLAUDE_CODE_GIT_BASH_PATH',
  'CLAUDE_CODE_SKIP_AUTH_LOGIN',
]);

const ALWAYS_STRIP_SECRET_RE =
  /^(?:GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AZURE_CLIENT_SECRET|GCP_SERVICE_ACCOUNT|.*_DEPLOY_SECRET|.*_SECRET_KEY|.*_PRIVATE_KEY)$/i;

function cleanEnv(preset, extra = {}) {
  const env = { ...process.env };
  for (const k of Object.keys(env)) {
    if (k === 'CLAUDECODE' || /^CLAUDE_AGENT_SDK/.test(k) || /^ABLATION_/.test(k)) {
      delete env[k];
      continue;
    }
    if (/^CLAUDE_CODE_/.test(k) && !CLAUDE_CODE_KEEP.has(k)) {
      delete env[k];
      continue;
    }
    if (ALWAYS_STRIP_SECRET_RE.test(k)) {
      delete env[k];
      continue;
    }
    if (preset === 'codex' && /^(?:ANTHROPIC_API_KEY|CLAUDE_CONFIG_DIR)$/.test(k)) {
      delete env[k];
    }
    if (preset === 'claude' && /^(?:OPENAI_API_KEY|CODEX_HOME)$/.test(k)) {
      delete env[k];
    }
    if (preset === 'custom' && /^(?:ANTHROPIC_API_KEY|OPENAI_API_KEY|CLAUDE_CONFIG_DIR|CODEX_HOME)$/.test(k)) {
      delete env[k];
    }
  }
  return { ...env, ...extra };
}

function getPromptText(task) {
  return task.promptFile ? readFileSync(task.promptFile, 'utf8') : String(task.prompt ?? '');
}

export function buildInvocation(spec, runEntry, task, transcriptPath) {
  const promptText = getPromptText(task);
  const r = spec.runner;

  if (r.preset === 'custom') {
    if (!r.command) throw new Error('runner.preset="custom" requires runner.command');
    const vars = {
      '{baseDir}': spec.baseDir,
      '{dir}': runEntry.dir,
      '{id}': runEntry.id,
      '{task}': runEntry.task,
      '{cond}': runEntry.cond,
      '{prompt}': promptText,
      '{promptFile}': task.promptFile || '',
      '{model}': r.model || '',
      '{transcript}': transcriptPath,
    };
    const command = r.command.replaceAll('{baseDir}', spec.baseDir);
    const args = (r.args || []).map((a) =>
      a.replace(/\{(baseDir|dir|id|task|cond|prompt|promptFile|model|transcript)\}/g, (m) => vars[m]),
    );
    return { command, args, stdinText: null };
  }

  if (r.preset === 'codex') {
    const bin = r.binary ? r.binary.replaceAll('{baseDir}', spec.baseDir) : 'codex';
    const args = ['exec', '--json', '--sandbox', 'workspace-write', '--skip-git-repo-check'];
    if (r.enableWriteFence && r.codexBypassHookTrust !== false) {
      args.push('--dangerously-bypass-hook-trust');
    }
    if (r.model) args.push('--model', r.model);
    args.push('-');
    return { command: bin, args, stdinText: promptText };
  }

  // Default: Claude Code headless isolated project session.
  const bin = r.binary ? r.binary.replaceAll('{baseDir}', spec.baseDir) : 'claude';
  const args = [
    '-p',
    '--setting-sources', 'project',
    '--strict-mcp-config', '--mcp-config', '{"mcpServers":{}}',
    '--dangerously-skip-permissions',
    '--output-format', 'stream-json',
    '--verbose',
  ];
  if (r.disallowedTools.length > 0) {
    args.push('--disallowedTools', ...r.disallowedTools);
  }
  if (r.model) {
    args.push('--model', r.model);
  }
  return { command: bin, args, stdinText: promptText };
}

function killProcessTree(pid) {
  if (!pid) return;
  try {
    if (process.platform === 'win32') {
      execFileSync('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
    } else {
      try { process.kill(-pid, 'SIGKILL'); } catch { process.kill(pid, 'SIGKILL'); }
    }
  } catch {
    // ignore if already exited
  }
}

const activeIsolatedCodexHomes = new Set();
let codexHomeExitHookRegistered = false;

function registerCodexHomeExitCleanup() {
  if (codexHomeExitHookRegistered) return;
  codexHomeExitHookRegistered = true;
  const sweepActive = () => {
    const parentRoots = new Set();
    for (const dir of [...activeIsolatedCodexHomes]) {
      parentRoots.add(dirname(dir));
      try { rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
      activeIsolatedCodexHomes.delete(dir);
    }
    for (const root of parentRoots) {
      tryRemoveEmptyCodexHomesRoot(root);
    }
  };
  process.once('exit', sweepActive);
}

export { defaultCodexHomesRoot };

export function cleanupStaleCodexHomes(opts = {}) {
  return cleanupStaleCodexHomesBase({ ...opts, activeDirs: activeIsolatedCodexHomes });
}

function assertSafeCodexHomesRoot(root) {
  const st = lstatSync(root);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Unsafe isolated CODEX_HOME root "${root}": expected a non-symlink directory.`);
  }
  if (process.platform !== 'win32' && typeof process.getuid === 'function') {
    if (st.uid !== process.getuid()) {
      throw new Error(`Unsafe isolated CODEX_HOME root "${root}": owned by uid ${st.uid}, expected ${process.getuid()}.`);
    }
    if ((st.mode & 0o022) !== 0) {
      chmodSync(root, 0o700);
    }
  }
}

/**
 * Create a clean per-run isolated `CODEX_HOME` under OS temp (NEVER inside experiment `runsDir`,
 * preventing experiment `baseDir` & hidden-oracle path leakage) copying ONLY authentication
 * and model-cache files (`auth.json`, `models_cache.json`). Refuses symlinked or foreign-owned
 * parent roots on POSIX shared `/tmp`.
 */
export function createIsolatedCodexHome(homesRoot = defaultCodexHomesRoot()) {
  const root = homesRoot || defaultCodexHomesRoot();
  cleanupStaleCodexHomes({ homesRoot: root });
  const srcCodexHome = process.env.CODEX_HOME || join(homedir(), '.codex');
  mkdirSync(root, { recursive: true, mode: 0o700 });
  assertSafeCodexHomesRoot(root);
  const isoDir = join(root, `ch-${process.pid}-${randomBytes(6).toString('hex')}`);
  mkdirSync(isoDir, { recursive: true, mode: 0o700 });
  for (const fileName of ['auth.json', 'models_cache.json']) {
    const src = join(srcCodexHome, fileName);
    if (existsSync(src)) {
      const dst = join(isoDir, fileName);
      try {
        copyFileSync(src, dst);
        if (process.platform !== 'win32') {
          try { chmodSync(dst, 0o600); } catch { /* ignore */ }
        }
      } catch {
        // ignore if unreadable
      }
    }
  }
  registerCodexHomeExitCleanup();
  activeIsolatedCodexHomes.add(isoDir);
  return isoDir;
}

export async function runOne(spec, runEntry, task) {
  mkdirSync(spec.runsDir, { recursive: true });
  const outPath = join(spec.runsDir, `${runEntry.id}.jsonl`);
  const errPath = `${outPath}.err`;

  // Preserve any previous failed/incomplete attempt before retrying
  if (existsSync(outPath)) {
    let attempt = 1;
    while (existsSync(join(spec.runsDir, `${runEntry.id}.attempt-${attempt}.jsonl`))) attempt++;
    try { renameSync(outPath, join(spec.runsDir, `${runEntry.id}.attempt-${attempt}.jsonl`)); } catch { /* ignore */ }
    if (existsSync(errPath)) {
      try { renameSync(errPath, join(spec.runsDir, `${runEntry.id}.attempt-${attempt}.jsonl.err`)); } catch { /* ignore */ }
    }
  }

  const inv = buildInvocation(spec, runEntry, task, outPath);
  const spawnSpec = resolveSpawnSpec(inv.command, inv.args, runEntry.dir);
  if (spawnSpec.unsafeCmdArgError) {
    writeFileSync(errPath, spawnSpec.unsafeCmdArgError + '\n', 'utf8');
    return {
      id: runEntry.id,
      task: runEntry.task,
      cond: runEntry.cond,
      rep: runEntry.rep,
      exitCode: 1,
      timedOut: false,
      error: spawnSpec.unsafeCmdArgError,
      complete: false,
      isError: true,
      seconds: 0,
      transcriptPath: outPath,
    };
  }
  if (spawnSpec.missingExecutable) {
    const msg = `Runner executable not found: ${inv.command}`;
    writeFileSync(errPath, msg + '\n', 'utf8');
    return {
      id: runEntry.id,
      task: runEntry.task,
      cond: runEntry.cond,
      rep: runEntry.rep,
      exitCode: 127,
      timedOut: false,
      error: msg,
      complete: false,
      isError: true,
      seconds: 0,
      transcriptPath: outPath,
    };
  }

  const isolatedCodexHome = spec.runner.preset === 'codex'
    ? createIsolatedCodexHome()
    : null;
  const cleanupCodexHome = () => {
    if (isolatedCodexHome) {
      activeIsolatedCodexHomes.delete(isolatedCodexHome);
      try { rmSync(isolatedCodexHome, { recursive: true, force: true }); } catch { /* ignore */ }
      tryRemoveEmptyCodexHomesRoot(dirname(isolatedCodexHome));
    }
  };

  // NEVER pass ABLATION_TRANSCRIPT into agent environment (leaks experiment baseDir & hidden tests!).
  // Custom runners receive `{transcript}` via args template if needed.
  const extraEnv = {
    ABLATION_RUN_ID: runEntry.id,
    ABLATION_SANDBOX_DIR: runEntry.dir,
  };
  if (isolatedCodexHome) {
    extraEnv.CODEX_HOME = isolatedCodexHome;
  }
  const env = cleanEnv(spec.runner.preset, extraEnv);

  const t0 = Date.now();
  return await new Promise((resolvePromise) => {
    const outStream = createWriteStream(outPath);
    const errStream = createWriteStream(errPath);
    let settled = false;
    let timedOut = false;

    let child;
    try {
      child = spawn(spawnSpec.command, spawnSpec.args, {
        cwd: runEntry.dir,
        env,
        windowsHide: true,
        shell: spawnSpec.shell,
        windowsVerbatimArguments: spawnSpec.windowsVerbatimArguments,
        detached: process.platform !== 'win32',
        stdio: [inv.stdinText !== null ? 'pipe' : 'ignore', 'pipe', 'pipe'],
      });
    } catch (spawnErr) {
      cleanupCodexHome();
      outStream.end(() => {
        errStream.end(() => {
          resolvePromise({
            id: runEntry.id,
            task: runEntry.task,
            cond: runEntry.cond,
            rep: runEntry.rep,
            exitCode: 1,
            timedOut: false,
            error: spawnErr.message,
            complete: false,
            isError: true,
            seconds: Math.round((Date.now() - t0) / 1000),
            transcriptPath: outPath,
          });
        });
      });
      return;
    }

    if (inv.stdinText !== null && child.stdin) {
      child.stdin.on('error', () => { /* ignore EPIPE if child exits early */ });
      child.stdin.end(inv.stdinText, 'utf8');
    }

    child.stdout.pipe(outStream);
    child.stderr.pipe(errStream);

    const timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(child.pid);
    }, Math.max(5, spec.runner.timeoutSec) * 1000);

    const finish = (code, errMsg = null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      cleanupCodexHome();

      try { child.stdout.unpipe(outStream); child.stdout.destroy(); } catch { /* ignore */ }
      try { child.stderr.unpipe(errStream); child.stderr.destroy(); } catch { /* ignore */ }

      outStream.end(() => {
        errStream.end(() => {
          const complete = isTranscriptComplete(outPath);
          const summary = complete ? summarizeTranscript(outPath) : null;
          const isError = Boolean(errMsg || timedOut || code !== 0 || summary?.isError);
          resolvePromise({
            id: runEntry.id,
            task: runEntry.task,
            cond: runEntry.cond,
            rep: runEntry.rep,
            exitCode: code,
            timedOut,
            error: errMsg,
            complete,
            isError,
            seconds: Math.round((Date.now() - t0) / 1000),
            transcriptPath: outPath,
          });
        });
      });
    };

    child.on('error', (err) => finish(1, err.message));
    child.on('exit', (code) => {
      const drainTimer = setTimeout(() => finish(code ?? 1), 250);
      child.once('close', (closeCode) => {
        clearTimeout(drainTimer);
        finish(closeCode ?? code ?? 1);
      });
    });
  });
}

function acquireRunLock(runsDir) {
  mkdirSync(runsDir, { recursive: true });
  const lockPath = join(runsDir, '.run.lock');
  try {
    writeFileSync(lockPath, JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }), { flag: 'wx' });
    return () => {
      try { unlinkSync(lockPath); } catch { /* ignore */ }
    };
  } catch (err) {
    if (err && err.code === 'EEXIST') {
      let stale = false;
      try {
        const info = JSON.parse(readFileSync(lockPath, 'utf8'));
        if (Number.isInteger(info.pid) && info.pid > 0) {
          try {
            process.kill(info.pid, 0);
          } catch (kErr) {
            if (kErr && kErr.code === 'ESRCH') stale = true;
          }
        }
      } catch {
        stale = true;
      }
      if (stale) {
        try { unlinkSync(lockPath); } catch { /* ignore */ }
        writeFileSync(lockPath, JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }), { flag: 'wx' });
        return () => {
          try { unlinkSync(lockPath); } catch { /* ignore */ }
        };
      }
      throw new Error(`Another "instruction-ablation run" is already active (lock: ${lockPath}). Wait for it to finish before launching another run.`);
    }
    throw err;
  }
}

export async function runAll(
  spec,
  { concurrency = 2, only = null, dryRun = false, allowModified = false, force = false, onProgress = null } = {},
) {
  const mapDoc = loadRunMap(spec);
  assertMapRunsInsideSandboxRoot(mapDoc, spec);
  if (!allowModified && mapDoc.preregistrationSha256 !== spec.preregistrationSha256) {
    throw new Error(
      `Preregistration mismatch: config/conditions/fixtures/oracles changed since build (map=${mapDoc.preregistrationSha256.slice(0, 12)}, current=${spec.preregistrationSha256.slice(0, 12)}). Rebuild with "build --force" or pass --allow-modified.`,
    );
  }

  const taskById = Object.fromEntries(spec.tasks.map((t) => [t.id, t]));
  const allIds = new Set((mapDoc.runs || []).map((r) => r.id));
  let onlySet = null;
  if (Array.isArray(only) && only.length > 0) {
    const unknown = only.filter((id) => !allIds.has(id));
    if (unknown.length > 0) {
      throw new Error(`Unknown run id(s) in --only: ${unknown.join(', ')}`);
    }
    onlySet = new Set(only);
  }

  const queue = (mapDoc.runs || []).filter((r) => {
    if (onlySet && !onlySet.has(r.id)) return false;
    if (force) return true;
    const outPath = join(spec.runsDir, `${r.id}.jsonl`);
    if (!isTranscriptComplete(outPath)) return true;
    // Allow re-running runs that previously ended with an error (e.g. API 429 / turn.failed / non-zero)
    const summary = summarizeTranscript(outPath);
    return summary.isError === true;
  });

  if (dryRun) {
    return queue.map((r) => {
      const outPath = join(spec.runsDir, `${r.id}.jsonl`);
      const inv = buildInvocation(spec, r, taskById[r.task], outPath);
      const spawnSpec = resolveSpawnSpec(inv.command, inv.args, r.dir);
      if (spawnSpec.unsafeCmdArgError) {
        throw new Error(spawnSpec.unsafeCmdArgError);
      }
      return { id: r.id, task: r.task, cond: r.cond, rep: r.rep, dir: r.dir, command: inv.command, argsCount: inv.args.length };
    });
  }

  cleanupStaleCodexHomes({ runsDir: spec.runsDir });
  const releaseLock = acquireRunLock(spec.runsDir);
  try {
    const results = [];
    const expectedIds = (mapDoc.runs || []).map((r) => r.id);
    const limit = Math.max(1, Math.min(Number(concurrency) || 1, queue.length || 1));

    const worker = async () => {
      while (queue.length > 0) {
        const entry = queue.shift();
        const outPath = join(spec.runsDir, `${entry.id}.jsonl`);
        const errPath = `${outPath}.err`;
        // Reset dirty sandbox before retrying a previously attempted incomplete/failed run
        if (existsSync(outPath) || existsSync(errPath)) {
          const resetInfo = resetSandbox(spec, entry);
          entry.baseCommitSha = resetInfo.baseCommitSha;
          entry.instructionSha256 = resetInfo.instructionSha256;
          // Persist immediately so mid-batch crashes never leave stale baseCommitSha in map.json
          writeJsonAtomic(mapPathFor(spec), mapDoc);
        }
        const res = await runOne(spec, entry, taskById[entry.task]);

        // Detect external contamination inside sandboxRoot (e.g., an agent creating <sandboxRoot>/CLAUDE.md)
        const unexpectedTop = scanSandboxRootTopLevel(spec.sandboxRoot, expectedIds, {
          expectedMarkerSha256: mapDoc.sandboxMarkerSha256 || null,
        });
        if (unexpectedTop.length > 0) {
          res.externalContamination = unexpectedTop;
          const prev = new Set(mapDoc.externalContamination || []);
          for (const u of unexpectedTop) prev.add(u);
          mapDoc.externalContamination = [...prev];
          writeJsonAtomic(mapPathFor(spec), mapDoc);
        }

        results.push(res);
        if (onProgress) onProgress(res);
      }
    };
    await Promise.all(Array.from({ length: limit }, worker));

    return results;
  } finally {
    releaseLock();
  }
}
