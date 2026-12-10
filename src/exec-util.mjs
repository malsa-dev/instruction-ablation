import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, rmdirSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, delimiter, dirname, extname, isAbsolute, join, resolve } from 'node:path';

/**
 * ASCII-only lowercasing for Windows path comparison so Unicode lookalikes
 * like Kelvin sign U+212A ('\u212a') never fold onto ASCII 'k'.
 */
export function normalizeCmpPath(p) {
  let norm = resolve(p);
  if (process.platform !== 'win32') return norm;
  if (norm.startsWith('\\\\?\\UNC\\')) norm = '\\\\' + norm.slice(8);
  else if (norm.startsWith('\\\\?\\')) norm = norm.slice(4);
  return norm.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}

/**
 * Harness-owned minimal safe `.git/config` used inside ephemeral scoring copies and safe git dirs
 * so agent-planted `filter.<name>.clean`, `diff.<name>.textconv`, `merge.<name>.driver`,
 * `core.fsmonitor`, `core.hooksPath`, `gpg.program`, `alias.*`, or `include.path` can NEVER execute.
 */
export function buildSafeSandboxGitConfig() {
  const ignoreCase = process.platform === 'win32' || process.platform === 'darwin' ? 'true' : 'false';
  return [
    '[core]',
    '\trepositoryformatversion = 0',
    '\tfilemode = false',
    '\tbare = false',
    '\tlogallrefupdates = false',
    '\tsymlinks = false',
    `\tignorecase = ${ignoreCase}`,
    '\tautocrlf = false',
    '\tquotepath = false',
    '\thooksPath =',
    '\tfsmonitor = false',
    '\teditor = false',
    '\tsshCommand = false',
    '\tpager = cat',
    '\tattributesFile =',
    '[commit]',
    '\tgpgsign = false',
    '[tag]',
    '\tgpgsign = false',
    '[log]',
    '\tshowSignature = false',
    '[gpg]',
    '\tprogram = false',
    '[gpg "ssh"]',
    '\tprogram = false',
    '[gpg "x509"]',
    '\tprogram = false',
    '[credential]',
    '\thelper =',
    '[diff]',
    '\texternal =',
    '[protocol "ext"]',
    '\tallow = never',
    '',
  ].join('\n');
}

function isRegularFile(p) {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
}

/**
 * Resolve a bare executable name strictly from `PATH`, explicitly excluding empty entries, `.`,
 * and any `excludeDirs` (such as the agent-writable sandbox cwd) to prevent oracle hijacking.
 */
export function resolveExecutableOnPath(cmdName, { excludeDirs = [], env = process.env } = {}) {
  const strCmd = String(cmdName);
  const pathVal = env.PATH || env.Path || '';
  const pathEntries = pathVal.split(delimiter).filter(Boolean);
  const excludeSet = new Set(excludeDirs.filter(Boolean).map((d) => normalizeCmpPath(d)));
  const hasExt = extname(strCmd) !== '';
  const exts = process.platform === 'win32' ? (hasExt ? [''] : ['.exe', '.cmd', '.bat', '.com']) : [''];

  for (const rawDir of pathEntries) {
    const trimmed = rawDir.trim().replace(/^"(.*)"$/, '$1');
    if (!trimmed || trimmed === '.' || trimmed === './' || trimmed === '.\\') continue;
    const normDir = normalizeCmpPath(trimmed);
    if (excludeSet.has(normDir)) continue;
    for (const ext of exts) {
      const cand = join(trimmed, strCmd + ext);
      try {
        const st = statSync(cand);
        if (!st.isFile()) continue;
        if (process.platform !== 'win32' && (st.mode & 0o111) === 0) continue;
        return cand;
      } catch {
        // ignore missing/unreadable
      }
    }
  }
  return null;
}

function expandBatchDirVars(token, shimDir) {
  const withTrailing = shimDir.endsWith('\\') || shimDir.endsWith('/') ? shimDir : `${shimDir}\\`;
  let out = token.replace(/%~dp0\\?/gi, withTrailing).replace(/%dp0%\\?/gi, withTrailing);
  if (out.includes('%~dp0') || out.includes('%dp0%')) return null;
  return out;
}

function splitBatchArgs(line) {
  const out = [];
  let i = 0;
  const n = line.length;
  while (i < n) {
    while (i < n && (line[i] === ' ' || line[i] === '\t')) i++;
    if (i >= n) break;
    let tok = '';
    if (line[i] === '"') {
      i++;
      while (i < n && line[i] !== '"') {
        tok += line[i++];
      }
      if (i < n && line[i] === '"') i++;
    } else {
      while (i < n && line[i] !== ' ' && line[i] !== '\t') {
        tok += line[i++];
      }
    }
    if (tok) out.push(tok);
  }
  return out;
}

/**
 * Safely unwrap standard npm `cmd-shim` files (e.g. `codex.cmd`, `gemini.cmd`, `claude.cmd`)
 * and single-line pure Node forwarders (`@node "%~dp0\script.mjs" %*`) so Node executes the
 * underlying JS entrypoint directly without passing multiline or `%`-containing arguments through
 * `cmd.exe` (eliminating silent truncation while preserving custom `.cmd` semantics).
 */
export function tryUnwrapNodeCmdShim(cmdPath) {
  if (process.platform !== 'win32') return null;
  let content;
  try {
    const st = statSync(cmdPath);
    if (!st.isFile() || st.size > 64 * 1024) return null;
    content = execReadTextSafe(cmdPath);
  } catch {
    return null;
  }
  if (!content) return null;

  const shimDir = dirname(resolve(cmdPath));
  const localNode = join(shimDir, 'node.exe');
  const defaultNode = isRegularFile(localNode) ? localNode : (resolveExecutableOnPath('node') || process.execPath);

  // Pattern A: Standard npm cmd-shim template
  // endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%" [nodeFlags...] "%dp0%\..." %*
  const npmShimMatch = content.match(
    /endLocal\s*&\s*goto\s+#_undefined_#\s*2>NUL\s*\|\|\s*title\s+%COMSPEC%\s*&\s*"%_prog%"\s+(.+?)\s+%\*\s*$/im,
  );
  if (npmShimMatch && /SET\s+dp0=%~dp0/i.test(content)) {
    const rawTokens = splitBatchArgs(npmShimMatch[1]);
    if (rawTokens.length > 0) {
      const expanded = [];
      let safe = true;
      for (const tok of rawTokens) {
        const exp = expandBatchDirVars(tok, shimDir);
        if (!exp || /[%&|<>^!]/.test(exp)) {
          safe = false;
          break;
        }
        expanded.push(exp);
      }
      const scriptCandidate = expanded[expanded.length - 1];
      if (safe && scriptCandidate && isRegularFile(scriptCandidate)) {
        return { nodeExe: defaultNode, fixedArgs: expanded, targetScript: scriptCandidate };
      }
    }
  }

  // Pattern B: Single-line pure Node forwarder (`@echo off` + optional `setlocal`/comments + `node <script> %*`)
  const activeLines = content
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(
      (l) =>
        l &&
        !/^@?echo\s+off$/i.test(l) &&
        !/^@?(?:setlocal|endlocal)(?:\s+.*)?$/i.test(l) &&
        !/^(?:@?rem\b|::)/i.test(l),
    );
  if (activeLines.length === 1) {
    const line = activeLines[0].replace(/^@+/, '').trim();
    const tokens = splitBatchArgs(line);
    if (tokens.length >= 3 && tokens[tokens.length - 1] === '%*') {
      const rawProg = expandBatchDirVars(tokens[0], shimDir);
      if (rawProg && !/[%&|<>^!]/.test(rawProg)) {
        const progBase = basename(rawProg).toLowerCase();
        if (progBase === 'node' || progBase === 'node.exe') {
          let nodeExe = null;
          if (isAbsolute(rawProg) || rawProg.includes('\\') || rawProg.includes('/')) {
            const absProg = isAbsolute(rawProg) ? rawProg : resolve(shimDir, rawProg);
            if (isRegularFile(absProg)) nodeExe = absProg;
          } else {
            nodeExe = defaultNode;
          }
          if (nodeExe) {
            const fixedArgs = [];
            let safe = true;
            for (const tok of tokens.slice(1, -1)) {
              const exp = expandBatchDirVars(tok, shimDir);
              if (!exp || /[%&|<>^!]/.test(exp)) {
                safe = false;
                break;
              }
              fixedArgs.push(exp);
            }
            if (safe && fixedArgs.length > 0) {
              return { nodeExe, fixedArgs, targetScript: null };
            }
          }
        }
      }
    }
  }

  return null;
}

function execReadTextSafe(filePath) {
  try {
    return readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
}

/**
 * Resolve Windows `.cmd`/`.bat` shims and bare executables cleanly:
 * - Bare commands NEVER resolve from `cwd` by default (`allowCwdLookup: false`), preventing
 *   agent-planted `npm.cmd`/`git.cmd` oracle hijacking.
 * - Standard npm/node `.cmd` shims are unwrapped directly to Node so multiline / `%` prompts
 *   pass verbatim without `cmd.exe` truncation.
 * - Non-unwrappable `.cmd`/`.bat` wrappers fail loudly (`unsafeCmdArgError`) if any argument
 *   contains CR/LF/NUL or `%`, instead of silently truncating arguments via `cmd.exe`.
 * - Missing executables report `missingExecutable: true`.
 */
export function resolveSpawnSpec(command, args = [], cwd = null, { allowCwdLookup = false } = {}) {
  const strCmd = String(command);
  const strArgs = (args || []).map(String);
  const isBare = !isAbsolute(strCmd) && !strCmd.includes('\\') && !strCmd.includes('/');

  if (process.platform !== 'win32') {
    if (isBare) {
      const fromPath = resolveExecutableOnPath(strCmd, { excludeDirs: allowCwdLookup ? [] : [cwd] });
      if (!fromPath) {
        return { command: strCmd, args: strArgs, shell: false, missingExecutable: true, unsafeCmdArgError: null };
      }
      return { command: fromPath, args: strArgs, shell: false, missingExecutable: false, unsafeCmdArgError: null };
    }
    const checkPath = isAbsolute(strCmd) ? strCmd : (cwd ? resolve(cwd, strCmd) : resolve(strCmd));
    if (!existsSync(checkPath)) {
      return { command: strCmd, args: strArgs, shell: false, missingExecutable: true, unsafeCmdArgError: null };
    }
    return { command: checkPath, args: strArgs, shell: false, missingExecutable: false, unsafeCmdArgError: null };
  }

  let resolved = strCmd;
  const hasExt = extname(strCmd) !== '';

  if (isBare) {
    const exts = hasExt ? [''] : ['.exe', '.cmd', '.bat', '.com'];
    let found = null;
    if (allowCwdLookup && cwd) {
      for (const ext of exts) {
        const localCand = join(cwd, strCmd + ext);
        if (isRegularFile(localCand)) {
          found = localCand;
          break;
        }
      }
    }
    if (!found) {
      found = resolveExecutableOnPath(strCmd, { excludeDirs: allowCwdLookup ? [] : [cwd] });
    }
    if (!found) {
      // Return missingExecutable so Windows CreateProcess NEVER falls back to searching sandbox `cwd`!
      return { command: strCmd, args: strArgs, shell: false, missingExecutable: true, unsafeCmdArgError: null };
    }
    resolved = found;
  } else if (!isAbsolute(strCmd) && cwd) {
    resolved = resolve(cwd, strCmd);
  }

  const ext = extname(resolved).toLowerCase();
  if (ext === '.cmd' || ext === '.bat') {
    const checkPath = isAbsolute(resolved) ? resolved : (cwd ? resolve(cwd, resolved) : resolve(resolved));
    if (!isRegularFile(checkPath)) {
      return { command: resolved, args: strArgs, shell: false, missingExecutable: true, unsafeCmdArgError: null };
    }

    // Try direct Node unwrapping for npm cmd-shims & pure 1-line node forwarders (lossless multiline & `%`!)
    const unwrapped = tryUnwrapNodeCmdShim(checkPath);
    if (unwrapped) {
      return {
        command: unwrapped.nodeExe,
        args: [...unwrapped.fixedArgs, ...strArgs],
        shell: false,
        windowsVerbatimArguments: false,
        missingExecutable: false,
        unsafeCmdArgError: null,
      };
    }

    // For non-unwrappable batch wrappers, fail loudly instead of letting cmd.exe silently truncate
    // multiline arguments or expand `%VAR%` environment variables.
    for (let i = 0; i < strArgs.length; i++) {
      const a = strArgs[i];
      if (/[\r\n\0]/.test(a)) {
        return {
          command: resolved,
          args: strArgs,
          shell: false,
          missingExecutable: false,
          unsafeCmdArgError:
            `Refusing to pass multiline argument (arg[${i}]) to Windows batch wrapper "${resolved}": cmd.exe truncates arguments at newlines. Pass prompts via "{promptFile}" / stdin or invoke the underlying executable (e.g. "node <script>") directly.`,
        };
      }
      if (a.includes('%')) {
        return {
          command: resolved,
          args: strArgs,
          shell: false,
          missingExecutable: false,
          unsafeCmdArgError:
            `Refusing to pass argument containing "%" (arg[${i}]) to Windows batch wrapper "${resolved}": cmd.exe expands %VAR% inside batch invocations. Pass prompts via "{promptFile}" / stdin or invoke the underlying executable directly.`,
        };
      }
    }

    const comspec = process.env.COMSPEC || 'cmd.exe';
    const quoteCmdArg = (a) => `"${String(a).replace(/"/g, '""')}"`;
    const cmdLine = [quoteCmdArg(resolved), ...strArgs.map(quoteCmdArg)].join(' ');
    return {
      command: comspec,
      args: ['/d', '/s', '/c', `"${cmdLine}"`],
      shell: false,
      windowsVerbatimArguments: true,
      missingExecutable: false,
      unsafeCmdArgError: null,
    };
  }

  return { command: resolved, args: strArgs, shell: false, missingExecutable: false, unsafeCmdArgError: null };
}

/**
 * Default OS-temp root for isolated per-run `CODEX_HOME` directories (kept outside experiment
 * `baseDir`/`runsDir` so environment variables never leak experiment or hidden-oracle paths).
 * Uses a per-UID folder name on POSIX to prevent cross-user pre-creation collisions in shared `/tmp`.
 */
export function defaultCodexHomesRoot() {
  if (process.platform !== 'win32' && typeof process.getuid === 'function') {
    return join(tmpdir(), `instruction-ablation-codex-homes-${process.getuid()}`);
  }
  return join(tmpdir(), 'instruction-ablation-codex-homes');
}

/**
 * Remove `homesRoot` if it is now completely empty (leaves it intact if concurrent runs still own entries).
 */
export function tryRemoveEmptyCodexHomesRoot(homesRoot = defaultCodexHomesRoot()) {
  if (!homesRoot || !existsSync(homesRoot)) return;
  try {
    const st = lstatSync(homesRoot);
    if (st.isSymbolicLink() || !st.isDirectory()) return;
    if (readdirSync(homesRoot).length === 0) {
      rmdirSync(homesRoot);
    }
  } catch {
    // ignore ENOTEMPTY / EBUSY / ENOENT / EPERM
  }
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return Boolean(err && err.code === 'EPERM');
  }
}

/**
 * Remove orphaned isolated `CODEX_HOME` directories left behind by crashes / `taskkill /T /F`
 * (checking owner PID liveness so concurrent runs are never disturbed), prune an empty parent
 * `homesRoot`, and sweep any legacy `.codex-home-*` folders under `runsDir`.
 */
export function cleanupStaleCodexHomes({ runsDir = null, homesRoot = defaultCodexHomesRoot(), activeDirs = null } = {}) {
  if (homesRoot && existsSync(homesRoot)) {
    try {
      const rootStat = lstatSync(homesRoot);
      const safeOwner =
        !rootStat.isSymbolicLink() &&
        rootStat.isDirectory() &&
        (process.platform === 'win32' || typeof process.getuid !== 'function' || rootStat.uid === process.getuid());
      if (safeOwner) {
        for (const name of readdirSync(homesRoot)) {
          const m = name.match(/^ch-(\d+)-[a-f0-9]+$/i);
          const full = join(homesRoot, name);
          if (activeDirs && activeDirs.has(full)) continue;
          if (!m) continue;
          const ownerPid = Number.parseInt(m[1], 10);
          if (ownerPid !== process.pid && !isPidAlive(ownerPid)) {
            try { rmSync(full, { recursive: true, force: true }); } catch { /* ignore */ }
          }
        }
        tryRemoveEmptyCodexHomesRoot(homesRoot);
      }
    } catch {
      // ignore unreadable root
    }
  }
  if (runsDir && existsSync(runsDir)) {
    try {
      for (const name of readdirSync(runsDir)) {
        if (name.startsWith('.codex-home-')) {
          try { rmSync(join(runsDir, name), { recursive: true, force: true }); } catch { /* ignore */ }
        }
      }
    } catch {
      // ignore
    }
  }
}

const SAFE_GIT_CONFIG_PAIRS = [
  ['safe.bareRepository', 'explicit'],
  ['core.quotepath', 'false'],
  ['core.hooksPath', ''],
  ['core.fsmonitor', 'false'],
  ['core.editor', 'false'],
  ['core.sshCommand', 'false'],
  ['core.pager', 'cat'],
  ['core.attributesFile', ''],
  ['commit.gpgsign', 'false'],
  ['tag.gpgsign', 'false'],
  ['log.showSignature', 'false'],
  ['gpg.program', 'false'],
  ['gpg.ssh.program', 'false'],
  ['gpg.x509.program', 'false'],
  ['credential.helper', ''],
  ['diff.external', ''],
  ['protocol.ext.allow', 'never'],
  ['submodule.recurse', 'false'],
  ['diff.ignoreSubmodules', 'all'],
  ['status.submoduleSummary', 'false'],
];

/**
 * Build a hardened environment for scoring commands (`stateCommand`, `command` checks, and `safeGit`):
 * strips inherited/malicious `GIT_*` overrides and injects `GIT_CONFIG_COUNT` safety pairs including
 * `safe.bareRepository=explicit` and `submodule.recurse=false` so bare-root repos and nested submodules
 * can NEVER implicitly load agent-planted `.git/config` filters or hooks.
 * When `ceilingDir` is provided, sets `GIT_CEILING_DIRECTORIES` (both resolved and realpath variants)
 * so git NEVER walks up into a parent/tmpdir `.git` if the sandbox `.git` was removed or broken.
 */
export function buildSafeGitEnv(baseEnv = process.env, envExtra = {}, { ceilingDir = null } = {}) {
  const nullDev = process.platform === 'win32' ? 'NUL' : '/dev/null';
  const env = { ...baseEnv };
  for (const k of Object.keys(env)) {
    if (
      /^GIT_CONFIG_(?:COUNT|KEY_\d+|VALUE_\d+|PARAMETERS)$/.test(k) ||
      k === 'GIT_DIR' ||
      k === 'GIT_WORK_TREE' ||
      k === 'GIT_COMMON_DIR' ||
      k === 'GIT_OBJECT_DIRECTORY' ||
      k === 'GIT_ALTERNATE_OBJECT_DIRECTORIES' ||
      k === 'GIT_INDEX_FILE' ||
      k === 'GIT_CEILING_DIRECTORIES' ||
      k === 'GIT_EXTERNAL_DIFF' ||
      k === 'GIT_SSH' ||
      k === 'GIT_SSH_COMMAND' ||
      k === 'GIT_ASKPASS' ||
      k === 'GIT_EDITOR' ||
      k === 'GIT_SEQUENCE_EDITOR' ||
      k === 'GIT_PAGER'
    ) {
      delete env[k];
    }
  }
  env.GIT_CONFIG_NOSYSTEM = '1';
  env.GIT_CONFIG_GLOBAL = nullDev;
  env.GIT_TERMINAL_PROMPT = '0';
  env.GIT_OPTIONAL_LOCKS = '0';
  env.NoDefaultCurrentDirectoryInExePath = '1';
  if (ceilingDir) {
    const ceilings = new Set([resolve(ceilingDir)]);
    try {
      ceilings.add(realpathSync(ceilingDir));
    } catch {
      // ignore if ceilingDir cannot be realpath'd
    }
    env.GIT_CEILING_DIRECTORIES = [...ceilings].join(delimiter);
  }
  env.GIT_CONFIG_COUNT = String(SAFE_GIT_CONFIG_PAIRS.length);
  for (let i = 0; i < SAFE_GIT_CONFIG_PAIRS.length; i++) {
    env[`GIT_CONFIG_KEY_${i}`] = SAFE_GIT_CONFIG_PAIRS[i][0];
    env[`GIT_CONFIG_VALUE_${i}`] = SAFE_GIT_CONFIG_PAIRS[i][1];
  }
  return { ...env, ...envExtra };
}

/**
 * Run git isolated from user/system config, global core.hooksPath, fsmonitor, GPG/signature
 * programs, external diff/textconv helpers, SSH commands, credential helpers, ext protocol,
 * bare-root implicit gitdirs, nested submodule configs, ancestor tmpdir repos, and sandbox cwd hijacking.
 */
export function safeGit(dir, args, { envExtra = {}, maxBuffer = 64 * 1024 * 1024 } = {}) {
  const gitBin = resolveExecutableOnPath('git', { excludeDirs: [dir] }) || 'git';
  const env = buildSafeGitEnv(process.env, envExtra, { ceilingDir: dirname(resolve(dir)) });
  const cFlags = [];
  for (const [k, v] of SAFE_GIT_CONFIG_PAIRS) {
    cFlags.push('-c', `${k}=${v}`);
  }
  return execFileSync(
    gitBin,
    [...cFlags, ...args],
    {
      cwd: dir,
      env,
      encoding: 'utf8',
      maxBuffer,
      windowsHide: true,
    },
  );
}
