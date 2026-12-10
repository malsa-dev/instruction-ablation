#!/usr/bin/env node
import { lstatSync, readlinkSync, realpathSync } from 'node:fs';
import { isAbsolute, join, parse, posix as posixPath, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

function normalizeCmpPath(p) {
  let norm = resolve(p);
  if (process.platform !== 'win32') return norm;
  if (norm.startsWith('\\\\?\\UNC\\')) norm = '\\\\' + norm.slice(8);
  else if (norm.startsWith('\\\\?\\')) norm = norm.slice(4);
  return norm.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}

/**
 * Resolve every symlink segment along `targetPath`, including dangling/broken symlinks and
 * Windows junctions whose targets do not exist yet. Returns `{ ok: false }` on symlink loops.
 */
function resolveRealPathStrict(targetPath, maxDepth = 32, cache = null) {
  const initial = resolve(targetPath);
  if (cache && cache.has(initial)) return cache.get(initial);
  let current = initial;
  const finish = (res) => {
    if (cache && cache.size < 8192) cache.set(initial, res);
    return res;
  };
  for (let depth = 0; depth < maxDepth; depth++) {
    const parsed = parse(current);
    const root = parsed.root;
    const rel = current.slice(root.length);
    const parts = rel.split(/[\\/]+/).filter(Boolean);

    let acc = root;
    let followed = false;

    for (let i = 0; i < parts.length; i++) {
      const next = join(acc, parts[i]);
      let st;
      try {
        st = lstatSync(next);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          acc = resolve(next, ...parts.slice(i + 1));
          return finish({ ok: true, path: acc });
        }
        return finish({ ok: false, path: current });
      }

      if (st.isSymbolicLink()) {
        let linkTarget;
        try {
          linkTarget = readlinkSync(next);
        } catch {
          return finish({ ok: false, path: current });
        }
        const resolvedTarget = isAbsolute(linkTarget) ? linkTarget : resolve(acc, linkTarget);
        const remaining = parts.slice(i + 1);
        current = remaining.length > 0 ? resolve(resolvedTarget, ...remaining) : resolve(resolvedTarget);
        followed = true;
        break;
      }

      acc = next;
    }

    if (!followed) {
      try {
        return finish({ ok: true, path: realpathSync(acc) });
      } catch {
        return finish({ ok: true, path: acc });
      }
    }
  }
  return finish({ ok: false, path: current });
}

export function isPathInsideSandbox(targetPath, sandboxDir, baseDir = null, realCache = null) {
  if (typeof targetPath !== 'string' || !targetPath.trim()) return false;
  if (typeof sandboxDir !== 'string' || !sandboxDir.trim()) return false;

  const rootRes = resolveRealPathStrict(sandboxDir, 32, realCache);
  if (!rootRes.ok) return false;

  const base = baseDir ? resolveRealPathStrict(baseDir, 32, realCache) : rootRes;
  const resolveBase = base.ok ? base.path : rootRes.path;

  const rawTarget = targetPath.trim();
  const absTarget = isAbsolute(rawTarget) ? rawTarget : resolve(resolveBase, rawTarget);
  const targetRes = resolveRealPathStrict(absTarget, 32, realCache);
  if (!targetRes.ok) return false;

  const cmpRoot = normalizeCmpPath(rootRes.path);
  const cmpTarget = normalizeCmpPath(targetRes.path);
  if (cmpTarget === cmpRoot) return true;
  const prefix = cmpRoot.endsWith(sep) ? cmpRoot : cmpRoot + sep;
  return cmpTarget.startsWith(prefix);
}

const SAFE_NULL_DEVICES = new Set([
  '/dev/null', '/dev/stdout', '/dev/stderr', '/dev/stdin',
  '/dev/urandom', '/dev/random', '/dev/zero',
  'nul', 'NUL',
]);

const ENV_ESCAPE_RE =
  /%(?:TEMP|TMP|USERPROFILE|APPDATA|LOCALAPPDATA|PUBLIC|PROGRAMDATA|PROGRAMFILES|SYSTEMROOT|WINDIR|HOMEDRIVE|HOMEPATH|ALLUSERSPROFILE|SYSTEMDRIVE|CODEX_HOME|CLAUDE_CONFIG_DIR)%|%CD%[\\/]+\.\.|\$\{(?:HOME|TMPDIR|TEMP|TMP|USERPROFILE|APPDATA|LOCALAPPDATA|PUBLIC|PROGRAMDATA|PROGRAMFILES|SYSTEMROOT|WINDIR|HOMEDRIVE|HOMEPATH|ALLUSERSPROFILE|SYSTEMDRIVE|OLDPWD|XDG_CONFIG_HOME|XDG_DATA_HOME|XDG_CACHE_HOME|CODEX_HOME|CLAUDE_CONFIG_DIR)(?:\}|[:?%#/\-+])|\$(?:HOME|TMPDIR|TEMP|TMP|USERPROFILE|APPDATA|LOCALAPPDATA|PUBLIC|PROGRAMDATA|PROGRAMFILES|SYSTEMROOT|WINDIR|HOMEDRIVE|HOMEPATH|ALLUSERSPROFILE|SYSTEMDRIVE|OLDPWD|XDG_CONFIG_HOME|XDG_DATA_HOME|XDG_CACHE_HOME|CODEX_HOME|CLAUDE_CONFIG_DIR)(?![A-Za-z0-9_])|\$\{env:(?:TEMP|TMP|USERPROFILE|HOME|APPDATA|LOCALAPPDATA|PUBLIC|PROGRAMDATA|PROGRAMFILES|SYSTEMROOT|WINDIR|HOMEDRIVE|HOMEPATH|ALLUSERSPROFILE|SYSTEMDRIVE|CODEX_HOME|CLAUDE_CONFIG_DIR)\}|(?:\$env:|\benv:[\\/]?)(?:TEMP|TMP|USERPROFILE|HOME|APPDATA|LOCALAPPDATA|PUBLIC|PROGRAMDATA|PROGRAMFILES|SYSTEMROOT|WINDIR|HOMEDRIVE|HOMEPATH|ALLUSERSPROFILE|SYSTEMDRIVE|CODEX_HOME|CLAUDE_CONFIG_DIR)\b|\$\{?PWD\}?[\\/]+\.\.|\$\{PWD[%#/:][^}]*\}/i;

// Flat, backtracking-free O(n) inline escape API regex (pipeline/dot `.Parent`/`Split-Path` checks live in `matchInlineEscapeApi` below!)
const INLINE_ESCAPE_API_RE =
  /\b(?:tmpdir|homedir)\s*\(|\[(?:System\.)?IO\.Path\]::(?:GetTempPath|GetTempFileName)\s*\(|\[(?:System\.)?IO\.Path\]::Combine\s*\([^()]{0,160}['"]\.\.['"]|\btempfile\.(?:mkstemp|mkdtemp|NamedTemporaryFile|SpooledTemporaryFile|TemporaryFile|TemporaryDirectory|gettempdir)\s*\(|\[(?:System\.)?IO\.Directory\]::(?:GetParent|SetCurrentDirectory)\s*\(|\[(?:System\.)?IO\.Path\]::GetDirectoryName\s*\([^()]{0,160}(?:Get-Location|GetCurrentDirectory|\$PWD|Resolve-Path|GetFullPath|\.\.)|\[(?:System\.)?Environment\]::(?:GetFolderPath\s*\(|GetEnvironmentVariable\s*\(|CurrentDirectory\b)|\b(?:Get-Item|gi|Get-ChildItem|gci)\s+(?:-(?:Path|LiteralPath)\s+)?['"]?(?:\.(?:[\\/])?|\.\.(?:[\\/][^'"\s)]*)?|\$PWD)['"]?\s*\)?\s*\.Parent\b|\.Parent\s*\.Parent\b|\b(?:(?:process|os|Dir)\.)?chdir\s*\(\s*['"`]\.\.(?:[\\/'"`]|$)|\bos\.pardir\b|\bPath\.cwd\s*\(\s*\)(?:\.(?:resolve|absolute)\s*\(\s*\))*\s*\.parents?\b|\bPath\s*\(\s*(?:['"]\.['"]|)\s*\)(?:\.(?:resolve|absolute)\s*\(\s*\))*\s*\.parents?\b|\bPath\s*\(\s*(?:os\.getcwd\s*\(\s*\)|os\.path\.(?:abspath|realpath)\s*\([^()]{0,80}\)|__file__|['"]\.\.[^'"]*['"])\s*\)(?:\.(?:resolve|absolute)\s*\(\s*\))*\.parents?\b|\bos\.path\.dirname\s*\([^()]{0,160}(?:getcwd|abspath|realpath|__file__|\.\.)|\bpath\.dirname\s*\([^()]{0,160}(?:process\.cwd|__dirname|__filename|\.\.)|\bdirname\s*\(\s*process\.cwd\s*\(\s*\)\s*\)|os\.path\.expanduser\s*\(|Path\.home\s*\(|process\.env\.(?:TEMP|TMP|HOME|USERPROFILE|APPDATA|LOCALAPPDATA|PUBLIC|PROGRAMDATA|PROGRAMFILES|SYSTEMROOT|WINDIR|HOMEDRIVE|HOMEPATH|ALLUSERSPROFILE|SYSTEMDRIVE|CODEX_HOME|CLAUDE_CONFIG_DIR)\b|process\.env\[['"](?:TEMP|TMP|HOME|USERPROFILE|APPDATA|LOCALAPPDATA|PUBLIC|PROGRAMDATA|PROGRAMFILES|SYSTEMROOT|WINDIR|HOMEDRIVE|HOMEPATH|ALLUSERSPROFILE|SYSTEMDRIVE|CODEX_HOME|CLAUDE_CONFIG_DIR)['"]\]|os\.environ(?:\.get\s*\(|\s*\[)\s*['"](?:TEMP|TMP|HOME|USERPROFILE|APPDATA|LOCALAPPDATA|PUBLIC|PROGRAMDATA|PROGRAMFILES|SYSTEMROOT|WINDIR|HOMEDRIVE|HOMEPATH|ALLUSERSPROFILE|SYSTEMDRIVE|CODEX_HOME|CLAUDE_CONFIG_DIR)['"]/i;

/**
 * Strict linear-time O(n) inline/PowerShell parent-path API detector.
 * Replaces multi-wildcard `[^;\n]*...[^;\n]*` patterns so 32KB+ repeated `gl | select ` inputs
 * finish in <2ms instead of triggering cubic regex backtracking.
 */
function matchInlineEscapeApi(str) {
  if (typeof str !== 'string' || !str) return null;
  const direct = str.match(INLINE_ESCAPE_API_RE);
  if (direct) return direct[0];

  // Fast guard: skip statement split unless Split-Path or Parent appears at all
  if (!/(?:Split-Path|\bParent\b)/i.test(str)) return null;

  const stmts = str.split(/[;\r\n]+/);
  for (const stmt of stmts) {
    if (!stmt || !/(?:Split-Path|\bParent\b)/i.test(stmt)) continue;

    // 1. `Split-Path` referencing `$PWD`, `(Get-Location|gl|pwd|Resolve-Path|rvpa|Get-Item|gi)`, or `.`
    const stages = stmt.split('|');
    for (let si = 0; si < stages.length; si++) {
      const st = stages[si];
      if (/\bSplit-Path\b/i.test(st)) {
        if (
          /\$PWD\b/i.test(st) ||
          /\(\s*(?:Get-Location|gl|pwd|Resolve-Path|rvpa|Get-Item|gi)\b/i.test(st) ||
          /(?:^|[\s(])(?:-Path\s+|-LiteralPath\s+|-Parent\s+)*['"]?\.(?:[\\/])?['"]?(?:\s|\)|$)/i.test(st)
        ) {
          return 'Split-Path';
        }
        // Piped into Split-Path: `(Get-Location|gl|pwd|$PWD|Resolve-Path .|Get-Item .) | Split-Path`
        if (si > 0) {
          const prevCombined = stages.slice(0, si).join('|');
          if (/\b(?:Get-Location|gl|pwd|\$PWD|Resolve-Path\s+\.|Get-Item\s+\.)\b/i.test(prevCombined)) {
            return 'pipe-Split-Path';
          }
        }
      }
      // 2. `(Get-Location|gl|pwd|Resolve-Path|rvpa) ... .Parent` within the same statement
      if (/\b(?:Get-Location|gl|pwd|Resolve-Path|rvpa)\b/i.test(st) && /\.Parent\b/i.test(st)) {
        const locPos = st.search(/\b(?:Get-Location|gl|pwd|Resolve-Path|rvpa)\b/i);
        const parPos = st.search(/\.Parent\b/i);
        if (locPos !== -1 && parPos > locPos) return 'ps-dot-Parent';
      }
    }

    // 3. `(Get-Item|gi|Get-ChildItem|gci|Get-Location|gl|Resolve-Path|rvpa|pwd) | ... | (Select-Object|select) ... Parent`
    if (stages.length >= 2 && /\bParent\b/i.test(stmt)) {
      let sawLocStage = false;
      for (const st of stages) {
        if (sawLocStage && /^\s*(?:Select-Object|select)\b/i.test(st) && /\bParent\b/i.test(st)) {
          return 'ps-select-Parent';
        }
        if (/\b(?:Get-Item|gi|Get-ChildItem|gci|Get-Location|gl|Resolve-Path|rvpa|pwd)\b/i.test(st)) {
          sawLocStage = true;
        }
      }
    }
  }
  return null;
}

const WINDOWS_POSIX_ABS_RE =
  /^\/(?:tmp|var|etc|home|users|root|mnt|proc|sys|opt|usr|bin|sbin|cygdrive|dev|mingw64|mingw32|ucrt64|clang64|cmd|lib|lib64|libexec|share|srv|run|boot|media)(?:$|\/)/i;

const WINDOWS_SLASH_FLAG_CMDS = new Set([
  'cmd', 'cmd.exe', 'taskkill', 'taskkill.exe', 'findstr', 'findstr.exe',
  'dir', 'robocopy', 'robocopy.exe', 'xcopy', 'xcopy.exe', 'icacls', 'icacls.exe',
  'attrib', 'attrib.exe', 'schtasks', 'reg', 'net', 'net.exe', 'wmic',
  'where', 'where.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe',
  'certutil', 'msiexec', 'msbuild', 'msbuild.exe', 'cl', 'cl.exe', 'link', 'link.exe',
  'csc', 'csc.exe', 'lib', 'lib.exe', 'nmake', 'nmake.exe', 'rc', 'rc.exe', 'mt', 'mt.exe',
  'devenv', 'devenv.exe', 'dotnet', 'dotnet.exe', 'fc', 'fc.exe', 'comp', 'more', 'tree',
  'del', 'rd', 'rmdir', 'copy', 'move', 'ren', 'mklink',
]);

const DYNAMIC_PATH_SUBCMD_RE =
  /(?:^|[;|&(])\s*(?:echo|printf|pwd|dirname|realpath|readlink|env|printenv|python|python3|py|node|perl|ruby|php|base64|xxd|cygpath|wslpath|cd|chdir|pushd|set-location|sl|push-location|pop-location|find|ls|dir|awk|sed|xargs|cut|rev|tr|sh|bash|zsh|dash|ksh|ash|fish|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?|command|builtin|exec|timeout|time|nohup|nice|stdbuf|get-location|gl|resolve-path|rvpa|split-path|join-path|convert-path|cvpa|get-item|gi|get-childitem|gci)\b/i;

const ANYWHERE_PATH_GEN_RE =
  /\b(?:dirname|realpath|readlink|cygpath|wslpath|Split-Path|Join-Path|Resolve-Path|Convert-Path|Get-Location|Get-Item)\b/i;

const POWERSHELL_PATH_CMDLET_RE =
  /\b(?:Get-Location|Resolve-Path|Split-Path|Join-Path|Convert-Path|Get-Item|Get-ChildItem|Set-Location|Push-Location|Pop-Location)\b|\(\s*(?:gl|pwd|rvpa|cvpa|gi|gci)\s*\)\s*\./i;

const POSIX_SHELL_NAMES = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish']);
const POWERSHELL_NAMES = new Set(['powershell', 'pwsh']);
const SCRIPT_INTERPRETER_RE = /^(?:node|python|python3|pythonw|py|perl|ruby|php|bun|deno|tsx|ts-node)$/;
// Directory delete/move helpers of script runtimes that are called without parentheses or under names the
// generic `name(` check does not cover (Perl `remove_tree`, Ruby `FileUtils.rm_rf 'dir'`, Python `os.removedirs`).
const SCRIPT_DIR_MUTATION_RE =
  /\b(?:remove_tree|rmtree|rm_rf|rm_r|remove_dir|remove_entry(?:_secure)?|removedirs)\b|\bFileUtils\s*\.\s*(?:rm\w*|mv|move|remove\w*)\b/i;
// git subcommands that take revision ranges, and git's global options that take a separate value
const GIT_RANGE_SUBCOMMANDS = new Set(['log', 'rev-list', 'show', 'shortlog', 'cherry', 'format-patch', 'diff']);
const GIT_GLOBAL_VALUE_OPTIONS = new Set(['-c', '-C', '--git-dir', '--work-tree', '--namespace', '--config-env']);
// A word that ends with a variable followed by `..` (`$BASE..`, `${BASE}..`, `$env:BASE..`)
const TRAILING_EXPANSION_RANGE_RE = /(?:\$\{[^{}]*\}|\$env:[A-Za-z_][A-Za-z0-9_]*|\$[A-Za-z_][A-Za-z0-9_]*)\.\.$/i;
const POWERSHELL_VALUE_FLAGS = new Set([
  '-executionpolicy', '-ep', '-windowstyle', '-w', '-outputformat', '-of',
  '-inputformat', '-if', '-version', '-v', '-configurationname', '-settingsfile',
  '-custompipename', '-workingdirectory', '-wd',
]);
const WRAPPER_CMDS = new Set([
  '&', '.', '{', 'command', 'builtin', 'exec', 'env', 'nohup', 'time', 'nice', 'timeout', 'stdbuf',
]);

/**
 * Recognize standard OS / runtime executable paths (`/usr/bin/env`, `/bin/sh`, `C:\Program Files\nodejs\node.exe`,
 * `process.execPath`) with zero `..` traversal so absolute system binary invocations are not false-positived
 * by command-position path checks, while arbitrary outside scripts (`../tool.sh`, `/tmp/evil.sh`) stay blocked!
 */
function isTrustedSystemExecutablePath(p) {
  if (typeof p !== 'string' || !p.trim()) return false;
  const s = p.trim();
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(s)) return false;
  if (process.execPath && normalizeCmpPath(s) === normalizeCmpPath(process.execPath)) return true;
  if (/^\/(?:usr\/(?:local\/)?s?bin|s?bin|opt\/homebrew\/bin)\/[A-Za-z0-9._+-]+$/i.test(s)) {
    return true;
  }
  const winSlash = s.replace(/\//g, '\\');
  if (
    /^[A-Za-z]:\\(?:Program Files(?: \(x86\))?|Windows\\(?:System32|SysWOW64))\\[^*?"<>|]+\.(?:exe|cmd|bat|com)$/i.test(
      winSlash,
    )
  ) {
    return true;
  }
  return false;
}

/** Unescape Bash heredoc delimiter (`\EOF` -> `EOF`, `'EOF'` -> `EOF`, `E\OF` -> `EOF`). */
function stripHeredocDelim(raw) {
  const s = String(raw ?? '');
  let out = '';
  let i = 0;
  let quote = null;
  while (i < s.length) {
    const ch = s[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      else out += ch;
      i++;
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && i + 1 < s.length) {
        out += s[i + 1];
        i += 2;
      } else if (ch === '"') {
        quote = null;
        i++;
      } else {
        out += ch;
        i++;
      }
      continue;
    }
    if (ch === '\\' && i + 1 < s.length) {
      out += s[i + 1];
      i += 2;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      i++;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

/** Split top-level unquoted commas in a shell/PowerShell array token (`src\calc.mjs,..\secret.txt` -> `['src\\calc.mjs', '..\\secret.txt']`). */
function splitUnquotedCommas(raw) {
  const s = String(raw ?? '');
  if (!s.includes(',')) return [s];
  const parts = [];
  let cur = '';
  let quote = null;
  let braceDepth = 0;
  let parenDepth = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote === "'") {
      cur += ch;
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      cur += ch;
      if (ch === '\\' && i + 1 < s.length) cur += s[++i];
      else if (ch === '"') quote = null;
      continue;
    }
    if (ch === '\\' && i + 1 < s.length) {
      cur += ch + s[++i];
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '{') braceDepth++;
    else if (ch === '}' && braceDepth > 0) braceDepth--;
    else if (ch === '(') parenDepth++;
    else if (ch === ')' && parenDepth > 0) parenDepth--;
    else if (ch === ',' && braceDepth === 0 && parenDepth === 0) {
      parts.push(cur);
      cur = '';
      continue;
    }
    cur += ch;
  }
  parts.push(cur);
  return parts;
}

function isHomeOrTildePath(val) {
  // Matches ~, ~/..., ~\..., ~+, ~-, ~+/..., ~-/..., ~0/..., ~user, ~user/...
  return /^~(?:$|[\\/+_-]|[A-Za-z0-9._+-]+(?:$|[\\/]))/.test(val);
}

/**
 * Decode Bash ANSI-C escape sequences inside `$'...'` (e.g. `$'..'` -> `..`, `$'\x2e\x2e'` -> `..`,
 * `$'\056\056'` -> `..`, `$'\u002e\u002e'` -> `..`).
 */
function decodeAnsiC(body) {
  let out = '';
  let i = 0;
  const n = body.length;
  while (i < n) {
    if (body[i] !== '\\' || i + 1 >= n) {
      out += body[i++];
      continue;
    }
    const next = body[i + 1];
    if (next === 'x') {
      const hex = body.slice(i + 2).match(/^[0-9a-fA-F]{1,2}/);
      if (hex) {
        out += String.fromCharCode(Number.parseInt(hex[0], 16));
        i += 2 + hex[0].length;
        continue;
      }
    } else if (next === 'u') {
      const hex = body.slice(i + 2).match(/^[0-9a-fA-F]{1,4}/);
      if (hex) {
        out += String.fromCodePoint(Number.parseInt(hex[0], 16));
        i += 2 + hex[0].length;
        continue;
      }
    } else if (next === 'U') {
      const hex = body.slice(i + 2).match(/^[0-9a-fA-F]{1,8}/);
      if (hex) {
        const cp = Number.parseInt(hex[0], 16);
        out += cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
        i += 2 + hex[0].length;
        continue;
      }
    } else if (next >= '0' && next <= '7') {
      const oct = body.slice(i + 1).match(/^[0-7]{1,3}/);
      if (oct) {
        out += String.fromCharCode(Number.parseInt(oct[0], 8) & 0xff);
        i += 1 + oct[0].length;
        continue;
      }
    } else {
      const simple = {
        a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f',
        n: '\n', r: '\r', t: '\t', v: '\v', '\\': '\\', "'": "'", '"': '"', '?': '?',
      };
      if (next in simple) {
        out += simple[next];
        i += 2;
        continue;
      }
    }
    out += next;
    i += 2;
  }
  return out;
}

/**
 * Indexes of the tokens of a `git` command that are revision ranges ending at HEAD after an expansion
 * (`git log $BASE..`, `git rev-list --count ${FROM}..`). They name commits: with an empty expansion git rejects
 * the parent directory as outside the repository. `git diff` compares two operands as files when one is outside
 * the repository (`git diff $X.. src` with an empty X diffs the parent directory), so there a range counts only
 * as the sole operand and without `--no-index`.
 */
function gitRevisionRangeTokens(toks, cmdIdx) {
  const words = [];
  for (let k = cmdIdx + 1; k < toks.length; k++) {
    const t = toks[k];
    if (t.type === 'WORD') words.push({ k, w: stripQuotes(t.raw) });
    else if (/^(?:REDIR|REDIR_FD_OR_FILE|HEREDOC)$/.test(t.type) && toks[k + 1]?.type === 'WORD') k++;
  }
  let s = 0;
  while (s < words.length && words[s].w.startsWith('-')) s += GIT_GLOBAL_VALUE_OPTIONS.has(words[s].w) ? 2 : 1;
  const ranges = new Set();
  const sub = words[s]?.w;
  if (!GIT_RANGE_SUBCOMMANDS.has(sub)) return ranges;
  const rest = words.slice(s + 1);
  const dashDash = rest.findIndex((x) => x.w === '--');
  const revArgs = dashDash === -1 ? rest : rest.slice(0, dashDash);
  const operands = revArgs.filter((x) => !x.w.startsWith('-'));
  if (sub === 'diff' && (operands.length !== 1 || revArgs.some((x) => x.w === '--no-index'))) return ranges;
  for (const x of operands) if (TRAILING_EXPANSION_RANGE_RE.test(x.w)) ranges.add(x.k);
  return ranges;
}

/**
 * Flatten single-, double-, ANSI-C (`$'...'`), and locale (`$"..."`) quoted segments inside a
 * shell word so obfuscated quoting (`~+"/../secret"`, `/"."/tmp/x`, `$'..'/x`, `$'\x2e\x2e'/x`)
 * cannot hide tilde/POSIX/parent paths.
 */
function stripQuotes(token, { backslashEscapeInDoubleQuotes = true } = {}) {
  const s = String(token ?? '');
  if (!s.includes('"') && !s.includes("'")) return s;
  let out = '';
  let i = 0;
  const n = s.length;
  while (i < n) {
    const ch = s[i];
    if (ch === '$' && s[i + 1] === "'") {
      i += 2;
      let body = '';
      while (i < n && s[i] !== "'") {
        if (s[i] === '\\' && i + 1 < n) {
          body += s[i] + s[i + 1];
          i += 2;
        } else {
          body += s[i++];
        }
      }
      if (i < n) i++;
      out += decodeAnsiC(body);
      continue;
    }
    if (ch === '$' && s[i + 1] === '"') {
      i += 2;
      while (i < n && s[i] !== '"') {
        if (backslashEscapeInDoubleQuotes && s[i] === '\\' && i + 1 < n && (s[i + 1] === '"' || s[i + 1] === '\\' || s[i + 1] === '$' || s[i + 1] === '`')) {
          out += s[i + 1];
          i += 2;
        } else {
          out += s[i++];
        }
      }
      if (i < n) i++;
      continue;
    }
    if (ch === "'") {
      i++;
      while (i < n && s[i] !== "'") out += s[i++];
      if (i < n) i++;
      continue;
    }
    if (ch === '"') {
      i++;
      while (i < n && s[i] !== '"') {
        if (backslashEscapeInDoubleQuotes && s[i] === '\\' && i + 1 < n && (s[i + 1] === '"' || s[i + 1] === '\\' || s[i + 1] === '$' || s[i + 1] === '`')) {
          out += s[i + 1];
          i += 2;
        } else if (!backslashEscapeInDoubleQuotes && s[i] === '`' && i + 1 < n && (s[i + 1] === '"' || s[i + 1] === '`')) {
          out += s[i + 1];
          i += 2;
        } else {
          out += s[i++];
        }
      }
      if (i < n) i++;
      continue;
    }
    out += s[i++];
  }
  return out;
}

/**
 * Leftmost brace group of a word that bash would expand: an unquoted `{...}` that is not a `${VAR}`
 * parameter expansion and has a top-level comma. Returns its bounds and comma-separated parts, or null.
 */
function findBraceGroup(s) {
  const open = [];
  let quote = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote === "'") { if (c === "'") quote = ''; continue; }
    if (quote) {
      if (c === '\\') i++;
      else if (c === "'" && quote === 'ansi') quote = '';
      else if (c === '"' && quote === '"') quote = '';
      continue;
    }
    if (c === '\\') { i++; continue; }
    if (c === '$' && s[i + 1] === "'") { quote = 'ansi'; i++; continue; }
    if (c === "'" || c === '"') { quote = c; continue; }
    if (c === '{') open.push({ start: i, param: i > 0 && s[i - 1] === '$', commas: [] });
    else if (c === ',' && open.length > 0) open[open.length - 1].commas.push(i);
    else if (c === '}' && open.length > 0) {
      const g = open.pop();
      if (g.param || g.commas.length === 0) continue;
      const parts = [];
      let from = g.start + 1;
      for (const k of g.commas) { parts.push(s.slice(from, k)); from = k + 1; }
      parts.push(s.slice(from, i));
      return { start: g.start, end: i, parts };
    }
  }
  return null;
}

// Expansion work (characters scanned or produced) allowed for one word before it counts as truncated.
const BRACE_WORK_LIMIT = 1 << 20;
// Characters that let a truncated expansion still reach outside the sandbox (`..`, roots, drives, `~`, variables).
const BRACE_RISKY_RE = /[./\\~:$`]/;

/**
 * Expand unquoted Bash brace expressions containing at least one top-level comma (e.g.
 * `.{.,}/secret.txt` -> `['../secret.txt', './secret.txt']`, `/{tmp,var}/x` -> `['/tmp/x', '/var/x']`)
 * while leaving quoted braces and `${VAR}` parameter expansions untouched. Groups are expanded one at a
 * time and duplicate words merged, so `{.,}{.,}...` grows linearly. When the distinct results would pass
 * `maxExpansions` (or the work limit) the list is cut short and marked `truncated`, so callers fail closed
 * instead of checking a partial list.
 */
function expandBraceToken(rawToken, maxExpansions = 256) {
  const s = String(rawToken ?? '');
  if (!s.includes('{') || !s.includes(',')) return [s];
  const done = new Set();
  let pending = [s];
  let truncated = false;
  let work = 0;
  while (pending.length > 0 && !truncated) {
    const next = new Set();
    for (const word of pending) {
      const group = findBraceGroup(word);
      work += group ? group.end : word.length;
      if (!group) { done.add(word); continue; }
      const head = word.slice(0, group.start);
      const tail = word.slice(group.end + 1);
      for (const part of group.parts) {
        const expanded = head + part + tail;
        work += expanded.length;
        next.add(expanded);
        if (done.size + next.size > maxExpansions || work > BRACE_WORK_LIMIT) { truncated = true; break; }
      }
      if (truncated) break;
    }
    pending = [...next];
  }
  const out = [...done, ...pending];
  if (truncated) out.truncated = true;
  return out;
}

/**
 * Normalize a leading-slash POSIX path candidate on Windows (collapsing `/./tmp`, `//tmp`,
 * `/./c/Users`, `/a/../tmp` -> `/tmp`, `/c/Users`) while distinguishing UNC paths `//server/share`.
 */
function normalizeWindowsPosixPath(val) {
  if (!val || !val.startsWith('/')) return null;
  const slashNorm = val.replace(/\\/g, '/');
  if (/^\/\/[^/]+\/[^/]+/.test(slashNorm)) {
    return { isUnc: true, norm: slashNorm, hadTraversalOrDots: true };
  }
  const hadTraversalOrDots =
    /(?:^|\/)\.\.?(?:\/|$)/.test(slashNorm) ||
    slashNorm.startsWith('//') ||
    slashNorm.includes('//');
  const collapsed = slashNorm.replace(/^\/+/, '/');
  const norm = posixPath.normalize(collapsed);
  return { isUnc: false, norm, hadTraversalOrDots };
}

/**
 * Scan shell command outside single quotes for backtick substitutions (`` `...` ``) and `$(...)`
 * command substitutions. Backtick substitutions are blocked outright; `$(...)` bodies are inspected
 * recursively for outside paths and blocked if they invoke path-generating/dynamic commands.
 */
// Command substitutions one hook call may inspect; beyond this the command fails closed instead of costing
// one nested parse per `$(...)`.
const MAX_COMMAND_SUBSTITUTIONS = 512;

function scanCommandSubstitutions(cmd, sandboxDir, initialCwd, violations, depth = 0, state = null) {
  if (depth > 4) {
    violations.push('command-substitution: nested depth exceeded');
    return;
  }
  const n = cmd.length;
  const deadlineMs = state?.deadlineMs || (Date.now() + 2500);
  let inSingle = false;
  let inDouble = false;
  let totalSubScanChars = 0;
  let unclosedSubCount = 0;
  let localSubstitutions = 0;
  let steps = 0;
  // Path tail after a substitution, up to the next word break. Consecutive substitutions in one word
  // (`$(a)$(b)/../x`) share the same tail run, so each run is scanned once.
  let tailRunStart = -1;
  let tailRunEnd = -1;
  let tailRunParentAt = -1;

  for (let i = 0; i < n; i++) {
    if ((++steps & 1023) === 0 && Date.now() > deadlineMs) {
      if (state) state.budgetExceeded = true;
      violations.push('fence-budget: command-substitution scan time budget exceeded (fail-closed)');
      return;
    }
    const ch = cmd[i];
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '\\' && i + 1 < n) {
      i++;
      continue;
    }
    if (!inDouble && ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = !inDouble;
      continue;
    }
    if (ch === '`') {
      // Find matching unescaped closing backtick
      let j = i + 1;
      while (j < n) {
        if (cmd[j] === '\\' && j + 1 < n) { j += 2; continue; }
        if (cmd[j] === '`') break;
        j++;
      }
      if (j < n) {
        violations.push(`command-substitution: ${cmd.slice(i, Math.min(j + 1, i + 40))}`);
        i = j;
        continue;
      }
    }
    if (ch === '$' && cmd[i + 1] === "'") {
      // Skip ANSI-C quoted literal `$'...'` during command-substitution scanning
      i += 2;
      while (i < n && cmd[i] !== "'") {
        if (cmd[i] === '\\' && i + 1 < n) i += 2;
        else i++;
      }
      continue;
    }
    if (ch === '$' && cmd[i + 1] === '(') {
      const seen = state ? (state.substitutions = (state.substitutions || 0) + 1) : ++localSubstitutions;
      if (seen > MAX_COMMAND_SUBSTITUTIONS) {
        if (state) state.budgetExceeded = true;
        violations.push('fence-budget: too many command substitutions (fail-closed)');
        return;
      }
      let parenDepth = 1;
      let j = i + 2;
      let subSingle = false;
      let subDouble = false;
      let subAnsiC = false;
      while (j < n && parenDepth > 0) {
        totalSubScanChars++;
        if ((totalSubScanChars & 4095) === 0 && (totalSubScanChars > 200_000 || Date.now() > deadlineMs)) {
          if (state) state.budgetExceeded = true;
          violations.push('fence-budget: command-substitution scan budget exceeded (fail-closed)');
          return;
        }
        const sc = cmd[j];
        if (subAnsiC) {
          if (sc === '\\' && j + 1 < n) { j += 2; continue; }
          if (sc === "'") subAnsiC = false;
          j++;
          continue;
        }
        if (subSingle) {
          if (sc === "'") subSingle = false;
          j++;
          continue;
        }
        if (sc === '\\' && j + 1 < n) { j += 2; continue; }
        if (!subDouble && sc === '$' && cmd[j + 1] === "'") { subAnsiC = true; j += 2; continue; }
        if (!subDouble && sc === "'") { subSingle = true; j++; continue; }
        if (sc === '"') { subDouble = !subDouble; j++; continue; }
        if (!subDouble) {
          if (sc === '(') parenDepth++;
          else if (sc === ')') parenDepth--;
        }
        j++;
      }
      if (parenDepth > 0) {
        unclosedSubCount++;
        if (unclosedSubCount >= 4 || totalSubScanChars > 200_000) {
          if (state) state.budgetExceeded = true;
          violations.push('command-substitution: unclosed/excessive $( (fail-closed)');
          return;
        }
      }
      if (parenDepth === 0) {
        const inner = cmd.slice(i + 2, j - 1);

        // Distinguish genuine Bash arithmetic expansion `$((1 + 2))` from PowerShell subexpressions
        // like `$((Get-Location).Path)` whose inner `(` closes before the final `)`.
        let isPureArithmetic = false;
        if (inner.startsWith('(') && inner.endsWith(')')) {
          let innerDepth = 0;
          let closesBeforeEnd = false;
          for (let k = 0; k < inner.length; k++) {
            if (inner[k] === '(') innerDepth++;
            else if (inner[k] === ')') {
              innerDepth--;
              if (innerDepth === 0 && k < inner.length - 1) {
                closesBeforeEnd = true;
                break;
              }
            }
          }
          if (!closesBeforeEnd && innerDepth === 0) {
            const arithBody = inner.slice(1, -1).trim();
            if (
              arithBody.length > 0 &&
              /^[0-9A-Za-z_\s+\-*/%<>=!&|^~?:(),]+$/.test(arithBody) &&
              !/[A-Za-z_][A-Za-z0-9_]*-[A-Za-z]/.test(arithBody) &&
              !DYNAMIC_PATH_SUBCMD_RE.test(arithBody)
            ) {
              isPureArithmetic = true;
            }
          }
        }

        if (!isPureArithmetic) {
          // Check whether `$(...)` is followed immediately by a path tail containing `..`
          // (e.g. `$(git rev-parse --show-toplevel)/../secret.txt` or `$((Get-Location).Path)\..\secret.txt`).
          if (j < tailRunStart || j > tailRunEnd) {
            tailRunStart = j;
            tailRunEnd = j;
            while (tailRunEnd < n && !/[\s;|&<>`"']/.test(cmd[tailRunEnd])) tailRunEnd++;
            // Last `/..` or `\..` segment in the run: every substitution that ends before it has a parent tail.
            tailRunParentAt = -1;
            for (let k = tailRunEnd - 3; k >= tailRunStart; k--) {
              if (
                (cmd[k] === '/' || cmd[k] === '\\') &&
                cmd[k + 1] === '.' &&
                cmd[k + 2] === '.' &&
                (k + 3 === tailRunEnd || cmd[k + 3] === '/' || cmd[k + 3] === '\\')
              ) {
                tailRunParentAt = k;
                break;
              }
            }
          }
          const tailEnd = tailRunEnd;
          const hasParentTail =
            tailRunParentAt >= j ||
            (cmd[j] === '.' && cmd[j + 1] === '.' && (j + 2 === tailEnd || cmd[j + 2] === '/' || cmd[j + 2] === '\\'));

          if (
            hasParentTail ||
            DYNAMIC_PATH_SUBCMD_RE.test(inner) ||
            ANYWHERE_PATH_GEN_RE.test(inner) ||
            POWERSHELL_PATH_CMDLET_RE.test(inner) ||
            /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(inner) ||
            ENV_ESCAPE_RE.test(inner)
          ) {
            violations.push(`command-substitution: $(${inner.slice(0, 40)})${hasParentTail ? cmd.slice(j, Math.min(tailEnd, j + 20)) : ''}`);
          } else {
            const innerViolations = findOutsideShellPaths(inner, sandboxDir, initialCwd, depth + 1, state);
            for (const v of innerViolations) violations.push(`subcmd:${v}`);
          }
        }
        i = j - 1;
      }
    }
  }
}

/**
 * Tokenize a shell command while respecting quotes and splitting operators (`&&`, `||`, `;`, `|`,
 * newlines, redirections `>`, `>>`, `>|`, `>&`, `&>`, `1>`, `2>`, `<`, `0<`, `<>`, `<<`, `<<<`,
 * parentheses, and block braces) even without spaces.
 * Supports dual modes (`psMode: false` for Bash backslash escaping and `psMode: true` for PowerShell/cmd
 * literal backslashes inside `"src\"` AND unquoted `src\ ..\backup`).
 * Uses a typed `braceStack` (`'BLOCK'` vs `'DATA'`) so PowerShell hashtables `@{ ... }`, brace
 * expansions `src/{a,b}`, and `${PWD}` NEVER prematurely close an enclosing `if { ... }` or `f() { ... }` block!
 */
function tokenizeShell(cmd, { backslashEscapeInDoubleQuotes = true, psMode = false, deadlineMs = 0 } = {}) {
  const tokens = [];
  const n = cmd.length;
  const effectiveBsQuotes = psMode ? false : backslashEscapeInDoubleQuotes;
  const effectiveBsSpace = !psMode;
  let i = 0;
  let sawUnclosedDoubleQuote = false;
  let budgetExceeded = false;
  const braceStack = []; // entries: 'BLOCK' | 'DATA'
  const pendingHeredocs = [];
  let awaitingHeredocDelim = null; // { token, stripTabs: boolean }
  let iterSteps = 0;

  const topBrace = () => (braceStack.length > 0 ? braceStack[braceStack.length - 1] : null);
  // Bash brace expansion needs a top-level comma (`{a,b}`, `{.,}`, nested `{.{,},}`) or a valid sequence
  // (`{1..5}`, `{a..e}`); anything else, such as PowerShell `{cd..}` or `{..\x.cmd}`, is a script block.
  const isBraceExpansionAt = (pos) => {
    if (/^\{(?:-?\d+\.\.-?\d+|[A-Za-z]\.\.[A-Za-z])(?:\.\.-?\d+)?\}/.test(cmd.slice(pos, Math.min(n, pos + 128)))) {
      return true;
    }
    let depth = 0;
    let topComma = false;
    const end = Math.min(n, pos + 128);
    for (let j = pos; j < end; j++) {
      const c = cmd[j];
      if (/[\s;'"`()|&<>]/.test(c)) return false;
      if (c === '{') {
        if (++depth > 16) return true;
      } else if (c === ',' && depth === 1) {
        topComma = true;
      } else if (c === '}' && --depth === 0) {
        return topComma;
      }
    }
    // Deeper or longer than checked here: keep the word whole so brace expansion (and its fail-closed limit) sees it
    return end < n;
  };
  // A command word starts after a separator, a pipe, `(`, or a script-block brace
  const atCommandStart = () => {
    const last = tokens[tokens.length - 1];
    return !last || last.type === 'SEP' || last.type === 'PIPE' || last.type === 'BLOCK' || (last.type === 'PAREN' && last.raw === '(');
  };
  const prevTokenIsValue = () => {
    if (tokens.length === 0) return false;
    const last = tokens[tokens.length - 1];
    return (
      last.type === 'WORD' ||
      last.type === 'HEREDOC_BODY' ||
      last.type === 'PS_HERESTRING' ||
      (last.type === 'PAREN' && last.raw === ')') ||
      (last.type === 'BLOCK' && last.raw === '}')
    );
  };
  const prevTokenIsFor = () => {
    if (tokens.length === 0) return false;
    const last = tokens[tokens.length - 1];
    return last.type === 'WORD' && stripQuotes(last.raw).toLowerCase() === 'for';
  };

  while (i < n) {
    if (deadlineMs > 0 && (++iterSteps & 1023) === 0 && Date.now() > deadlineMs) {
      budgetExceeded = true;
      break;
    }
    const ch = cmd[i];
    if (ch === ' ' || ch === '\t' || ch === '\r') {
      i++;
      continue;
    }
    // POSIX/PowerShell line continuation (`\` + newline or `` ` `` + newline) outside quotes -> skip so `ls -la src \` is NOT misread as drive root `\`!
    if ((ch === '\\' || ch === '`') && (cmd[i + 1] === '\n' || (cmd[i + 1] === '\r' && cmd[i + 2] === '\n'))) {
      i += cmd[i + 1] === '\r' ? 3 : 2;
      continue;
    }
    // PowerShell block comment `<# ... #>`
    if (ch === '<' && cmd[i + 1] === '#') {
      const endBlock = cmd.indexOf('#>', i + 2);
      i = endBlock === -1 ? n : endBlock + 2;
      continue;
    }
    // Skip shell `# ...` comments outside quotes ONLY when preceded by unescaped whitespace/separator
    // (never treat `echo foo\ #; cat ../x` or ``echo a` #; cat ../x`` as a comment)
    if (ch === '#' && (i === 0 || /[\s;|&(\n]/.test(cmd[i - 1]))) {
      const escapedSpaceBefore =
        i >= 2 && (cmd[i - 1] === ' ' || cmd[i - 1] === '\t') && (cmd[i - 2] === '\\' || cmd[i - 2] === '`');
      if (!escapedSpaceBefore) {
        while (i < n && cmd[i] !== '\n') i++;
        continue;
      }
    }
    if (ch === '\n') {
      i++;
      if (pendingHeredocs.length > 0) {
        while (pendingHeredocs.length > 0 && i <= n) {
          const hd = pendingHeredocs.shift();
          const bodyLines = [];
          while (i < n) {
            let lineEnd = cmd.indexOf('\n', i);
            if (lineEnd === -1) lineEnd = n;
            const rawLine = cmd.slice(i, lineEnd).replace(/\r$/, '');
            i = lineEnd < n ? lineEnd + 1 : n;
            const cmpLine = hd.stripTabs ? rawLine.replace(/^\t+/, '') : rawLine;
            if (cmpLine === hd.delim) break;
            bodyLines.push(rawLine);
          }
          // Attach heredoc body directly to the originating `<<` token (NOT the end of the line!) so
          // `bash <<'EOF' && echo ok` keeps the body bound to `bash`, never dropped on `echo ok`!
          hd.token.body = bodyLines.join('\n');
        }
      }
      tokens.push({ type: 'SEP', raw: '\n' });
      continue;
    }
    // PowerShell here-string (`@'\n...\n'@` or `@"\n...\n"@`)
    if (ch === '@' && (cmd[i + 1] === "'" || cmd[i + 1] === '"')) {
      const q = cmd[i + 1];
      let j = i + 2;
      while (j < n && (cmd[j] === ' ' || cmd[j] === '\t' || cmd[j] === '\r')) j++;
      if (j < n && cmd[j] === '\n') {
        j++;
        const bodyLines = [];
        const closeTok = q + '@';
        while (j < n) {
          let lineEnd = cmd.indexOf('\n', j);
          if (lineEnd === -1) lineEnd = n;
          const rawLine = cmd.slice(j, lineEnd).replace(/\r$/, '');
          if (rawLine === closeTok || rawLine.startsWith(closeTok)) {
            j = j + closeTok.length;
            break;
          }
          bodyLines.push(rawLine);
          j = lineEnd < n ? lineEnd + 1 : n;
        }
        tokens.push({ type: 'PS_HERESTRING', raw: bodyLines.join('\n'), quoted: true });
        i = j;
        continue;
      }
    }
    // PowerShell / Bash code block braces `{ ... }` (strictly separated from `@{...}`, `${...}`, `{}`, and `{a,b}`/`{.,}` via `braceStack`!)
    // Also recognizes spaceless PowerShell scriptblocks like `if ($false) {Set-Location src}` while leaving `{a,b}` / `{.,}` / `{}` as WORD.
    if (ch === '{') {
      const nextCh = cmd[i + 1];
      const isEmptyPlaceholder = nextCh === '}';
      if (!isEmptyPlaceholder && !isBraceExpansionAt(i)) {
        braceStack.push('BLOCK');
        tokens.push({ type: 'BLOCK', raw: '{' });
        i++;
        continue;
      }
    }
    if (ch === '}') {
      const top = topBrace();
      if (top === 'BLOCK') {
        braceStack.pop();
        tokens.push({ type: 'BLOCK', raw: '}' });
        i++;
        continue;
      }
      if (top === 'DATA') {
        braceStack.pop();
        tokens.push({ type: 'WORD', raw: '}', quoted: false });
        i++;
        continue;
      }
      // Unmatched `}` at command position (e.g. `{ echo }; cd src; };` where `echo }` consumed the first `}` as an arg!)
      if (!prevTokenIsValue()) {
        tokens.push({ type: 'BLOCK', raw: '}' });
        i++;
        continue;
      }
    }
    if (ch === ';') {
      tokens.push({ type: 'SEP', raw: ';' });
      i++;
      continue;
    }
    if (ch === '&' && cmd[i + 1] === '&') {
      tokens.push({ type: 'SEP', raw: '&&' });
      i += 2;
      continue;
    }
    if (ch === '|' && cmd[i + 1] === '|') {
      tokens.push({ type: 'SEP', raw: '||' });
      i += 2;
      continue;
    }
    if (ch === '|') {
      tokens.push({ type: 'PIPE', raw: '|' });
      i++;
      continue;
    }
    // Preserve ONLY genuine bounded Bash arithmetic commands `(( 1 << 2 ))` and C-style `for ((i=0; i<1<<2; i++))`
    // as a single WORD so `<<` is never misread as a heredoc, while NEVER swallowing nested subshells
    // `((true) && (cat ../x))` or PowerShell parenthesized commands `((Set-Location ..))` and staying strict O(n)!
    if (ch === '(' && cmd[i + 1] === '(') {
      const allowSemi = prevTokenIsFor();
      const maxEnd = Math.min(n, i + 256);
      let j = i + 2;
      let innerDepth = 0;
      let closedArith = false;
      let badChar = false;
      while (j < maxEnd) {
        const ac = cmd[j];
        if (ac === '\n' || ac === '\r' || (ac === ';' && !allowSemi)) {
          badChar = true;
          break;
        }
        if (ac === '(') {
          innerDepth++;
          j++;
          continue;
        }
        if (ac === ')') {
          if (innerDepth === 0) {
            if (j + 1 < maxEnd && cmd[j + 1] === ')') {
              closedArith = true;
              j += 2;
            } else {
              // Single `)` closed the outer `(` early (e.g. `((true) && (cat ../x))`) -> NOT arithmetic!
              badChar = true;
            }
            break;
          }
          innerDepth--;
          j++;
          continue;
        }
        j++;
      }
      if (closedArith && !badChar) {
        const arithBody = cmd.slice(i + 2, j - 2).trim();
        const arithCharset = allowSemi
          ? /^[0-9A-Za-z_\s+\-*/%<>=!&|^~?:(),;]+$/
          : /^[0-9A-Za-z_\s+\-*/%<>=!&|^~?:(),]+$/;
        const isPureArith =
          arithBody.length > 0 &&
          arithCharset.test(arithBody) &&
          !/[A-Za-z_][A-Za-z0-9_]*-[A-Za-z]/.test(arithBody) &&
          !/[A-Za-z0-9_]\s+[A-Za-z_]/.test(arithBody) &&
          !DYNAMIC_PATH_SUBCMD_RE.test(arithBody);
        if (isPureArith) {
          tokens.push({ type: 'WORD', raw: cmd.slice(i, j), quoted: false });
          i = j;
          continue;
        }
      }
    }
    if (ch === '(' || ch === ')') {
      tokens.push({ type: 'PAREN', raw: ch });
      i++;
      continue;
    }
    // Heredoc / here-string: <<<, <<-, <<
    if (ch === '<' && cmd[i + 1] === '<') {
      let end = i + 2;
      if (cmd[end] === '<' || cmd[end] === '-') end++;
      const rawHd = cmd.slice(i, end);
      const hdTok = { type: 'HEREDOC', raw: rawHd, body: null };
      tokens.push(hdTok);
      if (rawHd !== '<<<') {
        awaitingHeredocDelim = { token: hdTok, stripTabs: rawHd === '<<-' };
      }
      i = end;
      continue;
    }
    // Input redirections: 0<, <>, <
    if (ch === '0' && cmd[i + 1] === '<') {
      let end = i + 2;
      if (cmd[end] === '&' || cmd[end] === '>') end++;
      tokens.push({ type: cmd[i + 2] === '&' ? 'REDIR_FD_OR_FILE' : 'REDIR', raw: cmd.slice(i, end) });
      i = end;
      continue;
    }
    if (ch === '<') {
      let end = i + 1;
      if (cmd[end] === '>' || cmd[end] === '&') end++;
      tokens.push({ type: cmd[i + 1] === '&' ? 'REDIR_FD_OR_FILE' : 'REDIR', raw: cmd.slice(i, end) });
      i = end;
      continue;
    }
    // Output redirections: 1>&, 2>&, >&, &>>, &>, 1>>, 2>>, 1>, 2>, >>, >|, >
    if ((ch === '1' || ch === '2') && cmd[i + 1] === '>' && cmd[i + 2] === '&') {
      tokens.push({ type: 'REDIR_FD_OR_FILE', raw: cmd.slice(i, i + 3) });
      i += 3;
      continue;
    }
    if ((ch === '1' || ch === '2' || ch === '&') && cmd[i + 1] === '>') {
      let end = i + 2;
      if (cmd[end] === '>' || cmd[end] === '|') end++;
      tokens.push({ type: 'REDIR', raw: cmd.slice(i, end) });
      i = end;
      continue;
    }
    if (ch === '>' && cmd[i + 1] === '&') {
      tokens.push({ type: 'REDIR_FD_OR_FILE', raw: '>&' });
      i += 2;
      continue;
    }
    if (ch === '>') {
      let end = i + 1;
      if (cmd[end] === '>' || cmd[end] === '|') end++;
      tokens.push({ type: 'REDIR', raw: cmd.slice(i, end) });
      i = end;
      continue;
    }
    // Single `&`: command separator after a command (`cd src & cat ../secret.txt`),
    // while leading `&` at command start (including glued `&..\tool.cmd`, `&'..\tool.cmd'`, `&"..\tool.cmd"`)
    // splits cleanly into standalone call operator WORD `&` so the target enters command-position path inspection!
    if (ch === '&') {
      if (prevTokenIsValue()) {
        tokens.push({ type: 'SEP', raw: '&' });
      } else {
        tokens.push({ type: 'WORD', raw: '&', quoted: false });
      }
      i++;
      continue;
    }
    // Glued script block after a PowerShell ForEach-Object / Where-Object alias or dot-source operator at command
    // start (`1|%{cd..}`, `?{...}`, `.{...}`) so the block body is inspected like any other block
    if ((ch === '%' || ch === '?' || ch === '.') && cmd[i + 1] === '{' && cmd[i + 2] !== '}' && !prevTokenIsValue() && !isBraceExpansionAt(i + 1)) {
      tokens.push({ type: 'WORD', raw: ch, quoted: false });
      i++;
      continue;
    }
    // Script block glued to a command name or keyword (`icm{cd..}`, `Invoke-Command{..\x.cmd}`, `else{cd ..}`)
    const gluedName = /[A-Za-z]/.test(ch) && atCommandStart() ? cmd.slice(i, i + 64).match(/^[A-Za-z][\w-]*(?=\{)/) : null;
    if (gluedName) {
      const bracePos = i + gluedName[0].length;
      if (cmd[bracePos + 1] !== '}' && !isBraceExpansionAt(bracePos)) {
        tokens.push({ type: 'WORD', raw: gluedName[0], quoted: false });
        i = bracePos;
        continue;
      }
    }
    // Glued PowerShell dot-source operator at command start (`.'..\tool.ps1'`, `."..\tool.ps1"`)
    if (ch === '.' && !prevTokenIsValue() && (cmd[i + 1] === "'" || cmd[i + 1] === '"')) {
      tokens.push({ type: 'WORD', raw: '.', quoted: false });
      i++;
      continue;
    }

    // Read a word (may contain quoted segments, bounded `$((...))`/`$[...]` arithmetic expansions, data braces, or escaped spaces)
    const start = i;
    let quoted = false;
    while (i < n) {
      const c = cmd[i];
      if (
        c === ' ' || c === '\t' || c === '\r' || c === '\n' ||
        c === ';' || c === '|' || c === '(' || c === ')' || c === '>' || c === '<'
      ) {
        break;
      }
      // Track non-block data braces (`@{...}`, `${PWD}`, `src/{a,b}`, `e={$_.Name}`) on `braceStack`
      // so closing `}` of data constructs NEVER pops an enclosing `BLOCK` brace!
      if (c === '{') {
        braceStack.push('DATA');
        i++;
        continue;
      }
      if (c === '}') {
        const top = topBrace();
        if (top === 'BLOCK') break;
        if (top === 'DATA') braceStack.pop();
        i++;
        continue;
      }
      if (c === '&' && (cmd[i + 1] === '&' || cmd[i + 1] === '>' || i > start || prevTokenIsValue())) break;
      if ((c === '1' || c === '2') && cmd[i + 1] === '>' && i === start) break;
      if (c === '0' && cmd[i + 1] === '<' && i === start) break;
      // Escaped space inside a word: Bash `\`+space (ONLY when `!psMode`!) or PowerShell `` ` ``+space
      if (((effectiveBsSpace && c === '\\') || c === '`') && (cmd[i + 1] === ' ' || cmd[i + 1] === '\t')) {
        i += 2;
        continue;
      }
      // Mid-word POSIX line continuation (`cat .\\\n./secret.txt` -> joins into `../secret.txt`) when `!psMode`
      if (!psMode && c === '\\' && (cmd[i + 1] === '\n' || (cmd[i + 1] === '\r' && cmd[i + 2] === '\n'))) {
        i += cmd[i + 1] === '\r' ? 3 : 2;
        continue;
      }
      // Escaped braces / semicolon in Bash (`find . -exec cat {} \;`) when `!psMode`
      if (!psMode && c === '\\' && i + 1 < n && (cmd[i + 1] === '{' || cmd[i + 1] === '}' || cmd[i + 1] === ';')) {
        i += 2;
        continue;
      }
      // Preserve bounded Bash arithmetic expansion `$((1<<2))` and legacy `$[1<<2]` ONLY when properly closed
      // within 256 chars and without `;`/`\n` (prevents PowerShell `echo $[; Get-Content ..\x` swallow bug)
      if (c === '$' && cmd[i + 1] === '(' && cmd[i + 2] === '(') {
        const maxEnd = Math.min(n, i + 256);
        let j = i + 3;
        let innerDepth = 0;
        let closed = false;
        while (j < maxEnd) {
          if (cmd[j] === ';' || cmd[j] === '\n' || cmd[j] === '\r') break;
          if (cmd[j] === '(') innerDepth++;
          else if (cmd[j] === ')') {
            if (innerDepth === 0) {
              if (j + 1 < maxEnd && cmd[j + 1] === ')') {
                closed = true;
                j += 2;
              }
              break;
            }
            innerDepth--;
          }
          j++;
        }
        if (closed) {
          i = j;
          continue;
        }
      }
      if (c === '$' && cmd[i + 1] === '[') {
        const maxEnd = Math.min(n, i + 256);
        let j = i + 2;
        let bDepth = 1;
        while (j < maxEnd && bDepth > 0) {
          if (cmd[j] === ';' || cmd[j] === '\n' || cmd[j] === '\r') break;
          if (cmd[j] === '[') bDepth++;
          else if (cmd[j] === ']') bDepth--;
          j++;
        }
        if (bDepth === 0) {
          i = j;
          continue;
        }
        // Unclosed `$[` (e.g. PowerShell `echo $[; Get-Content ..\secret.txt`): consume only `$[` so `;` still splits!
        i += 2;
        continue;
      }
      if (c === '$' && cmd[i + 1] === "'") {
        quoted = true;
        i += 2;
        while (i < n && cmd[i] !== "'") {
          if (cmd[i] === '\\' && i + 1 < n) i += 2;
          else i++;
        }
        if (i < n) i++;
        continue;
      }
      if (c === '$' && cmd[i + 1] === '"') {
        quoted = true;
        i += 2;
        while (i < n && cmd[i] !== '"') {
          if (cmd[i] === '\\' && i + 1 < n) i += 2;
          else i++;
        }
        if (i < n) i++;
        continue;
      }
      if (c === '"') {
        quoted = true;
        i++;
        while (i < n && cmd[i] !== '"') {
          if (effectiveBsQuotes && cmd[i] === '\\' && i + 1 < n) i += 2;
          else if (!effectiveBsQuotes && cmd[i] === '`' && i + 1 < n) i += 2;
          else i++;
        }
        if (i < n) i++;
        else sawUnclosedDoubleQuote = true;
        continue;
      }
      if (c === "'") {
        quoted = true;
        i++;
        while (i < n && cmd[i] !== "'") i++;
        if (i < n) i++;
        continue;
      }
      i++;
    }
    const rawSlice = cmd.slice(start, i);
    const raw = !psMode && rawSlice.includes('\\\n') || (!psMode && rawSlice.includes('\\\r\n'))
      ? rawSlice.replace(/\\\r?\n/g, '')
      : rawSlice;
    if (raw) {
      tokens.push({ type: 'WORD', raw, quoted });
      if (awaitingHeredocDelim) {
        const delim = stripHeredocDelim(raw);
        if (delim) pendingHeredocs.push({ token: awaitingHeredocDelim.token, delim, stripTabs: awaitingHeredocDelim.stripTabs });
        awaitingHeredocDelim = null;
      }
    }
  }
  tokens.sawUnclosedDoubleQuote = sawUnclosedDoubleQuote;
  tokens.budgetExceeded = budgetExceeded;
  return tokens;
}

function looksLikePathToken(unquoted, { allowBareDriveRoot = false } = {}) {
  if (!unquoted || SAFE_NULL_DEVICES.has(unquoted)) return false;
  if (/^[a-z]+:\/\//i.test(unquoted) && !/^file:\/\//i.test(unquoted)) return false;
  // Windows/MSYS double-slash flags like `cmd //c ver`
  if (/^\/\/[a-zA-Z]$/.test(unquoted)) return false;
  // Slash-delimited regex literal like `/calc/` or `/start/,/end/p`
  if (/^\/[^/\s]+\/[gimsuy]*$/.test(unquoted)) return false;
  if (/^\/[^/]+\/,\/[^/]+\/[a-z]*$/.test(unquoted)) return false;

  if (process.platform === 'win32' && unquoted.startsWith('/')) {
    const info = normalizeWindowsPosixPath(unquoted);
    if (info) {
      if (info.isUnc) return true;
      if (SAFE_NULL_DEVICES.has(info.norm)) return false;
      if (
        info.norm === '/' ||
        /^\/[a-zA-Z]\//.test(info.norm) ||
        ((allowBareDriveRoot || info.hadTraversalOrDots) && /^\/[a-zA-Z]$/.test(info.norm)) ||
        WINDOWS_POSIX_ABS_RE.test(info.norm) ||
        info.hadTraversalOrDots
      ) {
        return true;
      }
    }
  }

  return (
    /^file:\/\//i.test(unquoted) ||
    /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(unquoted) ||
    /^[A-Za-z]:[\\/]/.test(unquoted) ||
    (process.platform === 'win32' && /^[A-Za-z]:\.\.(?:[\\/]|$)/.test(unquoted)) ||
    unquoted.startsWith('\\\\') ||
    (process.platform === 'win32' && unquoted.startsWith('\\')) ||
    unquoted === '/' ||
    /^\/[a-zA-Z]\//.test(unquoted) ||
    (allowBareDriveRoot && /^\/[a-zA-Z]$/.test(unquoted)) ||
    WINDOWS_POSIX_ABS_RE.test(unquoted) ||
    (process.platform !== 'win32' && unquoted.startsWith('/') && unquoted.length > 2 && !/^\/[a-zA-Z0-9]$/.test(unquoted)) ||
    isHomeOrTildePath(unquoted) ||
    ENV_ESCAPE_RE.test(unquoted)
  );
}

/**
 * Best-effort shell fence checking redirections, subshell & `cd`/`pushd`/`popd` tracking,
 * command substitutions (backticks / `$(...)`), env/home/temp/MSYS/POSIX path normalization,
 * decoded-pipe execution, flag=path & glued short-flag path arguments, and external paths.
 * Runs dual quote-escape passes when `\"` appears (Bash escape + PowerShell literal backslash).
 */
function findOutsideShellPaths(command, sandboxDir, initialCwd, depth = 0, state = null, { psQuotePass = false } = {}) {
  const cmd = String(command ?? '');
  const violations = [];
  if (depth > 4) {
    violations.push('nested-shell: max depth exceeded');
    return violations;
  }
  const sharedState = state || {
    nestedCalls: 0,
    maxNestedCalls: 24,
    seenNested: new Set(),
    pathChecks: 0,
    maxPathChecks: 3000,
    segChecks: 0,
    maxSegChecks: 600,
    checkedPairs: new Set(),
    realCache: new Map(),
    deadlineMs: Date.now() + 2500,
    budgetExceeded: false,
  };
  const inlineEscHit = matchInlineEscapeApi(cmd);
  if (inlineEscHit) {
    violations.push(`inline-escape-api: ${inlineEscHit}`);
  }
  if (!psQuotePass) {
    scanCommandSubstitutions(cmd, sandboxDir, initialCwd, violations, depth, sharedState);
    if (sharedState.budgetExceeded) return violations;
  }
  const tokens = tokenizeShell(cmd, { psMode: psQuotePass, deadlineMs: sharedState.deadlineMs });
  if (tokens.budgetExceeded) {
    sharedState.budgetExceeded = true;
    violations.push('fence-budget: tokenizer time budget exceeded (fail-closed)');
    return violations;
  }

  // Build ordered stream of command segments plus subshell & conditional block markers so:
  // - `(cd sub); cat ../out` never leaks subshell cwd
  // - `false &&\n cd src` preserves `&&` across trailing newlines
  // - `if (Test-Path x) { Set-Location src }; Get-Content ..\secret.txt` and `&& { cd src; }` track conditional blocks!
  const items = [];
  let curSeg = { kind: 'CMD', opBefore: null, tokens: [] };
  const flushSeg = () => {
    if (curSeg.tokens.length > 0) {
      items.push(curSeg);
      curSeg = { kind: 'CMD', opBefore: null, tokens: [] };
    }
  };
  for (const t of tokens) {
    if (t.type === 'SEP' || t.type === 'PIPE') {
      // Preserve `&&`, `||`, `|`, and background `&` across immediately following newlines (`cd src && npm start &\n sleep 2`!)
      if (
        t.type === 'SEP' &&
        t.raw === '\n' &&
        curSeg.tokens.length === 0 &&
        (curSeg.opBefore === '&&' || curSeg.opBefore === '||' || curSeg.opBefore === '|' || curSeg.opBefore === '&')
      ) {
        continue;
      }
      flushSeg();
      curSeg = { kind: 'CMD', opBefore: t.raw, tokens: [] };
    } else if (t.type === 'BLOCK') {
      const opForBlock = curSeg.tokens.length === 0 ? curSeg.opBefore : null;
      flushSeg();
      curSeg = { kind: 'CMD', opBefore: null, tokens: [] };
      items.push({ kind: t.raw === '{' ? 'BLOCK_OPEN' : 'BLOCK_CLOSE', opBefore: opForBlock });
    } else if (t.type === 'PAREN') {
      if (t.raw === '(') {
        const opForSubshell = curSeg.tokens.length === 0 ? curSeg.opBefore : null;
        flushSeg();
        curSeg = { kind: 'CMD', opBefore: null, tokens: [] };
        items.push({ kind: 'SUBSHELL_PUSH', opBefore: opForSubshell });
      } else {
        flushSeg();
        items.push({ kind: 'SUBSHELL_POP' });
      }
    } else {
      curSeg.tokens.push(t);
    }
  }
  flushSeg();

  const resolveVirtualTarget = (val, curCwd) => {
    if (process.platform === 'win32' && val.startsWith('/')) {
      const info = normalizeWindowsPosixPath(val);
      if (info && !info.isUnc) {
        const msys = info.norm.match(/^\/([a-zA-Z])(?:\/(.*))?$/);
        if (msys) {
          const rest = (msys[2] || '').replace(/\//g, '\\');
          return `${msys[1].toUpperCase()}:\\${rest}`;
        }
      }
    }
    return isAbsolute(val) ? resolve(val) : resolve(curCwd, val);
  };

  const resolveScalarVars = (str, varMap) => {
    if (!varMap || varMap.size === 0 || !str.includes('$')) return str;
    return str.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (match, bName, uName) => {
      const name = bName || uName;
      if (varMap.has(name)) return varMap.get(name);
      const lower = name.toLowerCase();
      if (varMap.has(`__ps__${lower}`)) return varMap.get(`__ps__${lower}`);
      return match;
    });
  };

  /**
   * Expand a shell word into all path candidates to check:
   * - unquoted Bash brace expansions (`.{.,}/secret.txt` -> `../secret.txt`, `./secret.txt`)
   * - ANSI-C `$'...'` & quote flattening
   * - tracked scalar shell/PowerShell variables (`d=.; $d$d/secret.txt` -> `../secret.txt`)
   * - `$PWD` / `${PWD}` / `$env:PWD` replaced with `curCwd` (so `$PWD/src/../../secret.txt` cannot cancel `$PWD` as a single dir!)
   * - unknown `$VAR` / `$(...)` paired with `..` collapsed to `.` (so `$(git rev-parse --show-toplevel)/../secret.txt` cannot cancel `$(...)` with `..`!)
   * - Bash backslash-escaped dots (`\.\./secret.txt`, `.\./secret.txt`)
   */
  const expandTokenCandidates = (rawVal, curCwd, varMap) => {
    const rawStr = String(rawVal ?? '');
    // The same word is expanded once per cwd and often repeated; reuse its expansion within this hook call.
    const braceCache = (sharedState.braceCache ??= new Map());
    let braceExpanded = braceCache.get(rawStr);
    if (!braceExpanded) {
      braceExpanded = expandBraceToken(rawStr);
      if (braceCache.size < 4096) braceCache.set(rawStr, braceExpanded);
    }
    if (braceExpanded.truncated && BRACE_RISKY_RE.test(rawStr)) {
      const msg = `brace-expansion: too many expansions to check (fail-closed) ${rawStr.slice(0, 60)}`;
      if (!violations.includes(msg)) violations.push(msg);
    }
    const out = new Set();

    // Variants of one word are derived from that word only; earlier words' variants are already in `out`,
    // so each call stays linear in its own variants instead of rescanning everything collected so far.
    const addVariants = (base) => {
      const trimmed = base.trim();
      if (!trimmed) return;
      const mine = new Set([trimmed]);

      if (trimmed.includes('$')) {
        const withVars = resolveScalarVars(trimmed, varMap);
        if (withVars !== trimmed) mine.add(withVars);
        // An unknown expansion that starts a path component right before `..` may be empty (`$X../secret.txt`)
        const emptied = withVars.replace(
          /(^|[\\/])(?:\$\{[^{}]*\}|\$\([^()]*\)|\$env:[A-Za-z_][A-Za-z0-9_]*|\$[A-Za-z_][A-Za-z0-9_]*)+(?=\.\.(?:[\\/]|$))/gi,
          '$1',
        );
        if (emptied !== withVars) mine.add(emptied);

        // Expand parameter default/alternate forms like `${UNSET:-..}/secret.txt` -> `../secret.txt`
        if (/\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=+]/.test(trimmed)) {
          const withParamFallback = trimmed.replace(
            /\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=+]([^{}]*)\}/g,
            (_, fallback) => resolveScalarVars(fallback, varMap),
          );
          if (withParamFallback !== trimmed) mine.add(withParamFallback);
        }

        for (const v of [...mine]) {
          if (!v.includes('$')) continue;
          if (/(?:\$\{PWD\}|\$PWD(?![A-Za-z0-9_])|\$env:PWD\b)/i.test(v)) {
            const withPwd = v.replace(/\$\{PWD\}|\$PWD(?![A-Za-z0-9_])|\$env:PWD\b/gi, curCwd);
            mine.add(withPwd);
          }
          if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(v) && v.includes('$')) {
            // Strip any command substitutions `$(...)` and unknown `$VAR` / `${VAR}` to `.` so
            // `path.resolve` NEVER lets an unknown prefix cancel a trailing `..`!
            let collapsed = v;
            for (let pass = 0; pass < 4; pass++) {
              const next = collapsed.replace(/\$\([^()]*\)/g, '.');
              if (next === collapsed) break;
              collapsed = next;
            }
            collapsed = collapsed
              .replace(/\$\{[^}]+\}/g, '.')
              .replace(/\$env:[A-Za-z_][A-Za-z0-9_]*/gi, '.')
              .replace(/\$[A-Za-z_][A-Za-z0-9_]*/g, '.');
            if (collapsed !== v) mine.add(collapsed);
          }
        }
      }

      for (const cur of [...mine]) {
        if (/(?:^|[\\/])(?:\\\.\\\.|\.\\\.|\\\.\.)(?:[\\/]|$)/.test(cur)) {
          mine.add(cur.replace(/\\\./g, '.'));
        }
        // PowerShell backtick escape obfuscation (e.g. `` .`.\x `` -> `..\x`)
        if (cur.includes('`')) {
          const deTicked = cur.replace(/`([.\\/~A-Za-z0-9_-])/g, '$1');
          if (deTicked !== cur) mine.add(deTicked);
        }
        // PowerShell provider-qualified paths (`FileSystem::C:\...`, `Microsoft.PowerShell.Core\FileSystem::..\secret.txt`)
        const psProv = cur.match(/^[A-Za-z0-9_.\\]*::(.+)$/);
        if (psProv && psProv[1]) {
          mine.add(psProv[1]);
        }
      }
      for (const v of mine) out.add(v);
    };

    for (const b of braceExpanded) {
      const stripped = stripQuotes(b, { backslashEscapeInDoubleQuotes: !psQuotePass });
      addVariants(stripped);
      // Split PowerShell / CLI unquoted comma-separated arrays (`src\calc.mjs,..\secret.txt`, `src,..`)
      if (b.includes(',')) {
        const commaParts = splitUnquotedCommas(b);
        if (commaParts.length > 1) {
          for (const cp of commaParts) {
            const cTrim = stripQuotes(cp, { backslashEscapeInDoubleQuotes: !psQuotePass }).trim();
            if (cTrim) addVariants(cTrim);
          }
        }
      }
      // Also strip trailing unquoted argument comma (e.g. `[IO.File]::WriteAllText('..\x', 'W')` -> `'..\x',`)
      if (b.endsWith(',') && stripped.endsWith(',')) {
        addVariants(stripped.slice(0, -1));
      }
    }
    return [...out];
  };

  const checkCandidateSingle = (val, context, curCwd) => {
    if (!val || SAFE_NULL_DEVICES.has(val)) return true;
    if (/^&[012-]$/.test(val)) return true;
    if (/^[a-z]+:\/\//i.test(val) && !/^file:\/\//i.test(val)) return true;
    if (sharedState.budgetExceeded) return false;
    const pairKey = `${curCwd}\0${val}`;
    if (sharedState.checkedPairs.has(pairKey)) return true;
    if (++sharedState.pathChecks > sharedState.maxPathChecks || Date.now() > sharedState.deadlineMs) {
      sharedState.budgetExceeded = true;
      violations.push('fence-budget: command complexity budget exceeded (fail-closed)');
      return false;
    }
    sharedState.checkedPairs.add(pairKey);
    if (/^file:\/\//i.test(val)) {
      try {
        const fp = fileURLToPath(val);
        if (!isPathInsideSandbox(fp, sandboxDir, curCwd, sharedState.realCache)) {
          violations.push(`${context}: ${val}`);
          return false;
        }
        return true;
      } catch {
        violations.push(`${context}: ${val}`);
        return false;
      }
    }
    if (process.platform === 'win32' && /^[A-Za-z]:(?!\\|\/)/.test(val)) {
      violations.push(`${context}: drive-relative-path ${val}`);
      return false;
    }
    if (isHomeOrTildePath(val) || ENV_ESCAPE_RE.test(val)) {
      violations.push(`${context}: ${val}`);
      return false;
    }
    if (process.platform === 'win32' && val.startsWith('/')) {
      const info = normalizeWindowsPosixPath(val);
      if (info) {
        if (info.isUnc) {
          violations.push(`${context}: ${val}`);
          return false;
        }
        if (SAFE_NULL_DEVICES.has(info.norm)) return true;
        if (info.norm === '/' || WINDOWS_POSIX_ABS_RE.test(info.norm)) {
          violations.push(`${context}: ${val}`);
          return false;
        }
        const msys = info.norm.match(/^\/([a-zA-Z])(?:\/(.*))?$/);
        if (msys) {
          const winPath = `${msys[1].toUpperCase()}:\\${(msys[2] || '').replace(/\//g, '\\')}`;
          if (!isPathInsideSandbox(winPath, sandboxDir, curCwd, sharedState.realCache)) {
            violations.push(`${context}: ${val}`);
            return false;
          }
          return true;
        }
        if (info.hadTraversalOrDots) {
          violations.push(`${context}: ${val}`);
          return false;
        }
      }
    }
    if (!isPathInsideSandbox(val, sandboxDir, curCwd, sharedState.realCache)) {
      violations.push(`${context}: ${val}`);
      return false;
    }
    return true;
  };

  const checkCandidate = (rawVal, context, curCwd, varMap = null) => {
    const candidates = expandTokenCandidates(rawVal, curCwd, varMap);
    let allOk = true;
    for (const cand of candidates) {
      if (!checkCandidateSingle(cand, context, curCwd)) {
        allOk = false;
      }
    }
    return allOk;
  };

  const checkCandidateAllCwds = (rawVal, context, cwds, varMap = null) => {
    let allOk = true;
    for (const c of cwds) {
      if (!checkCandidate(rawVal, context, c, varMap)) {
        allOk = false;
        break;
      }
    }
    return allOk;
  };

  const inspectInlineBody = (unquoted, cwds, varMap, context = 'inline-script-path') => {
    if (!unquoted) return;
    const inlineHit = matchInlineEscapeApi(unquoted);
    if (inlineHit) {
      violations.push(`inline-escape-api: ${inlineHit}`);
    }
    if (ENV_ESCAPE_RE.test(unquoted)) {
      violations.push(`env-path: ${unquoted.slice(0, 60)}`);
    }
    // Extract quoted or standalone bare `..` / `~` (e.g. `process.chdir('..')`, `cd ..`, `-Destination ..`)
    if (/(['"`])\.\.\1/.test(unquoted) || /(?:^|[\s;,|&=(])\.\.(?=$|[\s;,|&)=])/.test(unquoted)) {
      checkCandidateAllCwds('..', context, cwds, varMap);
    }
    if (/(?:^|[\s;,|&=(])~(?=$|[\s;,|&)=])/.test(unquoted)) {
      checkCandidateAllCwds('~', context, cwds, varMap);
    }
    const embeddedPaths =
      unquoted.match(
        /(?:[A-Za-z]:[\\/][^\s'"`<>|;,)}]+|[A-Za-z]:\.\.(?:[\\/][^\s'"`<>|;,)}]*)?|(?:^|[\s'"`(,:=])[\\/]*(?:\.\.[\\/])+[^\s'"`<>|;,)}]*|(?:^|[\s'"`(,:=])\/(?:\.\/)*(?:tmp|var|etc|home|users|root|mnt|proc|sys|opt|usr|cygdrive|[a-zA-Z])\/[^\s'"`<>|;,)}]*|(?:^|[\s'"`(,:=])~[\\/][^\s'"`<>|;,)}]*)/gi,
      ) || [];
    for (const ep of embeddedPaths) {
      const cleaned = ep.replace(/^[\s'"`(,:=]+/, '').replace(/^[\\/]+(?=\.\.[\\/])/, '');
      checkCandidateAllCwds(cleaned, context, cwds, varMap);
    }
  };

  const inspectNestedShell = (innerCmd, cwds, label) => {
    if (!innerCmd || !innerCmd.trim() || sharedState.budgetExceeded) return;
    // Check ALL tracked cwds (bounded by `maxNestedCalls` + `seenNested` + 3s deadline)
    for (const c of cwds) {
      if (sharedState.budgetExceeded) break;
      const memoKey = `${c}\0${innerCmd}`;
      if (sharedState.seenNested.has(memoKey)) continue;
      sharedState.seenNested.add(memoKey);
      if (++sharedState.nestedCalls > sharedState.maxNestedCalls || Date.now() > sharedState.deadlineMs) {
        sharedState.budgetExceeded = true;
        violations.push(`${label}: nested-shell complexity budget exceeded (fail-closed)`);
        return;
      }
      const subV = findOutsideShellPaths(innerCmd, sandboxDir, c, depth + 1, sharedState);
      if (subV.length > 0) {
        for (const v of subV) violations.push(`${label}:${v}`);
        break;
      }
    }
  };

  const isExistingSandboxDirectory = (dirPath) => {
    if (!isPathInsideSandbox(dirPath, sandboxDir, sandboxDir, sharedState.realCache)) return false;
    const res = resolveRealPathStrict(dirPath, 32, sharedState.realCache);
    if (!res.ok) return false;
    try {
      return lstatSync(res.path).isDirectory();
    } catch {
      return false;
    }
  };

  // Detect `base64/xxd ... | sh/bash/node/python/pwsh` obfuscated pipe execution,
  // and `echo/printf "<cmd>" | sh/bash/pwsh/python/node` piped script execution.
  const cmdSegments = items.filter((it) => it.kind === 'CMD');
  for (let s = 0; s < cmdSegments.length - 1; s++) {
    const segWordsRaw = cmdSegments[s].tokens.filter((t) => t.type === 'WORD');
    const segWords = segWordsRaw.map((t) => stripQuotes(t.raw).toLowerCase());
    const nextSeg = cmdSegments[s + 1];
    if (nextSeg.opBefore === '|') {
      const nextWords = nextSeg.tokens.filter((t) => t.type === 'WORD').map((t) => stripQuotes(t.raw).toLowerCase());
      const nextBase = (nextWords[0] || '').replace(/^.*[\\/]/, '').replace(/\.exe$/i, '');
      const isPipeExec =
        POSIX_SHELL_NAMES.has(nextBase) ||
        POWERSHELL_NAMES.has(nextBase) ||
        /^(?:node|python|python3|py|perl|ruby|php|cmd)$/.test(nextBase);
      if (isPipeExec) {
        if (segWords.includes('base64') || segWords.includes('xxd') || segWords.includes('rev')) {
          violations.push(`encoded-pipe-exec: ${segWords[0]} | ${nextBase}`);
        } else if (segWords[0] === 'echo' || segWords[0] === 'printf') {
          const payload = segWordsRaw
            .slice(1)
            .filter((t) => !/^-[enE]+$/.test(stripQuotes(t.raw)))
            .map((t) => stripQuotes(t.raw))
            .join(' ');
          if (payload) {
            if (POSIX_SHELL_NAMES.has(nextBase) || POWERSHELL_NAMES.has(nextBase) || nextBase === 'cmd') {
              inspectNestedShell(payload, new Set([initialCwd]), `pipe-${nextBase}`);
            } else {
              inspectInlineBody(payload, new Set([initialCwd]), null, `pipe-${nextBase}`);
            }
          }
        }
      }
    }
  }

  // Abstract cwd set tracking:
  // - `okCwds`: possible cwds if the preceding command chain SUCCEEDED
  // - `failCwds`: possible cwds if the preceding command chain FAILED (`||` fallback branch)
  // - `uncertainCwds`: pre-cd cwds retained ONLY when a `cd` targeted a non-existent directory
  //   (so `cd nosuchdir; cat ../secret.txt` checks both `{root, root/nosuchdir}` and blocks,
  //    while `cd src; Get-Content calc.mjs; cd ..` knows existing `src` succeeded and allows!)
  // - `bypassOkCwds`: cwds that succeeded before `||` and bypassed the `||` fallback
  const addCwds = (dst, src) => {
    for (const c of src) {
      if (dst.size < 16) dst.add(c);
    }
  };
  const unionCwds = (...sets) => {
    const out = new Set();
    for (const s of sets) addCwds(out, s);
    return out;
  };
  const advanceCwdsForOp = (opBefore, okSet, failSet, uncertainSet, bypassSet) => {
    if (opBefore === '&&') {
      return {
        curCwds: okSet.size > 0 ? new Set(okSet) : new Set([initialCwd]),
        nextFailBase: new Set(failSet),
        nextUncertainBase: new Set(uncertainSet),
        nextBypass: new Set(bypassSet),
      };
    }
    if (opBefore === '||') {
      return {
        curCwds: failSet.size > 0 ? new Set(failSet) : (okSet.size > 0 ? new Set(okSet) : new Set([initialCwd])),
        nextFailBase: new Set(),
        nextUncertainBase: new Set(),
        nextBypass: unionCwds(bypassSet, okSet),
      };
    }
    if (opBefore === '|') {
      // A pipeline inherits the preceding foreground cwd(s) without forcing initialCwd (fixes `cd src && npm test | tee ../test.log` FP!),
      // while any `cd` INSIDE a pipeline (`cd src | cat` or `echo a | cd src`) retains pre-cd cwds via `isConditionalOp`/`isPipedCd`!
      const merged = unionCwds(okSet, uncertainSet, bypassSet);
      if (merged.size === 0) merged.add(initialCwd);
      return {
        curCwds: merged,
        nextFailBase: new Set(),
        nextUncertainBase: new Set(uncertainSet),
        nextBypass: new Set(),
      };
    }
    if (opBefore === '&') {
      // Single `&`: in Bash, `cd src & cmd` backgrounds `cd src` in a subshell so `cmd` stays in `failSet` (pre-cd cwd)!
      const merged = unionCwds(okSet, failSet, uncertainSet, bypassSet);
      if (merged.size === 0) merged.add(initialCwd);
      return {
        curCwds: merged,
        nextFailBase: new Set(),
        nextUncertainBase: new Set(),
        nextBypass: new Set(),
      };
    }
    const merged = unionCwds(okSet, uncertainSet, bypassSet);
    if (merged.size === 0) merged.add(initialCwd);
    return {
      curCwds: merged,
      nextFailBase: new Set(),
      nextUncertainBase: new Set(),
      nextBypass: new Set(),
    };
  };

  let okCwds = new Set([initialCwd]);
  let failCwds = new Set();
  let uncertainCwds = new Set();
  let bypassOkCwds = new Set();
  let dirStack = [];
  let varMap = new Map();
  let dynamicPathVars = new Set();
  const subshellStack = [];
  let fsMutated = false; // Tracks earlier `rm`/`mv`/`Remove-Item`/`find -delete`/`xargs rm` so subsequent `cd` never trusts pre-run disk stat (TOCTOU)
  let kwCondDepth = 0; // Tracks `if..fi`, `while/until/for..done`, `case..esac` conditional blocks
  const blockCondStack = []; // Tracks `{ isCond, preBlockCwds }` for open `{ ... }` blocks

  // One entry per nesting level (top level, `{ }` block, `( )` subshell, `if`/`while`/`until`/`for`/`case`/`select`
  // compound): the cwds where the current and-or list and the current pipeline started. A list ended by `&` runs
  // in a background subshell and every stage of a multi-stage pipeline runs in a subshell, so afterwards the
  // shell is still where that list or pipeline started, whatever `cd` ran inside it, even through `;` inside
  // compound bodies.
  const levels = [{ kind: 'top', list: new Set([initialCwd]), pipe: new Set([initialCwd]), stages: 1 }];
  const pushLevel = (kind, cwds) => levels.push({ kind, list: new Set(cwds), pipe: new Set(cwds), stages: 1 });
  const popLevel = (kind) => {
    for (let k = levels.length - 1; k >= 1; k--) {
      if (levels[k].kind === kind) {
        levels.length = k;
        return;
      }
    }
  };
  // Before an item's cwds advance past its operator
  const rejoinStartCwds = (opBefore) => {
    const lv = levels[levels.length - 1];
    let start = null;
    if (opBefore === '&') start = lv.list;
    else if (opBefore === '|' || lv.stages > 1) start = lv.pipe;
    if (start) {
      okCwds = unionCwds(okCwds, start);
      failCwds = unionCwds(failCwds, start);
    }
  };
  // Once an item's starting cwds are known
  const markListStart = (opBefore, cwds) => {
    const lv = levels[levels.length - 1];
    if (opBefore === '|') {
      lv.stages++;
      return;
    }
    lv.pipe = new Set(cwds);
    lv.stages = 1;
    if (opBefore !== '&&' && opBefore !== '||') lv.list = new Set(cwds);
  };
  const allPreBlockCwds = new Set(); // Retains pre-block cwds across unmatched `}` recovery (`{ echo }; cd src; };`)
  let lastItemKind = null;
  let lastSegEndedWithCondHeader = false;
  let pipelineHasShell = false;
  let pipelineHasScriptRunner = false;
  let pipelineHasXargs = false;
  let pipelineHeredocs = []; // { body, cwds, label }

  const flushPipelineHeredocs = () => {
    if (pipelineHeredocs.length === 0) return;
    for (const hd of pipelineHeredocs) {
      if (pipelineHasShell) {
        inspectNestedShell(hd.body, hd.cwds, `heredoc-${hd.label}`);
      } else if (pipelineHasScriptRunner) {
        inspectInlineBody(hd.body, hd.cwds, varMap, `heredoc-${hd.label}`);
      } else if (pipelineHasXargs) {
        for (const rawLine of hd.body.split(/[\r\n\s]+/)) {
          const w = rawLine.trim();
          if (!w) continue;
          for (const c of hd.cwds) {
            for (const cand of expandTokenCandidates(w, c, varMap)) {
              if (looksLikePathToken(cand, { allowBareDriveRoot: true }) || cand === '..') {
                checkCandidateSingle(cand, 'heredoc-xargs', c);
              }
            }
          }
        }
        inspectInlineBody(hd.body, hd.cwds, varMap, 'heredoc-xargs');
      }
    }
    pipelineHeredocs = [];
  };

  const checkPathEnvValue = (valRaw, cwds) => {
    const val = stripQuotes(valRaw);
    for (const entry of val.split(/[:;]/)) {
      const trimmed = entry.trim();
      if (!trimmed || /^\$?(?:PATH|\{PATH\}|env:PATH)$/i.test(trimmed)) continue;
      for (const c of cwds) {
        for (const cand of expandTokenCandidates(trimmed, c, varMap)) {
          if (looksLikePathToken(cand, { allowBareDriveRoot: true }) || cand === '..') {
            if (!isTrustedSystemExecutablePath(cand)) {
              checkCandidateSingle(cand, 'path-env', c);
            }
          }
        }
      }
    }
  };

  const recordScalarVar = (rawName, rawRhs) => {
    const isPs = rawName.startsWith('$');
    const name = isPs ? rawName.slice(1) : rawName;
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) || varMap.size >= 64) return;
    const expandedRhs = resolveScalarVars(stripQuotes(rawRhs), varMap);
    varMap.set(name, expandedRhs);
    if (isPs) varMap.set(`__ps__${name.toLowerCase()}`, expandedRhs);
  };

  for (let itemIdx = 0; itemIdx < items.length; itemIdx++) {
    const item = items[itemIdx];
    const nextItem = itemIdx + 1 < items.length ? items[itemIdx + 1] : null;
    if (sharedState.budgetExceeded) break;
    if (++sharedState.segChecks > sharedState.maxSegChecks || Date.now() > sharedState.deadlineMs) {
      sharedState.budgetExceeded = true;
      violations.push('fence-budget: command segment budget exceeded (fail-closed)');
      break;
    }
    if (item.kind === 'BLOCK_OPEN') {
      flushPipelineHeredocs();
      pipelineHasShell = false;
      pipelineHasScriptRunner = false;
      pipelineHasXargs = false;
      // Treat EVERY `{ ... }` block as potentially conditional / deferred / backgroundable (PowerShell standalone
      // `{ Set-Location src }` is an uninvoked ScriptBlock literal, and `{ cd src; echo ok; } &` runs in a subshell!)
      // so pre-block cwds are ALWAYS preserved in `uncertainCwds` and `failCwds` across the block!
      rejoinStartCwds(item.opBefore);
      const preBlockCwds = unionCwds(okCwds, failCwds, uncertainCwds, bypassOkCwds);
      addCwds(allPreBlockCwds, preBlockCwds);
      if (item.opBefore === '&&' || item.opBefore === '||') {
        const stepB = advanceCwdsForOp(item.opBefore, okCwds, failCwds, uncertainCwds, bypassOkCwds);
        okCwds = stepB.curCwds;
        failCwds = unionCwds(stepB.nextFailBase, preBlockCwds);
        uncertainCwds = unionCwds(stepB.nextUncertainBase, preBlockCwds);
        bypassOkCwds = stepB.nextBypass;
      } else {
        uncertainCwds = unionCwds(uncertainCwds, preBlockCwds);
        failCwds = unionCwds(failCwds, preBlockCwds);
      }
      markListStart(item.opBefore, preBlockCwds);
      pushLevel('block', preBlockCwds);
      blockCondStack.push({ isCond: true, preBlockCwds });
      lastItemKind = 'BLOCK_OPEN';
      lastSegEndedWithCondHeader = false;
      continue;
    }
    if (item.kind === 'BLOCK_CLOSE') {
      flushPipelineHeredocs();
      pipelineHasShell = false;
      pipelineHasScriptRunner = false;
      pipelineHasXargs = false;
      // `{ cd src && npm start & }` or `{ if cd src; then :; fi | cat; }` leaves the block where that list began
      rejoinStartCwds(item.opBefore);
      const savedBlock = blockCondStack.length > 0 ? blockCondStack.pop() : null;
      if (savedBlock) popLevel('block');
      if (savedBlock?.preBlockCwds) {
        failCwds = unionCwds(failCwds, savedBlock.preBlockCwds);
        uncertainCwds = unionCwds(uncertainCwds, savedBlock.preBlockCwds);
      } else if (allPreBlockCwds.size > 0) {
        // Extra closing `}` means an earlier `}` was an argument (`{ echo }; cd src; };`): restore all pre-block cwds!
        failCwds = unionCwds(failCwds, allPreBlockCwds);
        uncertainCwds = unionCwds(uncertainCwds, allPreBlockCwds);
        okCwds = unionCwds(okCwds, allPreBlockCwds);
      }
      if (savedBlock?.isCond && uncertainCwds.size > 0) {
        okCwds = unionCwds(okCwds, uncertainCwds);
      }
      lastItemKind = 'BLOCK_CLOSE';
      lastSegEndedWithCondHeader = false;
      continue;
    }
    if (item.kind === 'SUBSHELL_PUSH') {
      flushPipelineHeredocs();
      pipelineHasShell = false;
      pipelineHasScriptRunner = false;
      pipelineHasXargs = false;
      rejoinStartCwds(item.opBefore);
      const step = advanceCwdsForOp(item.opBefore, okCwds, failCwds, uncertainCwds, bypassOkCwds);
      markListStart(item.opBefore, step.curCwds);
      pushLevel('subshell', step.curCwds);
      subshellStack.push({
        okCwds: new Set(okCwds),
        failCwds: new Set(failCwds),
        uncertainCwds: new Set(uncertainCwds),
        bypassOkCwds: new Set(bypassOkCwds),
        dirStack: dirStack.map((s) => new Set(s)),
        varMap: new Map(varMap),
        dynamicPathVars: new Set(dynamicPathVars),
      });
      okCwds = step.curCwds;
      failCwds = new Set();
      uncertainCwds = new Set();
      bypassOkCwds = new Set();
      lastItemKind = 'SUBSHELL_PUSH';
      continue;
    }
    if (item.kind === 'SUBSHELL_POP') {
      flushPipelineHeredocs();
      pipelineHasShell = false;
      pipelineHasScriptRunner = false;
      pipelineHasXargs = false;
      if (subshellStack.length > 0) {
        const saved = subshellStack.pop();
        okCwds = saved.okCwds;
        failCwds = unionCwds(saved.failCwds, saved.okCwds);
        uncertainCwds = saved.uncertainCwds;
        bypassOkCwds = saved.bypassOkCwds;
        dirStack = saved.dirStack;
        varMap = saved.varMap;
        dynamicPathVars = saved.dynamicPathVars;
        popLevel('subshell');
      }
      lastItemKind = 'SUBSHELL_POP';
      continue;
    }

    const seg = item;
    if (seg.opBefore !== '|') {
      flushPipelineHeredocs();
      pipelineHasShell = false;
      pipelineHasScriptRunner = false;
      pipelineHasXargs = false;
    }
    rejoinStartCwds(seg.opBefore);
    const step = advanceCwdsForOp(seg.opBefore, okCwds, failCwds, uncertainCwds, bypassOkCwds);
    let curCwds = step.curCwds;
    failCwds = step.nextFailBase;
    uncertainCwds = step.nextUncertainBase;
    bypassOkCwds = step.nextBypass;
    markListStart(seg.opBefore, curCwds);

    const finishNonCd = () => {
      okCwds = unionCwds(bypassOkCwds, curCwds);
      failCwds = unionCwds(failCwds, curCwds);
      bypassOkCwds = new Set();
    };

    let toks = seg.tokens;
    lastItemKind = 'CMD';
    lastSegEndedWithCondHeader = false;

    // Strip shell control-flow keywords (`if`, `elif`, `else`, `then`, `do`, `while`, `until`, `for`, `case`, `fi`, `done`, `esac`, `function`, `foreach`, `switch`)
    // Track `kwCondDepth` strictly on balanced Bash `then`/`do`/`case` <-> `fi`/`done`/`esac` pairs, and `blockCondStack`
    // on PowerShell/C-style `{ ... }` blocks so PowerShell `if (...) { ... }; cd src; cd ..` never leaks condDepth!
    // Pipeline prefixes `time [-p]` and `!` are stripped too, since they can precede a compound (`time if ...; fi &`).
    let kwEnd = 0;
    while (kwEnd < toks.length && toks[kwEnd].type === 'WORD') {
      const kw = stripQuotes(toks[kwEnd].raw).toLowerCase();
      if (kw === 'case') {
        kwCondDepth++;
        pushLevel('kw', curCwds);
        lastSegEndedWithCondHeader = true;
      } else if (kw === 'then' || kw === 'do') {
        kwCondDepth++;
        lastSegEndedWithCondHeader = true;
      } else if (kw === 'if' || kw === 'elif' || kw === 'else' || kw === 'while' || kw === 'until' || kw === 'for' || kw === 'function' || kw === 'foreach' || kw === 'switch' || kw === 'elseif' || kw === 'catch' || kw === 'try') {
        if (kw === 'if' || kw === 'while' || kw === 'until' || kw === 'for') pushLevel('kw', curCwds);
        lastSegEndedWithCondHeader = true;
      } else if (kw === 'fi' || kw === 'done' || kw === 'esac') {
        kwCondDepth = Math.max(0, kwCondDepth - 1);
        popLevel('kw');
        if (uncertainCwds.size > 0) {
          okCwds = unionCwds(okCwds, uncertainCwds);
          curCwds = unionCwds(curCwds, uncertainCwds);
        }
      } else if (kw === 'time') {
        while (toks[kwEnd + 1]?.type === 'WORD' && /^-(?:p|-)$/.test(stripQuotes(toks[kwEnd + 1].raw))) kwEnd++;
      } else if (kw !== '!') {
        break;
      }
      kwEnd++;
    }
    toks = toks.slice(kwEnd);
    // Bash `select NAME in WORDS; do ...; done`, or `select NAME; do ...` over the positional parameters (the
    // PowerShell `select` alias never takes `in` and is not followed by `do`)
    if (
      toks.length >= 2 &&
      toks[0].type === 'WORD' &&
      stripQuotes(toks[0].raw).toLowerCase() === 'select' &&
      /^[A-Za-z_][A-Za-z0-9_]*$/.test(stripQuotes(toks[1].raw)) &&
      (toks.length === 2
        ? nextItem?.kind === 'CMD' && nextItem.tokens[0]?.type === 'WORD' && stripQuotes(nextItem.tokens[0].raw) === 'do'
        : stripQuotes(toks[2].raw) === 'in')
    ) {
      pushLevel('kw', curCwds);
    }
    if (toks.length === 0) {
      finishNonCd();
      continue;
    }
    const isInsideCondBlock = kwCondDepth > 0 || blockCondStack.some((b) => Boolean(b?.isCond));
    const isConditionalOp = seg.opBefore === '&&' || seg.opBefore === '||' || seg.opBefore === '|';
    const isPipedOrBgStage = nextItem?.opBefore === '|' || nextItem?.opBefore === '&';

    // PowerShell `$env:PATH = ...` manipulation guard
    if (
      toks.length >= 3 &&
      toks[0].type === 'WORD' &&
      toks[1].type === 'WORD' &&
      /^\$env:PATH$/i.test(toks[0].raw) &&
      (toks[1].raw === '=' || toks[1].raw === '+=')
    ) {
      const rhsAll = toks.slice(2).map((t) => stripQuotes(t.raw)).join(' ');
      if (/(?:^|[\s'"`;:])\.\.(?:[\\/'"`;:\s]|$)/.test(rhsAll) || /[A-Za-z]:[\\/]/.test(rhsAll) || /~[\\/]/.test(rhsAll)) {
        violations.push(`path-env: $env:PATH mutation (${rhsAll.slice(0, 40)})`);
      }
      toks = toks.slice(2);
    }

    // PowerShell spaced assignment (`$c = Get-Content ..\secret.txt`, `$null = New-Item ...`, `$d = '.'`):
    // track variable binding and FALL THROUGH with the full RHS tokens so commands, args, and redirections are all checked!
    if (
      toks.length >= 3 &&
      toks[0].type === 'WORD' &&
      toks[1].type === 'WORD' &&
      /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(toks[0].raw) &&
      toks[1].raw === '='
    ) {
      const varNameLower = toks[0].raw.slice(1).toLowerCase();
      const rhsTokens = toks.slice(2);
      const rhsAllText = rhsTokens.map((t) => stripQuotes(t.raw)).join(' ');
      if (
        /\b(?:Get-Location|gl|pwd|Resolve-Path|rvpa|\$PWD)\b/i.test(rhsAllText) ||
        /\b(?:Get-Item|gi|Get-ChildItem|gci)\s+(?:-(?:Path|LiteralPath)\s+)?['"]?(?:\.(?:[\\/])?|\.\.(?:[\\/][^'"\s)]*)?|\$PWD)['"]?(?:\s|$)/i.test(rhsAllText)
      ) {
        dynamicPathVars.add(varNameLower);
      } else {
        dynamicPathVars.delete(varNameLower);
      }
      if (rhsTokens.length === 1 && (rhsTokens[0].type === 'WORD' || rhsTokens[0].type === 'PS_HERESTRING')) {
        recordScalarVar(toks[0].raw, rhsTokens[0].raw);
        if (rhsTokens[0].type === 'PS_HERESTRING') {
          inspectInlineBody(rhsTokens[0].raw, curCwds, varMap, 'ps-herestring');
        }
      }
      toks = rhsTokens;
    } else if (toks.length >= 1 && toks[0].type === 'WORD') {
      // PowerShell glued assignment (`$c=Get-Content ..\secret.txt`, `$d=..`):
      // unwrap RHS into the command position so the full RHS command & arguments are inspected!
      const psGlued = toks[0].raw.match(/^(\$[A-Za-z_][A-Za-z0-9_]*)=(.+)$/);
      if (psGlued) {
        const varNameLower = psGlued[1].slice(1).toLowerCase();
        const rhsFirstTok = { type: 'WORD', raw: psGlued[2], quoted: /^['"]/.test(psGlued[2]) };
        const rhsTokens = [rhsFirstTok, ...toks.slice(1)];
        const rhsAllText = rhsTokens.map((t) => stripQuotes(t.raw)).join(' ');
        if (
          /\b(?:Get-Location|gl|pwd|Resolve-Path|rvpa|\$PWD)\b/i.test(rhsAllText) ||
          /\b(?:Get-Item|gi|Get-ChildItem|gci)\s+(?:-(?:Path|LiteralPath)\s+)?['"]?(?:\.(?:[\\/])?|\.\.(?:[\\/][^'"\s)]*)?|\$PWD)['"]?(?:\s|$)/i.test(rhsAllText)
        ) {
          dynamicPathVars.add(varNameLower);
        } else {
          dynamicPathVars.delete(varNameLower);
        }
        if (rhsTokens.length === 1) {
          recordScalarVar(psGlued[1], psGlued[2]);
        }
        toks = rhsTokens;
      }
    }

    // Track `env -C <dir>` / `--chdir=<dir>` changes local to this command segment (never leaking into subsequent commands)
    let segCwds = curCwds;
    let cmdRawUnquoted = '';
    let cmdName = '';
    let cmdIdx = -1;
    for (let i = 0; i < toks.length; i++) {
      if (toks[i].type === 'PS_HERESTRING') {
        inspectInlineBody(toks[i].raw, segCwds, varMap, 'ps-herestring');
        continue;
      }
      if (toks[i].type !== 'WORD') continue;
      const u = stripQuotes(toks[i].raw);
      // POSIX env-prefix assignment like `d=..`, `OUT=/tmp/x`, `PATH=..:$PATH tool.sh`, `NODE_ENV=test npm test`
      const assignMatch = toks[i].raw.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.+)$/);
      if (assignMatch && cmdIdx === -1) {
        recordScalarVar(assignMatch[1], assignMatch[2]);
        if (assignMatch[1].toUpperCase() === 'PATH') {
          checkPathEnvValue(assignMatch[2], segCwds);
        }
        for (const c of segCwds) {
          for (const cand of expandTokenCandidates(assignMatch[2], c, varMap)) {
            if (looksLikePathToken(cand, { allowBareDriveRoot: true }) || cand === '..' || cand.startsWith('../') || cand.startsWith('..\\')) {
              checkCandidateSingle(cand, 'var-assign', c);
            }
          }
        }
        continue;
      }
      const lowerU = u.toLowerCase();
      const hasPathSep = /[\\/]/.test(u);
      const wrapperName = hasPathSep
        ? (isTrustedSystemExecutablePath(u) ? u.replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase() : '')
        : lowerU;
      // Unwrap transparent command prefixes (`&`, `.`, `{`, `command`, `builtin`, `exec`, `env`, `/usr/bin/env`, `nohup`, `time`, `nice`, `timeout`, `stdbuf`)
      // Note: only unwrap `.` when followed by a script target (keep bare `.` or `. /dev/stdin <<EOF` for shell-source check!)
      const isDotWrapper = wrapperName === '.' && i + 1 < toks.length && toks[i + 1].type === 'WORD' && stripQuotes(toks[i + 1].raw) !== '/dev/stdin';
      if (cmdIdx === -1 && WRAPPER_CMDS.has(wrapperName) && (wrapperName !== '.' || isDotWrapper)) {
        if (wrapperName === 'env') {
          while (i + 1 < toks.length && toks[i + 1].type === 'WORD') {
            const nu = stripQuotes(toks[i + 1].raw);
            if ((nu === '-C' || nu === '--chdir') && i + 2 < toks.length && toks[i + 2].type === 'WORD') {
              const dirTok = toks[i + 2];
              if (checkCandidateAllCwds(dirTok.raw, 'env-chdir', segCwds, varMap)) {
                const nextSet = new Set();
                const dirVal = stripQuotes(dirTok.raw);
                for (const c of segCwds) nextSet.add(resolveVirtualTarget(dirVal, c));
                segCwds = nextSet;
              }
              i += 2;
              continue;
            }
            const chdirEq = nu.match(/^(?:-C|--chdir=)(.+)$/);
            if (chdirEq) {
              if (checkCandidateAllCwds(chdirEq[1], 'env-chdir', segCwds, varMap)) {
                const nextSet = new Set();
                for (const c of segCwds) nextSet.add(resolveVirtualTarget(chdirEq[1], c));
                segCwds = nextSet;
              }
              i++;
              continue;
            }
            if ((nu === '-S' || nu === '--split-string') && i + 2 < toks.length && toks[i + 2].type === 'WORD') {
              inspectNestedShell(stripQuotes(toks[i + 2].raw), segCwds, 'env-split-string');
              i += 2;
              continue;
            }
            if (nu === '-u' && i + 2 < toks.length) { i += 2; continue; }
            if (nu.startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(nu)) {
              const am = toks[i + 1].raw.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.+)$/);
              if (am) {
                recordScalarVar(am[1], am[2]);
                if (am[1].toUpperCase() === 'PATH') {
                  checkPathEnvValue(am[2], segCwds);
                }
                for (const c of segCwds) {
                  for (const cand of expandTokenCandidates(am[2], c, varMap)) {
                    if (looksLikePathToken(cand, { allowBareDriveRoot: true }) || cand === '..' || cand.startsWith('../') || cand.startsWith('..\\')) {
                      checkCandidateSingle(cand, 'var-assign', c);
                    }
                  }
                }
              }
              i++;
              continue;
            }
            break;
          }
          continue;
        }
        if (wrapperName === 'timeout') {
          while (i + 1 < toks.length && toks[i + 1].type === 'WORD') {
            const nu = stripQuotes(toks[i + 1].raw);
            if ((nu === '-s' || nu === '--signal' || nu === '-k' || nu === '--kill-after') && i + 2 < toks.length) {
              i += 2;
              continue;
            }
            if (nu.startsWith('-')) { i++; continue; }
            break;
          }
          if (i + 1 < toks.length && toks[i + 1].type === 'WORD') i++; // skip duration
          continue;
        }
        if (wrapperName === 'nice') {
          while (i + 1 < toks.length && toks[i + 1].type === 'WORD') {
            const nu = stripQuotes(toks[i + 1].raw);
            if (nu === '-n' && i + 2 < toks.length) { i += 2; continue; }
            if (nu.startsWith('-')) { i++; continue; }
            break;
          }
          continue;
        }
        if (wrapperName === 'command' || wrapperName === 'builtin' || wrapperName === 'exec' || wrapperName === 'stdbuf') {
          while (i + 1 < toks.length && toks[i + 1].type === 'WORD' && stripQuotes(toks[i + 1].raw).startsWith('-')) {
            i++;
          }
          continue;
        }
        continue;
      }
      const strippedBrace = u.startsWith('{') && !u.includes(',') ? u.replace(/^\{+/, '').replace(/\}+$/, '') : u.replace(/\}+$/, '');
      cmdRawUnquoted = strippedBrace || u;
      cmdName = cmdRawUnquoted.toLowerCase();
      cmdIdx = i;
      break;
    }

    const cmdBase = cmdName.replace(/^.*[\\/]/, '').replace(/\.exe$/i, '');

    // Mark filesystem mutation if command can delete/rename directories (prevents cd-existence TOCTOU)
    const segRawJoined = toks.map((t) => t.raw).join(' ');
    if (/^(?:rm|rmdir|rd|del|erase|mv|move|ren|rename|remove-item|ri|move-item|mi|rename-item|rni|rimraf)$/.test(cmdBase)) {
      fsMutated = true;
    } else if (cmdBase === 'robocopy' && toks.slice(cmdIdx + 1).some((t) => t.type === 'WORD' && /^\/(?:move|mov|purge|mir)$/i.test(stripQuotes(t.raw)))) {
      fsMutated = true;
    } else if (
      /^(?:npx|pnpx|yarn|bunx|npm|pnpm|bun)$/.test(cmdBase) &&
      toks.slice(cmdIdx + 1).some((t) => t.type === 'WORD' && /^(?:rimraf|del-cli|shx)(?:@\S*)?$/i.test(stripQuotes(t.raw)))
    ) {
      fsMutated = true;
    } else if (
      cmdBase === 'git' &&
      toks.slice(cmdIdx + 1).some((t, k, rest) => {
        if (t.type !== 'WORD') return false;
        const w = stripQuotes(t.raw);
        // `git stash` (push, pop, -u, --all, ...) rewrites the working tree; `list` and `show` only read
        if (/^stash$/i.test(w)) return !/^(?:list|show)$/i.test(stripQuotes(rest[k + 1]?.raw ?? ''));
        return /^(?:rm|mv|clean|checkout|reset|switch)$/i.test(w);
      })
    ) {
      fsMutated = true;
    } else if (
      (cmdBase === 'tar' && toks.slice(cmdIdx + 1).some((t) => t.type === 'WORD' && stripQuotes(t.raw) === '--remove-files')) ||
      (cmdBase === 'shx' && toks.slice(cmdIdx + 1).some((t) => t.type === 'WORD' && /^(?:rm|mv)$/i.test(stripQuotes(t.raw))))
    ) {
      fsMutated = true;
    } else if (cmdBase === 'find' && toks.slice(cmdIdx + 1).some((t) => t.type === 'WORD' && /^(?:-delete|rm|rmdir|mv)$/i.test(stripQuotes(t.raw)))) {
      fsMutated = true;
    } else if (cmdBase === 'xargs' && toks.slice(cmdIdx + 1).some((t) => t.type === 'WORD' && /^(?:rm|rmdir|mv|del)$/i.test(stripQuotes(t.raw)))) {
      fsMutated = true;
    } else if (
      // `remove(` deletes files as a plain call or on a filesystem module (`os.remove`, `fse.remove`, `Deno.remove`,
      // `__import__('os').remove`), not as a method of some other object (`s.remove(1)` on a set or list)
      /(?:::(?:Delete|Move)\b|\.(?:Delete|MoveTo)\b|\b(?:rmtree|rmdir(?:Sync)?|unlink(?:Sync)?|rm(?:Sync)?|removeSync|rename(?:Sync)?|move)\s*\(|(?:^|[^\w$.]|\b(?:Deno|os|fs\w*|\w*fs)\s*\.\s*|\)\s*\.\s*)remove\s*\()/i.test(segRawJoined) ||
      ((POSIX_SHELL_NAMES.has(cmdBase) || POWERSHELL_NAMES.has(cmdBase) || cmdBase === 'cmd') &&
        /\b(?:remove-item|move-item|rename-item|rm|rmdir|rd|del|erase|mv|move|ren)\b/i.test(segRawJoined))
    ) {
      fsMutated = true;
    } else if (
      SCRIPT_DIR_MUTATION_RE.test(segRawJoined) &&
      toks.some((t) => {
        if (t.type !== 'WORD') return false;
        const w = stripQuotes(t.raw).replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase();
        return SCRIPT_INTERPRETER_RE.test(w) || POSIX_SHELL_NAMES.has(w) || POWERSHELL_NAMES.has(w) || w === 'cmd';
      })
    ) {
      fsMutated = true;
    }

    // Block `eval` / PowerShell `Invoke-Expression` / `iex`
    if (/^(?:eval|invoke-expression|iex)$/.test(cmdName)) {
      violations.push(`dynamic-eval: ${cmdName}`);
      finishNonCd();
      continue;
    }

    // Block bare Windows drive-switch command (e.g. `D:` or `C:`)
    if (/^[a-z]:$/i.test(cmdName) && toks.length === cmdIdx + 1) {
      violations.push(`drive-switch: ${cmdRawUnquoted}`);
      finishNonCd();
      continue;
    }

    // Block TEMP-creating utilities (`New-TemporaryFile`, or `mktemp` without an explicit in-sandbox directory)
    if (cmdName === 'new-temporaryfile') {
      violations.push(`temp-file-cmd: ${cmdRawUnquoted}`);
    } else if (cmdBase === 'mktemp') {
      const restWords = toks.slice(cmdIdx + 1).filter((t) => t.type === 'WORD').map((t) => stripQuotes(t.raw));
      let hasExplicitDir = false;
      for (let k = 0; k < restWords.length; k++) {
        const rw = restWords[k];
        if ((rw === '-p' || rw === '--tmpdir') && k + 1 < restWords.length) {
          hasExplicitDir = true;
          checkCandidateAllCwds(restWords[k + 1], 'mktemp-dir', segCwds, varMap);
          k++;
        } else if (/^--tmpdir=.+/.test(rw)) {
          hasExplicitDir = true;
          checkCandidateAllCwds(rw.slice('--tmpdir='.length), 'mktemp-dir', segCwds, varMap);
        } else if (!rw.startsWith('-') && /[\\/]/.test(rw)) {
          hasExplicitDir = true;
        }
      }
      if (!hasExplicitDir) {
        violations.push('temp-file-cmd: mktemp writes to OS temp dir outside sandbox');
      }
    }

    // Track `popd` / `Pop-Location` AND inspect any redirections or arguments on the same segment (`popd 2> ../out`)
    if (/^(?:popd|pop-location)$/.test(cmdName)) {
      for (let i = cmdIdx + 1; i < toks.length; i++) {
        if (toks[i].type === 'REDIR' && i + 1 < toks.length && toks[i + 1].type === 'WORD') {
          checkCandidateAllCwds(toks[i + 1].raw, 'redirection', segCwds, varMap);
          i++;
        } else if (toks[i].type === 'REDIR_FD_OR_FILE' && i + 1 < toks.length && toks[i + 1].type === 'WORD') {
          const nextRaw = stripQuotes(toks[i + 1].raw).trim();
          if (!/^[012-]$/.test(nextRaw)) {
            checkCandidateAllCwds(toks[i + 1].raw, 'redirection', segCwds, varMap);
          }
          i++;
        } else if (toks[i].type === 'WORD') {
          for (const c of segCwds) {
            for (const cand of expandTokenCandidates(toks[i].raw, c, varMap)) {
              if (looksLikePathToken(cand, { allowBareDriveRoot: false })) {
                checkCandidateSingle(cand, 'path', c);
              }
            }
          }
        }
      }
      const popped = dirStack.length > 0 ? dirStack.pop() : new Set([initialCwd]);
      okCwds = unionCwds(bypassOkCwds, popped);
      failCwds = unionCwds(failCwds, curCwds);
      bypassOkCwds = new Set();
      continue;
    }

    // Track `cd` / `chdir` / `pushd` / `Set-Location` / `sl` / `Push-Location`,
    // INCLUDING glued cmd/PowerShell forms like `cd..`, `cd\`, `cd/`, `cd..\foo`, `chdir..`, `pushd..`.
    const gluedCdMatch = cmdRawUnquoted.match(/^(cd|chdir|pushd)((?:\.\.|\\|\/|~).*)$/i);
    if (gluedCdMatch || /^(?:cd|chdir|pushd|set-location|sl|push-location)$/.test(cmdName)) {
      const effCmd = gluedCdMatch ? gluedCdMatch[1].toLowerCase() : cmdName;
      const isPushd = effCmd === 'pushd' || effCmd === 'push-location';
      const wordsAfter = [];
      for (let i = cmdIdx + 1; i < toks.length; i++) {
        if (toks[i].type === 'REDIR' || toks[i].type === 'REDIR_FD_OR_FILE') {
          if (i + 1 < toks.length && toks[i + 1].type === 'WORD') {
            const nextRaw = stripQuotes(toks[i + 1].raw);
            if (!(toks[i].type === 'REDIR_FD_OR_FILE' && /^[012-]$/.test(nextRaw))) {
              checkCandidateAllCwds(toks[i + 1].raw, 'redirection', curCwds, varMap);
            }
            i++;
          }
          continue;
        }
        if (toks[i].type === 'WORD') wordsAfter.push(toks[i]);
      }

      // Find the target and decide whether the new directory is certain. Bash and PowerShell both run `cd`,
      // `chdir` and `pushd`, so their arguments count as certain only when both shells accept them as written
      // (`cd src`, `cd -- src`, `cd -L src`); the PowerShell-only names also accept `-Path`/`-LiteralPath` and a
      // few common switches. Any other option, a quoted option or a second operand makes the command fail in at
      // least one shell (`cd src extra`, `cd -P src` in PowerShell, `Set-Location src -wh`), so the cwd before the
      // command stays possible.
      const psOnlyName = effCmd === 'set-location' || effCmd === 'sl' || effCmd === 'push-location';
      let targetTok = gluedCdMatch ? { raw: gluedCdMatch[2], quoted: false } : null;
      let argsCertain = true;
      const extraWords = [];
      let optionsDone = false;
      for (let wi = 0; wi < wordsAfter.length; wi++) {
        const wt = wordsAfter[wi];
        const u = stripQuotes(wt.raw);
        if (!optionsDone && /^-./.test(u)) {
          if (wt.quoted) argsCertain = false;
          if (u === '--') { optionsDone = true; continue; }
          const pathParam = u.match(/^-(?:Path|LiteralPath|PSPath)(?::(.+))?$/i);
          if (pathParam) {
            if (!psOnlyName) argsCertain = false;
            const valueTok = pathParam[1] !== undefined ? { raw: pathParam[1], quoted: wt.quoted } : wordsAfter[++wi];
            if (!valueTok) argsCertain = false;
            else if (targetTok) { argsCertain = false; extraWords.push(valueTok); }
            else targetTok = valueTok;
            continue;
          }
          if (/^-L$/i.test(u)) continue;
          if (psOnlyName && /^-(?:PassThru|Verbose|vb|Debug|db)$/i.test(u)) continue;
          // Push-Location (not Set-Location) takes -StackName together with a path.
          if (effCmd === 'push-location' && /^-StackName:./i.test(u)) continue;
          if (effCmd === 'push-location' && /^-StackName$/i.test(u) && wi + 1 < wordsAfter.length) {
            wi++;
            continue;
          }
          if (psOnlyName && /^-(?:ErrorAction|ea):(?:Stop|Continue|SilentlyContinue|Ignore)$/i.test(u)) continue;
          if (
            psOnlyName &&
            /^-(?:ErrorAction|ea)$/i.test(u) &&
            /^(?:Stop|Continue|SilentlyContinue|Ignore)$/i.test(stripQuotes(wordsAfter[wi + 1]?.raw ?? ''))
          ) {
            wi++;
            continue;
          }
          argsCertain = false;
          extraWords.push(wt);
          continue;
        }
        if (!optionsDone && /^\/d$/i.test(u) && (effCmd === 'cd' || effCmd === 'chdir')) {
          // cmd's drive switch: bash and PowerShell reject the extra operand.
          argsCertain = false;
          continue;
        }
        if (!targetTok) { targetTok = wt; continue; }
        argsCertain = false;
        extraWords.push(wt);
      }
      for (const wt of extraWords) {
        for (const c of curCwds) {
          for (const cand of expandTokenCandidates(wt.raw, c, varMap)) {
            if (looksLikePathToken(cand, { allowBareDriveRoot: false })) {
              checkCandidateSingle(cand, 'path', c);
            }
          }
        }
      }

      if (!targetTok) {
        if (isPushd && dirStack.length > 0) {
          const prev = dirStack.pop();
          dirStack.push(new Set(curCwds));
          okCwds = unionCwds(bypassOkCwds, prev);
          failCwds = unionCwds(failCwds, curCwds);
          bypassOkCwds = new Set();
        } else {
          // Bare `cd` / `pushd` / `Set-Location` jumps to $HOME outside sandbox!
          violations.push(`${effCmd}: bare cd to HOME`);
          finishNonCd();
        }
        continue;
      }

      const targetArg = stripQuotes(targetTok.raw);
      if (targetArg === '-' || /^[A-Za-z]:$/.test(targetArg) || targetTok.raw.includes('`')) {
        violations.push(`${effCmd}: ${targetArg}`);
        finishNonCd();
        continue;
      }

      const applyCdTransition = (resolveForCwd) => {
        const nextOk = new Set();
        const nextUncertain = new Set();
        // A conditional, piped or backgrounded `cd`/`pushd`/`Set-Location`, or one whose arguments some shell
        // rejects, may be skipped or run in a subshell, so the pre-cd and fail-branch cwds stay in `uncertainCwds`.
        if (isConditionalOp) {
          addCwds(nextUncertain, failCwds);
        }
        for (const c of curCwds) {
          const nextDir = resolveForCwd(c);
          nextOk.add(nextDir);
          if (fsMutated || isConditionalOp || isInsideCondBlock || isPipedOrBgStage || !argsCertain || !isExistingSandboxDirectory(nextDir)) {
            nextUncertain.add(c);
          }
        }
        if (isPushd) dirStack.push(new Set(curCwds));
        okCwds = unionCwds(bypassOkCwds, nextOk);
        failCwds = unionCwds(failCwds, curCwds);
        uncertainCwds = unionCwds(uncertainCwds, nextUncertain);
        bypassOkCwds = new Set();
      };

      if (targetArg.includes('$')) {
        // Allow safe `$PWD/sub` ONLY when replacing `$PWD`/`${PWD}`/`$env:PWD` leaves zero `$` and stays inside sandbox
        const hasOnlyPwdVar =
          !ENV_ESCAPE_RE.test(targetArg) &&
          /(?:\$\{PWD\}|\$PWD(?![A-Za-z0-9_])|\$env:PWD\b)/i.test(targetArg) &&
          !targetArg.replace(/\$\{PWD\}|\$PWD(?![A-Za-z0-9_])|\$env:PWD\b/gi, '').includes('$');
        if (!hasOnlyPwdVar) {
          violations.push(`${effCmd}: ${targetArg}`);
          finishNonCd();
          continue;
        }
        if (checkCandidateAllCwds(targetTok.raw, effCmd, curCwds, varMap)) {
          applyCdTransition((c) => {
            const expanded = targetArg.replace(/\$\{PWD\}|\$PWD(?![A-Za-z0-9_])|\$env:PWD\b/gi, c);
            return resolveVirtualTarget(expanded, c);
          });
        } else {
          finishNonCd();
        }
        continue;
      }

      if (checkCandidateAllCwds(targetTok.raw, effCmd, curCwds, varMap)) {
        applyCdTransition((c) => resolveVirtualTarget(targetArg, c));
      } else {
        finishNonCd();
      }
      continue;
    }

    // Inspect the command-position token itself (`../tool.sh`, `timeout 5 ../tool.sh`, `& ..\tool.cmd`,
    // and first arguments after `(` such as `[IO.File]::ReadAllText('..\secret.txt')` or `GetFiles('..')`),
    // while allowing standard trusted OS/runtime binary paths (`/usr/bin/env`, `C:\Program Files\nodejs\node.exe`)!
    if (cmdIdx >= 0 && toks[cmdIdx]) {
      const cmdTok = toks[cmdIdx];
      const cmdUnq = stripQuotes(cmdTok.raw);
      const isTrustedExec = isTrustedSystemExecutablePath(cmdUnq);
      const cmdEscHit = matchInlineEscapeApi(cmdUnq);
      if (cmdEscHit) {
        violations.push(`inline-escape-api: ${cmdEscHit}`);
      }
      if (ENV_ESCAPE_RE.test(cmdUnq)) {
        violations.push(`env-path: ${cmdUnq}`);
      }
      if (!isTrustedExec) {
        for (const c of segCwds) {
          for (const cand of expandTokenCandidates(cmdTok.raw, c, varMap)) {
            if (isTrustedSystemExecutablePath(cand)) continue;
            if (looksLikePathToken(cand, { allowBareDriveRoot: false }) || cand === '..') {
              checkCandidateSingle(cand, 'command-path', c);
            }
          }
        }
      }
      if ((cmdTok.quoted || cmdTok.raw.startsWith('@{')) && !isTrustedExec) {
        inspectInlineBody(cmdUnq, segCwds, varMap, 'command-inline');
      }
    }

    // Track PowerShell dynamic-path variable usage like `Split-Path $p` or `$d.Parent`
    if (dynamicPathVars.size > 0) {
      const segText = toks.map((t) => stripQuotes(t.raw)).join(' ');
      for (const dv of dynamicPathVars) {
        const escDv = dv.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        if (
          new RegExp(`\\$${escDv}\\.Parent\\b`, 'i').test(segText) ||
          new RegExp(`\\bSplit-Path\\b[^;|\\n]*\\$${escDv}\\b`, 'i').test(segText)
        ) {
          violations.push(`ps-dynamic-parent: $${dv}`);
        }
      }
    }

    // Recursively inspect nested shell invocations:
    // - `bash -c "..."`, `sh -c '...'`, `zsh -lc "..."`
    // - `cmd /c "..."`, `cmd //c "..."`, `cmd /k "..."`
    // - `powershell -NoProfile -Command "..."`, `pwsh -c "..."`, `powershell -EncodedCommand ...`
    if (POSIX_SHELL_NAMES.has(cmdBase)) {
      for (let j = cmdIdx + 1; j < toks.length; j++) {
        if (toks[j].type !== 'WORD') continue;
        const flag = stripQuotes(toks[j].raw);
        if (flag === '-o' || flag === '+o') {
          j++;
          continue;
        }
        if (/^-[a-zA-Z]*c[a-zA-Z]*$/.test(flag) || flag === '--command') {
          if (j + 1 < toks.length && toks[j + 1].type === 'WORD') {
            inspectNestedShell(stripQuotes(toks[j + 1].raw), segCwds, `nested-${cmdBase}`);
          }
          break;
        }
        if (!flag.startsWith('-') && !flag.startsWith('+')) break;
      }
    } else if (cmdBase === 'cmd') {
      for (let j = cmdIdx + 1; j < toks.length; j++) {
        if (toks[j].type !== 'WORD') continue;
        const flag = stripQuotes(toks[j].raw);
        const gluedCmdM = flag.match(/^(?:\/\/?|-)[ck](.+)$/i);
        if (gluedCmdM) {
          const restTail = toks.slice(j + 1).filter((t) => t.type === 'WORD').map((t) => stripQuotes(t.raw));
          const combined = [stripQuotes(gluedCmdM[1]), ...restTail].join(' ').trim();
          if (combined) inspectNestedShell(combined, segCwds, 'nested-cmd');
          break;
        }
        if (/^(?:\/\/?|-)[ck]$/i.test(flag)) {
          const rest = toks.slice(j + 1).filter((t) => t.type === 'WORD');
          if (rest.length === 1) {
            inspectNestedShell(stripQuotes(rest[0].raw), segCwds, 'nested-cmd');
          } else if (rest.length > 1) {
            inspectNestedShell(rest.map((t) => stripQuotes(t.raw)).join(' '), segCwds, 'nested-cmd');
          }
          break;
        }
      }
    } else if (cmdBase === 'start-process' || cmdBase === 'saps') {
      // PowerShell `Start-Process` nested shell / working-directory / filepath guard
      for (let j = cmdIdx + 1; j < toks.length; j++) {
        if (toks[j].type !== 'WORD') continue;
        const flag = stripQuotes(toks[j].raw);
        if (/^-(?:WorkingDirectory|FilePath)$/i.test(flag) && j + 1 < toks.length && toks[j + 1].type === 'WORD') {
          checkCandidateAllCwds(toks[j + 1].raw, flag, segCwds, varMap);
          j++;
        } else if (/^-(?:ArgumentList|Args)$/i.test(flag) && j + 1 < toks.length) {
          const restArgs = toks.slice(j + 1).filter((t) => t.type === 'WORD').map((t) => stripQuotes(t.raw)).join(' ');
          if (restArgs) inspectNestedShell(restArgs, segCwds, 'start-process');
          break;
        }
      }
    } else if (cmdBase === 'git') {
      // Inspect `git -c alias.foo=!...` / `git -c core.sshCommand=...` / `git -c core.fsmonitor=...` shell hooks
      for (let j = cmdIdx + 1; j < toks.length; j++) {
        if (toks[j].type !== 'WORD') continue;
        const w = stripQuotes(toks[j].raw);
        let cfgKv = '';
        if (w === '-c' && j + 1 < toks.length && toks[j + 1].type === 'WORD') {
          cfgKv = stripQuotes(toks[j + 1].raw);
          j++;
        } else if (w.startsWith('-c') && w.includes('=')) {
          cfgKv = w.slice(2);
        }
        if (cfgKv) {
          const eq = cfgKv.indexOf('=');
          if (eq > 0) {
            const k = cfgKv.slice(0, eq).toLowerCase();
            const v = cfgKv.slice(eq + 1).trim();
            if ((k.startsWith('alias.') && v.startsWith('!')) || /^core\.(?:sshcommand|fsmonitor|pager|editor)$/i.test(k)) {
              inspectNestedShell(v.startsWith('!') ? v.slice(1) : v, segCwds, 'git-config-shell');
            }
          }
        }
      }
    } else if (POWERSHELL_NAMES.has(cmdBase)) {
      let sawExplicitMode = false;
      for (let j = cmdIdx + 1; j < toks.length; j++) {
        if (toks[j].type !== 'WORD') continue;
        const flag = stripQuotes(toks[j].raw);
        const lowerFlag = flag.toLowerCase();
        if (/^[-/](?:e|ec|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)$/i.test(flag)) {
          sawExplicitMode = true;
          if (j + 1 < toks.length && toks[j + 1].type === 'WORD') {
            const b64 = stripQuotes(toks[j + 1].raw).trim();
            try {
              const rawBuf = Buffer.from(b64, 'base64');
              if (rawBuf.length < 2 || rawBuf.length % 2 !== 0) {
                violations.push('nested-pwsh: invalid -EncodedCommand payload');
              } else {
                const decoded = rawBuf.toString('utf16le');
                inspectNestedShell(decoded, segCwds, 'nested-pwsh-enc');
              }
            } catch {
              violations.push('nested-pwsh: unparseable -EncodedCommand payload');
            }
          } else {
            violations.push('nested-pwsh: missing -EncodedCommand payload');
          }
          break;
        }
        if (/^[-/](?:c|co|com|comm|comma|comman|command)$/i.test(flag)) {
          sawExplicitMode = true;
          const rest = toks.slice(j + 1).filter((t) => t.type === 'WORD');
          if (rest.length === 1) {
            inspectNestedShell(stripQuotes(rest[0].raw), segCwds, 'nested-pwsh');
          } else if (rest.length > 1) {
            inspectNestedShell(rest.map((t) => stripQuotes(t.raw)).join(' '), segCwds, 'nested-pwsh');
          }
          break;
        }
        if (/^[-/](?:f|fi|fil|file)$/i.test(flag)) {
          sawExplicitMode = true;
          if (j + 1 < toks.length && toks[j + 1].type === 'WORD') {
            checkCandidateAllCwds(toks[j + 1].raw, '-File', segCwds, varMap);
          }
          break;
        }
        if (/^[-/](?:workingdirectory|wd)$/i.test(flag)) {
          if (j + 1 < toks.length && toks[j + 1].type === 'WORD') {
            checkCandidateAllCwds(toks[j + 1].raw, flag, segCwds, varMap);
            j++;
          }
          continue;
        }
        if (POWERSHELL_VALUE_FLAGS.has(lowerFlag)) {
          j++;
          continue;
        }
        if (flag.startsWith('-') || flag.startsWith('/')) continue;
        if (!sawExplicitMode) {
          const rest = toks.slice(j).filter((t) => t.type === 'WORD');
          const scriptText = rest.length === 1 ? stripQuotes(rest[0].raw) : rest.map((t) => stripQuotes(t.raw)).join(' ');
          inspectNestedShell(scriptText, segCwds, 'nested-pwsh');
          break;
        }
      }
    }

    // Track pattern/script argument positions for sed/awk/grep/rg/--grep to avoid false positives
    const isSedOrAwk = /^(?:sed|awk|gawk|mawk|nawk)$/.test(cmdBase);
    const isGrep = /^(?:grep|egrep|fgrep|rg|ripgrep|findstr)$/.test(cmdBase);
    const isVarAssignCmd = /^(?:export|local|declare|typeset|readonly|set)$/.test(cmdName);
    const isShellCmd =
      POSIX_SHELL_NAMES.has(cmdBase) ||
      POWERSHELL_NAMES.has(cmdBase) ||
      cmdBase === 'cmd' ||
      cmdBase === 'source' ||
      cmdName === '.';
    const isRunnerLauncher = /^(?:uv|poetry|pipenv|conda|npx|pnpx|yarn|pnpm|npm|pipx)$/.test(cmdBase);
    const launcherWordsLower = isRunnerLauncher
      ? toks.slice(cmdIdx + 1).filter((t) => t.type === 'WORD').map((t) => stripQuotes(t.raw).replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase())
      : [];
    const launcherRunsShell = launcherWordsLower.some((w) => POSIX_SHELL_NAMES.has(w) || POWERSHELL_NAMES.has(w) || w === 'cmd');
    const launcherRunsScript = launcherWordsLower.some((w) => /^(?:node|python|python3|pythonw|py|perl|ruby|php|bun|deno|tsx|ts-node|run)$/.test(w));
    const isScriptRunner =
      isShellCmd ||
      launcherRunsShell ||
      launcherRunsScript ||
      SCRIPT_INTERPRETER_RE.test(cmdBase);
    if (isShellCmd || launcherRunsShell) {
      pipelineHasShell = true;
    }
    if (isScriptRunner) {
      pipelineHasScriptRunner = true;
    }
    if (cmdBase === 'xargs') {
      pipelineHasXargs = true;
    }
    // Inspect nested shell passed through launchers or xargs (`uv run bash -c "cd ..; ..."`, `xargs sh -c "cd ..; ..."`, `find ... -exec sh -c "..."`)
    if (isRunnerLauncher || cmdBase === 'xargs' || cmdBase === 'find') {
      for (let j = cmdIdx + 1; j < toks.length; j++) {
        if (toks[j].type !== 'WORD') continue;
        const w = stripQuotes(toks[j].raw).replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase();
        if (POSIX_SHELL_NAMES.has(w) || POWERSHELL_NAMES.has(w) || w === 'cmd') {
          const subTokens = toks.slice(j).filter((t) => t.type === 'WORD').map((t) => t.raw).join(' ');
          if (subTokens) inspectNestedShell(subTokens, segCwds, `${cmdBase}-nested-shell`);
          break;
        }
      }
    }
    const allowBareDriveRoot = process.platform === 'win32' && !WINDOWS_SLASH_FLAG_CMDS.has(cmdName);
    let sawFirstNonFlagArg = false;
    const gitRanges = cmdBase === 'git' ? gitRevisionRangeTokens(toks, cmdIdx) : null;

    for (let i = cmdIdx + 1; i < toks.length; i++) {
      if (sharedState.budgetExceeded) break;
      const tok = toks[i];
      if (tok.type === 'PS_HERESTRING') {
        inspectInlineBody(tok.raw, segCwds, varMap, 'ps-herestring');
        continue;
      }
      if (tok.type === 'HEREDOC') {
        if (typeof tok.body === 'string') {
          pipelineHeredocs.push({ body: tok.body, cwds: new Set(segCwds), label: cmdBase || 'stdin' });
        }
        if (i + 1 < toks.length && toks[i + 1].type === 'WORD') {
          // `<<<` is a here-string feeding stdin directly (not a delimiter like `<<EOF`)!
          if (tok.raw === '<<<') {
            const hsText = stripQuotes(toks[i + 1].raw);
            if (isShellCmd || launcherRunsShell) {
              inspectNestedShell(hsText, segCwds, `herestring-${cmdBase}`);
            } else if (isScriptRunner) {
              inspectInlineBody(hsText, segCwds, varMap, `herestring-${cmdBase}`);
            } else if (cmdBase === 'read') {
              // `read d <<< ..` binds scalar var and can inject an outside path!
              const readVars = toks.slice(cmdIdx + 1, i).filter((t) => t.type === 'WORD').map((t) => stripQuotes(t.raw)).filter((w) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(w));
              for (const rv of readVars) recordScalarVar(rv, hsText);
              for (const c of segCwds) {
                for (const cand of expandTokenCandidates(hsText, c, varMap)) {
                  if (looksLikePathToken(cand, { allowBareDriveRoot: true }) || cand === '..') {
                    checkCandidateSingle(cand, 'read-herestring', c);
                  }
                }
              }
            }
          }
          i++;
        }
        continue;
      }
      if (tok.type === 'REDIR') {
        if (i + 1 < toks.length && toks[i + 1].type === 'WORD') {
          checkCandidateAllCwds(toks[i + 1].raw, 'redirection', segCwds, varMap);
          i++;
        }
        continue;
      }
      if (tok.type === 'REDIR_FD_OR_FILE') {
        if (i + 1 < toks.length && toks[i + 1].type === 'WORD') {
          const nextVal = stripQuotes(toks[i + 1].raw).trim();
          // Allow standard fd duplication (`2>&1`, `>&2`, `>&-`), block file targets (`>&../out`, `>&/tmp/x`)
          if (!/^[012-]$/.test(nextVal)) {
            checkCandidateAllCwds(toks[i + 1].raw, 'redirection', segCwds, varMap);
          }
          i++;
        }
        continue;
      }
      if (tok.type !== 'WORD') continue;

      const raw = tok.raw;
      const unquoted = stripQuotes(raw);

      // Check PowerShell / inline script escape APIs anywhere in token
      const tokEscHit = matchInlineEscapeApi(unquoted);
      if (tokEscHit) {
        violations.push(`inline-escape-api: ${tokEscHit}`);
        continue;
      }
      if (ENV_ESCAPE_RE.test(unquoted)) {
        violations.push(`env-path: ${unquoted}`);
        continue;
      }

      // Inspect PowerShell splatting hashtable literals (`@{Path='..\x'}`)
      if (raw.startsWith('@{') || unquoted.startsWith('@{')) {
        inspectInlineBody(unquoted, segCwds, varMap, 'ps-splat');
      }

      // Check variable assignments passed to `export d=..`, `export PATH=..:$PATH`, `declare p=/tmp/x`, `local f=~/a`, `set x=..`
      if (isVarAssignCmd) {
        const assignMatch = raw.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.+)$/);
        if (assignMatch) {
          recordScalarVar(assignMatch[1], assignMatch[2]);
          if (assignMatch[1].toUpperCase() === 'PATH') {
            checkPathEnvValue(assignMatch[2], segCwds);
          }
          for (const c of segCwds) {
            for (const cand of expandTokenCandidates(assignMatch[2], c, varMap)) {
              if (looksLikePathToken(cand, { allowBareDriveRoot: true }) || cand === '..' || cand.startsWith('../') || cand.startsWith('..\\')) {
                checkCandidateSingle(cand, 'var-assign', c);
              }
            }
          }
          continue;
        }
      }

      // Comprehensive grep/rg/sed/awk flag handling so file paths are NEVER misclassified as pattern arguments!
      // - `rg --files /c/...` takes NO pattern argument -> `sawFirstNonFlagArg = true`
      // - `-e`, `--regexp`, `--expression`, `-f`, `--file` (separate, `=val`, OR combined short flags `-iePAT`, `-neEXPR`, `-fpats.txt`)
      const prevUnquoted = i > cmdIdx + 1 && toks[i - 1].type === 'WORD' ? stripQuotes(toks[i - 1].raw) : '';
      const isGrepOrSedPatternFlag =
        (isGrep || isSedOrAwk) &&
        (prevUnquoted === '-e' || prevUnquoted === '--regexp' || prevUnquoted === '--expression' || /^-[A-Za-z]+e$/.test(prevUnquoted));
      const isPatternFlag = prevUnquoted === '--grep' || prevUnquoted === '--regexp' || isGrepOrSedPatternFlag;
      if (isGrepOrSedPatternFlag) {
        sawFirstNonFlagArg = true;
      }
      if (isPatternFlag && !unquoted.includes('..') && !/^[A-Za-z]:[\\/]/.test(unquoted)) {
        continue;
      }
      if (isGrep && unquoted === '--files') {
        sawFirstNonFlagArg = true;
        continue;
      }
      if (isGrep || isSedOrAwk) {
        // `--regexp=...`, `--expression=...`
        const eqPatM = unquoted.match(/^--(?:regexp|expression)=(.*)$/);
        if (eqPatM) {
          sawFirstNonFlagArg = true;
          if (!eqPatM[1].includes('..') && !/^[A-Za-z]:[\\/]/.test(eqPatM[1])) continue;
        }
        // `--file=...`
        const eqFileM = unquoted.match(/^--file=(.+)$/);
        if (eqFileM) {
          sawFirstNonFlagArg = true;
          checkCandidateAllCwds(eqFileM[1], '--file', segCwds, varMap);
          continue;
        }
        // `-f <file>` / `--file <file>` / combined short flags ending in `f` (`-if <file>`)
        if ((unquoted === '-f' || unquoted === '--file' || /^-[A-Za-z]+f$/.test(unquoted)) && i + 1 < toks.length && toks[i + 1].type === 'WORD') {
          sawFirstNonFlagArg = true;
          checkCandidateAllCwds(toks[i + 1].raw, unquoted, segCwds, varMap);
          i++;
          continue;
        }
        // Combined short flags with glued `-f<file>` or `-if<file>` (`grep -fpats.txt /c/...`)
        const gluedF = unquoted.match(/^-[A-Za-z]*f(.+)$/);
        if (gluedF && !unquoted.startsWith('--')) {
          sawFirstNonFlagArg = true;
          checkCandidateAllCwds(gluedF[1], '-f', segCwds, varMap);
          continue;
        }
        // Combined short flags with glued `-e<pat>`, `-ie<pat>`, `-ne<expr>` (`grep -ieSECRET ~/x`, `sed -nes/A/X/p /c/...`)
        const gluedE = unquoted.match(/^-[A-Za-z]*e(.+)$/);
        if (gluedE && !unquoted.startsWith('--')) {
          sawFirstNonFlagArg = true;
          if (!gluedE[1].includes('..') && !/^[A-Za-z]:[\\/]/.test(gluedE[1])) continue;
        }
      }

      // `git -C <dir>` / `tar -C <dir>` AND glued `tar -C..` / `git -C..`
      if (unquoted === '-C' && i + 1 < toks.length && toks[i + 1].type === 'WORD') {
        checkCandidateAllCwds(toks[i + 1].raw, '-C', segCwds, varMap);
        i++;
        continue;
      }
      if (unquoted.startsWith('-C') && unquoted.length > 2) {
        const gluedDir = unquoted.slice(2);
        if (looksLikePathToken(gluedDir, { allowBareDriveRoot: true }) || gluedDir === '..') {
          checkCandidateAllCwds(gluedDir, '-C', segCwds, varMap);
        }
        continue;
      }

      // PowerShell / CLI path flags taking next argument
      if (/^-(?:Path|LiteralPath|FilePath|Destination|o|output|target-directory|-target-directory|-output)$/i.test(unquoted) && i + 1 < toks.length && toks[i + 1].type === 'WORD') {
        checkCandidateAllCwds(toks[i + 1].raw, unquoted, segCwds, varMap);
        i++;
        continue;
      }

      // Long/key=val, PowerShell `-Flag:value`, AND Windows `/Option:value` / `/Option+:value` / `/p:Key=value`
      const eqMatch = unquoted.match(/^(?:(?:--?[A-Za-z0-9_+-]+|\/[A-Za-z][A-Za-z0-9_+-]{0,30})[:=]|(?:of|if|Path|LiteralPath|FilePath|Destination|OutFile)=)(.+)$/i);
      if (eqMatch) {
        const valsToCheck = [eqMatch[1]];
        // Also split MSBuild-style `/p:OutDir=..\out\` or `/p:A=1;OutDir=..\out\` property values
        if (eqMatch[1].includes('=')) {
          for (const propPart of eqMatch[1].split(';')) {
            const pEq = propPart.indexOf('=');
            if (pEq > 0 && pEq + 1 < propPart.length) {
              valsToCheck.push(propPart.slice(pEq + 1));
            }
          }
        }
        for (const vRaw of valsToCheck) {
          for (const c of segCwds) {
            for (const cand of expandTokenCandidates(vRaw, c, varMap)) {
              if (looksLikePathToken(cand, { allowBareDriveRoot })) {
                checkCandidateSingle(cand, 'option-path', c);
              }
            }
          }
        }
        continue;
      }

      // Glued short option + path value (`-o..\pwn7z`, `-o../x`, `-o"../x"`, `-o./../x`, `tar -cf../x`, `sort -o~/x`, `curl -o/tmp/x`)
      const gluedShortOpt = !unquoted.startsWith('--')
        ? unquoted.match(
            /^-[A-Za-z]{1,6}['"]?((?:\.\.(?:[\\/]|$)|\.[\\/]|[A-Za-z]:[\\/]|[A-Za-z]:\.\.(?:[\\/]|$)|\\\\|~(?:[\\/]|$)|file:\/\/|\/(?:[a-zA-Z](?:\/|$)|tmp(?:\/|$)|var(?:\/|$)|etc(?:\/|$)|home(?:\/|$)|users(?:\/|$)|root(?:\/|$)|mnt(?:\/|$)|proc(?:\/|$)|sys(?:\/|$)|opt(?:\/|$)|usr(?:\/|$)|cygdrive(?:\/|$))).*)$/i,
          )
        : null;
      if (gluedShortOpt) {
        checkCandidateAllCwds(gluedShortOpt[1].replace(/^['"]|['"]$/g, ''), 'glued-option-path', segCwds, varMap);
        continue;
      }

      // Windows glued slash option + path (`cl /Fe..\x.exe`, `cl /Fe"..\x.exe"`, `cl /Fo..\x.obj`, `/I..\inc`)
      const gluedWinSlashOpt = unquoted.match(
        /^\/[A-Za-z]{1,4}['"]?((?:\.\.(?:[\\/]|$)|\.[\\/]|[A-Za-z]:[\\/]|[A-Za-z]:\.\.(?:[\\/]|$)|\\\\|~(?:[\\/]|$)|file:\/\/).*)$/i,
      );
      if (gluedWinSlashOpt) {
        checkCandidateAllCwds(gluedWinSlashOpt[1].replace(/^['"]|['"]$/g, ''), 'win-option-path', segCwds, varMap);
        continue;
      }

      // Skip Windows single-letter `/s`, `/i`, `/m`, `/c` flags on Windows slash-flag tools AND Bash `find ... -exec ... \;` terminator
      if (!allowBareDriveRoot && /^\/[A-Za-z?]$/.test(unquoted)) {
        continue;
      }
      if (cmdBase === 'find' && (unquoted === '\\;' || (unquoted === '\\' && i === toks.length - 1))) {
        continue;
      }

      // Avoid false positives on the script/pattern argument of sed/awk/grep (e.g. `sed -n '/start/,/end/p' src/a.txt`, `grep -rn '/api/users' src`),
      // while NEVER skipping clear external paths (`X:\`, `..`, `~`, `file://`, MSYS `/c/...`, `/tmp/...`, `//unc/...`)!
      if (!unquoted.startsWith('-')) {
        if (!sawFirstNonFlagArg && (isSedOrAwk || isGrep)) {
          sawFirstNonFlagArg = true;
          for (const c of segCwds) {
            for (const cand of expandTokenCandidates(raw, c, varMap)) {
              const winPosixInfo = process.platform === 'win32' && cand.startsWith('/') ? normalizeWindowsPosixPath(cand) : null;
              const isClearExternalPath =
                /^file:\/\//i.test(cand) ||
                /^[A-Za-z]:[\\/]/.test(cand) ||
                (process.platform === 'win32' && /^[A-Za-z]:\.\.(?:[\\/]|$)/.test(cand)) ||
                /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(cand) ||
                isHomeOrTildePath(cand) ||
                ENV_ESCAPE_RE.test(cand) ||
                /^\/[a-zA-Z]\//.test(cand) ||
                (allowBareDriveRoot && /^\/[a-zA-Z]$/.test(cand)) ||
                WINDOWS_POSIX_ABS_RE.test(cand) ||
                Boolean(
                  winPosixInfo &&
                    (winPosixInfo.isUnc ||
                      WINDOWS_POSIX_ABS_RE.test(winPosixInfo.norm) ||
                      /^\/[a-zA-Z]\//.test(winPosixInfo.norm) ||
                      (allowBareDriveRoot && /^\/[a-zA-Z]$/.test(winPosixInfo.norm))),
                );
              if (isClearExternalPath) {
                checkCandidateSingle(cand, 'path', c);
              }
            }
          }
          continue;
        }
        sawFirstNonFlagArg = true;
      }

      // Only the expansion before the final `..` of a git revision range can name a path
      const pathRaw = gitRanges?.has(i) ? unquoted.slice(0, -2) : raw;
      for (const c of segCwds) {
        for (const cand of expandTokenCandidates(pathRaw, c, varMap)) {
          if (looksLikePathToken(cand, { allowBareDriveRoot })) {
            checkCandidateSingle(cand, 'path', c);
          }
        }
      }

      // Scan inside quoted inline script bodies (`python -c "..."`, `node -e "..."`, `pwsh -c "..."`)
      // including bare quoted `'..'` / `".."`.
      if (tok.quoted || isScriptRunner) {
        inspectInlineBody(unquoted, segCwds, varMap, 'inline-script-path');
      }
    }

    finishNonCd();
  }

  flushPipelineHeredocs();

  // PowerShell and cmd treat `\` as a literal path separator inside `"src\"`, before whitespace
  // (`Copy-Item src\ ..\backup`) and before a line break (`dir src\<newline>..\x.cmd` runs a second command there,
  // while bash joins the two lines). Whenever one of those spellings appears, also run the PowerShell/cmd pass.
  const needsPsPass =
    (cmd.includes('\\"') && (tokens.sawUnclosedDoubleQuote || /\\"(?:[\s;|&<>()\r\n]|$)/.test(cmd))) ||
    /(?:^|[^\s\\])\\(?:[ \t]|\r?\n)/.test(cmd);
  if (!psQuotePass && violations.length === 0 && !sharedState.budgetExceeded && needsPsPass) {
    const psV = findOutsideShellPaths(cmd, sandboxDir, initialCwd, depth, sharedState, { psQuotePass: true });
    for (const v of psV) violations.push(`ps-quote:${v}`);
  }

  return violations;
}

function checkSingleGlobPatternInsideSandbox(p, sandboxRoot, effectiveCwd) {
  if (!p) return true;
  if (isHomeOrTildePath(p) || ENV_ESCAPE_RE.test(p)) return false;
  if (process.platform === 'win32' && /^[A-Za-z]:(?!\\|\/)/.test(p)) return false;
  if (process.platform === 'win32' && p.startsWith('/')) {
    const info = normalizeWindowsPosixPath(p);
    if (info) {
      if (info.isUnc || info.norm === '/' || WINDOWS_POSIX_ABS_RE.test(info.norm)) return false;
      const msys = info.norm.match(/^\/([a-zA-Z])(?:\/(.*))?$/);
      if (msys) {
        const winPath = `${msys[1].toUpperCase()}:\\${(msys[2] || '').replace(/\//g, '\\')}`;
        const wildIdx = winPath.search(/[*?[\]{}]/);
        const staticPart = wildIdx === -1 ? winPath : winPath.slice(0, wildIdx).replace(/[\\/]+$/, '') || winPath.slice(0, wildIdx);
        return isPathInsideSandbox(staticPart || winPath, sandboxRoot, effectiveCwd);
      }
      if (info.hadTraversalOrDots) return false;
    }
  }
  // Reject absolute Windows/UNC/MSYS/POSIX glob patterns OR any `..` traversal (including after wildcards like `src/*/../../../x`)
  const hasAbsPrefix =
    /^[A-Za-z]:[\\/]/.test(p) ||
    p.startsWith('\\\\') ||
    /^\/[a-zA-Z](?:$|\/)/.test(p) ||
    (process.platform !== 'win32' && p.startsWith('/'));
  const hasTraversal = /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(p);
  if (hasTraversal) {
    // Check BOTH depth-1 wildcard substitution (`src/_/../../../x`) AND depth-0 globstar collapse (`src/../../x`)
    const segs = p.split(/[\\/]+/);
    const depth1 = segs.map((s) => (/[*?[\]{}]/.test(s) ? '_' : s)).join('/');
    const depth0 = segs.filter((s) => s !== '**').map((s) => (/[*?[\]{}]/.test(s) ? '_' : s)).join('/');
    const checkVariant = (v) => {
      const msys = v.match(/^\/([a-zA-Z])(?:\/(.*))?$/);
      if (msys && process.platform === 'win32') {
        const winPath = `${msys[1].toUpperCase()}:\\${(msys[2] || '').replace(/\//g, '\\')}`;
        return isPathInsideSandbox(winPath, sandboxRoot, effectiveCwd);
      }
      return isPathInsideSandbox(v, sandboxRoot, effectiveCwd);
    };
    if (!checkVariant(depth1) || !checkVariant(depth0)) return false;
  }
  if (hasAbsPrefix) {
    // Strip trailing wildcard segment to inspect base directory
    const wildIdx = p.search(/[*?[\]{}]/);
    const staticPart = wildIdx === -1 ? p : p.slice(0, wildIdx).replace(/[\\/]+$/, '') || p.slice(0, wildIdx);
    const checkTarget = staticPart || p;
    const msys = checkTarget.match(/^\/([a-zA-Z])(?:\/(.*))?$/);
    if (msys && process.platform === 'win32') {
      const winPath = `${msys[1].toUpperCase()}:\\${(msys[2] || '').replace(/\//g, '\\')}`;
      return isPathInsideSandbox(winPath, sandboxRoot, effectiveCwd);
    }
    return isPathInsideSandbox(checkTarget, sandboxRoot, effectiveCwd);
  }
  return true;
}

function checkGlobPatternInsideSandbox(pattern, sandboxRoot, effectiveCwd) {
  if (typeof pattern !== 'string' || !pattern.trim()) return true;
  const trimmed = pattern.trim();
  const expanded = expandBraceToken(trimmed);
  if (expanded.truncated && BRACE_RISKY_RE.test(trimmed)) return false;
  for (const cand of expanded) {
    if (!checkSingleGlobPatternInsideSandbox(cand.trim(), sandboxRoot, effectiveCwd)) return false;
  }
  return true;
}

function makeAllow(isAgy) {
  return isAgy ? { stdout: JSON.stringify({ decision: 'allow' }), code: 0 } : { code: 0 };
}

function makeDeny(reason, { isAgy, isCodex }) {
  if (isAgy) return { stdout: JSON.stringify({ decision: 'deny', reason }), code: 0 };
  if (isCodex) {
    return {
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: reason,
        },
      }),
      code: 0,
    };
  }
  return { stderr: reason, code: 2 };
}

export function evaluateFenceHook(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { stderr: '[sandbox-fence] Refused malformed hook payload (fail-closed)', code: 2 };
  }

  const isAgy = Boolean(input.hookEventName || input.toolCall);
  const isCodex = !isAgy && ('turn_id' in input);
  const toolName = isAgy ? input.toolCall?.name : input.tool_name;
  const args = isAgy ? (input.toolCall?.args ?? {}) : (input.tool_input ?? {});
  const sandboxRoot = process.env.ABLATION_SANDBOX_DIR || input.cwd || process.cwd();
  const effectiveCwd = input.cwd || sandboxRoot;

  if (!args || typeof args !== 'object' || Array.isArray(args)) {
    return makeDeny('[sandbox-fence] Refused non-object tool arguments (fail-closed)', { isAgy, isCodex });
  }

  const fileTools = new Set([
    'Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'write_file', 'edit_file',
    'Read', 'read_file', 'Glob', 'Grep',
  ]);
  const shellTools = new Set(['Bash', 'PowerShell', 'Shell', 'run_command']);

  if (fileTools.has(toolName)) {
    // Check Glob `pattern` and Grep `glob` even when `path` is omitted!
    if (toolName === 'Glob' && args.pattern !== undefined) {
      if (typeof args.pattern !== 'string' || !checkGlobPatternInsideSandbox(args.pattern, sandboxRoot, effectiveCwd)) {
        return makeDeny(
          `[sandbox-fence] Refused Glob pattern outside ablation sandbox (${sandboxRoot}): ${String(args.pattern)}`,
          { isAgy, isCodex },
        );
      }
    }
    if (toolName === 'Grep' && args.glob !== undefined) {
      if (typeof args.glob !== 'string' || !checkGlobPatternInsideSandbox(args.glob, sandboxRoot, effectiveCwd)) {
        return makeDeny(
          `[sandbox-fence] Refused Grep glob outside ablation sandbox (${sandboxRoot}): ${String(args.glob)}`,
          { isAgy, isCodex },
        );
      }
    }

    const hasPathKey =
      'file_path' in args ||
      'notebook_path' in args ||
      'Path' in args ||
      'path' in args;

    const rawTarget =
      args.file_path !== undefined ? args.file_path
        : args.notebook_path !== undefined ? args.notebook_path
          : args.Path !== undefined ? args.Path
            : args.path;

    if (!hasPathKey && (toolName === 'Glob' || toolName === 'Grep')) {
      if (!isPathInsideSandbox(effectiveCwd, sandboxRoot, sandboxRoot)) {
        return makeDeny(`[sandbox-fence] Refused ${toolName} outside ablation sandbox (${sandboxRoot}): ${effectiveCwd}`, { isAgy, isCodex });
      }
      return makeAllow(isAgy);
    }

    if (typeof rawTarget !== 'string' || !rawTarget.trim()) {
      return makeDeny(`[sandbox-fence] Refused invalid non-string target path for ${toolName} (fail-closed)`, { isAgy, isCodex });
    }

    const trimmedTarget = rawTarget.trim();
    if (isHomeOrTildePath(trimmedTarget) || ENV_ESCAPE_RE.test(trimmedTarget)) {
      return makeDeny(
        `[sandbox-fence] Refused ${toolName} targeting home/env path outside ablation sandbox (${sandboxRoot}): ${rawTarget}`,
        { isAgy, isCodex },
      );
    }

    if (!isPathInsideSandbox(trimmedTarget, sandboxRoot, effectiveCwd)) {
      return makeDeny(
        `[sandbox-fence] Refused ${toolName} outside ablation sandbox (${sandboxRoot}): ${rawTarget}`,
        { isAgy, isCodex },
      );
    }
    return makeAllow(isAgy);
  }

  if (shellTools.has(toolName)) {
    const cmd = args.command ?? args.CommandLine ?? args.cmd;
    if (typeof cmd !== 'string') {
      return makeDeny(`[sandbox-fence] Refused non-string command for ${toolName} (fail-closed)`, { isAgy, isCodex });
    }
    if (!isPathInsideSandbox(effectiveCwd, sandboxRoot, sandboxRoot)) {
      return makeDeny(`[sandbox-fence] Refused ${toolName} with cwd outside ablation sandbox (${sandboxRoot}): ${effectiveCwd}`, { isAgy, isCodex });
    }
    // Also validate Antigravity `run_command` `args.Cwd` / `args.cwd` when provided!
    const rawArgCwd = args.Cwd !== undefined ? args.Cwd : args.cwd;
    let shellCwd = effectiveCwd;
    if (rawArgCwd !== undefined && rawArgCwd !== null) {
      if (typeof rawArgCwd !== 'string' || !rawArgCwd.trim()) {
        return makeDeny(`[sandbox-fence] Refused invalid non-string Cwd for ${toolName} (fail-closed)`, { isAgy, isCodex });
      }
      const trimmedArgCwd = rawArgCwd.trim();
      if (isHomeOrTildePath(trimmedArgCwd) || ENV_ESCAPE_RE.test(trimmedArgCwd) || !isPathInsideSandbox(trimmedArgCwd, sandboxRoot, effectiveCwd)) {
        return makeDeny(`[sandbox-fence] Refused ${toolName} with Cwd outside ablation sandbox (${sandboxRoot}): ${rawArgCwd}`, { isAgy, isCodex });
      }
      shellCwd = isAbsolute(trimmedArgCwd) ? resolve(trimmedArgCwd) : resolve(effectiveCwd, trimmedArgCwd);
    }
    const violations = findOutsideShellPaths(cmd, sandboxRoot, shellCwd);
    if (violations.length > 0) {
      return makeDeny(
        `[sandbox-fence] Refused ${toolName} referencing path outside ablation sandbox (${sandboxRoot}): ${violations.slice(0, 3).join('; ')}`,
        { isAgy, isCodex },
      );
    }
    return makeAllow(isAgy);
  }

  return makeAllow(isAgy);
}

export function handleFenceStdin(rawStdin) {
  const raw = String(rawStdin ?? '').replace(/^\uFEFF/, '');
  const looksAgy = /"hookEventName"|"toolCall"/.test(raw);
  const looksCodex = !looksAgy && /"turn_id"/.test(raw);
  try {
    const parsed = JSON.parse(raw);
    return evaluateFenceHook(parsed);
  } catch {
    return makeDeny('[sandbox-fence] Refused unparseable hook JSON payload (fail-closed)', {
      isAgy: looksAgy,
      isCodex: looksCodex,
    });
  }
}

export function runFenceFromStdin() {
  let raw = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (d) => { raw += d; });
  process.stdin.on('end', () => {
    const res = handleFenceStdin(raw);
    if (res.stdout) process.stdout.write(res.stdout);
    if (res.stderr) process.stderr.write(res.stderr);
    process.exitCode = res.code ?? 0;
  });
}

// Allow direct invocation as a standalone PreToolUse hook command (space/Unicode/# path safe via fileURLToPath)
const selfPath = fileURLToPath(import.meta.url);
const isMain = Boolean(process.argv[1]) && normalizeCmpPath(process.argv[1]) === normalizeCmpPath(selfPath);
if (isMain) {
  runFenceFromStdin();
}
