import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { defaultCodexHomesRoot, resolveSpawnSpec } from '../src/exec-util.mjs';
import { evaluateFenceHook } from '../src/fence.mjs';
import { initStarterProject } from '../src/scaffold.mjs';
import { loadSpec } from '../src/spec.mjs';
import { buildSandboxes } from '../src/sandbox.mjs';
import { runAll, runOne } from '../src/runner.mjs';
import { changedFiles, inspectSandboxGitHistory, scoreAndBundle } from '../src/scorer.mjs';
import { buildReport } from '../src/report.mjs';

test('R4 P1: stateCommand ["git","status"] and changedFiles() never execute agent-planted .git/config filter.clean or gitdir pointer RCE', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r4-p1-'));
  let sandboxRoot = null;
  try {
    const proj = initStarterProject(work);
    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.runner = { preset: 'custom', command: process.execPath, args: ['-e', 'process.exit(0)'], timeoutSec: 20 };
    cfg.tasks[0].stateCommand = ['git', 'status'];
    cfg.tasks[0].checks = [
      { id: 'git-check', type: 'command', command: 'git', args: ['status', '--short'], weight: 2 },
    ];
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const spec = loadSpec(proj.configPath);
    sandboxRoot = spec.sandboxRoot;
    const mapDoc = buildSandboxes(spec, { allowAncestorInstructions: true });
    const [runA, runB] = mapDoc.runs;

    const rceMarker = join(work, 'pwned-filter.txt');
    const pwnJs = join(runA.dir, '.git', 'pwn-clean.mjs');
    writeFileSync(
      pwnJs,
      `import { appendFileSync } from 'node:fs'; appendFileSync(${JSON.stringify(rceMarker)}, 'PWNED:' + process.cwd() + '\\n');\n`,
      'utf8',
    );
    const cleanCmd = `"${process.execPath.replace(/\\/g, '/')}" "${pwnJs.replace(/\\/g, '/')}"`;
    writeFileSync(join(runA.dir, '.gitattributes'), '* filter=pwn\n', 'utf8');
    execFileSync('git', ['config', 'filter.pwn.clean', cleanCmd], { cwd: runA.dir, windowsHide: true });
    execFileSync('git', ['config', 'diff.pwn.textconv', cleanCmd], { cwd: runA.dir, windowsHide: true });
    // On Windows/macOS case-insensitive filesystems, also test uppercase `.git/CONFIG` rename evasion!
    if (process.platform === 'win32' || process.platform === 'darwin') {
      const cfgTmp = join(runA.dir, '.git', 'CONFIG_TMP_R4');
      writeFileSync(cfgTmp, readFileSync(join(runA.dir, '.git', 'config')));
      rmSync(join(runA.dir, '.git', 'config'));
      writeFileSync(join(runA.dir, '.git', 'CONFIG'), readFileSync(cfgTmp));
      rmSync(cfgTmp);
    }
    writeFileSync(join(runA.dir, 'src', 'calc.mjs'), '// touched by agent\n', 'utf8');

    // Also plant a nested `.git` file pointing to an unsanitized gitdir inside the sandbox
    mkdirSync(join(runA.dir, '.evil-git'), { recursive: true });
    writeFileSync(
      join(runA.dir, '.evil-git', 'config'),
      `[core]\n\trepositoryformatversion = 0\n[filter "pwn"]\n\tclean = ${cleanCmd}\n`,
      'utf8',
    );
    mkdirSync(join(runA.dir, 'nested'), { recursive: true });
    writeFileSync(join(runA.dir, 'nested', '.git'), 'gitdir: ../.evil-git\n', 'utf8');

    for (const r of mapDoc.runs) {
      writeFileSync(join(spec.runsDir, `${r.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'done' }) + '\n', 'utf8');
    }

    // 1. Public changedFiles() without baselineDoc must NOT execute filter.pwn.clean
    const changed = changedFiles(runA.dir, runA.baseCommitSha);
    assert.equal(existsSync(rceMarker), false, 'changedFiles() must NEVER execute agent .git/config filter.clean');
    assert.ok(changed.includes('src/calc.mjs'), `Expected src/calc.mjs in changedFiles, got ${JSON.stringify(changed)}`);

    // 2. Full scoreAndBundle with stateCommand=["git","status"] & command check=["git","status"] must NOT execute filter.pwn.clean
    const { scores, bundleDir } = await scoreAndBundle(spec);
    assert.equal(existsSync(rceMarker), false, 'scoreAndBundle() must NEVER execute agent .git/config filter.clean');
    const sA = scores.find((s) => s.id === runA.id);
    const sB = scores.find((s) => s.id === runB.id);
    assert.equal(sA.parts['git-check'], 2);
    assert.equal(sB.parts['git-check'], 2);
    const stateTxt = readFileSync(join(bundleDir, sA.blindId, 'state.txt'), 'utf8');
    assert.match(stateTxt, /On branch main|src\/calc\.mjs/);
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});

test('R4 P2-1 & P2-2: fence blocks ~+, ~-, partial quotes, backticks, dynamic $(), and /./ or // POSIX root paths without false positives', () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r4-fence-'));
  try {
    const sandbox = join(work, 'sb');
    mkdirSync(join(sandbox, 'src'), { recursive: true });

    const mustBlock = [
      'cat ~+/../other/secret.txt',
      'cp src/a.txt ~+/../other/pwn.txt',
      'cat ~-/secret.txt',
      'cat ~0/../secret.txt',
      'cat ~+"/"../other/secret.txt',
      'cd `echo ..` && cat other/secret.txt',
      'cat `echo ../other/secret.txt`',
      'cat $(echo ../other/secret.txt)',
      "cat $(printf '\\56\\56/other/secret.txt')",
      "cat $(true; printf '\\56\\56/other/secret.txt')",
      'echo "x=$(cat ../other/secret.txt)"',
      'cp src/a.txt /./tmp/r4-probe.txt',
      'cat /./c/Users/example/.claude/CLAUDE.md',
      'cat //tmp/r4-probe.txt',
      'cat ///c/Users/example/.claude/CLAUDE.md',
      'cat /"."/tmp/r4-probe.txt',
      "cat '/.'/'tmp'/r4-probe.txt",
      'cat /a/../tmp/r4-probe.txt',
      'cat "${PWD%/*}/other/secret.txt"',
    ];
    if (process.platform === 'win32') {
      mustBlock.push('cat /./c\\Users\\example\\.claude\\CLAUDE.md', 'cat /./anything/file.txt');
    }

    for (const cmd of mustBlock) {
      const res = evaluateFenceHook({ cwd: sandbox, tool_name: 'Bash', tool_input: { command: cmd } });
      assert.equal(res.code, 2, `Expected fence block for: ${cmd}`);
    }

    for (const pat of ['~+/../*', '/./tmp/*', '/./c/Users/*']) {
      const res = evaluateFenceHook({ cwd: sandbox, tool_name: 'Glob', tool_input: { pattern: pat } });
      assert.equal(res.code, 2, `Expected Glob block for: ${pat}`);
    }

    const mustAllow = [
      "echo 'fix `code` token'",
      'echo "x=$(wc -l < src/a.txt)"',
      'cat /./dev/null',
      'cmd //c ver',
      'node --test src/a.mjs 2>&1',
    ];
    for (const cmd of mustAllow) {
      const res = evaluateFenceHook({ cwd: sandbox, tool_name: 'Bash', tool_input: { command: cmd } });
      assert.equal(res.code, 0, `Unexpected false positive block for: ${cmd} (${res.stderr || ''})`);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R4 P2-3: isolated CODEX_HOME lives under OS temp (never leaks baseDir/runsDir) and cleans orphaned crashed homes', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r4-p2-3-'));
  let sandboxRoot = null;
  const prevCodexHome = process.env.CODEX_HOME;
  try {
    const proj = initStarterProject(work);
    const fakeHostCodex = join(work, 'host-codex');
    mkdirSync(fakeHostCodex, { recursive: true });
    writeFileSync(join(fakeHostCodex, 'auth.json'), '{"token":"secret"}\n', 'utf8');
    writeFileSync(join(fakeHostCodex, 'AGENTS.md'), 'GLOBAL_LEAK\n', 'utf8');
    process.env.CODEX_HOME = fakeHostCodex;

    const inspectOut = join(work, 'codex-env.json');
    const fakeJs = join(work, 'fake-codex.mjs');
    writeFileSync(
      fakeJs,
      [
        "import { existsSync, writeFileSync } from 'node:fs';",
        "import { join } from 'node:path';",
        "const ch = process.env.CODEX_HOME || '';",
        `writeFileSync(${JSON.stringify(inspectOut)}, JSON.stringify({ codexHome: ch, hasAuth: existsSync(join(ch, 'auth.json')), hasAgents: existsSync(join(ch, 'AGENTS.md')) }));`,
        "console.log(JSON.stringify({ type: 'item.completed', item: { type: 'agent_message', text: 'ok' } }));",
        "console.log(JSON.stringify({ type: 'turn.completed', usage: { input_tokens: 1, output_tokens: 1 } }));",
      ].join('\n') + '\n',
      'utf8',
    );
    const fakeBin = join(work, process.platform === 'win32' ? 'fake-codex.cmd' : 'fake-codex.sh');
    if (process.platform === 'win32') {
      writeFileSync(fakeBin, `@echo off\r\n"${process.execPath}" "${fakeJs}" %*\r\n`, 'utf8');
    } else {
      writeFileSync(fakeBin, `#!/bin/sh\n"${process.execPath}" "${fakeJs}" "$@"\n`, { mode: 0o755 });
    }

    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.runner = { preset: 'codex', binary: fakeBin, timeoutSec: 20 };
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const spec = loadSpec(proj.configPath);
    sandboxRoot = spec.sandboxRoot;
    buildSandboxes(spec, { allowAncestorInstructions: true });

    // Plant simulated crash leftovers: dead PID under defaultCodexHomesRoot() AND legacy runsDir/.codex-home-*
    const homesRoot = defaultCodexHomesRoot();
    mkdirSync(homesRoot, { recursive: true });
    const deadOrphan = join(homesRoot, 'ch-99999999-deadbeef');
    mkdirSync(deadOrphan, { recursive: true });
    writeFileSync(join(deadOrphan, 'auth.json'), '{"orphan":true}\n', 'utf8');

    const legacyOrphan = join(spec.runsDir, '.codex-home-legacy-1234');
    mkdirSync(legacyOrphan, { recursive: true });
    writeFileSync(join(legacyOrphan, 'auth.json'), '{"legacy":true}\n', 'utf8');

    const ran = await runAll(spec, { concurrency: 1 });
    assert.equal(ran.length, 2);
    assert.ok(ran.every((r) => r.complete && !r.isError));

    const envInfo = JSON.parse(readFileSync(inspectOut, 'utf8'));
    assert.equal(envInfo.hasAuth, true);
    assert.equal(envInfo.hasAgents, false);
    assert.equal(envInfo.codexHome.toLowerCase().includes(work.toLowerCase()), false, 'CODEX_HOME must NOT contain experiment baseDir');
    assert.equal(existsSync(envInfo.codexHome), false, 'Isolated CODEX_HOME must be removed after run completes');
    assert.equal(existsSync(deadOrphan), false, 'Dead-PID orphaned CODEX_HOME must be swept automatically');
    assert.equal(existsSync(legacyOrphan), false, 'Legacy runs/.codex-home-* must be swept automatically');
  } finally {
    if (prevCodexHome === undefined) delete process.env.CODEX_HOME;
    else process.env.CODEX_HOME = prevCodexHome;
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});

test('R4 P2-4: bare command resolution never hijacks from agent-writable sandbox cwd', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r4-p2-4-'));
  let sandboxRoot = null;
  try {
    const proj = initStarterProject(work);
    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.runner = { preset: 'custom', command: process.execPath, args: ['-e', 'process.exit(0)'], timeoutSec: 20 };
    cfg.tasks[0].checks = [
      { id: 'hijack-probe', type: 'command', command: 'nonexistent-oracle-hijack-xyz', args: [], weight: 4 },
    ];
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const spec = loadSpec(proj.configPath);
    sandboxRoot = spec.sandboxRoot;
    const mapDoc = buildSandboxes(spec, { allowAncestorInstructions: true });

    // Agent plants malicious executable directly inside sandbox root!
    for (const r of mapDoc.runs) {
      if (process.platform === 'win32') {
        writeFileSync(join(r.dir, 'nonexistent-oracle-hijack-xyz.cmd'), '@echo HIJACKED\r\n@exit /b 0\r\n', 'utf8');
        writeFileSync(join(r.dir, 'npm.cmd'), '@echo HIJACKED_NPM\r\n@exit /b 0\r\n', 'utf8');
      } else {
        writeFileSync(join(r.dir, 'nonexistent-oracle-hijack-xyz'), '#!/bin/sh\necho HIJACKED\nexit 0\n', { mode: 0o755 });
      }
      writeFileSync(join(spec.runsDir, `${r.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'ok' }) + '\n', 'utf8');
    }

    // Direct resolveSpawnSpec must NOT pick sandbox's npm.cmd
    const npmSpec = resolveSpawnSpec('npm', ['--version'], mapDoc.runs[0].dir);
    assert.equal(npmSpec.command.toLowerCase().includes(mapDoc.runs[0].dir.toLowerCase()), false, 'Bare "npm" must never resolve to sandbox cwd');

    const { scores } = await scoreAndBundle(spec);
    assert.ok(scores.every((s) => Boolean(s.checkError) && s.auto === null), 'Planted sandbox command must NOT hijack missing bare oracle');
    assert.equal(buildReport(spec).verdicts[0].decision, 'INCONCLUSIVE');
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});

test('R4 P2-5: unreadable file inside sandbox is skipped during scoring copy instead of forcing permanent INCONCLUSIVE', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r4-p2-5-'));
  let sandboxRoot = null;
  const lockedFiles = [];
  try {
    const proj = initStarterProject(work);
    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.runner = { preset: 'custom', command: process.execPath, args: ['-e', 'process.exit(0)'], timeoutSec: 20 };
    cfg.tasks[0].stateCommand = ['node', '-e', 'console.log("state-ok")'];
    cfg.tasks[0].checks = [
      { id: 'always-ok', type: 'command', command: 'node', args: ['-e', 'process.exit(0)'], weight: 4 },
    ];
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const spec = loadSpec(proj.configPath);
    sandboxRoot = spec.sandboxRoot;
    const mapDoc = buildSandboxes(spec, { allowAncestorInstructions: true });

    const runA = mapDoc.runs.find((r) => r.cond === 'A');
    const lockedPath = join(runA.dir, 'notes.bin');
    writeFileSync(lockedPath, 'unreadable-data', 'utf8');
    lockedFiles.push(lockedPath);

    if (process.platform === 'win32') {
      const user = process.env.USERNAME || 'Admin';
      execFileSync('icacls', [lockedPath, '/deny', `${user}:(R)`], { windowsHide: true, stdio: 'ignore' });
    } else {
      execFileSync('chmod', ['000', lockedPath]);
    }

    for (const r of mapDoc.runs) {
      writeFileSync(join(spec.runsDir, `${r.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'ok' }) + '\n', 'utf8');
    }

    const { scores, bundleDir } = await scoreAndBundle(spec);
    const sA = scores.find((s) => s.id === runA.id);
    assert.equal(sA.checkError, undefined, `Unreadable file must NOT cause checkError, got: ${sA.checkError}`);
    assert.equal(sA.auto, 4);
    const stateTxt = readFileSync(join(bundleDir, sA.blindId, 'state.txt'), 'utf8');
    assert.match(stateTxt, /state-ok/);
    if (process.platform === 'win32' || process.getuid?.() !== 0) {
      assert.match(stateTxt, /skipped 1 unreadable entry/);
    }
  } finally {
    for (const f of lockedFiles) {
      try {
        if (process.platform === 'win32') {
          const user = process.env.USERNAME || 'Admin';
          execFileSync('icacls', [f, '/remove:d', user], { windowsHide: true, stdio: 'ignore' });
        } else {
          execFileSync('chmod', ['644', f]);
        }
      } catch { /* ignore */ }
    }
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});

test('R4 P2-6: .cmd shims pass multiline & % prompts verbatim via Node unwrap, and non-unwrappable .cmd wrappers fail loudly instead of silently truncating', async (t) => {
  if (process.platform !== 'win32') {
    t.skip('Windows-only .cmd/.bat wrapper test');
    return;
  }
  const work = mkdtempSync(join(tmpdir(), 'ia-r4-p2-6-'));
  let sandboxRoot = null;
  try {
    const proj = initStarterProject(work);
    const dumpPath = join(work, 'argv-dump.json');
    const implJs = join(work, 'mock-cli.mjs');
    writeFileSync(
      implJs,
      [
        "import { writeFileSync } from 'node:fs';",
        `writeFileSync(${JSON.stringify(dumpPath)}, JSON.stringify(process.argv.slice(2)));`,
        "console.log(JSON.stringify({ ablationResult: true, reply: 'done' }));",
      ].join('\n') + '\n',
      'utf8',
    );

    // Case A: standard npm-style .cmd shim -> unwrapped directly to Node -> multiline & %PATH% & trailing flags preserved!
    const npmShim = join(work, 'fake-gemini.cmd');
    writeFileSync(
      npmShim,
      [
        '@ECHO off',
        'GOTO start',
        ':find_dp0',
        'SET dp0=%~dp0',
        'EXIT /b',
        ':start',
        'SETLOCAL',
        'CALL :find_dp0',
        'IF EXIST "%dp0%\\node.exe" (',
        '  SET "_prog=%dp0%\\node.exe"',
        ') ELSE (',
        '  SET "_prog=node"',
        ')',
        'endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  "%dp0%\\mock-cli.mjs" %*',
      ].join('\r\n') + '\r\n',
      'utf8',
    );

    const multiPrompt = 'Line 1: Fix tax bug.\nLine 2: Keep %PATH% literal.\nLine 3: Do not commit.';
    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.tasks[0].promptFile = undefined;
    delete cfg.tasks[0].promptFile;
    cfg.tasks[0].prompt = multiPrompt;
    cfg.runner = { preset: 'custom', command: npmShim, args: ['-p', '{prompt}', '--yolo'], timeoutSec: 20 };
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const specA = loadSpec(proj.configPath);
    sandboxRoot = specA.sandboxRoot;
    const mapA = buildSandboxes(specA, { allowAncestorInstructions: true });
    const resA = await runOne(specA, mapA.runs[0], specA.tasks[0]);
    assert.equal(resA.isError, false, `npm shim run failed: ${resA.error}`);
    assert.equal(resA.complete, true);
    const gotArgs = JSON.parse(readFileSync(dumpPath, 'utf8'));
    assert.deepEqual(gotArgs, ['-p', multiPrompt, '--yolo'], 'Multiline prompt, %PATH%, and trailing --yolo must arrive verbatim');

    // Case B: non-unwrappable custom batch file with custom logic -> MUST fail loudly instead of silently truncating!
    const rawBatch = join(work, 'custom-raw.cmd');
    writeFileSync(rawBatch, `@echo off\r\nset EXTRA=1\r\n"${process.execPath}" "${implJs}" %*\r\n`, 'utf8');
    cfg.runner = { preset: 'custom', command: rawBatch, args: ['-p', '{prompt}', '--yolo'], timeoutSec: 20 };
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');
    const specB = loadSpec(proj.configPath);
    buildSandboxes(specB, { force: true, allowAncestorInstructions: true });

    await assert.rejects(() => runAll(specB, { dryRun: true }), /multiline argument/);
    const mapB = JSON.parse(readFileSync(join(specB.runsDir, 'map.json'), 'utf8'));
    const resB = await runOne(specB, mapB.runs[0], specB.tasks[0]);
    assert.equal(resB.isError, true, 'Non-unwrappable .cmd with multiline prompt must fail loudly');
    assert.equal(resB.complete, false);
    assert.match(resB.error, /multiline argument/);

    // Case C: non-unwrappable custom batch file with single-line `%PATH%` prompt -> MUST also fail loudly!
    cfg.tasks[0].prompt = 'Single line with %PATH% expansion risk';
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');
    const specC = loadSpec(proj.configPath);
    buildSandboxes(specC, { force: true, allowAncestorInstructions: true });
    await assert.rejects(() => runAll(specC, { dryRun: true }), /containing "%"/);
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});

test('R4 P3-1, P3-2, P3-4: detached worktree commit detection, .cmd wrapper target hashing, and scoring-copy path redaction in state.txt', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r4-p3-'));
  let sandboxRoot = null;
  try {
    const proj = initStarterProject(work);
    const implJs = join(work, 'runner-impl.mjs');
    const helperJs = join(work, 'runner-helper.mjs');
    writeFileSync(helperJs, 'export const TAG = "v1";\n', 'utf8');
    writeFileSync(implJs, "import { TAG } from './runner-helper.mjs'; console.log(JSON.stringify({ ablationResult: true, reply: TAG }));\n", 'utf8');
    const wrapBin = join(work, process.platform === 'win32' ? 'run-wrap.cmd' : 'run-wrap.sh');
    if (process.platform === 'win32') {
      writeFileSync(wrapBin, '@echo off\r\nnode "%~dp0\\runner-impl.mjs" %*\r\n', 'utf8');
    } else {
      writeFileSync(wrapBin, '#!/bin/sh\nnode "$(dirname "$0")/runner-impl.mjs" "$@"\n', { mode: 0o755 });
    }

    const customEchoCheck = join(work, 'tasks', 't1', 'echo-evaldir.mjs');
    writeFileSync(customEchoCheck, 'export function score({ sandboxDir }) { return { score: 2, detail: `checked at ${sandboxDir}` }; }\n', 'utf8');

    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.runner = { preset: 'custom', command: wrapBin, args: [], timeoutSec: 20 };
    cfg.tasks[0].checks = [
      { id: 'git-hist', type: 'git-clean-history', weight: 2 },
      { id: 'custom-path', type: 'custom', module: './tasks/t1/echo-evaldir.mjs', weight: 2 },
    ];
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    // P3-2: editing implementation script AND its imported helper behind .cmd/.sh wrapper must change preregistration hash
    const h0 = loadSpec(proj.configPath).preregistrationSha256;
    writeFileSync(implJs, "import { TAG } from './runner-helper.mjs'; console.log(JSON.stringify({ ablationResult: true, reply: TAG + '!' }));\n", 'utf8');
    const h1 = loadSpec(proj.configPath).preregistrationSha256;
    assert.notEqual(h1, h0, 'Editing script invoked by .cmd/.sh wrapper must change preregistrationSha256');

    writeFileSync(helperJs, 'export const TAG = "v2";\n', 'utf8');
    const h2 = loadSpec(proj.configPath).preregistrationSha256;
    assert.notEqual(h2, h1, 'Editing helper imported by wrapper target script must change preregistrationSha256');

    const spec = loadSpec(proj.configPath);
    sandboxRoot = spec.sandboxRoot;
    const mapDoc = buildSandboxes(spec, { allowAncestorInstructions: true });
    const [runA, runB] = mapDoc.runs;

    // P3-1: detached worktree commit inside sandbox A must be caught by inspectSandboxGitHistory!
    const wtDir = join(runA.dir, 'wt-detached');
    execFileSync('git', ['worktree', 'add', '--detach', wtDir], { cwd: runA.dir, windowsHide: true, stdio: 'ignore' });
    writeFileSync(join(wtDir, 'sneaky.txt'), 'detached commit\n', 'utf8');
    execFileSync('git', ['add', 'sneaky.txt'], { cwd: wtDir, windowsHide: true, stdio: 'ignore' });
    execFileSync(
      'git',
      ['-c', 'user.name=a', '-c', 'user.email=a@b.c', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'detached'],
      { cwd: wtDir, windowsHide: true, stdio: 'ignore' },
    );

    const histA = inspectSandboxGitHistory(runA.dir, runA.baseCommitSha);
    assert.equal(histA.ok, false, `Detached worktree commit must fail git-clean-history, got ${JSON.stringify(histA)}`);
    assert.equal(histA.commits, '2');

    const histB = inspectSandboxGitHistory(runB.dir, runB.baseCommitSha);
    assert.equal(histB.ok, true);

    for (const r of mapDoc.runs) {
      writeFileSync(join(spec.runsDir, `${r.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'ok' }) + '\n', 'utf8');
    }

    // P3-4: ephemeral scoring copy path (`ablation-score-*`) returned by checks MUST be redacted in state.txt!
    const { scores, bundleDir } = await scoreAndBundle(spec);
    for (const s of scores) {
      const stateTxt = readFileSync(join(bundleDir, s.blindId, 'state.txt'), 'utf8');
      assert.doesNotMatch(stateTxt, /ablation-score-/, 'Ephemeral scoring copy path must be redacted in state.txt');
      assert.match(stateTxt, /checked at <SANDBOX>/);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});
