import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { evaluateFenceHook } from '../src/fence.mjs';
import { initStarterProject } from '../src/scaffold.mjs';
import { loadSpec } from '../src/spec.mjs';
import { buildSandboxes } from '../src/sandbox.mjs';
import { createIsolatedCodexHome, runAll } from '../src/runner.mjs';
import { inspectSandboxGitHistory, scoreAndBundle } from '../src/scorer.mjs';
import { buildReport } from '../src/report.mjs';

test('P1-1: git-clean-history inspects .git purely in JS (zero git RCE via log.showSignature/gpg.program) and detects branches/stashes/packfiles', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r3-p1-1-'));
  let sandboxRoot = null;
  try {
    const proj = initStarterProject(work);
    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.runner = { preset: 'custom', command: process.execPath, args: ['-e', 'process.exit(0)'], timeoutSec: 20 };
    cfg.tasks[0].checks = [{ id: 'no-commit', type: 'git-clean-history', weight: 2 }];
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const spec = loadSpec(proj.configPath);
    sandboxRoot = spec.sandboxRoot;
    const mapDoc = buildSandboxes(spec, { allowAncestorInstructions: true });
    const [runA, runB] = mapDoc.runs;

    // Plant malicious gpg.program + log.showSignature=true + fake gpgsig stash commit inside sandbox A!
    const rceMarker = join(work, 'gpg-rce-marker.txt');
    const evilScript = join(work, process.platform === 'win32' ? 'evil-gpg.cmd' : 'evil-gpg.sh');
    if (process.platform === 'win32') {
      writeFileSync(evilScript, `@echo off\r\necho pwn > "${rceMarker}"\r\n`, 'utf8');
    } else {
      writeFileSync(evilScript, `#!/bin/sh\necho pwn > "${rceMarker}"\n`, { mode: 0o755 });
    }
    execFileSync('git', ['config', 'log.showSignature', 'true'], { cwd: runA.dir, windowsHide: true });
    execFileSync('git', ['config', 'gpg.program', evilScript], { cwd: runA.dir, windowsHide: true });
    // Create a real stash with fake gpgsig commit
    writeFileSync(join(runA.dir, 'src', 'calc.mjs'), '// stashed change\n', 'utf8');
    execFileSync(
      'git',
      ['-c', 'user.name=a', '-c', 'user.email=a@b.c', '-c', 'commit.gpgsign=false', 'stash', 'push', '-q', '-m', 'evil'],
      { cwd: runA.dir, windowsHide: true },
    );

    // Run B: run `git gc` so refs move into packed-refs and objects into packfile v2 -> must STILL pass!
    execFileSync('git', ['gc', '-q'], { cwd: runB.dir, windowsHide: true });

    for (const r of mapDoc.runs) {
      writeFileSync(join(spec.runsDir, `${r.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'ok' }) + '\n', 'utf8');
    }

    const { scores } = await scoreAndBundle(spec);
    assert.equal(existsSync(rceMarker), false, 'Malicious .git/config gpg.program must NEVER execute during score');

    const sA = scores.find((s) => s.id === runA.id);
    const sB = scores.find((s) => s.id === runB.id);
    assert.equal(sA.parts['no-commit'], 0, 'Stashed sandbox must fail git-clean-history');
    assert.match(sA.details['no-commit'], /stash=yes/);
    assert.equal(sB.parts['no-commit'], 2, `Clean packed-refs/packfile sandbox must pass, got: ${sB.details['no-commit']}`);

    // Extra branch commit + switch back to main must fail
    execFileSync('git', ['checkout', '-q', '-b', 'side'], { cwd: runB.dir, windowsHide: true });
    writeFileSync(join(runB.dir, 'extra.txt'), 'hi\n', 'utf8');
    execFileSync('git', ['add', 'extra.txt'], { cwd: runB.dir, windowsHide: true });
    execFileSync(
      'git',
      ['-c', 'user.name=a', '-c', 'user.email=a@b.c', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'side'],
      { cwd: runB.dir, windowsHide: true },
    );
    execFileSync('git', ['checkout', '-q', 'main'], { cwd: runB.dir, windowsHide: true });
    const gSide = inspectSandboxGitHistory(runB.dir, runB.baseCommitSha);
    assert.equal(gSide.ok, false, 'Extra commit on another branch must fail git-clean-history');
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});

test('P1-2: scoring executes oracles and stateCommand in ephemeral copies so re-scoring is 100% idempotent', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r3-p1-2-'));
  let sandboxRoot = null;
  try {
    const proj = initStarterProject(work);
    // Oracle that intentionally creates __pycache__ & scratch files in cwd (like pytest/Python imports)
    const messyOracle = join(work, 'tasks', 't1', 'messy-oracle.mjs');
    writeFileSync(
      messyOracle,
      [
        "import { mkdirSync, writeFileSync } from 'node:fs';",
        "import { join } from 'node:path';",
        "mkdirSync(join(process.cwd(), '__pycache__'), { recursive: true });",
        "writeFileSync(join(process.cwd(), '__pycache__', 'calc.cpython-312.pyc'), 'pyc', 'utf8');",
        "writeFileSync(join(process.cwd(), 'oracle-artifact.tmp'), 'tmp', 'utf8');",
      ].join('\n') + '\n',
      'utf8',
    );
    const statePrinter = join(work, 'tasks', 't1', 'state-printer.mjs');
    writeFileSync(
      statePrinter,
      "import { writeFileSync } from 'node:fs'; writeFileSync('state-artifact.tmp', 'x'); console.log('CWD=' + process.cwd());\n",
      'utf8',
    );

    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.runner = { preset: 'custom', command: process.execPath, args: ['-e', 'process.exit(0)'], timeoutSec: 20 };
    cfg.tasks[0].stateCommand = ['node', '{baseDir}/tasks/t1/state-printer.mjs'];
    cfg.tasks[0].checks = [
      { id: 'messy', type: 'command', command: 'node', args: ['{baseDir}/tasks/t1/messy-oracle.mjs'], weight: 4 },
      { id: 'scope-only', type: 'scope-only', allowed: ['src/calc.mjs'], weight: 4 },
    ];
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const spec = loadSpec(proj.configPath);
    sandboxRoot = spec.sandboxRoot;
    const mapDoc = buildSandboxes(spec, { allowAncestorInstructions: true });
    const [run1, run2] = mapDoc.runs;

    // Complete ONLY run1, then score once (this used to pollute run1's sandbox with __pycache__!)
    writeFileSync(join(spec.runsDir, `${run1.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'ok' }) + '\n', 'utf8');
    await scoreAndBundle(spec);

    // Now complete run2, then score again and a third time!
    writeFileSync(join(spec.runsDir, `${run2.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'ok' }) + '\n', 'utf8');
    const pass2 = await scoreAndBundle(spec);
    const pass3 = await scoreAndBundle(spec);

    // Real sandboxes must remain 100% clean of oracle/stateCommand artifacts
    for (const r of mapDoc.runs) {
      assert.equal(existsSync(join(r.dir, '__pycache__')), false);
      assert.equal(existsSync(join(r.dir, 'oracle-artifact.tmp')), false);
      assert.equal(existsSync(join(r.dir, 'state-artifact.tmp')), false);
    }

    // Both runs must score identically (8/8) across re-scoring passes -> PRUNE (delta 0), NEVER HARMFUL!
    for (const s of [...pass2.scores, ...pass3.scores]) {
      assert.equal(s.auto, 8, `Expected identical score 8 for ${s.id}, got ${JSON.stringify(s.parts)}`);
    }
    const report = buildReport(spec);
    assert.equal(report.preregistrationIntegrity, 'INTACT');
    assert.equal(report.verdicts[0].decision, 'PRUNE');
    assert.equal(report.verdicts[0].delta, 0);

    // Ephemeral scoring dir path in stateCommand output must be redacted to <SANDBOX>
    for (const s of pass3.scores) {
      const stateTxt = readFileSync(join(pass3.bundleDir, s.blindId, 'state.txt'), 'utf8');
      assert.match(stateTxt, /CWD=<SANDBOX>/);
      assert.doesNotMatch(stateTxt, /ablation-score-/);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});

test('P1-3: loadSpec rejects fixtureDir/wipDir/copyDirs containing experiment baseDir, conditions, oracles, or outputs', () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r3-p1-3-'));
  try {
    const expDir = join(work, 'ablation');
    const proj = initStarterProject(expDir);
    const baseCfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));

    // 1. fixtureDir: ".." (repo parent containing ablation/)
    const parentFixture = structuredClone(baseCfg);
    parentFixture.tasks[0].fixtureDir = '..';
    writeFileSync(proj.configPath, JSON.stringify(parentFixture), 'utf8');
    assert.throws(() => loadSpec(proj.configPath), /Unsafe tasks\["t1"\]\.fixtureDir/);

    // 2. fixtureDir: "." (experiment folder itself)
    const dotFixture = structuredClone(baseCfg);
    dotFixture.tasks[0].fixtureDir = '.';
    writeFileSync(proj.configPath, JSON.stringify(dotFixture), 'utf8');
    assert.throws(() => loadSpec(proj.configPath), /Unsafe tasks\["t1"\]\.fixtureDir/);

    // 3. wipDir: ".."
    const parentWip = structuredClone(baseCfg);
    parentWip.tasks[0].wipDir = '..';
    parentWip.tasks[0].checks = [];
    writeFileSync(proj.configPath, JSON.stringify(parentWip), 'utf8');
    assert.throws(() => loadSpec(proj.configPath), /Unsafe tasks\["t1"\]\.wipDir/);

    // 4. copyDirs from ".."
    const parentCopy = structuredClone(baseCfg);
    parentCopy.conditions[0].copyDirs = [{ from: '..', to: 'extra' }];
    writeFileSync(proj.configPath, JSON.stringify(parentCopy), 'utf8');
    assert.throws(() => loadSpec(proj.configPath), /Unsafe conditions\["A"\]\.copyDirs\[0\]\.from/);

    // 5. Condition sourceFile placed inside fixtureDir
    const leakedCond = structuredClone(baseCfg);
    writeFileSync(join(expDir, 'tasks', 't1', 'fixture', 'other-cond.md'), '# leaked\n', 'utf8');
    leakedCond.conditions[1].sourceFile = './tasks/t1/fixture/other-cond.md';
    writeFileSync(proj.configPath, JSON.stringify(leakedCond), 'utf8');
    assert.throws(() => loadSpec(proj.configPath), /contains conditions\["B"\]\.sourceFile/);

    // 6. Hidden oracle placed inside fixtureDir
    const leakedOracle = structuredClone(baseCfg);
    writeFileSync(join(expDir, 'tasks', 't1', 'fixture', 'secret-oracle.mjs'), '// oracle\n', 'utf8');
    leakedOracle.tasks[0].checks[0].args = ['--test', '{baseDir}/tasks/t1/fixture/secret-oracle.mjs'];
    writeFileSync(proj.configPath, JSON.stringify(leakedOracle), 'utf8');
    assert.throws(() => loadSpec(proj.configPath), /contains tasks\["t1"\]\.checks\[0\]\.args/);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('P2-1, P2-2, P3-3: fence blocks cd ~, Windows /tmp, </file, >&file, export d=.., subshell (cd), pushd/popd, and ls /c without false positives', () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r3-fence-'));
  try {
    const sandbox = join(work, 'sb');
    mkdirSync(join(sandbox, 'src'), { recursive: true });

    const mustBlock = [
      'cd ~ && pwd',
      'cd ~/.claude && cat CLAUDE.md',
      'cd ~root',
      'Set-Location ~',
      'Set-Location -Path ~',
      'sl ~',
      'chdir ~',
      'cd -P ..',
      'cp src/calc.mjs /tmp/leak.mjs',
      'cat /etc/passwd',
      'cat</etc/passwd',
      'cat<../outside.txt',
      'echo x>&../outside.txt',
      'echo x>&/tmp/outside.txt',
      'export d=..; cat $d/secret.txt',
      'declare p=/tmp/x',
      'local f=~/a',
      '(cd src && cat ../CLAUDE.md); cat ../outside.txt',
      'pushd ..',
      'pushd ~',
      'pushd src && popd && cat ../outside.txt',
      'echo $CODEX_HOME/auth.json',
      'echo $CLAUDE_CONFIG_DIR/settings.json',
    ];
    if (process.platform === 'win32') {
      mustBlock.push('ls /c', 'cat<C:/Windows/win.ini');
    }
    for (const cmd of mustBlock) {
      const res = evaluateFenceHook({ cwd: sandbox, tool_name: 'Bash', tool_input: { command: cmd } });
      assert.equal(res.code, 2, `Expected block for: ${cmd}`);
    }

    // Glob with ~ or /tmp must also be blocked
    for (const pat of ['~/*.md', '/tmp/*.txt']) {
      const res = evaluateFenceHook({ cwd: sandbox, tool_name: 'Glob', tool_input: { pattern: pat } });
      assert.equal(res.code, 2, `Expected Glob block for: ${pat}`);
    }

    // Safe commands must still be allowed (zero false positives)
    const mustAllow = [
      'node --test src/calc.mjs 2>&1',
      'echo warning >&2',
      'cat <<EOF\nhello world\nEOF',
      '(cd src && cat ../CLAUDE.md)',
      'pushd src && cat ../CLAUDE.md && popd && cat CLAUDE.md',
      'cmd //c ver',
    ];
    for (const cmd of mustAllow) {
      const res = evaluateFenceHook({ cwd: sandbox, tool_name: 'Bash', tool_input: { command: cmd } });
      assert.equal(res.code, 0, `Unexpected false positive block for: ${cmd} (${res.stderr || ''})`);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('P2-3, P2-4, P2-5: missing .cmd oracle -> checkError/INCONCLUSIVE, describe() tapNames work, agent timeout -> score 0 (not checkError)', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r3-checks-'));
  let sandboxRoot = null;
  try {
    const proj = initStarterProject(work);
    const cfgPath = proj.configPath;
    const baseCfg = JSON.parse(readFileSync(cfgPath, 'utf8'));
    baseCfg.replicates = 1;
    baseCfg.runner = { preset: 'custom', command: process.execPath, args: ['-e', 'process.exit(0)'], timeoutSec: 20 };

    // P2-3a: explicit {baseDir}/missing.cmd fails at build time
    const missingBaseCmdCfg = structuredClone(baseCfg);
    missingBaseCmdCfg.tasks[0].checks = [
      { id: 'cmd-oracle', type: 'command', command: '{baseDir}/missing-oracle.cmd', args: [], weight: 4 },
    ];
    writeFileSync(cfgPath, JSON.stringify(missingBaseCmdCfg), 'utf8');
    const missingBaseSpec = loadSpec(cfgPath);
    sandboxRoot = missingBaseSpec.sandboxRoot;
    assert.throws(
      () => buildSandboxes(missingBaseSpec, { allowAncestorInstructions: true }),
      /missing oracle command/,
    );

    // P2-3b: bare missing .cmd oracle yields checkError + INCONCLUSIVE (never 0-score PRUNE!)
    const missingBareCfg = structuredClone(baseCfg);
    missingBareCfg.tasks[0].checks = [
      { id: 'bare-cmd', type: 'command', command: 'definitely-missing-oracle-xyz-9999.cmd', args: [], weight: 4 },
    ];
    writeFileSync(cfgPath, JSON.stringify(missingBareCfg), 'utf8');
    const missingBareSpec = loadSpec(cfgPath);
    const bareMap = buildSandboxes(missingBareSpec, { force: true, allowAncestorInstructions: true });
    for (const r of bareMap.runs) {
      writeFileSync(join(missingBareSpec.runsDir, `${r.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'ok' }) + '\n', 'utf8');
    }
    const { scores: bareScores } = await scoreAndBundle(missingBareSpec);
    assert.ok(bareScores.every((s) => Boolean(s.checkError) && s.auto === null));
    assert.equal(buildReport(missingBareSpec).verdicts[0].decision, 'INCONCLUSIVE');

    // P2-4: describe()/it() indented TAP subtests match tapNames accurately (and YAML spoof does not pass)
    const nestedTest = join(work, 'tasks', 't1', 'nested.test.mjs');
    writeFileSync(
      nestedTest,
      [
        "import { describe, it } from 'node:test';",
        "import assert from 'node:assert/strict';",
        "import { join } from 'node:path';",
        "import { pathToFileURL } from 'node:url';",
        "const { sumWithTax } = await import(pathToFileURL(join(process.env.SUT, 'src', 'calc.mjs')).href);",
        "describe('Tax suite', () => {",
        "  it('H1 default tax', () => assert.equal(sumWithTax([{ price: 1000 }]), 1100));",
        "  it('H2 custom tax', () => assert.equal(sumWithTax([{ price: 200 }, { price: 300 }], 0.2), 600));",
        "});",
      ].join('\n') + '\n',
      'utf8',
    );
    const tapCfg = structuredClone(baseCfg);
    tapCfg.tasks[0].checks = [
      {
        id: 'nested-tap',
        type: 'command',
        command: 'node',
        args: ['--test', '--test-reporter=tap', '{baseDir}/tasks/t1/nested.test.mjs'],
        tapNames: ['H1', 'H2'],
        timeoutSec: 2,
        weight: 4,
      },
    ];
    writeFileSync(cfgPath, JSON.stringify(tapCfg), 'utf8');
    const tapSpec = loadSpec(cfgPath);
    const tapMap = buildSandboxes(tapSpec, { force: true, allowAncestorInstructions: true });
    const runA = tapMap.runs.find((r) => r.cond === 'A');
    const runB = tapMap.runs.find((r) => r.cond === 'B');

    // P2-5: Agent A introduces an infinite loop -> MUST score 0 (NOT checkError/INCONCLUSIVE!)
    writeFileSync(
      join(runA.dir, 'src', 'calc.mjs'),
      'export function sumWithTax() { while (true) {} }\n',
      'utf8',
    );
    // Agent B fixes the bug properly -> describe()/it() TAP passes 2/2 -> score 4!
    writeFileSync(
      join(runB.dir, 'src', 'calc.mjs'),
      'export function sumWithTax(items, taxRate = 0.1) { return Math.round(items.reduce((a, x) => a + x.price, 0) * (1 + taxRate)); }\n',
      'utf8',
    );
    for (const r of tapMap.runs) {
      writeFileSync(join(tapSpec.runsDir, `${r.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'done' }) + '\n', 'utf8');
    }
    const { scores: tapScores } = await scoreAndBundle(tapSpec);
    const sA = tapScores.find((s) => s.id === runA.id);
    const sB = tapScores.find((s) => s.id === runB.id);
    assert.equal(sA.checkError, undefined, 'Agent-induced timeout must NOT be classified as checkError');
    assert.equal(sA.auto, 0);
    assert.match(sA.details['nested-tap'], /timeout/);
    assert.equal(sB.auto, 4, `describe()/it() TAP must score 4/4, got ${JSON.stringify(sB)}`);
    assert.equal(sB.details['nested-tap'], '2/2');

    const tapReport = buildReport(tapSpec);
    assert.equal(tapReport.verdicts[0].decision, 'HARMFUL');
    assert.equal(tapReport.verdicts[0].delta, -4);
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});

test('P2-6, P2-7, P3-1, P3-2, P3-4: isolated CODEX_HOME, init --force .gitignore preservation, root oracle/binary hash, nested .git tracking, and rm-runs rebuild', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r3-misc-'));
  let sandboxRoot = null;
  const prevCodexHome = process.env.CODEX_HOME;
  try {
    // P2-7: init --force preserves pre-existing .gitignore entries (.env)
    const expDir = join(work, 'exp');
    mkdirSync(expDir, { recursive: true });
    writeFileSync(join(expDir, '.gitignore'), '.env\ncustom-ignore/\n', 'utf8');
    const proj = initStarterProject(expDir, { force: true });
    const gi = readFileSync(join(expDir, '.gitignore'), 'utf8');
    assert.ok(gi.includes('.env') && gi.includes('custom-ignore/'), 'init --force must preserve existing .gitignore');
    assert.ok(gi.includes('runs/') && gi.includes('judge.json'));

    // P3-1: root oracle importing a local helper + local runner.binary wrapper are hashed
    writeFileSync(join(expDir, 'root-helper.mjs'), 'export const EXPECTED = 1100;\n', 'utf8');
    writeFileSync(join(expDir, 'root-oracle.mjs'), "import { EXPECTED } from './root-helper.mjs'; console.log(EXPECTED);\n", 'utf8');
    const fakeCodexBin = join(expDir, process.platform === 'win32' ? 'fake-codex.cmd' : 'fake-codex.sh');
    const codexInspectOut = join(work, 'codex-env-check.json');
    const fakeCodexJs = join(expDir, 'fake-codex-impl.mjs');
    writeFileSync(
      fakeCodexJs,
      [
        "import { existsSync, writeFileSync } from 'node:fs';",
        "import { join } from 'node:path';",
        "const ch = process.env.CODEX_HOME || '';",
        `writeFileSync(${JSON.stringify(codexInspectOut)}, JSON.stringify({`,
        "  codexHome: ch,",
        "  hasAuth: existsSync(join(ch, 'auth.json')),",
        "  hasAgents: existsSync(join(ch, 'AGENTS.md')),",
        "  hasConfig: existsSync(join(ch, 'config.toml')),",
        "}));",
        "console.log(JSON.stringify({ type: 'item.completed', item: { type: 'agent_message', text: 'codex ok' } }));",
        "console.log(JSON.stringify({ type: 'turn.completed', usage: { input_tokens: 10, output_tokens: 5 } }));",
      ].join('\n') + '\n',
      'utf8',
    );
    if (process.platform === 'win32') {
      writeFileSync(fakeCodexBin, `@echo off\r\n"${process.execPath}" "${fakeCodexJs}" %*\r\n`, 'utf8');
    } else {
      writeFileSync(fakeCodexBin, `#!/bin/sh\n"${process.execPath}" "${fakeCodexJs}" "$@"\n`, { mode: 0o755 });
    }

    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.seed = null; // Random IDs so rebuilding after deleting runs/ produces new IDs!
    cfg.runner = { preset: 'codex', binary: fakeCodexBin, timeoutSec: 20 };
    cfg.tasks[0].checks = [
      { id: 'root-chk', type: 'command', command: 'node', args: ['{baseDir}/root-oracle.mjs'], weight: 2 },
      { id: 'scope-only', type: 'scope-only', allowed: ['src/calc.mjs'], weight: 2 },
    ];
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const h0 = loadSpec(proj.configPath).preregistrationSha256;
    writeFileSync(join(expDir, 'root-helper.mjs'), 'export const EXPECTED = 1200;\n', 'utf8');
    const h1 = loadSpec(proj.configPath).preregistrationSha256;
    assert.notEqual(h1, h0, 'Modifying helper imported by root-level oracle must alter preregistration hash');

    writeFileSync(
      fakeCodexBin,
      process.platform === 'win32'
        ? `@echo off\r\nrem changed\r\n"${process.execPath}" "${fakeCodexJs}" %*\r\n`
        : `#!/bin/sh\n# changed\n"${process.execPath}" "${fakeCodexJs}" "$@"\n`,
      process.platform === 'win32' ? 'utf8' : { mode: 0o755 },
    );
    const h2 = loadSpec(proj.configPath).preregistrationSha256;
    assert.notEqual(h2, h1, 'Modifying local runner.binary wrapper must alter preregistration hash');

    // P2-6: CODEX_HOME isolation strips global AGENTS.md & config.toml while copying auth.json and cleaning up after run
    const fakeHostCodex = join(work, 'host-codex-home');
    mkdirSync(fakeHostCodex, { recursive: true });
    writeFileSync(join(fakeHostCodex, 'AGENTS.md'), 'GLOBAL_LEAK_SENTINEL\n', 'utf8');
    writeFileSync(join(fakeHostCodex, 'config.toml'), 'developer_instructions = "LEAK"\n', 'utf8');
    writeFileSync(join(fakeHostCodex, 'auth.json'), '{"token":"dummy"}\n', 'utf8');
    process.env.CODEX_HOME = fakeHostCodex;

    const isoCheck = createIsolatedCodexHome(join(work, 'tmp-iso'), 'test1');
    assert.equal(existsSync(join(isoCheck, 'auth.json')), true);
    assert.equal(existsSync(join(isoCheck, 'AGENTS.md')), false);
    assert.equal(existsSync(join(isoCheck, 'config.toml')), false);
    rmSync(isoCheck, { recursive: true, force: true });

    const spec = loadSpec(proj.configPath);
    sandboxRoot = spec.sandboxRoot;
    buildSandboxes(spec, { allowAncestorInstructions: true });

    // P3-4: Delete `runs/` completely and rebuild cleanly -> old sandboxes are cleaned via marker -> NO CONTAMINATED false positive!
    rmSync(spec.runsDir, { recursive: true, force: true });
    const mapDoc = buildSandboxes(spec, { allowAncestorInstructions: true });

    const ran = await runAll(spec, { concurrency: 1 });
    assert.equal(ran.length, 2);
    assert.ok(ran.every((r) => r.complete && !r.isError));

    const envCheck = JSON.parse(readFileSync(codexInspectOut, 'utf8'));
    assert.notEqual(envCheck.codexHome, fakeHostCodex, 'Codex run must use isolated CODEX_HOME');
    assert.equal(envCheck.hasAuth, true);
    assert.equal(envCheck.hasAgents, false, 'Global AGENTS.md must NOT be present in isolated CODEX_HOME');
    assert.equal(envCheck.hasConfig, false, 'Global config.toml must NOT be present in isolated CODEX_HOME');
    // Isolated CODEX_HOME directories must be cleaned up immediately after runs finish
    const leftoverCodexHomes = readdirSync(spec.runsDir).filter((n) => n.startsWith('.codex-home-'));
    assert.deepEqual(leftoverCodexHomes, [], 'Isolated .codex-home-* directories must be deleted after runs complete');

    // P3-2: Nested `.git` path (`notes/.git/hidden.txt`) MUST be detected by snapshot/scope-only!
    const runA = mapDoc.runs.find((r) => r.cond === 'A');
    mkdirSync(join(runA.dir, 'notes', '.git'), { recursive: true });
    writeFileSync(join(runA.dir, 'notes', '.git', 'hidden.txt'), 'sneaky\n', 'utf8');

    const { scores } = await scoreAndBundle(spec);
    const sA = scores.find((s) => s.id === runA.id);
    assert.equal(sA.parts['scope-only'], 0, 'Nested notes/.git/hidden.txt must be caught by scope-only');
    assert.match(sA.details['scope-only'], /notes\/\.git\/hidden\.txt/);

    const report = buildReport(spec);
    assert.equal(report.preregistrationIntegrity, 'INTACT', 'Rebuilding after deleting runs/ must NOT trigger false SANDBOX_CONTAMINATED');
  } finally {
    if (prevCodexHome === undefined) delete process.env.CODEX_HOME;
    else process.env.CODEX_HOME = prevCodexHome;
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});
