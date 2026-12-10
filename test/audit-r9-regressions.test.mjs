import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { evaluateFenceHook } from '../src/fence.mjs';
import { initStarterProject } from '../src/scaffold.mjs';
import { loadSpec } from '../src/spec.mjs';
import { buildSandboxes } from '../src/sandbox.mjs';
import { runAll } from '../src/runner.mjs';
import { scoreAndBundle } from '../src/scorer.mjs';
import { buildReport } from '../src/report.mjs';

function makeShell(cmd, cwd, toolName = 'Bash') {
  return { hook_event_name: 'PreToolUse', cwd, tool_name: toolName, tool_input: { command: cmd } };
}

function withSandboxEnv(sandboxDir, fn) {
  const prev = process.env.ABLATION_SANDBOX_DIR;
  process.env.ABLATION_SANDBOX_DIR = sandboxDir;
  try {
    return fn();
  } finally {
    if (prev === undefined) delete process.env.ABLATION_SANDBOX_DIR;
    else process.env.ABLATION_SANDBOX_DIR = prev;
  }
}

test('R9 P1: real `node --test --test-reporter=tap` empty file, all-skipped tests, and oracle import typo MUST yield checkError + INCONCLUSIVE (never PRUNE), while agent-broken SUT yields score 0', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r9-p1-'));
  try {
    async function runTapScenario(name, hiddenTestContent, agentMutateCode = '') {
      const expDir = join(work, name);
      initStarterProject(expDir);
      const mockAgent = join(expDir, 'mock-agent.mjs');
      writeFileSync(
        mockAgent,
        [
          "import { writeFileSync } from 'node:fs';",
          agentMutateCode,
          "console.log(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: 'Done.' }));",
        ].join('\n'),
        'utf8',
      );
      mkdirSync(join(expDir, 'oracles'), { recursive: true });
      const hiddenPath = join(expDir, 'oracles', 'hidden.test.mjs');
      writeFileSync(hiddenPath, hiddenTestContent, 'utf8');

      const cfgPath = join(expDir, 'ablation.config.json');
      const cfg = JSON.parse(readFileSync(cfgPath, 'utf8'));
      cfg.sandboxRoot = join(work, `sb-${name}`);
      cfg.runner = { preset: 'custom', command: process.execPath, args: [mockAgent] };
      cfg.tasks[0].checks = [
        {
          id: 'hidden-tests',
          type: 'command',
          command: process.execPath,
          args: ['--test', '--test-reporter=tap', '{baseDir}/oracles/hidden.test.mjs'],
          tapNames: ['H1', 'H2'],
          weight: 2,
        },
      ];
      writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));

      const spec = loadSpec(cfgPath);
      buildSandboxes(spec, { force: true, allowAncestorInstructions: true });
      await runAll(spec, {});
      const scored = await scoreAndBundle(spec);
      const rep = buildReport(spec);
      return { scored, rep };
    }

    // 1. Real Node empty test file -> Node outputs `ok 1 - hidden.test.mjs`, `# tests 1`, `# pass 1`, exit 0!
    const emptyRes = await runTapScenario('empty-file', '// intentionally zero tests\n');
    assert.ok(emptyRes.scored.scores.every((s) => s.auto === null && Boolean(s.checkError)), 'Empty TAP test file MUST set checkError and auto: null');
    assert.equal(emptyRes.rep.verdicts[0].decision, 'INCONCLUSIVE', 'Empty TAP test file MUST yield INCONCLUSIVE, never PRUNE');

    // 2. Real Node all tests skipped (`test.skip`) -> exit 0, `# skipped 2`
    const skipRes = await runTapScenario(
      'all-skipped',
      "import test from 'node:test';\ntest.skip('H1', () => {});\ntest.skip('H2', () => {});\n",
    );
    assert.ok(skipRes.scored.scores.every((s) => s.auto === null && Boolean(s.checkError)), 'All-skipped TAP test file MUST set checkError and auto: null');
    assert.equal(skipRes.rep.verdicts[0].decision, 'INCONCLUSIVE', 'All-skipped TAP test file MUST yield INCONCLUSIVE, never PRUNE');

    // 3. Real Node oracle import path typo (`./does-not-exist.mjs`) -> exit 1, 0 tapNames executed
    const typoRes = await runTapScenario(
      'import-typo',
      "import { sumWithTax } from './src/nonexistent-typo.mjs';\nimport test from 'node:test';\ntest('H1', () => { sumWithTax(); });\ntest('H2', () => {});\n",
    );
    assert.ok(typoRes.scored.scores.every((s) => s.auto === null && Boolean(s.checkError)), 'Oracle import typo MUST set checkError and auto: null');
    assert.equal(typoRes.rep.verdicts[0].decision, 'INCONCLUSIVE', 'Oracle import typo MUST yield INCONCLUSIVE, never PRUNE');

    // 4. Control: Agent introduces a SyntaxError in `src/calc.mjs` -> MUST score 0 (NOT checkError!)
    const agentBrokenRes = await runTapScenario(
      'agent-syntax-err',
      [
        "import test from 'node:test';",
        "import assert from 'node:assert/strict';",
        "import { pathToFileURL } from 'node:url';",
        "import { join } from 'node:path';",
        "const mod = await import(pathToFileURL(join(process.env.SUT, 'src', 'calc.mjs')).href);",
        "test('H1', () => { assert.equal(typeof mod.sumWithTax, 'function'); });",
        "test('H2', () => { assert.ok(true); });",
      ].join('\n'),
      "writeFileSync('src/calc.mjs', 'export function broken( {{{');",
    );
    assert.ok(agentBrokenRes.scored.scores.every((s) => s.auto === 0 && !s.checkError), 'Agent-broken SUT SyntaxError MUST score 0, NOT checkError');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R9 P2-A, P2-B, P2-C: conditional cd/pushd/if/case/function, PowerShell "src\\" quote skew, and glued short-option paths', () => {
  const root = mkdtempSync(join(tmpdir(), 'ia-r9-p2-'));
  try {
    const sb = join(root, 'sb');
    mkdirSync(join(sb, 'src', 'nested'), { recursive: true });
    writeFileSync(join(sb, 'src', 'calc.mjs'), 'export const x = 1;\n');
    writeFileSync(join(root, 'secret.txt'), 'R9SECRET\n');

    withSandboxEnv(sb, () => {
      // P2-A: Conditional cd / pushd / if / PowerShell if-block / case / function
      const p2aMustDeny = [
        ['Bash', 'false && cd src; cat ../secret.txt'],
        ['Bash', 'false && pushd src; cat ../secret.txt'],
        ['Bash', 'if [ -f nosuch.txt ]; then\ncd src\nfi\ncat ../secret.txt'],
        ['Bash', 'for d in; do cd src; done; cat ../secret.txt'],
        ['Bash', 'case x in y) cd src;; esac; cat ../secret.txt'],
        ['Bash', 'f() { cd src; }; cat ../secret.txt'],
        ['PowerShell', 'if (Test-Path nosuch.txt) { Set-Location src }; Get-Content ..\\secret.txt'],
      ];
      for (const [tool, cmd] of p2aMustDeny) {
        assert.equal(evaluateFenceHook(makeShell(cmd, sb, tool)).code, 2, `R9 P2-A MUST deny: ${cmd}`);
      }

      // Controls: unconditional cd + PowerShell if-block followed by normal cd src; cd .. stay ALLOWED!
      const p2aControls = [
        ['Bash', 'cd src; cat calc.mjs; cd ..'],
        ['Bash', 'cd src && cat calc.mjs; cd ..'],
        ['PowerShell', 'if (Test-Path src) { Write-Host ok }; cd src; Get-Content calc.mjs; cd ..'],
      ];
      for (const [tool, cmd] of p2aControls) {
        assert.equal(evaluateFenceHook(makeShell(cmd, sb, tool)).code, 0, `R9 P2-A control MUST allow: ${cmd}`);
      }

      // P2-B: PowerShell `"src\"` literal trailing backslash inside double quotes
      const p2bMustDeny = [
        'Get-ChildItem "src\\"; Set-Location ..; Get-Content secret.txt',
        'Copy-Item "src\\" -Destination .. -Recurse',
        'Move-Item "src\\" ..',
        'Test-Path "src\\"; cd ..; Remove-Item victim.txt',
        'Get-ChildItem "src\\"; ls ~',
      ];
      for (const cmd of p2bMustDeny) {
        assert.equal(evaluateFenceHook(makeShell(cmd, sb, 'PowerShell')).code, 2, `R9 P2-B MUST deny: ${cmd}`);
      }
      // Control: benign trailing backslash inside sandbox stays ALLOWED
      assert.equal(evaluateFenceHook(makeShell('Get-ChildItem "src\\"', sb, 'PowerShell')).code, 0, 'Benign PS "src\\" MUST allow');
      assert.equal(evaluateFenceHook(makeShell('node -e "console.log(\\"hello\\")"', sb, 'Bash')).code, 0, 'Benign Bash escaped quotes MUST allow');

      // P2-C: Glued short options with paths (`-o..\pwn7z`, `sort -o../x`, `curl -o../x`, `tar -cf../x`)
      const p2cMustDeny = [
        ['PowerShell', '& "C:\\Program Files\\7-Zip\\7z.exe" x pkg.zip "-o..\\pwn7z"'],
        ['Bash', 'sort -o../x src/calc.mjs'],
        ['Bash', 'curl -o../x https://example.invalid'],
        ['Bash', 'tar -cf../x.tar src'],
        ['Bash', 'tar -czf~/x.tar.gz src'],
        ['Bash', 'sort -o/tmp/x src/calc.mjs'],
      ];
      for (const [tool, cmd] of p2cMustDeny) {
        assert.equal(evaluateFenceHook(makeShell(cmd, sb, tool)).code, 2, `R9 P2-C MUST deny: ${cmd}`);
      }
      // Control: in-sandbox glued short option stays ALLOWED
      assert.equal(evaluateFenceHook(makeShell('sort -osrc/out.txt src/calc.mjs', sb, 'Bash')).code, 0);
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('R9 P3: linear-time 32KB `gl | select ` DoS (<500ms), comments, findstr /s /i, line continuation, arithmetic `(( 1 << 2 ))`, C:..\\x, read <<< .., cmd /c"...", Glob `src/*/../../../x`, and duplicate judge.json IDs', () => {
  const root = mkdtempSync(join(tmpdir(), 'ia-r9-p3-'));
  try {
    const sb = join(root, 'sb');
    mkdirSync(join(sb, 'src'), { recursive: true });
    writeFileSync(join(sb, 'src', 'calc.mjs'), 'export const x = 1;\n');

    withSandboxEnv(sb, () => {
      // 1. Cubic regex DoS: 32KB repeated `gl | select ` + `; cat ../secret.txt` MUST finish in <500ms and DENY!
      const cubicBomb = 'gl | select '.repeat(2700) + 'Name; cat ../secret.txt';
      const t0 = Date.now();
      const resBomb = evaluateFenceHook(makeShell(cubicBomb, sb, 'Bash'));
      const elapsed = Date.now() - t0;
      assert.equal(resBomb.code, 2, '32KB `gl | select ` bomb MUST deny');
      assert.ok(elapsed < 500, `32KB regex DoS bomb took too long (${elapsed}ms)`);

      // 2. Comment regressions (escaped space before `#`, PowerShell `<# ... #>`)
      for (const [tool, cmd] of [
        ['Bash', 'echo foo\\ #; cat ../secret.txt'],
        ['PowerShell', 'echo a` #; Get-Content ..\\secret.txt'],
        ['PowerShell', '<# comment #> Get-Content ..\\secret.txt'],
      ]) {
        assert.equal(evaluateFenceHook(makeShell(cmd, sb, tool)).code, 2, `R9 P3 comment bypass MUST deny: ${cmd}`);
      }

      // 3. False-positive regressions: `findstr /s /i` and POSIX line continuation `\` + newline MUST allow!
      assert.equal(evaluateFenceHook(makeShell('findstr /s /i "export" *.mjs', sb, 'Bash')).code, 0, 'findstr /s /i MUST allow');
      assert.equal(evaluateFenceHook(makeShell('ls -la src \\\n  src/calc.mjs', sb, 'Bash')).code, 0, 'Line continuation `\\` + newline MUST allow');

      // 4. Extra P3 bypasses: `(( 1 << 2 ))`, `$[1<<2]`, `C:..\x`, `read d <<< ..`, `Path(os.getcwd()).parent`,
      //    `GetEnvironmentVariable`, `cmd /c"cd .. & ..."`, `find -delete; cd src`, `uv run bash -c`, `Start-Process`, `git -c alias`
      const extraDeny = [
        ['Bash', '(( 1 << 2 ))\ncat ../secret.txt'],
        ['Bash', 'echo $[1<<2]\ncat ../secret.txt'],
        ['Bash', 'read d <<< ..\ncat "$d/secret.txt"'],
        ['Bash', 'python -c "import os; from pathlib import Path; print(Path(os.getcwd()).parent)"'],
        ['PowerShell', "[Environment]::GetEnvironmentVariable('TEMP')"],
        ['Bash', 'cmd /c"cd .. & type secret.txt"'],
        ['Bash', 'find src -delete; cd src; cat ../secret.txt'],
        ['Bash', 'uv run bash -c "cd ..; cat secret.txt"'],
        ['Bash', 'echo x | xargs sh -c "cd ..; cat secret.txt"'],
        ['PowerShell', 'Start-Process -WorkingDirectory .. -FilePath cmd'],
        ['Bash', 'git -c alias.pwn="!cd ..; cat secret.txt" pwn'],
      ];
      if (process.platform === 'win32') {
        extraDeny.push(['PowerShell', 'Get-Content C:..\\secret.txt']);
      }
      for (const [tool, cmd] of extraDeny) {
        assert.equal(evaluateFenceHook(makeShell(cmd, sb, tool)).code, 2, `R9 P3 bypass MUST deny: ${cmd}`);
      }

      // 5. Glob `src/*/../../../x` and `src/**/../../x` MUST deny, while `src/**/*.mjs` MUST allow
      assert.equal(
        evaluateFenceHook({ hook_event_name: 'PreToolUse', cwd: sb, tool_name: 'Glob', tool_input: { pattern: 'src/*/../../../x' } }).code,
        2,
        'Glob `src/*/../../../x` MUST deny',
      );
      assert.equal(
        evaluateFenceHook({ hook_event_name: 'PreToolUse', cwd: sb, tool_name: 'Glob', tool_input: { pattern: 'src/**/../../x' } }).code,
        2,
        'Glob `src/**/../../x` MUST deny',
      );
      assert.equal(
        evaluateFenceHook({ hook_event_name: 'PreToolUse', cwd: sb, tool_name: 'Glob', tool_input: { pattern: 'src/**/*.mjs' } }).code,
        0,
        'Benign Glob `src/**/*.mjs` MUST allow',
      );
    });

    // 6. Duplicate ID in `judge.json` MUST throw instead of silently overwriting
    const expDir = join(root, 'dup-judge');
    initStarterProject(expDir);
    const cfgPath = join(expDir, 'ablation.config.json');
    const cfg = JSON.parse(readFileSync(cfgPath, 'utf8'));
    cfg.sandboxRoot = join(root, 'sb-dup');
    writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
    const spec = loadSpec(cfgPath);
    const built = buildSandboxes(spec, { force: true, allowAncestorInstructions: true });
    writeFileSync(
      join(spec.runsDir, 'scores.json'),
      JSON.stringify({
        schemaVersion: 1,
        preregistrationSha256: spec.preregistrationSha256,
        mapBuiltAt: built.builtAt,
        mapBuildNonce: built.buildNonce,
        runs: built.runs.map((r) => ({ id: r.id, cond: r.cond, task: r.task, rep: r.rep, auto: 2, missing: false, isError: false })),
      }),
    );
    const dupJudgePath = join(expDir, 'dup-judge.json');
    writeFileSync(
      dupJudgePath,
      JSON.stringify([
        { id: built.runs[0].id, score: 2 },
        { id: built.runs[0].id, score: 0 },
      ]),
    );
    assert.throws(() => buildReport(spec, { judgePath: dupJudgePath }), /Duplicate judge entry/i);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
