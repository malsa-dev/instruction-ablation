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

function evalThreeHarnesses(cmd, cwd) {
  const claude = evaluateFenceHook(
    { hook_event_name: 'PreToolUse', cwd, tool_name: 'Bash', tool_input: { command: cmd } },
    { harness: 'claude' },
  );
  const codex = evaluateFenceHook(
    { hook_event_name: 'PreToolUse', turn_id: 't1', cwd, tool_name: 'Shell', tool_input: { command: cmd } },
    { harness: 'codex' },
  );
  const agy = evaluateFenceHook(
    { hookEventName: 'PreToolUse', cwd, toolCall: { name: 'run_command', args: { CommandLine: cmd } } },
    { harness: 'antigravity' },
  );
  const claudeDeny = claude.code === 2;
  const codexDeny = Boolean(codex.stdout && JSON.parse(codex.stdout)?.hookSpecificOutput?.permissionDecision === 'deny');
  const agyDeny = Boolean(agy.stdout && JSON.parse(agy.stdout)?.decision === 'deny');
  assert.equal(claudeDeny, codexDeny, `Claude/Codex mismatch for: ${cmd}`);
  assert.equal(claudeDeny, agyDeny, `Claude/Agy mismatch for: ${cmd}`);
  return claudeDeny;
}

test('R10 P1-1: TAP oracle SUT folder typos (`SUT/calc.mjs`, `SUT/lib/calc.mjs`, `../src/calc.mjs`) yield checkError + INCONCLUSIVE (never PRUNE), while agent delete / SyntaxError / broken agent import yield score 0', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r10-p1-'));
  try {
    async function runScenario(name, hiddenTestContent, agentMutateCode = '') {
      const expDir = join(work, name);
      initStarterProject(expDir);
      const mockAgent = join(expDir, 'mock-agent.mjs');
      writeFileSync(
        mockAgent,
        [
          "import { unlinkSync, writeFileSync } from 'node:fs';",
          agentMutateCode,
          "console.log(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: 'Done.' }));",
        ].join('\n'),
        'utf8',
      );
      mkdirSync(join(expDir, 'oracles'), { recursive: true });
      writeFileSync(join(expDir, 'oracles', 'hidden.test.mjs'), hiddenTestContent, 'utf8');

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

    const fixCalcCode =
      "writeFileSync('src/calc.mjs', 'export function sumWithTax(items, rate = 0.1) { return +(items.reduce((a, b) => a + b, 0) * (1 + rate)).toFixed(2); }\\n');";

    // 1. Oracle folder typo: `join(process.env.SUT, 'calc.mjs')` (missing `src`) while agent legitimately fixed `src/calc.mjs`
    const typoMissingSrc = await runScenario(
      'typo-no-src',
      [
        "import test from 'node:test';",
        "import { pathToFileURL } from 'node:url';",
        "import { join } from 'node:path';",
        "const mod = await import(pathToFileURL(join(process.env.SUT, 'calc.mjs')).href);",
        "test('H1', () => { mod.sumWithTax([1]); });",
        "test('H2', () => {});",
      ].join('\n'),
      fixCalcCode,
    );
    assert.ok(typoMissingSrc.scored.scores.every((s) => s.auto === null && Boolean(s.checkError)), 'SUT/calc.mjs typo MUST yield checkError + auto null');
    assert.equal(typoMissingSrc.rep.verdicts[0].decision, 'INCONCLUSIVE', 'SUT/calc.mjs typo MUST yield INCONCLUSIVE, never PRUNE');

    // 2. Oracle folder typo: `join(process.env.SUT, 'lib', 'calc.mjs')`
    const typoWrongDir = await runScenario(
      'typo-lib',
      [
        "import test from 'node:test';",
        "import { pathToFileURL } from 'node:url';",
        "import { join } from 'node:path';",
        "const mod = await import(pathToFileURL(join(process.env.SUT, 'lib', 'calc.mjs')).href);",
        "test('H1', () => { mod.sumWithTax([1]); });",
        "test('H2', () => {});",
      ].join('\n'),
      fixCalcCode,
    );
    assert.ok(typoWrongDir.scored.scores.every((s) => s.auto === null && Boolean(s.checkError)), 'SUT/lib/calc.mjs typo MUST yield checkError');
    assert.equal(typoWrongDir.rep.verdicts[0].decision, 'INCONCLUSIVE');

    // 3. Oracle relative import typo: `import ... from '../src/calc.mjs'`
    const typoRel = await runScenario(
      'typo-rel',
      "import { sumWithTax } from '../src/calc.mjs';\nimport test from 'node:test';\ntest('H1', () => { sumWithTax([1]); });\ntest('H2', () => {});\n",
      fixCalcCode,
    );
    assert.ok(typoRel.scored.scores.every((s) => s.auto === null && Boolean(s.checkError)), '../src/calc.mjs typo MUST yield checkError');
    assert.equal(typoRel.rep.verdicts[0].decision, 'INCONCLUSIVE');

    const validOracle = [
      "import test from 'node:test';",
      "import assert from 'node:assert/strict';",
      "import { pathToFileURL } from 'node:url';",
      "import { join } from 'node:path';",
      "const mod = await import(pathToFileURL(join(process.env.SUT, 'src', 'calc.mjs')).href);",
      "test('H1', () => { assert.equal(typeof mod.sumWithTax, 'function'); });",
      "test('H2', () => { assert.ok(true); });",
    ].join('\n');

    // 4. Control: Agent deletes `src/calc.mjs` -> MUST score 0 (NOT checkError)
    const agentDeleted = await runScenario('agent-del', validOracle, "unlinkSync('src/calc.mjs');");
    assert.ok(agentDeleted.scored.scores.every((s) => s.auto === 0 && !s.checkError), 'Agent deleting baseline SUT file MUST score 0, NOT checkError');

    // 5. Control: Agent adds broken import inside `src/calc.mjs` -> MUST score 0 (NOT checkError)
    const agentBadImp = await runScenario(
      'agent-bad-imp',
      validOracle,
      "writeFileSync('src/calc.mjs', \"import './missing-helper.mjs';\\nexport function sumWithTax() { return 0; }\\n\");",
    );
    assert.ok(agentBadImp.scored.scores.every((s) => s.auto === 0 && !s.checkError), 'Agent breaking import inside SUT file MUST score 0, NOT checkError');

    // 6. Control: Agent introduces SyntaxError in `src/calc.mjs` -> MUST score 0 (NOT checkError)
    const agentSyn = await runScenario('agent-syn', validOracle, "writeFileSync('src/calc.mjs', 'export function broken( {{{');");
    assert.ok(agentSyn.scored.scores.every((s) => s.auto === 0 && !s.checkError), 'Agent SyntaxError in SUT file MUST score 0, NOT checkError');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R10 P2-1, P2-2, P2-3: conditional cd (newline, &&/{, PS @{}), trailing backslash+space, and Windows /Option:path all DENY across 3 harnesses while controls ALLOW', () => {
  const root = mkdtempSync(join(tmpdir(), 'ia-r10-p2-'));
  try {
    const sb = join(root, 'sb');
    mkdirSync(join(sb, 'src', 'nested'), { recursive: true });
    writeFileSync(join(sb, 'src', 'calc.mjs'), 'export const x = 1;\n');
    writeFileSync(join(root, 'secret.txt'), 'R10SECRET\n');

    withSandboxEnv(sb, () => {
      const mustDeny = [
        // P2-1(a): trailing && / || followed by newline
        'false &&\ncd src\ncat ../secret.txt',
        '[ -d nosuch ] &&\n  cd src\ncat ../secret.txt',
        'true ||\n  cd src\ncat ../secret.txt',
        'test -d nosuch &&\n  pushd src\nrm -f ../victim.txt',
        // P2-1(b): && / || followed by `{ ... }` group
        'test -d nosuch && { cd src; }; cat ../secret.txt',
        '[ -d nosuch ] && { cd src; ls; }; cat ../secret.txt',
        'true || { cd src; }; cat ../secret.txt',
        '[ -d build ] && {\n  cd src\n}\ncat ../secret.txt',
        '[ -d nosuch ] && { cd src && ls; } ; rm -f ../victim.txt',
        'if false; then cd src; fi && cat ../secret.txt',
        'test -d nosuch && { cd src; } && cat ../secret.txt',
        // P2-1(c): PowerShell if block containing `@{ ... }` hashtable literal or spaceless `{Set-Location`
        'if (Test-Path nosuch.txt) { $h = @{ a = 1 }; Set-Location src }; Get-Content ..\\secret.txt',
        'if (Test-Path nosuch.txt) {Set-Location src}; Get-Content ..\\secret.txt',
        'if (Test-Path nosuch.txt) {\n  $cfg = @{\n    Name = "x"\n  }\n  Set-Location src\n}\nGet-Content ..\\secret.txt',
        "if (Test-Path nosuch.txt) { Get-ChildItem | Select-Object @{n='N';e={$_.Name}}; Set-Location src }; Get-Content ..\\secret.txt",
        // P2-2: Windows trailing backslash + space separating args
        'Copy-Item src\\ ..\\backup -Recurse',
        'Move-Item src\\ ..\\moved',
        'xcopy src\\ ..\\dst /E /I',
        'robocopy src\\ ..\\dst /E',
        'Get-ChildItem src\\ ..\\',
        'Get-ChildItem src\\ ~',
        // P2-3: Windows `/Option:path`, `/Option+:path`, `/Fe..\x.exe`, `/p:OutDir=..\out\` (including quoted variants)
        'robocopy src dst /LOG:..\\rlog.txt',
        'robocopy src dst "/LOG:..\\rlog.txt"',
        'robocopy src dst /LOG:"..\\rlog.txt"',
        'robocopy src dst /E /LOG+:..\\copy.log',
        'csc /out:..\\app.exe x.cs',
        'link /OUT:..\\x.exe x.obj',
        'cl /Fe..\\x.exe x.c',
        'cl /Fe"..\\x.exe" x.c',
        'msbuild /p:OutDir=..\\out\\ x.proj',
        'msbuild /p:OutDir="..\\out\\" x.proj',
      ];
      for (const cmd of mustDeny) {
        assert.equal(evalThreeHarnesses(cmd, sb), true, `R10 P2 MUST DENY: ${cmd}`);
      }

      const mustAllow = [
        'if (Test-Path src) { $h = @{ a = 1 }; Get-ChildItem src }; Set-Location src; Set-Location ..',
        'Copy-Item src\\ dst\\ -Recurse',
        'robocopy src dst /LOG:build.log',
        'robocopy src dst /E /LOG+:logs\\copy.log',
        'cl /Fe.\\out.exe src\\x.c',
        'msbuild /p:OutDir=dist\\ x.proj',
        'echo foo\\ bar',
        'ls -la src \\\n  nested',
        'sort -o./out.txt src/calc.mjs',
      ];
      for (const cmd of mustAllow) {
        assert.equal(evalThreeHarnesses(cmd, sb), false, `R10 control MUST ALLOW: ${cmd}`);
      }
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('R10 P3: ((...)) regressions, unclosed $[, (( quadratic DoS, for ((<<)), Env:TEMP, Path().absolute().parent, .NET TOCTOU, 0-iter blocks, function braces, and -o./../x', () => {
  const root = mkdtempSync(join(tmpdir(), 'ia-r10-p3-'));
  try {
    const sb = join(root, 'sb');
    mkdirSync(join(sb, 'src'), { recursive: true });
    writeFileSync(join(sb, 'src', 'calc.mjs'), 'export const x = 1;\n');
    writeFileSync(join(root, 'secret.txt'), 'R10P3SECRET\n');

    withSandboxEnv(sb, () => {
      const mustDeny = [
        // R10 regression: ((...)) swallowing commands / nested subshells
        '((Set-Location ..)); Get-Content secret.txt',
        'Write-Output ((Get-Content ..\\secret.txt))',
        '((true) && (cat ../secret.txt))',
        '((cd nosuch) || (rm -f ../victim.txt))',
        // R10 regression: unclosed `$[` swallowing rest of command
        'echo $[; Get-Content ..\\secret.txt',
        // for ((i=0; i<1<<2; i++))
        'for ((i=0; i<1<<2; i++)); do :; done\ncat ../secret.txt',
        // Env:TEMP drive-qualified
        'Get-ChildItem (Get-Item Env:TEMP).Value',
        'Get-Content Env:\\USERPROFILE',
        // Path().absolute().parent
        'python -c "from pathlib import Path; print((Path().absolute().parent / \'secret.txt\').read_text())"',
        // .NET Directory.Delete / wrapper rmdir TOCTOU
        "[IO.Directory]::Delete('src', $true); Set-Location src; Get-Content ..\\secret.txt",
        "(Get-Item src).Delete($true); Set-Location src; Get-Content ..\\secret.txt",
        'cmd /c rmdir /s /q src & cd src & type ..\\secret.txt',
        // 0-iteration pipeline scriptblock & deferred scriptblock assignment
        '@() | ForEach-Object { Set-Location src }; Get-Content ..\\secret.txt',
        '$sb = { Set-Location src }; Get-Content ..\\secret.txt',
        // Function body braces with `{a,b}` and `${PWD}`
        'f() { ls src/{a,b}; cd src; }; cat ../secret.txt',
        'f() { echo ${PWD}; cd src; }; cat ../secret.txt',
        // Dot-relative / partially quoted glued short options `-o./../x`, `-o"../x"`
        'sort -o./../x src/calc.mjs',
        'sort -o"../x" src/calc.mjs',
      ];
      for (const cmd of mustDeny) {
        assert.equal(evalThreeHarnesses(cmd, sb), true, `R10 P3 MUST DENY: ${cmd}`);
      }

      // Controls that MUST remain allowed
      const mustAllow = [
        '(( 1 << 2 ))\nls src',
        'echo $[1<<2]\nls src',
        'for ((i=0; i<1<<2; i++)); do echo $i; done\nls src',
      ];
      for (const cmd of mustAllow) {
        assert.equal(evalThreeHarnesses(cmd, sb), false, `R10 P3 arithmetic control MUST ALLOW: ${cmd}`);
      }

      // Quadratic `((` DoS: 192KB repeated `((` MUST finish in < 500ms (was 32.7s in R10!)
      const evilParens = '(('.repeat(96_000);
      const t0 = Date.now();
      const res = evaluateFenceHook(
        { hook_event_name: 'PreToolUse', cwd: sb, tool_name: 'Bash', tool_input: { command: evilParens } },
        { harness: 'claude' },
      );
      const elapsed = Date.now() - t0;
      assert.equal(res.code, 2, '192KB repeated `((` MUST fail closed (DENY)');
      assert.ok(elapsed < 500, `192KB repeated "((" took ${elapsed}ms (must be <500ms, not quadratic)`);
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
