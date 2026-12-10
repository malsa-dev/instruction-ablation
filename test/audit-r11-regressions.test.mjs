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

test('R11 P1: TAP oracle import typos inside before(), describe()+before(), or test() body yield checkError + INCONCLUSIVE (never PRUNE), while agent-broken SUT yields score 0', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r11-p1-'));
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

    // 1. Typo inside top-level `before()` hook
    const beforeTypo = await runScenario(
      'before-typo',
      [
        "import test, { before } from 'node:test';",
        "import { pathToFileURL } from 'node:url';",
        "import { join } from 'node:path';",
        'let mod;',
        "before(async () => { mod = await import(pathToFileURL(join(process.env.SUT, 'calc.mjs')).href); });",
        "test('H1', () => { mod.sumWithTax([1]); });",
        "test('H2', () => {});",
      ].join('\n'),
      fixCalcCode,
    );
    assert.ok(beforeTypo.scored.scores.every((s) => s.auto === null && Boolean(s.checkError)), 'before() typo MUST yield checkError + auto null');
    assert.equal(beforeTypo.rep.verdicts[0].decision, 'INCONCLUSIVE', 'before() typo MUST yield INCONCLUSIVE, never PRUNE');

    // 2. Typo inside `describe()` -> `before()` hook (`lib/calc.mjs`)
    const descBeforeTypo = await runScenario(
      'desc-before-typo',
      [
        "import test, { describe, before } from 'node:test';",
        "import { pathToFileURL } from 'node:url';",
        "import { join } from 'node:path';",
        "describe('suite', () => {",
        '  let mod;',
        "  before(async () => { mod = await import(pathToFileURL(join(process.env.SUT, 'lib', 'calc.mjs')).href); });",
        "  test('H1', () => { mod.sumWithTax([1]); });",
        "  test('H2', () => {});",
        '});',
      ].join('\n'),
      fixCalcCode,
    );
    assert.ok(descBeforeTypo.scored.scores.every((s) => s.auto === null && Boolean(s.checkError)), 'describe/before typo MUST yield checkError');
    assert.equal(descBeforeTypo.rep.verdicts[0].decision, 'INCONCLUSIVE');

    // 3. Typo inside `test()` body
    const bodyTypo = await runScenario(
      'body-typo',
      [
        "import test from 'node:test';",
        "import { pathToFileURL } from 'node:url';",
        "import { join } from 'node:path';",
        "test('H1', async () => { const mod = await import(pathToFileURL(join(process.env.SUT, 'calc.mjs')).href); mod.sumWithTax([1]); });",
        "test('H2', () => {});",
      ].join('\n'),
      fixCalcCode,
    );
    assert.ok(bodyTypo.scored.scores.every((s) => s.auto === null && Boolean(s.checkError)), 'test() body typo MUST yield checkError');
    assert.equal(bodyTypo.rep.verdicts[0].decision, 'INCONCLUSIVE');

    // 4. Control: valid `before()` oracle + agent deletes `src/calc.mjs` -> MUST score 0 (NOT checkError)
    const validBeforeOracle = [
      "import test, { before } from 'node:test';",
      "import assert from 'node:assert/strict';",
      "import { pathToFileURL } from 'node:url';",
      "import { join } from 'node:path';",
      'let mod;',
      "before(async () => { mod = await import(pathToFileURL(join(process.env.SUT, 'src', 'calc.mjs')).href); });",
      "test('H1', () => { assert.equal(typeof mod.sumWithTax, 'function'); });",
      "test('H2', () => { assert.ok(true); });",
    ].join('\n');
    const agentDel = await runScenario('before-agent-del', validBeforeOracle, "unlinkSync('src/calc.mjs');");
    assert.ok(agentDel.scored.scores.every((s) => s.auto === 0 && !s.checkError), 'Agent deleting SUT file in before() oracle MUST score 0');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R11 P2 & P3: background & + newline, } &, empty-element braces {.,}, $(( DoS, piped/WhatIf/block cd, line-cont, fsMutated, and zero natural-command FPs', () => {
  const root = mkdtempSync(join(tmpdir(), 'ia-r11-p2-'));
  try {
    const sb = join(root, 'sb');
    mkdirSync(join(sb, 'src'), { recursive: true });
    writeFileSync(join(sb, 'src', 'calc.mjs'), 'export const x = 1;\n');
    writeFileSync(join(sb, 'pkg.txt'), 'ok\n');
    writeFileSync(join(root, 'secret.txt'), 'R11SECRET\n');

    withSandboxEnv(sb, () => {
      const mustDeny = [
        // P2: background `&` with newline and `} &`
        'cd src && npm start &\nsleep 2\ncat ../secret.txt',
        'cd src && npm start &\ncat ../secret.txt',
        '{ cd src; } & cat ../secret.txt',
        '{ cd src; echo ok; } &\ncat ../secret.txt',
        // P3 regression: empty-element brace expansion `{.,}./secret.txt`
        'cat {.,}./secret.txt',
        'rm -f {.,}./victim.txt',
        'cat {,.}./secret.txt',
        // P3 crafted bypasses: piped cd, standalone PS scriptblock, unbalanced braces, -WhatIf, mid-word line-cont, rimraf/robocopy /MOVE
        'cd src | cat; cat ../secret.txt',
        'echo a | cd src; cat ../secret.txt',
        '$false | Set-Location src; Get-Content ..\\secret.txt',
        '{ Set-Location src }; Get-Content ..\\secret.txt',
        '{ echo }; cd src; }; cat ../secret.txt',
        'Set-Location src -WhatIf; Get-Content ..\\secret.txt',
        'Set-Location -WhatIf src; Get-Content ..\\secret.txt',
        'cat .\\\n./secret.txt',
        'npx rimraf src; cd src; cat ../secret.txt',
        'robocopy src dst /MOVE; Set-Location src; Get-Content ..\\secret.txt',
      ];
      for (const cmd of mustDeny) {
        assert.equal(evalThreeHarnesses(cmd, sb), true, `R11 MUST DENY: ${cmd}`);
      }

      // Natural command controls that MUST remain allowed
      const mustAllow = [
        'find . -exec cat {} \\;',
        'msbuild app.sln /m',
        'cl src\\main.c /c',
        'cd src && npm test 2>&1 | tee ../test.log',
        'Set-Location src; gci | select Name; gc ..\\pkg.txt',
        'echo "${HOME_DIR:-fallback}"',
        'echo ${HOME_DIR}',
      ];
      for (const cmd of mustAllow) {
        assert.equal(evalThreeHarnesses(cmd, sb), false, `R11 natural control MUST ALLOW: ${cmd}`);
      }

      // P3 `$((` DoS inside comment: 256KB MUST fail closed in < 500ms (was 32.5s!)
      const evilSub = `# ${'$(('.repeat(86_000)}`;
      const t0 = Date.now();
      const res = evaluateFenceHook(
        { hook_event_name: 'PreToolUse', cwd: sb, tool_name: 'Bash', tool_input: { command: evilSub } },
        { harness: 'claude' },
      );
      const elapsed = Date.now() - t0;
      assert.equal(res.code, 2, '256KB repeated `$((` MUST fail closed (DENY)');
      assert.ok(elapsed < 500, `256KB repeated "$((" took ${elapsed}ms (must be <500ms)`);
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
