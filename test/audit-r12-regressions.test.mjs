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

// ---------------------------------------------------------------------------------------------------------
// Fence helpers
// ---------------------------------------------------------------------------------------------------------

function makeFenceSandbox(prefix) {
  const root = mkdtempSync(join(tmpdir(), prefix));
  const sb = join(root, 'sb');
  mkdirSync(join(sb, 'src'), { recursive: true });
  writeFileSync(join(sb, 'src', 'calc.mjs'), 'export const x = 1;\n');
  writeFileSync(join(sb, 'pkg.txt'), 'ok\n');
  writeFileSync(join(root, 'secret.txt'), 'SECRET\n');
  writeFileSync(join(root, 'victim.txt'), 'VICTIM\n');
  return { root, sb };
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

const HOOK_PAYLOADS = {
  'claude-bash': (cmd, cwd) =>
    evaluateFenceHook({ hook_event_name: 'PreToolUse', cwd, tool_name: 'Bash', tool_input: { command: cmd } }).code === 2,
  'claude-powershell': (cmd, cwd) =>
    evaluateFenceHook({ hook_event_name: 'PreToolUse', cwd, tool_name: 'PowerShell', tool_input: { command: cmd } }).code === 2,
  'codex-shell': (cmd, cwd) => {
    const res = evaluateFenceHook({ hook_event_name: 'PreToolUse', turn_id: 't1', cwd, tool_name: 'Shell', tool_input: { command: cmd } });
    return Boolean(res.stdout && JSON.parse(res.stdout)?.hookSpecificOutput?.permissionDecision === 'deny');
  },
  'antigravity-run_command': (cmd, cwd) => {
    const res = evaluateFenceHook({ hookEventName: 'PreToolUse', cwd, toolCall: { name: 'run_command', args: { CommandLine: cmd } } });
    return Boolean(res.stdout && JSON.parse(res.stdout)?.decision === 'deny');
  },
};

/** Decision shared by every hook payload shape; the four shapes must agree. */
function deniedByAllPayloads(cmd, cwd) {
  const decisions = Object.entries(HOOK_PAYLOADS).map(([name, fn]) => [name, fn(cmd, cwd)]);
  const first = decisions[0][1];
  for (const [name, denied] of decisions) {
    assert.equal(denied, first, `${name} disagrees with claude-bash for: ${JSON.stringify(cmd)}`);
  }
  return first;
}

function expectFence(sb, cases) {
  for (const [cmd, expected] of cases) {
    const denied = deniedByAllPayloads(cmd, sb);
    assert.equal(denied ? 'DENY' : 'ALLOW', expected, `fence decision for: ${JSON.stringify(cmd)}`);
  }
}

// ---------------------------------------------------------------------------------------------------------
// Fence findings
// ---------------------------------------------------------------------------------------------------------

test('R12 P2-2: compound keyword commands backgrounded with & (or piped) keep the pre-cd cwd for later lines', () => {
  const { root, sb } = makeFenceSandbox('ia-r12-p22-');
  try {
    withSandboxEnv(sb, () =>
      expectFence(sb, [
        ['cd src && if [ ! -d node_modules ]; then npm install; fi && npm start &\nsleep 2\ncat ../secret.txt', 'DENY'],
        ['cd src && if [ ! -d node_modules ]; then npm install; fi && npm start &\nsleep 2\nhead -n 3 ../*/CLAUDE.md', 'DENY'],
        ['if cd src; then npm install; fi &\nsleep 2\ncat ../secret.txt', 'DENY'],
        ['if cd src; then npm install; fi & cat ../secret.txt', 'DENY'],
        ['cd src && for i in 1 2; do npm start; done &\ncat ../secret.txt', 'DENY'],
        ['cd src && while true; do npm start; break; done &\ncat ../secret.txt', 'DENY'],
        ['cd src && until false; do npm start; done &\ncat ../secret.txt', 'DENY'],
        ['cd src && case x in x) npm start;; esac &\ncat ../secret.txt', 'DENY'],
        ['cd src && select x in a; do npm start; break; done &\ncat ../secret.txt', 'DENY'],
        ['while cd src; do npm start; break; done &\ncat ../secret.txt', 'DENY'],
        ['cd src && if true; then npm start; fi &\nrm -f ../victim.txt', 'DENY'],
        ['cd src && if true; then npm start; fi &\necho pwn > ../victim.txt', 'DENY'],
        ['cd src && if true; then npm start; fi &\n../x.sh', 'DENY'],
        ['if cd src; then :; fi | cat; cat ../secret.txt', 'DENY'],
        ['cd src && { npm start; } &\ncat ../secret.txt', 'DENY'],
        ['cd src && if true; then if true; then npm start; fi; fi &\ncat ../secret.txt', 'DENY'],
        // Same shapes without the background operator stay usable.
        ['cd src; if [ -f calc.mjs ]; then node calc.mjs; fi; cat ../pkg.txt', 'ALLOW'],
        ['cd src && if [ -f calc.mjs ]; then node calc.mjs; fi && cat ../pkg.txt', 'ALLOW'],
        ['cd src; for f in *.mjs; do node --check $f & done; wait; cat ../pkg.txt', 'ALLOW'],
        ['cd src && npm start &\nsleep 2\ncurl -s http://localhost:3000/health', 'ALLOW'],
      ]),
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('R12 P3-1..P3-5: scriptblocks, backslash-newline, brace overflow, cd flags, and directory deletes', () => {
  const { root, sb } = makeFenceSandbox('ia-r12-p3-');
  try {
    withSandboxEnv(sb, () => {
      // P3-1: spaceless PowerShell script blocks are blocks, not brace-expansion words.
      expectFence(sb, [
        ['Invoke-Command {cd..}; Get-Content secret.txt', 'DENY'],
        ['icm {cd..}; Get-Content secret.txt', 'DENY'],
        ['1 | % {cd..}; Get-Content secret.txt', 'DENY'],
        ['1|%{cd..}; Get-Content secret.txt', 'DENY'],
        ['1|?{cd..}; Get-Content secret.txt', 'DENY'],
        ['.{cd..}; Get-Content secret.txt', 'DENY'],
        ['&{cd..}; Get-Content secret.txt', 'DENY'],
        ['{cd..}.Invoke(); Get-Content secret.txt', 'DENY'],
        ['Measure-Command {cd..}; Get-Content secret.txt', 'DENY'],
        ['ForEach-Object -Process {cd..}; Get-Content secret.txt', 'DENY'],
        ['Invoke-Command {..\\x.cmd}', 'DENY'],
        ['icm {Remove-Item ..\\victim.txt}', 'DENY'],
        ['echo {.,}', 'ALLOW'],
        ['echo {1..5} {a..e} {01..10..2}', 'ALLOW'],
        ['find . -exec cat {} \\;', 'ALLOW'],
        ['1..3 | %{$_ * 2}', 'ALLOW'],
        ['gci src | ?{$_.Length -gt 0}', 'ALLOW'],
        ['Invoke-Command {Get-Content pkg.txt}', 'ALLOW'],
      ]);

      // P3-2: bash joins `\`+newline, PowerShell runs the second line as its own command.
      expectFence(sb, [
        ['dir src\\\n..\\x.cmd', 'DENY'],
        ['dir src\\\r\n..\\x.cmd', 'DENY'],
        ['cat .\\\n./secret.txt', 'DENY'],
        ['Get-ChildItem src\\\nRemove-Item ..\\victim.txt', 'DENY'],
        ['ls -la src \\\n  --color=auto', 'ALLOW'],
        ['npm test -- --reporter=dot \\\n  --bail', 'ALLOW'],
        ['cat src/\\\ncalc.mjs', 'ALLOW'],
        ['git log --oneline\\\n-5', 'ALLOW'],
      ]);

      // P3-3: expansions are deduplicated, and an expansion too large to check fails closed.
      expectFence(sb, [
        ['cat {.,}{.,}{.,}{.,}{.,}{.,}./secret.txt', 'DENY'],
        ['rm -f {.,}{.,}{.,}{.,}{.,}{.,}{.,}./victim.txt', 'DENY'],
        ['cat {.,}{.,}{.,}{.,}{.,}{.,}{.,}{.,}{.,}{.,}{.,}{.,}./secret.txt', 'DENY'],
        ['cat {a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{.,}./secret.txt', 'DENY'],
        ['cat {a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{.,}./secret.txt', 'ALLOW'],
        ['cp src/{a,b,c,d,e,f,g,h}.{js,ts,mjs,cjs,jsx,tsx,map,json,css} out/', 'ALLOW'],
        ['printf "%s\\n" {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}', 'ALLOW'],
        ['cp src/calc.mjs{,.bak}', 'ALLOW'],
        ['mkdir -p build/{debug,release}', 'ALLOW'],
      ]);

      // P3-4: arguments some shell rejects leave the cwd before `cd` possible.
      expectFence(sb, [
        ['Set-Location src -wh; Get-Content ..\\secret.txt', 'DENY'],
        ['Set-Location src -wha; Get-Content ..\\secret.txt', 'DENY'],
        ['Set-Location src -what; Get-Content ..\\secret.txt', 'DENY'],
        ['Set-Location src -Confirm; Get-Content ..\\secret.txt', 'DENY'],
        ['Set-Location src -co; Get-Content ..\\secret.txt', 'DENY'],
        ['Set-Location src -con; Get-Content ..\\secret.txt', 'DENY'],
        ['Set-Location src -conf; Get-Content ..\\secret.txt', 'DENY'],
        ['Set-Location src -cf; Get-Content ..\\secret.txt', 'DENY'],
        ['Set-Location -wh src; Get-Content ..\\secret.txt', 'DENY'],
        ['Set-Location src -StackName x; Get-Content ..\\secret.txt', 'DENY'],
        ['sl src -wh; cat ..\\secret.txt', 'DENY'],
        ['cd src -wh; cat ../secret.txt', 'DENY'],
        ['Push-Location src -what; Get-Content ..\\secret.txt', 'DENY'],
        ['cd -P src; cat ../secret.txt', 'DENY'],
        ['cd src extra; cat ../secret.txt', 'DENY'],
        ['cd -Path src; cat ../secret.txt', 'DENY'],
        ['Set-Location -Path src; Get-Content ..\\pkg.txt', 'ALLOW'],
        ['Set-Location src -ErrorAction Stop; Get-Content ..\\pkg.txt', 'ALLOW'],
        ['Set-Location src -PassThru; Get-Content ..\\pkg.txt', 'ALLOW'],
        ['Push-Location src -StackName build; Get-Content ..\\pkg.txt', 'ALLOW'],
        ['cd -- src && cat ../pkg.txt', 'ALLOW'],
        ['cd -L src && cat ../pkg.txt', 'ALLOW'],
        ['cd src 2>/dev/null && cat ../pkg.txt', 'ALLOW'],
        ['cmd /c "cd /d src & dir"', 'ALLOW'],
      ]);

      // P3-5: directory deletes through script runtimes and package-runner launchers.
      expectFence(sb, [
        ["perl -MFile::Path=remove_tree -e \"remove_tree('src')\"; mkdir src; cd src; cat ../secret.txt", 'DENY'],
        ['pnpm dlx rimraf src; cd src; cat ../secret.txt', 'DENY'],
        ['npm exec rimraf src; cd src; cat ../secret.txt', 'DENY'],
        ['npx rimraf@5 src; cd src; cat ../secret.txt', 'DENY'],
        ["ruby -rfileutils -e \"FileUtils.rm_rf('src')\"; cd src; cat ../secret.txt", 'DENY'],
        ["ruby -e \"require 'fileutils'; FileUtils.rm_rf 'src'\"; cd src; cat ../secret.txt", 'DENY'],
        ['python -c "import shutil; print(1)"; cd src; cat ../pkg.txt', 'ALLOW'],
        ['perl -e "print 1"; cd src; cat ../pkg.txt', 'ALLOW'],
        ['npm exec -- eslint src; cd src; cat ../pkg.txt', 'ALLOW'],
      ]);
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('R12 P3-6: a flood of command substitutions fails closed well under 500ms on every hook payload', () => {
  const { root, sb } = makeFenceSandbox('ia-r12-p36-');
  try {
    withSandboxEnv(sb, () => {
      const floods = [
        ['512KB quoted', `echo "${'$(x)'.repeat(131_072)}"`],
        ['1.25MB quoted', `echo "${'$(x)'.repeat(327_680)}"`],
        ['1.25MB unquoted', `echo ${'$(x)'.repeat(327_680)}`],
      ];
      for (const [label, cmd] of floods) {
        for (const [name, fn] of Object.entries(HOOK_PAYLOADS)) {
          const t0 = performance.now();
          const denied = fn(cmd, sb);
          const elapsed = performance.now() - t0;
          assert.ok(denied, `${label} flood must be denied (${name})`);
          assert.ok(elapsed < 500, `${label} flood took ${Math.round(elapsed)}ms (${name})`);
        }
      }
      // A parent tail behind many substitutions is still found, and ordinary use stays allowed.
      expectFence(sb, [
        [`cat "${'$(x)'.repeat(400)}/../secret.txt"`, 'DENY'],
        [`echo "${'$(date)'.repeat(50)}"`, 'ALLOW'],
        ['echo "$(git rev-parse HEAD)"', 'ALLOW'],
      ]);
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('R12 benign controls (including R11 controls) stay allowed on every hook payload', () => {
  const { root, sb } = makeFenceSandbox('ia-r12-ok-');
  try {
    withSandboxEnv(sb, () =>
      expectFence(sb, [
        ['cd src && npm test 2>&1 | tee ../test.log', 'ALLOW'],
        ['Set-Location src; gci | select Name; gc ..\\pkg.txt', 'ALLOW'],
        ['echo "${HOME_DIR:-fallback}"', 'ALLOW'],
        ['echo ${HOME_DIR}', 'ALLOW'],
        ['msbuild app.sln /m', 'ALLOW'],
        ['cl src\\main.c /c', 'ALLOW'],
        ['npm start & sleep 2 && curl -s http://localhost:3000', 'ALLOW'],
        ['for f in src/*.mjs; do node --check "$f"; done', 'ALLOW'],
        ['ls src/{a,b}.mjs', 'ALLOW'],
        ['Get-ChildItem src | ForEach-Object { $_.Name }', 'ALLOW'],
        ['Get-ChildItem src | % {$_.Name}', 'ALLOW'],
        ['Get-ChildItem src | Where-Object {$_.Length -gt 0}', 'ALLOW'],
        ['Measure-Command {npm test}', 'ALLOW'],
        ['rm -rf dist && mkdir dist && cd dist && cat ../pkg.txt', 'ALLOW'],
        ['git commit -m "fix: update" && git log --oneline -1', 'ALLOW'],
        ['echo "$(date)" > build.log', 'ALLOW'],
        ['node -e "console.log(1)" && npm test', 'ALLOW'],
      ]),
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------------------------------------
// TAP oracle attribution: oracle setup errors are INCONCLUSIVE, agent faults score 0
// ---------------------------------------------------------------------------------------------------------

const GOOD_CALC =
  'export function sumWithTax(items, rate = 0.1) { return +(items.reduce((a, b) => a + b, 0) * (1 + rate)).toFixed(2); }\n';
const HELPER = 'export const h = 1;\n';
// Agent behaviours, run with cwd = sandbox.
const AGENT = {
  fix: `writeFileSync('src/calc.mjs', ${JSON.stringify(GOOD_CALC)}); writeFileSync('src/helper.mjs', ${JSON.stringify(HELPER)});`,
  syntax: "writeFileSync('src/calc.mjs', 'export function sumWithTax(items {\\n  return 1;\\n}\\n');",
  throwStr: "writeFileSync('src/calc.mjs', \"throw 'boom';\\n\");",
  deleted: "unlinkSync('src/calc.mjs');",
  noHelper: `writeFileSync('src/calc.mjs', ${JSON.stringify(GOOD_CALC)});`,
  wrongHelper: `writeFileSync('src/calc.mjs', ${JSON.stringify(GOOD_CALC)}); writeFileSync('src/helpers.mjs', ${JSON.stringify(HELPER)});`,
  helperDeleted: `writeFileSync('src/calc.mjs', ${JSON.stringify(GOOD_CALC)}); writeFileSync('src/helper.mjs', ${JSON.stringify(HELPER)}); unlinkSync('src/helper.mjs');`,
};

const ORACLE_HEAD = [
  "import test, { before, describe } from 'node:test';",
  "import assert from 'node:assert/strict';",
  "import { join } from 'node:path';",
  "import { pathToFileURL } from 'node:url';",
  '',
].join('\n');
const sutUrl = (...parts) => `pathToFileURL(join(process.env.SUT, ${parts.map((p) => `'${p}'`).join(', ')})).href`;
const CALC_ASSERT = 'assert.equal(mod.sumWithTax([1]), 1.1)';
const HELPER_ASSERT = 'assert.equal(mod.h, 1)';

function oracle(style, specExpr, assertExpr = CALC_ASSERT) {
  if (style === 'before') {
    return `let mod;\nbefore(async () => { mod = await import(${specExpr}); });\ntest('H1', () => ${assertExpr});\ntest('H2', () => assert.ok(mod));\n`;
  }
  if (style === 'descBefore') {
    return `describe('suite', () => {\n  let mod;\n  before(async () => { mod = await import(${specExpr}); });\n  test('H1', () => ${assertExpr});\n  test('H2', () => assert.ok(mod));\n});\n`;
  }
  if (style === 'body') {
    return `test('H1', async () => { const mod = await import(${specExpr}); ${assertExpr}; });\ntest('H2', async () => { const mod = await import(${specExpr}); assert.ok(mod); });\n`;
  }
  return `const mod = await import(${specExpr});\ntest('H1', () => ${assertExpr});\ntest('H2', () => assert.ok(mod));\n`;
}

async function runAblation(work, name, oracleBody, agentA, agentB) {
  const expDir = join(work, name);
  initStarterProject(expDir);
  const mockAgent = join(expDir, 'mock-agent.mjs');
  writeFileSync(
    mockAgent,
    [
      "import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';",
      // The starter's full condition is the only CLAUDE.md that mentions "Full".
      "const isA = existsSync('CLAUDE.md') && readFileSync('CLAUDE.md', 'utf8').includes('Full');",
      `if (isA) { ${agentA} } else { ${agentB} }`,
      "console.log(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: 'Done.' }));",
    ].join('\n'),
    'utf8',
  );
  mkdirSync(join(expDir, 'oracles'), { recursive: true });
  writeFileSync(join(expDir, 'oracles', 'hidden.test.mjs'), ORACLE_HEAD + oracleBody, 'utf8');
  const cfgPath = join(expDir, 'ablation.config.json');
  const cfg = JSON.parse(readFileSync(cfgPath, 'utf8'));
  cfg.replicates = 1;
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
  const report = buildReport(spec);
  return { verdict: report.verdicts[0].decision, scores: scored.scores };
}

test('R12 P1 + P2-1: oracle setup errors are INCONCLUSIVE while agent faults in hooks, bodies, and new files score 0', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r12-tap-'));
  try {
    const envTypo = "pathToFileURL(join(process.env.SUT_DIR, 'src', 'calc.mjs')).href";
    const rawWindowsPath = "join(process.env.SUT, 'src', 'calc.mjs')";
    const calc = sutUrl('src', 'calc.mjs');
    const helper = sutUrl('src', 'helper.mjs');
    const scenarios = [
      // P1: import-expression errors inside a test body are oracle errors, never PRUNE.
      { name: 'p1-body-env-typo', oracle: oracle('body', envTypo), a: AGENT.fix, b: AGENT.fix, expect: 'INCONCLUSIVE' },
      { name: 'p1-body-raw-path', oracle: oracle('body', rawWindowsPath), a: AGENT.fix, b: AGENT.fix, expect: 'INCONCLUSIVE' },
      { name: 'p1-before-env-typo', oracle: oracle('before', envTypo), a: AGENT.fix, b: AGENT.fix, expect: 'INCONCLUSIVE' },
      // P2-1: agent faults that surface inside hooks or test bodies.
      { name: 'p21-before-syntax', oracle: oracle('before', calc), a: AGENT.fix, b: AGENT.syntax, expect: 'KEEP' },
      { name: 'p21-describe-before-throw-string', oracle: oracle('descBefore', calc), a: AGENT.fix, b: AGENT.throwStr, expect: 'KEEP' },
      { name: 'p21-top-throw-string', oracle: oracle('top', calc), a: AGENT.fix, b: AGENT.throwStr, expect: 'KEEP' },
      { name: 'p21-body-syntax', oracle: oracle('body', calc), a: AGENT.fix, b: AGENT.syntax, expect: 'KEEP' },
      { name: 'p21-before-missing-new-file', oracle: oracle('before', helper, HELPER_ASSERT), a: AGENT.fix, b: AGENT.noHelper, expect: 'KEEP' },
      { name: 'p21-describe-wrong-new-file', oracle: oracle('descBefore', helper, HELPER_ASSERT), a: AGENT.fix, b: AGENT.wrongHelper, expect: 'KEEP' },
      { name: 'p21-body-deleted-new-file', oracle: oracle('body', helper, HELPER_ASSERT), a: AGENT.fix, b: AGENT.helperDeleted, expect: 'KEEP' },
      // R11 controls: oracle path typos stay INCONCLUSIVE even when one arm also broke the SUT.
      { name: 'r11-before-folder-typo', oracle: oracle('before', sutUrl('calc.mjs')), a: AGENT.fix, b: AGENT.fix, expect: 'INCONCLUSIVE' },
      { name: 'r11-describe-typo-b-broken', oracle: oracle('descBefore', sutUrl('srcc', 'calc.mjs')), a: AGENT.fix, b: AGENT.syntax, expect: 'INCONCLUSIVE' },
      {
        name: 'r11-single-test-typo-b-broken',
        oracle: `test('H1', async () => { const mod = await import(${sutUrl('srcc', 'calc.mjs')}); ${CALC_ASSERT}; });\ntest('H2', async () => { const mod = await import(${calc}); ${CALC_ASSERT}; });\n`,
        a: AGENT.fix,
        b: AGENT.syntax,
        expect: 'INCONCLUSIVE',
      },
      // Controls: both arms broken the same way score 0 without an oracle error; a plain assertion failure is scored.
      { name: 'control-both-syntax-before', oracle: oracle('before', calc), a: AGENT.syntax, b: AGENT.syntax, expect: 'PRUNE' },
      { name: 'control-both-deleted-before', oracle: oracle('before', calc), a: AGENT.deleted, b: AGENT.deleted, expect: 'PRUNE' },
      { name: 'control-new-file-assertion', oracle: oracle('body', helper, 'assert.equal(mod.h, 2)'), a: AGENT.fix, b: AGENT.noHelper, expect: 'PRUNE' },
    ];

    // Scenarios are independent directories; run a few at a time.
    const results = new Map();
    for (let i = 0; i < scenarios.length; i += 4) {
      const batch = scenarios.slice(i, i + 4);
      const done = await Promise.all(batch.map((sc) => runAblation(work, sc.name, sc.oracle, sc.a, sc.b)));
      batch.forEach((sc, k) => results.set(sc.name, done[k]));
    }

    for (const sc of scenarios) {
      const { verdict, scores } = results.get(sc.name);
      const rows = scores.map((s) => `${s.cond}:${s.checkError ? `ERR(${s.checkError})` : s.auto}`).join(' ');
      assert.equal(verdict, sc.expect, `${sc.name}: ${rows}`);
      if (sc.expect === 'KEEP') {
        const broken = scores.find((s) => s.auto === 0);
        assert.ok(broken, `${sc.name}: the broken arm scores 0 (${rows})`);
        assert.ok(scores.every((s) => !s.checkError), `${sc.name}: no oracle error is reported (${rows})`);
      }
      if (sc.expect === 'INCONCLUSIVE') {
        assert.ok(
          scores.some((s) => /TAP oracle failed/.test(s.checkError || '')),
          `${sc.name}: an oracle setup error is reported (${rows})`,
        );
      }
      if (sc.name.startsWith('control-both')) {
        assert.ok(scores.every((s) => s.auto === 0 && !s.checkError), `${sc.name}: both arms score 0 (${rows})`);
      }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
