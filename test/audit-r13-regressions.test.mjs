import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { availableParallelism, tmpdir } from 'node:os';
import { join } from 'node:path';
import { evaluateFenceHook } from '../src/fence.mjs';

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

function withFenceSandbox(prefix, fn) {
  const { root, sb } = makeFenceSandbox(prefix);
  try {
    withSandboxEnv(sb, () => fn(sb));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------------------------------------
// Fence findings
// ---------------------------------------------------------------------------------------------------------

test('R13 P3-1/P3-2: time, ! and select without in before a backgrounded compound keep the pre-cd cwd', () => {
  withFenceSandbox('ia-r13-p31-', (sb) =>
    expectFence(sb, [
      ['cd src && time if true; then npm start; fi &\ncat ../secret.txt', 'DENY'],
      ['cd src && ! if true; then npm start; fi &\ncat ../secret.txt', 'DENY'],
      ['cd src && time -p if true; then npm start; fi &\ncat ../secret.txt', 'DENY'],
      ['cd src && time ! if true; then npm start; fi &\ncat ../secret.txt', 'DENY'],
      ['cd src && time for i in 1; do npm start; done &\ncat ../secret.txt', 'DENY'],
      ['cd src && time while true; do npm start; break; done &\ncat ../secret.txt', 'DENY'],
      ['cd src && time until false; do npm start; done &\ncat ../secret.txt', 'DENY'],
      ['cd src && ! case x in x) npm start;; esac &\ncat ../secret.txt', 'DENY'],
      ['cd src && if true; then time if true; then npm start; fi; fi &\ncat ../secret.txt', 'DENY'],
      ['cd src && if true; then ! if true; then npm start; fi; fi &\ncat ../secret.txt', 'DENY'],
      ['cd src && time if true; then npm start; fi | cat &\ncat ../secret.txt', 'DENY'],
      ['cd src && time if true; then npm start; fi > log 2>&1 &\ncat ../secret.txt', 'DENY'],
      ['cd src && time if true; then npm start; fi &\nrm -f ../victim.txt', 'DENY'],
      ['cd src && time if true; then npm start; fi &\necho pwn > ../victim.txt', 'DENY'],
      ['cd src && select x; do break; done &\ncat ../secret.txt', 'DENY'],
      ['cd src && select x\ndo break; done &\ncat ../secret.txt', 'DENY'],
      ['cd src && time select x; do break; done &\ncat ../secret.txt', 'DENY'],
      // Same shapes without the background operator, and ordinary time / ! / select use, stay usable.
      ['cd src; time if [ -f calc.mjs ]; then node calc.mjs; fi; cat ../pkg.txt', 'ALLOW'],
      ['cd src && time node calc.mjs && cat ../pkg.txt', 'ALLOW'],
      ['cd src && if true; then time npm test; fi && cat ../pkg.txt', 'ALLOW'],
      ['time npm test', 'ALLOW'],
      ['time -p node --test', 'ALLOW'],
      ['! grep -q TODO src/calc.mjs', 'ALLOW'],
      ['if ! npm test; then echo failed; fi', 'ALLOW'],
      ['select x in a b; do echo $x; break; done', 'ALLOW'],
      ['Set-Location src; gci | select Name; gc ..\\pkg.txt', 'ALLOW'],
      ['gci src | select -First 1; Get-Content pkg.txt', 'ALLOW'],
    ]),
  );
});

test('R13 P3-3: a script block glued to a PowerShell command name is a block', () => {
  withFenceSandbox('ia-r13-p33-', (sb) =>
    expectFence(sb, [
      ['icm{cd..}; Get-Content secret.txt', 'DENY'],
      ['Measure-Command{cd..}; Get-Content secret.txt', 'DENY'],
      ['Invoke-Command{cd ..}; Get-Content secret.txt', 'DENY'],
      ['icm{sl ..}; Get-Content secret.txt', 'DENY'],
      ['Invoke-Command{..\\x.cmd}', 'DENY'],
      ['1|foreach{cd..}; Get-Content secret.txt', 'DENY'],
      ['if ($true) { Write-Output 1 } else{cd ..}; Get-Content secret.txt', 'DENY'],
      ['icm{npm test}', 'ALLOW'],
      ['Measure-Command{npm test}', 'ALLOW'],
      ['Invoke-Command{Get-Content pkg.txt}', 'ALLOW'],
      ['gci src|foreach{$_.Name}', 'ALLOW'],
      ['gci src|where{$_.Length -gt 0}', 'ALLOW'],
      ['try{npm test}catch{Write-Output $_}', 'ALLOW'],
      ['cp src/calc.mjs{,.bak}', 'ALLOW'],
      ['echo {a,b}{c,d}', 'ALLOW'],
      ['echo a{b}c', 'ALLOW'],
      ['$x = @{a=1}; Write-Output $x.a', 'ALLOW'],
    ]),
  );
});

test('R13 P3-4: nested brace groups at the start of a word are expanded', () => {
  withFenceSandbox('ia-r13-p34-', (sb) =>
    expectFence(sb, [
      ['cat {.{,},}{.{,},}/secret.txt', 'DENY'],
      ['rm -f {.{,},}{.{,},}/victim.txt', 'DENY'],
      ['cat {.{.,},}/secret.txt', 'DENY'],
      ['cat {,.{,.}}{,.{,.}}/secret.txt', 'DENY'],
      ['cp src/{a,b{1,2}}.mjs out/', 'ALLOW'],
      ['ls {src,src/{a,b}}', 'ALLOW'],
      ['mkdir -p build/{debug,release}', 'ALLOW'],
      ['echo {1..5}', 'ALLOW'],
      ['find . -exec cat {} \\;', 'ALLOW'],
    ]),
  );
});

test('R13 P3-5: an expansion that may be empty right before .. is checked as ..', () => {
  withFenceSandbox('ia-r13-p35-', (sb) =>
    expectFence(sb, [
      ['cat $X../secret.txt', 'DENY'],
      ['cat ${X}../secret.txt', 'DENY'],
      ['cat ${X#a}../secret.txt', 'DENY'],
      ['cat "$X"../secret.txt', 'DENY'],
      ['cat src/$X../../secret.txt', 'DENY'],
      ['cat $X$Y../secret.txt', 'DENY'],
      ['rm -f $X../victim.txt', 'DENY'],
      ['Get-Content $env:X..\\secret.txt', 'DENY'],
      ['echo "${HOME_DIR:-fallback}"', 'ALLOW'],
      ['echo ${HOME_DIR}', 'ALLOW'],
      ['cat ${OUT_DIR:-src}/calc.mjs', 'ALLOW'],
      ['cat "$X"/calc.mjs', 'ALLOW'],
      ['echo "Loading $NAME..."', 'ALLOW'],
      ['echo $NAME...', 'ALLOW'],
      ['X=src; cat $X/calc.mjs', 'ALLOW'],
    ]),
  );
});

test('R13 P3-6: tar --remove-files, shx rm, deno eval and git stash make a later cd uncertain', () => {
  withFenceSandbox('ia-r13-p36-', (sb) =>
    expectFence(sb, [
      ['tar -cf a.tar src --remove-files; cd src; cat ../secret.txt', 'DENY'],
      ['shx rm -rf src; cd src; cat ../secret.txt', 'DENY'],
      ['deno eval "Deno.removeSync(\'src\', { recursive: true })"; cd src; cat ../secret.txt', 'DENY'],
      ['git stash -u; cd src; cat ../secret.txt', 'DENY'],
      ['git stash --include-untracked; cd src; cat ../secret.txt', 'DENY'],
      ['git stash -a; cd src; cat ../secret.txt', 'DENY'],
      ['git stash push --all; cd src; cat ../secret.txt', 'DENY'],
      ['tar -tf a.tar; cd src; cat ../pkg.txt', 'ALLOW'],
      ['shx ls; cd src; cat ../pkg.txt', 'ALLOW'],
      ['deno eval "console.log(1)"; cd src; cat ../pkg.txt', 'ALLOW'],
      ['git stash list; cd src; cat ../pkg.txt', 'ALLOW'],
      ['git stash show -p; cd src; cat ../pkg.txt', 'ALLOW'],
    ]),
  );
});

test('R13: long runs of keywords, pipeline prefixes and braces are checked in linear time', () => {
  withFenceSandbox('ia-r13-dos-', (sb) => {
    const floods = [
      ['if', `${'if '.repeat(200_000)}ls`],
      ['fi', 'fi '.repeat(200_000)],
      ['time', `${'time '.repeat(200_000)}ls`],
      ['!', `${'! '.repeat(300_000)}ls`],
      ['{', '{'.repeat(1_000_000)],
      ['a{', 'a{'.repeat(500_000)],
      ['{.{,},}', `cat ${'{.{,},}'.repeat(2000)}/secret.txt`],
      ['$X..', `cat ${'$X'.repeat(200_000)}../secret.txt`],
    ];
    for (const [label, cmd] of floods) {
      for (const [name, fn] of Object.entries(HOOK_PAYLOADS)) {
        const t0 = performance.now();
        fn(cmd, sb);
        const elapsed = performance.now() - t0;
        assert.ok(elapsed < 1000, `${label} flood took ${Math.round(elapsed)}ms (${name})`);
      }
    }
  });
});

// ---------------------------------------------------------------------------------------------------------
// TAP oracle attribution scenarios. Each scenario is a full build/run/score/report cycle with a mock agent;
// they run in child processes so the synchronous oracle runs of different scenarios overlap.
// ---------------------------------------------------------------------------------------------------------

const SCENARIO_RUNNER = `
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const sc = JSON.parse(process.env.IA_SCENARIO);
const load = (m) => import(new URL(m, process.env.IA_SRC_URL).href);
const { initStarterProject } = await load('scaffold.mjs');
const { loadSpec } = await load('spec.mjs');
const { buildSandboxes } = await load('sandbox.mjs');
const { runAll } = await load('runner.mjs');
const { scoreAndBundle } = await load('scorer.mjs');
const { buildReport } = await load('report.mjs');
const expDir = join(process.env.IA_WORK, sc.name);
initStarterProject(expDir);
if (sc.pkg) writeFileSync(join(expDir, 'tasks', 't1', 'fixture', 'package.json'), '{ "name": "demo", "version": "1.0.0" }\\n');
const mockAgent = join(expDir, 'mock-agent.mjs');
writeFileSync(mockAgent, [
  "import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';",
  "const isA = existsSync('CLAUDE.md') && readFileSync('CLAUDE.md', 'utf8').includes('Full');",
  'if (isA) { ' + sc.a + ' } else { ' + sc.b + ' }',
  "console.log(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: 'Done.' }));",
].join('\\n'));
mkdirSync(join(expDir, 'oracles'), { recursive: true });
writeFileSync(join(expDir, 'oracles', 'hidden.test.mjs'), sc.oracle);
const cfgPath = join(expDir, 'ablation.config.json');
const cfg = JSON.parse(readFileSync(cfgPath, 'utf8'));
cfg.replicates = 1;
cfg.sandboxRoot = join(process.env.IA_WORK, 'sb-' + sc.name);
cfg.runner = { preset: 'custom', command: process.execPath, args: [mockAgent] };
cfg.tasks[0].checks = [{
  id: 'hidden-tests', type: 'command', command: process.execPath,
  args: ['--test', '--test-reporter=tap', '{baseDir}/oracles/hidden.test.mjs'], tapNames: ['H1', 'H2'], weight: 4,
}];
writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
const spec = loadSpec(cfgPath);
buildSandboxes(spec, { force: true, allowAncestorInstructions: true });
await runAll(spec, {});
const { scores } = await scoreAndBundle(spec);
const verdict = buildReport(spec).verdicts[0].decision;
const rows = scores.map((s) => ({ cond: s.cond, auto: s.auto, checkError: s.checkError || null }));
process.stdout.write(JSON.stringify({ verdict, rows }));
`;

function runScenarioChild(runnerPath, work, sc) {
  const env = { ...process.env, IA_SCENARIO: JSON.stringify(sc), IA_SRC_URL: new URL('../src/', import.meta.url).href, IA_WORK: work };
  delete env.NODE_TEST_CONTEXT;
  return new Promise((resolvePromise) => {
    execFile(
      process.execPath,
      [runnerPath],
      {
        env,
        maxBuffer: 16 * 1024 * 1024,
        timeout: 180_000,
        windowsHide: true,
      },
      (err, stdout, stderr) => {
        try {
          resolvePromise(JSON.parse(stdout));
        } catch {
          resolvePromise({ verdict: `CRASH: ${String(err?.message || stderr).slice(0, 300)}`, rows: [] });
        }
      },
    );
  });
}

async function runScenarios(scenarios) {
  const work = mkdtempSync(join(tmpdir(), 'ia-r13-tap-'));
  try {
    const runnerPath = join(work, 'scenario-runner.mjs');
    writeFileSync(runnerPath, SCENARIO_RUNNER, 'utf8');
    const results = new Map();
    let next = 0;
    const worker = async () => {
      while (next < scenarios.length) {
        const sc = scenarios[next++];
        results.set(sc.name, await runScenarioChild(runnerPath, work, sc));
      }
    };
    const width = Math.max(2, Math.min(6, availableParallelism() - 1));
    await Promise.all(Array.from({ length: width }, worker));
    return results;
  } finally {
    rmSync(work, { recursive: true, force: true, maxRetries: 3 });
  }
}

const GOOD_CALC =
  'export function sumWithTax(items, rate = 0.1) { return +(items.reduce((a, b) => a + b, 0) * (1 + rate)).toFixed(2); }\n';
const HELPER = 'export const h = 1;\n';
const write = (file, text) => `writeFileSync(${JSON.stringify(file)}, ${JSON.stringify(text)});`;
// Agent behaviours, run with cwd = sandbox.
const AGENT = {
  none: '',
  fix: write('src/calc.mjs', GOOD_CALC) + write('src/helper.mjs', HELPER),
  calcEdited: write('src/calc.mjs', `// edited\n${GOOD_CALC}`),
  syntax: write('src/calc.mjs', 'export function sumWithTax(items {\n  return 1;\n}\n'),
  throwStr: write('src/calc.mjs', "throw 'boom';\n"),
  throwErr: write('src/calc.mjs', "throw new Error('boom');\n"),
  brokenImport: write('src/calc.mjs', `import './missing.mjs';\n${GOOD_CALC}`),
  deleted: "unlinkSync('src/calc.mjs');",
  moved: "mkdirSync('lib'); renameSync('src/calc.mjs', 'lib/calc.mjs');",
  noHelper: write('src/calc.mjs', GOOD_CALC),
  wrongHelper: write('src/calc.mjs', GOOD_CALC) + write('src/helpers.mjs', HELPER),
  helperDeleted: write('src/calc.mjs', GOOD_CALC) + write('src/helper.mjs', HELPER) + "unlinkSync('src/helper.mjs');",
  helperSyntax: write('src/calc.mjs', GOOD_CALC) + write('src/helper.mjs', 'export const h = ;\n'),
  noTax: write('src/calc.mjs', GOOD_CALC.replace('1 + rate', '1')),
  noExport: write('src/calc.mjs', 'export const other = 1;\n'),
  pkgGood: write('package.json', '{ "name": "demo", "version": "1.1.0" }\n'),
  pkgBad: write('package.json', '{ "name": "demo", "version": "2.0.0" }\n'),
  pkgBroken: write('package.json', '{ broken\n'),
  libJs: write('src/lib.js', 'module.exports = { v: 1 };\n'),
  jsonWithAttr: write('src/data.json', '{ "rate": 0.1 }\n') + write('src/calc.mjs', `import data from './data.json' with { type: 'json' };\n${GOOD_CALC}`),
  jsonNoAttr: write('src/data.json', '{ "rate": 0.1 }\n') + write('src/calc.mjs', `import data from './data.json';\n${GOOD_CALC}`),
};

const ORACLE_HEAD = [
  "import test, { before, beforeEach, describe } from 'node:test';",
  "import assert from 'node:assert/strict';",
  "import { readFileSync } from 'node:fs';",
  "import { createRequire } from 'node:module';",
  "import { join } from 'node:path';",
  "import { pathToFileURL } from 'node:url';",
  '',
].join('\n');
const FORMS = ['top', 'before', 'descBefore', 'beforeEach', 'body', 'tTest'];
const sutUrl = (...parts) => `pathToFileURL(join(process.env.SUT, ${parts.map((p) => `'${p}'`).join(', ')})).href`;
const imp = (specExpr, options = '') => `await import(${specExpr}${options})`;
const CALC = imp(sutUrl('src', 'calc.mjs'));
const CALC_ASSERT = 'assert.equal(mod.sumWithTax([1]), 1.1)';
const OK_ASSERT = 'assert.ok(mod)';

/** Oracle with tests H1 and H2 that load `mod` from `expr` at the top level, in a hook, or in the test body. */
function oracle(form, expr, h1 = CALC_ASSERT, h2 = OK_ASSERT, inHook = '') {
  const body = {
    top: `const mod = ${expr};\n${inHook}\ntest('H1', () => ${h1});\ntest('H2', () => ${h2});\n`,
    before: `let mod;\nbefore(async () => { mod = ${expr}; ${inHook} });\ntest('H1', () => ${h1});\ntest('H2', () => ${h2});\n`,
    descBefore: `describe('suite', () => {\n  let mod;\n  before(async () => { mod = ${expr}; ${inHook} });\n  test('H1', () => ${h1});\n  test('H2', () => ${h2});\n});\n`,
    beforeEach: `let mod;\nbeforeEach(async () => { mod = ${expr}; ${inHook} });\ntest('H1', () => ${h1});\ntest('H2', () => ${h2});\n`,
    body: `test('H1', async () => { const mod = ${expr}; ${h1}; });\ntest('H2', async () => { const mod = ${expr}; ${h2}; });\n`,
    tTest: `test('H1', async (t) => { await t.test('sub', async () => { const mod = ${expr}; ${h1}; }); });\ntest('H2', async (t) => { await t.test('sub', async () => { const mod = ${expr}; ${h2}; }); });\n`,
  }[form];
  return ORACLE_HEAD + body;
}

const PKG = sutUrl('package.json');
const VERSION_ASSERT = "assert.equal(mod.default.version, '1.1.0')";
const NAME_ASSERT = "assert.equal(mod.default.name, 'demo')";
const JSON_ATTR = ", { with: { type: 'json' } }";
const HELPER_EXPR = imp(sutUrl('src', 'helper.mjs'));
const HELPER_ASSERT = 'assert.equal(mod.h, 1)';

const SCENARIOS = [];
const add = (group, name, oracleSrc, a, b, expect, extra = {}) =>
  SCENARIOS.push({ group, name, oracle: oracleSrc, a, b, expect, ...extra });

for (const f of FORMS) {
  // Oracle import-invocation errors, whether or not the agent changed the file the oracle names
  add('p1', `missing-attr-edited-${f}`, oracle(f, imp(PKG), VERSION_ASSERT, NAME_ASSERT), AGENT.pkgGood, AGENT.pkgBad, 'INCONCLUSIVE', { pkg: true });
  add('p1', `missing-attr-untouched-${f}`, oracle(f, imp(PKG), VERSION_ASSERT, NAME_ASSERT), AGENT.fix, AGENT.fix, 'INCONCLUSIVE', { pkg: true });
  add('p1', `incompatible-attr-edited-${f}`, oracle(f, imp(sutUrl('src', 'calc.mjs'), JSON_ATTR), OK_ASSERT), AGENT.fix, AGENT.calcEdited, 'INCONCLUSIVE');
  add('p1', `incompatible-attr-untouched-${f}`, oracle(f, imp(sutUrl('src', 'calc.mjs'), JSON_ATTR), OK_ASSERT), AGENT.none, AGENT.none, 'INCONCLUSIVE');
  add('p1', `unsupported-attr-edited-${f}`, oracle(f, imp(PKG, ", { with: { type: 'json', mode: 'x' } }"), VERSION_ASSERT, NAME_ASSERT), AGENT.pkgGood, AGENT.pkgBad, 'INCONCLUSIVE', { pkg: true });
  // Controls: the same imports done right are scored, including a broken JSON file and a SUT-side JSON import
  add('p1-control', `valid-attr-${f}`, oracle(f, imp(PKG, JSON_ATTR), VERSION_ASSERT, NAME_ASSERT), AGENT.pkgGood, AGENT.pkgBad, 'KEEP', { pkg: true });
  add('p1-control', `broken-json-${f}`, oracle(f, imp(PKG, JSON_ATTR), VERSION_ASSERT, NAME_ASSERT), AGENT.pkgGood, AGENT.pkgBroken, 'KEEP', { pkg: true });
  add('p1-control', `sut-json-without-attr-${f}`, oracle(f, CALC), AGENT.jsonWithAttr, AGENT.jsonNoAttr, 'KEEP');
  // Agent faults surfacing in every form
  for (const [fault, expr, h1] of [
    ['syntax', CALC, CALC_ASSERT], ['throwStr', CALC, CALC_ASSERT], ['throwErr', CALC, CALC_ASSERT],
    ['brokenImport', CALC, CALC_ASSERT], ['deleted', CALC, CALC_ASSERT], ['moved', CALC, CALC_ASSERT],
    ['noHelper', HELPER_EXPR, HELPER_ASSERT], ['wrongHelper', HELPER_EXPR, HELPER_ASSERT],
    ['helperDeleted', HELPER_EXPR, HELPER_ASSERT], ['helperSyntax', HELPER_EXPR, HELPER_ASSERT],
  ]) {
    add('agent-fault', `${fault}-${f}`, oracle(f, expr, h1), AGENT.fix, AGENT[fault], 'KEEP');
  }
}
for (const f of ['before', 'descBefore', 'beforeEach']) {
  // Runtime errors thrown only from oracle code inside a hook
  add('p3-7', `hook-throw-${f}`, oracle(f, CALC, CALC_ASSERT, OK_ASSERT, "throw new Error('oracle setup bug');"), AGENT.fix, AGENT.fix, 'INCONCLUSIVE');
  add('p3-7', `hook-require-${f}`, oracle(f, CALC, CALC_ASSERT, OK_ASSERT, "require('node:fs');"), AGENT.fix, AGENT.fix, 'INCONCLUSIVE');
  add('p3-7', `hook-type-error-${f}`, oracle(f, CALC, CALC_ASSERT, OK_ASSERT, 'mod.missingExport.call();'), AGENT.fix, AGENT.fix, 'INCONCLUSIVE');
  // Controls: an oracle-side error caused by one arm's SUT is settled by the other run; a hook assertion is scored
  add('p3-7-control', `hook-missing-export-in-b-${f}`, oracle(f, CALC, CALC_ASSERT, OK_ASSERT, 'void mod.sumWithTax.length;'), AGENT.fix, AGENT.noExport, 'KEEP');
  add('p3-7-control', `hook-assertion-${f}`, oracle(f, CALC, CALC_ASSERT, OK_ASSERT, `${CALC_ASSERT};`), AGENT.fix, AGENT.noTax, 'KEEP');
}
for (const f of ['top', 'before']) {
  // A target error naming a file the agent broke still counts against the SUT
  add('target-control', `package-config-broken-in-b-${f}`, oracle(f, imp(sutUrl('src', 'lib.js')), OK_ASSERT), AGENT.libJs, AGENT.libJs + AGENT.pkgBroken, 'KEEP', { pkg: true });
  add('target-control', `package-config-broken-in-both-${f}`, oracle(f, imp(sutUrl('src', 'lib.js')), OK_ASSERT), AGENT.libJs + AGENT.pkgBroken, AGENT.libJs + AGENT.pkgBroken, 'PRUNE', { pkg: true });
  add('both-broken', `both-syntax-${f}`, oracle(f, CALC), AGENT.syntax, AGENT.syntax, 'PRUNE');
  add('both-broken', `both-broken-json-${f}`, oracle(f, imp(PKG, JSON_ATTR), VERSION_ASSERT, NAME_ASSERT), AGENT.pkgBroken, AGENT.pkgBroken, 'PRUNE', { pkg: true });
}

let scenarioResults = null;
const resultsFor = async (group) => {
  scenarioResults ??= runScenarios(SCENARIOS);
  const results = await scenarioResults;
  return SCENARIOS.filter((sc) => sc.group === group).map((sc) => ({ sc, ...results.get(sc.name) }));
};

function assertVerdicts(entries) {
  for (const { sc, verdict, rows } of entries) {
    const shown = rows.map((r) => `${r.cond}:${r.checkError ? `ERR(${r.checkError})` : r.auto}`).join(' ');
    assert.equal(verdict, sc.expect, `${sc.name}: ${shown}`);
    if (sc.expect === 'KEEP') {
      assert.ok(rows.every((r) => !r.checkError), `${sc.name}: no oracle error is reported (${shown})`);
    }
    if (sc.expect === 'INCONCLUSIVE') {
      assert.ok(rows.some((r) => /TAP oracle failed/.test(r.checkError || '')), `${sc.name}: an oracle setup error is reported (${shown})`);
    }
    if (sc.expect === 'PRUNE') {
      assert.ok(rows.every((r) => r.auto === 0 && !r.checkError), `${sc.name}: both arms score 0 (${shown})`);
    }
  }
}

test('R13 P1: import-attribute errors from the oracle are INCONCLUSIVE in every form, edited target or not', async () => {
  assertVerdicts(await resultsFor('p1'));
});

test('R13 P1 controls: valid JSON imports, broken JSON, and SUT-side JSON imports without attributes are scored', async () => {
  assertVerdicts(await resultsFor('p1-control'));
});

test('R12 P2-1: agent faults in every oracle form stay KEEP', async () => {
  assertVerdicts(await resultsFor('agent-fault'));
});

test('R13 P3-7: runtime errors thrown only from oracle code inside hooks are INCONCLUSIVE', async () => {
  assertVerdicts(await resultsFor('p3-7'));
  assertVerdicts(await resultsFor('p3-7-control'));
});

test('R13 controls: target errors from a file the agent broke, and runs broken the same way, still score 0', async () => {
  assertVerdicts(await resultsFor('target-control'));
  assertVerdicts(await resultsFor('both-broken'));
});
