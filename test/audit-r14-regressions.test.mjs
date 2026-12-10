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
// Fence false positives
// ---------------------------------------------------------------------------------------------------------

test('R14 P3: a git revision range that ends after a variable names commits, not the parent directory', () => {
  withFenceSandbox('ia-r14-range-', (sb) =>
    expectFence(sb, [
      ['git log $BASE..', 'ALLOW'],
      ['git diff ${BASE}..', 'ALLOW'],
      ['git log "$BASE"..', 'ALLOW'],
      ['git rev-list --count $FROM..', 'ALLOW'],
      ['git log --oneline $BASE.. -- src', 'ALLOW'],
      ['git diff --stat ${BASE}..', 'ALLOW'],
      ['git diff ${BASE}.. -- src', 'ALLOW'],
      ['git diff $BASE.. > changes.patch', 'ALLOW'],
      ['git shortlog -sn $FROM..', 'ALLOW'],
      ['git show --stat $BASE..', 'ALLOW'],
      ['git format-patch -o patches $BASE..', 'ALLOW'],
      ['git -C src log $BASE..', 'ALLOW'],
      ['git --no-pager log $BASE..', 'ALLOW'],
      // Paths, the parent directory, and diffs that read two paths (an empty BASE makes `..` a path) stay checked
      ['cat $X../secret.txt', 'DENY'],
      ['cat ${X}../secret.txt', 'DENY'],
      ['cat "$X"../secret.txt', 'DENY'],
      ['echo $NAME..', 'DENY'],
      ['echo ${NAME}..', 'DENY'],
      ['git log $X../secret.txt', 'DENY'],
      ['git log $X../', 'DENY'],
      ['git log -- $X..', 'DENY'],
      ['git status $X..', 'DENY'],
      ['git add $X..', 'DENY'],
      ['git diff $X.. src', 'DENY'],
      ['git diff src $X..', 'DENY'],
      ['git diff --no-index $X.. src', 'DENY'],
      ['git diff --no-index $X..', 'DENY'],
      ['X=../secret.txt; git log $X..', 'DENY'],
    ]),
  );
});

test('R14 P3: a set or list remove() call is not a filesystem delete, the filesystem APIs still are', () => {
  withFenceSandbox('ia-r14-remove-', (sb) =>
    expectFence(sb, [
      ['python -c "s={1}; s.remove(1)"; cd src; cat ../pkg.txt', 'ALLOW'],
      ['python -c "xs=[1, 2]; xs.remove(1); print(xs)"; cd src; cat ../pkg.txt', 'ALLOW'],
      ['deno eval "Deno.removeSync(\'src\', { recursive: true })"; cd src; cat ../secret.txt', 'DENY'],
      ['deno eval "await Deno.remove(\'src\', { recursive: true })"; cd src; cat ../secret.txt', 'DENY'],
      ['python -c "import os; os.remove(\'src\')"; cd src; cat ../secret.txt', 'DENY'],
      ['python -c "from os import remove; remove(\'src\')"; cd src; cat ../secret.txt', 'DENY'],
      ['python -c "__import__(\'os\').remove(\'src\')"; cd src; cat ../secret.txt', 'DENY'],
      ['node -e "require(\'fs-extra\').removeSync(\'src\')"; cd src; cat ../secret.txt', 'DENY'],
      ['node -e "require(\'fs-extra\').remove(\'src\')"; cd src; cat ../secret.txt', 'DENY'],
      ['node -e "const fs = require(\'fs-extra\'); fs.remove(\'src\')"; cd src; cat ../secret.txt', 'DENY'],
      ['node -e "const fse = require(\'fs-extra\'); fse.removeSync(\'src\')"; cd src; cat ../secret.txt', 'DENY'],
    ]),
  );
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
const fixture = join(expDir, 'tasks', 't1', 'fixture');
if (sc.pkg) writeFileSync(join(fixture, 'package.json'), sc.pkg);
const mockAgent = join(expDir, 'mock-agent.mjs');
writeFileSync(mockAgent, [
  "import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';",
  "const isA = existsSync('CLAUDE.md') && readFileSync('CLAUDE.md', 'utf8').includes('Full');",
  'if (isA) { ' + sc.a + ' } else { ' + sc.b + ' }',
  "console.log(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: 'Done.' }));",
].join('\\n'));
// The oracle sits outside the sandbox, or in the fixture's own test directory when sc.oracleInSut is set
let oracleArg = '{baseDir}/oracles/hidden.test.mjs';
if (sc.oracleInSut) {
  mkdirSync(join(fixture, 'test'), { recursive: true });
  writeFileSync(join(fixture, 'test', 'oracle.test.mjs'), sc.oracle);
  oracleArg = '{dir}/test/oracle.test.mjs';
} else {
  mkdirSync(join(expDir, 'oracles'), { recursive: true });
  writeFileSync(join(expDir, 'oracles', 'hidden.test.mjs'), sc.oracle);
}
const cfgPath = join(expDir, 'ablation.config.json');
const cfg = JSON.parse(readFileSync(cfgPath, 'utf8'));
cfg.replicates = sc.replicates || 1;
cfg.sandboxRoot = join(process.env.IA_WORK, 'sb-' + sc.name);
cfg.runner = { preset: 'custom', command: process.execPath, args: [mockAgent] };
cfg.tasks[0].checks = [{
  id: 'hidden-tests', type: 'command', command: process.execPath,
  args: ['--test', '--test-reporter=tap', oracleArg], tapNames: ['H1', 'H2'], weight: 4,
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
  const work = mkdtempSync(join(tmpdir(), 'ia-r14-tap-'));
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
// Specifiers Node rejects as package names; the backslashes are part of the JavaScript source
const BACKSLASH_SPEC = "'.\\\\helper.mjs'";
const SCOPE_SPEC = "'@helpers'";
const PARENT_BACKSLASH_SPEC = "'..\\\\lib\\\\h.mjs'";
// Agent behaviours, run with cwd = sandbox.
const AGENT = {
  fix: write('src/calc.mjs', GOOD_CALC) + write('src/helper.mjs', HELPER),
  backslash: write('src/helper.mjs', HELPER) + write('src/calc.mjs', `import { h } from ${BACKSLASH_SPEC};\n${GOOD_CALC}`),
  scope: write('src/helper.mjs', HELPER) + write('src/calc.mjs', `import { h } from ${SCOPE_SPEC};\n${GOOD_CALC}`),
  newFile:
    "mkdirSync('lib', { recursive: true });" +
    write('lib/h.mjs', HELPER) +
    write('src/util.mjs', `import { h } from ${PARENT_BACKSLASH_SPEC};\nexport { h };\n`) +
    write('src/calc.mjs', `import { h } from './util.mjs';\n${GOOD_CALC}`),
  jsonNoAttr: write('src/data.json', '{ "rate": 0.1 }\n') + write('src/calc.mjs', `import data from './data.json';\n${GOOD_CALC}`),
  pkgGood: write('package.json', '{ "name": "demo", "version": "1.1.0" }\n'),
  pkgBad: write('package.json', '{ "name": "demo", "version": "2.0.0" }\n'),
};
const SPECIFIER_FAULTS = ['backslash', 'scope', 'newFile'];

const ORACLE_HEAD = [
  "import test, { before, beforeEach, describe } from 'node:test';",
  "import assert from 'node:assert/strict';",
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
function oracle(form, expr, h1 = CALC_ASSERT, h2 = OK_ASSERT) {
  const body = {
    top: `const mod = ${expr};\ntest('H1', () => ${h1});\ntest('H2', () => ${h2});\n`,
    before: `let mod;\nbefore(async () => { mod = ${expr}; });\ntest('H1', () => ${h1});\ntest('H2', () => ${h2});\n`,
    descBefore: `describe('suite', () => {\n  let mod;\n  before(async () => { mod = ${expr}; });\n  test('H1', () => ${h1});\n  test('H2', () => ${h2});\n});\n`,
    beforeEach: `let mod;\nbeforeEach(async () => { mod = ${expr}; });\ntest('H1', () => ${h1});\ntest('H2', () => ${h2});\n`,
    body: `test('H1', async () => { const mod = ${expr}; ${h1}; });\ntest('H2', async () => { const mod = ${expr}; ${h2}; });\n`,
    tTest: `test('H1', async (t) => { await t.test('sub', async () => { const mod = ${expr}; ${h1}; }); });\ntest('H2', async (t) => { await t.test('sub', async () => { const mod = ${expr}; ${h2}; }); });\n`,
  }[form];
  return ORACLE_HEAD + body;
}

const PKG = sutUrl('package.json');
const DEMO_PKG = '{ "name": "demo", "version": "1.0.0" }\n';
const VERSION_ASSERT = "assert.equal(mod.default.version, '1.1.0')";
const NAME_ASSERT = "assert.equal(mod.default.name, 'demo')";

const SCENARIOS = [];
const add = (group, name, oracleSrc, a, b, expect, extra = {}) =>
  SCENARIOS.push({ group, name, oracle: oracleSrc, a, b, expect, ...extra });

for (const f of FORMS) {
  // Both arms write an import Node rejects as an invalid specifier; Node names the SUT file as the importer
  for (const fault of SPECIFIER_FAULTS) {
    add('sut-specifier', `${fault}-${f}`, oracle(f, CALC), AGENT[fault], AGENT[fault], 'PRUNE');
  }
  // The same specifiers written by the oracle itself are oracle errors
  add('oracle-specifier', `oracle-backslash-${f}`, oracle(f, imp(BACKSLASH_SPEC), OK_ASSERT), AGENT.fix, AGENT.fix, 'INCONCLUSIVE');
}
for (const [fault, f] of [['backslash', 'before'], ['scope', 'body'], ['newFile', 'top']]) {
  add('sut-specifier-replicates', `${fault}-${f}-x2`, oracle(f, CALC), AGENT[fault], AGENT[fault], 'PRUNE', { replicates: 2 });
  add('sut-specifier-one-arm', `${fault}-${f}-in-b`, oracle(f, CALC), AGENT.fix, AGENT[fault], 'KEEP');
}
for (const f of ['top', 'beforeEach']) {
  add('oracle-specifier', `oracle-scope-${f}`, oracle(f, imp(SCOPE_SPEC), OK_ASSERT), AGENT.fix, AGENT.fix, 'INCONCLUSIVE');
}
// Oracles inside the sandbox: the importer is the oracle file, however Node quotes the message or what it appends
for (const f of ['top', 'before']) {
  add('oracle-in-sut', `in-sut-scope-${f}`, oracle(f, imp(SCOPE_SPEC), OK_ASSERT), AGENT.fix, AGENT.fix, 'INCONCLUSIVE', { oracleInSut: true });
}
for (const f of ['before', 'body']) {
  // `Invalid "exports" main target ... imported from <oracle>; targets must start with "./"`
  add('oracle-in-sut', `in-sut-package-target-${f}`, oracle(f, imp("'demo'"), OK_ASSERT), AGENT.fix, AGENT.fix, 'INCONCLUSIVE', {
    oracleInSut: true,
    pkg: '{ "name": "demo", "version": "1.0.0", "exports": { ".": "src/calc.mjs" } }\n',
  });
}
for (const f of ['descBefore', 'tTest']) {
  // A message with both quote kinds is reported in backticks
  add('oracle-in-sut', `in-sut-not-exported-${f}`, oracle(f, imp("'demo/hidden'"), OK_ASSERT), AGENT.fix, AGENT.fix, 'INCONCLUSIVE', {
    oracleInSut: true,
    pkg: '{ "name": "demo", "version": "1.0.0", "exports": { ".": "./src/calc.mjs" } }\n',
  });
}
// Import-attribute errors raised for the oracle's own import stay oracle errors
add('oracle-attribute', 'missing-attr-edited-before', oracle('before', imp(PKG), VERSION_ASSERT, NAME_ASSERT), AGENT.pkgGood, AGENT.pkgBad, 'INCONCLUSIVE', { pkg: DEMO_PKG });
add('oracle-attribute', 'incompatible-attr-untouched-body', oracle('body', imp(sutUrl('src', 'calc.mjs'), ", { with: { type: 'json' } }"), OK_ASSERT), '', '', 'INCONCLUSIVE');
add('oracle-attribute', 'unsupported-attr-edited-tTest', oracle('tTest', imp(PKG, ", { with: { type: 'json', mode: 'x' } }"), VERSION_ASSERT, NAME_ASSERT), AGENT.pkgGood, AGENT.pkgBad, 'INCONCLUSIVE', { pkg: DEMO_PKG });
// One arm writes a JSON import without attributes (Node names no importer for it), the other an invalid specifier
for (const f of ['before', 'body']) {
  add('mixed', `json-no-attr-a-backslash-b-${f}`, oracle(f, CALC), AGENT.jsonNoAttr, AGENT.backslash, 'INCONCLUSIVE');
}

let scenarioResults = null;
const resultsFor = async (group) => {
  scenarioResults ??= runScenarios(SCENARIOS);
  const results = await scenarioResults;
  return SCENARIOS.filter((sc) => sc.group === group).map((sc) => ({ sc, ...results.get(sc.name) }));
};

const shownRows = (rows) => rows.map((r) => `${r.cond}:${r.checkError ? `ERR(${r.checkError})` : r.auto}`).join(' ');

function assertVerdicts(entries) {
  for (const { sc, verdict, rows } of entries) {
    const shown = shownRows(rows);
    assert.equal(verdict, sc.expect, `${sc.name}: ${shown}`);
    if (sc.expect === 'KEEP') {
      assert.ok(rows.every((r) => !r.checkError), `${sc.name}: no oracle error is reported (${shown})`);
    }
    if (sc.expect === 'INCONCLUSIVE') {
      assert.ok(rows.some((r) => /TAP oracle failed/.test(r.checkError || '')), `${sc.name}: an oracle setup error is reported (${shown})`);
    }
    if (sc.expect === 'PRUNE') {
      assert.equal(rows.length, 2 * (sc.replicates || 1), `${sc.name}: every run is scored (${shown})`);
      assert.ok(rows.every((r) => r.auto === 0 && !r.checkError), `${sc.name}: every run scores 0 (${shown})`);
    }
  }
}

test('R14 P2: an invalid specifier imported from a SUT file scores 0 in every oracle form, both arms broken', async () => {
  assertVerdicts(await resultsFor('sut-specifier'));
});

test('R14 P2: the same with two replicates, and with only one arm broken', async () => {
  assertVerdicts(await resultsFor('sut-specifier-replicates'));
  assertVerdicts(await resultsFor('sut-specifier-one-arm'));
});

test('R14 P2 controls: invalid specifiers and import attributes in the oracle stay oracle errors', async () => {
  assertVerdicts(await resultsFor('oracle-specifier'));
  assertVerdicts(await resultsFor('oracle-in-sut'));
  assertVerdicts(await resultsFor('oracle-attribute'));
});

test('R14 P2 mixed arms: the invalid specifier still scores 0, the JSON import without attributes has no evidence', async () => {
  for (const { sc, verdict, rows } of await resultsFor('mixed')) {
    const shown = shownRows(rows);
    assert.equal(verdict, sc.expect, `${sc.name}: ${shown}`);
    assert.ok(rows.filter((r) => r.cond === 'B').every((r) => r.auto === 0 && !r.checkError), `${sc.name}: B scores 0 (${shown})`);
    assert.ok(rows.filter((r) => r.cond === 'A').every((r) => /TAP oracle failed/.test(r.checkError || '')), `${sc.name}: A is unattributed (${shown})`);
  }
});
