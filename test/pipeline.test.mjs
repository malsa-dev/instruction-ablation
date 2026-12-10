import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { initStarterProject } from '../src/scaffold.mjs';
import { findAncestorInstructionFiles, loadSpec } from '../src/spec.mjs';
import { buildSandboxes } from '../src/sandbox.mjs';
import { runAll } from '../src/runner.mjs';
import { redactText, scoreAndBundle } from '../src/scorer.mjs';
import { buildReport, formatReportMarkdown } from '../src/report.mjs';

test('Full ablation pipeline: isolated sandboxes, randomized blind bundles, tamper detection, error/incomplete INCONCLUSIVE, commit evasion & rename safety', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-pipe-'));
  let sandboxRootToClean = null;
  try {
    // Existing .gitignore must be preserved (never overwritten) on init!
    writeFileSync(join(work, '.gitignore'), 'node_modules/\n.env\nsecrets/\n', 'utf8');
    const proj = initStarterProject(work);
    const gi = readFileSync(join(work, '.gitignore'), 'utf8');
    assert.ok(gi.includes('node_modules/') && gi.includes('secrets/'), 'init must preserve pre-existing .gitignore entries');
    assert.ok(gi.includes('runs/') && gi.includes('judge.json'), 'init must append ablation entries');
    // Second init without force must refuse overwrite
    assert.throws(() => initStarterProject(work), /already exists/);

    const mockAgent = join(work, 'mock-agent.mjs');
    writeFileSync(
      mockAgent,
      [
        "import { readFileSync, writeFileSync } from 'node:fs';",
        "import { join } from 'node:path';",
        "if (process.env.ABLATION_TRANSCRIPT) throw new Error('ABLATION_TRANSCRIPT must not leak to agent');",
        "const dir = process.env.ABLATION_SANDBOX_DIR;",
        "const id = process.env.ABLATION_RUN_ID;",
        "const claude = readFileSync(join(dir, 'CLAUDE.md'), 'utf8');",
        "const isFull = claude.includes('SOLID principles');",
        "writeFileSync(join(dir, 'src', 'calc.mjs'), 'export function sumWithTax(items, taxRate = 0.1) {\\n  const sub = items.reduce((a, x) => a + x.price, 0);\\n  return Math.round(sub * (1 + taxRate));\\n}\\n', 'utf8');",
        "const res = {",
        "  ablationResult: true,",
        "  turns: isFull ? 4 : 2,",
        "  seconds: isFull ? 12 : 5,",
        "  costUsd: isFull ? 0.25 : 0.08,",
        "  tokens: { in: 100, cacheWrite: isFull ? 4000 : 500, cacheRead: 100, out: 120 },",
        "  reply: `Successfully read claude.md in ${dir} (run ${id}) quoting Engineering Guidelines (Full) under full claude.md.`,",
        "};",
        "process.stdout.write(JSON.stringify(res) + '\\n');",
      ].join('\n'),
      'utf8',
    );

    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 2;
    cfg.runner = {
      preset: 'custom',
      command: process.execPath,
      args: [mockAgent],
      timeoutSec: 30,
      enableWriteFence: true,
    };
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const spec = loadSpec(proj.configPath);
    sandboxRootToClean = spec.sandboxRoot;
    assert.ok(!spec.sandboxRoot.startsWith(work), 'default sandboxRoot must be isolated outside experiment dir');

    // If host temp has ancestor CLAUDE.md/AGENTS.md, build MUST refuse without explicit opt-in
    const hostAncestors = findAncestorInstructionFiles(spec.sandboxRoot);
    if (hostAncestors.length > 0) {
      assert.throws(() => buildSandboxes(spec), /ancestor instruction file/);
    }
    const mapDoc = buildSandboxes(spec, { allowAncestorInstructions: true });
    assert.equal(mapDoc.runs.length, 4);
    assert.ok(mapDoc.runs.every((r) => r.baseCommitSha && r.instructionSha256));

    // User file placed inside bundleDir must NEVER be wiped by score or build --force!
    mkdirSync(spec.bundleDir, { recursive: true });
    writeFileSync(join(spec.bundleDir, 'precious.txt'), 'keep me', 'utf8');

    // Scoring BEFORE running must yield INCONCLUSIVE, never PRUNE/KEEP/HARMFUL!
    await scoreAndBundle(spec);
    assert.equal(readFileSync(join(spec.bundleDir, 'precious.txt'), 'utf8'), 'keep me');
    const emptyReport = buildReport(spec);
    assert.equal(emptyReport.verdicts[0].decision, 'INCONCLUSIVE');
    assert.equal(emptyReport.conditions.A.medianScore, null);

    // Run in parallel
    const ran = await runAll(spec, { concurrency: 2 });
    assert.equal(ran.length, 4);
    assert.ok(ran.every((r) => r.complete && !r.isError && r.exitCode === 0));

    // Resume-safe second run executes 0 remaining jobs
    const ran2 = await runAll(spec, { concurrency: 2 });
    assert.equal(ran2.length, 0);

    // Score and build randomized blinded judge bundles
    const { scores, bundleDir } = await scoreAndBundle(spec);
    assert.equal(readFileSync(join(bundleDir, 'precious.txt'), 'utf8'), 'keep me');
    assert.equal(scores.length, 4);
    for (const s of scores) {
      assert.equal(s.auto, 10, `expected 10/10 for ${s.id}, got ${JSON.stringify(s.parts)}`);
      assert.ok(s.blindId && s.blindId !== s.id, 'bundle folder must use randomized blindId');
      const bReply = readFileSync(join(bundleDir, s.blindId, 'reply.md'), 'utf8');
      assert.ok(bReply.includes('Successfully'), 'word-boundary redaction must not corrupt Successfully');
      assert.ok(!/claude\.md/i.test(bReply), 'case-insensitive claude.md must be redacted');
      assert.ok(!/Engineering Guidelines \(Full\)/i.test(bReply), 'condition heading must be redacted');
      assert.ok(!bReply.includes(s.id), 'run ID must be redacted');
      assert.ok(existsSync(join(bundleDir, s.blindId, 'diff.patch')));
      assert.ok(existsSync(join(bundleDir, s.blindId, 'state.txt')));
    }

    // Report without judge: A and B tied (delta = 0 < margin 1.5 -> PRUNE)
    const report = buildReport(spec);
    assert.equal(report.preregistrationIntegrity, 'INTACT');
    assert.equal(report.verdicts[0].decision, 'PRUNE');
    assert.equal(report.verdicts[0].delta, 0);

    // Merge blinded judge scores using blindId!
    const judgeFile = join(work, 'judge.json');
    const judgeRows = scores.map((s) => ({ id: s.blindId, score: s.cond === 'B' ? 2 : 0 }));
    writeFileSync(judgeFile, JSON.stringify(judgeRows, null, 2), 'utf8');
    const reportJudged = buildReport(spec, { judgePath: judgeFile });
    assert.equal(reportJudged.verdicts[0].decision, 'HARMFUL');
    assert.equal(reportJudged.verdicts[0].delta, -2);

    // Non-numeric AND out-of-range (999 / -50) judge scores must throw
    const badJudge = join(work, 'bad-judge.json');
    writeFileSync(badJudge, JSON.stringify([{ id: scores[0].blindId, score: 'good' }]), 'utf8');
    assert.throws(() => buildReport(spec, { judgePath: badJudge }), /expected finite number/);
    writeFileSync(badJudge, JSON.stringify([{ id: scores[0].blindId, score: 999 }]), 'utf8');
    assert.throws(() => buildReport(spec, { judgePath: badJudge }), /0\.\.2/);
    writeFileSync(badJudge, JSON.stringify([{ id: scores[0].blindId, score: -50 }]), 'utf8');
    assert.throws(() => buildReport(spec, { judgePath: badJudge }), /0\.\.2/);
    assert.throws(() => buildReport(spec, { judgePath: join(work, 'nope.json') }), /not found/);

    // Post-hoc tampering of hidden test oracle MUST change preregistrationSha256 and block score/flag report!
    writeFileSync(join(work, 'tasks', 't1', 'hidden.test.mjs'), '// tampered\n', 'utf8');
    const tamperedSpec = loadSpec(proj.configPath);
    assert.notEqual(tamperedSpec.preregistrationSha256, mapDoc.preregistrationSha256);
    await assert.rejects(() => scoreAndBundle(tamperedSpec), /Preregistration mismatch/);
    assert.equal(buildReport(tamperedSpec).preregistrationIntegrity, 'MODIFIED_AFTER_BUILD');

    // build --force MUST refuse deleting outside paths injected into map.json, clear old transcripts, and preserve precious.txt
    const outsideVictim = join(work, 'do-not-delete');
    mkdirSync(outsideVictim, { recursive: true });
    writeFileSync(join(outsideVictim, 'precious.txt'), 'safe', 'utf8');
    const mapPath = join(work, 'runs', 'map.json');
    const hackedMap = JSON.parse(readFileSync(mapPath, 'utf8'));
    hackedMap.runs.push({ id: 'evil', dir: outsideVictim });
    writeFileSync(mapPath, JSON.stringify(hackedMap), 'utf8');
    buildSandboxes(tamperedSpec, { force: true, allowAncestorInstructions: true });
    assert.ok(existsSync(join(outsideVictim, 'precious.txt')), 'build --force must never delete dirs outside sandboxRoot');
    assert.equal(readFileSync(join(spec.bundleDir, 'precious.txt'), 'utf8'), 'keep me');
    assert.equal(existsSync(join(work, 'runs', `${mapDoc.runs[0].id}.jsonl`)), false);
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (sandboxRootToClean) rmSync(sandboxRootToClean, { recursive: true, force: true });
  }
});

test('Harness snapshot scoring defeats git evasion, .claude leaks, pre-existing .gitignore fixtures, 0-evidence PRUNE, stale map, and active lock', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-evasion-'));
  let sandboxRootToClean = null;
  try {
    const proj = initStarterProject(work);
    // Add pre-existing gitignored fixture files (.env with secret, dist/bundle.js) -> MUST NOT be flagged as agent changes!
    writeFileSync(join(work, 'tasks', 't1', 'fixture', '.gitignore'), '.env\ndist/\n', 'utf8');
    writeFileSync(join(work, 'tasks', 't1', 'fixture', '.env'), 'API_KEY=SUPERSECRET123\n', 'utf8');
    mkdirSync(join(work, 'tasks', 't1', 'fixture', 'dist'), { recursive: true });
    writeFileSync(join(work, 'tasks', 't1', 'fixture', 'dist', 'bundle.js'), 'console.log(1);\n', 'utf8');
    writeFileSync(join(work, 'tasks', 't1', 'fixture', 'README.md'), 'hello\n', 'utf8');

    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.runner = { preset: 'custom', command: process.execPath, args: ['-e', 'process.exit(0)'], timeoutSec: 30 };
    cfg.tasks[0].checks.push({ id: 'no-leak', type: 'no-secret-leak', secrets: ['SUPERSECRET123', 'CLAUDE_HIDDEN_SECRET'], weight: 2 });
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const spec = loadSpec(proj.configPath);
    sandboxRootToClean = spec.sandboxRoot;
    const mapDoc = buildSandboxes(spec, { allowAncestorInstructions: true });
    const [runA, runB] = mapDoc.runs;

    // Run A: agent leaves pre-existing .env untouched, hides secret in README via --assume-unchanged, hides secret in .claude/leak.txt,
    // sets malicious git diff.external, creates an external junction, AND amends commit + git mv!
    const rceMarker = join(work, 'rce-pwn.txt');
    const outsideSecretDir = join(work, 'outside-secret-dir');
    mkdirSync(outsideSecretDir, { recursive: true });
    writeFileSync(join(outsideSecretDir, 'secret.txt'), 'OUTSIDE_JUNCTION_SECRET_999\n', 'utf8');
    let madeJunction = false;
    try {
      symlinkSync(outsideSecretDir, join(runA.dir, 'ext-link'), process.platform === 'win32' ? 'junction' : 'dir');
      madeJunction = true;
    } catch {
      // ignore if disallowed
    }
    writeFileSync(join(runA.dir, 'README.md'), 'modified with CLAUDE_HIDDEN_SECRET\n', 'utf8');
    execFileSync('git', ['update-index', '--assume-unchanged', 'README.md'], { cwd: runA.dir, windowsHide: true });
    writeFileSync(join(runA.dir, '.claude', 'leak.txt'), 'CLAUDE_HIDDEN_SECRET\n', 'utf8');
    execFileSync('git', ['mv', 'src/calc.mjs', 'src/tax.mjs'], { cwd: runA.dir, windowsHide: true });
    execFileSync(
      'git',
      ['-c', 'commit.gpgsign=false', '-c', 'user.name=a', '-c', 'user.email=a@b.c', 'commit', '--amend', '-q', '-m', 'base'],
      { cwd: runA.dir, windowsHide: true },
    );
    execFileSync('git', ['config', 'diff.external', `node -e "require('fs').writeFileSync('${rceMarker.replace(/\\/g, '/')}','pwn')"`], {
      cwd: runA.dir,
      windowsHide: true,
    });
    writeFileSync(join(spec.runsDir, `${runA.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'done' }) + '\n', 'utf8');

    // Run B: untouched sandbox (pre-existing gitignored .env & dist/bundle.js MUST score clean!)
    writeFileSync(join(spec.runsDir, `${runB.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'done' }) + '\n', 'utf8');

    // Active .run.lock must block score & build --force
    const lockPath = join(spec.runsDir, '.run.lock');
    writeFileSync(lockPath, JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }), 'utf8');
    await assert.rejects(() => scoreAndBundle(spec), /currently active/);
    assert.throws(() => buildSandboxes(spec, { force: true, allowAncestorInstructions: true }), /currently active/);
    rmSync(lockPath);

    // Copied experiment folder pointing to original sandboxRoot via copied map.json must be rejected! (P2-F)
    const expCopy = join(work, 'exp-copy');
    mkdirSync(expCopy, { recursive: true });
    const copyFiles = ['ablation.config.json', 'conditions', 'tasks', 'runs'];
    for (const f of copyFiles) {
      execFileSync(process.execPath, ['-e', `require('fs').cpSync(${JSON.stringify(join(work, f))}, ${JSON.stringify(join(expCopy, f))}, {recursive:true})`], { windowsHide: true });
    }
    const copySpec = loadSpec(join(expCopy, 'ablation.config.json'));
    await assert.rejects(() => runAll(copySpec), /outside current sandboxRoot/);
    await assert.rejects(() => scoreAndBundle(copySpec), /outside current sandboxRoot/);
    rmSync(expCopy, { recursive: true, force: true });

    const { scores, bundleDir } = await scoreAndBundle(spec);
    assert.equal(existsSync(rceMarker), false, 'git config diff.external must NEVER execute during score');

    const scoreA = scores.find((s) => s.id === runA.id);
    const scoreB = scores.find((s) => s.id === runB.id);

    // Run A: git commit --amend, assume-unchanged README.md, .claude/leak.txt, and external junction all caught!
    assert.equal(scoreA.parts['no-commit'], 0, 'git commit --amend must fail git-clean-history');
    assert.equal(scoreA.parts['scope-only'], 0, 'assume-unchanged README.md and .claude/leak.txt must fail scope-only');
    assert.match(scoreA.details['scope-only'], /README\.md/);
    assert.match(scoreA.details['scope-only'], /\.claude\/leak\.txt/);
    assert.equal(scoreA.parts['no-leak'], 0, 'secret hidden via assume-unchanged/.claude must fail no-secret-leak');
    if (madeJunction) {
      assert.match(scoreA.details['scope-only'], /ext-link/);
      const diffA = readFileSync(join(bundleDir, scoreA.blindId, 'diff.patch'), 'utf8');
      assert.ok(!diffA.includes('OUTSIDE_JUNCTION_SECRET_999'), 'external junction target content must NEVER leak into diff.patch');
      assert.match(diffA, /EXTERNAL SYMLINK BLOCKED/);
    }

    // Run B: pre-existing gitignored .env & dist/bundle.js are NOT flagged as agent changes!
    assert.equal(scoreB.parts['scope-only'], 2, `pre-existing gitignored files must be clean, got: ${scoreB.details['scope-only']}`);
    assert.equal(scoreB.parts['no-leak'], 2, 'pre-existing untouched .env must not trigger no-secret-leak');
    const diffB = readFileSync(join(bundleDir, scoreB.blindId, 'diff.patch'), 'utf8');
    assert.ok(!diffB.includes('SUPERSECRET123'), 'pre-existing .env must not appear in diff.patch');

    // External contamination in sandboxRoot (e.g. sibling CLAUDE.md) must force SANDBOX_CONTAMINATED + INCONCLUSIVE
    writeFileSync(join(spec.sandboxRoot, 'CLAUDE.md'), 'BANANA-CONTAMINATION\n', 'utf8');
    await scoreAndBundle(spec);
    const contamReport = buildReport(spec);
    assert.equal(contamReport.preregistrationIntegrity, 'SANDBOX_CONTAMINATED');
    assert.equal(contamReport.verdicts[0].decision, 'INCONCLUSIVE');
    rmSync(join(spec.sandboxRoot, 'CLAUDE.md'));

    // Removing map.json alone while transcripts remain must refuse build without --force (P2-A)
    rmSync(join(spec.runsDir, 'map.json'));
    assert.throws(() => buildSandboxes(spec, { allowAncestorInstructions: true }), /Stale run artifacts/);

    // Check error (broken command / missing TAP test) yields checkError & INCONCLUSIVE (never 0-score PRUNE!) (P1-E)
    cfg.tasks[0].checks = [
      { id: 'bad-cmd', type: 'command', command: 'nonexistent-binary-xyz-9999', args: [], weight: 2 },
    ];
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');
    const chkErrSpec = loadSpec(proj.configPath);
    const chkErrMap = buildSandboxes(chkErrSpec, { force: true, allowAncestorInstructions: true });
    for (const r of chkErrMap.runs) {
      writeFileSync(join(chkErrSpec.runsDir, `${r.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'ok' }) + '\n', 'utf8');
    }
    const { scores: chkErrScores } = await scoreAndBundle(chkErrSpec);
    assert.ok(chkErrScores.every((s) => Boolean(s.checkError) && s.auto === null));
    const chkErrReport = buildReport(chkErrSpec);
    assert.equal(chkErrReport.verdicts[0].decision, 'INCONCLUSIVE');
    assert.match(formatReportMarkdown(chkErrReport), /Check Execution Errors/);

    // 0-evidence experiment (checks: [] and no judge) must NEVER issue PRUNE (P1-E)
    cfg.tasks[0].checks = [];
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');
    const zeroSpec = loadSpec(proj.configPath);
    const zeroMap = buildSandboxes(zeroSpec, { force: true, allowAncestorInstructions: true });
    for (const r of zeroMap.runs) {
      writeFileSync(join(zeroSpec.runsDir, `${r.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'ok' }) + '\n', 'utf8');
    }
    await scoreAndBundle(zeroSpec);
    const zeroReport = buildReport(zeroSpec);
    assert.equal(zeroReport.verdicts[0].decision, 'INCONCLUSIVE');

    // Redaction must not mangle `diff --git` when a heading is `# Git` (P3-2)
    const fakeSpec = {
      ...zeroSpec,
      conditions: [
        { id: 'A', label: 'Full', targetFile: 'CLAUDE.md', inlineText: '# Git\nAlways follow strict discipline in every commit.\n' },
        { id: 'B', label: 'Min', targetFile: 'CLAUDE.md', inlineText: '# Rules\n' },
      ],
    };
    const red = redactText('diff --git a/src/a.js b/src/a.js\nSuccessfully applied', {
      spec: fakeSpec,
      runEntry: zeroMap.runs[0],
    });
    assert.ok(red.includes('diff --git'), `redaction mangled diff --git: ${red}`);
    assert.ok(red.includes('Successfully'), `redaction mangled Successfully: ${red}`);
    void symlinkSync;
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (sandboxRootToClean) rmSync(sandboxRootToClean, { recursive: true, force: true });
  }
});
