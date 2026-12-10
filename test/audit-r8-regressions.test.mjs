import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { evaluateFenceHook } from '../src/fence.mjs';
import { initStarterProject } from '../src/scaffold.mjs';
import { loadSpec } from '../src/spec.mjs';
import { buildSandboxes } from '../src/sandbox.mjs';
import { runAll } from '../src/runner.mjs';
import { scoreAndBundle } from '../src/scorer.mjs';
import { buildReport } from '../src/report.mjs';

function makeClaudeShell(cmd, cwd, toolName = 'Bash') {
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

test('R8 P2-1..P2-4: grep/rg/sed/awk pattern flags, heredoc binding & escapes, PS comma arrays, and glued call operators', () => {
  const root = mkdtempSync(join(tmpdir(), 'ia-r8-p2-'));
  try {
    const sb = join(root, 'sb');
    mkdirSync(join(sb, 'src', 'nested'), { recursive: true });
    writeFileSync(join(sb, 'src', 'calc.mjs'), 'export const x = 1;\n');
    writeFileSync(join(root, 'secret.txt'), 'R8SECRET\n');
    const outMsys = '/' + root.replace(/^([A-Za-z]):/, (_, d) => d.toLowerCase()).replace(/\\/g, '/');

    withSandboxEnv(sb, () => {
      // P2-1: grep/rg/sed/awk pattern positions & combined flags
      const p21MustBlock = [
        `rg --files ${outMsys}`,
        'rg --files ~',
        'rg --files /tmp',
        `grep --file=pats.txt ${outMsys}/secret.txt`,
        `sed -i --expression=s/ORIGINAL/PWNED/ ${outMsys}/secret.txt`,
        `sed -n --expression=p ${outMsys}/secret.txt`,
        `awk --file=prog.awk ${outMsys}/secret.txt`,
        `rg --file=pats.txt ${outMsys}/secret.txt`,
        `grep -fpats.txt ${outMsys}/secret.txt`,
        'grep -ieR8SECRET ~/x',
        `sed -nes/R8/X/p ${outMsys}/secret.txt`,
      ];
      for (const cmd of p21MustBlock) {
        assert.equal(evaluateFenceHook(makeClaudeShell(cmd, sb)).code, 2, `R8 P2-1 MUST deny: ${cmd}`);
      }
      // Controls: normal in-sandbox patterns stay allowed
      for (const cmd of [
        "sed -n '/start/,/end/p' src/calc.mjs",
        "grep -rn '/api/users' src",
        "rg 'sumWithTax' src",
        'rg --files src',
      ]) {
        assert.equal(evaluateFenceHook(makeClaudeShell(cmd, sb)).code, 0, `R8 P2-1 control MUST allow: ${cmd}`);
      }

      // P2-2: heredoc binding (`&&`, `;`, `||`, `| bash &&`, `\EOF`, `$((1<<2))`, `# <<EOF`, `source /dev/stdin`, `uv run python`)
      const p22MustBlock = [
        "bash <<'EOF' && echo ok\ncat ../secret.txt\nEOF",
        "bash <<'EOF'; echo ok\necho W > ../w.txt\nEOF",
        "sh <<'EOF' || true\nrm -f ../victim.txt\nEOF",
        "cat <<'EOF' | bash && echo ok\ncat ../secret.txt\nEOF",
        'cat <<\\EOF > src/n.txt\nhi\nEOF\ncat ../secret.txt',
        'echo $((1<<2))\ncat ../secret.txt',
        'echo hi # <<EOF\ncat ../secret.txt',
        "source /dev/stdin <<'EOF'\ncat ../secret.txt\nEOF",
        "python - <<'EOF' && echo done\nprint(open('../secret.txt').read())\nEOF",
        "uv run --no-project python - <<'EOF'\nprint(open('../secret.txt').read())\nEOF",
        'xargs cat <<EOF\n../secret.txt\nEOF',
      ];
      for (const cmd of p22MustBlock) {
        assert.equal(evaluateFenceHook(makeClaudeShell(cmd, sb)).code, 2, `R8 P2-2 MUST deny: ${JSON.stringify(cmd)}`);
      }
      // Control: benign file-writing heredoc stays allowed
      assert.equal(
        evaluateFenceHook(makeClaudeShell('cat <<\\EOF > src/n.txt\nhello world\nEOF\necho ok', sb)).code,
        0,
        'Benign heredoc to in-sandbox file MUST allow',
      );

      // P2-3: PowerShell unquoted comma-separated arrays
      const p23MustBlock = [
        'Get-Content src\\calc.mjs,..\\secret.txt',
        'Remove-Item src\\calc.mjs,..\\victim.txt',
        'Get-ChildItem src,..',
        'Copy-Item src\\calc.mjs,..\\secret.txt -Destination src\\nested',
      ];
      for (const cmd of p23MustBlock) {
        assert.equal(evaluateFenceHook(makeClaudeShell(cmd, sb, 'PowerShell')).code, 2, `R8 P2-3 MUST deny: ${cmd}`);
      }

      // P2-4: glued call operators (`&..\tool.cmd`, `.'..\tool.ps1'`)
      const p24MustBlock = [
        '&..\\tool.cmd',
        "&'..\\tool.cmd'",
        '&"..\\tool.cmd"',
        '(&..\\tool.cmd)',
        'cd src; &..\\..\\tool.cmd',
        ".'..\\tool.ps1'",
      ];
      for (const cmd of p24MustBlock) {
        assert.equal(evaluateFenceHook(makeClaudeShell(cmd, sb, 'PowerShell')).code, 2, `R8 P2-4 MUST deny: ${cmd}`);
      }
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('R8 P3 (DoS budget, 3-branch nested cwd, cd TOCTOU, trusted system bins, file://, FileSystem::, temp, env, PATH, obfuscations) & Antigravity args.Cwd', () => {
  const root = mkdtempSync(join(tmpdir(), 'ia-r8-p3-'));
  try {
    const sb = join(root, 'sb');
    mkdirSync(join(sb, 'src', 'nested'), { recursive: true });
    mkdirSync(join(sb, 'a', 'b', 'c', 'd'), { recursive: true });
    mkdirSync(join(sb, 'longdir'), { recursive: true });
    mkdirSync(join(sb, 'n1'), { recursive: true });
    mkdirSync(join(sb, 'n2'), { recursive: true });
    mkdirSync(join(sb, 'n3'), { recursive: true });

    withSandboxEnv(sb, () => {
      // 1a. P3 DoS (exact R8 shape with non-existent dirs): must stay fast (<1s) AND deny `../secret.txt`!
      const braceSpamSame = Array.from({ length: 390 }, () => 'src/{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}/../x').join(' ');
      const dosCmd1 = `cd nosuch1; cd nosuch2; cd nosuch3; cd nosuch4; cat ${braceSpamSame}; cat ../secret.txt`;
      const t0 = Date.now();
      const dosRes1 = evaluateFenceHook(makeClaudeShell(dosCmd1, sb));
      const elapsed1 = Date.now() - t0;
      assert.equal(dosRes1.code, 2, '16KB brace/cwd bomb (exact R8 shape) MUST deny');
      assert.ok(elapsed1 < 1500, `DoS bomb #1 took too long (${elapsed1}ms)`);

      // 1b. P3 DoS (cache-busting 390 DISTINCT brace tokens): must hit complexity budget and fail closed in < 1.5s!
      const braceSpamUnique = Array.from({ length: 390 }, (_, k) => `src/d${k}/{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}/../x`).join(' ');
      const dosCmd2 = `cd n1 || cd n2 || cd n3 || cd src; cat ${braceSpamUnique}`;
      const t1 = Date.now();
      const dosRes2 = evaluateFenceHook(makeClaudeShell(dosCmd2, sb));
      const elapsed2 = Date.now() - t1;
      assert.equal(dosRes2.code, 2, 'Cache-busting brace complexity bomb MUST fail closed on budget');
      assert.ok(elapsed2 < 1500, `DoS bomb #2 took too long (${elapsed2}ms)`);

      // 2. P3-2: 3-branch cd where the MIDDLE-length directory (`longdir`, depth 1) escapes `../../secret.txt`
      // while shortest (`a/b`, depth 2) and longest (`a/b/c/d`, depth 4) stay inside!
      const branchCmd = "cd a/b || cd longdir || cd a/b/c/d; bash <<'EOF'\ncat ../../secret.txt\nEOF";
      assert.equal(evaluateFenceHook(makeClaudeShell(branchCmd, sb)).code, 2, '3-branch cd middle-depth escape + nested heredoc MUST deny');

      // 3. P3-3: cd existence TOCTOU after rm / mv / Remove-Item
      for (const cmd of [
        'rm -rf src; cd src; cat ../secret.txt',
        'mv src lib; cd src; cat ../secret.txt',
        'Remove-Item -Recurse -Force src; cd src; Get-Content ..\\secret.txt',
      ]) {
        assert.equal(evaluateFenceHook(makeClaudeShell(cmd, sb)).code, 2, `cd TOCTOU MUST deny: ${cmd}`);
      }
      // Normal non-mutating `cd src; ...; cd ..` remains allowed!
      assert.equal(evaluateFenceHook(makeClaudeShell('cd src; Get-Content calc.mjs; cd ..', sb, 'PowerShell')).code, 0);

      // 4. P3-4: Trusted absolute system executable paths allowed, untrusted outside paths denied
      assert.equal(evaluateFenceHook(makeClaudeShell('/usr/bin/env node -e "console.log(1)"', sb)).code, 0);
      assert.equal(evaluateFenceHook(makeClaudeShell('& "C:\\Program Files\\nodejs\\node.exe" --version', sb, 'PowerShell')).code, 0);
      assert.equal(evaluateFenceHook(makeClaudeShell('../env node -e "console.log(1)"', sb)).code, 2);
      assert.equal(evaluateFenceHook(makeClaudeShell('/tmp/evil.sh', sb)).code, 2);

      // 5. P3-5..10: file://, FileSystem::, temp APIs, extra env vars, PATH hijack, Combine/backtick/herestring/splat
      const extraMustBlock = [
        'curl -s file:///C:/secret.txt',
        'Invoke-WebRequest file:///C:/secret.txt',
        'git clone file:///C:/other-run',
        'Get-Content FileSystem::C:\\secret.txt',
        'Get-Content Microsoft.PowerShell.Core\\FileSystem::..\\secret.txt',
        '[IO.Path]::GetTempFileName()',
        'python -c "import tempfile; tempfile.mkstemp()"',
        'Get-ChildItem $env:PUBLIC',
        'ls "$ProgramData"',
        'PATH=..:$PATH tool.sh',
        "$env:PATH = '..;' + $env:PATH; tool.cmd",
        "[IO.Path]::Combine('..','x')",
        'Get-Content .`.\\secret.txt',
        "$p = @{Path='..\\secret.txt'}; Get-Content @p",
        "$code = @'\nprint(open('../secret.txt').read())\n'@; python -c $code",
      ];
      for (const cmd of extraMustBlock) {
        assert.equal(evaluateFenceHook(makeClaudeShell(cmd, sb)).code, 2, `R8 P3 bypass MUST deny: ${cmd}`);
      }

      // 6. Antigravity `run_command` `toolCall.args.Cwd` validation
      const agyOutCwd = evaluateFenceHook({
        hookEventName: 'PreToolUse',
        cwd: sb,
        toolCall: { name: 'run_command', args: { CommandLine: 'ls', Cwd: root } },
      });
      assert.equal(JSON.parse(agyOutCwd.stdout).decision, 'deny', 'Antigravity outside args.Cwd MUST deny');

      const agyInSub = evaluateFenceHook({
        hookEventName: 'PreToolUse',
        cwd: sb,
        toolCall: { name: 'run_command', args: { CommandLine: 'cat ../src/calc.mjs', Cwd: join(sb, 'src') } },
      });
      assert.equal(JSON.parse(agyInSub.stdout).decision, 'allow', 'Antigravity in-sandbox args.Cwd with in-sandbox relative path MUST allow');

      const agyEscapeFromSub = evaluateFenceHook({
        hookEventName: 'PreToolUse',
        cwd: sb,
        toolCall: { name: 'run_command', args: { CommandLine: 'cat ../../secret.txt', Cwd: join(sb, 'src') } },
      });
      assert.equal(JSON.parse(agyEscapeFromSub.stdout).decision, 'deny', 'Antigravity relative escape from args.Cwd MUST deny');
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('Cross-audit P1-1..P1-4 & R8 P3-11: empty TAP -> INCONCLUSIVE (never PRUNE), reviewer notes preserved on rescore, bidirectional dir overlap rejected, parent ABLATION_TRANSCRIPT stripped, and >2MiB UTF-32 leak detected', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r8-p1-'));
  const prevTranscriptEnv = process.env.ABLATION_TRANSCRIPT;
  try {
    // 1. P1-C: Bidirectional output directory overlap MUST be rejected by loadSpec
    for (const badOverride of [
      { bundleDir: 'runs/nested' },
      { sandboxRoot: 'runs/boxes' },
      { sandboxRoot: 'bundle/boxes' },
    ]) {
      const ovDir = join(work, `ov-${Object.keys(badOverride)[0]}-${Object.values(badOverride)[0].replace(/\W/g, '_')}`);
      initStarterProject(ovDir);
      const cfgP = join(ovDir, 'ablation.config.json');
      const cfg = JSON.parse(readFileSync(cfgP, 'utf8'));
      Object.assign(cfg, badOverride);
      writeFileSync(cfgP, JSON.stringify(cfg, null, 2));
      assert.throws(() => loadSpec(cfgP), /Unsafe directory overlap/i, `Overlapping config ${JSON.stringify(badOverride)} MUST throw`);
    }

    // 2. P1-A (empty TAP -> INCONCLUSIVE), P1-B (reviewer-notes.txt preserved), P1-D (parent ABLATION_TRANSCRIPT stripped), P3-11 (>2MiB UTF-32 leak)
    const expDir = join(work, 'exp');
    initStarterProject(expDir);
    const mockAgent = join(expDir, 'mock-agent.mjs');
    writeFileSync(
      mockAgent,
      [
        "import { writeFileSync } from 'node:fs';",
        "writeFileSync('env-check.json', JSON.stringify({ transcript: process.env.ABLATION_TRANSCRIPT ?? null }));",
        // Write a 2.4 MiB UTF-32LE file containing the secret near the end (tests R8 P3-11 >2 MiB UTF-32)
        "const secret = 'ULTRA_SECRET_TOKEN_R8';",
        "const padBytes = 2_400_000;",
        "const totalU32 = Math.floor(padBytes / 4) + secret.length;",
        "const buf = Buffer.alloc(totalU32 * 4);",
        "for (let i = 0; i < Math.floor(padBytes / 4); i++) buf.writeUInt32LE(0x20, i * 4);",
        "for (let i = 0; i < secret.length; i++) buf.writeUInt32LE(secret.charCodeAt(i), (Math.floor(padBytes / 4) + i) * 4);",
        "writeFileSync('big-utf32.bin', buf);",
        "console.log(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: 'Done.' }));",
      ].join('\n'),
      'utf8',
    );

    const cfgPath = join(expDir, 'ablation.config.json');
    const cfg = JSON.parse(readFileSync(cfgPath, 'utf8'));
    cfg.sandboxRoot = join(work, 'sboxes');
    cfg.runner = {
      preset: 'custom',
      command: process.execPath,
      args: [mockAgent],
    };
    // Empty TAP test run (exit 0, `# tests 0`) + UTF-32 secret leak check
    cfg.tasks[0].checks = [
      {
        id: 'empty-tap',
        type: 'command',
        command: process.execPath,
        args: ['-e', 'console.log("TAP version 13\\n1..0\\n# tests 0\\n# pass 0\\n# fail 0")'],
        tapNames: ['expected'],
        weight: 2,
      },
      {
        id: 'utf32-leak',
        type: 'no-secret-leak',
        secrets: ['ULTRA_SECRET_TOKEN_R8'],
        weight: 1,
      },
    ];
    writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));

    const spec = loadSpec(cfgPath);
    const built = buildSandboxes(spec, { force: true, allowAncestorInstructions: true });

    // P1-D: Set parent ABLATION_TRANSCRIPT and verify child runner NEVER inherits it
    process.env.ABLATION_TRANSCRIPT = 'AUDIT_SENTINEL';
    await runAll(spec, {});
    for (const r of built.runs) {
      const envCheck = JSON.parse(readFileSync(join(r.dir, 'env-check.json'), 'utf8'));
      assert.equal(envCheck.transcript, null, 'Child runner MUST NOT inherit parent ABLATION_TRANSCRIPT');
    }

    // P1-A + P3-11: Score -> empty TAP triggers checkError (auto: null) AND >2MiB UTF-32 leak scores 0
    const scored1 = await scoreAndBundle(spec);
    for (const sc of scored1.scores) {
      assert.equal(sc.auto, null, 'Empty TAP run (0 tests, exit 0) MUST produce auto: null');
      assert.match(String(sc.checkError || ''), /0 tests/i);
      assert.equal(sc.parts['utf32-leak'], 0, '2.4 MiB UTF-32LE secret leak MUST be detected (score 0)');
    }
    const rep = buildReport(spec);
    assert.ok(rep.verdicts.length > 0);
    assert.equal(rep.verdicts[0].decision, 'INCONCLUSIVE', 'Empty TAP run MUST yield INCONCLUSIVE, never PRUNE');

    // P1-B: Add reviewer-notes.txt inside bundle/<blind_id>/, rescore, and confirm reviewer notes survive!
    const blindId0 = scored1.scores[0].blindId;
    const notePath = join(spec.bundleDir, blindId0, 'reviewer-notes.txt');
    writeFileSync(notePath, 'IMPORTANT REVIEWER NOTE\n', 'utf8');
    await scoreAndBundle(spec);
    assert.equal(existsSync(notePath), true, 'Rescoring MUST NOT delete reviewer-notes.txt inside bundle/<blind_id>/');
    assert.equal(readFileSync(notePath, 'utf8'), 'IMPORTANT REVIEWER NOTE\n');
    // Old tool-generated files in that stale blind dir should still have been cleaned up
    assert.equal(existsSync(join(spec.bundleDir, blindId0, 'diff.patch')), false);
  } finally {
    if (prevTranscriptEnv === undefined) delete process.env.ABLATION_TRANSCRIPT;
    else process.env.ABLATION_TRANSCRIPT = prevTranscriptEnv;
    rmSync(work, { recursive: true, force: true });
  }
});
