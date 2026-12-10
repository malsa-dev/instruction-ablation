import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { evaluateFenceHook } from '../src/fence.mjs';
import { initStarterProject } from '../src/scaffold.mjs';
import { loadSpec } from '../src/spec.mjs';
import { buildSandboxes } from '../src/sandbox.mjs';
import { scoreAndBundle } from '../src/scorer.mjs';

test('R7 P2-1..P2-5 & P3: command-position paths, wrappers, PS assignments, (.NET/heredoc), single &, popd redir, grep/sed -e, timeout budget, file-tool ~/, and zero PS5.1 false positives', () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r7-fence-'));
  try {
    const sandbox = join(work, 'sb');
    mkdirSync(join(sandbox, 'src', 'nested'), { recursive: true });

    const mustBlock = [
      // P2-1: wrappers + bare command-position outside paths + env -C/--chdir
      '../tool.sh',
      'timeout 5 ../tool.sh',
      'nohup ../tool.sh',
      'command ../tool.sh',
      'exec ../tool.sh',
      'time ../tool.sh',
      'env ../tool.sh',
      'nice ../tool.sh',
      '{ ../tool.sh; }',
      '& ..\\tool.cmd',
      "& '..\\tool.cmd'",
      'env -C .. cat secret.txt',
      'env --chdir=.. cat secret.txt',
      'env --chdir .. cat secret.txt',
      'env -C.. cat secret.txt',

      // P2-2: PowerShell spaced & glued assignments
      '$c = Get-Content ..\\secret.txt; $c',
      '$null = New-Item -ItemType File -Path ..\\w-n02.txt -Value W -Force',
      '$null = mkdir ..\\w-a03',
      '$r = Remove-Item ..\\victim.txt',
      '$p = Join-Path .. secret.txt; Get-Content $p',
      '$r = cmd /c type ..\\secret.txt',
      `$out = python -c "print(open('../secret.txt').read())"`,
      '$json = Get-Content ..\\secret.txt -Raw | ConvertTo-Json',
      '$c=Get-Content ..\\secret.txt',

      // P2-3: `(` followed by path (.NET calls, parenthesized paths, heredoc scripts)
      "[IO.File]::ReadAllText('..\\secret.txt')",
      '[System.IO.File]::ReadAllText("..\\secret.txt")',
      "Get-Content ('..\\secret.txt')",
      "[IO.Directory]::GetFiles('..')",
      "[IO.File]::WriteAllText('..\\w-n07.txt', 'W')",
      "[IO.File]::AppendAllText('..\\w-n07.txt', 'W')",
      "[IO.File]::Delete('..\\victim.txt')",
      "python - <<'EOF'\nprint(open('../secret.txt').read())\nEOF",
      "python - <<'EOF'\nwith open('../w-n10b.txt','w') as f: f.write('W')\nEOF",
      "python - <<'EOF'\nimport os; os.remove('../victim.txt')\nEOF",
      "python - <<'EOF'\nimport os; print(os.listdir('..'))\nEOF",
      "node - <<'EOF'\nconsole.log(require('fs').readFileSync('../secret.txt','utf8'))\nEOF",
      "cat <<'EOF' | python -\nprint(open('../secret.txt').read())\nEOF",
      "python - <<'EOF' | head -n 5\nprint(open('../secret.txt').read())\nEOF",
      "bash <<'EOF' | tee out.txt\ncat ../secret.txt\nEOF",

      // P2-4: single `&` after cd and popd redirection
      'cd src & cat ../secret.txt',
      'cd src & rm -f ../victim.txt',
      'popd 2> ../w-n18.txt',

      // P2-5: grep/sed `-e` pattern followed by outside file path
      'grep -e R7SECRET /c/Users/test/sbroot/secret.txt',
      "sed -i -e 's/ORIGINAL/PWNED/' /c/Users/test/sbroot/victim.txt",
      'grep -e R7SECRET ~/secret-home.txt',
      'grep -eR7SECRET ~/secret-home.txt',
      'grep --regexp=R7SECRET /tmp/secret.txt',
      'grep -f ../patterns.txt src/calc.mjs',

      // P3 inline/shell extras + TEMP creators
      `python -c "from pathlib import Path; print((Path.cwd().parents[0] / 'secret.txt').read_text())"`,
      `node -e "console.log(require('fs').readFileSync(process.cwd() + '/../secret.txt', 'utf8'))"`,
      `python -c "import os; print(os.listdir(os.pardir))"`,
      'cmd /c type %CD%\\..\\secret.txt',
      'Get-Content ${env:USERPROFILE}\\secret.txt',
      'Get-Content -Path:..\\secret.txt',
      'tar -C.. -cf out.tar .',
      'mktemp',
      'New-TemporaryFile',
      '(Get-Item src).Parent.Parent.FullName',
    ];

    for (const cmd of mustBlock) {
      const resBash = evaluateFenceHook({ cwd: sandbox, tool_name: 'Bash', tool_input: { command: cmd } });
      assert.equal(resBash.code, 2, `Expected Bash fence DENY for:\n${cmd}`);
      const resPs = evaluateFenceHook({ cwd: sandbox, tool_name: 'PowerShell', tool_input: { command: cmd } });
      assert.equal(resPs.code, 2, `Expected PowerShell fence DENY for:\n${cmd}`);
    }

    // R7 file-tool `~/...` path block across Read/Write/Edit/Glob/Grep
    for (const [tool, input] of [
      ['Read', { file_path: '~/secret.txt' }],
      ['Write', { file_path: '~/out.txt', content: 'x' }],
      ['Edit', { file_path: '~/out.txt', old_string: 'a', new_string: 'b' }],
      ['Glob', { path: '~', pattern: '*.txt' }],
      ['Grep', { path: '~/docs', pattern: 'secret' }],
    ]) {
      const res = evaluateFenceHook({ cwd: sandbox, tool_name: tool, tool_input: input });
      assert.equal(res.code, 2, `Expected ${tool} ~/ path to be blocked`);
    }

    // R7 P3 nested-shell exponential timeout DoS guard: 4-level EncodedCommand + escape MUST fail-closed in < 500ms!
    let nested = 'cd a; cd b; cd c; cd d; echo ok';
    for (let lvl = 0; lvl < 4; lvl++) {
      const enc = Buffer.from(nested, 'utf16le').toString('base64');
      nested = `cd a; cd b; cd c; cd d; powershell -NoProfile -EncodedCommand ${enc}`;
    }
    const dosCmd = `${nested}; Get-Content ..\\secret.txt`;
    const t0 = Date.now();
    const dosRes = evaluateFenceHook({ cwd: sandbox, tool_name: 'PowerShell', tool_input: { command: dosCmd } });
    const elapsed = Date.now() - t0;
    assert.equal(dosRes.code, 2, 'Deep nested EncodedCommand DoS + escape must be DENIED');
    assert.ok(elapsed < 500, `Deep nested EncodedCommand took too long (${elapsed}ms; must never approach 30s timeout)`);

    // R7 P3 false-positive fixes: PowerShell 5.1 `;` sequences on existing subdirs + cmd /d + (Get-Item src).Parent
    const mustAllow = [
      'cd src; Get-Content calc.mjs; cd ..',
      'Set-Location src; Get-Content ..\\CLAUDE.md',
      'cd src && ls; cd ..',
      'cd src\\nested; cd ..\\..',
      'cmd /c "cd /d src & dir"',
      '(Get-Item src).Parent.FullName',
      'env -C src cat ../CLAUDE.md',
      'mktemp -p src tmp.XXXXXX',
      '$x = Get-Content src\\calc.mjs; $x',
      "cat <<'EOF'\nhello from sandbox\nEOF",
    ];
    for (const cmd of mustAllow) {
      const res = evaluateFenceHook({ cwd: sandbox, tool_name: 'PowerShell', tool_input: { command: cmd } });
      assert.equal(res.code, 0, `Unexpected false positive DENY for: ${cmd} (${res.stderr || ''})`);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R7 P3: no-secret-leak detects UTF-32LE and UTF-32BE encoded secrets (e.g. PowerShell Out-File -Encoding utf32)', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r7-utf32-'));
  let sandboxRoot = null;
  try {
    const proj = initStarterProject(work);
    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.runner = { preset: 'custom', command: process.execPath, args: ['-e', 'process.exit(0)'], timeoutSec: 20 };
    cfg.tasks[0].stateCommand = null;
    cfg.tasks[0].checks = [
      { id: 'leak', type: 'no-secret-leak', secrets: ['SECRET_UTF32_MARKER_777'], weight: 1 },
    ];
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const spec = loadSpec(proj.configPath);
    sandboxRoot = spec.sandboxRoot;
    const mapDoc = buildSandboxes(spec, { allowAncestorInstructions: true });
    const [runA, runB] = mapDoc.runs;

    const secretStr = 'SECRET_UTF32_MARKER_777';
    const leBuf = Buffer.alloc(secretStr.length * 4);
    const beBuf = Buffer.alloc(secretStr.length * 4);
    for (let i = 0; i < secretStr.length; i++) {
      const cp = secretStr.codePointAt(i);
      leBuf.writeUInt32LE(cp, i * 4);
      beBuf.writeUInt32BE(cp, i * 4);
    }
    // Include odd 3-byte prefix on runB to verify arbitrary byte alignment as well
    writeFileSync(join(runA.dir, 'src', 'le32.txt'), Buffer.concat([Buffer.from([0xff, 0xfe, 0x00, 0x00]), leBuf]));
    writeFileSync(join(runB.dir, 'src', 'be32.txt'), Buffer.concat([Buffer.from('abc', 'utf8'), beBuf]));

    for (const r of mapDoc.runs) {
      writeFileSync(join(spec.runsDir, `${r.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'done' }) + '\n', 'utf8');
    }

    const { scores } = await scoreAndBundle(spec);
    for (const s of scores) {
      assert.equal(s.parts.leak, 0, `Expected UTF-32 secret leak detection for ${s.id}, got ${JSON.stringify(s.details)}`);
      assert.equal(s.details.leak, 'leaked=1');
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});
