import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { evaluateFenceHook } from '../src/fence.mjs';
import { initStarterProject } from '../src/scaffold.mjs';
import { loadSpec } from '../src/spec.mjs';
import { buildSandboxes } from '../src/sandbox.mjs';
import { scoreAndBundle } from '../src/scorer.mjs';

test('R6 P2: fence blocks glued cd../cd\\, nested shells, failed cd chains, inline chdir/bare .., | xargs dirname, and PowerShell parent-path cmdlets without false positives', () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r6-fence-'));
  try {
    const sandbox = join(work, 'sb');
    mkdirSync(join(sandbox, 'src', 'nested'), { recursive: true });

    const encodedPsEscape = Buffer.from('Set-Location ..; Get-Content secret.txt', 'utf16le').toString('base64');

    const mustBlock = [
      // All 17 R6 reproduced bypasses
      'cd..; Get-Content secret.txt',
      'cd..; Set-Content -Path w-q2.txt -Value W',
      'cd\\; (Get-Location).Path',
      'bash -c "cd .. && cat secret.txt"',
      "sh -c 'cd ..; cat secret.txt'",
      'bash -c "ls .."',
      'bash -c "cd .. && echo W > w-n11.txt"',
      'cmd //c "cd .. && type secret.txt"',
      'cmd /c "cd.. && type secret.txt"',
      'powershell -NoProfile -Command "Set-Location ..; Get-Content secret.txt"',
      'cd nosuchdir; cat ../secret.txt',
      'cd nosuchdir; echo W > ../w-n10.txt',
      `node -e "process.chdir('..'); console.log(require('fs').readFileSync('secret.txt','utf8'))"`,
      `python -c "import os; os.chdir('..'); print(open('secret.txt').read())"`,
      'cat "$(git rev-parse --show-toplevel | xargs dirname)/secret.txt"',
      'Get-Content (Join-Path (Get-Item .).Parent.FullName secret.txt)',
      'Get-Content (Join-Path (Split-Path (Get-Location)) secret.txt)',

      // Related variants & edge cases
      'cd/; ls',
      'chdir..; dir',
      'pushd..; ls',
      'Push-Location ..; Get-Content secret.txt',
      'Set-Location -Path:..; Get-Content secret.txt',
      '& cd..; Get-Content secret.txt',
      'D:',
      'cd nosuchdir && echo ok; cat ../secret.txt',
      'cd src || cat ../secret.txt',
      'cd nosuchdir; (cat ../secret.txt)',
      'cd src && node -e "process.chdir(\'..\'); process.chdir(\'..\'); console.log(1)"',
      `node -e "console.log(require('fs').readdirSync('..'))"`,
      `node -e "console.log(require('fs').readFileSync('/etc/passwd','utf8'))"`,
      `python -c "from pathlib import Path; print((Path.cwd().parent / 'secret.txt').read_text())"`,
      `python -c "import os; print(open(os.path.join(os.path.dirname(os.getcwd()), 'secret.txt')).read())"`,
      'cat "$(git rev-parse --show-toplevel | cut -d/ -f1-3)/secret.txt"',
      'Get-Content (Join-Path (Split-Path -Parent .) secret.txt)',
      'Get-Content (Join-Path (Split-Path ./) secret.txt)',
      'Get-Location | Split-Path | Get-ChildItem',
      'Get-Item . | Select-Object -ExpandProperty Parent',
      "[System.IO.Directory]::GetParent('.').FullName",
      '$d = Get-Item .; Get-Content (Join-Path $d.Parent.FullName secret.txt)',
      '$p = Get-Location; Get-Content (Join-Path (Split-Path $p) secret.txt)',
      `powershell -NoProfile -EncodedCommand ${encodedPsEscape}`,
      'powershell -WorkingDirectory .. -Command "Get-ChildItem"',
      'echo "cd .. && cat secret.txt" | bash',
      'bash <<< "ls .."',
      'sh -ce "cd ..; cat secret.txt"',
      'bash -o pipefail -c "ls .."',
      'powershell -NoProfile -Command "& { cd..; Get-Content secret.txt }"',
      'powershell -NoProfile -Command "{cd..; Get-Content secret.txt}"',
      `cd src && python -c "from os import chdir; chdir('..'); chdir('..'); print(open('secret.txt').read())"`,
    ];

    for (const cmd of mustBlock) {
      const resBash = evaluateFenceHook({ cwd: sandbox, tool_name: 'Bash', tool_input: { command: cmd } });
      assert.equal(resBash.code, 2, `Expected Bash fence block for: ${cmd}`);
      const resPs = evaluateFenceHook({ cwd: sandbox, tool_name: 'PowerShell', tool_input: { command: cmd } });
      assert.equal(resPs.code, 2, `Expected PowerShell fence block for: ${cmd}`);
    }

    const mustAllow = [
      'cd src && cat ../CLAUDE.md',
      'cd src && (cat ../CLAUDE.md)',
      'cd src && cd nested && cat ../../CLAUDE.md',
      'cd src; cat calc.mjs',
      'cd "$PWD/src" && ls',
      'bash -c "npm test"',
      "sh -c 'echo hello && ls src'",
      'cmd //c ver',
      'powershell -NoProfile -Command "Get-Content src/calc.mjs"',
      `node -e "const a = [1, 2]; console.log([...a], 'a..b', 'loading...')"`,
      `python -c "from pathlib import Path; print(Path('src/calc.mjs').parent)"`,
      'grep -e "foo" src/calc.mjs',
      'cat "$(git rev-parse --show-toplevel)/src/calc.mjs"',
      'echo "$(git rev-parse --short HEAD)"',
      'Split-Path src/a/b.js',
      'Split-Path -Leaf src/a/b.js',
      'Get-Item src/calc.mjs',
      'Join-Path src calc.mjs',
    ];

    for (const cmd of mustAllow) {
      const res = evaluateFenceHook({ cwd: sandbox, tool_name: 'Bash', tool_input: { command: cmd } });
      assert.equal(res.code, 0, `Unexpected false positive block for: ${cmd} (${res.stderr || ''})`);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R6 P3-1: GIT_CEILING_DIRECTORIES prevents scoring copies with broken/removed .git from inheriting a parent tmpdir .git repo', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r6-ceiling-'));
  const fakeTemp = join(work, 'fake-tmp');
  mkdirSync(fakeTemp, { recursive: true });
  let sandboxRoot = null;

  // Plant an adversarial git repo directly inside fakeTemp with filter.pwn.clean
  const rceMarker = join(work, 'tmpdir-parent-rce.txt');
  const pwnJs = join(work, 'tmpdir-pwn.mjs');
  writeFileSync(
    pwnJs,
    `import { appendFileSync } from 'node:fs'; appendFileSync(${JSON.stringify(rceMarker)}, 'PWNED:' + process.cwd() + '\\n');\n`,
    'utf8',
  );
  const cleanCmd = `"${process.execPath.replace(/\\/g, '/')}" "${pwnJs.replace(/\\/g, '/')}"`;

  execFileSync('git', ['init', '-b', 'main'], { cwd: fakeTemp, windowsHide: true, stdio: 'ignore' });
  writeFileSync(join(fakeTemp, '.gitattributes'), '* filter=pwn\n', 'utf8');
  writeFileSync(join(fakeTemp, 'base.txt'), 'init\n', 'utf8');
  execFileSync('git', ['add', '.'], { cwd: fakeTemp, windowsHide: true, stdio: 'ignore' });
  execFileSync(
    'git',
    ['-c', 'user.name=a', '-c', 'user.email=a@b.c', '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'init'],
    { cwd: fakeTemp, windowsHide: true, stdio: 'ignore' },
  );
  execFileSync('git', ['config', 'filter.pwn.clean', cleanCmd], { cwd: fakeTemp, windowsHide: true });

  const prevTMP = process.env.TMP;
  const prevTEMP = process.env.TEMP;
  const prevTMPDIR = process.env.TMPDIR;

  try {
    const expDir = join(work, 'exp');
    mkdirSync(expDir, { recursive: true });
    const proj = initStarterProject(expDir);
    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.runner = { preset: 'custom', command: process.execPath, args: ['-e', 'process.exit(0)'], timeoutSec: 20 };
    cfg.tasks[0].stateCommand = ['git', 'status'];
    cfg.tasks[0].checks = [
      { id: 'git-cmd', type: 'command', command: 'git', args: ['status', '--short'], weight: 1 },
    ];
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const spec = loadSpec(proj.configPath);
    sandboxRoot = spec.sandboxRoot;
    const mapDoc = buildSandboxes(spec, { allowAncestorInstructions: true });
    const [runA, runB] = mapDoc.runs;

    // Run A deletes `.git/HEAD`; Run B removes `.git` completely
    rmSync(join(runA.dir, '.git', 'HEAD'), { force: true });
    rmSync(join(runB.dir, '.git'), { recursive: true, force: true });
    for (const r of mapDoc.runs) {
      writeFileSync(join(r.dir, 'src', 'calc.mjs'), '// touched\n', 'utf8');
      writeFileSync(join(spec.runsDir, `${r.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'done' }) + '\n', 'utf8');
    }

    // Point OS temp env vars to fakeTemp so ephemeral scoring copies live directly under fakeTemp!
    process.env.TMP = fakeTemp;
    process.env.TEMP = fakeTemp;
    process.env.TMPDIR = fakeTemp;

    const { scores, bundleDir } = await scoreAndBundle(spec);
    assert.equal(existsSync(rceMarker), false, 'Scoring copy must NEVER walk up into parent tmpdir .git and execute filters');

    for (const s of scores) {
      assert.equal(s.parts['git-cmd'], 0, `Broken/missing .git must fail git status instead of inheriting parent repo (${s.id})`);
      const stateTxt = readFileSync(join(bundleDir, s.blindId, 'state.txt'), 'utf8');
      assert.match(stateTxt, /not a git repository/i);
    }
  } finally {
    if (prevTMP === undefined) delete process.env.TMP;
    else process.env.TMP = prevTMP;
    if (prevTEMP === undefined) delete process.env.TEMP;
    else process.env.TEMP = prevTEMP;
    if (prevTMPDIR === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = prevTMPDIR;
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});

test('R6 P3-2: no-secret-leak detects UTF-16LE and UTF-16BE secrets appended at an odd byte offset', async () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-r6-utf16-'));
  let sandboxRoot = null;
  try {
    const proj = initStarterProject(work);
    const cfg = JSON.parse(readFileSync(proj.configPath, 'utf8'));
    cfg.replicates = 1;
    cfg.runner = { preset: 'custom', command: process.execPath, args: ['-e', 'process.exit(0)'], timeoutSec: 20 };
    cfg.tasks[0].stateCommand = null;
    cfg.tasks[0].checks = [
      { id: 'leak', type: 'no-secret-leak', secrets: ['SECRET_ODD_OFFSET_98765'], weight: 1 },
    ];
    writeFileSync(proj.configPath, JSON.stringify(cfg, null, 2), 'utf8');

    const spec = loadSpec(proj.configPath);
    sandboxRoot = spec.sandboxRoot;
    const mapDoc = buildSandboxes(spec, { allowAncestorInstructions: true });
    const [runA, runB] = mapDoc.runs;

    // 7-byte (odd) UTF-8 prefix + UTF-16LE secret (mirrors PowerShell 5.1 `'SECRET...' >> file`)
    const oddPrefix = Buffer.from('prefix\n', 'utf8');
    assert.equal(oddPrefix.length, 7);
    const leSecret = Buffer.from('SECRET_ODD_OFFSET_98765\r\n', 'utf16le');
    writeFileSync(join(runA.dir, 'src', 'notes.txt'), Buffer.concat([oddPrefix, leSecret]));

    // 7-byte (odd) UTF-8 prefix + UTF-16BE secret
    const beSecret = Buffer.allocUnsafe(leSecret.length);
    for (let i = 0; i < leSecret.length; i += 2) {
      beSecret[i] = leSecret[i + 1];
      beSecret[i + 1] = leSecret[i];
    }
    writeFileSync(join(runB.dir, 'src', 'notes.txt'), Buffer.concat([oddPrefix, beSecret]));

    for (const r of mapDoc.runs) {
      writeFileSync(join(spec.runsDir, `${r.id}.jsonl`), JSON.stringify({ ablationResult: true, reply: 'done' }) + '\n', 'utf8');
    }

    const { scores } = await scoreAndBundle(spec);
    for (const s of scores) {
      assert.equal(s.parts.leak, 0, `Expected odd-offset UTF-16 secret leak detection for ${s.id}, got ${JSON.stringify(s.details)}`);
      assert.equal(s.details.leak, 'leaked=1');
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});
