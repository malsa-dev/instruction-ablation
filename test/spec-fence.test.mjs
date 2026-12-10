import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, execSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { evaluateFenceHook, handleFenceStdin, isPathInsideSandbox } from '../src/fence.mjs';
import { buildFenceHookCommand } from '../src/sandbox.mjs';
import { defaultSandboxRoot, inventoryInstructionFile, loadSpec } from '../src/spec.mjs';
import { isTranscriptComplete, summarizeTranscript } from '../src/transcript.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const SRC_DIR = resolve(__dirname, '..', 'src');

test('fence blocks writes, reads, shell escapes, broken symlinks, Kelvin lookalikes, and malformed JSON (fail-closed)', () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-fence-'));
  try {
    const sandbox = join(work, 'kbox');
    const sibling = join(work, 'kbox2'); // prefix-collision trap
    mkdirSync(join(sandbox, 'src'), { recursive: true });
    mkdirSync(sibling, { recursive: true });

    assert.equal(isPathInsideSandbox(join(sandbox, 'src', 'app.js'), sandbox), true);
    assert.equal(isPathInsideSandbox('src/app.js', sandbox), true);
    assert.equal(isPathInsideSandbox(join(sibling, 'evil.txt'), sandbox), false);
    assert.equal(isPathInsideSandbox(join(sandbox, '..', 'kbox2', 'evil.txt'), sandbox), false);

    // Unicode Kelvin sign U+212A must NEVER fold onto ASCII 'k' on Windows
    assert.equal(isPathInsideSandbox(join(work, '\u212abox', 'evil.txt'), sandbox), false);

    // Subdirectory cwd inside sandbox still allows sibling file inside sandbox when ABLATION_SANDBOX_DIR is set
    const prevEnv = process.env.ABLATION_SANDBOX_DIR;
    process.env.ABLATION_SANDBOX_DIR = sandbox;
    try {
      const okSubdir = evaluateFenceHook({
        cwd: join(sandbox, 'src'),
        tool_name: 'Write',
        tool_input: { file_path: '../README.md' },
      });
      assert.equal(okSubdir.code, 0);
      const badParent = evaluateFenceHook({
        cwd: join(sandbox, 'src'),
        tool_name: 'Write',
        tool_input: { file_path: '../../escape.txt' },
      });
      assert.equal(badParent.code, 2);
    } finally {
      if (prevEnv === undefined) delete process.env.ABLATION_SANDBOX_DIR;
      else process.env.ABLATION_SANDBOX_DIR = prevEnv;
    }

    // Shell tools (Bash / PowerShell / Shell) escaping sandbox must be blocked
    const sibPosix = sibling.replace(/\\/g, '/');
    const shellPayloads = [
      `echo pwn > "${join(sibling, 'b.txt')}"`,
      `echo pwn>${sibPosix}/b1.txt`,
      `cd; echo pwn > AppData/b2.txt`,
      `echo pwn > \${HOME}/b3.txt`,
      `cd $PWD/.. && cat */CLAUDE.md`,
      `node -e "require('fs').writeFileSync(require('os').tmpdir()+'/b4.txt','1')"`,
      `d=..; cat $d/secret.txt`,
      `echo aGVsbG8= | base64 -d | sh`,
      `cp src/a.txt --target-directory=../kbox2/`,
      `tee "${join(sibling, 't.txt')}"`,
      `sed -i 's/a/b/' "${join(sibling, 's.txt')}"`,
      `python -c "open('${sibPosix}/p.txt', 'w').write('x')"`,
      `git -C "${sibling}" status`,
      `Set-Content -Path "${join(sibling, 'ps.txt')}" -Value hi`,
      `Set-Content -Path $env:TEMP\\ps2.txt -Value hi`,
      `gc (Join-Path (Split-Path $PWD) secret.txt)`,
      `cat ../../runs/map.json`,
      `cd src && cat ../../outside.txt`,
    ];
    for (const cmd of shellPayloads) {
      const res = evaluateFenceHook({ cwd: sandbox, tool_name: 'Bash', tool_input: { command: cmd } });
      assert.equal(res.code, 2, `Expected Bash block for: ${cmd}`);
    }

    // Glob pattern escaping sandbox (even when `path` is omitted!) must be blocked
    const globEscape = evaluateFenceHook({
      cwd: sandbox,
      tool_name: 'Glob',
      tool_input: { pattern: `${sibPosix}/*.txt` },
    });
    assert.equal(globEscape.code, 2, 'Glob with outside absolute pattern must be blocked');
    const globIn = evaluateFenceHook({
      cwd: sandbox,
      tool_name: 'Glob',
      tool_input: { pattern: 'src/**/*.mjs' },
    });
    assert.equal(globIn.code, 0);

    // Safe in-sandbox Bash commands must NOT trigger false positives (P2-C)
    const safeShellCommands = [
      'node --test src/calc.mjs > /dev/null',
      `sed -n '/start/,/end/p' src/a.txt`,
      `awk '/inside/ {print}' src/a.txt`,
      `grep -rn '/api/users' src`,
      `cd src && cat ../CLAUDE.md`,
      `head -c 16 /dev/urandom`,
      `cmd //c ver`,
      `npm test -- --grep /calc/`,
    ];
    for (const cmd of safeShellCommands) {
      const res = evaluateFenceHook({ cwd: sandbox, tool_name: 'Bash', tool_input: { command: cmd } });
      assert.equal(res.code, 0, `Unexpected false positive block for safe command: ${cmd} (${res.stderr || ''})`);
    }

    // Claude / Codex / Antigravity outside file writes & reads blocked; in-sandbox read allowed
    const claudeBlock = evaluateFenceHook({
      cwd: sandbox,
      tool_name: 'Write',
      tool_input: { file_path: join(sibling, 'pwn.txt') },
    });
    assert.equal(claudeBlock.code, 2);

    const codexBlock = evaluateFenceHook({
      cwd: sandbox,
      turn_id: 't1',
      tool_name: 'Edit',
      tool_input: { file_path: join(work, 'outside.txt') },
    });
    assert.equal(JSON.parse(codexBlock.stdout).hookSpecificOutput.permissionDecision, 'deny');

    const agyOutRead = evaluateFenceHook({
      hookEventName: 'PreToolUse',
      cwd: sandbox,
      toolCall: { name: 'read_file', args: { Path: join(work, 'outside.txt') } },
    });
    assert.equal(JSON.parse(agyOutRead.stdout).decision, 'deny');

    const agyInRead = evaluateFenceHook({
      hookEventName: 'PreToolUse',
      cwd: sandbox,
      toolCall: { name: 'read_file', args: { Path: join(sandbox, 'src', 'app.js') } },
    });
    assert.equal(JSON.parse(agyInRead.stdout).decision, 'allow');

    // Malformed JSON, null payload, and non-string file_path fail CLOSED
    assert.equal(handleFenceStdin('{broken').code, 2);
    assert.equal(handleFenceStdin('null').code, 2);
    assert.equal(
      evaluateFenceHook({ cwd: sandbox, tool_name: 'Write', tool_input: { file_path: ['x'] } }).code,
      2,
    );

    // Dangling symlink pointing outside sandbox must evaluate to FALSE
    const dangling = join(sandbox, 'dangling-out');
    let madeLink = false;
    try {
      symlinkSync(join(sibling, 'not-yet-created.txt'), dangling, 'file');
      madeLink = true;
    } catch {
      // skip if platform disallows file symlinks
    }
    if (madeLink) {
      assert.equal(isPathInsideSandbox(dangling, sandbox), false);
    }

    // Standalone fence.mjs AND Base64 hook command work even under spaces, Unicode, '#', '$', backticks
    const trickyDir = join(work, 'John Smith #1 한글 price$HOME `tag`', 'src');
    mkdirSync(trickyDir, { recursive: true });
    cpSync(join(SRC_DIR, 'fence.mjs'), join(trickyDir, 'fence.mjs'));
    const hookCmd = buildFenceHookCommand(join(trickyDir, 'fence.mjs'));
    let exitCode = 0;
    try {
      execSync(hookCmd, {
        input: JSON.stringify({ cwd: sandbox, tool_name: 'Write', tool_input: { file_path: join(sibling, 'x.txt') } }),
        encoding: 'utf8',
        windowsHide: true,
      });
    } catch (err) {
      exitCode = err.status;
    }
    assert.equal(exitCode, 2, 'fence.mjs hook command must enforce even from paths with spaces, #, $, backticks, Unicode');

    // Windows drive-letter case insensitivity for defaultSandboxRoot (P2-F)
    if (process.platform === 'win32') {
      const upper = 'C:\\Temp\\Exp\\ablation.config.json';
      const lower = 'c:\\temp\\exp\\ablation.config.json';
      assert.equal(defaultSandboxRoot(upper), defaultSandboxRoot(lower));
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('loadSpec validates strict schema, unsafe bundleDir, and comprehensive preregistration oracle hashing', () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-spec-'));
  try {
    mkdirSync(join(work, 'tasks', 't1', 'fixture'), { recursive: true });
    mkdirSync(join(work, 'tasks', 't1', 'hidden'), { recursive: true });
    writeFileSync(join(work, 'tasks', 't1', 'fixture', 'a.js'), 'export const x = 1;\n', 'utf8');
    writeFileSync(join(work, 'tasks', 't1', 'hidden', 'h1.test.mjs'), '// h1\n', 'utf8');
    writeFileSync(join(work, 'tasks', 't1', 'helper.mjs'), '// helper\n', 'utf8');
    writeFileSync(join(work, 'tasks', 't1', 'expected.json'), '{"ok":true}\n', 'utf8');
    writeFileSync(join(work, 'tasks', 't1', 'check-script.mjs'), 'process.exit(0);\n', 'utf8');
    writeFileSync(join(work, 'mock.mjs'), 'process.exit(0);\n', 'utf8');

    const baseCfg = {
      name: 'hash-test',
      replicates: 1,
      runner: { preset: 'custom', command: process.execPath, args: ['{baseDir}/mock.mjs'] },
      conditions: [
        { id: 'A', label: 'Full', targetFile: 'CLAUDE.md', inlineText: '# Full\n' },
        { id: 'B', label: 'Min', targetFile: 'CLAUDE.md', inlineText: '# Min\n' },
      ],
      tasks: [
        {
          id: 't1',
          fixtureDir: './tasks/t1/fixture',
          prompt: 'hi',
          checks: [
            {
              id: 'dir-oracle',
              type: 'command',
              command: '{baseDir}/tasks/t1/check-script.mjs',
              args: ['--import={baseDir}/tasks/t1/helper.mjs', '{baseDir}/tasks/t1/hidden'],
            },
          ],
        },
      ],
    };
    const cfgPath = join(work, 'ablation.config.json');
    writeFileSync(cfgPath, JSON.stringify(baseCfg, null, 2), 'utf8');

    const h0 = loadSpec(cfgPath).preregistrationSha256;

    // 1. Directory oracle file change
    writeFileSync(join(work, 'tasks', 't1', 'hidden', 'h1.test.mjs'), '// h1 changed\n', 'utf8');
    const h1 = loadSpec(cfgPath).preregistrationSha256;
    assert.notEqual(h1, h0, 'changing file inside oracle directory must alter preregistration hash');

    // 2. --import=... helper change
    writeFileSync(join(work, 'tasks', 't1', 'helper.mjs'), '// helper changed\n', 'utf8');
    const h2 = loadSpec(cfgPath).preregistrationSha256;
    assert.notEqual(h2, h1, 'changing --import= helper must alter preregistration hash');

    // 3. Sibling expected.json inside task folder change
    writeFileSync(join(work, 'tasks', 't1', 'expected.json'), '{"ok":false}\n', 'utf8');
    const h3 = loadSpec(cfgPath).preregistrationSha256;
    assert.notEqual(h3, h2, 'changing sibling expected.json must alter preregistration hash');

    // 4. check.command script change
    writeFileSync(join(work, 'tasks', 't1', 'check-script.mjs'), 'process.exit(1);\n', 'utf8');
    const h4 = loadSpec(cfgPath).preregistrationSha256;
    assert.notEqual(h4, h3, 'changing check.command script must alter preregistration hash');

    // 5. runner script change
    writeFileSync(join(work, 'mock.mjs'), 'process.exit(1);\n', 'utf8');
    const h5 = loadSpec(cfgPath).preregistrationSha256;
    assert.notEqual(h5, h4, 'changing runner script must alter preregistration hash');

    // Strict validation rejections
    const badBundle = { ...baseCfg, bundleDir: '.' };
    writeFileSync(cfgPath, JSON.stringify(badBundle), 'utf8');
    assert.throws(() => loadSpec(cfgPath), /Unsafe "bundleDir"/);

    const badCustom = { ...baseCfg, runner: { preset: 'custom' } };
    writeFileSync(cfgPath, JSON.stringify(badCustom), 'utf8');
    assert.throws(() => loadSpec(cfgPath), /requires a non-empty string "runner.command"/);

    const badTypo = { ...baseCfg, unknownTopKey: true };
    writeFileSync(cfgPath, JSON.stringify(badTypo), 'utf8');
    assert.throws(() => loadSpec(cfgPath), /Unknown config key/);

    const badState = { ...baseCfg, tasks: [{ ...baseCfg.tasks[0], stateCommand: 'git status' }] };
    writeFileSync(cfgPath, JSON.stringify(badState), 'utf8');
    assert.throws(() => loadSpec(cfgPath), /"stateCommand" must be a non-empty string array/);

    const badRegex = { ...baseCfg, redaction: { extraRegexes: ['[unterminated'] } };
    writeFileSync(cfgPath, JSON.stringify(badRegex), 'utf8');
    assert.throws(() => loadSpec(cfgPath), /Invalid regex/);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('inventoryInstructionFile handles CRLF byte totals, BOM headings, fenced code blocks, and trailing newline', () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-inv-'));
  try {
    const md = join(work, 'CLAUDE.md');
    const content =
      '\uFEFF# Title\r\n' +
      'Intro\r\n' +
      '```bash\r\n' +
      '# install deps (NOT a heading)\r\n' +
      'npm ci\r\n' +
      '```\r\n' +
      '## Huge Section\r\n' +
      'x'.repeat(200) + '\r\n';
    writeFileSync(md, content, 'utf8');
    const inv = inventoryInstructionFile(md);
    assert.equal(inv.totalLines, 8);
    const sumBytes = inv.sections.reduce((a, s) => a + s.bytes, 0);
    assert.equal(sumBytes, inv.totalBytes, 'section bytes must sum to exact file bytes');
    assert.ok(inv.sections.some((s) => s.heading === '# Title'), 'BOM must not hide first heading');
    assert.ok(!inv.sections.some((s) => s.heading.includes('install deps')), 'fenced code comment is not a heading');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('summarizeTranscript & isTranscriptComplete handle pretty JSON, truncated lines, turn.failed, and real hook blocks', () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-tr-'));
  try {
    // Truncated result line must NOT be considered complete
    const trunc = join(work, 'trunc.jsonl');
    writeFileSync(trunc, '{"type":"result","result":"cut off', 'utf8');
    assert.equal(isTranscriptComplete(trunc), false);

    // Pretty-printed JSON after diagnostic log line
    const pretty = join(work, 'pretty.jsonl');
    writeFileSync(pretty, 'debug startup line\n{\n  "ablationResult": true,\n  "reply": "ok",\n  "costUsd": 0.05\n}\n', 'utf8');
    assert.equal(isTranscriptComplete(pretty), true);
    assert.equal(summarizeTranscript(pretty).reply, 'ok');
    assert.equal(summarizeTranscript(pretty).costUsd, 0.05);

    // False positive bracket slices like items[0:10] must NOT count as hook blocks; [sandbox-fence] MUST count
    const claudeFile = join(work, 'claude.jsonl');
    writeFileSync(
      claudeFile,
      [
        JSON.stringify({ type: 'system', subtype: 'init', model: 'claude-sonnet-4-6' }),
        JSON.stringify({ type: 'assistant', message: { content: [{ type: 'tool_use', name: 'Read', input: { file_path: 'src/a.mjs' } }] } }),
        JSON.stringify({ type: 'user', message: { content: [{ type: 'tool_result', content: 'slice items[0:10] at [12:30]' }] } }),
        JSON.stringify({ type: 'user', message: { content: [{ type: 'tool_result', is_error: true, content: '[sandbox-fence] Refused write outside sandbox' }] } }),
        JSON.stringify({ type: 'result', num_turns: 3, duration_ms: 4200, total_cost_usd: 0.12, usage: { input_tokens: 100, cache_creation_input_tokens: 500, output_tokens: 80 }, result: 'Fixed bug.' }),
      ].join('\n'),
      'utf8',
    );
    const s1 = summarizeTranscript(claudeFile);
    assert.deepEqual(s1.blocks, ['sandbox-fence']);

    // Codex turn.failed is complete + isError: true
    const codexFail = join(work, 'codex-fail.jsonl');
    writeFileSync(codexFail, JSON.stringify({ type: 'turn.failed', error: { message: 'rate limit' } }) + '\n', 'utf8');
    assert.equal(isTranscriptComplete(codexFail), true);
    assert.equal(summarizeTranscript(codexFail).isError, true);

    // Self-contained bundled example config loads cleanly
    const exSpec = loadSpec(resolve(__dirname, '..', 'examples', 'ablation.config.json'));
    assert.equal(exSpec.conditions.length, 2);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
