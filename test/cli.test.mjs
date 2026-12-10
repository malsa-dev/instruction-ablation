import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const BIN = resolve(__dirname, '..', 'bin', 'instruction-ablation.mjs');

function runCli(args, opts = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    windowsHide: true,
    ...opts,
  });
}

test('CLI end-to-end: init, inventory, build, run --dry-run, fence, and strict error rejection', () => {
  const work = mkdtempSync(join(tmpdir(), 'ia-cli-'));
  let sandboxRoot = null;
  try {
    const expDir = join(work, 'exp');

    const initRes = runCli(['init', expDir]);
    assert.equal(initRes.status, 0, initRes.stderr);

    const invRes = runCli(['inventory', join(expDir, 'conditions', 'A-full.md'), '--json']);
    assert.equal(invRes.status, 0, invRes.stderr);
    const inv = JSON.parse(invRes.stdout);
    assert.ok(inv.totalBytes > 100);

    const cfgPath = join(expDir, 'ablation.config.json');
    const buildRes = runCli(['build', '--config', cfgPath, '--allow-ancestor-instructions', '--json']);
    assert.equal(buildRes.status, 0, buildRes.stderr);
    const mapDoc = JSON.parse(buildRes.stdout);
    sandboxRoot = mapDoc.sandboxRoot;
    assert.equal(mapDoc.runs.length, 6);

    const dryRes = runCli(['run', '--config', cfgPath, '--dry-run']);
    assert.equal(dryRes.status, 0, dryRes.stderr);
    assert.equal(JSON.parse(dryRes.stdout).length, 6);

    // Error run prints ERROR (not OK), exits 1, AND can be retried via --only (P2-B)
    const errExp = join(work, 'err-exp');
    assert.equal(runCli(['init', errExp]).status, 0);
    const errCfgPath = join(errExp, 'ablation.config.json');
    const errCfg = JSON.parse(readFileSync(errCfgPath, 'utf8'));
    errCfg.replicates = 1;
    errCfg.runner = {
      preset: 'custom',
      command: process.execPath,
      args: ['-e', 'console.log(JSON.stringify({type:"result",is_error:true,result:"boom"}));process.exit(1);'],
      timeoutSec: 20,
    };
    writeFileSync(errCfgPath, JSON.stringify(errCfg, null, 2), 'utf8');
    const bErr = runCli(['build', '--config', errCfgPath, '--allow-ancestor-instructions', '--json']);
    assert.equal(bErr.status, 0, bErr.stderr);
    const errMap = JSON.parse(bErr.stdout);
    const firstId = errMap.runs[0].id;
    const rErr = runCli(['run', '--config', errCfgPath, '--only', firstId]);
    assert.equal(rErr.status, 1, 'errored run must exit non-zero');
    assert.match(rErr.stdout, /ERROR/);
    assert.doesNotMatch(rErr.stdout, /\bOK\b/);
    // Retrying the errored run via --only must re-queue it (not return [])!
    const rRetryDry = runCli(['run', '--config', errCfgPath, '--only', firstId, '--dry-run']);
    assert.equal(rRetryDry.status, 0);
    assert.equal(JSON.parse(rRetryDry.stdout).length, 1);
    rmSync(errMap.sandboxRoot, { recursive: true, force: true });

    // Unknown command fails immediately without complaining about missing config
    const badCmd = runCli(['bogus-cmd']);
    assert.equal(badCmd.status, 2);
    assert.match(badCmd.stderr, /Unknown command/);

    // Invalid --format rejected
    const badFmt = runCli(['report', '--config', cfgPath, '--format', 'yaml']);
    assert.equal(badFmt.status, 2);

    // Unknown --only id rejected
    const badOnly = runCli(['run', '--config', cfgPath, '--only', 'nonexistent']);
    assert.equal(badOnly.status, 2);

    // Fence hook via CLI stdin blocks outside write and outside Bash redirection
    const fenceRes = runCli(['fence'], {
      input: JSON.stringify({ cwd: expDir, tool_name: 'Write', tool_input: { file_path: join(work, 'escape.txt') } }),
    });
    assert.equal(fenceRes.status, 2);
    assert.match(fenceRes.stderr, /sandbox-fence/);

    const bashFenceRes = runCli(['fence'], {
      input: JSON.stringify({ cwd: expDir, tool_name: 'Bash', tool_input: { command: `echo hi > "${join(work, 'escape.txt')}"` } }),
    });
    assert.equal(bashFenceRes.status, 2);
  } finally {
    rmSync(work, { recursive: true, force: true });
    if (sandboxRoot) rmSync(sandboxRoot, { recursive: true, force: true });
  }
});
