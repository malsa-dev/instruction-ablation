#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_CONFIG_FILE, inventoryInstructionFile, loadSpec } from '../src/spec.mjs';
import { handleFenceStdin } from '../src/fence.mjs';
import { buildSandboxes } from '../src/sandbox.mjs';
import { runAll } from '../src/runner.mjs';
import { scoreAndBundle } from '../src/scorer.mjs';
import { buildReport, formatReportMarkdown } from '../src/report.mjs';
import { initStarterProject } from '../src/scaffold.mjs';
import { summarizeTranscript } from '../src/transcript.mjs';

const BIN_PATH = fileURLToPath(import.meta.url);
const PKG_DIR = dirname(dirname(BIN_PATH));
const PKG = JSON.parse(readFileSync(join(PKG_DIR, 'package.json'), 'utf8'));

const HELP = `instruction-ablation v${PKG.version} — Preregistered ablation harness for CLAUDE.md / AGENTS.md / GEMINI.md

Usage:
  instruction-ablation init <dir> [--force]
      Scaffold a starter ablation experiment (conditions, fixture, coworker WIP, .gitignore, config).

  instruction-ablation inventory <file> [--json]
      Measure byte weight, estimated tokens, and section breakdown of an instruction file.

  instruction-ablation build [--config <path>] [--force] [--allow-ancestor-instructions] [--json]
      Build randomized, isolated git sandboxes (outside the experiment tree by default) with
      sandbox fence hooks, harness baseline snapshots, and preregistration SHA-256.

  instruction-ablation run [--config <path>] [--concurrency <n>] [--only <id1,id2>] [--force] [--dry-run] [--allow-modified] [--json]
      Execute incomplete or previously errored runs in parallel headless sessions (resume-safe,
      resets dirty sandboxes on retry).

  instruction-ablation score [--config <path>] [--allow-modified] [--json]
      Run automated checks, save runs/scores.json, and generate randomized blinded bundles under bundle/.

  instruction-ablation report [--config <path>] [--judge <judge.json>] [--format markdown|json]
      Compute paired replicate medians, preregistration integrity, and KEEP / PRUNE / HARMFUL / INCONCLUSIVE verdicts.

  instruction-ablation summarize <transcript.jsonl> [--json]
      Inspect turns, tokens, cost, tool calls, and hook blocks from a single run transcript.

  instruction-ablation fence
      Run the sandbox fence PreToolUse hook reading JSON from stdin.

Options:
  -h, --help                 Show this help message
  -v, --version              Show version number`;

const KNOWN_COMMANDS = new Set(['init', 'inventory', 'fence', 'summarize', 'build', 'run', 'score', 'report']);
const VALUE_FLAGS = new Set(['--config', '--concurrency', '--only', '--judge', '--format']);
const BOOL_FLAGS = new Set([
  '--force', '--dry-run', '--allow-modified', '--allow-ancestor-instructions',
  '--json', '--help', '-h', '--version', '-v',
]);

function parseArgs(argv) {
  const flags = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') { flags._.push(...argv.slice(i + 1)); break; }
    const eq = a.indexOf('=');
    const key = eq !== -1 && a.startsWith('--') ? a.slice(0, eq) : a;
    if (BOOL_FLAGS.has(key)) {
      if (eq !== -1) throw new Error(`Flag ${key} does not take a value`);
      flags[key] = true;
      continue;
    }
    if (VALUE_FLAGS.has(key)) {
      const v = eq !== -1 ? a.slice(eq + 1) : argv[++i];
      if (v === undefined || v === '') throw new Error(`Missing value for ${key}`);
      if (eq === -1 && v.startsWith('-')) throw new Error(`Missing value for ${key} (got option "${v}")`);
      flags[key] = v;
      continue;
    }
    if (a.startsWith('-')) throw new Error(`Unknown option "${a}". Run "instruction-ablation --help".`);
    flags._.push(a);
  }
  return flags;
}

function readAllStdin() {
  return new Promise((res) => {
    let raw = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (c) => { raw += c; });
    process.stdin.on('end', () => res(raw));
  });
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv[0] === '-h' || argv[0] === '--help') {
    console.log(HELP);
    return;
  }
  if (argv[0] === '-v' || argv[0] === '--version') {
    console.log(PKG.version);
    return;
  }

  const cmd = argv[0];
  if (!KNOWN_COMMANDS.has(cmd)) {
    throw new Error(`Unknown command "${cmd}". Run "instruction-ablation --help".`);
  }

  const flags = parseArgs(argv.slice(1));
  if (flags['--help'] || flags['-h']) { console.log(HELP); return; }
  if (flags['--version'] || flags['-v']) { console.log(PKG.version); return; }

  if (cmd === 'init') {
    const target = flags._[0] || './ablation-experiment';
    const res = initStarterProject(target, { force: Boolean(flags['--force']) });
    console.log(`Initialized starter ablation project at ${res.dir}`);
    console.log(`Config: ${res.configPath}`);
    return;
  }

  if (cmd === 'inventory') {
    const file = flags._[0];
    if (!file) throw new Error('Usage: instruction-ablation inventory <file> [--json]');
    const inv = inventoryInstructionFile(file);
    if (flags['--json']) {
      console.log(JSON.stringify(inv, null, 2));
    } else {
      console.log(`${inv.path}`);
      console.log(`  Total: ${inv.totalBytes.toLocaleString()} bytes (~${inv.estimatedTokens.toLocaleString()} tokens, ${inv.totalLines} lines)`);
      for (const s of inv.sections.slice(0, 15)) {
        console.log(`  ${String(s.sharePct).padStart(5)}% | ${String(s.bytes).padStart(7)} B | ${s.heading}`);
      }
    }
    return;
  }

  if (cmd === 'fence') {
    const raw = await readAllStdin();
    const res = handleFenceStdin(raw);
    if (res.stdout) process.stdout.write(res.stdout);
    if (res.stderr) process.stderr.write(res.stderr);
    process.exitCode = res.code ?? 0;
    return;
  }

  if (cmd === 'summarize') {
    const file = flags._[0];
    if (!file) throw new Error('Usage: instruction-ablation summarize <transcript.jsonl>');
    console.log(JSON.stringify(summarizeTranscript(file), null, 2));
    return;
  }

  const cfgPath = flags['--config'] || DEFAULT_CONFIG_FILE;
  const spec = loadSpec(cfgPath);

  if (cmd === 'build') {
    const mapDoc = buildSandboxes(spec, {
      force: Boolean(flags['--force']),
      allowAncestorInstructions: Boolean(flags['--allow-ancestor-instructions']),
    });
    if (flags['--json']) {
      console.log(JSON.stringify(mapDoc, null, 2));
    } else {
      console.log(`Built ${mapDoc.runs.length} isolated git sandboxes under ${spec.sandboxRoot}`);
      console.log(`Preregistration SHA-256: ${mapDoc.preregistrationSha256}`);
      if (mapDoc.ancestorInstructionFiles?.length > 0) {
        console.warn(`Warning: ancestor instruction file(s) acknowledged: ${mapDoc.ancestorInstructionFiles.join(', ')}`);
      }
    }
    return;
  }

  if (cmd === 'run') {
    const concurrency = flags['--concurrency'] != null ? Number(flags['--concurrency']) : 2;
    if (!Number.isInteger(concurrency) || concurrency < 1) {
      throw new Error(`Invalid --concurrency "${flags['--concurrency']}"`);
    }
    const only = flags['--only'] ? flags['--only'].split(',').map((s) => s.trim()).filter(Boolean) : null;
    const results = await runAll(spec, {
      concurrency,
      only,
      force: Boolean(flags['--force']),
      dryRun: Boolean(flags['--dry-run']),
      allowModified: Boolean(flags['--allow-modified']),
      onProgress: flags['--json']
        ? null
        : (r) => {
            let status;
            if (!r.complete) {
              status = `INCOMPLETE${r.error ? ` (${r.error})` : r.timedOut ? ' (timeout)' : ` (exit ${r.exitCode})`}`;
            } else if (r.isError || r.exitCode !== 0) {
              status = `ERROR (exit ${r.exitCode}${r.error ? `: ${r.error}` : ''})`;
            } else {
              status = 'OK';
            }
            console.log(`${r.id} (${r.task}/${r.cond}${r.rep}) ${status} ${r.seconds}s`);
          },
    });
    if (flags['--json'] || flags['--dry-run']) {
      console.log(JSON.stringify(results, null, 2));
    }
    if (!flags['--dry-run'] && results.some((r) => !r.complete || r.error || r.isError || r.exitCode !== 0)) {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === 'score') {
    const { scoresPath, scores, bundleDir } = await scoreAndBundle(spec, {
      allowModified: Boolean(flags['--allow-modified']),
    });
    if (flags['--json']) {
      console.log(JSON.stringify({ scoresPath, bundleDir, scores }, null, 2));
    } else {
      for (const s of scores) {
        if (s.missing) console.log(`${s.id} MISSING`);
        else if (s.isError) console.log(`${s.id} ${s.task} ${s.cond}${s.rep} ERROR (${s.details?.runError || 'run failed'})`);
        else console.log(`${s.id} [bundle:${s.blindId}] ${s.task} ${s.cond}${s.rep} auto=${s.auto} ${JSON.stringify(s.parts)} cost=$${(s.costUsd || 0).toFixed(2)}`);
      }
      console.log(`Scores saved: ${scoresPath}`);
      console.log(`Blinded bundles: ${bundleDir}`);
    }
    return;
  }

  if (cmd === 'report') {
    const format = flags['--format'] || (flags['--json'] ? 'json' : 'markdown');
    if (format !== 'markdown' && format !== 'json') {
      throw new Error(`Invalid --format "${format}" (expected "markdown" or "json")`);
    }
    const report = buildReport(spec, { judgePath: flags['--judge'] || null });
    if (format === 'json') {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatReportMarkdown(report));
    }
    return;
  }
}

main().catch((err) => {
  console.error(`instruction-ablation error: ${err.message}`);
  process.exitCode = 2;
});
