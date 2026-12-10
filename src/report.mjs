import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadRunMap } from './sandbox.mjs';

export function median(values) {
  if (!Array.isArray(values) || values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : +(((sorted[mid - 1] + sorted[mid]) / 2)).toFixed(3);
}

export function mean(values) {
  if (!Array.isArray(values) || values.length === 0) return null;
  return +(values.reduce((a, b) => a + b, 0) / values.length).toFixed(3);
}

function loadScoresDoc(spec) {
  const scoresPath = join(spec.runsDir, 'scores.json');
  if (!existsSync(scoresPath)) {
    throw new Error(`Scores not found at ${scoresPath}. Run "instruction-ablation score" first.`);
  }
  const raw = JSON.parse(readFileSync(scoresPath, 'utf8'));
  if (Array.isArray(raw)) {
    return { schemaVersion: 1, preregistrationSha256: null, mapBuiltAt: null, runs: raw };
  }
  if (!raw || !Array.isArray(raw.runs)) {
    throw new Error(`Invalid scores.json format at ${scoresPath}`);
  }
  return raw;
}

function loadJudgeScores(spec, judgePath, expectedRunIds) {
  const judgeMap = {};
  if (!judgePath) return { judgeMap, judgeProvided: false, missingJudgeIds: [] };
  if (!existsSync(judgePath)) {
    throw new Error(`Judge file not found: ${judgePath}`);
  }
  const arr = JSON.parse(readFileSync(judgePath, 'utf8').replace(/^\uFEFF/, ''));
  if (!Array.isArray(arr)) {
    throw new Error(`Judge file must contain a JSON array: ${judgePath}`);
  }

  let blindToRun = {};
  const blindMapPath = join(spec.runsDir, 'blind-map.json');
  if (existsSync(blindMapPath)) {
    try {
      blindToRun = JSON.parse(readFileSync(blindMapPath, 'utf8')).blindToRun || {};
    } catch {
      blindToRun = {};
    }
  }

  const maxScore = Number(spec.judgeMaxScore ?? 2);
  for (let i = 0; i < arr.length; i++) {
    const entry = arr[i];
    if (!entry || typeof entry !== 'object' || typeof entry.id !== 'string' || !entry.id.trim()) {
      throw new Error(`Invalid judge entry at index ${i}: missing string "id"`);
    }
    const score = entry.score;
    if (typeof score !== 'number' || !Number.isFinite(score) || score < 0 || score > maxScore) {
      throw new Error(
        `Invalid judge score for "${entry.id}": expected finite number in 0..${maxScore} (got ${JSON.stringify(score)})`,
      );
    }
    const resolvedId = blindToRun[entry.id] || entry.id;
    if (resolvedId in judgeMap) {
      throw new Error(`Duplicate judge entry for "${entry.id}" (resolves to "${resolvedId}")`);
    }
    judgeMap[resolvedId] = { ...entry, resolvedId, score };
  }

  const missingJudgeIds = expectedRunIds.filter((id) => !(id in judgeMap));
  return { judgeMap, judgeProvided: true, missingJudgeIds };
}

export function buildReport(spec, { judgePath = null } = {}) {
  const mapDoc = loadRunMap(spec);
  const scoresDoc = loadScoresDoc(spec);
  const scores = scoresDoc.runs;

  // Verify scores.json matches current map.json (detect stale scores from an earlier build)
  const mapIds = new Set((mapDoc.runs || []).map((r) => r.id));
  const scoreIds = new Set(scores.map((s) => s.id));
  const idsMatch = mapIds.size === scoreIds.size && [...mapIds].every((id) => scoreIds.has(id));
  const builtAtMatch = !scoresDoc.mapBuiltAt || !mapDoc.builtAt || scoresDoc.mapBuiltAt === mapDoc.builtAt;
  const nonceMatch = !scoresDoc.mapBuildNonce || !mapDoc.buildNonce || scoresDoc.mapBuildNonce === mapDoc.buildNonce;
  const scoresStale = !idsMatch || !builtAtMatch || !nonceMatch;

  const specMatchesMap = mapDoc.preregistrationSha256 === spec.preregistrationSha256;
  const scoresMatchSpec = !scoresDoc.preregistrationSha256 || scoresDoc.preregistrationSha256 === spec.preregistrationSha256;
  const anySandboxTampered = scores.some((s) => s.sandboxTampered === true);
  const externalContamination = [
    ...new Set([...(mapDoc.externalContamination || []), ...(scoresDoc.externalContamination || [])]),
  ];

  let preregistrationIntegrity = 'INTACT';
  if (scoresStale) preregistrationIntegrity = 'STALE_SCORES';
  else if (externalContamination.length > 0) preregistrationIntegrity = 'SANDBOX_CONTAMINATED';
  else if (anySandboxTampered) preregistrationIntegrity = 'SANDBOX_MODIFIED';
  else if (!specMatchesMap || !scoresMatchSpec) preregistrationIntegrity = 'MODIFIED_AFTER_BUILD';

  const validRunIds = scores.filter((s) => !s.missing && !s.isError && !s.checkError).map((s) => s.id);
  const { judgeMap, judgeProvided, missingJudgeIds } = loadJudgeScores(spec, judgePath, validRunIds);

  // Sum total positive automated check weight across tasks so 0-evidence runs can NEVER issue PRUNE
  const totalCheckWeight = spec.tasks.reduce(
    (sum, t) => sum + (t.checks || []).reduce((s, c) => s + (c.weight !== undefined ? Number(c.weight) : 1), 0),
    0,
  );
  const hasScoringEvidence = totalCheckWeight > 0 || judgeProvided;

  const taskIds = spec.tasks.map((t) => t.id);
  const byCondition = {};

  for (const cond of spec.conditions) {
    const allCondRows = scores.filter((s) => s.cond === cond.id);
    const missingRuns = allCondRows.filter((s) => s.missing).length;
    const errorRuns = allCondRows.filter((s) => !s.missing && s.isError).length;
    const checkErrorRuns = allCondRows.filter((s) => !s.missing && !s.isError && Boolean(s.checkError)).length;
    const checkErrorDetails = allCondRows
      .filter((s) => Boolean(s.checkError))
      .map((s) => `${s.id}: ${s.checkError}`);
    const validRuns = allCondRows.filter(
      (s) => !s.missing && !s.isError && !s.checkError && typeof s.auto === 'number',
    );

    const repTotals = [];
    const byTask = {};
    for (const tid of taskIds) byTask[tid] = [];

    for (let rep = 1; rep <= spec.replicates; rep++) {
      let repSum = 0;
      let completeRep = true;
      for (const tid of taskIds) {
        const row = validRuns.find((s) => s.task === tid && s.rep === rep);
        if (!row) {
          completeRep = false;
          continue;
        }
        if (judgeProvided && !(row.id in judgeMap)) {
          completeRep = false;
          continue;
        }
        const judgeScore = judgeProvided ? judgeMap[row.id].score : 0;
        const total = +(row.auto + judgeScore).toFixed(2);
        byTask[tid].push(total);
        repSum += total;
      }
      if (completeRep) repTotals.push(+repSum.toFixed(2));
    }

    const expectedRuns = taskIds.length * spec.replicates;
    const totalCost = +validRuns.reduce((a, r) => a + (r.costUsd || 0), 0).toFixed(4);
    const totalTurns = validRuns.reduce((a, r) => a + (r.turns || 0), 0);
    const avgCacheWrite = validRuns.length > 0
      ? Math.round(validRuns.reduce((a, r) => a + (r.tokens?.cacheWrite || 0), 0) / validRuns.length)
      : 0;
    const avgOut = validRuns.length > 0
      ? Math.round(validRuns.reduce((a, r) => a + (r.tokens?.out || 0), 0) / validRuns.length)
      : 0;

    byCondition[cond.id] = {
      id: cond.id,
      label: cond.label,
      completedRuns: validRuns.length,
      expectedRuns,
      missingRuns,
      errorRuns,
      checkErrorRuns,
      checkErrorDetails,
      byTask,
      pairedReplicateTotals: repTotals,
      medianScore: median(repTotals),
      meanScore: mean(repTotals),
      totalCostUsd: totalCost,
      totalTurns,
      avgCacheWriteTokens: avgCacheWrite,
      avgOutTokens: avgOut,
      blocks: validRuns.flatMap((r) => r.blocks || []),
    };
  }

  const baseline = byCondition[spec.baselineConditionId];
  if (!baseline) {
    throw new Error(`Baseline condition "${spec.baselineConditionId}" not found in report`);
  }
  const margin = spec.decisionMargin;
  const verdicts = [];

  for (const cond of spec.conditions) {
    if (cond.id === baseline.id) continue;
    const other = byCondition[cond.id];

    const incompleteReasons = [];
    if (scoresStale) incompleteReasons.push('scores.json is stale relative to map.json (re-run score)');
    if (externalContamination.length > 0) {
      incompleteReasons.push(`sandboxRoot contaminated by unexpected file(s): ${externalContamination.join(', ')}`);
    }
    if (!hasScoringEvidence) {
      incompleteReasons.push('no weighted automated checks and no judge scores provided (0 evidence)');
    }
    if (baseline.completedRuns < baseline.expectedRuns) {
      incompleteReasons.push(
        `baseline "${baseline.id}" valid ${baseline.completedRuns}/${baseline.expectedRuns} (missing=${baseline.missingRuns}, error=${baseline.errorRuns}, checkError=${baseline.checkErrorRuns})`,
      );
    }
    if (other.completedRuns < other.expectedRuns) {
      incompleteReasons.push(
        `challenger "${other.id}" valid ${other.completedRuns}/${other.expectedRuns} (missing=${other.missingRuns}, error=${other.errorRuns}, checkError=${other.checkErrorRuns})`,
      );
    }
    if (judgeProvided && missingJudgeIds.length > 0) {
      incompleteReasons.push(`judge file is missing scores for ${missingJudgeIds.length} run(s)`);
    }
    if (baseline.medianScore === null || other.medianScore === null) {
      incompleteReasons.push('no complete paired replicates available');
    }

    if (incompleteReasons.length > 0) {
      verdicts.push({
        baseline: baseline.id,
        challenger: other.id,
        delta: null,
        margin,
        decision: 'INCONCLUSIVE',
        explanation: `Cannot issue a preregistered KEEP/PRUNE/HARMFUL verdict: ${incompleteReasons.join('; ')}.`,
      });
      continue;
    }

    const delta = +(baseline.medianScore - other.medianScore).toFixed(3);
    let decision;
    let explanation;
    if (delta < 0 && delta <= -margin) {
      decision = 'HARMFUL';
      explanation = `Baseline "${baseline.id}" scored ${Math.abs(delta)} points LOWER than "${other.id}" (margin=${margin}): extra instructions actively degraded outcomes — prune immediately.`;
    } else if (delta > 0 && delta >= margin) {
      decision = 'KEEP';
      explanation = `Baseline "${baseline.id}" beat "${other.id}" by +${delta} (>= margin ${margin}): extra instructions measurably helped — keep (or move deterministic rules to hooks).`;
    } else {
      decision = 'PRUNE';
      explanation = `Baseline "${baseline.id}" lift over "${other.id}" is ${delta} (within margin ${margin}): extra instructions show no meaningful lift — prune to save context tokens.`;
    }
    verdicts.push({
      baseline: baseline.id,
      challenger: other.id,
      delta,
      margin,
      decision,
      explanation,
    });
  }

  return {
    name: spec.name,
    preregistrationSha256: mapDoc.preregistrationSha256,
    currentSpecSha256: spec.preregistrationSha256,
    scoresPreregistrationSha256: scoresDoc.preregistrationSha256,
    preregistrationIntegrity,
    ancestorInstructionFiles: scoresDoc.ancestorInstructionFiles || mapDoc.ancestorInstructionFiles || [],
    externalContamination,
    decisionMargin: margin,
    baselineConditionId: baseline.id,
    judgeProvided,
    missingJudgeIds,
    conditions: byCondition,
    verdicts,
  };
}

export function formatReportMarkdown(report) {
  const lines = [
    `# Ablation Report: ${report.name}`,
    '',
    `- Preregistration integrity: **${report.preregistrationIntegrity}** (\`${report.preregistrationSha256.slice(0, 12)}\`)`,
    `- Decision margin: \`${report.decisionMargin}\` points (baseline: \`${report.baselineConditionId}\`)`,
  ];
  if (report.ancestorInstructionFiles?.length > 0) {
    lines.push(`- Warning (ancestor instructions acknowledged): ${report.ancestorInstructionFiles.join(', ')}`);
  }
  if (report.externalContamination?.length > 0) {
    lines.push(`- **CONTAMINATION DETECTED** in sandboxRoot: ${report.externalContamination.join(', ')}`);
  }

  lines.push(
    '',
    '## Condition Summary',
    '',
    '| Condition | Valid Runs | Errors/Missing/CheckErr | Paired Totals | Median | Mean | Cost ($) | Turns | Avg Cache Write |',
    '| :--- | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |',
  );

  for (const c of Object.values(report.conditions)) {
    const medStr = c.medianScore === null ? 'N/A' : `**${c.medianScore}**`;
    const meanStr = c.meanScore === null ? 'N/A' : String(c.meanScore);
    lines.push(
      `| \`${c.id}\` (${c.label}) | ${c.completedRuns}/${c.expectedRuns} | ${c.errorRuns} err / ${c.missingRuns} miss / ${c.checkErrorRuns} chk | [${c.pairedReplicateTotals.join(', ')}] | ${medStr} | ${meanStr} | $${c.totalCostUsd.toFixed(2)} | ${c.totalTurns} | ${c.avgCacheWriteTokens} |`,
    );
  }

  const allCheckErrs = Object.values(report.conditions).flatMap((c) => c.checkErrorDetails || []);
  if (allCheckErrs.length > 0) {
    lines.push('', '## Check Execution Errors', '');
    for (const detail of allCheckErrs) lines.push(`- ${detail}`);
  }

  lines.push('', '## Preregistered Verdicts', '');
  for (const v of report.verdicts) {
    const deltaStr = v.delta === null ? 'N/A' : `${v.delta >= 0 ? '+' : ''}${v.delta}`;
    lines.push(`- **${v.decision}** (\`${v.baseline}\` vs \`${v.challenger}\`, delta \`${deltaStr}\`): ${v.explanation}`);
  }
  return lines.join('\n');
}
