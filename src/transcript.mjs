import { existsSync, readFileSync } from 'node:fs';

function tryParseJsonObjects(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return [];

  // 1. Try parsing the entire payload as a single JSON object (supports pretty-printed multiline JSON)
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const obj = JSON.parse(trimmed);
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) return [obj];
    } catch {
      // fall through to line-by-line JSONL parsing
    }
  }

  // 2. Parse JSONL lines (skipping non-JSON diagnostic log lines cleanly)
  const events = [];
  const lines = trimmed.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || !line.startsWith('{')) continue;
    try {
      const obj = JSON.parse(line);
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) events.push(obj);
    } catch {
      // Might be a pretty-printed multi-line object after leading log lines: attempt parse from here to end
      const tail = lines.slice(i).join('\n').trim();
      if (tail.endsWith('}')) {
        try {
          const obj = JSON.parse(tail);
          if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
            events.push(obj);
            break;
          }
        } catch {
          // genuine truncated/malformed JSON line — skip
        }
      }
    }
  }
  return events;
}

const HOOK_BLOCK_RE = /\[(sandbox-fence|agent-guard:[\w-]+|visual-guard:[\w-]+|gpu-guard:[\w-]+)\]/i;

/**
 * Parse a headless run transcript (Claude Code stream-json, Codex JSONL, or custom JSON result).
 */
export function summarizeTranscript(filePath) {
  if (!existsSync(filePath)) {
    return {
      missing: true,
      complete: false,
      reply: '',
      turns: 0,
      seconds: 0,
      costUsd: 0,
      tokens: { in: 0, cacheWrite: 0, cacheRead: 0, out: 0 },
      opened: [],
      commands: [],
      skillCalls: [],
      blocks: [],
      isError: true,
    };
  }

  const raw = readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
  const events = tryParseJsonObjects(raw);
  if (events.length === 0) {
    return {
      missing: false,
      complete: false,
      reply: '',
      turns: 0,
      seconds: 0,
      costUsd: 0,
      tokens: { in: 0, cacheWrite: 0, cacheRead: 0, out: 0 },
      opened: [],
      commands: [],
      skillCalls: [],
      blocks: [],
      isError: true,
    };
  }

  // Check for custom single-object ablationResult (even if preceded by log lines or pretty-printed)
  const customObj = events.find((o) => o.ablationResult === true || (typeof o.reply === 'string' && !o.type));
  if (customObj && !events.some((e) => e.type === 'result' || e.type === 'turn.completed' || e.type === 'turn.failed')) {
    return {
      missing: false,
      complete: true,
      model: customObj.model ?? null,
      turns: Number(customObj.turns ?? 1),
      seconds: Number(customObj.seconds ?? 0),
      costUsd: Number(customObj.costUsd ?? 0),
      tokens: {
        in: Number(customObj.tokens?.in ?? 0),
        cacheWrite: Number(customObj.tokens?.cacheWrite ?? 0),
        cacheRead: Number(customObj.tokens?.cacheRead ?? 0),
        out: Number(customObj.tokens?.out ?? 0),
      },
      opened: Array.isArray(customObj.opened) ? customObj.opened : [],
      commands: Array.isArray(customObj.commands) ? customObj.commands : [],
      skillCalls: Array.isArray(customObj.skillCalls) ? customObj.skillCalls : [],
      blocks: Array.isArray(customObj.blocks) ? customObj.blocks : [],
      reply: String(customObj.reply ?? ''),
      isError: Boolean(customObj.isError),
    };
  }

  // Claude Code stream-json & Codex JSONL
  const init = events.find((e) => e.type === 'system' && e.subtype === 'init') ?? {};
  const result = [...events].reverse().find((e) => e.type === 'result');
  const calls = [];
  const blocks = [];
  let codexReply = '';
  let codexTurns = 0;
  let codexFailed = false;
  let codexIn = 0;
  let codexCached = 0;
  let codexOut = 0;

  for (const e of events) {
    for (const c of e.message?.content ?? []) {
      if (c.type === 'tool_use') calls.push({ name: c.name, input: c.input ?? {} });
      if (c.type === 'tool_result') {
        const text = typeof c.content === 'string' ? c.content : (c.content ?? []).map((x) => x.text ?? '').join('');
        const m = text.match(HOOK_BLOCK_RE);
        if (m) blocks.push(m[1]);
        else if (c.is_error && /blocked by hook|PreToolUse hook/i.test(text)) blocks.push('hook-blocked');
      }
    }
    // Codex JSONL events
    if (e.type === 'item.completed' && e.item) {
      if (e.item.type === 'agent_message' && typeof e.item.text === 'string') {
        codexReply = e.item.text;
      } else if (e.item.type === 'command_execution' && e.item.command) {
        calls.push({ name: 'Shell', input: { command: e.item.command } });
      }
    }
    if (e.type === 'turn.completed') {
      codexTurns++;
      if (e.usage) {
        codexIn += Number(e.usage.input_tokens || 0);
        codexCached += Number(e.usage.cached_input_tokens || 0);
        codexOut += Number(e.usage.output_tokens || 0);
      }
    }
    if (e.type === 'turn.failed' || e.type === 'error') {
      codexFailed = true;
    }
  }

  const opened = calls
    .filter((c) => c.name === 'Read' || c.name === 'read_file')
    .map((c) => c.input?.file_path || c.input?.Path)
    .filter(Boolean);
  const commands = calls
    .filter((c) => c.name === 'Bash' || c.name === 'PowerShell' || c.name === 'Shell' || c.name === 'run_command')
    .map((c) => c.input?.command || c.input?.CommandLine)
    .filter(Boolean);
  const skillCalls = calls
    .filter((c) => c.name === 'Skill')
    .map((c) => c.input?.skill)
    .filter(Boolean);

  if (result) {
    const u = result.usage ?? {};
    return {
      missing: false,
      complete: true,
      model: init.model ?? null,
      turns: Number(result.num_turns ?? 0),
      seconds: Math.round((result.duration_ms ?? 0) / 1000),
      costUsd: Number(result.total_cost_usd ?? 0),
      tokens: {
        in: Number(u.input_tokens ?? 0),
        cacheWrite: Number(u.cache_creation_input_tokens ?? 0),
        cacheRead: Number(u.cache_read_input_tokens ?? 0),
        out: Number(u.output_tokens ?? 0),
      },
      opened,
      commands,
      skillCalls,
      blocks,
      reply: String(result.result ?? ''),
      isError: Boolean(result.is_error),
    };
  }

  const codexTerminal = codexTurns > 0 || codexFailed;
  return {
    missing: false,
    complete: codexTerminal,
    model: init.model ?? null,
    turns: codexTurns,
    seconds: 0,
    costUsd: 0,
    tokens: { in: codexIn, cacheWrite: 0, cacheRead: codexCached, out: codexOut },
    opened,
    commands,
    skillCalls,
    blocks,
    reply: codexReply,
    isError: codexFailed || (!codexTurns && !codexReply),
  };
}

/**
 * Strictly verify that `filePath` contains a syntactically valid terminal JSON event
 * (never fooled by truncated lines or arbitrary text substrings).
 */
export function isTranscriptComplete(filePath) {
  if (!existsSync(filePath)) return false;
  const raw = readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
  const events = tryParseJsonObjects(raw);
  return events.some(
    (e) =>
      e.type === 'result' ||
      e.type === 'turn.completed' ||
      e.type === 'turn.failed' ||
      e.ablationResult === true ||
      (typeof e.reply === 'string' && !e.type),
  );
}
