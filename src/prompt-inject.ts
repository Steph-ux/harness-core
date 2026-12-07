/**
 * Text the host injects so a matched method is present, not merely named,
 * and the proof a finding must carry before it can be recorded.
 *
 * The model is not called. A missing file, an empty method list, or a
 * finding that is not an exploit produces no extra requirement.
 */
export const PROCEDURE_MARKER = "Harness procedure.";
export const LEARNED_MARKER = "Learned methods.";

/** Skills whose finding is an exploit and therefore owes a PoC and a capture. */
export const EXPLOIT_SKILLS = [
  "harness-xss",
  "harness-sqli",
  "harness-web-deep",
  "harness-idor",
  "harness-file-upload",
  "harness-deserialization",
  "harness-business-logic",
  "harness-jwt",
  "harness-logic-cve",
  "harness-component-cve",
  "harness-cache-poison",
  "harness-websocket",
] as const;

/** Skills whose finding is visible and therefore owes a linked capture. */
export const VISUAL_SKILLS = [
  ...EXPLOIT_SKILLS,
  "harness-headers",
  "harness-graphql",
  "harness-oauth2",
  "harness-websocket",
  "harness-cache-poison",
] as const;

const EXPLOIT = new Set<string>(EXPLOIT_SKILLS);
const VISUAL = new Set<string>(VISUAL_SKILLS);

export interface ProcedurePart {
  id: string;
  body: string;
}

export interface LearnedMethodPart {
  name: string;
  body: string;
}

export interface ProofEvidence {
  id: string;
  tool?: string;
  success: boolean;
  input: unknown;
  output: string;
}

export interface ProofCapture {
  observationId?: string;
}

const BROWSER_APP =
  "(?:google chrome|chromium(?:-browser)?|chrome|mozilla firefox|firefox|microsoft edge|brave(?: browser)?|opera|vivaldi)";
const BROWSER_EXACT_RE = new RegExp(`^${BROWSER_APP}(?:\\s*\\([^)]+\\))?$`, "i");
const BROWSER_SUFFIX_RE = new RegExp(
  `(?:\\s[-–—|]\\s)${BROWSER_APP}(?:\\s*\\([^)]+\\))?$`,
  "i",
);
const BROWSER_PREFIX_RE = new RegExp(`^${BROWSER_APP}(?:\\s[-–—|:]\\s)`, "i");

/** A browser window on the operator display is never a capture subject. */
export function isBrowserWindowTitle(title: string): boolean {
  const trimmed = String(title ?? "").trim();
  if (!trimmed) return false;
  return (
    BROWSER_EXACT_RE.test(trimmed) ||
    BROWSER_SUFFIX_RE.test(trimmed) ||
    BROWSER_PREFIX_RE.test(trimmed)
  );
}

/** The procedure body, without frontmatter, cut on a word boundary. */
export function procedureExcerpt(markdown: string, maxChars: number): string {
  if (typeof markdown !== "string" || !markdown.trim()) return "";
  const limit = Number.isFinite(maxChars) ? Math.max(0, Math.floor(maxChars)) : 0;
  if (limit < 40) return "";
  const body = markdown.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n?/, "").trim();
  if (!body) return "";
  if (body.length <= limit) return body;
  const cut = body.slice(0, limit).replace(/\s+\S*$/, "").trim();
  return cut ? `${cut}…` : "";
}

/** The matched methods, already loaded, so the model does not have to fetch them. */
export function procedureBlock(parts: ProcedurePart[], maxChars: number): string {
  const usable = parts.filter(
    (part) =>
      typeof part?.id === "string" &&
      part.id.trim() &&
      typeof part.body === "string" &&
      part.body.trim(),
  );
  if (!usable.length) return "";
  const limit = Number.isFinite(maxChars) ? Math.max(0, Math.floor(maxChars)) : 0;
  const header = `${PROCEDURE_MARKER} Excerpt of the matched method for immediate execution. Follow it without skipping steps; before calling cyber_finding, still load the full method with the skill tool so the ledger records it.`;
  if (limit < header.length + 40) return "";
  const lines = [header];
  let chars = header.length;
  for (const part of usable.slice(0, 2)) {
    const block = `\n\n## ${part.id}\n${part.body.trim()}`;
    if (chars + block.length > limit) {
      const room = limit - chars - part.id.length - 8;
      const excerpt = procedureExcerpt(part.body, room);
      if (!excerpt) break;
      const short = `\n\n## ${part.id}\n${excerpt}`;
      if (chars + short.length > limit) break;
      lines.push(short);
      break;
    }
    lines.push(block);
    chars += block.length;
  }
  return lines.length > 1 ? lines.join("") : "";
}

/**
 * What earlier sessions of this scope taught.
 *
 * It is not an operator rule and it does not share that block. An empty
 * list produces no text, so a turn with nothing learned stays unchanged.
 */
export function learnedMethodsBlock(
  methods: LearnedMethodPart[],
  maxChars: number,
): string {
  const usable = methods.filter(
    (method) =>
      typeof method?.name === "string" &&
      method.name.trim() &&
      typeof method.body === "string" &&
      method.body.trim(),
  );
  if (!usable.length) return "";
  const limit = Number.isFinite(maxChars) ? Math.max(0, Math.floor(maxChars)) : 0;
  const header = `${LEARNED_MARKER} Extracted from earlier sessions of this scope. Use one when it matches the work. Operator rules outrank them.`;
  if (limit < header.length + 20) return "";
  const lines = [header];
  let chars = header.length;
  for (const method of usable.slice(0, 3)) {
    const excerpt = procedureExcerpt(method.body, 600);
    if (!excerpt) continue;
    const line = `\n- ${method.name}: ${excerpt}`;
    if (chars + line.length > limit) break;
    lines.push(line);
    chars += line.length;
  }
  return lines.length > 1 ? lines.join("") : "";
}

const NON_EXECUTION_POC_TOOLS = new Set([
  "read",
  "read_file",
  "grep",
  "glob",
  "list",
  "ls",
  "view",
  "find",
  "write",
  "write_file",
  "edit",
  "edit_file",
  "patch",
  "create_file",
  "replace_file_content",
  "multi_replace_file_content",
]);

const PASSIVE_SHELL_COMMANDS = new Set([
  "echo",
  "printf",
  "cat",
  "head",
  "tail",
  "less",
  "more",
  "ls",
  "dir",
  "find",
  "stat",
  "file",
  "wc",
  "grep",
  "rg",
  "awk",
  "sed",
  "pwd",
  "which",
  "test",
  "true",
  "touch",
  "chmod",
  "chown",
  "mkdir",
  "rm",
  "cp",
  "mv",
  "ln",
  "tee",
  "curl",
  "wget",
  "git",
  "sha256sum",
  "md5sum",
  "shasum",
  "cksum",
  "b2sum",
  "du",
  "df",
  "readlink",
  "realpath",
  "basename",
  "dirname",
  "nl",
  "od",
  "xxd",
  "hexdump",
  "strings",
  "write-host",
  "write-output",
  "get-content",
  "set-content",
  "out-file",
  "select-string",
  "get-childitem",
  "get-item",
  "test-path",
  ":",
  "false",
  "sleep",
]);

const SHELL_INTERPRETERS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ash",
  "ksh",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
]);

const POC_SCRIPT_RE =
  /(?:^|[\s"'=:\\/])pocs?[\\/][^\s"'<>|]+\.(?:py|sh|js|mjs|ts|rb|php|ps1|go)\b/i;

const POC_TOKEN_RE =
  /(?:^|[\\/])pocs?[\\/][^"'<>|]+\.(?:py|sh|js|mjs|ts|rb|php|ps1|go)$/i;

const SCRIPT_INLINE_CHECKS: [RegExp, RegExp][] = [
  [/^python(?:\d+(?:\.\d+)?)?$|^py$/i, /^-[a-z]*(?:c|m)/i],
  [/^(?:node|nodejs)(?:\d+(?:\.\d+)?)?$/i, /^(?:-[a-z]*(?:e|p)|--eval(?:=|$)|--print(?:=|$))/i],
  [/^(?:ruby|perl)(?:\d+(?:\.\d+)?)?$/i, /^-[a-z]*e/i],
  [/^php(?:\d+(?:\.\d+)?)?$/i, /^-[a-z]*r/i],
];

function tokenizeShellText(raw: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let escaping = false;
  let hasToken = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (escaping) {
      current += ch;
      escaping = false;
      hasToken = true;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      escaping = true;
      hasToken = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
      hasToken = true;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
      continue;
    }
    current += ch;
    hasToken = true;
  }
  if (hasToken) tokens.push(current);
  return tokens;
}

function tokensFromInput(input: unknown): string[] {
  if (typeof input === "string") {
    return tokenizeShellText(input.trim()).filter(Boolean);
  }
  if (!input || typeof input !== "object") return [];
  const rec = input as Record<string, unknown>;
  if (Array.isArray(rec.argv) && rec.argv.length > 0) {
    return rec.argv.map((part) => String(part ?? "").trim()).filter(Boolean);
  }
  const cmd =
    typeof rec.command === "string"
      ? rec.command
      : typeof rec.cmd === "string"
        ? rec.cmd
        : "";
  if (!cmd.trim()) return [];
  return tokenizeShellText(cmd.trim()).filter(Boolean);
}

function unwrappedTokensFromInput(input: unknown): string[] {
  const tokens = tokensFromInput(input);
  let i = 0;
  while (i < tokens.length) {
    const token = tokens[i];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) {
      i += 1;
      continue;
    }
    const base = (token.split(/[\\/]/).pop() ?? "").toLowerCase();
    if (base === "env") {
      i += 1;
      while (i < tokens.length) {
        if (tokens[i] === "--") {
          i += 1;
          break;
        }
        if (/^-[uCS]$/.test(tokens[i])) {
          i += 2;
          continue;
        }
        if (tokens[i].startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i])) {
          i += 1;
          continue;
        }
        break;
      }
      continue;
    }
    if (base === "sudo") {
      i += 1;
      while (i < tokens.length) {
        if (tokens[i] === "--") {
          i += 1;
          break;
        }
        if (/^-[ugCDhprtT]$/.test(tokens[i])) {
          i += 2;
          continue;
        }
        if (tokens[i].startsWith("-")) {
          i += 1;
          continue;
        }
        break;
      }
      continue;
    }
    if (base === "timeout") {
      i += 1;
      while (i < tokens.length && tokens[i].startsWith("-")) {
        if (/^-(?:k|s|--kill-after|--signal)$/.test(tokens[i])) i += 2;
        else i += 1;
      }
      if (i < tokens.length && /^\d+(?:\.\d+)?[smhd]?$/i.test(tokens[i])) {
        i += 1;
      }
      continue;
    }
    if (base === "nice") {
      i += 1;
      while (i < tokens.length && tokens[i].startsWith("-")) {
        if (/^-(?:n|--adjustment)$/.test(tokens[i])) i += 2;
        else i += 1;
      }
      continue;
    }
    if (base === "proxychains" || base === "proxychains4") {
      i += 1;
      while (i < tokens.length && tokens[i].startsWith("-")) {
        if (tokens[i] === "-f") i += 2;
        else i += 1;
      }
      continue;
    }
    if (base === "stdbuf") {
      i += 1;
      while (i < tokens.length && tokens[i].startsWith("-")) {
        if (/^-[ioe]$/.test(tokens[i])) i += 2;
        else i += 1;
      }
      continue;
    }
    if (base === "xargs") {
      i += 1;
      while (i < tokens.length && tokens[i].startsWith("-")) {
        if (tokens[i] === "--") {
          i += 1;
          break;
        }
        if (/^-(?:I|i|L|l|n|P|d|a|E|s)$/.test(tokens[i])) i += 2;
        else i += 1;
      }
      continue;
    }
    if (base === "exec" || base === "command" || base === "builtin") {
      i += 1;
      while (i < tokens.length && tokens[i].startsWith("-")) {
        if (tokens[i] === "--") {
          i += 1;
          break;
        }
        if (base === "exec" && tokens[i] === "-a") i += 2;
        else i += 1;
      }
      continue;
    }
    if (base === "nohup" || base === "time") {
      i += 1;
      continue;
    }
    return tokens.slice(i);
  }
  return [];
}

function splitShellSegments(script: string): string[] {
  const segments: string[] = [];
  let cur = "";
  let quote: "'" | '"' | null = null;
  let escaping = false;
  for (let i = 0; i < script.length; i++) {
    const ch = script[i];
    if (escaping) {
      cur += ch;
      escaping = false;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      cur += ch;
      escaping = true;
      continue;
    }
    if (quote) {
      cur += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === "#" && (i === 0 || /\s/.test(script[i - 1]))) {
      while (i < script.length && script[i] !== "\n" && script[i] !== "\r") i += 1;
      if (cur.trim()) segments.push(cur.trim());
      cur = "";
      continue;
    }
    const two = script.slice(i, i + 2);
    if (two === "&&" || two === "||") {
      if (cur.trim()) segments.push(cur.trim());
      cur = "";
      i += 1;
      continue;
    }
    if (ch === ";" || ch === "|" || ch === "\n" || ch === "\r") {
      if (cur.trim()) segments.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

function extractShellInlineScript(unwrapped: readonly string[]): string | null {
  for (let i = 1; i < unwrapped.length; i++) {
    const tok = unwrapped[i];
    if (tok === "--") break;
    if (!tok.startsWith("-") && !/^\/c$/i.test(tok)) break;
    if (/^(?:-[a-z]*c|\/c|-command)$/i.test(tok)) {
      return i + 1 < unwrapped.length ? unwrapped[i + 1] : "";
    }
    const attached = /^-[a-z]*?c([\s\S]+)$/i.exec(tok);
    if (attached) return attached[1];
  }
  return null;
}

function isInlineScriptInvocationTokens(unwrapped: readonly string[]): boolean {
  if (!unwrapped.length) return false;
  const base = (unwrapped[0].split(/[\\/]/).pop() ?? "").toLowerCase();
  const entry = SCRIPT_INLINE_CHECKS.find(([binRe]) => binRe.test(base));
  if (!entry) return false;
  const flagRe = entry[1];
  for (let i = 1; i < unwrapped.length; i++) {
    const tok = unwrapped[i];
    if (tok === "--") break;
    if (!tok.startsWith("-")) break;
    if (flagRe.test(tok)) return true;
  }
  return false;
}

function hasExecutedPocToken(unwrapped: readonly string[]): boolean {
  if (!unwrapped.length) return false;
  if (POC_TOKEN_RE.test(unwrapped[0])) return true;
  for (let i = 1; i < unwrapped.length; i++) {
    const tok = unwrapped[i];
    if (!tok) continue;
    if (/^https?:\/\//i.test(tok)) continue;
    if (/^(?:>>?|1>>?|2>>?|-o|-O|--output)$/i.test(tok)) {
      i += 1;
      continue;
    }
    if (/^(?:>>?|1>>?|2>>?|-o|-O|--output=)/i.test(tok)) continue;
    if (tok.startsWith("-")) continue;
    if (POC_TOKEN_RE.test(tok)) return true;
  }
  return false;
}

function hasInfoOnlyPreFlag(unwrapped: readonly string[]): boolean {
  if (!unwrapped.length) return false;
  const base = (unwrapped[0].split(/[\\/]/).pop() ?? "").toLowerCase();
  const vPrintsVersion = /^(?:node|nodejs|php)(?:\d+(?:\.\d+)?)?$/i.test(base);
  for (let i = 1; i < unwrapped.length; i++) {
    const tok = unwrapped[i];
    if (tok === "--") break;
    if (!tok.startsWith("-")) break;
    if (/^(?:--version|--help|-h|-V|-\?)$/.test(tok)) return true;
    if (vPrintsVersion && tok === "-v") return true;
  }
  return false;
}

function isCommandTokensPoc(rawTokens: readonly string[], depth = 0): boolean {
  if (depth > 4 || !rawTokens.length) return false;
  const unwrapped = unwrappedTokensFromInput({ argv: [...rawTokens] });
  if (!unwrapped.length) return false;
  const base = (unwrapped[0].split(/[\\/]/).pop() ?? "").toLowerCase();
  if (base === "eval") {
    if (depth >= 4) return false;
    let idx = 1;
    if (unwrapped[idx] === "--") idx += 1;
    const evalBody = unwrapped.slice(idx).join(" ").trim();
    if (!evalBody) return false;
    return splitShellSegments(evalBody).some((seg) =>
      isCommandTokensPoc(tokenizeShellText(seg), depth + 1),
    );
  }
  if (PASSIVE_SHELL_COMMANDS.has(base)) return false;
  if (hasInfoOnlyPreFlag(unwrapped)) return false;
  if (SHELL_INTERPRETERS.has(base)) {
    const inner = extractShellInlineScript(unwrapped);
    if (inner !== null) {
      if (depth >= 4) return false;
      const segs = splitShellSegments(inner);
      return segs.some((seg) => isCommandTokensPoc(tokenizeShellText(seg), depth + 1));
    }
  }
  if (isInlineScriptInvocationTokens(unwrapped)) return false;
  return hasExecutedPocToken(unwrapped);
}

type ExtractedProof =
  | { mode: "argv"; argv: string[] }
  | { mode: "shell"; command: string }
  | { mode: "code"; code: string };

function executionProofFromInput(
  input: unknown,
  output: string,
  tool: string,
): ExtractedProof | null {
  const normalizedTool = String(tool ?? "").trim().toLowerCase();
  if (typeof input === "string") {
    return input.trim() ? { mode: "shell", command: input } : null;
  }
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const rec = input as Record<string, unknown>;
  if (Array.isArray(rec.argv) && rec.argv.length > 0) {
    return {
      mode: "argv",
      argv: rec.argv.map((part) => String(part ?? "").trim()).filter(Boolean),
    };
  }
  const commandText =
    typeof rec.command === "string"
      ? rec.command
      : typeof rec.cmd === "string"
        ? rec.cmd
        : "";
  if (commandText.trim()) {
    return { mode: "shell", command: commandText };
  }
  const codeText = typeof rec.code === "string" ? rec.code : "";
  if (codeText.trim()) {
    return { mode: "code", code: codeText };
  }
  const isProcessRead =
    normalizedTool === "cyber_process" ||
    (rec.action === "read" &&
      typeof rec.id === "string" &&
      rec.id.startsWith("proc-"));
  if (isProcessRead && typeof output === "string" && output.trim()) {
    try {
      const parsed = JSON.parse(output) as Record<string, unknown>;
      if (
        parsed &&
        typeof parsed === "object" &&
        !Array.isArray(parsed) &&
        typeof parsed.command === "string" &&
        parsed.command.trim() &&
        parsed.status === "succeeded" &&
        (parsed.exitCode === undefined || parsed.exitCode === 0)
      ) {
        return { mode: "shell", command: parsed.command };
      }
    } catch {
      /* Not a structured cyber_process JSON output. */
    }
  }
  return null;
}

/** A cited observation that executed a script under pocs/. */
export function isPocEvidence(
  input: unknown,
  output = "",
  tool = "",
): boolean {
  const normalizedTool = String(tool ?? "").trim().toLowerCase();
  if (normalizedTool && NON_EXECUTION_POC_TOOLS.has(normalizedTool))
    return false;
  const extracted = executionProofFromInput(input, output, tool);
  if (!extracted) return false;
  if (extracted.mode === "argv") {
    return isCommandTokensPoc(extracted.argv, 0);
  }
  if (extracted.mode === "shell") {
    return splitShellSegments(extracted.command).some((seg) =>
      isCommandTokensPoc(tokenizeShellText(seg), 0),
    );
  }
  const sanitized = extracted.code
    .replace(/https?:\/\/[^\s"'<>|]+/gi, " ")
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/(?:^|[\s;{}()])\/\/[^\r\n]*/g, " ");
  return (
    POC_SCRIPT_RE.test(sanitized) &&
    /\b(?:cyber_process|spawn(?:Sync)?|exec(?:File)?(?:Sync)?|shell|bash|runCommand|run)\s*\(/i.test(
      sanitized,
    )
  );
}

/**
 * What an exploit or visual finding still lacks.
 *
 * A route that is neither owes nothing. A capture counts only when it is
 * linked to an observation the finding cites. A PoC counts only when that
 * observation executed a script under pocs/.
 */
export function proofGaps(args: {
  skills: string[];
  evidence: ProofEvidence[];
  captures: ProofCapture[];
}): string[] {
  const skills = new Set(
    (args.skills ?? []).filter((id) => typeof id === "string" && id),
  );
  const exploit = [...skills].some((id) => EXPLOIT.has(id));
  const visual = exploit || [...skills].some((id) => VISUAL.has(id));
  if (!visual) return [];
  const gaps: string[] = [];
  const evidence = Array.isArray(args.evidence) ? args.evidence : [];
  const ids = new Set(evidence.map((row) => row.id));
  const linked = (args.captures ?? []).some(
    (row) =>
      typeof row?.observationId === "string" && ids.has(row.observationId),
  );
  if (!linked)
    gaps.push(
      "This finding needs a capture linked to its evidence. Use cyber_capture action browser with a url (isolated private display, never the operator browser) or action evidence for a terminal trace.",
    );
  if (
    exploit &&
    !evidence.some(
      (row) => row.success && isPocEvidence(row.input, row.output, row.tool),
    )
  )
    gaps.push(
      "This exploit finding needs an executed PoC script under pocs/ cited in evidence: write the script, run it, and include the execution observation.",
    );
  return gaps;
}
