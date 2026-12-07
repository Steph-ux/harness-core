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

const POWERSHELL_INTERPRETERS = new Set([
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
]);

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
      let splitArg: string[] | null = null;
      while (i < tokens.length) {
        if (tokens[i] === "--") {
          i += 1;
          break;
        }
        if (/^-[uC]$/.test(tokens[i]) || /^--(?:chdir|unset)$/i.test(tokens[i])) {
          i += 2;
          continue;
        }
        if (tokens[i] === "-S" || tokens[i] === "--split-string") {
          if (i + 1 < tokens.length) splitArg = tokenizeShellText(tokens[i + 1]);
          i += 2;
          continue;
        }
        if (/^--split-string=([\s\S]+)$/i.test(tokens[i])) {
          splitArg = tokenizeShellText(tokens[i].slice("--split-string=".length));
          i += 1;
          continue;
        }
        if (tokens[i].startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i])) {
          i += 1;
          continue;
        }
        break;
      }
      if (splitArg && splitArg.length) {
        tokens.splice(i, 0, ...splitArg);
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
        if (
          /^-[ugCDhprtT]$/.test(tokens[i]) ||
          /^--(?:user|group|chdir|host|prompt|role|type|other-user|close-from)$/i.test(tokens[i])
        ) {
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
      if (i < tokens.length && tokens[i] === "--") i += 1;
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
        if (
          /^-(?:I|i|L|l|n|P|d|a|E|s)$/.test(tokens[i]) ||
          /^--(?:max-args|max-lines|max-procs|max-chars|replace|delimiter|arg-file|eof)$/i.test(tokens[i])
        )
          i += 2;
        else i += 1;
      }
      continue;
    }
    if (base === "exec" || base === "command" || base === "builtin") {
      i += 1;
      let lookupOnly = false;
      while (i < tokens.length && tokens[i].startsWith("-")) {
        if (tokens[i] === "--") {
          i += 1;
          break;
        }
        if (base === "command" && /^-[a-z]*[vV]/.test(tokens[i])) {
          lookupOnly = true;
        }
        if (base === "exec" && tokens[i] === "-a") i += 2;
        else i += 1;
      }
      if (lookupOnly) return [];
      continue;
    }
    if (base === "nohup" || base === "time") {
      i += 1;
      if (base === "time") {
        while (i < tokens.length && tokens[i].startsWith("-")) {
          if (tokens[i] === "--") {
            i += 1;
            break;
          }
          i += 1;
        }
      }
      continue;
    }
    return tokens.slice(i);
  }
  return [];
}

function splitShellSegmentsWithOp(
  script: string,
): { segment: string; prevOp: string | null }[] {
  const segments: { segment: string; prevOp: string | null }[] = [];
  let cur = "";
  let prevOp: string | null = null;
  let quote: "'" | '"' | null = null;
  let escaping = false;
  const pushSegment = (nextOp: string | null) => {
    if (cur.trim()) segments.push({ segment: cur.trim(), prevOp });
    cur = "";
    prevOp = nextOp;
  };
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
      pushSegment(";");
      continue;
    }
    const two = script.slice(i, i + 2);
    if (two === "&&" || two === "||") {
      pushSegment(two);
      i += 1;
      continue;
    }
    if (ch === ";" || ch === "|" || ch === "\n" || ch === "\r") {
      pushSegment(ch === "|" ? "|" : ";");
      continue;
    }
    cur += ch;
  }
  pushSegment(null);
  return segments;
}

function extractShellInlineScript(unwrapped: readonly string[]): string | null {
  if (!unwrapped.length) return null;
  const base = (unwrapped[0].split(/[\\/]/).pop() ?? "").toLowerCase();
  const isPowerShell = POWERSHELL_INTERPRETERS.has(base);
  for (let i = 1; i < unwrapped.length; i++) {
    const tok = unwrapped[i];
    if (tok === "--") break;
    if (isPowerShell) {
      if (!tok.startsWith("-")) continue;
      if (/^-(?:c|command|ec|encodedcommand)$/i.test(tok)) {
        return i + 1 < unwrapped.length ? unwrapped[i + 1] : "";
      }
      if (/^-(?:file|f)$/i.test(tok)) return null;
      continue;
    }
    if (/^[+-]o$/i.test(tok)) {
      i += 1;
      continue;
    }
    if (!tok.startsWith("-") && !/^\/c$/i.test(tok)) break;
    if (/^(?:-[a-z]*c|\/c)$/i.test(tok)) {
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
    if (/^(?:[12&]?>>?|-o|-O|--output)$/i.test(tok)) {
      i += 1;
      continue;
    }
    if (/^(?:[12&]?>>?|-o|-O|--output=)/i.test(tok)) continue;
    if (tok.startsWith("-")) continue;
    if (POC_TOKEN_RE.test(tok)) return true;
  }
  return false;
}

function hasInfoOnlyPreFlag(unwrapped: readonly string[]): boolean {
  if (!unwrapped.length) return false;
  const base = (unwrapped[0].split(/[\\/]/).pop() ?? "").toLowerCase();
  const vPrintsVersion = /^(?:node|nodejs|php)(?:\d+(?:\.\d+)?)?$/i.test(base);
  const isPosixShell = /^(?:sh|bash|dash|ash|zsh|ksh)$/i.test(base);
  const isNode = /^(?:node|nodejs)(?:\d+(?:\.\d+)?)?$/i.test(base);
  const isPhp = /^php(?:\d+(?:\.\d+)?)?$/i.test(base);
  const isRubyOrPerl = /^(?:ruby|perl)(?:\d+(?:\.\d+)?)?$/i.test(base);
  for (let i = 1; i < unwrapped.length; i++) {
    const tok = unwrapped[i];
    if (tok === "--") break;
    if (!tok.startsWith("-")) break;
    if (
      /^(?:--version|--help|-\?)$/.test(tok) ||
      /^-[a-zA-Z]*[Vh?][a-zA-Z]*$/.test(tok)
    )
      return true;
    if (vPrintsVersion && /^-[a-z]*v/.test(tok)) return true;
    if (isPosixShell && (tok === "--noexec" || /^-[a-z]*n/.test(tok)))
      return true;
    if (isNode && (tok === "--check" || tok === "-c")) return true;
    if (isPhp && (tok === "--syntax-check" || /^-[a-z]*l/.test(tok)))
      return true;
    if (isRubyOrPerl && /^-[a-z]*c/.test(tok)) return true;
  }
  return false;
}

function trivialBranchOutcome(rawTokens: readonly string[]): "true" | "false" | null {
  const unwrapped = unwrappedTokensFromInput({ argv: [...rawTokens] });
  if (!unwrapped.length) return null;
  const base = (unwrapped[0].split(/[\\/]/).pop() ?? "").toLowerCase();
  if (base === "true" || base === ":") return "true";
  if (base === "false") return "false";
  return null;
}

function isShellScriptPoc(script: string, depth = 0): boolean {
  if (depth > 4 || !script.trim()) return false;
  const segments = splitShellSegmentsWithOp(script);
  let prevTrivial: "true" | "false" | null = null;
  for (const { segment, prevOp } of segments) {
    const tokens = tokenizeShellText(segment);
    if (!tokens.length) continue;
    const outcome = trivialBranchOutcome(tokens);
    if (prevOp === "||" && prevTrivial === "true") {
      prevTrivial = "true";
      continue;
    }
    if (prevOp === "&&" && prevTrivial === "false") {
      prevTrivial = "false";
      continue;
    }
    if (isCommandTokensPoc(tokens, depth)) return true;
    prevTrivial = outcome;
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
    return isShellScriptPoc(evalBody, depth + 1);
  }
  if (PASSIVE_SHELL_COMMANDS.has(base)) return false;
  if (hasInfoOnlyPreFlag(unwrapped)) return false;
  if (SHELL_INTERPRETERS.has(base)) {
    const inner = extractShellInlineScript(unwrapped);
    if (inner !== null) {
      if (depth >= 4) return false;
      return isShellScriptPoc(inner, depth + 1);
    }
  }
  if (isInlineScriptInvocationTokens(unwrapped)) return false;
  return hasExecutedPocToken(unwrapped);
}

type ExtractedProof =
  | { mode: "argv"; argv: string[] }
  | { mode: "shell"; command: string }
  | { mode: "code"; code: string; output: string };

function succeededProcessCommandFromOutput(output: string): string | null {
  if (typeof output !== "string" || !output.trim()) return null;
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
      return parsed.command;
    }
  } catch {
    /* Not a structured cyber_process JSON output. */
  }
  return null;
}

function unquoteJsLiteral(raw: string): string | null {
  if (raw.length < 2) return null;
  const quote = raw[0];
  if ((quote !== '"' && quote !== "'" && quote !== "`") || raw[raw.length - 1] !== quote)
    return null;
  if (quote === "`" && raw.includes("${")) return null;
  const inner = raw.slice(1, -1);
  return inner.replace(/\\(.)/g, (_m, ch: string) => {
    if (ch === "n") return "\n";
    if (ch === "r") return "\r";
    if (ch === "t") return "\t";
    return ch;
  });
}

function stripJsCommentsPreserveStrings(code: string): string {
  return code.replace(
    /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)|\/\/[^\r\n]*|\/\*[\s\S]*?\*\//g,
    (match, str) => str || " ",
  );
}

function balancedCallArgs(source: string, openParenIdx: number): string | null {
  let depth = 0;
  let quote: string | null = null;
  let esc = false;
  for (let i = openParenIdx; i < source.length; i++) {
    const ch = source[i];
    if (esc) {
      esc = false;
      continue;
    }
    if (quote) {
      if (ch === "\\") esc = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "(") depth += 1;
    else if (ch === ")") {
      depth -= 1;
      if (depth === 0) return source.slice(openParenIdx + 1, i);
    }
  }
  return null;
}

function extractStringProp(objText: string, prop: string): string | null {
  const re = new RegExp(
    `(?:^|[{,\\s])${prop}\\s*:\\s*("(?:\\\\.|[^"\\\\])*"|'(?:\\\\.|[^'\\\\])*'|\`(?:\\\\.|[^\`\\\\])*\`)`,
  );
  const m = re.exec(objText);
  return m ? unquoteJsLiteral(m[1]) : null;
}

function extractArgvProp(objText: string): string[] | null {
  const m = /(?:^|[{,\s])argv\s*:\s*\[([^\]]*)\]/.exec(objText);
  if (!m) return null;
  const items: string[] = [];
  for (const lit of m[1].matchAll(
    /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)/g,
  )) {
    const val = unquoteJsLiteral(lit[1]);
    if (val === null) return null;
    if (val.trim()) items.push(val.trim());
  }
  return items.length ? items : null;
}

function isExecuteCodePoc(code: string, output: string): boolean {
  const stripped = stripJsCommentsPreserveStrings(code).replace(
    /\btools\s*\[\s*["']([a-zA-Z0-9_-]+)["']\s*\]/g,
    "tools.$1",
  );
  const outputCmd = succeededProcessCommandFromOutput(output);
  if (
    outputCmd &&
    /\btools\.cyber_process\b/i.test(stripped) &&
    isShellScriptPoc(outputCmd, 0)
  ) {
    return true;
  }
  for (const m of stripped.matchAll(/\btools\.(bash|shell|cyber_process)\s*\(/g)) {
    const args = balancedCallArgs(stripped, m.index + m[0].length - 1);
    if (!args) continue;
    const fn = m[1];
    if (fn === "bash" || fn === "shell") {
      const cmd = extractStringProp(args, "command") ?? extractStringProp(args, "cmd");
      if (cmd && isShellScriptPoc(cmd, 0)) return true;
      continue;
    }
    const action = extractStringProp(args, "action")?.toLowerCase() ?? "";
    if (action === "run") {
      // Launch alone inside execute does not confirm completion without a succeeded trace output.
      if (outputCmd && isShellScriptPoc(outputCmd, 0)) return true;
      continue;
    }
    if (action && action !== "read") continue;
    const argv = extractArgvProp(args);
    if (argv && isCommandTokensPoc(argv, 0)) return true;
    const cmd = extractStringProp(args, "command") ?? extractStringProp(args, "cmd");
    if (cmd && isShellScriptPoc(cmd, 0)) return true;
  }
  for (const m of stripped.matchAll(/\b(?:spawnSync|execFileSync|execSync)\s*\(/g)) {
    const args = balancedCallArgs(stripped, m.index + m[0].length - 1);
    if (!args) continue;
    const first = /^\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/.exec(args);
    if (!first) continue;
    const prog = unquoteJsLiteral(first[1]);
    if (!prog) continue;
    const rest = args.slice(first[0].length);
    const arr = /^\s*,\s*\[([^\]]*)\]/.exec(rest);
    if (arr) {
      const tokens = [prog];
      for (const lit of arr[1].matchAll(/("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g)) {
        const val = unquoteJsLiteral(lit[1]);
        if (val !== null) tokens.push(val);
      }
      if (isCommandTokensPoc(tokens, 0)) return true;
    } else if (/\bexecSync\b/.test(m[0]) && isShellScriptPoc(prog, 0)) {
      return true;
    }
  }
  return false;
}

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
  if (codeText.trim() && (!normalizedTool || normalizedTool === "execute")) {
    return { mode: "code", code: codeText, output };
  }
  const isProcessRead =
    normalizedTool === "cyber_process" ||
    normalizedTool === "execute" ||
    (rec.action === "read" &&
      typeof rec.id === "string" &&
      rec.id.startsWith("proc-"));
  if (isProcessRead) {
    const parsedCommand = succeededProcessCommandFromOutput(output);
    if (parsedCommand) {
      return { mode: "shell", command: parsedCommand };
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
    return isShellScriptPoc(extracted.command, 0);
  }
  return isExecuteCodePoc(extracted.code, extracted.output);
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
