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
  ":",
  "false",
  "sleep",
]);

const POC_SCRIPT_RE =
  /(?:^|[\s"'=:\\/])pocs?[\\/][^\s"'<>|]+\.(?:py|sh|js|mjs|ts|rb|php|ps1|go)\b/i;

function leadingCommandName(input: unknown): string {
  if (!input || typeof input !== "object") return "";
  const rec = input as Record<string, unknown>;
  let tokens: string[];
  if (Array.isArray(rec.argv) && rec.argv.length > 0) {
    tokens = rec.argv.map((part) => String(part ?? "").trim()).filter(Boolean);
  } else {
    const cmd =
      typeof rec.command === "string"
        ? rec.command
        : typeof rec.cmd === "string"
          ? rec.cmd
          : "";
    if (!cmd.trim()) return "";
    tokens = cmd
      .trim()
      .split(/\s+/)
      .map((raw) => raw.replace(/^["']|["']$/g, ""))
      .filter(Boolean);
  }
  let skipNext = false;
  let inEnv = false;
  for (const token of tokens) {
    if (skipNext) {
      skipNext = false;
      continue;
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) continue;
    if (inEnv) {
      if (token === "--") continue;
      if (/^-[uCS]$/.test(token)) {
        skipNext = true;
        continue;
      }
      if (token.startsWith("-")) continue;
    }
    const base = (token.split(/[\\/]/).pop() ?? "").toLowerCase();
    if (!inEnv && base === "env") {
      inEnv = true;
      continue;
    }
    return base;
  }
  return "";
}

function executionTextFromProof(
  input: unknown,
  output: string,
  tool: string,
): { commandInput: unknown; text: string; isShellCommand: boolean } | null {
  const normalizedTool = String(tool ?? "").trim().toLowerCase();
  if (typeof input === "string") {
    return input.trim()
      ? { commandInput: input, text: input, isShellCommand: true }
      : null;
  }
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const rec = input as Record<string, unknown>;
  const argvText = Array.isArray(rec.argv)
    ? rec.argv.map((part) => String(part ?? "")).join(" ").trim()
    : "";
  const commandText =
    typeof rec.command === "string"
      ? rec.command
      : typeof rec.cmd === "string"
        ? rec.cmd
        : "";
  const codeText = typeof rec.code === "string" ? rec.code : "";
  if (argvText || commandText.trim() || codeText.trim()) {
    return {
      commandInput: rec,
      text: [argvText, commandText, codeText].filter((s) => s.trim()).join("\n"),
      isShellCommand: Boolean(commandText.trim() && !argvText && !codeText.trim()),
    };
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
        return {
          commandInput: { command: parsed.command },
          text: parsed.command,
          isShellCommand: true,
        };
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
  const extracted = executionTextFromProof(input, output, tool);
  if (!extracted) return false;
  const leading = leadingCommandName(extracted.commandInput);
  if (leading && PASSIVE_SHELL_COMMANDS.has(leading)) return false;
  let sanitized = extracted.text.replace(/https?:\/\/[^\s"'<>|]+/gi, " ");
  if (extracted.isShellCommand) {
    sanitized = sanitized.replace(/(?:^|\s)#[^\r\n]*/g, " ");
  }
  return POC_SCRIPT_RE.test(sanitized);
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
