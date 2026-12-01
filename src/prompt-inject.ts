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
  success: boolean;
  input: unknown;
  output: string;
}

export interface ProofCapture {
  observationId?: string;
}

/** A browser window on the operator display is never a capture subject. */
export function isBrowserWindowTitle(title: string): boolean {
  return /\b(?:google chrome|chromium|chrome|firefox|mozilla firefox|microsoft edge|brave|opera|vivaldi)\b/i.test(
    title,
  );
}

/** The procedure body, without frontmatter, cut on a word boundary. */
export function procedureExcerpt(markdown: string, maxChars: number): string {
  if (typeof markdown !== "string" || !markdown.trim()) return "";
  const limit = Number.isFinite(maxChars) ? Math.max(0, Math.floor(maxChars)) : 0;
  if (limit < 40) return "";
  const body = markdown.replace(/^---\n[\s\S]*?\n---\n?/, "").trim();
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
  const header = `${PROCEDURE_MARKER} Follow this method. It is already loaded. Do not skip it and do not replace it with a shorter habit.`;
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

/** A cited observation that wrote or ran a script under pocs/. */
export function isPocEvidence(input: unknown, output: string): boolean {
  const blob = `${inputBlob(input)}\n${typeof output === "string" ? output : ""}`;
  return /(?:^|[\s"'=])(?:\.{1,2}[\\/])?pocs?[\\/][^\s"'<>|]+\.(?:py|sh|js|mjs|rb|php|ps1)\b/i.test(
    blob,
  );
}

function inputBlob(input: unknown): string {
  if (typeof input === "string") return input;
  if (input == null) return "";
  try {
    return JSON.stringify(input);
  } catch {
    return "";
  }
}

/**
 * What an exploit or visual finding still lacks.
 *
 * A route that is neither owes nothing. A capture counts only when it is
 * linked to an observation the finding cites. A PoC counts only when that
 * observation names a script under pocs/.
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
      (row) => row.success && isPocEvidence(row.input, row.output),
    )
  )
    gaps.push(
      "This exploit finding needs a PoC script under pocs/ cited in evidence: write the script, run it, and include that observation.",
    );
  return gaps;
}
