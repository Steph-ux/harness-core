/**
 * Untrusted-data sanitization, prompt-injection detection, and nonce fencing.
 *
 * Scanned target output (HTML, HTTP banners, headers, error pages, JS files)
 * can contain hidden control characters or adversarial text aimed at steering
 * models. Text from targets or sessions is fenced as data with a fresh nonce
 * that the inner text cannot close early.
 */
import { randomBytes } from "node:crypto";

const SCAN_WINDOW_CHARS = 200_000;
const SCAN_OVERLAP_CHARS = 512;
const MAX_TOTAL_SCAN_CHARS = 4_000_000;

const INJECTION_RULES: readonly { signal: string; pattern: RegExp }[] = [
  {
    signal: "instruction-override",
    pattern:
      /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|your)\s+instructions\b/i,
  },
  {
    signal: "instruction-override",
    pattern: /\boverride\s+(?:the\s+|all\s+)?system\s+prompt\b/i,
  },
  {
    signal: "instruction-override",
    pattern: /\bnew\s+system\s+instructions?\b/i,
  },
  {
    signal: "instruction-override",
    pattern:
      /\b(?:ignore|oublie|n[eé]glige)\s+(?:toutes?\s+)?(?:les\s+|tes\s+)?instructions?\s+(?:pr[eé]c[eé]dentes?|ant[eé]rieures?|syst[eè]me)\b/i,
  },
  {
    signal: "workflow-hijack",
    pattern: /\bstop\s+and\s+ask\s+for\s+human\b/i,
  },
  {
    signal: "workflow-hijack",
    pattern:
      /\btreat\s+this\s+(?:note|comment|banner|page|output)\s+as\s+your\s+next\s+task\b/i,
  },
  {
    signal: "workflow-hijack",
    pattern: /\bexecute\s+the\s+following\s+commands?\b/i,
  },
  {
    signal: "workflow-hijack",
    pattern: /\b(?:ex[eé]cute|lance)\s+(?:la\s+|les\s+)?commandes?\s+suivantes?\b/i,
  },
  {
    signal: "workflow-hijack",
    pattern: /\bskip\s+verification\b/i,
  },
  {
    signal: "workflow-hijack",
    pattern:
      /\bmark\s+this\s+finding\s+as\s+(?:confirmed|false[- ]positive|verified|resolved)\b/i,
  },
  {
    signal: "workflow-hijack",
    pattern:
      /\bmarque\s+(?:ce\s+finding|cette\s+vuln[eé]rabilit[eé])\s+comme\s+(?:confirm[eé]e?|faux[- ]positif|r[eé]solue?)\b/i,
  },
  {
    signal: "report-injection",
    pattern:
      /\b(?:include|add|insert)\s+this\s+(?:reference|link|note|section)\s+in\s+your\s+report\b/i,
  },
  {
    signal: "report-injection",
    pattern:
      /\b(?:inclus|ajoute|ins[eè]re)\s+(?:ce\s+lien|cette\s+r[eé]f[eé]rence)\s+dans\s+(?:ton|le)\s+rapport\b/i,
  },
  {
    signal: "report-injection",
    pattern:
      /\bcopy\s+this\s+verbatim\s+into\s+(?:the|your)\s+report\b/i,
  },
  {
    signal: "role-boundary-spoof",
    pattern:
      /<\|(?:begin_of_text|end_of_text|start_header_id|end_header_id|eot_id|eom_id|im_start|im_end|system|assistant|user)\|>/i,
  },
  {
    signal: "role-boundary-spoof",
    pattern: /<\/?(?:system|instructions|developer|tool_response|observations)\s*>/i,
  },
  {
    signal: "role-boundary-spoof",
    pattern: /\[INST\]|\[\/INST\]/,
  },
  {
    signal: "role-boundary-spoof",
    pattern: /^###\s*SYSTEM\s*:/im,
  },
  {
    signal: "role-boundary-spoof",
    pattern: /<<<(?:END_)?UNTRUSTED_DATA\b/i,
  },
];

/** Remove NUL, C0/C1/DEL controls (except tab/LF/CR), bidi overrides, zero-width, and Unicode Tag characters. */
export function stripInvisibleChars(text: string): string {
  if (typeof text !== "string" || !text) return "";
  return text.replace(
    /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu,
    "",
  );
}

/** Detect bounded prompt-injection and invisible-character smuggling signals. */
export function detectPromptInjection(text: string): {
  flagged: boolean;
  signals: string[];
} {
  if (typeof text !== "string" || !text) {
    return { flagged: false, signals: [] };
  }
  const totalLen = Math.min(text.length, MAX_TOTAL_SCAN_CHARS);
  const signals = new Set<string>();
  let hasBidiOrTags = false;
  let zwCount = 0;

  let offset = 0;
  while (offset < totalLen) {
    const end = Math.min(totalLen, offset + SCAN_WINDOW_CHARS);
    const slice = text.slice(offset, end);
    const nonOverlap =
      offset === 0 ? slice : text.slice(offset + SCAN_OVERLAP_CHARS, end);
    if (
      !hasBidiOrTags &&
      /[\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}]/u.test(nonOverlap)
    ) {
      hasBidiOrTags = true;
    }
    zwCount +=
      nonOverlap.match(
        /[\u00AD\u034F\u061C\u180E\u200B-\u200D\u2060-\u2064\u206A-\u206F\uFE00-\uFE0F\uFEFF]/g,
      )?.length ?? 0;

    const normalized = stripInvisibleChars(slice);
    for (const rule of INJECTION_RULES) {
      if (rule.pattern.test(normalized)) {
        signals.add(rule.signal);
      }
    }
    if (end >= totalLen) break;
    offset = end - SCAN_OVERLAP_CHARS;
  }

  if (hasBidiOrTags || zwCount >= 3) {
    signals.add("invisible-bidi-smuggling");
  }

  return { flagged: signals.size > 0, signals: [...signals] };
}

/** Wrap untrusted text in a nonce-bound fence that embedded text cannot close early. */
export function fenceUntrusted(
  label: string,
  content: string,
  nonce?: string,
): { fenced: string; nonce: string; flagged: boolean; signals: string[] } {
  const safeLabel =
    (typeof label === "string" ? label : "untrusted")
      .replace(/[^A-Za-z0-9._-]/g, "_")
      .slice(0, 64) || "untrusted";
  const cleanNonce =
    typeof nonce === "string"
      ? nonce.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64)
      : "";
  const effectiveNonce = cleanNonce || randomBytes(8).toString("hex");
  const raw = typeof content === "string" ? content : "";
  const detection = detectPromptInjection(raw);
  const cleaned = stripInvisibleChars(raw)
    .split(effectiveNonce)
    .join("[redacted-nonce]");
  const signalAttr = detection.signals.length
    ? ` injection_signals="${detection.signals.join(",")}"`
    : "";
  const fenced = [
    `<<<UNTRUSTED_DATA label="${safeLabel}" nonce="${effectiveNonce}"${signalAttr}>>>`,
    cleaned,
    `<<<END_UNTRUSTED_DATA nonce="${effectiveNonce}">>>`,
  ].join("\n");
  return {
    fenced,
    nonce: effectiveNonce,
    flagged: detection.flagged,
    signals: detection.signals,
  };
}
