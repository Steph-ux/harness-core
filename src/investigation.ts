/**
 * Autonomous investigation engine.
 *
 * Analyses observations, tasks and timing to detect stagnation, loops,
 * uncovered surfaces, and premature conclusions.  It produces directives —
 * short imperative sentences injected into the context — not suggestions.
 *
 * The signal functions are pure: they read the observation stream, the task
 * tree and the clock, and never write.  `InvestigationStore` persists the two
 * things the model declares — hypotheses and surface coverage — so a resumed
 * session finds them, and the host assembles the state on every turn.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { assertPlainPath, atomicWrite, newId, now } from "./util";
import {
  phaseDirective,
  detectPhase,
  classifyToolPhase,
  counterLogicGauntlet,
  type PhaseInput,
  isExploitTool,
} from "./phases";

// ---------------------------------------------------------------------------
// Hypothesis tracker
// ---------------------------------------------------------------------------

export type HypothesisState =
  | "proposed"
  | "testing"
  | "confirmed"
  | "refuted"
  | "stale";

export interface Hypothesis {
  id: string;
  text: string;
  state: HypothesisState;
  /** Observation ids of the reproduction — the claim firing. */
  evidence: string[];
  /** Observation ids of the negative control — the claim not firing. */
  control: string[];
  /** Output fingerprints keyed by observation id. Compared, not the ids. */
  outputs: Record<string, string>;
  /** Observation ids that refute this hypothesis. */
  counterEvidence: string[];
  createdAt: string;
  updatedAt: string;
}

const STALE_MS = 30 * 60 * 1000;
const HYPOTHESIS_STATES: HypothesisState[] = [
  "proposed",
  "testing",
  "confirmed",
  "refuted",
  "stale",
];
const SURFACE_STATES: SurfaceState[] = [
  "untested",
  "in-progress",
  "tested",
  "blocked",
];
const identifier = (value: unknown): value is string =>
  typeof value === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$/.test(value);
const assertTimestamp = (value: string): number => {
  if (typeof value !== "string") throw new Error("Invalid timestamp");
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) throw new Error("Invalid timestamp");
  return ms;
};

function normalizeHypothesis(h: Hypothesis): Hypothesis {
  return {
    ...h,
    evidence: [...(h.evidence ?? [])],
    control: [...(h.control ?? [])],
    outputs: { ...(h.outputs ?? {}) },
    counterEvidence: [...(h.counterEvidence ?? [])],
  };
}

/**
 * A hypothesis confirms only with a reproduction and a negative control that
 * observe different outputs. A successful observation alone is not a claim.
 */
const ownOutput = (
  outputs: Record<string, string>,
  id: string,
): string | undefined =>
  Object.prototype.hasOwnProperty.call(outputs, id) ? outputs[id] : undefined;

export function canConfirmHypothesis(h: Hypothesis): boolean {
  const control = h.control ?? [];
  const outputs = h.outputs ?? {};
  if (h.evidence.length === 0 || control.length === 0) return false;
  for (const eid of h.evidence) {
    if (!ownOutput(outputs, eid)) return false;
    if (control.includes(eid)) return false;
  }
  for (const cid of control) {
    const ctrlOut = ownOutput(outputs, cid);
    if (!ctrlOut) return false;
    if (h.evidence.includes(cid)) return false;
    for (const eid of h.evidence) {
      if (ctrlOut === ownOutput(outputs, eid)) return false;
    }
  }
  return true;
}

export function advanceHypothesis(
  h: Hypothesis,
  now: number,
): HypothesisState {
  if (h.state === "confirmed" || h.state === "refuted") return h.state;
  if (h.counterEvidence.length > 0) return "refuted";
  const fresh = now - Date.parse(h.updatedAt) <= STALE_MS;
  if (
    (h.state === "testing" || (h.state === "stale" && fresh)) &&
    canConfirmHypothesis(h)
  )
    return "confirmed";
  if (!fresh) return "stale";
  if (h.state === "stale") return "testing";
  return h.state;
}

function bindObservation(
  h: Hypothesis,
  list: "evidence" | "control",
  observationId: string,
  outputHash: string,
): void {
  if (!identifier(observationId)) throw new Error("Invalid observation id");
  const fingerprint = outputHash.trim();
  if (!fingerprint)
    throw new Error("A bound observation needs the output fingerprint");
  const other = list === "evidence" ? h.control : h.evidence;
  if (other.includes(observationId))
    throw new Error("A negative control cannot be the reproduction");
  for (const id of other) {
    const otherOut = ownOutput(h.outputs, id);
    if (otherOut && otherOut === fingerprint)
      throw new Error(
        "A negative control must observe a different output than the reproduction",
      );
  }
  if (!h[list].includes(observationId)) h[list].push(observationId);
  Object.defineProperty(h.outputs, observationId, {
    value: fingerprint,
    enumerable: true,
    configurable: true,
    writable: true,
  });
}

export class HypothesisTracker {
  private items: Hypothesis[] = [];

  constructor(initial?: readonly Hypothesis[]) {
    if (initial) this.items = initial.map((h) => normalizeHypothesis(h));
  }

  propose(id: string, text: string, timestamp: string): Hypothesis {
    if (!identifier(id)) throw new Error("Invalid hypothesis id");
    if (typeof text !== "string" || !text.trim())
      throw new Error("Hypothesis text is required");
    assertTimestamp(timestamp);
    if (this.items.some((h) => h.id === id))
      throw new Error(`Hypothesis ${id} already exists`);
    const h: Hypothesis = {
      id,
      text: text.trim(),
      state: "proposed",
      evidence: [],
      control: [],
      outputs: {},
      counterEvidence: [],
      createdAt: timestamp,
      updatedAt: timestamp,
    };
    this.items.push(h);
    return normalizeHypothesis(h);
  }

  test(id: string, timestamp: string): Hypothesis {
    const ms = assertTimestamp(timestamp);
    const h = this.find(id);
    if (h.state !== "proposed" && h.state !== "stale")
      throw new Error(`Hypothesis ${id} is ${h.state}, cannot start testing`);
    h.state = "testing";
    h.updatedAt = timestamp;
    h.state = advanceHypothesis(h, ms);
    return normalizeHypothesis(h);
  }

  addEvidence(
    id: string,
    observationId: string,
    timestamp: string,
    outputHash: string,
  ): Hypothesis {
    const ms = assertTimestamp(timestamp);
    const h = this.find(id);
    if (h.state === "confirmed" || h.state === "refuted")
      throw new Error(`Hypothesis ${id} is already ${h.state}`);
    bindObservation(h, "evidence", observationId, outputHash);
    h.updatedAt = timestamp;
    h.state = advanceHypothesis(h, ms);
    return normalizeHypothesis(h);
  }

  addControl(
    id: string,
    observationId: string,
    timestamp: string,
    outputHash: string,
  ): Hypothesis {
    const ms = assertTimestamp(timestamp);
    const h = this.find(id);
    if (h.state === "confirmed" || h.state === "refuted")
      throw new Error(`Hypothesis ${id} is already ${h.state}`);
    bindObservation(h, "control", observationId, outputHash);
    h.updatedAt = timestamp;
    h.state = advanceHypothesis(h, ms);
    return normalizeHypothesis(h);
  }

  refute(id: string, observationId: string, timestamp: string): Hypothesis {
    assertTimestamp(timestamp);
    if (!identifier(observationId)) throw new Error("Invalid observation id");
    const h = this.find(id);
    if (h.state === "confirmed")
      throw new Error(`Hypothesis ${id} is confirmed; open a new one`);
    if (!h.counterEvidence.includes(observationId))
      h.counterEvidence.push(observationId);
    h.updatedAt = timestamp;
    h.state = "refuted";
    return normalizeHypothesis(h);
  }

  /** Advance all non-terminal hypotheses and return the ones that became stale. */
  tick(now: number): Hypothesis[] {
    const stale: Hypothesis[] = [];
    for (const h of this.items) {
      const next = advanceHypothesis(h, now);
      if (next !== h.state) {
        h.state = next;
        if (next !== "stale") h.updatedAt = new Date(now).toISOString();
        if (next === "stale") stale.push(normalizeHypothesis(h));
      }
    }
    return stale;
  }

  list(): readonly Hypothesis[] {
    return this.items.map((h) => normalizeHypothesis(h));
  }

  active(): Hypothesis[] {
    return this.items
      .filter((h) => h.state === "proposed" || h.state === "testing")
      .map((h) => normalizeHypothesis(h));
  }

  refuted(): Hypothesis[] {
    return this.items
      .filter((h) => h.state === "refuted")
      .map((h) => normalizeHypothesis(h));
  }

  private find(id: string): Hypothesis {
    const h = this.items.find((item) => item.id === id);
    if (!h) throw new Error(`Unknown hypothesis ${id}`);
    return h;
  }
}

// ---------------------------------------------------------------------------
// Stagnation detector
// ---------------------------------------------------------------------------

export interface ToolCall {
  tool: string;
  outputHash: string;
  success: boolean;
  timestamp: string;
  input?: unknown;
}

export interface StagnationSignal {
  kind: "tool-loop" | "output-repeat" | "no-progress" | "same-failure";
  detail: string;
  severity: "warning" | "critical";
}

const WINDOW_SIZE = 10;
const LOOP_THRESHOLD = 3;
const NO_PROGRESS_MINUTES = 15;
const PROCESS_BOOKKEEPING_ACTIONS = new Set(["run", "list", "stop", "prune"]);

function isNonReadProcessAction(call: ToolCall): boolean {
  if (call.tool !== "cyber_process") return false;
  const action =
    call.input && typeof call.input === "object"
      ? (call.input as Record<string, unknown>).action
      : undefined;
  return (
    typeof action === "string" && PROCESS_BOOKKEEPING_ACTIONS.has(action)
  );
}

const MULTI_TARGET_TOOLS = new Set([
  "cyber_cve",
  "cyber_finding",
  "cyber_entity",
  "cyber_verification",
  "cyber_tasks",
  "cyber_source",
  "cyber_note",
]);

const BINARY_ANALYSIS_TOOLS = new Set([
  "objdump", "readelf", "gdb", "radare2", "r2", "ghidra", "binwalk",
  "unsquashfs", "checksec", "ropper", "ropgadget", "frida", "ltrace",
  "strace", "nm", "sfdisk", "fdisk", "losetup", "7z",
]);

function isBinaryAnalysisTool(name: string): boolean {
  const low = name.trim().toLowerCase();
  return (
    BINARY_ANALYSIS_TOOLS.has(low) ||
    low === "qemu" ||
    low.startsWith("qemu-") ||
    low.startsWith("ghidra")
  );
}

function stableCodeSignature(code: string): string {
  const norm = code.replace(/\s+/g, " ").trim();
  if (norm.length <= 120) return norm;
  let hash = 2166136261;
  for (let i = 0; i < norm.length; i++) {
    hash ^= norm.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return `${norm.slice(0, 64)}#${(hash >>> 0).toString(16)}:${norm.length}`;
}

function toolLoopKey(call: ToolCall): { key: string; label: string } {
  let raw = call.input;
  if (typeof raw === "string" && raw.trim().startsWith("{")) {
    try {
      raw = JSON.parse(raw);
    } catch {
      /* ignore */
    }
  }
  const inp =
    raw && typeof raw === "object" && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : undefined;

  if (call.tool === "execute") {
    const code = typeof inp?.code === "string" ? inp.code : "";
    if (code.trim()) {
      return {
        key: `execute::${stableCodeSignature(code)}`,
        label: "execute",
      };
    }
    return { key: call.tool, label: call.tool };
  }

  if (!MULTI_TARGET_TOOLS.has(call.tool) || !inp) {
    return { key: call.tool, label: call.tool };
  }
  const action = typeof inp.action === "string" ? inp.action.trim() : "";
  let target = "";
  if (call.tool === "cyber_cve") {
    const pkgList = Array.isArray(inp.packages)
      ? inp.packages
          .map((p) => (p && typeof p === "object" ? (p as Record<string, unknown>).package : ""))
          .filter((v): v is string => typeof v === "string" && v.trim().length > 0)
          .join(",")
      : "";
    const subject = [inp.cve, inp.technology, inp.query, inp.package]
      .find((v): v is string => typeof v === "string" && v.trim().length > 0)
      ?.trim() ?? pkgList;
    const version =
      typeof inp.version === "string" || typeof inp.version === "number"
        ? String(inp.version).trim()
        : "";
    target = [action, subject, version].filter(Boolean).join(":").toLowerCase().slice(0, 120);
  } else {
    const subject = [inp.id, inp.findingId, inp.taskId, inp.key, inp.title, inp.label]
      .find((v): v is string => typeof v === "string" && v.trim().length > 0)
      ?.trim() ?? "";
    target = [action, subject].filter(Boolean).join(":").toLowerCase().slice(0, 120);
  }
  if (!target) return { key: call.tool, label: call.tool };
  return {
    key: `${call.tool}::${target}`,
    label: `${call.tool} (${target.slice(0, 48)})`,
  };
}

export function detectStagnation(
  calls: readonly ToolCall[],
  openTaskCount: number,
  completedRecently: number,
  nowMs: number,
): StagnationSignal[] {
  const signals: StagnationSignal[] = [];
  if (calls.length < 3) return signals;

  const recent = calls.slice(-WINDOW_SIZE);
  // Intentional non-"read" cyber_process calls carry success:false per
  // DECISIONS.md ("launch is not a proof outcome"), so exclude them from
  // tool-loop, output-repeat, and same-failure signals.
  const recentActionable = calls
    .filter((call) => !isNonReadProcessAction(call))
    .slice(-WINDOW_SIZE);

  // Tool loop: same tool (and same target for multi-target ledger/lookup tools) called N+ times
  const toolCounts = new Map<string, { count: number; label: string }>();
  for (const call of recentActionable) {
    const { key, label } = toolLoopKey(call);
    const cur = toolCounts.get(key);
    toolCounts.set(key, { count: (cur?.count ?? 0) + 1, label });
  }
  for (const { count, label } of toolCounts.values()) {
    if (count >= LOOP_THRESHOLD) {
      signals.push({
        kind: "tool-loop",
        detail: `${label} called ${count} times in last ${recentActionable.length} calls`,
        severity: count >= LOOP_THRESHOLD + 2 ? "critical" : "warning",
      });
    }
  }

  // Output repeat: same output hash appearing 3+ times
  const hashCounts = new Map<string, number>();
  for (const call of recentActionable)
    hashCounts.set(call.outputHash, (hashCounts.get(call.outputHash) ?? 0) + 1);
  for (const [h, count] of hashCounts) {
    if (count >= LOOP_THRESHOLD) {
      signals.push({
        kind: "output-repeat",
        detail: `Same output hash ${h.slice(0, 8)} seen ${count} times`,
        severity: "critical",
      });
    }
  }

  // Same failure: same tool failing repeatedly
  const failCounts = new Map<string, number>();
  for (const call of recentActionable) {
    if (!call.success)
      failCounts.set(call.tool, (failCounts.get(call.tool) ?? 0) + 1);
  }
  for (const [tool, count] of failCounts) {
    if (count >= LOOP_THRESHOLD) {
      signals.push({
        kind: "same-failure",
        detail: `${tool} failed ${count} times in last ${recentActionable.length} calls`,
        severity: "critical",
      });
    }
  }

  // No progress: tasks open but nothing completed in a while
  if (openTaskCount > 0 && completedRecently === 0 && recent.length >= 5) {
    const oldest = Date.parse(recent[0].timestamp);
    if (nowMs - oldest > NO_PROGRESS_MINUTES * 60 * 1000) {
      signals.push({
        kind: "no-progress",
        detail: `${openTaskCount} tasks open, none completed in ${NO_PROGRESS_MINUTES}+ minutes`,
        severity: "critical",
      });
    }
  }

  return signals;
}

// ---------------------------------------------------------------------------
// Coverage state machine
// ---------------------------------------------------------------------------

export type SurfaceState = "untested" | "in-progress" | "tested" | "blocked";

export interface SurfaceCoverage {
  id: string;
  label: string;
  state: SurfaceState;
  evidence: string[];
  reason?: string;
}

function cloneSurface(s: SurfaceCoverage): SurfaceCoverage {
  return {
    ...s,
    evidence: [...(s.evidence ?? [])],
  };
}

export class CoverageMap {
  private surfaces: Map<string, SurfaceCoverage> = new Map();

  constructor(entries?: readonly { id: string; label: string }[]) {
    if (entries) {
      for (const entry of entries) {
        this.surfaces.set(entry.id, {
          id: entry.id,
          label: entry.label,
          state: "untested",
          evidence: [],
        });
      }
    }
  }

  add(id: string, label: string): void {
    if (!identifier(id)) throw new Error("Invalid surface id");
    if (typeof label !== "string" || !label.trim())
      throw new Error("Surface label is required");
    if (!this.surfaces.has(id)) {
      this.surfaces.set(id, {
        id,
        label: label.trim(),
        state: "untested",
        evidence: [],
      });
    }
  }

  start(id: string): void {
    const s = this.get(id);
    if (s.state === "untested") s.state = "in-progress";
  }

  complete(id: string, evidence: string[]): void {
    const s = this.get(id);
    if (!evidence.length)
      throw new Error("A tested surface needs at least one observation");
    s.state = "tested";
    s.evidence = [...new Set([...s.evidence, ...evidence])];
    delete s.reason;
  }

  block(id: string, reason: string): void {
    if (typeof reason !== "string" || !reason.trim())
      throw new Error("A blocked surface requires a reason");
    const s = this.get(id);
    s.state = "blocked";
    s.reason = reason.trim();
  }

  summary(): {
    total: number;
    tested: number;
    inProgress: number;
    blocked: number;
    untested: number;
    surfaces: SurfaceCoverage[];
  } {
    const all = [...this.surfaces.values()];
    return {
      total: all.length,
      tested: all.filter((s) => s.state === "tested").length,
      inProgress: all.filter((s) => s.state === "in-progress").length,
      blocked: all.filter((s) => s.state === "blocked").length,
      untested: all.filter((s) => s.state === "untested").length,
      surfaces: all.map((s) => cloneSurface(s)),
    };
  }

  untested(): SurfaceCoverage[] {
    return [...this.surfaces.values()]
      .filter((s) => s.state === "untested")
      .map((s) => cloneSurface(s));
  }

  /** Every surface, for persistence. */
  entries(): SurfaceCoverage[] {
    return [...this.surfaces.values()].map((s) => cloneSurface(s));
  }

  /** Rebuild a map from persisted surfaces, keeping their states. */
  static fromEntries(entries: readonly SurfaceCoverage[]): CoverageMap {
    const map = new CoverageMap();
    for (const entry of entries) {
      map.surfaces.set(entry.id, cloneSurface(entry));
    }
    return map;
  }

  private get(id: string): SurfaceCoverage {
    const s = this.surfaces.get(id);
    if (!s) throw new Error(`Unknown surface ${id}`);
    return s;
  }
}

// ---------------------------------------------------------------------------
// Investigation directives
// ---------------------------------------------------------------------------

export interface InvestigationState {
  hypotheses: readonly Hypothesis[];
  stagnation: readonly StagnationSignal[];
  coverage: ReturnType<CoverageMap["summary"]>;
  /** Tasks completed with evidence in this session. */
  completedWithEvidence: number;
  /** Total observations in this session. */
  observationCount: number;
  /** Tools used in the observation window, for proactive directives. */
  toolsUsed?: readonly string[];
  /** Chronological executed tool names (oldest first) for recent-window phase detection. */
  recentTools?: readonly string[];
  /** Open child-task labels to match counter-logic vectors without altering surface counts. */
  subtaskLabels?: readonly string[];
  /** Deduplicated count of confirmed hypotheses and platform findings. */
  confirmedFindingsCount?: number;
  /** Titles of platform findings so DEEPEN/escalation/post-exploit trigger even without hypotheses. */
  confirmedFindingTitles?: readonly string[];
  /** Consecutive failed exploit-class tool calls (for 3-failure backtrack). */
  consecutiveExploitFailures?: number;
  /** Recorded entity count in cyber_entity (undefined when omitted). */
  entityCount?: number;
  /** Mission stage currently in RUNNING state, if any. */
  missionOpenStage?: string;
  /** Active MCP server namespaces available to the session. */
  availableMcpServers?: readonly string[];
  /** Versioned technologies/services detected in telemetry not yet checked via cyber_cve. */
  detectedTechnologies?: readonly string[];
  /** CVE lookup hits not yet followed up with a verification hypothesis or isolated sandbox check. */
  unverifiedCveLeads?: readonly string[];
  /** Payment/billing/checkout workflow surfaces detected without active business-logic invariant checks. */
  hasPaymentSurface?: boolean;
  /** Sample labels/keys of detected payment/billing surfaces. */
  paymentSurfaceSamples?: readonly string[];
  /** Dynamic parameterized web/API surfaces detected in mission telemetry. */
  hasParameterizedSurface?: boolean;
  /** Input-validation classes not yet exercised on parameterized surfaces. */
  missingInputValidationClasses?: readonly string[];
  /** Mission targets an apex/wildcard domain scope. */
  hasApexScope?: boolean;
  /** Distinct subdomain discovery sources observed so far. */
  subdomainSourcesUsed?: readonly string[];
  /** Count of resolved host entities recorded. */
  resolvedHostCount?: number;
  /** Count of probed URL entities recorded. */
  probedHostCount?: number;
  /** CLI binaries that recently failed with command-not-found / ENOENT and have not been installed yet. */
  missingTools?: readonly string[];
}

export interface Directive {
  priority: "mandatory" | "recommended";
  text: string;
}

const HTTP_FLOW_TOOLS = new Set([
  "curl",
  "httpx",
  "wget",
  "fetch",
  "webfetch",
  "web_fetch",
  "burp",
  "mitmproxy",
  "zap",
  "ffuf",
  "gobuster",
  "dirsearch",
  "feroxbuster",
  "wfuzz",
  "nuclei",
  "sqlmap",
  "dalfox",
  "katana",
  "hakrawler",
  "arjun",
  "paramspider",
  "nikto",
  "whatweb",
  "cariddi",
  "commix",
  "tplmap",
  "ssrfmap",
  "nosqlmap",
  "xsstrike",
]);

const RECON_TOOLS = [
  "nmap",
  "httpx",
  "whatweb",
  "wappalyzer",
  "nuclei",
  "nikto",
  "wafw00f",
  "curl",
  "gobuster",
  "feroxbuster",
  "dirsearch",
];

/**
 * Produce directives from the investigation state.
 *
 * The directives are imperative: they tell the model what to do, not what
 * it should consider.  A model that ignores a mandatory directive is in
 * violation — the harness can flag it on the next turn.
 */
export function directives(state: InvestigationState): Directive[] {
  const result: Directive[] = [];

  // Stagnation directives — highest priority
  for (const signal of state.stagnation) {
    if (signal.severity === "critical") {
      if (signal.kind === "tool-loop" || signal.kind === "output-repeat") {
        result.push({
          priority: "mandatory",
          text: `STAGNATION: ${signal.detail}. Stop repeating. Change approach: different tool, different parameter, different surface.`,
        });
      } else if (signal.kind === "same-failure") {
        result.push({
          priority: "mandatory",
          text: `REPEATED FAILURE: ${signal.detail}. This tool is not working for this case. Record the failure, block the task, and move to another surface.`,
        });
      } else if (signal.kind === "no-progress") {
        result.push({
          priority: "mandatory",
          text: `NO PROGRESS: ${signal.detail}. Step back. Review what has been tried, what failed, and pick an untested surface or a new hypothesis.`,
        });
      }
    } else {
      result.push({
        priority: "recommended",
        text: `Warning: ${signal.detail}. Consider changing approach before this becomes a loop.`,
      });
    }
  }

  // Hypothesis discipline
  const activeH = state.hypotheses.filter(
    (h) => h.state === "proposed" || h.state === "testing",
  );
  const staleH = state.hypotheses.filter((h) => h.state === "stale");
  const refutedH = state.hypotheses.filter((h) => h.state === "refuted");

  if (staleH.length > 0) {
    result.push({
      priority: "recommended",
      text: `Stale hypotheses: ${staleH.map((h) => h.id).join(", ")} have not been tested in 30+ minutes. When you have a moment, refute or replace them — but finish your current offensive work first.`,
    });
  }

  if (
    state.observationCount > 5 &&
    activeH.length === 0 &&
    state.coverage.untested > 0
  ) {
    result.push({
      priority: "recommended",
      text: `No active hypothesis. Formulate one before continuing: what do you expect to find, and how will you test it?`,
    });
  }

  if (refutedH.length > 0 && activeH.length === 0) {
    result.push({
      priority: "recommended",
      text: `All hypotheses refuted (${refutedH.map((h) => h.id).join(", ")}). Do not revisit them. Formulate a new hypothesis from a different angle.`,
    });
  }

  // Missing tool self-install reflex: when a command fails because a binary
  // is not installed, instruct the model to install it immediately and retry
  // rather than skipping the surface or waiting for manual intervention.
  const missingTools = state.missingTools ?? [];
  if (missingTools.length > 0) {
    result.push({
      priority: "mandatory",
      text: `MISSING TOOL: Required binary not installed (${missingTools.slice(0, 6).join(", ")}). Do not skip the check or wait for manual installation: install it immediately via cyber_toolbox action="ensure" (names=${JSON.stringify(missingTools.slice(0, 4))}, or name + method="apt"|"pipx"|"go"|"npm" + package) or non-interactive sudo -n apt-get install -y, then re-run the check.`,
    });
  }

  // Coverage discipline
  const cov = state.coverage;
  if (cov.total > 0) {
    const pct = Math.round((cov.tested / cov.total) * 100);
    if (cov.untested > 0 && cov.inProgress === 0 && state.observationCount > 10) {
      result.push({
        priority: "recommended",
        text: `Coverage: ${pct}% (${cov.tested}/${cov.total}). ${cov.untested} surfaces untested: ${state.coverage.surfaces
          .filter((s) => s.state === "untested")
          .slice(0, 5)
          .map((s) => s.label)
          .join(", ")}${cov.untested > 5 ? "..." : ""}. Pick one.`,
      });
    }
    if (cov.blocked > 0) {
      result.push({
        priority: "recommended",
        text: `${cov.blocked} surface(s) blocked. Review if the blocker is still valid or if a workaround exists.`,
      });
    }
    if (
      cov.tested === 0 &&
      cov.blocked === 0 &&
      cov.untested > 0 &&
      state.observationCount >= 5
    ) {
      result.push({
        priority: state.observationCount >= 12 ? "mandatory" : "recommended",
        text:
          state.observationCount >= 12
            ? `TASK TREE SYNC: STOP — ${cov.untested} task branch(es) remain open with 0 closed despite ${state.observationCount} observations. Update cyber_tasks now (start, complete with observation ids from cyber_memory recent, or block with reason) so couverture.md and couverture.ctd reflect reality.`
            : `TASK TREE SYNC: ${cov.untested} task branch(es) remain open with 0 closed despite ${state.observationCount} observations. Close addressed leaves with cyber_tasks action="complete" (passing observation ids) or mark blockers with action="block" — couverture.md and couverture.ctd auto-sync on update.`,
      });
    } else if (
      cov.total >= 3 &&
      cov.untested > 0 &&
      cov.inProgress === 0 &&
      cov.tested + cov.blocked > 0 &&
      cov.tested + cov.blocked < cov.total &&
      state.observationCount >= 20
    ) {
      const currentPct = addressedPct(cov) ?? 0;
      result.push({
        priority:
          state.observationCount >= 30 && currentPct < 40
            ? "mandatory"
            : "recommended",
        text: `TASK TREE SYNC: ${cov.untested} of ${cov.total} task branch(es) remain untouched (${currentPct}% addressed) with ${state.observationCount} observations. Start an open branch with cyber_tasks action="start", close tested ones with observation ids, or block inapplicable ones with a reason.`,
      });
    }
  } else if (
    state.observationCount >= 3 &&
    state.completedWithEvidence === 0 &&
    (state.stagnation.length === 0 || state.observationCount >= 12)
  ) {
    result.push({
      priority: state.observationCount >= 12 ? "mandatory" : "recommended",
      text: `TASK TREE: ${state.observationCount} observations recorded with no coverage tree. Seed a CherryTree-style task hierarchy with cyber_tasks (action="assets" from entities, action="coverage" profile=web|ad|mobile|cloud|binary|deep|harness|gaps, or action="add" with parent), close leaves with observation ids, and couverture.md / couverture.ctd will auto-sync.`,
    });
  }

  // Deepening discipline — a confirmed finding is a lead, not a conclusion.
  // If findings exist without an active follow-up hypothesis, push the model
  // to explore adjacent attack surfaces regardless of remaining untested count.
  const confirmedH = state.hypotheses.filter((h) => h.state === "confirmed");
  const findingTitles = state.confirmedFindingTitles ?? [];
  const totalConfirmed =
    state.confirmedFindingsCount ?? confirmedH.length + findingTitles.length;
  if (totalConfirmed > 0 && activeH.length === 0) {
    const latestText =
      findingTitles.length > 0 && confirmedH.length === 0
        ? findingTitles[findingTitles.length - 1]
        : (confirmedH[confirmedH.length - 1]?.text ??
          findingTitles[findingTitles.length - 1] ??
          "");
    const entry = escalationFor(latestText);
    const specific = entry
      ? ` Escalation paths: ${entry.paths.slice(0, 3).join("; ")}. Load: ${entry.skills.slice(0, 2).join(", ")}.`
      : "";
    result.push({
      priority: "recommended",
      text: `DEEPEN: ${totalConfirmed} confirmed finding(s) but no active hypothesis.${specific} A confirmed vulnerability opens adjacent surfaces: escalation, lateral (same flaw on other endpoints), and chaining (combine with another finding). Formulate a deepening hypothesis.`,
    });
  }

  // Cross-referencing: when multiple findings are confirmed, the model should
  // look for chains, not just collect isolated bugs.
  if (totalConfirmed >= 2 && activeH.length === 0) {
    result.push({
      priority: "recommended",
      text: `CROSS-REFERENCE: ${totalConfirmed} confirmed findings. Look for attack chains: can finding A enable or amplify finding B? Document any chain as a new hypothesis.`,
    });
  }

  // Shallow testing guard: a surface tested with a single observation and no
  // deepening hypothesis is likely superficial. Trigger when all surfaces are
  // covered OR when 3+ surfaces were closed with just 1 observation each.
  if (cov.total > 0 && cov.tested > 0 && activeH.length === 0) {
    const shallow = cov.surfaces.filter(
      (s) => s.state === "tested" && s.evidence.length === 1,
    );
    const mostlySingleObs =
      (cov.untested === 0 && shallow.length >= cov.tested / 2) ||
      (cov.tested >= 3 && shallow.length >= Math.ceil(cov.tested * 0.7));
    if (shallow.length > 0 && mostlySingleObs) {
      result.push({
        priority: "recommended",
        text: `SHALLOW TESTING: ${shallow.length} surface(s) tested with a single observation each (${shallow.slice(0, 3).map((s) => s.label).join(", ")}). Depth matters: a surface tested once may hide subtler vulnerabilities. Pick the highest-value one and test it with a different technique.`,
      });
    }
  }

  // Data flow analysis nudge: if the model is making HTTP requests but has
  // not recorded any hypothesis about parameter→sink flows, it may be testing
  // blindly. Guarded on HTTP/web tool usage when toolsUsed is known so
  // non-HTTP sessions (ICS/OT, firmware, VoIP, mainframe) are not spammed.
  const used = new Set(state.toolsUsed ?? []);
  const hasHttpTools =
    state.toolsUsed === undefined ||
    [...used].some(
      (t) =>
        HTTP_FLOW_TOOLS.has(t) ||
        /(?:^|__)(?:chrome-devtools|rea|burpsuite|playwright)[._]/i.test(t),
    );
  const httpObs =
    state.stagnation.length === 0 && state.observationCount > 8 && hasHttpTools;
  if (httpObs && activeH.length === 0 && confirmedH.length === 0 && cov.untested > 0) {
    const hasFlowHypothesis = state.hypotheses.some((h) =>
      /sink|source|parameter|flow|taint|inject|input.*reach/i.test(h.text),
    );
    if (!hasFlowHypothesis) {
      result.push({
        priority: "recommended",
        text: "DATA FLOW: Multiple observations but no hypothesis about input→sink flows. Before throwing payloads, map which parameters reach which sinks (SQL, shell, template, file, reflection). A flow hypothesis guides targeted testing.",
      });
    }
  }

  // CVE lookup nudge: escalate to mandatory when versioned technologies are
  // observed without cyber_cve verification; keep generic recon fallback.
  const hasRecon = RECON_TOOLS.some((t) => used.has(t));
  const hasCveLookup = used.has("cyber_cve") || used.has("trivy") || used.has("retire");
  const uncheckedTechs = state.detectedTechnologies ?? [];
  if (uncheckedTechs.length > 0 && state.observationCount >= 5) {
    result.push({
      priority:
        state.observationCount >= 10 || uncheckedTechs.length >= 2
          ? "mandatory"
          : "recommended",
      text: `CVE CHECK: Versioned technologies detected without CVE verification (${uncheckedTechs.slice(0, 5).join(", ")}${uncheckedTechs.length > 5 ? "..." : ""}). Run cyber_cve action="search" passing the exact technology AND version (plus hardware model when observed) or action="lookup" (cve="CVE-YYYY-NNNN" or OSV package) for each component, and correlate advisories with observed behavior.`,
    });
  } else if (hasRecon && !hasCveLookup && state.observationCount > 5) {
    result.push({
      priority: "recommended",
      text: 'CVE CHECK: Reconnaissance tools ran but no CVE lookup was performed. Use cyber_cve action="lookup"/"batch" for OSV packages and cyber_cve action="search" (NVD + searchsploit) for services, servers, CMS, appliances, or firmware (or run trivy/retire on collected artifacts). Known CVEs are low-hanging fruit.',
    });
  }

  // Lab & advisory follow-up: when cyber_cve/searchsploit returned CVE leads
  // without subsequent verification or isolated sandbox diagnosis.
  const cveLeads = state.unverifiedCveLeads ?? [];
  if (cveLeads.length > 0) {
    result.push({
      priority:
        state.missionOpenStage === "validation" || state.observationCount >= 25
          ? "mandatory"
          : "recommended",
      text: `LAB & ADVISORY FOLLOW-UP: CVE leads returned (${cveLeads.slice(0, 4).join(", ")}${cveLeads.length > 4 ? "..." : ""}) without verification follow-up. Check advisory prerequisites, distro backports, and configuration; if a matching version does not reproduce with a standard check, reproduce the exact component version in an isolated local sandbox (/tmp/cve-lab-* via container or local native runtime per harness-component-cve) to diagnose the root cause and validate with positive and patched/benign negative controls.`,
    });
  }

  // Subdomain completeness: prevent stopping after a single partial collector
  // when multiple independent passive/archive sources are available.
  const subSources = state.subdomainSourcesUsed ?? [];
  const inReconOrEnum =
    state.missionOpenStage === "recon" ||
    state.missionOpenStage === "enumeration" ||
    (!state.missionOpenStage && state.observationCount >= 6);
  if (
    state.hasApexScope &&
    inReconOrEnum &&
    subSources.length < 4 &&
    (subSources.length > 0 || state.observationCount >= 6)
  ) {
    const allRecommendedSources = [
      "subfinder",
      "amass",
      "bbot",
      "assetfinder",
      "gau",
      "waymore",
      "tlsx",
      "maltego",
    ];
    const missingSources = allRecommendedSources.filter(
      (s) => !subSources.includes(s),
    );
    const probeNote =
      (state.resolvedHostCount ?? 0) >= 8 && !used.has("httpx")
        ? ` Also run httpx across all ${state.resolvedHostCount} resolved hosts.`
        : " Probe 100% of dnsx-resolved hosts with httpx (-tech-detect -tls-probe).";
    const lead =
      subSources.length === 0
        ? "No passive/archive subdomain discovery sources recorded yet on an apex/wildcard scope."
        : `Only ${subSources.length} subdomain discovery source(s) recorded (${subSources.join(", ")}).`;
    result.push({
      priority: state.observationCount >= 12 ? "mandatory" : "recommended",
      text: `SUBDOMAIN COMPLETENESS: ${lead} Combine additional independent sources (${missingSources.slice(0, 5).join(", ")}) before closing discovery so live subdomains are not missed.${probeNote}`,
    });
  }

  // Payment & billing workflow logic: automatically require business-logic
  // invariant verification whenever billing/checkout surfaces appear.
  if (state.hasPaymentSurface && state.observationCount >= 8) {
    const samples = (state.paymentSurfaceSamples ?? []).slice(0, 4).join(", ");
    result.push({
      priority: state.observationCount >= 15 ? "mandatory" : "recommended",
      text: `PAYMENT & WORKFLOW LOGIC: Billing/payment surfaces detected${samples ? ` (${samples})` : ""} with no business-logic invariant tests recorded. Load harness-business-logic and verify server-side enforcement (amount/quantity bounds, step-order validation, idempotency/concurrency, callback verification) using reversible test bounds, an independent state read, and a negative control.`,
    });
  }

  const hasBinaryAnalysis = [...used].some((t) => isBinaryAnalysisTool(t));
  const hasWebScannerOrProxy = [...used].some((t) => {
    const low = t.toLowerCase();
    return (
      low === "httpx" ||
      low === "katana" ||
      low === "ffuf" ||
      low === "dalfox" ||
      low === "sqlmap" ||
      /(?:^|__)(?:playwright|burpsuite|chrome-devtools)[._]/i.test(low) ||
      low === "playwright" ||
      low === "burp"
    );
  });

  // Input validation coverage: ensure dynamic parameterized surfaces are not
  // closed without differential reflection (XSS) and query (SQLi) checks.
  const missingInputClasses = state.missingInputValidationClasses ?? [];
  if (
    state.hasParameterizedSurface &&
    hasHttpTools &&
    (!hasBinaryAnalysis || hasWebScannerOrProxy) &&
    state.observationCount >= 12 &&
    missingInputClasses.length > 0
  ) {
    result.push({
      priority: state.observationCount >= 22 ? "mandatory" : "recommended",
      text: `INPUT VALIDATION COVERAGE: Dynamic parameterized web/API surfaces were observed without systematic validation for: ${missingInputClasses.join("; ")}. Run bounded context-aware and differential checks (with positive and negative controls) on discovered parameters, forms, and API inputs, or record an explicit applicability blocker.`,
    });
  }

  // Entity inventory discipline: without cyber_entity records, downstream asset
  // tracking and CherryTree Asset inventory remain blind.
  if (state.entityCount === 0 && state.observationCount >= 10) {
    result.push({
      priority: state.observationCount >= 20 ? "mandatory" : "recommended",
      text: `ENTITY INVENTORY: ${state.observationCount} observations recorded with 0 entities in cyber_entity. Record discovered hosts, subdomains, URLs, API endpoints, services, technologies, and accounts via cyber_entity action="upsert" (citing observationIds) so the attack surface and CherryTree inventory stay complete.`,
    });
  }

  // Deep tool breadth: generic curl/bash checks alone leave endpoints,
  // parameters, JS bundles, and specialized vuln classes under-explored.
  if (
    Array.isArray(state.toolsUsed) &&
    state.toolsUsed.length > 0 &&
    state.observationCount >= 15 &&
    hasHttpTools
  ) {
    const hasSpecializedTool =
      hasBinaryAnalysis ||
      [...used].some((t) => {
        if (t === "cyber_source" || t === "cyber_entity" || t === "poc-script")
          return false;
        const p = classifyToolPhase(t);
        return p === "enumerate" || p === "exploit";
      });
    if (!hasSpecializedTool) {
      const mcpList = (state.availableMcpServers ?? [])
        .map((s) => String(s).trim())
        .filter(Boolean)
        .slice(0, 4);
      const mcpHint = mcpList.length
        ? `, or active MCP servers: ${mcpList.join(", ")}`
        : "";
      result.push({
        priority: state.observationCount >= 30 ? "mandatory" : "recommended",
        text: `DEEP COVERAGE / TOOL BREADTH: ${state.observationCount} observations rely on generic HTTP/shell probes with no active enumeration or specialized security scanner/proxy recorded. Go deeper across every axis: run active endpoint/parameter/JS discovery (ffuf, katana, arjun, secret/JS bundle audit, nuclei) and specialized testers (dalfox, sqlmap, jwt_tool${mcpHint}) rather than stopping at surface curl checks.`,
      });
    }
  }

  // Stage synchronization: prevent remaining stuck in early RUNNING mission
  // nodes while findings or deep observations accumulate.
  if (
    state.missionOpenStage === "recon" &&
    (totalConfirmed > 0 || state.observationCount >= 25)
  ) {
    result.push({
      priority: "mandatory",
      text: `STAGE SYNC: Mission stage "recon" is still RUNNING despite ${state.observationCount} observations${totalConfirmed ? ` and ${totalConfirmed} finding(s)` : ""}. Finish "recon" with cyber_mission action="finish" (citing its successful observation ids) and advance sequentially through "enumeration" -> "analysis" -> "validation".`,
    });
  } else if (
    state.missionOpenStage === "enumeration" &&
    totalConfirmed >= 2 &&
    state.observationCount >= 40
  ) {
    result.push({
      priority: "recommended",
      text: `STAGE SYNC: Mission stage "enumeration" is still RUNNING with ${totalConfirmed} finding(s) recorded. Finish "enumeration" with cyber_mission action="finish" and claim "analysis" to keep mission stages aligned.`,
    });
  }

  // Premature conclusion guard
  const pct = addressedPct(cov);
  if (
    cov.total > 0 &&
    cov.untested > 0 &&
    (state.completedWithEvidence > 0 || used.has("cyber_report")) &&
    pct !== null &&
    pct < CONCLUSION_THRESHOLD
  ) {
    result.push({
      priority: "mandatory",
      text: `PREMATURE CONCLUSION GUARD: Coverage is only ${pct}%. Do not conclude the engagement or write a report until at least ${CONCLUSION_THRESHOLD}% of surfaces are tested or explicitly blocked with a reason.`,
    });
  }

  // Phase-aware directive with counter-logic vectors.
  // Uses tool usage, surface state, open subtasks, and confirmed findings to
  // detect the current offensive phase and emit transition or deepening directives.
  const openSurfaceLabels = [
    ...new Set([
      ...cov.surfaces
        .filter((s) => s.state === "untested" || s.state === "in-progress")
        .map((s) => s.label),
      ...(state.subtaskLabels ?? []),
    ]),
  ];
  const phaseInput: PhaseInput = {
    toolsUsed: state.toolsUsed ?? [],
    ...(state.recentTools ? { recentTools: state.recentTools } : {}),
    observationCount: state.observationCount,
    surfacesTotal: cov.total,
    surfacesTested: cov.tested,
    surfacesUntested: cov.untested,
    surfacesInProgress: cov.inProgress,
    confirmedFindings: totalConfirmed,
    consecutiveExploitFailures: state.consecutiveExploitFailures ?? 0,
  };
  const pd = phaseDirective(phaseInput, openSurfaceLabels);
  if (pd) {
    result.push({ priority: pd.priority, text: pd.text });
  }

  // Counter-Logic Gauntlet — permanent adversarial reasoning protocol.
  // Fires every turn, unconditionally.  It is a cognitive protocol that
  // forces the model to invert assumptions, adopt adversarial personas,
  // trace blast radius, and prescribe hardening on every action.
  const gauntlet = counterLogicGauntlet({
    currentPhase: detectPhase(phaseInput),
    hasConfirmedFindings: totalConfirmed > 0,
    hasActiveHypothesis: activeH.length > 0,
    surfacesTested: cov.tested,
    surfacesTotal: cov.total,
  });
  result.push({ priority: "mandatory", text: gauntlet });

  return result;
}

/** The share of surfaces addressed: tested, or blocked with a reason. */
export const CONCLUSION_THRESHOLD = 60;

/**
 * Addressed coverage, or null when no surface was declared.
 *
 * A surface blocked with a reason is addressed: the model looked at it and
 * recorded why it cannot be tested. Only an untouched surface is a gap.
 */
export function addressedPct(cov: {
  total: number;
  tested: number;
  blocked: number;
}): number | null {
  if (cov.total === 0) return null;
  return Math.round(((cov.tested + cov.blocked) / cov.total) * 100);
}

/**
 * The investigation block injected into context.
 *
 * Returns empty string when there is nothing to say — the model proceeds
 * without interference when it is making progress.
 */
export function investigationBlock(ds: readonly Directive[]): string {
  if (!ds.length) return "";
  const isGauntlet = (d: Directive) => d.text.startsWith("COUNTER-LOGIC PROTOCOL");
  const gauntlet = ds.filter(isGauntlet);
  const mandatory = ds.filter((d) => d.priority === "mandatory" && !isGauntlet(d));
  const recommended = ds.filter((d) => d.priority === "recommended");
  const lines = [
    "Investigation directives. These are enforced by the harness, not suggestions.",
  ];
  if (mandatory.length) {
    lines.push("");
    for (const d of mandatory) lines.push(`[MANDATORY] ${d.text}`);
  }
  if (recommended.length) {
    lines.push("");
    for (const d of recommended) lines.push(`[RECOMMENDED] ${d.text}`);
  }
  if (gauntlet.length) {
    lines.push("");
    for (const d of gauntlet) lines.push(d.text);
  }
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Escalation knowledge — what a confirmed finding opens
// ---------------------------------------------------------------------------

/** When a hypothesis is confirmed, the finding type hints at what to try next. */
export interface EscalationEntry {
  paths: string[];
  skills: string[];
}

const ESCALATION_PATHS: Record<string, EscalationEntry> = {
  sqli: {
    paths: [
      "file read (LOAD_FILE, INTO OUTFILE)",
      "RCE via stacked queries or UDF",
      "data exfiltration (dump credentials, PII)",
      "lateral: same parameter on other endpoints",
    ],
    skills: ["harness-sqli", "harness-web-deep", "harness-source-deep"],
  },
  xss: {
    paths: [
      "session hijacking (steal httpOnly cookie via DOM clobbering or CSP bypass)",
      "account takeover via stored XSS in admin panel",
      "chaining with CSRF for state-changing actions",
      "DOM sink analysis for client-side prototype pollution",
    ],
    skills: ["harness-xss", "harness-source-deep", "harness-headers"],
  },
  ssrf: {
    paths: [
      "cloud metadata (169.254.169.254, metadata.google.internal)",
      "internal port scan via response timing",
      "file read via file:// protocol",
      "chaining with deserialization on internal services",
    ],
    skills: ["harness-web-deep", "harness-cloud-enum"],
  },
  idor: {
    paths: [
      "privilege escalation (access admin objects)",
      "mass data harvesting (enumerate all IDs)",
      "lateral: same pattern on other object types",
      "chaining with information disclosure for targeted attacks",
    ],
    skills: ["harness-idor", "harness-access-control", "harness-api-testing"],
  },
  auth: {
    paths: [
      "token forging (JWT none/weak secret, session fixation)",
      "privilege escalation via role parameter tampering",
      "account takeover via password reset flow",
      "lateral: same auth flaw on API vs web vs mobile",
    ],
    skills: ["harness-jwt", "harness-oauth2", "harness-iam", "harness-credential-spray"],
  },
  rce: {
    paths: [
      "persistence (cron, systemd, registry)",
      "lateral movement (pivot to internal hosts)",
      "data exfiltration (sensitive files, credentials)",
      "container/cloud escape if sandboxed",
    ],
    skills: ["harness-red-team", "harness-network-pivot", "harness-container"],
  },
  lfi: {
    paths: [
      "RCE via log poisoning or PHP wrappers",
      "source code disclosure for further vulns",
      "credential harvesting (/etc/shadow, .env, config files)",
      "chaining with SSRF for internal file read",
    ],
    skills: ["harness-web-deep", "harness-file-upload", "harness-source-deep"],
  },
  deserialization: {
    paths: [
      "RCE via gadget chain",
      "DoS via resource exhaustion",
      "lateral: same library on other endpoints",
      "chaining with SSRF to reach internal deserializers",
    ],
    skills: ["harness-deserialization", "harness-web-deep"],
  },
  ssti: {
    paths: [
      "template sandbox escape to OS command execution",
      "environment/config secret disclosure (app.config, process.env)",
      "lateral: test sibling rendered templates and error pages",
    ],
    skills: ["harness-web-deep", "harness-source-deep"],
  },
  xxe: {
    paths: [
      "local file retrieval via external entity or error-based DTD",
      "OOB data exfiltration via parameter entity over HTTP/DNS",
      "internal SSRF port and metadata probing",
    ],
    skills: ["harness-web-deep"],
  },
  upload: {
    paths: [
      "code execution via extension/polyglot/content-type bypass",
      "stored script execution via SVG or HTML upload",
      "arbitrary file overwrite via filename path traversal",
    ],
    skills: ["harness-file-upload", "harness-web-deep"],
  },
  jwt_oauth: {
    paths: [
      "cross-account token forgery (alg none, kid injection, weak HMAC)",
      "OAuth code/token theft via redirect_uri or PKCE downgrade",
      "SAML XML signature wrapping or assertion replay",
    ],
    skills: ["harness-jwt", "harness-oauth2", "harness-credential-spray"],
  },
  open_redirect: {
    paths: [
      "chain with OAuth redirect_uri to steal authorization codes/tokens",
      "bypass SSRF URL allowlists on webhooks/import fetchers",
      "test parser differentials (@, backslash, Unicode normalization)",
    ],
    skills: ["harness-oauth2", "harness-web-deep"],
  },
  cors: {
    paths: [
      "credentialed cross-origin data theft with Access-Control-Allow-Credentials",
      "null-origin sandboxed iframe exploit chain",
      "origin regex/prefix bypass via attacker subdomain",
    ],
    skills: ["harness-headers", "harness-xss"],
  },
  smuggling_cache: {
    paths: [
      "hijack subsequent users' cookies or Authorization headers via desync",
      "poison shared JS/HTML cache entries with unkeyed headers",
      "bypass front-end reverse-proxy ACLs to reach internal routes",
    ],
    skills: ["harness-cache-poison", "harness-web-deep"],
  },
  prototype_pollution: {
    paths: [
      "escalate to DOM XSS via script/iframe gadget properties",
      "trigger Node.js RCE via child_process/template compiler gadgets",
      "bypass server role/isAdmin authorization checks via Object.prototype",
    ],
    skills: ["harness-web-deep", "harness-source-deep"],
  },
  business_logic: {
    paths: [
      "test concurrency/TOCTOU double-spend via single-packet HTTP/2 bursts",
      "tamper prices, negative quantities, coupons, or currency precision",
      "skip multi-step workflow verification endpoints out of order",
    ],
    skills: ["harness-business-logic", "counter-logic"],
  },
  graphql: {
    paths: [
      "test unauthorized mutations and resolver-level IDOR",
      "bypass rate limits with query batching/aliases",
      "probe resolver arguments for injection (SQLi/NoSQLi/SSRF)",
    ],
    skills: ["harness-graphql", "harness-idor"],
  },
  secrets: {
    paths: [
      "validate leaked key scope and enumerate accessible cloud/SCM resources",
      "pivot from exposed .env/private keys to internal databases or CI",
      "inspect commit history and sibling JS chunks for additional credentials",
    ],
    skills: ["harness-secret-scan", "harness-cloud-enum", "harness-iam"],
  },
  ad: {
    paths: [
      "escalate to Domain Admin via ADCS (ESC1-ESC16) or ACL/RBCD paths",
      "relay coerced NTLM authentication to LDAPS/ADCS/SMB without signing",
      "pivot via dumped Kerberos/NTLM material across domain hosts",
    ],
    skills: ["harness-ad-enum", "harness-network-pivot"],
  },
  cloud: {
    paths: [
      "escalate IAM privileges (PassRole, AssumeRole, Lambda/EC2 policy abuse)",
      "pivot cross-account via permissive trust policies",
      "exfiltrate secrets manager, SSM parameters, or storage buckets",
    ],
    skills: ["harness-cloud-enum", "harness-iam"],
  },
  container: {
    paths: [
      "break out to node/host via mounted docker.sock, procfs, or capabilities",
      "escalate Kubernetes cluster privileges via RBAC/ServiceAccount tokens",
      "extract cluster secrets from etcd, Kubelet API, or ConfigMaps",
    ],
    skills: ["harness-container", "harness-cloud-enum"],
  },
  llm: {
    paths: [
      "escalate to unauthorized MCP/function tool invocation via indirect injection",
      "extract cross-tenant RAG documents or system secrets",
      "chain generated markdown/HTML output to client-side script execution",
    ],
    skills: ["harness-llm-security", "harness-api-testing"],
  },
};

const ESCALATION_RULES: { pattern: RegExp; entry: EscalationEntry }[] = [
  { pattern: /\b(?:sqli|sql injection|nosql injection|union select|second[- ]order sql)\b/i, entry: ESCALATION_PATHS.sqli },
  { pattern: /\b(?:ssti|template injection|jinja2?|twig|freemarker|velocity|erb)\b/i, entry: ESCALATION_PATHS.ssti },
  { pattern: /\b(?:xxe|xml external entity)\b/i, entry: ESCALATION_PATHS.xxe },
  { pattern: /\b(?:deseriali[sz]ation|gadget chain|ysoserial|phpggc|viewstate)\b/i, entry: ESCALATION_PATHS.deserialization },
  { pattern: /\b(?:file upload|unrestricted upload|polyglot|webshell|web shell)\b/i, entry: ESCALATION_PATHS.upload },
  { pattern: /\b(?:lfi|rfi|local file includ|path traversal|directory traversal)\b/i, entry: ESCALATION_PATHS.lfi },
  { pattern: /\b(?:xss|cross[- ]site scripting|dom clobbering|mutation xss)\b/i, entry: ESCALATION_PATHS.xss },
  { pattern: /\bopen redirect\b/i, entry: ESCALATION_PATHS.open_redirect },
  { pattern: /\b(?:ssrf|server[- ]side request forgery)\b/i, entry: ESCALATION_PATHS.ssrf },
  { pattern: /\b(?:request smuggling|http desync|cache poisoning|cache deception)\b/i, entry: ESCALATION_PATHS.smuggling_cache },
  { pattern: /\bprototype pollution\b/i, entry: ESCALATION_PATHS.prototype_pollution },
  { pattern: /\b(?:race condition|toctou|double spend|business logic|state machine|coupon|negative (?:price|amount|quantity)|idempotency)\b/i, entry: ESCALATION_PATHS.business_logic },
  { pattern: /\bgraphql\b/i, entry: ESCALATION_PATHS.graphql },
  { pattern: /\b(?:jwt|oauth2?|oidc|saml|passkey|webauthn|mfa|2fa|otp|session fixation|account takeover)\b/i, entry: ESCALATION_PATHS.jwt_oauth },
  { pattern: /\b(?:idor|broken access control|access control|authorization bypass|privilege escalation)\b/i, entry: ESCALATION_PATHS.idor },
  { pattern: /\b(?:auth|authentication|login bypass|password reset)\b/i, entry: ESCALATION_PATHS.auth },
  { pattern: /\b(?:rce|remote code execution|command injection|os command)\b/i, entry: ESCALATION_PATHS.rce },
  { pattern: /\bcors\b/i, entry: ESCALATION_PATHS.cors },
  { pattern: /\b(?:secret|api key|hardcoded credential|token leak|\.env|private key)\b/i, entry: ESCALATION_PATHS.secrets },
  { pattern: /\b(?:active directory|kerberoast|asreproast|adcs|esc\d+|rbcd|shadow credentials|dcsync|ntlm relay|bloodhound|gpo|acl abuse)\b/i, entry: ESCALATION_PATHS.ad },
  { pattern: /\b(?:imds|metadata|iam|s3|bucket|passrole|assumerole|lambda|ec2|azure|gcp)\b/i, entry: ESCALATION_PATHS.cloud },
  { pattern: /\b(?:docker|kubernetes|k8s|kubelet|container escape|privileged pod|etcd|rbac)\b/i, entry: ESCALATION_PATHS.container },
  { pattern: /\b(?:prompt injection|jailbreak|rag|llm|tool poisoning|system prompt)\b/i, entry: ESCALATION_PATHS.llm },
];

/**
 * Match a confirmed hypothesis or finding title to known escalation paths.
 *
 * Uses word-boundary regex matching so substrings like "source" or "author"
 * never false-trigger unrelated categories like RCE or Auth.
 */
export function escalationFor(hypothesisText: string): EscalationEntry | null {
  const text = String(hypothesisText ?? "").trim();
  if (!text) return null;
  for (const rule of ESCALATION_RULES) {
    if (rule.pattern.test(text)) return rule.entry;
  }
  return null;
}

export const INVESTIGATION_MARKER = "Investigation directives.";

// ---------------------------------------------------------------------------
// Persistence — what the model declares, kept across sessions
// ---------------------------------------------------------------------------

interface InvestigationData {
  hypotheses: Hypothesis[];
  surfaces: SurfaceCoverage[];
}

const MAX_HYPOTHESES = 200;
const MAX_SURFACES = 500;
const MAX_TEXT = 400;
const STALE_LOCK_MS = 30000;

const isPidAlive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== "ESRCH";
  }
};

const RECOVERY_LOCK_STALE_MS = 5000;
const isStaleLock = (
  lock: string,
  stat: fs.Stats,
  staleMs = STALE_LOCK_MS,
): boolean => {
  try {
    const raw = fs.readFileSync(lock, "utf8").trim();
    if (raw) {
      const parsed = JSON.parse(raw) as { pid?: unknown };
      if (
        typeof parsed?.pid === "number" &&
        Number.isInteger(parsed.pid) &&
        parsed.pid > 0 &&
        parsed.pid !== process.pid &&
        !isPidAlive(parsed.pid)
      )
        return true;
    }
  } catch {
    /* Unreadable or partial lock relies on the age threshold below. */
  }
  return Date.now() - stat.mtimeMs > staleMs;
};

const isStringArray = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every((item) => typeof item === "string");

const isValidHypothesis = (value: unknown): value is Hypothesis => {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const h = value as Record<string, unknown>;
  if (
    !identifier(h.id) ||
    typeof h.text !== "string" ||
    !HYPOTHESIS_STATES.includes(h.state as HypothesisState) ||
    !isStringArray(h.evidence) ||
    typeof h.createdAt !== "string" ||
    typeof h.updatedAt !== "string"
  )
    return false;
  if (h.control !== undefined && !isStringArray(h.control)) return false;
  if (h.counterEvidence !== undefined && !isStringArray(h.counterEvidence))
    return false;
  if (
    h.outputs !== undefined &&
    (!h.outputs ||
      typeof h.outputs !== "object" ||
      Array.isArray(h.outputs) ||
      !Object.values(h.outputs).every((v) => typeof v === "string"))
  )
    return false;
  return true;
};

const isValidSurface = (value: unknown): value is SurfaceCoverage => {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const s = value as Record<string, unknown>;
  if (
    !identifier(s.id) ||
    typeof s.label !== "string" ||
    !SURFACE_STATES.includes(s.state as SurfaceState) ||
    !isStringArray(s.evidence)
  )
    return false;
  if (s.reason !== undefined && typeof s.reason !== "string") return false;
  return true;
};

/**
 * Hypotheses and surface coverage, per scope, in a small JSON file.
 *
 * The same discipline as the task store: a lock for the whole update, an
 * atomic write, and a read on every use so two hosts never believe they own
 * the list alone.  The signal functions stay pure; this is the only part that
 * touches the disk.
 */
export class InvestigationStore {
  constructor(private stateRoot: string) {
    fs.mkdirSync(stateRoot, { recursive: true });
  }

  private file(scope: string, missionId?: string): string {
    if (!/^[a-z][a-z0-9-]{0,95}$/.test(scope))
      throw new Error("Invalid investigation scope");
    if (missionId !== undefined && missionId !== "") {
      if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(missionId))
        throw new Error("Invalid investigation mission id");
      return path.join(this.stateRoot, `investigation-${scope}-${missionId}.json`);
    }
    return path.join(this.stateRoot, `investigation-${scope}.json`);
  }

  private load(scope: string, missionId?: string): InvestigationData {
    try {
      const target = this.file(scope, missionId);
      assertPlainPath(target);
      const value = JSON.parse(fs.readFileSync(target, "utf8"));
      if (
        !value ||
        typeof value !== "object" ||
        Array.isArray(value) ||
        !Array.isArray(value.hypotheses) ||
        !Array.isArray(value.surfaces) ||
        !value.hypotheses.every(isValidHypothesis) ||
        !value.surfaces.every(isValidSurface)
      )
        throw new Error("Invalid investigation storage");
      return {
        hypotheses: value.hypotheses.map((h: Hypothesis) =>
          normalizeHypothesis(h),
        ),
        surfaces: value.surfaces.map((s: SurfaceCoverage) => cloneSurface(s)),
      };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      return { hypotheses: [], surfaces: [] };
    }
  }

  private acquireLock(lock: string): number {
    const retryMs = [15, 25, 40, 60] as const;
    const waitSignal = new Int32Array(new SharedArrayBuffer(4));
    for (let attempt = 0; attempt <= retryMs.length; attempt += 1) {
      assertPlainPath(lock);
      try {
        return fs.openSync(lock, "wx", 0o600);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      }
      const stat = fs.lstatSync(lock, { throwIfNoEntry: false });
      if (stat?.isSymbolicLink())
        throw new Error("Linked or special harness paths are not allowed");
      if (stat && isStaleLock(lock, stat)) {
        const recovery = `${lock}.recover`;
        let recFd: number | undefined;
        try {
          for (let pass = 0; pass < 2; pass += 1) {
            assertPlainPath(recovery);
            try {
              recFd = fs.openSync(recovery, "wx", 0o600);
              fs.writeSync(
                recFd,
                JSON.stringify({ pid: process.pid, createdAt: Date.now() }),
              );
              break;
            } catch (error) {
              if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
              if (pass > 0) break;
              const recStat = fs.lstatSync(recovery, { throwIfNoEntry: false });
              if (recStat?.isSymbolicLink())
                throw new Error(
                  "Linked or special harness paths are not allowed",
                );
              if (
                recStat &&
                isStaleLock(recovery, recStat, RECOVERY_LOCK_STALE_MS)
              ) {
                const recCur = fs.lstatSync(recovery, { throwIfNoEntry: false });
                if (
                  recCur &&
                  !recCur.isSymbolicLink() &&
                  recCur.dev === recStat.dev &&
                  recCur.ino === recStat.ino &&
                  recCur.mtimeMs === recStat.mtimeMs &&
                  isStaleLock(recovery, recCur, RECOVERY_LOCK_STALE_MS)
                ) {
                  try {
                    fs.unlinkSync(recovery);
                  } catch {}
                }
              } else {
                break;
              }
            }
          }
          if (recFd !== undefined) {
            const current = fs.lstatSync(lock, { throwIfNoEntry: false });
            if (
              current &&
              !current.isSymbolicLink() &&
              current.dev === stat.dev &&
              current.ino === stat.ino &&
              current.mtimeMs === stat.mtimeMs &&
              isStaleLock(lock, current)
            )
              fs.unlinkSync(lock);
          }
        } catch (error) {
          if (
            error instanceof Error &&
            error.message.includes("Linked or special")
          )
            throw error;
          /* Another worker is already recovering or owns the lock. */
        } finally {
          if (recFd !== undefined) {
            fs.closeSync(recFd);
            try {
              fs.unlinkSync(recovery);
            } catch {
              /* already removed */
            }
          }
        }
        try {
          assertPlainPath(lock);
          return fs.openSync(lock, "wx", 0o600);
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
        }
      }
      if (attempt < retryMs.length) {
        Atomics.wait(waitSignal, 0, 0, retryMs[attempt]);
      }
    }
    throw new Error(
      "Concurrent investigation update; retry from the current state",
    );
  }

  private mutate<T>(
    scope: string,
    fn: (data: InvestigationData) => T,
    missionId?: string,
  ): T {
    const target = this.file(scope, missionId);
    const lock = `${target}.lock`;
    const fd = this.acquireLock(lock);
    try {
      fs.writeSync(
        fd,
        JSON.stringify({ pid: process.pid, createdAt: Date.now() }),
      );
      const data = this.load(scope, missionId);
      const result = fn(data);
      if (data.hypotheses.length > MAX_HYPOTHESES)
        throw new Error("Hypothesis capacity reached");
      if (data.surfaces.length > MAX_SURFACES)
        throw new Error("Surface capacity reached");
      atomicWrite(target, JSON.stringify(data, null, 1));
      return result;
    } finally {
      const held = fs.fstatSync(fd);
      fs.closeSync(fd);
      const onDisk = fs.lstatSync(lock, { throwIfNoEntry: false });
      if (onDisk && onDisk.dev === held.dev && onDisk.ino === held.ino) {
        try {
          fs.unlinkSync(lock);
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        }
      }
    }
  }

  hypotheses(scope: string, missionId?: string): Hypothesis[] {
    return this.load(scope, missionId).hypotheses.map((h) =>
      normalizeHypothesis(h),
    );
  }

  coverage(scope: string, missionId?: string): SurfaceCoverage[] {
    return this.load(scope, missionId).surfaces.map((s) => cloneSurface(s));
  }

  proposeHypothesis(
    scope: string,
    text: string,
    id?: string,
    missionId?: string,
  ): Hypothesis {
    if (typeof text !== "string" || !text.trim())
      throw new Error("Hypothesis text is required");
    const trimmed = text.trim().slice(0, MAX_TEXT);
    return this.mutate(
      scope,
      (data) => {
        const tracker = new HypothesisTracker(data.hypotheses);
        const h = tracker.propose(id ?? newId(), trimmed, now());
        data.hypotheses = [...tracker.list()];
        return h;
      },
      missionId,
    );
  }

  testHypothesis(scope: string, id: string, missionId?: string): Hypothesis {
    return this.mutate(
      scope,
      (data) => {
        const tracker = new HypothesisTracker(data.hypotheses);
        const h = tracker.test(id, now());
        data.hypotheses = [...tracker.list()];
        return h;
      },
      missionId,
    );
  }

  evidenceHypothesis(
    scope: string,
    id: string,
    observationId: string,
    outputHash: string,
    missionId?: string,
  ): Hypothesis {
    return this.mutate(
      scope,
      (data) => {
        const tracker = new HypothesisTracker(data.hypotheses);
        const h = tracker.addEvidence(id, observationId, now(), outputHash);
        data.hypotheses = [...tracker.list()];
        return h;
      },
      missionId,
    );
  }

  controlHypothesis(
    scope: string,
    id: string,
    observationId: string,
    outputHash: string,
    missionId?: string,
  ): Hypothesis {
    return this.mutate(
      scope,
      (data) => {
        const tracker = new HypothesisTracker(data.hypotheses);
        const h = tracker.addControl(id, observationId, now(), outputHash);
        data.hypotheses = [...tracker.list()];
        return h;
      },
      missionId,
    );
  }

  refuteHypothesis(
    scope: string,
    id: string,
    observationId: string,
    missionId?: string,
  ): Hypothesis {
    return this.mutate(
      scope,
      (data) => {
        const tracker = new HypothesisTracker(data.hypotheses);
        const h = tracker.refute(id, observationId, now());
        data.hypotheses = [...tracker.list()];
        return h;
      },
      missionId,
    );
  }

  /** Advance stale hypotheses and persist the transition. */
  tick(scope: string, nowMs: number, missionId?: string): Hypothesis[] {
    return this.mutate(
      scope,
      (data) => {
        const tracker = new HypothesisTracker(data.hypotheses);
        const stale = tracker.tick(nowMs);
        data.hypotheses = [...tracker.list()];
        return stale;
      },
      missionId,
    );
  }

  addSurface(
    scope: string,
    id: string,
    label: string,
    missionId?: string,
  ): void {
    if (typeof label !== "string" || !label.trim())
      throw new Error("Surface label is required");
    const trimmed = label.trim().slice(0, MAX_TEXT);
    this.mutate(
      scope,
      (data) => {
        const map = CoverageMap.fromEntries(data.surfaces);
        map.add(id, trimmed);
        data.surfaces = map.entries();
      },
      missionId,
    );
  }

  startSurface(scope: string, id: string, missionId?: string): void {
    this.mutate(
      scope,
      (data) => {
        const map = CoverageMap.fromEntries(data.surfaces);
        map.start(id);
        data.surfaces = map.entries();
      },
      missionId,
    );
  }

  completeSurface(
    scope: string,
    id: string,
    evidence: string[],
    missionId?: string,
  ): void {
    this.mutate(
      scope,
      (data) => {
        const map = CoverageMap.fromEntries(data.surfaces);
        map.complete(id, evidence);
        data.surfaces = map.entries();
      },
      missionId,
    );
  }

  blockSurface(
    scope: string,
    id: string,
    reason: string,
    missionId?: string,
  ): void {
    if (typeof reason !== "string" || !reason.trim())
      throw new Error("A blocked surface requires a reason");
    const trimmed = reason.trim().slice(0, MAX_TEXT);
    this.mutate(
      scope,
      (data) => {
        const map = CoverageMap.fromEntries(data.surfaces);
        map.block(id, trimmed);
        data.surfaces = map.entries();
      },
      missionId,
    );
  }

  coverageSummary(
    scope: string,
    missionId?: string,
  ): ReturnType<CoverageMap["summary"]> {
    return CoverageMap.fromEntries(this.load(scope, missionId).surfaces).summary();
  }
}

// ---------------------------------------------------------------------------
// Coverage from the task tree — so the gate cannot be dodged by omission
// ---------------------------------------------------------------------------

/**
 * Derive surfaces from the root branches of the task tree.
 *
 * A model that never declares surfaces still plans work as tasks. Those root
 * branches are the surfaces it intended to cover, so the arbiter tracks them
 * without a parallel declaration. A completed branch counts as tested only
 * with evidence; an unproven completion is still a gap. Sub-steps are not
 * surfaces: the branch is the unit of coverage.
 */
export function surfacesFromTasks(
  tasks: readonly {
    id: string;
    title: string;
    status: string;
    parentId?: string;
    evidence?: string[];
    reason?: string;
  }[],
): SurfaceCoverage[] {
  const roots = tasks.filter((t) => !t.parentId);
  const children =
    roots.length === 1 ? tasks.filter((t) => t.parentId === roots[0].id) : [];
  const tracked = roots.length === 1 && children.length >= 2 ? children : roots;
  return tracked.map((t) => {
      const proven = t.status === "completed" && (t.evidence?.length ?? 0) > 0;
      const reason = typeof t.reason === "string" ? t.reason.trim() : "";
      const blocked = t.status === "blocked" && reason.length > 0;
      const state: SurfaceState = proven
        ? "tested"
        : blocked
          ? "blocked"
          : t.status === "in-progress"
            ? "in-progress"
            : "untested";
      return {
        id: t.id,
        label: t.title,
        state,
        evidence: [...(t.evidence ?? [])],
        ...(blocked ? { reason } : {}),
      };
    });
}

/** The coverage summary of a task tree, for a scope that declared no surface. */
export function taskCoverageSummary(
  tasks: readonly {
    id: string;
    title: string;
    status: string;
    parentId?: string;
    evidence?: string[];
    reason?: string;
  }[],
): ReturnType<CoverageMap["summary"]> {
  return CoverageMap.fromEntries(surfacesFromTasks(tasks)).summary();
}

/**
 * Merge explicit investigation surfaces with root task-tree branches so
 * declaring one surface never hides open branches of the task tree.
 */
export function mergedCoverageSummary(
  explicitCov: ReturnType<CoverageMap["summary"]>,
  tasks: readonly {
    id: string;
    title: string;
    status: string;
    parentId?: string;
    evidence?: string[];
    reason?: string;
  }[],
): ReturnType<CoverageMap["summary"]> {
  const fromTasks = surfacesFromTasks(tasks);
  if (explicitCov.total === 0) return CoverageMap.fromEntries(fromTasks).summary();
  if (!fromTasks.length) return explicitCov;
  const merged = [...explicitCov.surfaces];
  const seenIds = new Set(merged.map((s) => s.id));
  const seenLabels = new Set(merged.map((s) => s.label.trim().toLowerCase()));
  for (const s of fromTasks) {
    const norm = s.label.trim().toLowerCase();
    if (seenIds.has(s.id) || (norm && seenLabels.has(norm))) continue;
    seenIds.add(s.id);
    if (norm) seenLabels.add(norm);
    merged.push(s);
  }
  return CoverageMap.fromEntries(merged).summary();
}

const PASSIVE_POC_TOOLS = new Set([
  "echo", "printf", "cat", "head", "tail", "less", "more", "ls", "dir",
  "find", "stat", "file", "wc", "grep", "rg", "awk", "sed", "pwd",
  "which", "test", "true", "false", "touch", "chmod", "chown", "mkdir",
  "rm", "cp", "mv", "ln", "tee", "curl", "wget",
]);

const SETUP_CHAIN_TOOLS = new Set(["cd", "export", "true", "echo", "pwd", ":"]);

const POC_ARG_RE =
  /(?:^|[\\/])pocs?[\\/][^"'<>|]+\.(?:py|sh|js|mjs|ts|rb|php|ps1|go)$/i;

function unwrapCommandTokens(rawTokens: readonly string[]): string[] {
  const tokens = rawTokens
    .map((t) => String(t ?? "").trim().replace(/^["']|["']$/g, ""))
    .filter(Boolean);
  let i = 0;
  while (i < tokens.length) {
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i])) {
      i += 1;
      continue;
    }
    const base = path.posix.basename(tokens[i].replace(/\\/g, "/")).toLowerCase();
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
    if (base === "nohup" || base === "time") {
      i += 1;
      continue;
    }
    break;
  }
  return tokens.slice(i);
}

function tokenizeCommandString(raw: string): string[] {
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

function splitChainedShellSegments(raw: string): string[] {
  const segments: string[] = [];
  let cur = "";
  let quote: "'" | '"' | null = null;
  let escaping = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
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
    const two = raw.slice(i, i + 2);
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

function commandTokensFromShellCommand(raw: string): string[] {
  const segments = splitChainedShellSegments(raw);
  let fallback: string[] = [];
  for (const segment of segments) {
    const tokens = tokenizeCommandString(segment);
    if (!tokens.length) continue;
    if (!fallback.length) fallback = tokens;
    const unwrapped = unwrapCommandTokens(tokens);
    if (!unwrapped.length) continue;
    const bin = path.posix.basename(unwrapped[0].replace(/\\/g, "/")).toLowerCase();
    if (!SETUP_CHAIN_TOOLS.has(bin)) return tokens;
  }
  return fallback;
}

function commandTokensFromObservation(obs: {
  tool: string;
  input?: unknown;
  output?: string;
}): string[] {
  const input =
    obs.input && typeof obs.input === "object"
      ? (obs.input as Record<string, unknown>)
      : undefined;
  if (obs.tool === "cyber_process") {
    if (input?.action === "run" && Array.isArray(input.argv)) {
      return input.argv.map((part) => String(part ?? ""));
    }
    if (typeof obs.output === "string" && obs.output.trim().startsWith("{")) {
      try {
        const parsed = JSON.parse(obs.output) as Record<string, unknown>;
        if (typeof parsed.command === "string" && parsed.command.trim()) {
          return commandTokensFromShellCommand(parsed.command.trim());
        }
      } catch {
        /* Ignore non-JSON cyber_process output. */
      }
    }
  }
  if ((obs.tool === "shell" || obs.tool === "bash") && input) {
    const raw =
      typeof input.command === "string"
        ? input.command
        : typeof input.cmd === "string"
          ? input.cmd
          : "";
    if (raw.trim()) return commandTokensFromShellCommand(raw.trim());
  }
  return [];
}

function isNonTerminalProcessObs(obs: {
  tool: string;
  input?: unknown;
  output?: string;
}): boolean {
  if (obs.tool !== "cyber_process") return false;
  const input =
    obs.input && typeof obs.input === "object"
      ? (obs.input as Record<string, unknown>)
      : undefined;
  const action = typeof input?.action === "string" ? input.action : "";
  if (
    action === "status" ||
    action === "list" ||
    action === "stop" ||
    action === "prune"
  )
    return true;
  if (typeof obs.output === "string" && obs.output.trim().startsWith("{")) {
    try {
      const parsed = JSON.parse(obs.output) as Record<string, unknown>;
      if (parsed.status === "running" || parsed.status === "queued") return true;
      // Real publicProcess(stored) output from cyber_process action="run" omits `status`
      // and carries `{ id, pid, command, ... }`: launching a background job is non-terminal.
      if (
        action === "run" &&
        parsed.status === undefined &&
        typeof parsed.id === "string" &&
        typeof parsed.pid === "number"
      ) {
        return true;
      }
    } catch {
      /* Ignore non-JSON cyber_process output. */
    }
  }
  return false;
}

function scanExecuteJs(code: string): { noComments: string; codeOnly: string } {
  const noComments: string[] = [];
  const codeOnly: string[] = [];
  const tplDepths: number[] = [];
  let braceDepth = 0;
  let lastSig = "";
  let regexExpected = true;
  const regexPrevKeywords = new Set([
    "return", "typeof", "void", "delete", "await", "throw", "in", "of", "case", "else", "yield",
  ]);
  const updateRegexHint = (wordOrChar: string) => {
    lastSig = wordOrChar;
    if (
      wordOrChar === "" ||
      "([{:;,=!&|?~+-*%<>/^".includes(wordOrChar) ||
      regexPrevKeywords.has(wordOrChar)
    ) {
      regexExpected = true;
    } else {
      regexExpected = false;
    }
  };
  let i = 0;
  while (i < code.length) {
    const ch = code[i];
    const next = code[i + 1];
    // Comments
    if (ch === "/" && next === "/") {
      const start = i;
      i += 2;
      while (i < code.length && code[i] !== "\n" && code[i] !== "\r") i += 1;
      const ws = " ";
      noComments.push(ws);
      codeOnly.push(ws);
      void start;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < code.length && !(code[i] === "*" && code[i + 1] === "/")) i += 1;
      if (i < code.length) i += 2;
      noComments.push(" ");
      codeOnly.push(" ");
      continue;
    }
    // Regex literal
    if (ch === "/" && regexExpected) {
      let j = i + 1;
      let inClass = false;
      let esc = false;
      while (j < code.length) {
        const rc = code[j];
        if (esc) {
          esc = false;
        } else if (rc === "\\") {
          esc = true;
        } else if (rc === "[" && !inClass) {
          inClass = true;
        } else if (rc === "]" && inClass) {
          inClass = false;
        } else if (rc === "/" && !inClass) {
          j += 1;
          while (j < code.length && /[a-z]/i.test(code[j])) j += 1;
          break;
        } else if (rc === "\n" || rc === "\r") {
          break;
        }
        j += 1;
      }
      noComments.push(" ");
      codeOnly.push(" ");
      i = j;
      updateRegexHint(")");
      continue;
    }
    // Quoted strings '...' or "..."
    if (ch === "'" || ch === '"') {
      const start = i;
      const quote = ch;
      i += 1;
      let esc = false;
      while (i < code.length) {
        const sc = code[i];
        i += 1;
        if (esc) {
          esc = false;
          continue;
        }
        if (sc === "\\") {
          esc = true;
          continue;
        }
        if (sc === quote) break;
      }
      noComments.push(code.slice(start, i));
      codeOnly.push('""');
      updateRegexHint('"');
      continue;
    }
    // Template literal start
    if (ch === "`") {
      noComments.push("`");
      codeOnly.push(" ");
      i += 1;
      while (i < code.length) {
        const tc = code[i];
        if (tc === "\\") {
          noComments.push(code.slice(i, i + 2));
          i += 2;
          continue;
        }
        if (tc === "`") {
          noComments.push("`");
          codeOnly.push(" ");
          i += 1;
          updateRegexHint("`");
          break;
        }
        if (tc === "$" && code[i + 1] === "{") {
          noComments.push("${");
          codeOnly.push(" ");
          tplDepths.push(braceDepth);
          braceDepth += 1;
          i += 2;
          updateRegexHint("{");
          break;
        }
        noComments.push(tc);
        i += 1;
      }
      continue;
    }
    // Closing `}` of a template interpolation
    if (
      ch === "}" &&
      tplDepths.length > 0 &&
      braceDepth - 1 === tplDepths[tplDepths.length - 1]
    ) {
      tplDepths.pop();
      braceDepth -= 1;
      noComments.push("}");
      codeOnly.push(" ");
      i += 1;
      while (i < code.length) {
        const tc = code[i];
        if (tc === "\\") {
          noComments.push(code.slice(i, i + 2));
          i += 2;
          continue;
        }
        if (tc === "`") {
          noComments.push("`");
          codeOnly.push(" ");
          i += 1;
          updateRegexHint("`");
          break;
        }
        if (tc === "$" && code[i + 1] === "{") {
          noComments.push("${");
          codeOnly.push(" ");
          tplDepths.push(braceDepth);
          braceDepth += 1;
          i += 2;
          updateRegexHint("{");
          break;
        }
        noComments.push(tc);
        i += 1;
      }
      continue;
    }
    if (ch === "{") braceDepth += 1;
    else if (ch === "}" && braceDepth > 0) braceDepth -= 1;
    noComments.push(ch);
    codeOnly.push(ch);
    if (/[A-Za-z0-9_$]/.test(ch)) {
      let end = i + 1;
      while (end < code.length && /[A-Za-z0-9_$]/.test(code[end])) {
        noComments.push(code[end]);
        codeOnly.push(code[end]);
        end += 1;
      }
      updateRegexHint(code.slice(i, end));
      i = end;
      continue;
    }
    if (!/\s/.test(ch)) updateRegexHint(ch);
    else void lastSig;
    i += 1;
  }
  return {
    noComments: noComments.join(""),
    codeOnly: codeOnly.join(""),
  };
}

function unquoteJsString(raw: string): string | null {
  if (raw.length < 2) return null;
  const q = raw[0];
  if ((q !== '"' && q !== "'") || raw[raw.length - 1] !== q) return null;
  return raw.slice(1, -1).replace(/\\(.)/g, (_m, c: string) =>
    c === "n" ? "\n" : c === "r" ? "\r" : c === "t" ? "\t" : c,
  );
}

/**
 * Extract real `tools.<ns>.<tool>(...)`, `tools.cyber_*(...)`, and CLI binaries
 * invoked via `tools.bash`/`tools.shell`/`tools.cyber_process` from Code Mode
 * `execute` observations, ignoring comments, regexes, and inert string literals.
 */
function extractExecuteSandboxTools(obs: {
  tool: string;
  input?: unknown;
}): string[] {
  if (obs.tool !== "execute") return [];
  const input =
    obs.input && typeof obs.input === "object"
      ? (obs.input as Record<string, unknown>)
      : undefined;
  const code = input?.code;
  if (typeof code !== "string" || !code.trim()) return [];
  const { noComments } = scanExecuteJs(code);
  const bracketNormalized = noComments
    .replace(/\btools\s*\[\s*["']([a-zA-Z0-9_-]+)["']\s*\]/g, "tools.$1")
    .replace(
      /(\btools\.[a-zA-Z0-9_-]+)\s*\[\s*["']([a-zA-Z0-9_-]+)["']\s*\]/g,
      "$1.$2",
    );
  const { codeOnly } = scanExecuteJs(bracketNormalized);
  const found: string[] = [];
  const seen = new Set<string>();
  const add = (name: string) => {
    if (name && !seen.has(name)) {
      seen.add(name);
      found.push(name);
    }
  };
  for (const m of codeOnly.matchAll(
    /\btools\.([a-zA-Z0-9_-]+)\.([a-zA-Z0-9_-]+)\s*\(/g,
  )) {
    const [, ns] = m;
    const fn = m[2];
    if (ns !== "search") add(`${ns}.${fn}`);
  }
  for (const m of codeOnly.matchAll(/\btools\.(cyber_[a-z0-9_]+)\s*\(/g)) {
    add(m[1]);
  }
  for (const m of bracketNormalized.matchAll(/\btools\.(bash|shell|cyber_process)\s*\(/g)) {
    const fn = m[1];
    const start = m.index + m[0].length - 1;
    let depth = 0;
    let quote: string | null = null;
    let esc = false;
    let args = "";
    for (let i = start; i < bracketNormalized.length; i++) {
      const c = bracketNormalized[i];
      if (esc) { esc = false; continue; }
      if (quote) {
        if (c === "\\") esc = true;
        else if (c === quote) quote = null;
        continue;
      }
      if (c === '"' || c === "'" || c === "`") { quote = c; continue; }
      if (c === "(") depth += 1;
      else if (c === ")") {
        depth -= 1;
        if (depth === 0) {
          args = bracketNormalized.slice(start + 1, i);
          break;
        }
      }
    }
    if (!args) continue;
    if (fn === "bash" || fn === "shell") {
      const cmdMatch = /(?:^|[{,\s])(?:command|cmd)\s*:\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)/.exec(args);
      const rawLit = cmdMatch ? cmdMatch[1] : null;
      const cmd = rawLit
        ? rawLit.startsWith("`")
          ? rawLit.slice(1, -1).replace(/\$\{[^}]*\}/g, "/tmp/x")
          : unquoteJsString(rawLit)
        : null;
      if (cmd) {
        const names = allToolNamesFromShellCommand(cmd);
        for (const name of names) {
          if (name && name !== fn) add(name);
        }
        if (!names.length) {
          const toks = commandTokensFromShellCommand(cmd);
          const name = toks.length ? toolNameFromTokens(toks, fn) : "";
          if (name && name !== fn) add(name);
        }
      }
    } else {
      const argvMatch = /(?:^|[{,\s])argv\s*:\s*\[([^\]]*)\]/.exec(args);
      if (argvMatch) {
        const toks: string[] = [];
        for (const lit of argvMatch[1].matchAll(/("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)/g)) {
          const rawLit = lit[1];
          const val = rawLit.startsWith("`")
            ? rawLit.slice(1, -1).replace(/\$\{[^}]*\}/g, "/tmp/x")
            : unquoteJsString(rawLit);
          if (val !== null) toks.push(val);
        }
        if (toks.length) {
          const names = allToolNamesFromTokens(toks);
          for (const name of names) {
            if (name && name !== "cyber_process") add(name);
          }
          if (!names.length) {
            const name = toolNameFromTokens(toks, "cyber_process");
            if (name && name !== "cyber_process") add(name);
          }
        }
      }
    }
  }
  return found;
}

const SHELL_NOISE_TOOLS = new Set([
  "cd", "export", "true", "false", "echo", "printf", "pwd", ":", "jq", "wc",
  "sort", "uniq", "tr", "cut", "xargs", "tee", "mkdir", "rm", "cp", "mv",
  "cat", "head", "tail", "less", "more", "grep", "rg", "awk", "sed", "ls",
  "find", "stat", "file", "which", "test", "touch", "chmod", "chown", "ln",
  "sleep", "date", "basename", "dirname", "mktemp", "set", "trap",
]);

const KNOWN_SCRIPT_TOOL_RE =
  /(?:^|[\\/])(recon-pipeline|ct-union|dns-convention|subdomain-merge|dalfox-wrapper|trivy-fs|content-discovery|san-et-stack|bypass403|host-sweep|nfs-fingerprint)\.py$/i;

function allToolNamesFromTokens(
  rawTokens: readonly string[],
  depth = 0,
): string[] {
  const unwrapped = unwrapCommandTokens(rawTokens);
  if (!unwrapped.length) return [];
  const bin = path.posix.basename(unwrapped[0].replace(/\\/g, "/"));
  if (!bin) return [];
  const lowerBin = bin.toLowerCase();
  if ((lowerBin === "bash" || lowerBin === "sh" || lowerBin === "zsh") && depth < 2) {
    for (let i = 1; i < unwrapped.length - 1; i++) {
      if (/^-[a-z]*c[a-z]*$/i.test(unwrapped[i])) {
        const inner = allToolNamesFromShellCommand(unwrapped[i + 1], depth + 1);
        if (inner.length) return inner;
      }
    }
  }
  const found: string[] = [];
  const seen = new Set<string>();
  const push = (t: string) => {
    if (t && !seen.has(t)) {
      seen.add(t);
      found.push(t);
    }
  };
  if (!PASSIVE_POC_TOOLS.has(lowerBin)) {
    for (let i = 1; i < unwrapped.length; i++) {
      const tok = unwrapped[i];
      if (!tok) continue;
      if (/^(?:[12&]?>>?|-o|-O|--output)$/i.test(tok)) {
        i += 1;
        continue;
      }
      if (/^(?:[12&]?>>?|-o|-O|--output=)/i.test(tok)) continue;
      if (POC_ARG_RE.test(tok)) {
        push("poc-script");
        break;
      }
      const scriptMatch = KNOWN_SCRIPT_TOOL_RE.exec(tok);
      if (scriptMatch) push(scriptMatch[1].toLowerCase());
    }
  }
  if (!SHELL_NOISE_TOOLS.has(lowerBin)) {
    push(bin);
  }
  return found;
}

export function allToolNamesFromShellCommand(raw: string, depth = 0): string[] {
  const segments = splitChainedShellSegments(raw);
  const found: string[] = [];
  const seen = new Set<string>();
  for (const seg of segments) {
    const tokens = tokenizeCommandString(seg);
    if (!tokens.length) continue;
    for (const name of allToolNamesFromTokens(tokens, depth)) {
      if (!seen.has(name)) {
        seen.add(name);
        found.push(name);
      }
    }
  }
  return found;
}

export function allExecutedTools(obs: {
  tool: string;
  input?: unknown;
  output?: string;
}): string[] {
  const input =
    obs.input && typeof obs.input === "object"
      ? (obs.input as Record<string, unknown>)
      : undefined;
  const found: string[] = [];
  const seen = new Set<string>();
  const add = (t: string) => {
    if (t && !seen.has(t)) {
      seen.add(t);
      found.push(t);
    }
  };
  if (obs.tool === "cyber_process") {
    if (input?.action === "run" && Array.isArray(input.argv)) {
      for (const t of allToolNamesFromTokens(input.argv.map((p) => String(p ?? "")))) {
        add(t);
      }
    } else if (typeof obs.output === "string" && obs.output.trim().startsWith("{")) {
      try {
        const parsed = JSON.parse(obs.output) as Record<string, unknown>;
        if (typeof parsed.command === "string" && parsed.command.trim()) {
          for (const t of allToolNamesFromShellCommand(parsed.command.trim())) {
            add(t);
          }
        }
      } catch {
        /* Ignore non-JSON cyber_process output. */
      }
    }
  } else if ((obs.tool === "shell" || obs.tool === "bash") && input) {
    const raw =
      typeof input.command === "string"
        ? input.command
        : typeof input.cmd === "string"
          ? input.cmd
          : "";
    if (raw.trim()) {
      for (const t of allToolNamesFromShellCommand(raw.trim())) add(t);
    }
  }
  return found;
}

function toolNameFromTokens(rawTokens: readonly string[], fallback: string): string {
  const unwrapped = unwrapCommandTokens(rawTokens);
  if (!unwrapped.length) return fallback;
  const bin = path.posix.basename(unwrapped[0].replace(/\\/g, "/")) || fallback;
  const lowerBin = bin.toLowerCase();
  if (!PASSIVE_POC_TOOLS.has(lowerBin)) {
    for (let i = 1; i < unwrapped.length; i++) {
      const tok = unwrapped[i];
      if (!tok) continue;
      if (/^(?:[12&]?>>?|-o|-O|--output)$/i.test(tok)) {
        i += 1;
        continue;
      }
      if (/^(?:[12&]?>>?|-o|-O|--output=)/i.test(tok)) continue;
      if (POC_ARG_RE.test(tok)) return "poc-script";
    }
  }
  return bin;
}

function executedToolName(obs: {
  tool: string;
  input?: unknown;
  output?: string;
}): string {
  const rawTokens = commandTokensFromObservation(obs);
  if (!rawTokens.length) return obs.tool;
  return toolNameFromTokens(rawTokens, obs.tool);
}

// ---------------------------------------------------------------------------
// Assembly — the state the host computes on every turn
// ---------------------------------------------------------------------------

const TECH_VERSION_RE =
  /\b(Apache|nginx|OpenResty|WordPress|Elementor|Keycloak|Django|Spring[\s-]?Boot|PHP|Tomcat|Jetty|PostgreSQL|MySQL|MariaDB|Redis|RabbitMQ|MinIO|GLPI|Drupal|Joomla|Laravel|Symfony|jQuery|Bootstrap|Grafana|Zabbix|Jenkins|GitLab|Jira|Confluence|Roundcube|Zimbra|OpenSSH|HAProxy|Traefik|IIS|Express|Next\.js|Nuxt|RouterOS|MikroTik|FortiOS|FortiGate|Cisco[\s-]?IOS|PAN-OS|Junos|UniFi|EdgeOS|pfSense|OPNsense|OpenWrt|ESXi|vCenter|BIG-IP|NetScaler|Ivanti|SonicOS|Synology|QNAP|Proxmox|Dropbear|BusyBox|dnsmasq|phpMyAdmin|OnlyOffice|Nextcloud|OwnCloud|Gitea|Elasticsearch|Kibana|Logstash|Harbor|SonarQube|Nexus|Artifactory|Vault|Consul|Caddy|Envoy|Kong|Varnish|Squid|Exim|Postfix|Dovecot|Samba|ProFTPD|vsftpd|Moodle|Webmin|Portainer|ArgoCD|Metabase|Superset|Airflow|Redmine|cPanel|Plesk)\s*[/:\s_-]\s*v?(\d+\.\d+(?:\.\d+){0,2})\b/gi;

const TECH_NOISE_NAMES = new Set([
  "http", "https", "tls", "ssl", "html", "xhtml", "css", "utf", "ipv4", "ipv6",
  "rfc", "cve", "cvss", "cwe", "tcp", "udp", "sha", "md5", "aes", "rsa",
  "json", "xml", "yaml", "mozilla", "applewebkit", "chrome", "chromium",
  "safari", "gecko", "khtml", "edge", "edg", "firefox", "opera", "windows",
  "win32", "win64", "macintosh", "android", "iphone", "ipad", "ubuntu",
  "debian", "linux", "unix", "darwin", "centos", "redhat", "fedora", "alpine",
  "freebsd", "x86_64", "amd64", "arm64", "version", "ver", "release", "build",
  "api", "port", "host", "status", "code", "size", "bytes", "len", "length",
  "line", "page", "step", "phase", "stage", "error", "ok", "content", "type",
  "date", "time", "cache", "control", "accept", "encoding", "language",
  "origin", "referer", "connection", "keep-alive", "charset", "max-age",
  "x-ratelimit", "x-request", "x-frame", "x-content", "x-cache", "x-runtime",
  "x-forwarded", "x-real", "x-correlation", "x-trace", "x-amz", "x-cloud",
  "x-served", "x-timer",
]);

/**
 * Extract `<Product> <version>` strings structurally from HTTP headers, HTML meta
 * generator tags, Nmap -sV / CPE output, httpx/whatweb tags, SSH banners, typed
 * technology entities, and common free-text patterns.
 */
export function extractTechVersions(
  text: string,
  opts: { structuredEntity?: boolean } = {},
): string[] {
  if (typeof text !== "string" || !text.trim()) return [];
  const results = new Map<string, string>();
  const addMatch = (rawName: string, rawVer: string) => {
    const name = rawName.trim().replace(/\s+/g, " ");
    const ver = rawVer.trim().replace(/^v(?=\d)/i, "");
    if (!name || name.length < 2 || name.length > 40 || /^\d+(?:\.\d+)*$/.test(name)) {
      return;
    }
    if (!/^\d+\.\d+(?:\.\d+){0,2}(?:[a-z]\d*)?$/i.test(ver)) return;
    if (ver === "0.0" || ver === "0.0.0") return;
    const numericSegs = ver.split(".").map((s) => Number(s.replace(/[a-z].*$/i, "")));
    if (
      numericSegs.some((n) => n === 99 || n === 999 || n === 9999) ||
      numericSegs.slice(1).some((n) => Number.isFinite(n) && n >= 900)
    ) {
      return;
    }
    const lower = name.toLowerCase();
    if (TECH_NOISE_NAMES.has(lower) || TECH_NOISE_NAMES.has(`x-${lower}`)) return;
    const tokens = lower.split(/[^a-z0-9_-]+/).filter(Boolean);
    if (!tokens.length || tokens.every((t) => TECH_NOISE_NAMES.has(t) || /^\d+$/.test(t))) {
      return;
    }
    const key = `${lower} ${ver.toLowerCase()}`;
    if (!results.has(key)) results.set(key, `${name} ${ver}`);
  };

  if (opts.structuredEntity) {
    const entityRe =
      /([A-Za-z][A-Za-z0-9._+-]{1,35}(?:\s+[A-Za-z][A-Za-z0-9._+-]{1,20})?)\s*[/:\s_-]\s*v?(\d+\.\d+(?:\.\d+){0,2}(?:p\d+)?)\b/g;
    for (const m of text.matchAll(entityRe)) {
      addMatch(m[1], m[2]);
    }
  }

  // 1a. Standard HTTP fingerprint headers (Server, X-Powered-By, X-Generator)
  for (const hm of text.matchAll(/^(?:Server|X-Powered-By|X-Generator)\s*:\s*([^\r\n]{2,200})/gim)) {
    const val = hm[1];
    for (const pm of val.matchAll(/\b([A-Za-z][A-Za-z0-9._+-]{1,30})[\s/:]+v?(\d+\.\d+(?:\.\d+){0,2}(?:p\d+)?)\b/g)) {
      addMatch(pm[1], pm[2]);
    }
  }

  // 1b. Product-specific version headers (e.g. X-Jenkins: 2.555.2, X-Odoo-Version: 17.0)
  for (const xh of text.matchAll(
    /^X-([A-Za-z][A-Za-z0-9_-]{1,28}?)(?:-Version)?\s*:\s*v?(\d+\.\d+(?:\.\d+){0,2}(?:p\d+)?)(?:\s|$|;)/gim,
  )) {
    addMatch(xh[1], xh[2]);
  }

  // 2. HTML <meta name="generator" content="Product 1.2.3"> (both attribute orders)
  const metaPatterns = [
    /<meta\b[^>]*name=["']generator["'][^>]*content=["']([^"']{2,80})["']/gi,
    /<meta\b[^>]*content=["']([^"']{2,80})["'][^>]*name=["']generator["']/gi,
  ];
  for (const mre of metaPatterns) {
    for (const mm of text.matchAll(mre)) {
      for (const gm of mm[1].matchAll(
        /([A-Za-z][A-Za-z0-9._+-]{1,30}(?:\s+[A-Za-z][A-Za-z0-9._+-]{1,20})?)[\s/]+v?(\d+\.\d+(?:\.\d+){0,2}(?:p\d+)?)\b/g,
      )) {
        addMatch(gm[1], gm[2]);
      }
    }
  }

  // 3a. Nmap -sV open-port service lines
  for (const nm of text.matchAll(
    /^\s*\d+\/(?:tcp|udp)\s+open\s+\S+\s+([A-Za-z][A-Za-z0-9._+-]{1,28}(?:\s+[A-Za-z][A-Za-z0-9._+-]{1,20})?)\s+v?(\d+\.\d+(?:\.\d+){0,2}(?:p\d+)?)\b/gm,
  )) {
    addMatch(nm[1], nm[2]);
  }

  // 3b. CPE URIs (Nmap cpe:/a:vendor:product:ver or cpe:2.3:a:vendor:product:ver)
  for (const cm of text.matchAll(
    /\bcpe:(?:\/[ao]:|2\.3:[ao]:)([a-z0-9._-]+):([a-z0-9._\\/-]+):(\d+\.\d+(?:\.\d+){0,2}(?:[a-z]\d*)?)/gi,
  )) {
    const cleanProd = cm[2].replace(/\\\//g, "/").replace(/_/g, " ");
    addMatch(cleanProd, cm[3]);
  }

  // 4. httpx -td ([Product:1.2.3]) & whatweb (Product[1.2.3]) tags
  for (const hx of text.matchAll(/\[([A-Za-z][A-Za-z0-9._ -]{1,30}):v?(\d+\.\d+(?:\.\d+){0,2}(?:p\d+)?)\]/g)) {
    addMatch(hx[1], hx[2]);
  }
  for (const ww of text.matchAll(/\b([A-Za-z][A-Za-z0-9._-]{1,30})\[v?(\d+\.\d+(?:\.\d+){0,2}(?:p\d+)?)\]/g)) {
    addMatch(ww[1], ww[2]);
  }

  // 5. SSH banners (SSH-2.0-Product_1.2.3)
  for (const sb of text.matchAll(/\bSSH-2\.0-([A-Za-z][A-Za-z0-9-]{1,30})[_-]v?(\d+\.\d+(?:\.\d+)*(?:p\d+)?)\b/gi)) {
    addMatch(sb[1], sb[2]);
  }

  // 6. Free-text fallback regex
  for (const fm of text.matchAll(TECH_VERSION_RE)) {
    addMatch(fm[1], fm[2]);
  }

  return [...results.values()];
}

const PAYMENT_SURFACE_RE =
  /\b(?:payment|paiement|checkout|billing|facture|mafacture|encaisse\w*|wallet|homecash|abonnement|subscription|stripe|fedapay|kkiapay|cinetpay|paypal|mobile[-_ ]?money|momo|cart|panier|coupon|promo[-_ ]?code|credit[-_ ]?balance|pro[-_ ]?plan)\b/i;

const PAYMENT_TEST_HYP_RE =
  /\b(?:price|amount|montant|quantity|quantit|coupon|promo|race|toctou|idempoten|step[- ]?skip|workflow|payment|paiement|checkout|billing|facture|subscription|abonnement|credit|wallet)\b/i;

const PARAMETERIZED_SURFACE_RE =
  /(?:\?[A-Za-z0-9_-]{1,32}=|<form\b|<input\b|openapi|swagger|\/graphql\b|\/api\/v?\d|wp-json|wp-admin|django|glpi)/i;

const SUBDOMAIN_SOURCE_SET = new Set([
  "subfinder",
  "amass",
  "bbot",
  "assetfinder",
  "ct-union",
  "dns-convention",
  "gau",
  "waymore",
  "tlsx",
  "baddns",
]);

const CVE_RESULT_RE = /\bCVE-\d{4}-\d{4,}\b/gi;

const MISSING_CMD_PATTERNS: readonly RegExp[] = [
  /(?:^|[\n\r]|:\s*|\/\s*)([a-zA-Z0-9][a-zA-Z0-9._+-]{1,48}):\s*(?:command not found|not found)\b/g,
  /\bspawn\s+([a-zA-Z0-9][a-zA-Z0-9._+-]{1,48})\s+ENOENT\b/g,
  /\berror:\s*([a-zA-Z0-9][a-zA-Z0-9._+-]{1,48})\s+not found\b/gi,
];

const MISSING_CMD_IGNORE = new Set([
  "sh", "bash", "zsh", "dash", "cmd", "true", "false", "test", "line",
  "file", "dir", "path", "host", "page", "route", "url", "http", "404",
  "error", "not", "tool", "binary", "command", "package", "module",
]);

interface ObservationLike {
  tool: string;
  hash: string;
  rawHash?: string | null;
  success: boolean;
  timestamp: string;
  input?: unknown;
  output?: string;
}

/**
 * Build the investigation state from the observation stream, the task tree
 * and the declared hypotheses/coverage.  Pure: the host passes what it read.
 */
export function assembleInvestigation(opts: {
  observations: readonly ObservationLike[];
  missionObservations?: readonly ObservationLike[];
  tasks: readonly {
    title?: string;
    parentId?: string;
    status: string;
    evidence?: string[];
    updatedAt: string;
  }[];
  hypotheses: readonly Hypothesis[];
  findings?: readonly {
    id: string;
    title: string;
    severity?: string;
    status?: string;
  }[];
  entities?: readonly {
    type: string;
    key: string;
    label?: string;
  }[];
  missionBoundaries?: readonly string[];
  coverage: ReturnType<CoverageMap["summary"]>;
  nowMs: number;
  entityCount?: number;
  missionOpenStage?: string;
  availableMcpServers?: readonly string[];
  historicalTools?: readonly string[];
  historicalCveInputs?: readonly string[];
}): InvestigationState {
  const signalObs =
    opts.missionObservations && opts.missionObservations.length > 0
      ? opts.missionObservations
      : opts.observations;
  const calls: ToolCall[] = opts.observations.map((o) => {
    const base: ToolCall = {
      tool: o.tool,
      outputHash: o.rawHash || o.hash,
      success: o.success,
      timestamp: o.timestamp,
      ...(o.input !== undefined ? { input: o.input } : {}),
    };
    if (o.tool === "cyber_process" && !isNonReadProcessAction(base)) {
      const resolved = executedToolName(o);
      if (resolved && resolved !== "cyber_process" && resolved !== "bash" && resolved !== "sh") {
        base.tool = resolved;
      } else {
        const alt = allExecutedTools(o).find(
          (t) => t && t !== "cyber_process" && t !== "bash" && t !== "sh",
        );
        if (alt) base.tool = alt;
      }
    }
    return base;
  });
  const openTaskCount = opts.tasks.filter(
    (t) => t.status === "pending" || t.status === "in-progress",
  ).length;
  const completedRecently = opts.tasks.filter(
    (t) =>
      t.status === "completed" &&
      opts.nowMs - Date.parse(t.updatedAt) <= NO_PROGRESS_MINUTES * 60 * 1000,
  ).length;
  const completedWithEvidence = opts.tasks.filter(
    (t) => t.status === "completed" && (t.evidence?.length ?? 0) > 0,
  ).length;
  const subtaskLabels = [
    ...new Set(
      opts.tasks
        .filter(
          (t) =>
            Boolean(t.parentId) &&
            (t.status === "pending" || t.status === "in-progress") &&
            typeof t.title === "string" &&
            t.title.trim().length > 0,
        )
        .map((t) => String(t.title).trim()),
    ),
  ];
  const stagnation = detectStagnation(
    calls,
    openTaskCount,
    completedRecently,
    opts.nowMs,
  );
  // Count consecutive exploit-tool failures at the tail of observations, skipping
  // non-terminal async cyber_process launches/polls whose outcome is not yet known.
  let consecutiveExploitFailures = 0;
  for (let i = opts.observations.length - 1; i >= 0; i--) {
    const obs = opts.observations[i];
    if (isNonTerminalProcessObs(obs)) continue;
    const resolved = executedToolName(obs);
    const allResolved = allExecutedTools(obs);
    const sandboxTools = extractExecuteSandboxTools(obs);
    if (
      (isExploitTool(obs.tool) ||
        isExploitTool(resolved) ||
        allResolved.some((t) => isExploitTool(t)) ||
        sandboxTools.some((t) => isExploitTool(t))) &&
      !obs.success
    ) {
      consecutiveExploitFailures++;
    } else {
      break;
    }
  }

  const toolSet = new Set<string>();
  const recentTools: string[] = [];
  for (const o of opts.observations) {
    toolSet.add(o.tool);
    if (isNonTerminalProcessObs(o)) continue;
    const resolved = executedToolName(o);
    if (resolved) toolSet.add(resolved);
    for (const t of allExecutedTools(o)) toolSet.add(t);
    const sandboxTools = extractExecuteSandboxTools(o);
    for (const t of sandboxTools) {
      toolSet.add(t);
      recentTools.push(t);
    }
    if (!sandboxTools.length) {
      recentTools.push(resolved && resolved !== o.tool ? resolved : o.tool);
    }
  }
  if (signalObs !== opts.observations) {
    for (const o of signalObs) {
      toolSet.add(o.tool);
      if (isNonTerminalProcessObs(o)) continue;
      const resolved = executedToolName(o);
      if (resolved) toolSet.add(resolved);
      for (const t of allExecutedTools(o)) toolSet.add(t);
      for (const t of extractExecuteSandboxTools(o)) toolSet.add(t);
    }
  }
  for (const t of opts.historicalTools ?? []) {
    if (typeof t === "string" && t.trim()) toolSet.add(t.trim());
  }

  // Mission-wide signal extraction
  const skillsLoaded = new Set<string>();
  const queriedTechs = new Set<string>();
  const detectedTechMap = new Map<string, string>();
  const cveLeads = new Set<string>();
  let firstCveLeadMs = Number.POSITIVE_INFINITY;
  let hasPostCveFollowUp = false;
  const subdomainSources = new Set<string>();
  const paymentSamples = new Set<string>();
  const missingToolsSet = new Set<string>();
  let hasPaymentMutationProbe = false;
  let hasParameterizedSurface = false;
  let hasXssValidation = false;
  let hasSqliValidation = false;

  if (opts.historicalCveInputs?.length) {
    toolSet.add("cyber_cve");
    for (const rawCveIn of opts.historicalCveInputs) {
      if (typeof rawCveIn !== "string" || !rawCveIn.trim()) continue;
      let parsed: Record<string, unknown> | undefined;
      try {
        const obj = JSON.parse(rawCveIn);
        if (obj && typeof obj === "object" && !Array.isArray(obj)) {
          parsed = obj as Record<string, unknown>;
        }
      } catch {
        /* Ignore non-JSON historical CVE input. */
      }
      if (!parsed) continue;
      for (const field of ["technology", "query", "package", "cve"]) {
        const val = parsed[field];
        if (typeof val === "string" && val.trim()) {
          queriedTechs.add(val.trim().toLowerCase());
        }
      }
    }
  }

  for (const t of toolSet) {
    const low = t.toLowerCase();
    if (SUBDOMAIN_SOURCE_SET.has(low)) subdomainSources.add(low);
    if (/(?:^|__)maltego(?:__|[._])/i.test(t)) subdomainSources.add("maltego");
    if (low === "dalfox" || low === "xsstrike") hasXssValidation = true;
    if (low === "sqlmap" || low === "nosqlmap") hasSqliValidation = true;
  }

  for (const o of signalObs) {
    const inpObj =
      o.input && typeof o.input === "object"
        ? (o.input as Record<string, unknown>)
        : undefined;
    const inpText =
      typeof o.input === "string"
        ? o.input
        : inpObj
          ? JSON.stringify(inpObj)
          : "";
    const outText = typeof o.output === "string" ? o.output : "";
    const obsMs = Date.parse(o.timestamp);

    if (o.tool === "skill") {
      const sid = String(inpObj?.id ?? inpObj?.name ?? "").trim().toLowerCase();
      if (sid) {
        skillsLoaded.add(sid);
        if (sid === "harness-xss") hasXssValidation = true;
        if (sid === "harness-sqli") hasSqliValidation = true;
        if (sid === "harness-component-cve" && obsMs >= firstCveLeadMs) {
          hasPostCveFollowUp = true;
        }
      }
      continue;
    }

    if (o.tool === "cyber_cve") {
      for (const field of ["technology", "query", "package", "cve"]) {
        const val = inpObj?.[field];
        if (typeof val === "string" && val.trim()) {
          queriedTechs.add(val.trim().toLowerCase());
        }
      }
      if (o.success && (/"results"\s*:\s*\[\s*\{/.test(outText) || /"vulnerabilities"\s*:\s*\[\s*\{/.test(outText))) {
        for (const m of outText.slice(0, 6000).matchAll(CVE_RESULT_RE)) {
          if (cveLeads.size < 6) cveLeads.add(m[0].toUpperCase());
        }
        if (Number.isFinite(obsMs) && obsMs < firstCveLeadMs) {
          firstCveLeadMs = obsMs;
        }
      }
      continue;
    }

    if (o.tool === "webfetch" && /crt\.sh|certspotter/i.test(inpText)) {
      subdomainSources.add("ct-logs");
    }

    const obsTools = [
      executedToolName(o),
      ...allExecutedTools(o),
      ...extractExecuteSandboxTools(o),
    ];
    if (o.tool === "cyber_toolbox" && o.success && inpObj?.action === "ensure") {
      try {
        const ensureOut = JSON.parse(outText);
        if (Array.isArray(ensureOut)) {
          for (const item of ensureOut) {
            if (item?.installed && typeof item?.name === "string") {
              missingToolsSet.delete(item.name.toLowerCase());
            }
          }
        }
      } catch {
        /* Ignore non-JSON cyber_toolbox output. */
      }
    }
    if (o.success && (o.tool === "cyber_process" || o.tool === "shell" || o.tool === "bash" || o.tool === "execute")) {
      for (const t of obsTools) {
        missingToolsSet.delete(t.toLowerCase());
      }
    }
    if (
      (o.tool === "cyber_process" || o.tool === "shell" || o.tool === "bash") &&
      outText &&
      !isNonTerminalProcessObs(o) &&
      (!o.success || /command not found|ENOENT|exitCode":\s*127\b/i.test(outText))
    ) {
      const scanErr = outText.slice(0, 3000);
      for (const re of MISSING_CMD_PATTERNS) {
        re.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = re.exec(scanErr)) !== null) {
          const candidate = m[1].trim().toLowerCase();
          if (
            candidate.length >= 2 &&
            !MISSING_CMD_IGNORE.has(candidate) &&
            !/^\d+$/.test(candidate)
          ) {
            missingToolsSet.add(candidate);
          }
        }
      }
    }
    if (
      Number.isFinite(obsMs) &&
      obsMs >= firstCveLeadMs &&
      obsTools.some((t) => t === "poc-script" || t === "nuclei")
    ) {
      hasPostCveFollowUp = true;
    }

    if (/XSSCANARY/i.test(inpText)) hasXssValidation = true;
    if (/\b(?:union\s+select|sleep\(|pg_sleep|waitfor\s+delay)\b/i.test(inpText)) {
      hasSqliValidation = true;
    }

    const skipTechScan =
      o.tool === "cyber_finding" ||
      o.tool === "cyber_report" ||
      o.tool === "cyber_tasks" ||
      o.tool === "cyber_investigation" ||
      o.tool === "cyber_cve";

    if (!skipTechScan && outText) {
      const scanOut = outText.slice(0, 4000);
      for (const tv of extractTechVersions(scanOut)) {
        const key = tv.toLowerCase();
        if (!detectedTechMap.has(key) && detectedTechMap.size < 12) {
          detectedTechMap.set(key, tv);
        }
      }
      if (PARAMETERIZED_SURFACE_RE.test(scanOut) || PARAMETERIZED_SURFACE_RE.test(inpText.slice(0, 1000))) {
        hasParameterizedSurface = true;
      }
      const payMatch = PAYMENT_SURFACE_RE.exec(inpText.slice(0, 800)) ?? PAYMENT_SURFACE_RE.exec(scanOut.slice(0, 1200));
      if (payMatch && paymentSamples.size < 4) {
        paymentSamples.add(payMatch[0].toLowerCase());
      }
      if (
        PAYMENT_SURFACE_RE.test(inpText) &&
        (/-X\s*(?:POST|PUT|PATCH)\b|repeater_send_request|intruder_start_attack|poc-script/i.test(
          inpText,
        ) ||
          obsTools.includes("poc-script"))
      ) {
        hasPaymentMutationProbe = true;
      }
    }
  }

  let hasDomainEntity = false;
  let resolvedHostCount = 0;
  let probedHostCount = 0;
  for (const ent of opts.entities ?? []) {
    const etype = String(ent.type ?? "").toLowerCase();
    const ekey = String(ent.key ?? "").trim();
    const elabel = String(ent.label ?? "").trim();
    const combined = `${ekey} ${elabel}`;
    if (etype === "domain") hasDomainEntity = true;
    if (etype === "host") resolvedHostCount += 1;
    if (etype === "url") probedHostCount += 1;
    if (etype === "technology" || etype === "service") {
      for (const tv of extractTechVersions(combined, { structuredEntity: true })) {
        const key = tv.toLowerCase();
        if (!detectedTechMap.has(key) && detectedTechMap.size < 12) {
          detectedTechMap.set(key, tv);
        }
      }
    }
    if (PAYMENT_SURFACE_RE.test(combined) && paymentSamples.size < 4) {
      paymentSamples.add(ekey || elabel.slice(0, 40));
    }
    if (PARAMETERIZED_SURFACE_RE.test(combined)) {
      hasParameterizedSurface = true;
    }
  }

  for (const t of opts.tasks) {
    const title = typeof t.title === "string" ? t.title : "";
    if (PAYMENT_SURFACE_RE.test(title) && paymentSamples.size < 4) {
      paymentSamples.add(title.slice(0, 48));
    }
  }

  for (const h of opts.hypotheses) {
    if (/\b(?:xss|cross[- ]?site|reflected|dom[- ]?sink)\b/i.test(h.text)) {
      hasXssValidation = true;
    }
    if (/\b(?:sqli|sql[- ]?inject|nosql|boolean[- ]?blind|time[- ]?based)\b/i.test(h.text)) {
      hasSqliValidation = true;
    }
    if (
      cveLeads.size > 0 &&
      (/\b(?:cve-\d{4}-\d{4,}|advisory|backport|sandbox|lab|patch)\b/i.test(h.text) ||
        [...cveLeads].some((id) => h.text.toUpperCase().includes(id)))
    ) {
      hasPostCveFollowUp = true;
    }
  }

  const detectedTechnologies = [...detectedTechMap.values()].filter((label) => {
    const base = label.split(/\s+/)[0]?.toLowerCase() ?? "";
    for (const q of queriedTechs) {
      if (q === base || q.includes(base) || base.includes(q)) return false;
    }
    return true;
  });

  const unverifiedCveLeads = hasPostCveFollowUp ? [] : [...cveLeads];

  const hasBusinessLogicHyp = opts.hypotheses.some(
    (h) =>
      PAYMENT_TEST_HYP_RE.test(h.text) &&
      (h.state === "testing" || h.state === "confirmed" || h.state === "refuted"),
  );
  const hasPaymentSurface =
    paymentSamples.size > 0 &&
    !hasBusinessLogicHyp &&
    !(skillsLoaded.has("harness-business-logic") && hasPaymentMutationProbe);

  const missingInputValidationClasses: string[] = [];
  if (hasParameterizedSurface) {
    if (!hasXssValidation) {
      missingInputValidationClasses.push(
        "XSS / reflection & DOM context (harness-xss, dalfox)",
      );
    }
    if (!hasSqliValidation) {
      missingInputValidationClasses.push(
        "SQLi / NoSQLi differential (harness-sqli, sqlmap)",
      );
    }
  }

  const hasApexScope =
    hasDomainEntity ||
    subdomainSources.size > 0 ||
    (opts.missionBoundaries ?? []).some((b) =>
      /\*\.[a-z0-9.-]+\.[a-z]{2,}/i.test(String(b ?? "")),
    );

  const INVALID_FINDING_STATUSES = new Set([
    "disproven",
    "rejected",
    "duplicate",
    "false-positive",
    "closed-false-positive",
  ]);
  const activeFindings = (opts.findings ?? []).filter(
    (f) => !INVALID_FINDING_STATUSES.has(String(f.status ?? "").toLowerCase()),
  );
  const confirmedHypTexts = new Set(
    opts.hypotheses
      .filter((h) => h.state === "confirmed")
      .map((h) => h.text.trim().toLowerCase()),
  );
  const confirmedFindingTitles = activeFindings
    .map((f) => f.title)
    .filter((t) => typeof t === "string" && t.trim().length > 0);
  const extraFindings = confirmedFindingTitles.filter(
    (t) => !confirmedHypTexts.has(t.trim().toLowerCase()),
  );
  const confirmedFindingsCount =
    confirmedHypTexts.size + extraFindings.length;

  return {
    hypotheses: opts.hypotheses,
    stagnation,
    coverage: opts.coverage,
    completedWithEvidence,
    observationCount: Math.max(opts.observations.length, signalObs.length),
    toolsUsed: [...toolSet],
    recentTools,
    ...(subtaskLabels.length ? { subtaskLabels } : {}),
    ...(confirmedFindingTitles.length ? { confirmedFindingTitles } : {}),
    ...(confirmedFindingsCount > 0 ? { confirmedFindingsCount } : {}),
    ...(opts.entityCount !== undefined ? { entityCount: opts.entityCount } : {}),
    ...(opts.missionOpenStage ? { missionOpenStage: opts.missionOpenStage } : {}),
    ...(opts.availableMcpServers?.length
      ? { availableMcpServers: opts.availableMcpServers }
      : {}),
    ...(detectedTechnologies.length ? { detectedTechnologies } : {}),
    ...(unverifiedCveLeads.length ? { unverifiedCveLeads } : {}),
    ...(hasPaymentSurface
      ? {
          hasPaymentSurface: true,
          paymentSurfaceSamples: [...paymentSamples],
        }
      : {}),
    ...(hasParameterizedSurface ? { hasParameterizedSurface: true } : {}),
    ...(missingInputValidationClasses.length
      ? { missingInputValidationClasses }
      : {}),
    ...(hasApexScope ? { hasApexScope: true } : {}),
    ...(subdomainSources.size
      ? { subdomainSourcesUsed: [...subdomainSources] }
      : {}),
    ...(resolvedHostCount > 0 ? { resolvedHostCount } : {}),
    ...(probedHostCount > 0 ? { probedHostCount } : {}),
    ...(missingToolsSet.size ? { missingTools: [...missingToolsSet].slice(0, 6) } : {}),
    consecutiveExploitFailures,
  };
}
