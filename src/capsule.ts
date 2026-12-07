/**
 * The state a session finds when it comes back.
 *
 * A capsule carries the running step list and the observations that close it.
 * It is not a narration: a task that cannot justify itself is left out, so a
 * later session finds the exact state or nothing at all.
 *
 * The rules are the same on every host: a blocked task without a reason is
 * dropped, because the reason is what makes a block auditable, and a
 * completed task without evidence is dropped, because a task closed without
 * proof is a claim, not a fact.
 */
import type { KnowledgeStore } from "./store";
import type { Task, TaskStore } from "./tasks";
import { CONCLUSION_THRESHOLD } from "./investigation";
import { configuredMaxParallel } from "./types";
import { json } from "./util";

export type CapsuleTaskStatus =
  | "pending"
  | "in-progress"
  | "completed"
  | "blocked";

export interface CapsuleTask {
  id: string;
  title: string;
  status: CapsuleTaskStatus;
  dependsOn: string[];
  parentId?: string;
  reason?: string;
  evidence?: string[];
}

export interface CapsuleFinding {
  id: string;
  title: string;
  severity: string;
  status: string;
}

export interface CapsuleEntityGroup {
  type: string;
  count: number;
  sample: string[];
}

export interface CapsuleObservation {
  id: string;
  tool: string;
  success: boolean;
  timestamp: string;
  output: string;
}

export interface Capsule {
  scope: string;
  sessionID: string;
  tasks: CapsuleTask[];
  open: number;
  blocked: number;
  observations: CapsuleObservation[];
  /** The engagement the scope is in, if there is one. */
  mission?: {
    id: string;
    title: string;
    boundaries: string;
    state: string;
    createdAt?: string;
    isolated?: boolean;
    /** Present when the operator closed the engagement before its stages ran. */
    closed?: { reason: string; timestamp: string };
    stages: { id: string; state: string }[];
  };
  workflow?: {
    /** Newest first: `reports[0]` is the current snapshot. */
    reports: { id: string; reviewed: number }[];
    restitutions: { reportId?: string }[];
    capitalizations: unknown[];
    cleanup: { id: string; status: string }[];
    cleanupPolicy: string;
  };
  /** The actions that wait for the operator. */
  approvals?: { id: string; action: string; justification: string }[];
  /** The commands the harness still owns. */
  processes?: { id: string; command: string; status: string }[];
  /** What was read and found, that a later session may need. */
  references?: { kind: string; id: string; hash: string }[];
  /** The investigation arbiter's reading of the declared work. */
  investigation?: {
    /** Surfaces declared but never tested nor blocked. */
    untested: number;
    /** Hypotheses left untouched past the stale window. */
    staleHypotheses: number;
    /** Addressed coverage (tested + blocked), or null when nothing declared. */
    coveragePct: number | null;
  };
  /** Findings recorded on the active mission, carried across sessions. */
  findings?: CapsuleFinding[];
  /** Entity inventory summary across the scope. */
  entities?: CapsuleEntityGroup[];
  /** Independent tasks ready to delegate to specialized subagents in parallel. */
  delegation?: {
    maxParallel: number;
    ready: { id: string; title: string }[];
  };
}

const MAX_TITLE = 200;
const MAX_REASON = 400;
const MAX_EVIDENCE = 20;
const MAX_OBSERVATIONS = 20;
const MAX_OUTPUT = 600;

/** How many recently completed tasks travel in the compact text. */
const MAX_COMPLETED_IN_TEXT = 5;

const identifier = (value: unknown): value is string =>
  typeof value === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$/.test(value);

/**
 * One task, or nothing.
 *
 * The filter is the discipline: a block without a reason and a closure
 * without evidence do not travel.
 */
export function capsuleTask(input: {
  id: unknown;
  title: unknown;
  status: unknown;
  dependsOn?: unknown;
  parentId?: unknown;
  reason?: unknown;
  evidence?: unknown;
}): CapsuleTask | undefined {
  if (!identifier(input.id)) return undefined;
  if (typeof input.title !== "string" || !input.title.trim()) return undefined;
  if (
    !["pending", "in-progress", "completed", "blocked"].includes(
      String(input.status),
    )
  )
    return undefined;
  const dependsOn = Array.isArray(input.dependsOn)
    ? [...new Set(input.dependsOn.filter((d) => identifier(d)))].slice(0, 10)
    : [];
  const parentId = identifier(input.parentId) ? input.parentId : undefined;
  const status = input.status as CapsuleTaskStatus;
  if (status === "blocked") {
    if (typeof input.reason !== "string" || !input.reason.trim())
      return undefined;
    return {
      id: input.id,
      title: input.title.slice(0, MAX_TITLE),
      status,
      dependsOn,
      ...(parentId ? { parentId } : {}),
      reason: input.reason.slice(0, MAX_REASON),
    };
  }
  const evidence = Array.isArray(input.evidence)
    ? [...new Set(input.evidence.filter((e) => identifier(e)))].slice(
        0,
        MAX_EVIDENCE,
      )
    : [];
  if (status === "completed" && !evidence.length) return undefined;
  return {
    id: input.id,
    title: input.title.slice(0, MAX_TITLE),
    status,
    dependsOn,
    ...(parentId ? { parentId } : {}),
    ...(evidence.length ? { evidence } : {}),
  };
}

/** The task list, filtered by the rules of the capsule. */
export function capsuleTasks(tasks: readonly Task[]): CapsuleTask[] {
  return tasks
    .map((task) =>
      capsuleTask({
        id: task.id,
        title: task.title,
        status: task.status,
        dependsOn: task.dependsOn,
        parentId: task.parentId,
        reason: task.reason,
        evidence: task.evidence,
      }),
    )
    .filter((task): task is CapsuleTask => task !== undefined);
}

/**
 * The state of a scope, for a session that resumes.
 *
 * The proofs of the closed tasks travel with it, so the resumed session can
 * check a claim instead of trusting it. A closed task whose proof cannot be
 * resolved does not travel either: a claim nobody can check is not a state.
 */
export function capsule(
  taskStore: TaskStore,
  knowledge: KnowledgeStore,
  scope: string,
  sessionID: string,
  options: {
    observations?: number;
    mission?: Capsule["mission"];
    workflow?: Capsule["workflow"];
    approvals?: Capsule["approvals"];
    processes?: Capsule["processes"];
    references?: Capsule["references"];
    investigation?: Capsule["investigation"];
    findings?: CapsuleFinding[];
    entities?: CapsuleEntityGroup[];
    maxParallel?: number;
    missionSessionIds?: string[];
    unboundTasksOnly?: boolean;
  } = {},
): Capsule {
  const missionId = options.mission?.id;
  const taskMissionId = missionId ?? (options.unboundTasksOnly ? null : undefined);
  const missionCutoff =
    options.mission?.isolated && options.mission.createdAt
      ? Date.parse(options.mission.createdAt)
      : Number.NaN;
  const scopedTasks = taskStore.list(scope, taskMissionId);
  const wanted = [
    ...new Set(
      scopedTasks.flatMap((task) =>
        Array.isArray(task.evidence) ? task.evidence : [],
      ),
    ),
  ];
  const proofs = new Map<string, CapsuleObservation>();
  for (const id of wanted) {
    try {
      const [item] = knowledge.evidence(scope, [id]);
      if (!item) continue;
      proofs.set(item.id, {
        id: item.id,
        tool: item.tool,
        success: item.success,
        timestamp: item.timestamp,
        output: item.output.slice(0, MAX_OUTPUT),
      });
    } catch {
      /* A proof that is gone proves nothing. */
    }
  }
  const tasks = scopedTasks
    .map(
      (task) =>
        capsuleTask(task) ?? {
          id: task.id,
          title: task.title,
          status: "blocked" as const,
          dependsOn: task.dependsOn,
          ...(task.parentId ? { parentId: task.parentId } : {}),
          reason:
            "Stored task cannot justify its state; repair it before closure",
        },
    )
    .map((task) => {
      if (task.status !== "completed" || !task.evidence) return task;
      const evidence = task.evidence.filter((id) => proofs.has(id));
      if (
        evidence.length !== task.evidence.length ||
        evidence.some((id) => !proofs.get(id)?.success)
      )
        return {
          ...task,
          status: "blocked" as const,
          reason: "Completion evidence is missing or unsuccessful",
        };
      if (
        Number.isFinite(missionCutoff) &&
        evidence.some((id) => {
          const ts = Date.parse(proofs.get(id)?.timestamp ?? "");
          return !Number.isFinite(ts) || ts < missionCutoff;
        })
      )
        return {
          ...task,
          status: "blocked" as const,
          reason: "Completion evidence predates the active mission",
        };
      return { ...task, evidence };
    })
    .filter((task): task is CapsuleTask => task !== undefined);
  let recent: CapsuleObservation[] = [];
  const obsLimit = options.observations ?? MAX_OBSERVATIONS;
  try {
    recent = knowledge
      .observationsForSession(sessionID, scope, obsLimit)
      .filter((item) => {
        if (!Number.isFinite(missionCutoff)) return true;
        const ts = Date.parse(item.timestamp ?? "");
        return Number.isFinite(ts) && ts >= missionCutoff;
      })
      .map((item) => ({
        id: item.id,
        tool: item.tool,
        success: item.success,
        timestamp: item.timestamp,
        output: item.output.slice(0, MAX_OUTPUT),
      }));
  } catch {
    /* A session that has no row yet has no observation. */
  }
  // When resuming in a brand-new session of the same scope with active work
  // (tasks, mission, findings, entities, approvals, processes, or references),
  // carry over the most recent verified observations from earlier sessions.
  const hasScopeWork = Boolean(
    tasks.length ||
      options.mission ||
      options.findings?.length ||
      options.entities?.length ||
      options.approvals?.length ||
      options.processes?.length ||
      options.references?.length,
  );
  const allowedSessionSet = Array.isArray(options.missionSessionIds) && options.missionSessionIds.length
    ? new Set(options.missionSessionIds)
    : undefined;
  if (
    !recent.length &&
    hasScopeWork &&
    typeof (knowledge as { observationsForScope?: unknown }).observationsForScope ===
      "function"
  ) {
    try {
      recent = knowledge
        .observationsForScope(scope, Math.min(obsLimit, 10))
        .filter((item) => {
          if (allowedSessionSet && !allowedSessionSet.has(item.sessionId)) return false;
          if (!Number.isFinite(missionCutoff)) return true;
          const ts = Date.parse(item.timestamp ?? "");
          return Number.isFinite(ts) && ts >= missionCutoff;
        })
        .map((item) => ({
          id: item.id,
          tool: item.tool,
          success: item.success,
          timestamp: item.timestamp,
          output: item.output.slice(0, MAX_OUTPUT),
        }));
    } catch {
      /* An empty scope has no prior observations. */
    }
  }
  const proofList = [...proofs.values()].filter((item) => {
    if (!Number.isFinite(missionCutoff)) return true;
    const ts = Date.parse(item.timestamp ?? "");
    return Number.isFinite(ts) && ts >= missionCutoff;
  });
  const mergedObservations = new Map<string, CapsuleObservation>();
  for (const item of proofList) mergedObservations.set(item.id, item);
  for (const item of recent) {
    mergedObservations.delete(item.id);
    mergedObservations.set(item.id, item);
  }
  const maxParallel = options.maxParallel ?? configuredMaxParallel();
  let delegation: Capsule["delegation"];
  if (
    maxParallel >= 2 &&
    typeof (taskStore as { delegable?: unknown }).delegable === "function"
  ) {
    try {
      const blockedIds = new Set(
        tasks.filter((t) => t.status === "blocked").map((t) => t.id),
      );
      const ready = taskStore
        .delegable(scope, taskMissionId)
        .filter((t) => !blockedIds.has(t.id));
      if (ready.length >= 2) {
        delegation = {
          maxParallel,
          ready: ready.slice(0, maxParallel).map((t) => ({
            id: t.id,
            title: t.title.slice(0, 120),
          })),
        };
      }
    } catch {
      /* Delegation hints are advisory; do not hold the capsule. */
    }
  }
  return {
    scope,
    sessionID,
    tasks,
    open: tasks.filter((task) => task.status !== "completed").length,
    blocked: tasks.filter((task) => task.status === "blocked").length,
    observations: [...mergedObservations.values()].slice(-MAX_OBSERVATIONS * 2),
    ...(options.mission ? { mission: options.mission } : {}),
    ...(options.workflow ? { workflow: options.workflow } : {}),
    ...(options.approvals?.length ? { approvals: options.approvals } : {}),
    ...(options.processes?.length ? { processes: options.processes } : {}),
    ...(options.references?.length ? { references: options.references } : {}),
    ...(options.investigation ? { investigation: options.investigation } : {}),
    ...(options.findings?.length ? { findings: options.findings } : {}),
    ...(options.entities?.length ? { entities: options.entities } : {}),
    ...(delegation ? { delegation } : {}),
  };
}

/** The capsule as the text a host injects. */
export function capsuleText(value: Capsule): string {
  if (
    !value.tasks.length &&
    !value.observations.length &&
    !value.mission &&
    !value.approvals?.length &&
    !value.processes?.length &&
    !value.references?.length &&
    !value.findings?.length &&
    !value.entities?.length
  )
    return "";
  return compactCapsuleText(value);
}

/**
 * The raw JSON capsule, for hosts that consume it programmatically.
 *
 * Tests and the closing gate still read the full Capsule object; this is only
 * for callers that need the wire format.
 */
export function capsuleJson(value: Capsule): string {
  return [
    "Continuity. This is the state of the work, not a report about it: the running step list, and the observations that close it.",
    "",
    json(value),
  ].join("\n");
}

// ---------------------------------------------------------------------------
// Compact text — what the model actually sees
// ---------------------------------------------------------------------------

function taskLine(task: CapsuleTask, depth = 0): string {
  const tag =
    task.status === "blocked" ? `blocked: ${task.reason ?? "?"}` : task.status;
  return `${"  ".repeat(depth + 1)}[${tag}] (${task.id}) ${task.title.slice(0, 120)}`;
}

function renderTaskTreeLines(tasks: readonly CapsuleTask[]): string[] {
  const open = tasks.filter((t) => t.status !== "completed");
  const completed = tasks.filter((t) => t.status === "completed");
  const byId = new Map<string, CapsuleTask>();
  for (const t of tasks) byId.set(t.id, t);
  const children = new Map<string, CapsuleTask[]>();
  for (const t of tasks) {
    if (!t.parentId || !byId.has(t.parentId)) continue;
    let bucket = children.get(t.parentId);
    if (!bucket) {
      bucket = [];
      children.set(t.parentId, bucket);
    }
    bucket.push(t);
  }
  const kept = new Set<string>();
  const markWithAncestors = (start: CapsuleTask) => {
    let cursor: CapsuleTask | undefined = start;
    const seen = new Set<string>();
    while (cursor && !seen.has(cursor.id)) {
      seen.add(cursor.id);
      kept.add(cursor.id);
      cursor = cursor.parentId ? byId.get(cursor.parentId) : undefined;
    }
  };
  for (const t of open) markWithAncestors(t);
  for (const t of completed.slice(-MAX_COMPLETED_IN_TEXT)) markWithAncestors(t);

  const lines: string[] = [
    `Steps: ${tasks.length} total, ${open.length} open/blocked, ${completed.length} completed`,
  ];
  const hiddenCompleted = completed.filter((t) => !kept.has(t.id)).length;
  const visited = new Set<string>();
  const walk = (node: CapsuleTask, depth: number) => {
    if (!kept.has(node.id) || visited.has(node.id) || depth > 6) return;
    visited.add(node.id);
    lines.push(taskLine(node, depth));
    for (const child of children.get(node.id) ?? []) walk(child, depth + 1);
  };
  for (const t of tasks) {
    if (!t.parentId || !byId.has(t.parentId)) walk(t, 0);
  }
  for (const t of tasks) {
    if (kept.has(t.id) && !visited.has(t.id)) walk(t, 0);
  }
  if (hiddenCompleted > 0)
    lines.push(`  ... ${hiddenCompleted} earlier completed steps omitted`);
  lines.push(
    "  Tree actions: cyber_tasks add (parent=<id> to deepen each branch with concrete endpoints/vectors), start/complete/block (id), assets, coverage, export -> couverture.md + couverture.ctd",
  );
  return lines;
}

function observationLine(obs: CapsuleObservation): string {
  const ok = obs.success ? "ok" : "FAIL";
  return `  ${obs.id} ${obs.tool} ${ok}`;
}

function compactCapsuleText(value: Capsule): string {
  const lines: string[] = [
    "Continuity. Running state — act on open/blocked steps, not on completed ones.",
  ];

  // ---- mission (if any) ----
  if (value.mission) {
    const m = value.mission;
    const stages = m.stages
      .filter((s) => !["COMPLETED", "SKIPPED"].includes(s.state))
      .map((s) => `${s.id}(${s.state})`)
      .join(", ");
    lines.push("");
    lines.push(`Mission ${m.id} "${m.title}" [${m.state}]${stages ? ` — open: ${stages}` : ""}`);
    if (m.closed) lines.push(`  closed: ${m.closed.reason}`);
    else lines.push("  New target from the operator? Call cyber_mission action=create FIRST (before any capture or tool call) to switch active mission cleanly without losing this one or saving artifacts into the previous client's folder.");
  }

  // ---- hierarchical CherryTree-compatible task tree ----
  if (value.tasks.length) {
    lines.push("");
    lines.push(...renderTaskTreeLines(value.tasks));
  } else if (
    value.mission ||
    value.observations.length > 0 ||
    (value.entities?.length ?? 0) > 0
  ) {
    lines.push("");
    lines.push(
      "Task tree: empty — seed a CherryTree-style coverage tree with cyber_tasks (assets, coverage profile=web|ad|mobile|cloud|binary|deep|harness|gaps, or add with parent); couverture.md + couverture.ctd auto-sync on updates.",
    );
  }

  // ---- parallel subagent delegation for independent branches ----
  if (value.delegation && value.delegation.ready.length >= 2) {
    lines.push("");
    lines.push(
      `Parallel delegation (up to ${value.delegation.maxParallel} specialized subagents):`,
    );
    lines.push(
      `  ${value.delegation.ready.length} independent branch(es) ready — dispatch 1 domain + 1 skill + 1 branch per subagent; keep the main agent as coordinator for cyber_tasks/cyber_finding (use a separate subagent session for cyber_finding verify):`,
    );
    for (const item of value.delegation.ready) {
      lines.push(`  - (${item.id}) ${item.title.slice(0, 120)}`);
    }
  }

  // ---- findings carried across sessions ----
  if (value.findings?.length) {
    lines.push("");
    lines.push(`Findings (${value.findings.length}):`);
    for (const f of value.findings.slice(-8)) {
      lines.push(`  ${f.id} [${f.severity}/${f.status}] ${f.title.slice(0, 100)}`);
    }
  }

  // ---- entity inventory carried across sessions ----
  if (value.entities?.length) {
    lines.push("");
    const parts = value.entities.map((group) =>
      group.sample.length
        ? `${group.type}(${group.count}: ${group.sample.slice(0, 3).join(", ")})`
        : `${group.type}(${group.count})`,
    );
    lines.push(`Known entities: ${parts.join(", ")}`);
  }

  // ---- observations: one line each, no output blobs ----
  if (value.observations.length) {
    lines.push("");
    lines.push(`Recent observations (${value.observations.length}):`);
    for (const obs of value.observations) lines.push(observationLine(obs));
  }

  // ---- approvals ----
  if (value.approvals?.length) {
    lines.push("");
    lines.push("Waiting for operator:");
    for (const a of value.approvals)
      lines.push(`  ${a.id} ${a.action}: ${a.justification.slice(0, 100)}`);
  }

  // ---- processes ----
  if (value.processes?.length) {
    lines.push("");
    lines.push("Owned commands:");
    for (const p of value.processes)
      lines.push(`  ${p.id} [${p.status}] ${p.command.slice(0, 100)}`);
  }

  // ---- references ----
  if (value.references?.length) {
    lines.push("");
    lines.push("References:");
    for (const r of value.references)
      lines.push(`  ${r.id} [${r.kind}] hash=${r.hash}`);
  }

  // ---- investigation summary ----
  if (value.investigation) {
    const inv = value.investigation;
    lines.push("");
    lines.push(`Investigation: ${inv.coveragePct ?? 0}% coverage, ${inv.untested} untested surface(s), ${inv.staleHypotheses} stale hypothesis(es)`);
  }

  return lines.join("\n");
}

export const GATE_MARKER = "Closing gate.";

/**
 * What still stands between the work and a finished report.
 *
 * A model that is asked "are we done?" answers from its own story. The gate
 * answers from the state: an engagement with a stage still open, a step still
 * running, a command the harness still owns, or an action waiting for the
 * operator. Silence means the state records no blocker, not that the operator
 * asked for a summary.
 */
export function closingGate(value: Capsule): string {
  const blockers: string[] = [];
  const mission = value.mission;
  const isClosed = mission?.state === "CLOSED";
  // A closed engagement is over by decision, with its reason in the capsule:
  // its unrun stages, open tasks, unverified findings, cleanups, reports, and
  // investigation coverage are facts about the past, not work still to do.
  if (mission && !isClosed) {
    const pending = mission.stages
      .filter((stage) => !["COMPLETED", "SKIPPED"].includes(stage.state))
      .map((stage) => `${stage.id} (${stage.state})`);
    if (mission.state !== "COMPLETED" && pending.length)
      blockers.push(
        `engagement ${mission.id} is ${mission.state}: ${pending.join(", ")} not closed`,
      );
  }
  if (!isClosed) {
    const running = value.tasks.filter(
      (task) => task.status === "pending" || task.status === "in-progress",
    ).length;
    if (running) blockers.push(`${running} step(s) still open`);
    const blockedCount = Math.max(
      value.blocked ?? 0,
      value.tasks.filter((task) => task.status === "blocked").length,
    );
    if (blockedCount) blockers.push(`${blockedCount} step(s) blocked`);
    const unproven = value.tasks.filter(
      (task) => task.status === "completed" && !task.evidence?.length,
    ).length;
    if (unproven) blockers.push(`${unproven} completed step(s) lack evidence`);
    const unverifiedFindings = (value.findings ?? []).filter(
      (f) => f.status === "unverified",
    ).length;
    if (unverifiedFindings)
      blockers.push(`${unverifiedFindings} finding(s) still unverified`);
  }
  if (value.approvals?.length)
    blockers.push(`${value.approvals.length} action(s) wait for the operator`);
  if (value.processes?.length)
    blockers.push(`${value.processes.length} command(s) still owned`);
  if (!isClosed) {
    const pendingCleanup =
      value.workflow?.cleanup.filter(
        (c) => c.status !== "completed" && c.status !== "superseded",
      ) ?? [];
    if (pendingCleanup.length)
      blockers.push(
        `${pendingCleanup.length} post-restitution cleanup action(s) not verified`,
      );
    // A report that is not reviewed, or an approved report that was never
    // restituted, is the same kind of blocker as an open stage: the work is not
    // done, even when the stage list says otherwise.
    const report = value.workflow?.reports[0];
    if (report && !report.reviewed)
      blockers.push(`report ${report.id} waits for the visual review`);
    if (
      report?.reviewed &&
      !value.workflow?.restitutions.some((r) => r.reportId === report.id)
    )
      blockers.push(`approved report ${report.id} is not restituted`);
  }
  // A lesson that was never recorded is the same kind of gap as a missing
  // restitution: the next mission starts from zero. A closure is a decision
  // not to finish, so it does not owe one. An explicit "none" still counts:
  // the pass happened, there was nothing to keep.
  if (
    mission &&
    mission.state !== "CLOSED" &&
    value.workflow &&
    !value.workflow.capitalizations?.length
  )
    blockers.push(
      `engagement ${mission.id} has no recorded capitalization`,
    );
  // The investigation arbiter blocks a conclusion the same way an open stage
  // does: a declared surface never touched, a hypothesis left stale, or
  // coverage under the threshold is work still standing. A closed engagement
  // is over by decision, so it owes none of this.
  const inv = value.investigation;
  if (inv && (!mission || mission.state !== "CLOSED")) {
    if (inv.untested > 0)
      blockers.push(`${inv.untested} declared surface(s) never tested nor blocked`);
    // Stale hypotheses are advisory, not blockers: a model doing real
    // offensive work should not be forced to stop and do investigation
    // bookkeeping before it can conclude.
    if (inv.coveragePct !== null && inv.coveragePct < CONCLUSION_THRESHOLD)
      blockers.push(
        `investigation coverage is ${inv.coveragePct}%, under the ${CONCLUSION_THRESHOLD}% conclusion threshold`,
      );
  }
  if (!blockers.length) return "";
  return [
    `${GATE_MARKER} The work is not finished:`,
    ...blockers.map((blocker) => `- ${blocker}`),
    "A step closes only against a successful observation. Do not report the mission done while a blocker stands, and do not present a plan as a result.",
  ].join("\n");
}
