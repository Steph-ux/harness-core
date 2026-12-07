/**
 * Shared RPC schema and terminal-safe snapshot helpers for the OpenCode Task Tree TUI.
 *
 * Kept free of host UI/framework imports so `tsc --noEmit` and Node test suites
 * can exercise it directly. Never add JSON Schema `pattern` fields here.
 */
import type { Task, TaskNode, TaskStatus } from "../src/tasks";

export interface TaskTreeSnapshotNode {
  id: string;
  title: string;
  status: TaskStatus;
  depth: number;
  evidenceCount: number;
  reason: string | null;
}

export interface TaskTreeSnapshot {
  version: 1;
  missionId: string | null;
  missionTitle: string | null;
  total: number;
  completed: number;
  inProgress: number;
  blocked: number;
  pending: number;
  mdPath: string | null;
  ctdPath: string | null;
  truncated: number;
  nodes: TaskTreeSnapshotNode[];
  updatedAt: string;
}

export interface TaskTreeExportResult {
  mdPath: string | null;
  ctdPath: string | null;
  error: string | null;
}

const textSchema = { type: "string" } as const;
const nullableTextSchema = { type: ["string", "null"] } as const;
const intSchema = { type: "number" } as const;
const taskRpcInputSchema = {
  type: "object",
  properties: {
    sessionId: nullableTextSchema,
  },
  required: [],
  additionalProperties: false,
} as const;

const nodeSchema = {
  type: "object",
  properties: {
    id: textSchema,
    title: textSchema,
    status: { enum: ["pending", "in-progress", "completed", "blocked"] },
    depth: intSchema,
    evidenceCount: intSchema,
    reason: nullableTextSchema,
  },
  required: ["id", "title", "status", "depth", "evidenceCount", "reason"],
  additionalProperties: false,
} as const;

export const snapshotSchema = {
  type: "object",
  properties: {
    version: { const: 1 },
    missionId: nullableTextSchema,
    missionTitle: nullableTextSchema,
    total: intSchema,
    completed: intSchema,
    inProgress: intSchema,
    blocked: intSchema,
    pending: intSchema,
    mdPath: nullableTextSchema,
    ctdPath: nullableTextSchema,
    truncated: intSchema,
    nodes: { type: "array", items: nodeSchema },
    updatedAt: textSchema,
  },
  required: [
    "version",
    "missionId",
    "missionTitle",
    "total",
    "completed",
    "inProgress",
    "blocked",
    "pending",
    "mdPath",
    "ctdPath",
    "truncated",
    "nodes",
    "updatedAt",
  ],
  additionalProperties: false,
} as const;

export const exportResultSchema = {
  type: "object",
  properties: {
    mdPath: nullableTextSchema,
    ctdPath: nullableTextSchema,
    error: nullableTextSchema,
  },
  required: ["mdPath", "ctdPath", "error"],
  additionalProperties: false,
} as const;

export const TASK_TREE_RPC_DEFINITION = {
  id: "harness-tasks",
  methods: {
    snapshot: { input: taskRpcInputSchema, output: snapshotSchema },
    export: { input: taskRpcInputSchema, output: exportResultSchema },
  },
  events: {},
} as const;

/** Strip ASCII control and bidi override sequences before rendering in a terminal. */
export function sanitizeTerminalText(value: unknown, limit = 120): string {
  return String(value ?? "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "")
    .trim()
    .slice(0, limit);
}

export function buildTaskTreeSnapshot(params: {
  tasks: readonly Task[];
  tree: readonly TaskNode[];
  mission?: { id: string; title: string } | null;
  mdPath?: string | null;
  ctdPath?: string | null;
  maxNodes?: number;
  updatedAt?: string;
}): TaskTreeSnapshot {
  const maxNodes = Math.max(1, params.maxNodes ?? 24);
  const flat: TaskTreeSnapshotNode[] = [];
  const parentIndices: number[] = [];
  const visited = new Set<string>();
  const MAX_TREE_DEPTH = 12;
  const stripParentPrefix = (raw: string, prefix: string): string => {
    if (!prefix) return raw;
    if (raw.startsWith(`${prefix} — `) || raw.startsWith(`${prefix} - `)) {
      return raw.slice(prefix.length + 3).trim() || raw;
    }
    return raw;
  };
  const walk = (
    nodes: readonly TaskNode[],
    depth: number,
    parentIdx = -1,
    parentRawTitle = "",
    parentDisplayTitle = "",
  ) => {
    if (depth > MAX_TREE_DEPTH) return;
    for (const node of nodes) {
      if (!node || typeof node.id !== "string" || visited.has(node.id)) continue;
      visited.add(node.id);
      const rawTitle = sanitizeTerminalText(node.title, 400);
      let displayTitle = rawTitle;
      if (depth > 0) {
        displayTitle = stripParentPrefix(displayTitle, parentRawTitle);
        if (
          displayTitle === rawTitle &&
          parentDisplayTitle &&
          parentDisplayTitle !== parentRawTitle
        ) {
          displayTitle = stripParentPrefix(displayTitle, parentDisplayTitle);
        }
      }
      displayTitle = displayTitle.slice(0, 160);
      const idx = flat.length;
      flat.push({
        id: sanitizeTerminalText(node.id, 128),
        title: displayTitle,
        status: node.status,
        depth,
        evidenceCount: Array.isArray(node.evidence) ? node.evidence.length : 0,
        reason: node.reason ? sanitizeTerminalText(node.reason, 120) : null,
      });
      parentIndices.push(parentIdx);
      if (node.children?.length) {
        walk(node.children, depth + 1, idx, rawTitle, displayTitle);
      }
    }
  };
  walk(params.tree, 0);

  let completed = 0;
  let inProgress = 0;
  let blocked = 0;
  let pending = 0;
  for (const t of params.tasks) {
    if (t.status === "completed") completed += 1;
    else if (t.status === "in-progress") inProgress += 1;
    else if (t.status === "blocked") blocked += 1;
    else pending += 1;
  }

  let kept = flat;
  if (flat.length > maxNodes) {
    const inProgressIndices: number[] = [];
    const pendingIndices: number[] = [];
    const completedIndices: number[] = [];
    const blockedIndices: number[] = [];
    for (let i = 0; i < flat.length; i += 1) {
      const st = flat[i].status;
      if (st === "in-progress") inProgressIndices.push(i);
      else if (st === "pending") pendingIndices.push(i);
      else if (st === "completed") completedIndices.push(i);
      else blockedIndices.push(i);
    }
    const keptSet = new Set<number>();
    const addBucket = (indices: number[]) => {
      for (const idx of indices) {
        if (keptSet.size >= maxNodes) break;
        const missing: number[] = [];
        for (let cur = idx; cur >= 0; cur = parentIndices[cur]) {
          if (!keptSet.has(cur)) missing.push(cur);
        }
        if (keptSet.size + missing.length <= maxNodes) {
          for (const m of missing) keptSet.add(m);
        }
      }
    };
    addBucket(inProgressIndices);
    addBucket(pendingIndices);
    addBucket(blockedIndices);
    const remainingForDone = maxNodes - keptSet.size;
    if (remainingForDone > 0) {
      addBucket(completedIndices.slice(-remainingForDone));
    }
    kept = flat.filter((_, idx) => keptSet.has(idx));
  }
  return {
    version: 1,
    missionId: params.mission ? sanitizeTerminalText(params.mission.id, 128) : null,
    missionTitle: params.mission ? sanitizeTerminalText(params.mission.title, 100) : null,
    total: params.tasks.length,
    completed,
    inProgress,
    blocked,
    pending,
    mdPath: params.mdPath ?? null,
    ctdPath: params.ctdPath ?? null,
    truncated: Math.max(0, flat.length - kept.length),
    nodes: kept,
    updatedAt: params.updatedAt ?? new Date().toISOString(),
  };
}

export function formatProgressSummary(snapshot: TaskTreeSnapshot): string {
  if (snapshot.total === 0) return "No tasks yet · cyber_tasks";
  const parts = [`${snapshot.completed}/${snapshot.total} done`];
  if (snapshot.inProgress > 0) parts.push(`${snapshot.inProgress} active`);
  if (snapshot.blocked > 0) parts.push(`${snapshot.blocked} blocked`);
  return parts.join(" · ");
}

export function formatSidebarLine(
  node: Pick<TaskTreeSnapshotNode, "title" | "status" | "depth">,
  maxWidth = 34,
): string {
  const icon =
    node.status === "completed"
      ? "✓"
      : node.status === "in-progress"
        ? "▶"
        : node.status === "blocked"
          ? "!"
          : "○";
  const indent = "  ".repeat(Math.min(Math.max(0, node.depth), 4));
  const prefix = `${indent}${icon} `;
  const avail = Math.max(8, maxWidth - prefix.length);
  const clean = sanitizeTerminalText(node.title, 160);
  const label = clean.length > avail ? `${clean.slice(0, avail - 1)}…` : clean;
  return `${prefix}${label}`;
}

export function compactFooterText(snapshot: TaskTreeSnapshot): string {
  if (snapshot.total === 0) return "Tasks: empty";
  return `Tasks ${snapshot.completed}/${snapshot.total}`;
}
