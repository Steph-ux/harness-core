/** Ordered, bounded session tasks: the agent's running list of steps.
 *
 * Stored per scope as a small JSON file (atomic write, no new store table),
 * projected into the continuity capsule so every session start sees the list.
 * The status vocabulary and the blocked-needs-a-reason rule are shared with the
 * engagement method, so a blocked task cannot lose its justification.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { assertPlainPath, atomicWrite, newId, now } from "./util";

export type TaskStatus = "pending" | "in-progress" | "completed" | "blocked";
const STATUS: TaskStatus[] = ["pending", "in-progress", "completed", "blocked"];
const MAX_TASKS = 1000;
const MAX_TITLE = 200;
const MAX_REASON = 400;
const MAX_DEPENDS = 10;
const MAX_DEPTH = 6;
const STALE_LOCK_MS = 30000;
const RECOVERY_LOCK_STALE_MS = 5000;
const identifier = (value: unknown): value is string =>
  typeof value === "string" &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$/.test(value);
const isPidAlive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== "ESRCH";
  }
};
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

const WAIT_SIGNAL = new Int32Array(new SharedArrayBuffer(4));
const waitBriefly = (ms: number): void => {
  Atomics.wait(WAIT_SIGNAL, 0, 0, ms);
};
const LOCK_RETRY_MS = [15, 25, 40, 60] as const;

export interface Task {
  id: string;
  title: string;
  status: TaskStatus;
  dependsOn: string[];
  /** Active engagement that owns this branch, when bound to a mission. */
  missionId?: string;
  /** The parent task, when this one is a sub-step of a larger one. */
  parentId?: string;
  reason?: string;
  /** Observation ids that close this task. A completed task carries its proof. */
  evidence?: string[];
  createdAt: string;
  updatedAt: string;
}

export interface TaskNode extends Task {
  children: TaskNode[];
}

export interface CherryTreeAsset {
  type: string;
  key: string;
  updated?: string;
  observationIds?: string[];
}

export interface CherryTreeFinding {
  id: string;
  title: string;
  severity: string;
  status: string;
}

export interface CherryTreeExtras {
  assets?: readonly CherryTreeAsset[];
  findings?: readonly CherryTreeFinding[];
}

function groupAssetsForExport(
  assets?: readonly CherryTreeAsset[],
): { total: number; groups: [string, CherryTreeAsset[]][] } {
  if (!assets?.length) return { total: 0, groups: [] };
  const map = new Map<string, Map<string, CherryTreeAsset>>();
  for (const a of assets) {
    if (!a || typeof a.type !== "string" || typeof a.key !== "string") continue;
    const type = a.type.trim();
    const key = a.key.trim();
    if (!type || !key) continue;
    let bucket = map.get(type);
    if (!bucket) {
      bucket = new Map<string, CherryTreeAsset>();
      map.set(type, bucket);
    }
    if (!bucket.has(key)) bucket.set(key, { ...a, type, key });
  }
  const groups: [string, CherryTreeAsset[]][] = [...map.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([type, bucket]) => [
      type,
      [...bucket.values()].sort((a, b) => a.key.localeCompare(b.key)),
    ]);
  const total = groups.reduce((sum, [, items]) => sum + items.length, 0);
  return { total, groups };
}

/** A sub-step is addressed when it closed with proof, or was blocked with a reason. */
export function taskAddressed(task: Task): boolean {
  return (
    task.status === "completed" ||
    (task.status === "blocked" && Boolean(task.reason?.trim()))
  );
}

// A blocked leaf that attests no target exists in this engagement addresses the
// branch; a block that only records a tool or service failure does not — the
// branch must be reached another way before the mission can close.
const BLOCK_OUT_OF_SCOPE_RE =
  /hors[\s-]?p[ée]rim[èe]tre|pas de cible|aucune cible|sans objet|non concern[ée]|out[\s-]?of[\s-]?scope|not in scope|no (?:such )?(?:target|asset)/i;
const BLOCK_TOOL_FAILURE_RE =
  /[ée]choue|[ée]chec|\bfails?\b|\bfailed\b|indisponible|unavailable|time?d?\s?out|\bcrash|unreachable|connection refused|n['’]a pas [ée]t[ée] remplac/i;

/** Whether a blocked leaf's reason addresses coverage (out-of-scope) or not
 *  (a tool/service failure, which must be worked around first). */
export function blockedLeafAddresses(reason?: string): boolean {
  const r = String(reason ?? "").trim();
  if (r.length < 10) return false;
  if (BLOCK_OUT_OF_SCOPE_RE.test(r)) return true;
  if (BLOCK_TOOL_FAILURE_RE.test(r)) return false;
  return true;
}

/**
 * The refusal reason for closing a mission whose coverage tree is incomplete:
 * a leaf neither closed with proof nor blocked out-of-scope, or a generic
 * profile step resting on a single observation while many assets are
 * inventoried (never deepened). Null when the tree is empty, the depth floor is
 * not reached, or the operator passes an explicit override — closing stays an
 * operator decision, the gate only refuses a silent surface pass.
 */
export function coverageCloseReason(
  tasks: readonly Task[],
  assetCount: number,
  profileSteps: readonly string[],
  opts: { depthAssetThreshold?: number; override?: boolean } = {},
): string | null {
  if (opts.override || !tasks.length) return null;
  const threshold = opts.depthAssetThreshold ?? 20;
  const childCount = new Map<string, number>();
  for (const t of tasks)
    if (t.parentId)
      childCount.set(t.parentId, (childCount.get(t.parentId) ?? 0) + 1);
  const isLeaf = (t: Task) => !childCount.get(t.id);
  const addressed = (t: Task) =>
    t.status === "completed"
      ? Boolean(t.evidence?.length)
      : t.status === "blocked"
        ? blockedLeafAddresses(t.reason)
        : false;

  const bad = tasks.filter((t) => isLeaf(t) && !addressed(t));
  if (bad.length)
    return `Coverage is incomplete: ${bad.length} leaf task(s) neither closed with proof nor blocked out-of-scope (e.g. "${bad[0].title}"${
      bad[0].status === "blocked"
        ? " — blocked on a tool/service failure; reach it another way"
        : ""
    }). Address or re-scope them, or close with an explicit override.`;

  if (assetCount >= threshold) {
    const thin = tasks.filter(
      (t) =>
        isLeaf(t) &&
        (t.evidence?.length ?? 0) <= 1 &&
        profileSteps.some((s) => {
          const step = s.trim().toLowerCase();
          return step.length > 0 && t.title.trim().toLowerCase().includes(step);
        }),
    );
    if (thin.length)
      return `Coverage was never deepened: ${assetCount} assets inventoried but ${thin.length} generic step(s) (e.g. "${thin[0].title}") rest on a single observation with no per-asset or per-vector branch. Deepen with cyber_tasks add parent=<id>, or close with an explicit override.`;
  }
  return null;
}

export interface SurfaceAssetDepth {
  type: string;
  key: string;
  surface: boolean;
  depth: number;
  domain?: "web" | null;
  probed?: boolean;
}

/**
 * The refusal reason when a mission's assets that carry attack surface
 * (services, urls, or hosts/domains related to one) were not actually probed.
 * An asset is shallow when it rests on a single observation, or when it speaks
 * a domain with a proper tool (web → HTTP evidence) that was never used on it —
 * a generic shell listing is not probing. Enumerating a host and moving on is
 * not coverage: the relevant surface must be deepened with the right tool or
 * marked out of scope. Null when every surface asset was probed, or on
 * override.
 */
export function shallowSurfaceAssetsReason(
  assets: readonly SurfaceAssetDepth[],
  opts: { override?: boolean; limit?: number } = {},
): string | null {
  if (opts.override) return null;
  const shallow = assets.filter(
    (a) => a.surface && (a.depth <= 1 || (a.domain === "web" && a.probed === false)),
  );
  if (!shallow.length) return null;
  const limit = opts.limit ?? 8;
  const untooled = shallow.filter(
    (a) => a.depth > 1 && a.domain === "web" && a.probed === false,
  ).length;
  const sample = shallow
    .slice(0, limit)
    .map((a) => a.key)
    .join(", ");
  const more = shallow.length > limit ? `, +${shallow.length - limit} more` : "";
  const toolNote = untooled
    ? ` ${untooled} of them have observations but no HTTP evidence (an intercepting proxy, a browser driver, or curl) — a generic shell listing is not probing.`
    : "";
  return `Depth is missing on relevant surface: ${shallow.length} asset(s) with attack surface were never properly probed (${sample}${more}).${toolNote} Deepen the most relevant with a domain-appropriate tool, or mark them out of scope, before closing — or close with an explicit override.`;
}

export class TaskStore {
  constructor(private stateRoot: string) {
    fs.mkdirSync(stateRoot, { recursive: true });
  }

  private file(scope: string): string {
    if (!/^[a-z][a-z0-9-]{0,95}$/.test(scope))
      throw new Error("Invalid task scope");
    return path.join(this.stateRoot, `tasks-${scope}.json`);
  }

  private acquireLock(lock: string): number {
    for (let attempt = 0; attempt <= LOCK_RETRY_MS.length; attempt += 1) {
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
      if (attempt < LOCK_RETRY_MS.length) {
        waitBriefly(LOCK_RETRY_MS[attempt]);
      }
    }
    throw new Error("Concurrent task update; retry from the current state");
  }

  private mutate<T>(scope: string, fn: () => T): T {
    const lock = `${this.file(scope)}.lock`;
    const fd = this.acquireLock(lock);
    try {
      fs.writeSync(
        fd,
        JSON.stringify({ pid: process.pid, createdAt: Date.now() }),
      );
      return fn();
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
  /**
   * The task list is read from the file on every use.
   *
   * Several hosts, and several instances inside one host, share this file. A
   * cached copy would let each of them believe it owns the list, and the last
   * writer would silently drop the tasks of the others. The file is small and
   * bounded, so reading it is cheaper than being wrong.
   */
  private load(scope: string): Task[] {
    let rows: Task[] = [];
    try {
      assertPlainPath(this.file(scope));
      const value = JSON.parse(fs.readFileSync(this.file(scope), "utf8"));
      if (!Array.isArray(value) || !value.every((row) => task(row)))
        throw new Error("Invalid task storage");
      rows = value;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    return rows;
  }

  private save(scope: string, rows: Task[]): Task[] {
    if (rows.length > MAX_TASKS * 5)
      throw new Error(
        "Task capacity reached; archive completed work explicitly",
      );
    const kept = rows;
    atomicWrite(this.file(scope), JSON.stringify(kept, null, 1));
    return kept;
  }

  private filterRows(rows: Task[], missionId?: string | null): Task[] {
    if (missionId === undefined) return rows;
    if (missionId === null)
      return rows.filter((row) => row.missionId === undefined);
    return rows.filter((row) => row.missionId === missionId);
  }

  list(scope: string, missionId?: string | null): Task[] {
    return this.filterRows(this.load(scope), missionId).map((row) => ({
      ...row,
      dependsOn: [...row.dependsOn],
    }));
  }

  /** The review packet: every task with the observations that close it. */
  review(
    scope: string,
    missionId?: string | null,
  ): {
    open: Task[];
    closed: { task: Task; evidence: string[] }[];
    unproven: Task[];
  } {
    const rows = this.filterRows(this.load(scope), missionId);
    const open: Task[] = [];
    const unproven: Task[] = [];
    const closed: { task: Task; evidence: string[] }[] = [];
    for (const row of rows) {
      const copy = { ...row, dependsOn: [...row.dependsOn] };
      if (row.status === "pending" || row.status === "in-progress") {
        open.push(copy);
        continue;
      }
      if (row.status === "completed" && !row.evidence?.length) {
        unproven.push(copy);
        continue;
      }
      closed.push({ task: copy, evidence: row.evidence ?? [] });
    }
    return { open, closed, unproven };
  }

  /**
   * Open tasks that can start now: none of their dependencies is still open.
   * Those are the independent items, the only case where delegation pays.
   */
  delegable(scope: string, missionId?: string | null): Task[] {
    const rows = this.filterRows(this.load(scope), missionId);
    const open = rows.filter(
      (row) => row.status === "pending" || row.status === "in-progress",
    );
    const completed = new Set(
      rows.filter((row) => row.status === "completed").map((row) => row.id),
    );
    return open
      .filter((row) => row.dependsOn.every((id) => completed.has(id)))
      .map((row) => ({ ...row, dependsOn: [...row.dependsOn] }));
  }

  get(scope: string, id: string): Task {
    const row = this.load(scope).find((entry) => entry.id === id);
    if (!row) throw new Error(`Unknown task ${id}`);
    return { ...row, dependsOn: [...row.dependsOn] };
  }

  add(
    scope: string,
    input: {
      title: string;
      dependsOn?: string[];
      parent?: string;
      missionId?: string | null;
    },
  ): Task {
    return this.mutate(scope, () => {
      const title = bounded(input?.title, MAX_TITLE, "task title");
      const explicitUnbound = input?.missionId === null;
      let explicitMissionId: string | undefined;
      if (input?.missionId !== undefined && input?.missionId !== null) {
        if (!identifier(input.missionId)) throw new Error("Invalid mission id");
        explicitMissionId = input.missionId;
      }
      let dependsOn: string[] = [];
      if (input?.dependsOn !== undefined) {
        if (
          !Array.isArray(input.dependsOn) ||
          !input.dependsOn.every(identifier)
        )
          throw new Error("Invalid task dependency list");
        dependsOn = [...new Set(input.dependsOn)];
        if (dependsOn.length > MAX_DEPENDS)
          throw new Error(
            `A task accepts at most ${MAX_DEPENDS} dependencies`,
          );
      }
      const rows = this.load(scope);
      const stamp = now();
      let parentId: string | undefined;
      let inheritedMissionId: string | undefined;
      if (input?.parent !== undefined) {
        if (!identifier(input.parent)) throw new Error("Invalid parent task id");
        const ancestors: Task[] = [];
        const seen = new Set<string>();
        let cursor = rows.find((row) => row.id === input.parent),
          depth = 1;
        if (!cursor) throw new Error("Unknown parent task");
        if (
          (explicitMissionId !== undefined &&
            cursor.missionId !== explicitMissionId) ||
          (explicitUnbound && cursor.missionId !== undefined)
        )
          throw new Error("Parent task belongs to a different mission");
        inheritedMissionId = cursor.missionId;
        while (cursor) {
          if (seen.has(cursor.id)) throw new Error("Task tree cycle");
          seen.add(cursor.id);
          ancestors.push(cursor);
          if (!cursor.parentId) break;
          depth += 1;
          if (depth > MAX_DEPTH) throw new Error("Task tree is too deep");
          cursor = rows.find((row) => row.id === cursor!.parentId);
        }
        for (const ancestor of ancestors) {
          if (
            ancestor.status === "completed" &&
            rows.some(
              (r) =>
                r.dependsOn.includes(ancestor.id) &&
                ["in-progress", "completed"].includes(r.status),
            )
          )
            throw new Error(
              "Cannot add subtask to a completed task while dependent tasks are active or completed",
            );
        }
        for (const ancestor of ancestors) {
          if (ancestor.status === "completed" || ancestor.status === "blocked") {
            ancestor.status = "pending";
            delete ancestor.reason;
            delete ancestor.evidence;
            ancestor.updatedAt = stamp;
          }
        }
        parentId = input.parent;
      }
      const missionId = explicitUnbound
        ? undefined
        : (explicitMissionId ?? inheritedMissionId);
      for (const depId of dependsOn) {
        const dep = rows.find((r) => r.id === depId);
        if (!dep) throw new Error("Missing task dependency");
        if (dep.missionId !== missionId)
          throw new Error("Task dependency belongs to a different mission");
      }
      if (rows.filter((r) => r.missionId === missionId).length >= MAX_TASKS)
        throw new Error(
          "Task capacity reached; archive completed work explicitly",
        );
      const task: Task = {
        id: newId(),
        title,
        status: "pending",
        dependsOn,
        ...(missionId ? { missionId } : {}),
        ...(parentId ? { parentId } : {}),
        createdAt: stamp,
        updatedAt: stamp,
      };
      this.save(scope, [...rows, task]);
      return { ...task, dependsOn: [...task.dependsOn] };
    });
  }

  /** The list as a forest, newest branch last. */
  tree(scope: string, missionId?: string | null): TaskNode[] {
    const rows = this.filterRows(this.load(scope), missionId);
    const nodes = new Map<string, TaskNode>();
    for (const row of rows)
      nodes.set(row.id, {
        ...row,
        dependsOn: [...row.dependsOn],
        children: [],
      });
    const roots: TaskNode[] = [];
    for (const row of rows) {
      const node = nodes.get(row.id)!;
      const parent = row.parentId ? nodes.get(row.parentId) : undefined;
      if (parent) parent.children.push(node);
      else roots.push(node);
    }
    return roots;
  }

  /** A Markdown outline a person can read, and an editor like CherryTree can import. */
  markdown(
    scope: string,
    missionId?: string | null,
    heading?: string,
    extras?: CherryTreeExtras,
  ): string {
    const title = heading?.trim()
      ? `# Coverage map — ${heading.trim()}`
      : "# Coverage map";
    const lines = [title, ""];
    const walk = (nodes: TaskNode[], depth: number) => {
      for (const node of nodes) {
        const mark =
          node.status === "completed"
            ? "x"
            : node.status === "in-progress"
              ? "~"
              : node.status === "blocked"
                ? "!"
                : " ";
        const evidence = node.evidence?.length
          ? ` — ${node.evidence.join(", ")}`
          : "";
        const reason = node.reason ? ` — blocked: ${node.reason}` : "";
        lines.push(
          `${"  ".repeat(depth)}- [${mark}] ${node.title}${evidence}${reason}`,
        );
        walk(node.children, depth + 1);
      }
    };
    walk(this.tree(scope, missionId), 0);

    const groupedAssets = groupAssetsForExport(extras?.assets);
    if (groupedAssets.total > 0) {
      lines.push("", `## Asset inventory (${groupedAssets.total})`, "");
      for (const [type, items] of groupedAssets.groups) {
        lines.push(`- **${type}** (${items.length}):`);
        for (const item of items.slice(0, 500)) {
          const obsNote = item.observationIds?.length
            ? ` *(obs: ${item.observationIds.length})*`
            : "";
          lines.push(`  - ${item.key}${obsNote}`);
        }
        if (items.length > 500) {
          lines.push(`  - ... (+${items.length - 500} more)`);
        }
      }
    }

    const findings = extras?.findings ?? [];
    if (findings.length > 0) {
      lines.push("", `## Findings (${findings.length})`, "");
      for (const f of findings) {
        const sev = String(f.severity ?? "info").toUpperCase();
        lines.push(`- [${sev}] ${f.title} (${f.id}, ${f.status})`);
      }
    }

    return lines.join("\n") + "\n";
  }

  /** Native CherryTree XML (.ctd) representation of the coverage tree. */
  cherryTreeXml(
    scope: string,
    missionId?: string | null,
    title?: string,
    extras?: CherryTreeExtras,
  ): string {
    const rows = this.filterRows(this.load(scope), missionId);
    const roots = this.tree(scope, missionId);
    const counts = {
      total: rows.length,
      completed: rows.filter((r) => r.status === "completed").length,
      inProgress: rows.filter((r) => r.status === "in-progress").length,
      blocked: rows.filter((r) => r.status === "blocked").length,
      pending: rows.filter((r) => r.status === "pending").length,
    };
    const rootTitle = title?.trim()
      ? `Coverage map — ${title.trim()}`
      : "Coverage map";
    const stampSec = Math.floor(Date.now() / 1000);
    let nextId = 2;

    const statusIcon = (status: TaskStatus): string =>
      status === "completed"
        ? "[x]"
        : status === "in-progress"
          ? "[~]"
          : status === "blocked"
            ? "[!]"
            : "[ ]";
    const statusColor = (status: TaskStatus): string =>
      status === "completed"
        ? "#22c55e"
        : status === "in-progress"
          ? "#f59e0b"
          : status === "blocked"
            ? "#ef4444"
            : "";

    const renderNode = (node: TaskNode, indent: string): string => {
      const uid = nextId++;
      const label = `${statusIcon(node.status)} ${node.title}`;
      const bold = node.children.length > 0 ? "1" : "0";
      const fg = statusColor(node.status);
      const createdSec = unixSec(node.createdAt) || stampSec;
      const updatedSec = unixSec(node.updatedAt) || createdSec;
      const bodyLines = [
        `ID: ${node.id}`,
        `Status: ${node.status}`,
        `Created: ${node.createdAt}`,
        `Updated: ${node.updatedAt}`,
      ];
      if (node.dependsOn.length)
        bodyLines.push(`Depends on: ${node.dependsOn.join(", ")}`);
      if (node.evidence?.length)
        bodyLines.push(`Evidence: ${node.evidence.join(", ")}`);
      if (node.reason) bodyLines.push(`Blocked reason: ${node.reason}`);
      const body = xmlEscape(bodyLines.join("\n"));
      const childXml = node.children
        .map((child) => renderNode(child, `${indent}  `))
        .join("\n");
      const open = `${indent}<node unique_id="${uid}" master_id="0" name="${xmlEscape(label)}" prog_lang="custom-colors" tags="${xmlEscape(node.status)}" readonly="0" nosearch_me="0" nosearch_ch="0" custom_icon_id="0" is_bold="${bold}" foreground="${fg}" ts_creation="${createdSec}" ts_lastsave="${updatedSec}">`;
      const rich = `${indent}  <rich_text>${body}</rich_text>`;
      return childXml
        ? `${open}\n${rich}\n${childXml}\n${indent}</node>`
        : `${open}\n${rich}\n${indent}</node>`;
    };

    const summary = [
      rootTitle,
      `Total: ${counts.total} | Completed: ${counts.completed} | In progress: ${counts.inProgress} | Blocked: ${counts.blocked} | Pending: ${counts.pending}`,
    ].join("\n");
    const childrenXml = roots.map((node) => renderNode(node, "    ")).join("\n");
    const rootOpen = `  <node unique_id="1" master_id="0" name="${xmlEscape(rootTitle)}" prog_lang="custom-colors" tags="coverage" readonly="0" nosearch_me="0" nosearch_ch="0" custom_icon_id="0" is_bold="1" foreground="" ts_creation="${stampSec}" ts_lastsave="${stampSec}">`;
    const rootRich = `    <rich_text>${xmlEscape(summary)}</rich_text>`;
    const rootBlock = childrenXml
      ? `${rootOpen}\n${rootRich}\n${childrenXml}\n  </node>`
      : `${rootOpen}\n${rootRich}\n  </node>`;

    const topBlocks = [rootBlock];

    const groupedAssets = groupAssetsForExport(extras?.assets);
    if (groupedAssets.total > 0) {
      const invUid = nextId++;
      const invSummary = groupedAssets.groups
        .map(([type, items]) => `${type}: ${items.length}`)
        .join(" | ");
      const typeNodes = groupedAssets.groups
        .map(([type, items]) => {
          const typeUid = nextId++;
          const lines = items.slice(0, 500).map((item) => {
            const obs = item.observationIds?.length
              ? ` (obs: ${item.observationIds.length})`
              : "";
            return `${item.key}${obs}`;
          });
          if (items.length > 500) {
            lines.push(`... (+${items.length - 500} more)`);
          }
          return [
            `    <node unique_id="${typeUid}" master_id="0" name="${xmlEscape(`${type} (${items.length})`)}" prog_lang="custom-colors" tags="inventory" readonly="1" nosearch_me="0" nosearch_ch="0" custom_icon_id="0" is_bold="0" foreground="" ts_creation="${stampSec}" ts_lastsave="${stampSec}">`,
            `      <rich_text>${xmlEscape(lines.join("\n"))}</rich_text>`,
            `    </node>`,
          ].join("\n");
        })
        .join("\n");
      topBlocks.push(
        [
          `  <node unique_id="${invUid}" master_id="0" name="${xmlEscape(`Asset inventory (${groupedAssets.total})`)}" prog_lang="custom-colors" tags="inventory" readonly="1" nosearch_me="0" nosearch_ch="0" custom_icon_id="0" is_bold="1" foreground="#3b82f6" ts_creation="${stampSec}" ts_lastsave="${stampSec}">`,
          `    <rich_text>${xmlEscape(invSummary)}</rich_text>`,
          typeNodes,
          `  </node>`,
        ].join("\n"),
      );
    }

    const findings = extras?.findings ?? [];
    if (findings.length > 0) {
      const findUid = nextId++;
      const findingColor = (sev: string): string => {
        const s = sev.toLowerCase();
        if (s === "critical" || s === "high") return "#ef4444";
        if (s === "medium") return "#f59e0b";
        if (s === "low") return "#3b82f6";
        return "#6b7280";
      };
      const findingNodes = findings
        .map((f) => {
          const uid = nextId++;
          const sev = String(f.severity ?? "info").toUpperCase();
          const fg = findingColor(String(f.severity ?? ""));
          const body = [`ID: ${f.id}`, `Severity: ${f.severity}`, `Status: ${f.status}`].join("\n");
          return [
            `    <node unique_id="${uid}" master_id="0" name="${xmlEscape(`[${sev}] ${f.title}`)}" prog_lang="custom-colors" tags="findings" readonly="1" nosearch_me="0" nosearch_ch="0" custom_icon_id="0" is_bold="0" foreground="${fg}" ts_creation="${stampSec}" ts_lastsave="${stampSec}">`,
            `      <rich_text>${xmlEscape(body)}</rich_text>`,
            `    </node>`,
          ].join("\n");
        })
        .join("\n");
      topBlocks.push(
        [
          `  <node unique_id="${findUid}" master_id="0" name="${xmlEscape(`Findings (${findings.length})`)}" prog_lang="custom-colors" tags="findings" readonly="1" nosearch_me="0" nosearch_ch="0" custom_icon_id="0" is_bold="1" foreground="#ef4444" ts_creation="${stampSec}" ts_lastsave="${stampSec}">`,
          `    <rich_text>${xmlEscape(`Recorded findings: ${findings.length}`)}</rich_text>`,
          findingNodes,
          `  </node>`,
        ].join("\n"),
      );
    }

    return `<?xml version="1.0" encoding="UTF-8"?>\n<cherrytree>\n  <bookmarks list=""/>\n${topBlocks.join("\n")}\n</cherrytree>\n`;
  }

  private transition(
    scope: string,
    id: string,
    status: TaskStatus,
    reason?: string,
    evidence?: string[],
    missionId?: string | null,
  ): Task {
    if (!identifier(id)) throw new Error("Invalid task id");
    return this.mutate(scope, () => {
      const rows = this.load(scope);
      const row = rows.find((entry) => entry.id === id);
      if (!row) throw new Error(`Unknown task ${id}`);
      if (
        missionId === null
          ? row.missionId !== undefined
          : missionId !== undefined && row.missionId !== missionId
      )
        throw new Error("Task belongs to a different mission");
      if (
        ["in-progress", "completed"].includes(status) &&
        row.dependsOn.some(
          (dep) => !rows.some((r) => r.id === dep && r.status === "completed"),
        )
      )
        throw new Error("Task dependency is not completed");
      // A branch is not done while a sub-step under it is still open.
      // A blocked child with a reason is addressed: the step was looked at.
      if (
        status === "completed" &&
        rows.some((r) => r.parentId === id && !taskAddressed(r))
      )
        throw new Error("A task closes only after its subtasks");
      if (row.status === "completed" && status !== "completed") {
        if (
          rows.some(
            (r) =>
              r.dependsOn.includes(id) &&
              ["in-progress", "completed"].includes(r.status),
          )
        )
          throw new Error(
            "Cannot reopen a completed task while dependent tasks are active or completed",
          );
        if (
          row.parentId &&
          rows.some((r) => r.id === row.parentId && r.status === "completed")
        )
          throw new Error(
            "Cannot reopen a completed subtask while its parent task is completed",
          );
      }
      if (
        status === "in-progress" &&
        row.parentId &&
        rows.some((r) => r.id === row.parentId && r.status === "completed")
      )
        throw new Error(
          "Cannot reopen a subtask while its parent task is completed",
        );
      row.status = status;
      row.updatedAt = now();
      if (status === "blocked")
        row.reason = bounded(reason, MAX_REASON, "blocked reason");
      else delete row.reason;
      if (status === "completed") row.evidence = evidence;
      else delete row.evidence;
      this.save(scope, rows);
      return { ...row, dependsOn: [...row.dependsOn] };
    });
  }

  start(scope: string, id: string, missionId?: string | null): Task {
    return this.transition(scope, id, "in-progress", undefined, undefined, missionId);
  }

  /** A task closes with the observation that proves it, or it does not close. */
  complete(
    scope: string,
    id: string,
    evidence: string[],
    missionId?: string | null,
  ): Task {
    if (!Array.isArray(evidence) || !evidence.length)
      throw new Error(
        "A completed task requires the observation that proves it",
      );
    const ids = [...new Set(evidence)];
    if (ids.length > 20 || !ids.every(identifier))
      throw new Error(
        "A completed task accepts at most 20 valid observation ids",
      );
    return this.transition(scope, id, "completed", undefined, ids, missionId);
  }

  block(
    scope: string,
    id: string,
    reason: string,
    missionId?: string | null,
  ): Task {
    if (typeof reason !== "string" || !reason.trim())
      throw new Error("A blocked task requires a reason");
    return this.transition(scope, id, "blocked", reason, undefined, missionId);
  }

  remove(scope: string, id: string, missionId?: string | null): void {
    this.mutate(scope, () => {
      const rows = this.load(scope);
      const target = rows.find((r) => r.id === id);
      if (
        target &&
        (missionId === null
          ? target.missionId !== undefined
          : missionId !== undefined && target.missionId !== missionId)
      )
        throw new Error("Task belongs to a different mission");
      if (rows.some((r) => r.dependsOn.includes(id)))
        throw new Error("Task is still a dependency");
      if (rows.some((r) => r.parentId === id))
        throw new Error("Task still has subtasks");
      this.save(
        scope,
        rows.filter((r) => r.id !== id),
      );
    });
  }
  clear(scope: string): void {
    this.mutate(scope, () => this.save(scope, []));
  }
}

const xmlEscape = (value: string): string =>
  value
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");

const unixSec = (iso?: string): number => {
  const ms = Date.parse(iso ?? "");
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : 0;
};

const bounded = (value: unknown, max: number, label: string): string => {
  if (typeof value !== "string" || !value.trim())
    throw new Error(`Invalid ${label}`);
  const text = value.trim().slice(0, max);
  if (/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/u.test(text))
    throw new Error(
      `Invisible control characters are not accepted in a ${label}`,
    );
  return text;
};

const task = (value: unknown): boolean =>
  typeof value === "object" &&
  value !== null &&
  identifier((value as Task).id) &&
  typeof (value as Task).title === "string" &&
  STATUS.includes((value as Task).status) &&
  Array.isArray((value as Task).dependsOn) &&
  ((value as Task).missionId === undefined ||
    identifier((value as Task).missionId)) &&
  ((value as Task).parentId === undefined ||
    identifier((value as Task).parentId)) &&
  ((value as Task).evidence === undefined ||
    (Array.isArray((value as Task).evidence) &&
      (value as Task).evidence!.every((id) => identifier(id))));
