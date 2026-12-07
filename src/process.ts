/** Durable command outcomes. A launch is never proof of successful execution. */
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import {
  assertPlainPath,
  atomicWrite,
  newId,
  now,
  redactText,
  resolveNodeExecutable,
  withFileLock,
} from "./util";
export interface ProcessRecord {
  id: string;
  scope: string;
  sessionId: string;
  missionId?: string;
  command: string;
  cwd: string;
  pid: number;
  logPath: string;
  startedAt: string;
  deadlineMs: number;
  detached: boolean;
  identity?: string;
  runKey?: string;
}
export type ProcessStatus =
  | "running"
  | "succeeded"
  | "failed"
  | "timed_out"
  | "stopped"
  | "unknown";
export interface ProcessOutcome {
  runKey: string;
  status: ProcessStatus;
  exitCode?: number | null;
  signal?: string | null;
  supervisorPid?: number;
  childPid?: number | null;
  childIdentity?: string;
  traceHash?: string;
  traceBytes?: number;
  finishedAt?: string;
  reason?: string;
}
export const DEFAULT_DEADLINE_MS = 120000,
  MAX_DEADLINE_MS = 600000;
const LOCK_WAIT_MS = 2000;
export function spawnTraced(
  command: string,
  options: {
    cwd: string;
    logPath: string;
    deadlineMs: number;
    env?: Record<string, string>;
    argv?: string[];
  },
): { pid: number; detached: boolean; runKey: string } {
  if (
    !Number.isFinite(options.deadlineMs) ||
    options.deadlineMs <= 0 ||
    options.deadlineMs > MAX_DEADLINE_MS
  )
    throw new Error("Invalid deadline");
  const argv =
    options.argv ??
    (process.platform === "linux" ? ["/bin/sh", "-c", command] : undefined);
  if (!argv) throw new Error("Traced commands need argv on this platform");
  if (
    !argv.length ||
    argv.some((p) => typeof p !== "string" || /[\0\r\n]/.test(p))
  )
    throw new Error("Invalid command arguments");
  const nodeBin = resolveNodeExecutable({
    env: process.env.HARNESS_NODE
      ? { ...process.env, HARNESS_NODE_BIN: process.env.HARNESS_NODE }
      : process.env,
  });
  if (!nodeBin)
    throw new Error("Unable to locate Node.js runtime for command supervisor");
  assertPlainPath(options.logPath);
  const logPath = path.resolve(options.logPath);
  fs.mkdirSync(path.dirname(logPath), { recursive: true, mode: 0o700 });
  fs.closeSync(fs.openSync(logPath, "ax", 0o600));
  const runKey = newId(),
    jobPath = `${logPath}.job.json`;
  atomicWrite(
    jobPath,
    JSON.stringify({
      argv,
      cwd: options.cwd,
      logPath,
      deadlineMs: options.deadlineMs,
      runKey,
    }),
  );
  atomicWrite(
    `${logPath}.result.json`,
    JSON.stringify({ runKey, status: "running", startedAt: now() }),
  );
  const child = spawn(
    nodeBin,
    [
      fileURLToPath(new URL("./process-supervisor.cjs", import.meta.url)),
      jobPath,
    ],
    {
      cwd: options.cwd,
      env: { ...process.env, ...options.env },
      detached: true,
      stdio: "ignore",
      windowsHide: true,
    },
  );
  child.on("error", () => {
    try {
      atomicWrite(
        `${logPath}.result.json`,
        JSON.stringify({
          runKey,
          status: "failed",
          exitCode: null,
          reason: "supervisor-spawn-error",
          finishedAt: now(),
        }),
      );
    } catch {}
  });
  child.unref();
  if (!child.pid) throw new Error("Unable to start command supervisor");
  return { pid: child.pid, detached: true, runKey };
}
/** Only for a supervisor just started by this caller, never an arbitrary recovered PID. */
export function stopProcess(pid: number) {
  if (pid > 0)
    try {
      process.kill(pid, "SIGTERM");
    } catch {}
}
export function processAlive(pid: number) {
  if (pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}
export function processIdentity(pid: number): string | undefined {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8"),
      fields = stat.slice(stat.lastIndexOf(")") + 2).split(" "),
      state = fields[0];
    if (state === "Z" || state === "X" || !fields[19]) return undefined;
    const boot = fs
      .readFileSync("/proc/sys/kernel/random/boot_id", "utf8")
      .trim();
    return `${boot}:${fields[19]}`;
  } catch {
    return undefined;
  }
}
export function processOutcome(
  record: ProcessRecord,
): ProcessOutcome | undefined {
  if (!record.runKey) return;
  try {
    const file = path.resolve(`${record.logPath}.result.json`);
    assertPlainPath(file);
    const value = JSON.parse(fs.readFileSync(file, "utf8"));
    if (
      value.runKey !== record.runKey ||
      !["running", "succeeded", "failed", "timed_out", "stopped"].includes(
        value.status,
      )
    )
      return;
    return value;
  } catch {
    return undefined;
  }
}
export function verifiedOutcome(
  record: ProcessRecord,
): ProcessOutcome | undefined {
  const value = processOutcome(record);
  if (!value) return undefined;
  if (value.status === "running") {
    // A stored "running" is only trusted while the supervisor is alive and
    // inside its deadline. Otherwise it died before its terminal write, and
    // the command is unknown, not still running.
    return processStatus(record) === "running" ? value : undefined;
  }
  // A terminal result without its trace hash cannot be verified: it is a
  // legacy or truncated write, so the outcome is unknown, not tampered.
  if (
    typeof value.traceHash !== "string" ||
    !Number.isFinite(value.traceBytes)
  )
    return undefined;
  assertPlainPath(record.logPath);
  const logPath = path.resolve(record.logPath);
  const fd = fs.openSync(logPath, "r"),
    digest = createHash("sha256");
  let bytes = 0;
  try {
    const buffer = Buffer.alloc(65536);
    for (let n; (n = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0; ) {
      digest.update(buffer.subarray(0, n));
      bytes += n;
    }
  } finally {
    fs.closeSync(fd);
  }
  if (digest.digest("hex") !== value.traceHash || bytes !== value.traceBytes)
    throw new Error("Process trace integrity check failed");
  return value;
}
export function processStatus(record: ProcessRecord): ProcessStatus {
  const outcome = processOutcome(record);
  if (outcome && outcome.status !== "running") {
    if (
      typeof outcome.traceHash !== "string" ||
      !Number.isFinite(outcome.traceBytes)
    ) {
      return "unknown";
    }
    return outcome.status;
  }
  if (
    outcome?.status === "running" &&
    processAlive(record.pid) &&
    Date.now() < Date.parse(record.startedAt) + record.deadlineMs + 5000
  ) {
    if (record.identity) {
      if (processIdentity(record.pid) !== record.identity) return "unknown";
    }
    return "running";
  }
  if (
    !record.runKey &&
    record.identity &&
    record.identity === processIdentity(record.pid) &&
    processAlive(record.pid)
  )
    return "running";
  return "unknown";
}
export function publicProcess(record: ProcessRecord) {
  const { runKey, ...safe } = record;
  return safe;
}
export function readTrace(logPath: string, tail = 200): string {
  if (!Number.isInteger(tail) || tail < 1 || tail > 2000)
    throw new Error("Invalid trace tail (1..2000 lines)");
  assertPlainPath(logPath);
  const resolved = path.resolve(logPath);
  try {
    const fd = fs.openSync(resolved, "r");
    try {
      const size = fs.fstatSync(fd).size,
        buffer = Buffer.alloc(Math.min(size, 256000)),
        start = Math.max(0, size - buffer.length),
        n = fs.readSync(fd, buffer, 0, buffer.length, start);
      let value = buffer.subarray(0, n).toString("utf8");
      if (start) value = value.slice(value.indexOf("\n") + 1);
      return redactText(value)
        .split("\n")
        .slice(-tail)
        .join("\n")
        .slice(-24000);
    } finally {
      fs.closeSync(fd);
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return "";
    throw error;
  }
}
export class ProcessRegistry {
  constructor(private stateRoot: string) {}
  private file() {
    return path.join(this.stateRoot, "processes.json");
  }
  private readAll(): ProcessRecord[] {
    try {
      assertPlainPath(this.file());
      const rows = JSON.parse(fs.readFileSync(this.file(), "utf8"));
      if (!Array.isArray(rows)) throw new Error("Invalid process registry");
      return rows;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw error;
    }
  }
  list(scope: string) {
    return this.readAll().filter((r) => r.scope === scope);
  }
  get(scope: string, id: string) {
    const row = this.list(scope).find((r) => r.id === id);
    if (!row) throw new Error("Unknown process");
    return row;
  }
  private archiveFile() {
    return path.join(this.stateRoot, "processes-archive.json");
  }
  private withLock<T>(fn: () => T): T {
    return withFileLock(
      `${this.file()}.lock`,
      fn,
      "Concurrent process registry update; retry",
      { waitMs: LOCK_WAIT_MS },
    );
  }
  /**
   * A launch whose process is gone stays in the ledger as `unknown`: the
   * harness cannot verify what it did, so it must not claim a result. Those
   * rows are also the ones that can never be stopped or read, and a scope that
   * keeps them reports owned commands forever. Pruning moves them to the
   * archive with their last known status; the trace files are left untouched.
   */
  prune(scope: string, protectedIds?: ReadonlySet<string>) {
    return this.withLock(() => {
      const all = this.readAll(),
        archived: string[] = [],
        kept: string[] = [];
      const remaining = all.filter((row) => {
        if (row.scope !== scope) return true;
        if (processStatus(row) === "running" || protectedIds?.has(row.id)) {
          kept.push(row.id);
          return true;
        }
        archived.push(row.id);
        return false;
      });
      if (!archived.length) return { archived, kept };
      const previous = (() => {
        try {
          assertPlainPath(this.archiveFile());
          const rows = JSON.parse(
            fs.readFileSync(this.archiveFile(), "utf8"),
          );
          return Array.isArray(rows) ? rows : [];
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
          throw error;
        }
      })();
      const entry = all
        .filter((row) => archived.includes(row.id))
        .map((row) => ({
          ...publicProcess(row),
          status: processStatus(row),
          archivedAt: now(),
        }));
      atomicWrite(
        this.archiveFile(),
        JSON.stringify([...previous, ...entry].slice(-500), null, 1),
      );
      atomicWrite(this.file(), JSON.stringify(remaining, null, 1));
      return { archived, kept };
    });
  }
  add(record: ProcessRecord) {
    return this.withLock(() => {
      let runKey = record.runKey;
      if (!runKey)
        try {
          assertPlainPath(`${record.logPath}.job.json`);
          runKey = JSON.parse(
            fs.readFileSync(`${record.logPath}.job.json`, "utf8"),
          ).runKey;
        } catch {}
      const stored = {
        ...record,
        command: redactText(record.command),
        identity: processIdentity(record.pid),
        ...(runKey ? { runKey } : {}),
      };
      atomicWrite(
        this.file(),
        JSON.stringify(
          [...this.readAll().filter((r) => r.id !== record.id), stored],
          null,
          1,
        ),
      );
      return stored;
    });
  }
  tracePath(id: string) {
    if (!/^proc-[A-Za-z0-9-]+$/.test(id)) throw new Error("Invalid process id");
    return path.join(this.stateRoot, "traces", `${id}.log`);
  }
  stop(scope: string, id: string) {
    const row = this.get(scope, id),
      status = processStatus(row);
    if (!["running", "unknown"].includes(status)) return row;
    if (row.runKey) {
      if (status !== "running")
        throw new Error(
          "Supervisor is no longer running; process state is unknown",
        );
      atomicWrite(`${row.logPath}.result.json.stop`, row.runKey);
    } else if (row.identity && row.identity === processIdentity(row.pid))
      stopProcess(row.pid);
    else
      throw new Error(
        "Unknown process identity; refusing to signal a recovered PID",
      );
    return row;
  }
  withStatus(scope: string) {
    return this.list(scope).map((row) => ({
      ...row,
      status: processStatus(row),
    }));
  }
  prepare(
    scope: string,
    sessionId: string,
    command: string,
    cwd: string,
    deadlineMs: number,
    missionId?: string,
  ): ProcessRecord {
    if (
      typeof command !== "string" ||
      !command.trim() ||
      command.length > 24000
    )
      throw new Error("Invalid command length");
    if (
      !Number.isFinite(deadlineMs) ||
      deadlineMs <= 0 ||
      deadlineMs > MAX_DEADLINE_MS
    )
      throw new Error("Invalid deadline");
    const id = `proc-${newId().slice(0, 18)}`;
    return {
      id,
      scope,
      sessionId,
      ...(typeof missionId === "string" && missionId.trim()
        ? { missionId: missionId.trim() }
        : {}),
      command,
      cwd,
      pid: 0,
      logPath: this.tracePath(id),
      startedAt: now(),
      deadlineMs,
      detached: true,
    };
  }
}
