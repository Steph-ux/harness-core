/**
 * Native permission asks for the OpenCode host.
 *
 * Shell commands go through the host's permission API. Operator transitions
 * require a fresh `once` answer; a remembered allow is not a human decision.
 */
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import * as os from "node:os";
import * as path from "node:path";

const MAX_API_RESPONSE_BYTES = 1024 * 1024;

function assertValidSessionId(sessionID: unknown): string {
  if (typeof sessionID !== "string")
    throw new Error("Invalid session identifier");
  const trimmed = sessionID.trim();
  if (
    !trimmed ||
    trimmed !== sessionID ||
    trimmed === "." ||
    trimmed === ".." ||
    !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(trimmed)
  )
    throw new Error("Invalid session identifier");
  return trimmed;
}

function sanitizePromptResource(value: unknown): string {
  return String(value ?? "")
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "");
}

/** Use the official client's discovery and authentication, never a guessed URL. */
export async function localApi(
  args: string[],
  signal?: AbortSignal,
): Promise<any> {
  const hostBase = path.basename(process.execPath).toLowerCase();
  if (/^(?:node|nodejs|bun|deno)(?:\.exe)?$/.test(hostBase))
    throw new Error(
      "OpenCode permission API requires the standalone host binary; refusing runtime fallback",
    );
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["api", ...args], {
      cwd: os.tmpdir(),
      stdio: ["ignore", "pipe", "pipe"],
      signal,
    });
    const chunks: Buffer[] = [];
    let outputBytes = 0;
    let settled = false;
    let killTimer: ReturnType<typeof setTimeout> | undefined;
    const finish = (err?: Error, value?: any) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      if (err) reject(err);
      else resolve(value);
    };
    const timer = setTimeout(() => {
      try {
        child.kill("SIGTERM");
      } catch {}
      killTimer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {}
      }, 2000);
    }, 15000);
    child.stdout.on("data", (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      outputBytes += buf.length;
      if (outputBytes > MAX_API_RESPONSE_BYTES) {
        try {
          child.kill("SIGKILL");
        } catch {}
        finish(new Error("OpenCode permission API response exceeded limit"));
        return;
      }
      chunks.push(buf);
    });
    // API errors may contain a command or credentials; do not echo stderr.
    child.stderr.resume();
    child.on("error", (error) => {
      finish(error instanceof Error ? error : new Error(String(error)));
    });
    child.on("close", (code) => {
      if (settled) return;
      if (code !== 0)
        return finish(new Error("OpenCode permission API request failed"));
      try {
        finish(undefined, JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        finish(new Error("Invalid OpenCode permission API response"));
      }
    });
  });
}

/** Wait for a decision promise without hanging indefinitely if subscribe ignores AbortSignal. */
async function settleDecision(
  decision: Promise<unknown>,
  timeoutMs = 200,
): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      decision.catch(() => {}),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** Race a permission decision against signal abortion so hung iterators cancel promptly. */
function awaitDecisionWithSignal(
  decision: Promise<{ reply?: string; error?: unknown }>,
  signal: AbortSignal,
): Promise<{ reply?: string; error?: unknown }> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve({ error: signal.reason ?? new Error("Aborted") });
      return;
    }
    const onAbort = () =>
      resolve({ error: signal.reason ?? new Error("Aborted") });
    signal.addEventListener("abort", onAbort, { once: true });
    decision.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener("abort", onAbort);
        resolve({ error });
      },
    );
  });
}

function subscribePermissionReply(
  ctx: any,
  sessionID: string,
  requestID: string,
  signal: AbortSignal,
  closedMessage: string,
): Promise<{ reply?: string; error?: unknown }> {
  return (async () => {
    try {
      for await (const event of ctx.event.subscribe({ signal })) {
        if (
          event.type === "permission.replied" &&
          event.data?.sessionID === sessionID &&
          event.data.requestID === requestID
        )
          return { reply: event.data.reply };
      }
      return { error: new Error(closedMessage) };
    } catch (error) {
      return { error };
    }
  })();
}

/** 2.0.26 exposes permission.create over HTTP, but not assert in the plugin. */
export async function assertProcessPermission(
  ctx: any,
  context: any,
  command: string,
  request = localApi,
): Promise<void> {
  const sessionID = assertValidSessionId(context?.sessionID);
  const safeCommand = sanitizePromptResource(command);
  const input = {
    sessionID,
    agent: context.agent,
    source: { type: "tool", messageID: context.messageID, id: context.id },
    action: "shell",
    resources: [safeCommand],
  };
  if (typeof ctx.permission?.assert === "function") {
    await ctx.permission.assert(input);
    return;
  }
  context.signal?.throwIfAborted();
  const info = await request(["get", "/api/info"], context.signal);
  if (info.pid !== process.pid)
    throw new Error(
      "Permission API belongs to another server; command refused",
    );
  if (typeof ctx.event?.subscribe !== "function")
    throw new Error("Permission event stream unavailable; command refused");

  const id = `per_${randomUUID()}`;
  const controller = new AbortController();
  const signal = context.signal
    ? AbortSignal.any([controller.signal, context.signal])
    : controller.signal;
  // Listen before creating the request so a fast human response is not lost.
  const decision = subscribePermissionReply(
    ctx,
    context.sessionID,
    id,
    signal,
    "Permission event stream closed; command refused",
  );
  try {
    const { sessionID, ...payload } = input;
    const response = await request(
      [
        "post",
        `/api/session/${encodeURIComponent(sessionID)}/permission`,
        "--data",
        JSON.stringify({ ...payload, id }),
      ],
      signal,
    );
    const result = response.data ?? response;
    if (result.id !== id)
      throw new Error("Permission request identity mismatch");
    if (result.effect === "allow") return;
    if (result.effect !== "ask") throw new Error("Shell permission denied");
    const outcome = await awaitDecisionWithSignal(decision, signal);
    signal.throwIfAborted();
    if (outcome.error) throw outcome.error;
    if (outcome.reply !== "once" && outcome.reply !== "always")
      throw new Error("Shell permission rejected");
  } finally {
    controller.abort();
    await settleDecision(decision);
  }
}

/** Operator-only transitions require a fresh interactive answer, never a saved allow. */
export async function assertOperatorDecision(
  ctx: any,
  context: any,
  resource: string,
  request = localApi,
): Promise<void> {
  const sessionID = assertValidSessionId(context?.sessionID);
  const safeResource = sanitizePromptResource(resource);
  if (typeof ctx.permission?.explicit === "function") {
    const reply = await ctx.permission.explicit({
      context,
      resource: safeResource,
    });
    if (reply !== "once")
      throw new Error("An explicit operator decision is required");
    return;
  }
  context.signal?.throwIfAborted();
  const info = await request(["get", "/api/info"], context.signal);
  if (info.pid !== process.pid)
    throw new Error(
      "Permission API belongs to another server; decision refused",
    );
  if (typeof ctx.event?.subscribe !== "function")
    throw new Error("Permission event stream unavailable; decision refused");
  const id = `per_${randomUUID()}`;
  const controller = new AbortController();
  const signal = context.signal
    ? AbortSignal.any([controller.signal, context.signal])
    : controller.signal;
  const decision = subscribePermissionReply(
    ctx,
    sessionID,
    id,
    signal,
    "Permission event stream closed; decision refused",
  );
  try {
    const response = await request(
      [
        "post",
        `/api/session/${encodeURIComponent(sessionID)}/permission`,
        "--data",
        JSON.stringify({
          id,
          agent: context.agent,
          source: {
            type: "tool",
            messageID: context.messageID,
            id: context.id,
          },
          action: "harness_operator",
          resources: [safeResource],
        }),
      ],
      signal,
    );
    const result = response.data ?? response;
    if (result.id !== id)
      throw new Error("Permission request identity mismatch");
    // The base policy allows unknown actions. That is not a human decision.
    if (result.effect !== "ask")
      throw new Error(
        "harness_operator must be configured as ask; decision refused",
      );
    const outcome = await awaitDecisionWithSignal(decision, signal);
    signal.throwIfAborted();
    if (outcome.error) throw outcome.error;
    if (outcome.reply !== "once")
      throw new Error("The operator must approve this transition once");
  } finally {
    controller.abort();
    await settleDecision(decision);
  }
}
