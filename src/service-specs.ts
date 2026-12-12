/**
 * Backing-service launch specs for MCP tools whose server must already be
 * running (an intercepting proxy, a disassembler server, a browser driver).
 *
 * The specs are data the operator writes, never code: the core stays
 * host-neutral and names no tool, path or port of its own. These pure helpers
 * only parse the config and decide whether a failed observation matches a
 * spec; starting the process and retrying is the host's job.
 */

export interface ServiceSpec {
  /** A short identifier, e.g. "burp". */
  id: string;
  /** Regex (as a string) matched against the tool name of a failed call. */
  toolMatch: string;
  /** Regex (as a string) matched against the failed call's output/error. */
  errorMatch: string;
  /** The argv to start the service, launched detached by the host. */
  launch: string[];
  /** Optional TCP port the host may poll to confirm readiness. */
  readyPort?: number;
  /** Milliseconds before the same service may be relaunched. Default 60000. */
  cooldownMs?: number;
}

const DEFAULT_COOLDOWN_MS = 60_000;

/**
 * Generic bootstrap specs for well-known tools, by binary name — never a host
 * path. They let a service start the first time with no operator config; a
 * learned launch (a command confirmed to have worked) overrides them, and so
 * does an operator spec of the same id. Only tools with a plausible generic
 * launch are listed; the rest are left to the config or to a learned command.
 */
export const DEFAULT_SERVICE_SPECS: readonly ServiceSpec[] = [
  {
    id: "burp",
    toolMatch: "(?:^|__)burp|burpsuite",
    errorMatch: "control_unavailable|ECONNREFUSED|not running|connection refused",
    launch: ["burpsuite"],
    // Burp's REST API port: if it is open, Burp is already up, so a failure is a
    // connection/config issue and a second Burp must not be launched.
    readyPort: 1337,
    cooldownMs: 120_000,
  },
];

/**
 * Merge operator config over the built-in defaults by id: an operator spec with
 * the same id replaces the default, and a new id adds to the set. The result is
 * what matchServiceSpec runs against.
 */
export function mergeServiceSpecs(
  defaults: readonly ServiceSpec[],
  config: readonly ServiceSpec[],
): ServiceSpec[] {
  const byId = new Map<string, ServiceSpec>();
  for (const spec of defaults) byId.set(spec.id, spec);
  for (const spec of config) byId.set(spec.id, spec);
  return [...byId.values()];
}

/**
 * The argv to launch a service: a learned command (one confirmed to have
 * brought the service up) wins over the spec's own launch, so a refined command
 * replaces the generic default without editing code or config.
 */
export function resolveLaunch(
  spec: ServiceSpec,
  learned: Readonly<Record<string, string[]>> | undefined,
): string[] {
  const command = learned?.[spec.id];
  if (Array.isArray(command) && command.length && command.every((a) => typeof a === "string"))
    return [...command];
  return [...spec.launch];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" && value !== null && !Array.isArray(value)
  );
}

/** A regex string that compiles and is bounded; a bad pattern disables the spec
 *  rather than throwing at match time. */
function safeRegex(pattern: string): RegExp | null {
  if (typeof pattern !== "string" || !pattern.trim() || pattern.length > 500)
    return null;
  try {
    return new RegExp(pattern, "i");
  } catch {
    return null;
  }
}

/**
 * Parse and validate the service-specs config. A malformed entry is dropped,
 * not fatal: a typo in one spec must never take the whole mechanism down. An
 * empty or absent config yields an empty list, so the feature is simply off.
 */
export function parseServiceSpecs(text: string): ServiceSpec[] {
  if (typeof text !== "string" || !text.trim()) return [];
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return [];
  }
  const list = Array.isArray(raw) ? raw : [];
  const out: ServiceSpec[] = [];
  const seen = new Set<string>();
  for (const item of list) {
    if (!isPlainObject(item)) continue;
    const id = typeof item.id === "string" ? item.id.trim() : "";
    const toolMatch =
      typeof item.toolMatch === "string" ? item.toolMatch : "";
    const errorMatch =
      typeof item.errorMatch === "string" ? item.errorMatch : "";
    const launch = Array.isArray(item.launch)
      ? item.launch.filter((a): a is string => typeof a === "string")
      : [];
    if (!id || seen.has(id)) continue;
    if (!safeRegex(toolMatch) || !safeRegex(errorMatch)) continue;
    if (!launch.length || launch.length !== (item.launch as unknown[]).length)
      continue;
    const spec: ServiceSpec = { id, toolMatch, errorMatch, launch };
    if (typeof item.readyPort === "number" && Number.isInteger(item.readyPort))
      spec.readyPort = item.readyPort;
    spec.cooldownMs =
      typeof item.cooldownMs === "number" && item.cooldownMs > 0
        ? item.cooldownMs
        : DEFAULT_COOLDOWN_MS;
    seen.add(id);
    out.push(spec);
  }
  return out;
}

/**
 * The spec whose tool and error patterns both match a failed call, or null.
 * The tool name identifies which service; the error pattern confirms the
 * failure is the service being unavailable rather than an ordinary tool error,
 * so an authentic result is never mistaken for a dead backend.
 */
export function matchServiceSpec(
  specs: readonly ServiceSpec[],
  tool: string,
  output: string,
): ServiceSpec | null {
  const toolName = String(tool ?? "");
  const text = String(output ?? "");
  for (const spec of specs) {
    const toolRe = safeRegex(spec.toolMatch);
    const errRe = safeRegex(spec.errorMatch);
    if (!toolRe || !errRe) continue;
    if (toolRe.test(toolName) && errRe.test(text)) return spec;
  }
  return null;
}

/** Whether a service may be (re)launched now given its last launch time. */
export function serviceLaunchAllowed(
  spec: ServiceSpec,
  lastLaunchMs: number | undefined,
  nowMs: number,
): boolean {
  if (!lastLaunchMs) return true;
  const cooldown = spec.cooldownMs ?? DEFAULT_COOLDOWN_MS;
  return nowMs - lastLaunchMs >= cooldown;
}
