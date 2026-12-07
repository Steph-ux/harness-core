const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { makeContext, loadPlugin, unloadPlugins } = require("./opencode-fixture.cjs");
const CORE = path.resolve(__dirname, "..");

module.exports = async ({ assert, jiti, modules, skip }) => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "harness-process-"));
  const state = path.join(workspace, "state");
  process.env.HARNESS_STATE_ROOT = state;
  process.env.HARNESS_CORE = CORE;
  const { ProcessRegistry, spawnTraced, readTrace, processStatus, verifiedOutcome } = jiti(path.join(CORE, "src/process.ts"));
  const registry = new ProcessRegistry(state);
  const { KnowledgeStore } = jiti(path.join(CORE, "src/store.ts"));
  const { observationId } = jiti(path.join(CORE, "src/observation-id.ts"));
  const fixture = makeContext(workspace);
  const { default: plugin, assertOperatorDecision, assertProcessPermission } = jiti(path.join(CORE, "opencode/plugin.ts"));
  const { localApi } = jiti(path.join(CORE, "opencode/permissions.ts"));
  await loadPlugin(plugin, fixture.ctx);
  const context = { sessionID: "ses_process", agent: "build", messageID: "msg_process", id: "call_process", signal: new AbortController().signal };
  const call = async (input, sessionID = context.sessionID) => JSON.parse((await fixture.tools.get("cyber_process").execute(input, { ...context, sessionID })).content);
  const until = async (predicate) => {
    const end = Date.now() + 8000;
    while (!predicate() && Date.now() < end) await new Promise((resolve) => setTimeout(resolve, 30));
    assert.ok(predicate(), "process reached the expected state");
  };
  try {
    assert.ok(fixture.tools.has("cyber_process"));
    fixture.ctx.permission = { ...(fixture.ctx.permission || {}), explicit: async () => "always" };
    await assert.rejects(
      () =>
        fixture.tools.get("cyber_toolbox").execute(
          { action: "ensure", name: "nmap" },
          context,
        ),
      /explicit operator decision|once/,
      "ensure does not install without a once decision",
    );
    let deliver;
    const oldApi = {
      permission: {},
      event: { subscribe: async function* ({ signal }) {
        while (!signal.aborted) {
          const event = await new Promise((resolve) => {
            deliver = resolve;
            signal.addEventListener("abort", () => resolve(null), { once: true });
          });
          if (event) yield event;
        }
      } },
    };
    const permissionRequest = (effect, reply) => async (args) => {
      if (args[0] === "get") return { pid: process.pid };
      const input = JSON.parse(args[3]);
      assert.equal(input.action, "shell");
      assert.deepEqual(input.resources, ["echo permitted"]);
      if (reply) deliver({ type: "permission.replied", data: { sessionID: context.sessionID, requestID: input.id, reply } });
      return { data: { id: input.id, effect } };
    };
    await assertProcessPermission(oldApi, context, "echo permitted", permissionRequest("allow"));
    await assert.rejects(() => assertProcessPermission(oldApi, context, "echo permitted", permissionRequest("deny")), /denied/);
    await assertProcessPermission(oldApi, context, "echo permitted", permissionRequest("ask", "once"));
    await assert.rejects(() => assertProcessPermission(oldApi, context, "echo permitted", permissionRequest("ask", "reject")), /rejected/);
    await assert.rejects(() => assertProcessPermission(oldApi, context, "echo permitted", async () => ({ pid: -1 })), /another server/);
    await assert.rejects(() => localApi(["get", "/api/info"]), /requires the standalone host binary/);
    await assert.rejects(
      () => assertProcessPermission(oldApi, { ...context, sessionID: ".." }, "echo permitted", permissionRequest("allow")),
      /Invalid session identifier/,
    );
    await assertProcessPermission(
      oldApi,
      context,
      "echo \x1b[31mred\u202ebidi",
      async (args) => {
        if (args[0] === "get") return { pid: process.pid };
        const input = JSON.parse(args[3]);
        assert.deepEqual(input.resources, ["echo redbidi"]);
        return { data: { id: input.id, effect: "allow" } };
      },
    );
    const explicitApi = { permission: {}, event: oldApi.event };
    const operatorRequest = (effect, reply) => async (args) => {
      if (args[0] === "get") return { pid: process.pid };
      const input = JSON.parse(args[3]);
      assert.equal(input.action, "harness_operator");
      if (reply) deliver({ type: "permission.replied", data: { sessionID: context.sessionID, requestID: input.id, reply } });
      return { data: { id: input.id, effect } };
    };
    await assertOperatorDecision(explicitApi, context, "approve:test", operatorRequest("ask", "once"));
    await assert.rejects(
      () => assertOperatorDecision(explicitApi, context, "approve:test", operatorRequest("allow")),
      /configured as ask/,
    );
    await assert.rejects(
      () => assertOperatorDecision(explicitApi, context, "approve:test", operatorRequest("ask", "always")),
      /approve this transition once/,
    );
    await assert.rejects(() => call({ action: "unknown" }), /Invalid process action/);
    // The command must resolve on the platform before the deadline is checked,
    // so this uses the running interpreter rather than a POSIX builtin.
    await assert.rejects(
      () => call({ action: "run", argv: [process.execPath], timeout: 601 }),
      /Invalid timeout/,
    );
    fixture.ctx.permission.assert = async () => { throw new Error("denied"); };
    await assert.rejects(
      () => call({
        action: "run",
        argv: [process.execPath, "-e", "require('node:fs').writeFileSync('forbidden','x')"],
      }),
      /denied/,
    );
    assert.equal(fs.existsSync(path.join(workspace, "forbidden")), false);
    fixture.ctx.permission.assert = async () => {};
    const moved = path.join(workspace, "moved");
    fs.mkdirSync(moved);
    fixture.sessions.set("ses_process", moved);
    if (process.platform !== "linux") {
      const probe = path.join(workspace, "need-argv.log");
      assert.throws(
        () =>
          spawnTraced("echo", {
            cwd: workspace,
            logPath: probe,
            deadlineMs: 1000,
          }),
        /need argv/,
        "a traced command without argv is refused off Linux",
      );
    }
    const record = await call({
      action: "run",
      argv: [process.execPath, "-e", "console.log(process.cwd()); console.log('api_key=not-a-real-secret'); setTimeout(()=>{}, 10000)"],
      timeout: 2,
    });
    assert.equal(record.cwd, moved, "the session directory is authoritative");
    await until(() => readTrace(record.logPath).includes(moved));
    assert.match((await call({ action: "read", id: record.id })).trace, /api_key=<REDACTED>/);
    await fixture.hooks.get("execute.after")({
      tool: "cyber_process", sessionID: "ses_process", id: "call-process-read",
      input: { action: "read", id: record.id }, status: "completed",
      result: { content: JSON.stringify(await call({ action: "read", id: record.id })) },
    });
    const proof = new KnowledgeStore(path.join(state, "knowledge.sqlite"));
    assert.equal(
      proof.evidence(record.scope, [observationId("ses_process", "call-process-read")]).length,
      1,
      "operational harness tools leave observations",
    );
    proof.close();
    if (process.platform === "linux")
      assert.equal(fs.statSync(record.logPath).mode & 0o777, 0o600);
    const recovered = new ProcessRegistry(state);
    assert.equal(recovered.get(record.scope, record.id).pid, record.pid);
    await assert.rejects(() => call({ action: "read", id: record.id }, "ses_other"), /Unknown process/);
    await assert.rejects(() => call({ action: "read", id: record.id, tail: -1 }), /Invalid trace tail/);
    const event = fixture.contextEvent({ sessionID: "ses_process" });
    await fixture.hooks.get("context")(event);
    assert.ok(event.system.some((block) => block.text.includes(record.id)), "running commands travel in the capsule");
    await call({ action: "stop", id: record.id });
    await until(() => processStatus(recovered.get(record.scope, record.id)) === "stopped");

    // Process-group ownership, /proc identity and POSIX shells stay Linux-only.
    if (process.platform !== "linux")
      skip("process-group supervision, /proc identity and POSIX shells are Linux-only");

    // An entirely separate host exits before its command's deadline.
    const launcher = path.join(workspace, "launcher.cjs");
    fs.writeFileSync(launcher, `
      const {createJiti} = require(${JSON.stringify(path.join(modules, "jiti"))});
      const jiti = createJiti(__filename);
      const {ProcessRegistry,spawnTraced} = jiti(${JSON.stringify(path.join(CORE, "src/process.ts"))});
      const registry = new ProcessRegistry(${JSON.stringify(state)});
      const record = registry.prepare("crash-scope","ses_crash","trap '' TERM; echo survived; sleep 20",${JSON.stringify(workspace)},3000);
      const started = spawnTraced(record.command,{cwd:record.cwd,logPath:record.logPath,deadlineMs:record.deadlineMs});
      const stored = registry.add({...record,pid:started.pid});
      console.log(JSON.stringify(stored));
      process.exit(0);
    `);
    const launched = spawnSync(process.execPath, [launcher], { encoding: "utf8", timeout: 5000 });
    assert.equal(launched.status, 0, launched.stderr);
    const orphan = JSON.parse(launched.stdout.trim());
    assert.equal(processStatus(orphan), "running", "the command survives the host exit");
    await until(() => processStatus(orphan) === "timed_out");
    assert.match(readTrace(orphan.logPath), /survived/);
    assert.equal(new ProcessRegistry(state).get("crash-scope", orphan.id).id, orphan.id);
    const fake = { ...orphan, runKey:undefined, pid: process.pid, identity: "old-boot:old-pid" };
    registry.add(fake);
    // Simulate a stale record instead of allowing add() to refresh its identity.
    const records = JSON.parse(fs.readFileSync(path.join(state, "processes.json")));
    records.find((entry) => entry.id === orphan.id).identity = "old-boot:old-pid";
    delete records.find((entry) => entry.id === orphan.id).runKey;
    fs.writeFileSync(path.join(state, "processes.json"), JSON.stringify(records));
    assert.throws(()=>registry.stop("crash-scope",orphan.id),/Unknown process identity/);
    assert.equal(processStatus(fake), "unknown", "a reused pid is not treated as the old command");
    const legacyLog = path.join(workspace, "legacy.log");
    fs.writeFileSync(legacyLog, "trace\n");
    const legacy = {
      ...orphan,
      id: "proc-legacy",
      runKey: "legacy-run",
      logPath: legacyLog,
      pid: 2147483647,
      deadlineMs: 1000,
      startedAt: new Date(Date.now() - 60000).toISOString(),
    };
    fs.writeFileSync(
      legacyLog + ".result.json",
      JSON.stringify({
        runKey: "legacy-run",
        status: "succeeded",
        exitCode: 0,
        finishedAt: new Date().toISOString(),
      }),
    );
    assert.equal(
      verifiedOutcome(legacy),
      undefined,
      "a terminal result without its trace hash is unknown, not a tampered trace",
    );
    assert.equal(
      processStatus(legacy),
      "unknown",
      "processStatus returns unknown for terminal result missing traceHash/traceBytes",
    );
    fs.writeFileSync(
      legacyLog + ".result.json",
      JSON.stringify({
        runKey: "legacy-run",
        status: "running",
        startedAt: legacy.startedAt,
      }),
    );
    assert.equal(
      processStatus(legacy),
      "unknown",
      "a dead supervisor leaves no running command",
    );
    assert.equal(
      verifiedOutcome(legacy),
      undefined,
      "a running result with no live process is not verified",
    );
    // A row whose process is gone can never be stopped or read: pruning moves
    // it to the archive and keeps the trace, and never touches a live command.
    const live = registry.prepare(
      "prune-scope",
      "ses_prune",
      "sleep 20",
      workspace,
      30000,
    );
    const liveStarted = spawnTraced(live.command, {
      cwd: live.cwd,
      logPath: live.logPath,
      deadlineMs: live.deadlineMs,
    });
    const liveRow = registry.add({ ...live, ...liveStarted });
    const gone = registry.prepare("prune-scope", "ses_prune", "true", workspace, 5000);
    const goneRow = registry.add({ ...gone, pid: 2147483647 });
    fs.mkdirSync(path.dirname(gone.logPath), { recursive: true });
    fs.writeFileSync(gone.logPath, "trace\n");
    const pruned = registry.prune("prune-scope");
    assert.deepEqual(
      pruned.archived,
      [goneRow.id],
      "only the row whose process is gone is archived",
    );
    assert.deepEqual(
      pruned.kept,
      [liveRow.id],
      "a running command stays owned",
    );
    assert.deepEqual(
      registry.list("prune-scope").map((row) => row.id),
      [liveRow.id],
      "the pruned row leaves the live ledger",
    );
    const archive = JSON.parse(
      fs.readFileSync(path.join(state, "processes-archive.json"), "utf8"),
    );
    assert.equal(archive.at(-1).id, goneRow.id, "the archived row keeps its id");
    assert.equal(
      archive.at(-1).status,
      "unknown",
      "the archive records the last known status, never a fabricated result",
    );
    assert.ok(
      !("runKey" in archive.at(-1)),
      "the archive carries no run key",
    );
    assert.ok(
      fs.existsSync(gone.logPath),
      "pruning the row does not delete its trace",
    );
    assert.deepEqual(
      registry.prune("prune-scope"),
      { archived: [], kept: [liveRow.id] },
      "a second pass has nothing left to archive",
    );
    registry.stop("prune-scope", liveRow.id);
    await until(
      () => processStatus(registry.get("prune-scope", liveRow.id)) !== "running",
    );
    assert.deepEqual(
      registry.prune("prune-scope").archived,
      [liveRow.id],
      "a stopped row is archived on the next pass",
    );
    assert.throws(() => registry.tracePath("../../escape"), /Invalid process id/);
    const large = path.join(workspace, "large.log");
    fs.writeFileSync(large, "x".repeat(500000) + "\nlast-line\n");
    assert.match(readTrace(large, 2), /last-line/);
    assert.ok(readTrace(large).length <= 24000);
    // A wrapper that cannot find its target exits 127 with an empty trace;
    // the read says so instead of leaving an empty output as a result.
    const wrapped = await call({
      action: "run",
      argv: ["nice", "no-such-binary-harness"],
      timeout: 5,
    });
    await until(() =>
      ["succeeded", "failed", "timed_out", "stopped"].includes(
        processStatus(registry.get(wrapped.scope, wrapped.id)),
      ),
    );
    const wrappedRead = await call({ action: "read", id: wrapped.id });
    assert.equal(wrappedRead.exitCode, 127, "the wrapper exits 127");
    assert.match(
      String(wrappedRead.diagnosis),
      /127/,
      "the read names the missing-binary case",
    );

    // The executable itself is missing: a spawn error, no exit code.
    const absent = await call({
      action: "run",
      argv: ["/nonexistent/harness-binary"],
      timeout: 5,
    });
    await until(() =>
      ["succeeded", "failed", "timed_out", "stopped"].includes(
        processStatus(registry.get(absent.scope, absent.id)),
      ),
    );
    const absentRead = await call({ action: "read", id: absent.id });
    assert.match(
      String(absentRead.diagnosis),
      /missing/,
      "the read names the missing executable",
    );

    // The tool path: one call archives every launch of this scope whose
    // process is gone, and a finished command cannot stay "owned" forever.
    const pruneCall = await call({ action: "prune" });
    assert.ok(pruneCall.archived.includes(absent.id), "the finished launch is archived");
    const remaining = await call({ action: "list" });
    assert.ok(
      !remaining.some((row) => row.id === absent.id),
      "an archived launch leaves the owned list",
    );
    const emptyPrune = await call({ action: "prune" });
    assert.deepEqual(emptyPrune.archived, [], "a second prune has nothing to archive");
    await assert.rejects(() => call({ action: "prune-all" }), /Invalid process action/);
    // The archived row is still readable as evidence, with no run key.
    const archivedRows = JSON.parse(
      fs.readFileSync(path.join(state, "processes-archive.json"), "utf8"),
    );
    assert.ok(
      archivedRows.some((row) => row.id === absent.id && row.status === "failed"),
      "the archive keeps the last known status of the archived launch",
    );
    assert.ok(
      archivedRows.every((row) => !("runKey" in row)),
      "no archived row exposes a run key",
    );

    // Regression: PID reuse mismatch in processStatus() returns unknown even during running deadline window.
    if (process.platform === "linux") {
      const { spawn } = require("node:child_process");
      const { atomicWrite } = jiti(path.join(CORE, "src", "util.ts"));
      const dummy = spawn(process.execPath, ["-e", "setTimeout(() => {}, 15000)"], {
        stdio: "ignore",
      });
      const reuseLog = path.join(state, "traces", "proc-reuse-check.log");
      fs.mkdirSync(path.dirname(reuseLog), { recursive: true });
      fs.writeFileSync(reuseLog, "");
      atomicWrite(
        `${reuseLog}.result.json`,
        JSON.stringify({ runKey: "rk-reuse-1", status: "running", startedAt: new Date().toISOString() }),
      );
      try {
        const fakeRec = {
          id: "proc-reuse-check",
          scope: "project-reuse",
          sessionId: "ses_reuse",
          command: "sleep 15",
          cwd: workspace,
          pid: dummy.pid,
          logPath: reuseLog,
          startedAt: new Date().toISOString(),
          deadlineMs: 60000,
          detached: true,
          identity: "00000000-0000-0000-0000-000000000000:999999999",
          runKey: "rk-reuse-1",
        };
        assert.equal(
          processStatus(fakeRec),
          "unknown",
          "processStatus refuses PID reuse when stored identity mismatches /proc identity",
        );
      } finally {
        try {
          dummy.kill("SIGKILL");
        } catch {}
      }

      // Wave 3 audit (#19): supervisor records childPid in .result.json, and stop refuses unknown dead supervisor instead of writing orphaned .stop
      const { processOutcome } = jiti(path.join(CORE, "src/process.ts"));
      const supLive = registry.prepare("childpid-scope", "ses_childpid", "sleep 5", workspace, 15000);
      const supStarted = spawnTraced("sleep 5", {
        cwd: supLive.cwd,
        logPath: supLive.logPath,
        deadlineMs: supLive.deadlineMs,
        argv: [process.execPath, "-e", "setTimeout(() => {}, 5000)"],
      });
      const supRec = registry.add({ ...supLive, ...supStarted });
      await until(() => {
        const out = processOutcome(supRec);
        return typeof out?.childPid === "number" && out.childPid > 0;
      });
      registry.stop("childpid-scope", supRec.id);
      await until(() => processStatus(registry.get("childpid-scope", supRec.id)) !== "running");

      const deadSup = registry.prepare("stop-dead-scope", "ses_deadstop", "sleep 1", workspace, 5000);
      const deadSupRec = registry.add({
        ...deadSup,
        pid: 2147483647,
        detached: true,
        runKey: "rk-dead-sup-stop",
      });
      assert.throws(
        () => registry.stop("stop-dead-scope", deadSupRec.id),
        /Supervisor is no longer running/,
        "stop refuses to write orphaned .stop file when supervisor is dead/unknown",
      );
      assert.equal(
        fs.existsSync(`${deadSupRec.logPath}.result.json.stop`),
        false,
        "no orphaned .stop file created on unknown dead supervisor",
      );
    }

    // Wave 1 audit (#8): ProcessRegistry uses withFileLock (stale PID lock recovery + symlink lock refusal).
    const lockPath = path.join(state, "processes.json.lock");
    fs.writeFileSync(
      lockPath,
      JSON.stringify({ pid: 999999, createdAt: Date.now() }),
      { mode: 0o600 },
    );
    const staleRecovered = registry.prune("project-stale-test");
    assert.deepEqual(staleRecovered.archived, [], "stale dead-PID lock is recovered cleanly via withFileLock");
    assert.equal(fs.existsSync(lockPath), false, "recovered lock file is removed after completion");
    const dummyTarget = path.join(workspace, "lock-symlink-target.txt");
    fs.writeFileSync(dummyTarget, "x");
    fs.symlinkSync(dummyTarget, lockPath);
    try {
      assert.throws(
        () => registry.prune("project-symlink-test"),
        /Linked or special harness paths are not allowed/,
        "symlinked process registry lock is refused",
      );
    } finally {
      fs.rmSync(lockPath, { force: true });
    }

  } finally {
    const file = path.join(state, "processes.json");
    for (const record of fs.existsSync(file) ? JSON.parse(fs.readFileSync(file)) : []) {
      try{registry.stop(record.scope,record.id)}catch{}
    }
    await unloadPlugins();
    try {
      fs.rmSync(workspace, { recursive: true, force: true });
    } catch (error) {
      if (process.platform !== "win32") throw error;
    }
  }
};
