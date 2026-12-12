/**
 * The state a resumed session finds, and the review that guards a claim.
 *
 * A capsule carries the running step list and the observations that close it.
 * A review needs observations, and it is checked by a model that has no tools
 * and no sight of the session.
 */
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { makeContext, loadPlugin, unloadPlugins } = require("./opencode-fixture.cjs");

const CORE = path.resolve(__dirname, "..");
const PLUGIN = path.join(CORE, "opencode", "plugin.ts");

module.exports = async ({ assert, jiti }) => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "harness-continuity-"));
  const state = path.join(workspace, "state");
  fs.mkdirSync(state, { recursive: true });
  process.env.HARNESS_STATE_ROOT = state;
  process.env.HARNESS_CORE = CORE;

  const plugin = jiti(PLUGIN).default;
  const { KnowledgeStore } = jiti(path.join(CORE, "src", "store.ts"));
  const { TaskStore } = jiti(path.join(CORE, "src", "tasks.ts"));
  const { capsule, capsuleText, capsuleTask, closingGate } = jiti(
    path.join(CORE, "src", "capsule.ts"),
  );
  const { scopeFor } = jiti(path.join(CORE, "src", "util.ts"));
  const { observationId } = jiti(path.join(CORE, "src", "observation-id.ts"));

  const store = new KnowledgeStore(path.join(state, "knowledge.sqlite"));
  const taskStore = new TaskStore(state);
  const scope = scopeFor(workspace);

  store.upsertSession({
    id: "ses_ctx",
    scope,
    cwd: workspace,
    status: "active",
    updatedAt: new Date().toISOString(),
  });
  const proof = store.recordObservation({
    id: observationId("ses_ctx", "call-proof"),
    sessionId: "ses_ctx",
    scope,
    tool: "shell",
    input: { command: "echo proved" },
    output: "proved\n",
    success: true,
    timestamp: new Date().toISOString(),
  });

  // The rules of the capsule, one by one.
  assert.equal(
    capsuleTask({
      id: "t1",
      title: "open task",
      status: "pending",
    }).status,
    "pending",
    "a pending task travels",
  );
  assert.equal(
    capsuleTask({
      id: "t2",
      title: "blocked without reason",
      status: "blocked",
    }),
    undefined,
    "a blocked task without a reason does not travel",
  );
  assert.equal(
    capsuleTask({
      id: "t3",
      title: "blocked with reason",
      status: "blocked",
      reason: "the target is down",
    }).reason,
    "the target is down",
    "a blocked task travels with its reason",
  );
  assert.equal(
    capsuleTask({
      id: "t4",
      title: "closed without proof",
      status: "completed",
    }),
    undefined,
    "a task closed without proof does not travel",
  );
  assert.deepEqual(
    capsuleTask({
      id: "t5",
      title: "closed with proof",
      status: "completed",
      evidence: [proof.id],
    }).evidence,
    [proof.id],
    "a task closed with proof travels with it",
  );

  // The capsule of a scope.
  const pending = taskStore.add(scope, { title: "still open" });
  const blocked = taskStore.add(scope, { title: "waiting" });
  taskStore.block(scope, blocked.id, "the target refuses the connection");
  const closed = taskStore.add(scope, { title: "done" });
  taskStore.complete(scope, closed.id, [proof.id]);

  const value = capsule(taskStore, store, scope, "ses_ctx");
  const titles = value.tasks.map((task) => task.title);
  assert.ok(titles.includes("still open"), "the open task travels");
  assert.ok(
    titles.includes("waiting"),
    "the blocked task travels with its reason",
  );
  assert.ok(titles.includes("done"), "the closed task travels");
  assert.equal(value.open, 2, "the capsule counts what is still open");
  assert.equal(value.blocked, 1, "the capsule counts what is blocked");
  assert.ok(
    value.observations.some((item) => item.id === proof.id),
    "the proof of the closed task travels with it",
  );
  assert.match(capsuleText(value), /Continuity/, "the capsule is rendered");

  // The closing gate answers "are we done?" from the state.
  assert.equal(
    closingGate({
      scope,
      sessionID: "ses_ctx",
      tasks: [],
      open: 0,
      blocked: 0,
      observations: [],
    }),
    "",
    "a scope with nothing open has no gate",
  );
  const gated = closingGate(value);
  assert.match(gated, /^Closing gate\./, "the gate names itself");
  assert.match(gated, /step\(s\) still open/, "an open step is a blocker");
  assert.match(gated, /step\(s\) blocked/, "a blocked step is a blocker");
  const missionGate = closingGate({
    ...value,
    tasks: [],
    open: 0,
    blocked: 0,
    mission: {
      id: "mission-1",
      title: "Engagement",
      boundaries: "local",
      state: "ACTIVE",
      stages: [
        { id: "scope-validation", state: "COMPLETED" },
        { id: "recon", state: "PENDING" },
      ],
    },
  });
  assert.match(missionGate, /recon \(PENDING\)/, "an open stage is a blocker");
  const closedGate = closingGate({
    ...value,
    tasks: [],
    open: 0,
    blocked: 0,
    mission: {
      id: "mission-2",
      title: "Engagement arrete",
      boundaries: "local",
      state: "CLOSED",
      closed: { reason: "le client a annule", timestamp: "2026-11-15T00:00:00.000Z" },
      stages: [
        { id: "scope-validation", state: "COMPLETED" },
        { id: "recon", state: "PENDING" },
      ],
    },
  });
  assert.equal(
    closedGate,
    "",
    "a closed engagement is over by decision, not an open stage",
  );
  const finished = {
    scope,
    sessionID: "ses_ctx",
    tasks: [],
    open: 0,
    blocked: 0,
    observations: [],
    mission: {
      id: "mission-3",
      title: "Engagement termine",
      boundaries: "local",
      state: "COMPLETED",
      stages: [{ id: "report", state: "COMPLETED" }],
    },
    workflow: {
      reports: [{ id: "report-3", reviewed: 1 }],
      restitutions: [{ reportId: "report-3" }],
      capitalizations: [],
      cleanup: [],
      cleanupPolicy: "after-restitution-only",
    },
  };
  assert.match(
    closingGate(finished),
    /no recorded capitalization/,
    "a finished engagement with no lesson is not done",
  );
  assert.equal(
    closingGate({
      ...finished,
      workflow: { ...finished.workflow, capitalizations: [{ id: "c1" }] },
    }),
    "",
    "one recorded capitalization, including an explicit none, clears the gate",
  );
  assert.equal(
    closingGate({
      ...finished,
      mission: { ...finished.mission, state: "CLOSED" },
    }),
    "",
    "a closed engagement does not owe a capitalization",
  );
  assert.ok(
    !missionGate.includes("scope-validation"),
    "a closed stage is not a blocker",
  );
  const waiting = closingGate({
    ...value,
    tasks: [],
    open: 0,
    blocked: 0,
    approvals: [{ id: "a1", action: "write", justification: "needs a yes" }],
    processes: [{ id: "p1", command: "sleep 1", status: "running" }],
  });
  assert.match(waiting, /wait for the operator/, "a pending approval is a blocker");
  assert.match(waiting, /still owned/, "an owned command is a blocker");
  // Wave 3.11 regressions: closingGate checks blocked tasks, missing task evidence, and unverified findings
  const unverifiedGate = closingGate({
    ...value,
    tasks: [],
    open: 0,
    blocked: 0,
    findings: [{ id: "f-unv", title: "Unverified bug", severity: "high", status: "unverified" }],
  });
  assert.match(unverifiedGate, /finding\(s\) still unverified/, "closingGate blocks on unverified findings");
  const blockedMismatchGate = closingGate({
    ...value,
    tasks: [{ id: "t-blk", title: "Blocked", status: "blocked", dependsOn: [], reason: "WAF" }],
    open: 0,
    blocked: 0,
  });
  assert.match(blockedMismatchGate, /step\(s\) blocked/, "closingGate counts blocked tasks independently of scalar");
  const unprovenDoneGate = closingGate({
    ...value,
    tasks: [{ id: "t-noev", title: "Claimed", status: "completed", dependsOn: [] }],
    open: 0,
    blocked: 0,
  });
  assert.match(unprovenDoneGate, /lack evidence/, "closingGate refuses completed tasks lacking evidence");
  const withReport = (reviewed, restitutions) => ({
    ...value,
    tasks: [],
    open: 0,
    blocked: 0,
    workflow: {
      reports: [{ id: "report-2", reviewed }],
      restitutions,
      capitalizations: [],
      cleanup: [],
      cleanupPolicy: "after-restitution-only",
    },
  });
  assert.match(
    closingGate(withReport(0, [])),
    /waits for the visual review/,
    "an unreviewed report is a blocker",
  );
  assert.match(
    closingGate(withReport(1, [])),
    /is not restituted/,
    "an approved report is not done until it is restituted",
  );
  assert.equal(
    closingGate(withReport(1, [{ reportId: "report-2" }])),
    "",
    "a reviewed and restituted report leaves no gate",
  );

  // A closed task whose proof is gone does not travel.
  const orphan = taskStore.add(scope, { title: "claimed without proof" });
  taskStore.complete(scope, orphan.id, [proof.id]);
  const tasks = JSON.parse(
    fs.readFileSync(path.join(state, `tasks-${scope}.json`), "utf8"),
  );
  const entry = tasks.find((task) => task.id === orphan.id);
  entry.evidence = ["obs-does-not-exist"];
  fs.writeFileSync(
    path.join(state, `tasks-${scope}.json`),
    JSON.stringify(tasks, null, 1),
  );
  const after = capsule(taskStore, store, scope, "ses_ctx");
  assert.ok(
    after.tasks.some((task) => task.id === orphan.id&&task.status==="blocked"),
    "a task whose proof cannot be resolved remains blocked",
  );
  const failedProof = store.recordObservation({
    id: "obs-failed-proof", sessionId: "ses_ctx", scope, tool: "shell",
    input: {}, output: "command failed", success: false,
    timestamp: new Date().toISOString(),
  });
  const failedTask = taskStore.add(scope, { title: "closed with failed proof" });
  taskStore.complete(scope, failedTask.id, [failedProof.id]);
  assert.ok(
    capsule(taskStore, store, scope, "ses_ctx").tasks.some((task) => task.id === failedTask.id&&task.status==="blocked"),
    "a completed task backed only by failures remains blocked",
  );
  const tooMany = taskStore.add(scope, { title: "too many proofs" });
  assert.throws(
    () => taskStore.complete(scope, tooMany.id, Array.from({ length: 21 }, (_, i) => `obs-${i}`)),
    /at most 20/,
    "proof ids are rejected before persistence instead of being truncated",
  );

  const corruptRoot = path.join(workspace, "corrupt-tasks");
  fs.mkdirSync(corruptRoot);
  const corruptStore = new TaskStore(corruptRoot);
  fs.writeFileSync(path.join(corruptRoot, `tasks-${scope}.json`), "{broken");
  assert.throws(
    () => corruptStore.add(scope, { title: "must not overwrite" }),
    /JSON/,
    "corrupt task state fails closed",
  );
  assert.equal(
    fs.readFileSync(path.join(corruptRoot, `tasks-${scope}.json`), "utf8"),
    "{broken",
    "corrupt task state remains available for recovery",
  );

  // The plugin injects the capsule, and the review is a tool.
  const fixture = makeContext(workspace);
  await loadPlugin(plugin, fixture.ctx);
  assert.ok(fixture.tools.has("cyber_review"), "the plugin exposes the review");

  const event = fixture.contextEvent({ sessionID: "ses_ctx" });
  await fixture.hooks.get("context")(event);
  const injected = event.system
    .map((block) => String(block.text ?? ""))
    .find((text) => text.startsWith("Continuity."));
  assert.ok(injected, "the capsule is injected in the prompt");
  assert.ok(
    injected.includes("still open"),
    "the injected capsule carries the running step list",
  );
  const injectedGate = event.system
    .map((block) => String(block.text ?? ""))
    .find((text) => text.startsWith("Closing gate."));
  assert.ok(injectedGate, "the closing gate is injected while work is open");
  assert.match(
    injectedGate,
    /step\(s\) still open/,
    "the gate names what still stands instead of leaving it to the model",
  );

  const { PlatformStore } = jiti(path.join(CORE, "src/platform-store.ts"));
  const platform = new PlatformStore(path.join(state, "platform.sqlite"), store);
  const mission = platform.createMission(scope, "Continuity mission", "Local fixtures only");
  const approval = platform.requestApproval(scope, mission.id, "Await operator", "Needs a decision", "test-agent");
  const chunks = platform.ingest(scope, "source-continuity", "file:///fixture.md", "Fixture reference", "Capsule reference body");
  platform.recall(scope, "ses_ctx", "turn-reference", "Capsule reference", 8000);
  const richEvent = fixture.contextEvent({ sessionID: "ses_ctx" });
  await fixture.hooks.get("context")(richEvent);
  const richText = richEvent.system.find((block) => block.text.startsWith("Continuity.")).text;
  assert.ok(richText.includes(mission.id), "the active mission travels");
  assert.ok(richText.includes("cyber_mission action=create"), "open mission clarifies switching to a new target via create");
  assert.ok(richText.includes("WAITING_APPROVAL") || richText.includes("Waiting"), "a pending scope is never shown as approved");
  assert.ok(richText.includes(approval.id), "pending approvals travel in compact text");
  assert.ok(chunks.some((chunk) => richText.includes(chunk.id)), "recalled references travel in compact text");

  // Hierarchical CherryTree task tree renders indented children with IDs, plus cross-session scope carryover.
  const parentTask = taskStore.add(scope, { title: "domain:example.test", missionId: mission.id });
  const childTask = taskStore.add(scope, { title: "domain:example.test — tls", parent: parentTask.id });
  platform.upsertEntity(scope, {
    type: "domain",
    key: "example.test",
    observationIds: [proof.id],
  });
  // A web surface discovered but not probed should drive the surface-depth nudge.
  platform.upsertEntity(scope, {
    type: "url",
    key: "https://example.test/admin",
    observationIds: [proof.id],
  });
  const ctrlProof = store.recordObservation({
    id: observationId("ses_ctx", "call-ctrl"),
    sessionId: "ses_ctx",
    scope,
    tool: "shell",
    input: { command: "echo control" },
    output: "control output\n",
    success: true,
    timestamp: new Date().toISOString(),
  });
  platform.createFinding(scope, {
    missionId: mission.id,
    title: "Cross-session test finding",
    severity: "medium",
    description: "Carried across sessions in Continuity.",
    limitations: "Synthetic fixture.",
    evidence: [proof.id, ctrlProof.id],
    sources: [chunks[0].id],
    checks: [
      { observationId: proof.id, contains: "proved", purpose: "reproduction" },
      { observationId: ctrlProof.id, contains: "control", purpose: "negative-control" },
    ],
  });
  const criticalFinding = platform.createFinding(scope, {
    missionId: mission.id,
    title: "Unauthenticated admin takeover",
    severity: "critical",
    description: "A severe result that must reach the operator at once.",
    limitations: "Synthetic fixture.",
    evidence: [proof.id, ctrlProof.id],
    sources: [chunks[0].id],
    checks: [
      { observationId: proof.id, contains: "proved", purpose: "reproduction" },
      { observationId: ctrlProof.id, contains: "control", purpose: "negative-control" },
    ],
  });
  const resumedEvent = fixture.contextEvent({ sessionID: "ses_resume_scope" });
  await fixture.hooks.get("context")(resumedEvent);
  const criticalBlock = resumedEvent.system.find(
    (block) => typeof block?.text === "string" && block.text.startsWith("Critical findings."),
  );
  assert.ok(criticalBlock, "a critical finding is surfaced as a dedicated alert block");
  assert.ok(criticalBlock.text.includes(criticalFinding.id), "the alert names the finding id");
  assert.match(criticalBlock.text, /Tell the operator now/, "the alert directs an immediate report");
  const surfaceBlock = resumedEvent.system.find(
    (block) => typeof block?.text === "string" && block.text.startsWith("Surface not yet probed."),
  );
  assert.ok(surfaceBlock, "an unprobed web surface drives a surface-depth nudge");
  assert.ok(surfaceBlock.text.includes("https://example.test/admin"), "the nudge names the unprobed asset");
  assert.match(surfaceBlock.text, /HTTP evidence/, "the nudge points at the right tool class");
  const resumedText = resumedEvent.system.find((block) => block.text.startsWith("Continuity.")).text;
  assert.ok(resumedText.includes(`(${parentTask.id}) domain:example.test`), "task tree renders parent id and title");
  assert.ok(resumedText.includes(`    [pending] (${childTask.id}) domain:example.test — tls`), "task tree indents nested child under parent");
  assert.ok(resumedText.includes("cyber_tasks add"), "task tree hints how to update and export couverture.md");
  assert.ok(resumedText.includes(proof.id), "resumed session inherits prior scope observation");
  assert.ok(resumedText.includes("Cross-session test finding"), "resumed session carries mission findings");
  assert.ok(resumedText.includes("Known entities:"), "resumed session carries entity summary");
  assert.ok(resumedText.includes("domain(1: example.test)"), "the entity summary lists the discovered domain");

  platform.decideApproval(scope, approval.id, false, "operator");
  const decided = fixture.contextEvent({ sessionID: "ses_ctx" });
  await fixture.hooks.get("context")(decided);
  assert.ok(!decided.system.some((block) => block.text.includes(approval.id)), "decided approvals no longer wait in the capsule");
  const foreignDirectory = path.join(workspace, "foreign");
  fs.mkdirSync(foreignDirectory);
  fixture.sessions.set("ses_foreign", foreignDirectory);
  const foreign = fixture.contextEvent({ sessionID: "ses_foreign" });
  await fixture.hooks.get("context")(foreign);
  assert.ok(!foreign.system.some((block) => block.text.includes(mission.id)), "another scope cannot see the mission");
  assert.ok(!foreign.system.some((block) => block.text.includes("Cross-session test finding")), "another scope cannot see findings");
  assert.ok(!foreign.system.some((block) => block.text.includes("example.test")), "another scope cannot see entities or tasks");
  assert.ok(!foreign.system.some((block) => chunks.some((chunk) => block.text.includes(chunk.id))), "another scope cannot see recalled references");
  const toolHook = fixture.hooks.get("execute.after");
  await toolHook({
    tool: "shell", sessionID: "ses_move", id: "call-before-move",
    input: { command: "echo before" }, status: "completed",
    result: { content: [{ type: "text", text: "before" }], metadata: { exit: 0 } },
  });
  const movedDirectory = path.join(workspace, "moved");
  fs.mkdirSync(movedDirectory);
  fixture.sessions.set("ses_move", movedDirectory);
  await toolHook({
    tool: "shell", sessionID: "ses_move", id: "call-after-move",
    input: { command: "echo after" }, status: "completed",
    result: { content: [{ type: "text", text: "after" }], metadata: { exit: 0 } },
  });
  assert.equal(
    store.evidence(scopeFor(movedDirectory), [observationId("ses_move", "call-after-move")]).length,
    1,
    "a moved session records new evidence in its current scope",
  );
  const emptyTreeText = capsuleText({ scope, sessionID: "ses_empty", tasks: [], open: 0, blocked: 0, observations: [], mission: { id: mission.id, title: "Continuity mission", boundaries: "Local fixtures only", state: "WAITING_APPROVAL", stages: [] } });
  assert.match(emptyTreeText, /Continuity mission/, "a mission-only capsule is not discarded");
  assert.match(emptyTreeText, /Task tree: empty/, "an active mission with no tasks surfaces CherryTree task-tree guidance");

  // Auto-sync: a context turn refreshes couverture.md for the active mission,
  // so the TODO stays current across long tool-only bursts with no cyber_tasks.
  const syncRoot = path.join(workspace, "engagement-autosync");
  const syncMission = platform.createMission(
    scope,
    "Auto-sync mission",
    "Local fixtures only",
    undefined,
    syncRoot,
  );
  platform.bindSessionMission(scope, "ses_autosync", syncMission.id);
  taskStore.add(scope, { title: "recon surface", missionId: syncMission.id });
  const coverageFile = path.join(syncRoot, "couverture.md");
  assert.equal(
    fs.existsSync(coverageFile),
    false,
    "no coverage file before a context turn",
  );
  const syncEvent = fixture.contextEvent({ sessionID: "ses_autosync" });
  await fixture.hooks.get("context")(syncEvent);
  assert.ok(
    fs.existsSync(coverageFile),
    "a context turn syncs couverture.md for the active mission without an explicit cyber_tasks call",
  );
  assert.match(
    fs.readFileSync(coverageFile, "utf8"),
    /recon surface/,
    "the synced coverage map reflects the current task tree",
  );
  platform.close();

  // A review needs observations.
  const call = (input, sessionID = "ses_ctx") =>
    fixture.tools.get("cyber_review").execute(input, {
      sessionID,
      agent: "build",
      messageID: "msg_test",
      id: "call-review",
      progress: () => {},
      signal: new AbortController().signal,
    });
  await assert.rejects(
    () =>
      call({ action: "run", claim: "something happened" }, "ses_without_anything"),
    /needs an observation/,
    "a review without observation is refused",
  );

  // A review is checked by a model that has no tools and no session.
  fixture.answer.value = JSON.stringify({
    verdict: "confirmed",
    reason: "the observation shows it",
    evidence: [proof.id],
  });
  const callsBefore = fixture.generated.length;
  const verdict = JSON.parse(
    (await call({ action: "run", claim: "the command printed proved" })).content,
  );
  assert.equal(verdict.verdict, "confirmed", "the verdict is recorded");
  assert.deepEqual(verdict.evidence, [proof.id], "the verdict cites the proof");
  assert.equal(
    fixture.generated.length - callsBefore,
    1,
    "the verifier was called once for the review",
  );
  assert.match(
    fixture.generated[callsBefore].prompt,
    /the command printed proved/,
    "the verifier receives the claim",
  );
  assert.match(
    fixture.generated[0].prompt,
    new RegExp(proof.id),
    "the verifier receives the observations",
  );
  const reviews = store.reviews(scope, 10);
  assert.equal(reviews.length, 1, "the review is recorded in the store");
  assert.equal(reviews[0].status, "completed", "the review reached its end");

  // A confirmation that cites nothing is not a confirmation.
  fixture.answer.value = JSON.stringify({
    verdict: "confirmed",
    reason: "trust me",
    evidence: [],
  });
  const empty = JSON.parse(
    (await call({ action: "run", claim: "another claim" })).content,
  );
  assert.equal(empty.verdict, "unsupported", "a confirmation without a citation is not one");

  // A citation nobody provided is dropped.
  fixture.answer.value = JSON.stringify({
    verdict: "confirmed",
    reason: "trust me",
    evidence: ["obs-not-provided"],
  });
  const forged = JSON.parse(
    (await call({ action: "run", claim: "a third claim" })).content,
  );
  assert.deepEqual(forged.evidence, [], "a forged citation is dropped");
  assert.equal(forged.verdict, "unsupported", "a forged citation does not confirm");

  // The verifier: no provider is hardcoded-blocked. Any active session model
  // (including opencode) is tried first, and if it refuses a direct call the
  // harness falls back to the next configured provider.
  const freeTier = fixture.contextEvent({
    sessionID: "ses_ctx",
    model: { providerID: "opencode", id: "beam-free" },
  });
  await fixture.hooks.get("context")(freeTier);
  const before = fixture.generated.length;
  await call({ action: "run", claim: "a fourth claim" });
  const used = fixture.generated[fixture.generated.length - 1].model;
  assert.equal(
    used.providerID,
    "opencode",
    "the active session model is not hardcoded-blocked",
  );
  assert.ok(fixture.generated.length > before, "the verifier was called again");

  // If the active session model refuses, the harness falls back to another provider.
  const origGenerate = fixture.ctx.generate.text;
  fixture.ctx.generate.text = async (request) => {
    if (request.model?.providerID === "opencode")
      throw new Error("Free usage limit reached");
    return origGenerate(request);
  };
  await call({ action: "run", claim: "a fourth-and-a-half claim" });
  const fallbackUsed = fixture.generated[fixture.generated.length - 1].model;
  assert.equal(
    fallbackUsed.providerID,
    "Ed",
    "the harness falls back to another configured provider when the first refuses",
  );
  fixture.ctx.generate.text = origGenerate;

  // With no active session model and no configured provider, the review says so plainly.
  fixture.models = [];
  await assert.rejects(
    () =>
      fixture.tools.get("cyber_review").execute(
        { action: "run", claim: "a fifth claim", observationIds: [proof.id] },
        {
          sessionID: "ses_no_model",
          agent: "build",
          messageID: "msg_no_model",
          id: "call_no_model",
          progress: () => {},
          signal: new AbortController().signal,
        },
      ),
    /no model can serve the harness/,
    "the review says that no verifier is available",
  );

  const { configuredMaxParallel, DEFAULT_CONFIG } = jiti(
    path.join(CORE, "src", "types.ts"),
  );
  assert.equal(DEFAULT_CONFIG.maxParallel, 6, "default maxParallel is 6");
  assert.equal(configuredMaxParallel(undefined), 6, "unset HARNESS_MAX_PARALLEL defaults to 6");
  assert.equal(configuredMaxParallel("10"), 10, "HARNESS_MAX_PARALLEL overrides parallel limit");
  assert.equal(configuredMaxParallel("99"), 12, "HARNESS_MAX_PARALLEL clamps upper bound to 12");
  assert.equal(configuredMaxParallel("0"), 1, "HARNESS_MAX_PARALLEL clamps lower bound to 1");
  assert.equal(configuredMaxParallel("invalid"), 6, "invalid HARNESS_MAX_PARALLEL falls back to default");

  const parWs = fs.mkdtempSync(path.join(os.tmpdir(), "harness-parallel-"));
  const parState = path.join(parWs, "state");
  fs.mkdirSync(parState, { recursive: true });
  const parTasks = new TaskStore(parState);
  const parStore = new KnowledgeStore(path.join(parState, "knowledge.sqlite"));
  const parScope = scopeFor(parWs);
  try {
    const b1 = parTasks.add(parScope, { title: "Auth/JWT testing" });
    const b2 = parTasks.add(parScope, { title: "JS source taint analysis" });
    const b3 = parTasks.add(parScope, { title: "Dependent final check", dependsOn: [b1.id] });
    const prevMax = process.env.HARNESS_MAX_PARALLEL;
    process.env.HARNESS_MAX_PARALLEL = "4";
    try {
      const capText = capsuleText(capsule(parTasks, parStore, parScope, "ses_par"));
      assert.match(
        capText,
        /Parallel delegation \(up to 4 specialized subagents\):/,
        "Continuity surfaces delegable branches with configured HARNESS_MAX_PARALLEL cap",
      );
      assert.ok(capText.includes(`(${b1.id}) Auth/JWT testing`), "ready branch 1 listed for delegation");
      assert.ok(capText.includes(`(${b2.id}) JS source taint analysis`), "ready branch 2 listed for delegation");
      const delegationSection = capText.slice(capText.indexOf("Parallel delegation"));
      assert.equal(
        delegationSection.includes(b3.id),
        false,
        "dependent branch is excluded from parallel delegation",
      );
    } finally {
      if (prevMax === undefined) delete process.env.HARNESS_MAX_PARALLEL;
      else process.env.HARNESS_MAX_PARALLEL = prevMax;
    }
  } finally {
    parStore.close();
    fs.rmSync(parWs, { recursive: true, force: true });
  }

  // Wave 2.8 regression: isolated subsequent mission does not inherit prior mission observations
  const isoWs = fs.mkdtempSync(path.join(os.tmpdir(), "harness-iso-capsule-"));
  const isoState = path.join(isoWs, "state");
  fs.mkdirSync(isoState, { recursive: true });
  const isoTasks = new TaskStore(isoState);
  const isoStore = new KnowledgeStore(path.join(isoState, "knowledge.sqlite"));
  const isoScope = scopeFor(isoWs);
  try {
    const oldTs = new Date(Date.now() - 60_000).toISOString();
    const newTs = new Date(Date.now() + 5_000).toISOString();
    isoStore.upsertSession({
      id: "ses_iso_a",
      scope: isoScope,
      cwd: isoWs,
      status: "completed",
      updatedAt: oldTs,
    });
    const oldObs = isoStore.recordObservation({
      id: "obs-old-mission",
      sessionId: "ses_iso_a",
      scope: isoScope,
      tool: "shell",
      input: { command: "echo mission-a" },
      output: "mission-a",
      success: true,
      timestamp: oldTs,
    });
    const oldTask = isoTasks.add(isoScope, { title: "Reused old proof", missionId: "mis-b" });
    isoTasks.complete(isoScope, oldTask.id, [oldObs.id], "mis-b");
    const isoCap = capsule(isoTasks, isoStore, isoScope, "ses_iso_b", {
      mission: {
        id: "mis-b",
        title: "Mission B",
        boundaries: "example.test",
        state: "PENDING",
        createdAt: newTs,
        isolated: true,
        stages: [],
      },
    });
    assert.equal(
      isoCap.observations.some((o) => o.id === oldObs.id),
      false,
      "isolated new mission does not inherit prior mission observations on resume",
    );
    assert.equal(
      isoCap.tasks.find((t) => t.id === oldTask.id)?.status,
      "blocked",
      "completed task backed only by pre-mission observation becomes blocked",
    );
  } finally {
    isoStore.close();
    fs.rmSync(isoWs, { recursive: true, force: true });
  }

  // Concurrent sessions sharing a scope must never hijack each other's mission,
  // entities, processes, or observations, while subagents inherit their parent's mission.
  const isoSessWs = fs.mkdtempSync(path.join(os.tmpdir(), "harness-sess-isolation-"));
  const isoSessState = path.join(isoSessWs, "state");
  fs.mkdirSync(isoSessState, { recursive: true });
  const prevStateRoot = process.env.HARNESS_STATE_ROOT;
  process.env.HARNESS_STATE_ROOT = isoSessState;
  try {
    const sessFix = makeContext(isoSessWs);
    sessFix.sessions.set("ses_sub_b", isoSessWs);
    const origGet = sessFix.ctx.session.get;
    sessFix.ctx.session.get = async (args) => {
      const base = await origGet(args);
      if (args?.sessionID === "ses_sub_b") {
        return { ...base, parentID: "ses_b" };
      }
      return base;
    };
    const { KnowledgeStore: KS2 } = jiti(path.join(CORE, "src/store.ts"));
    const { PlatformStore: PS2 } = jiti(path.join(CORE, "src/platform-store.ts"));
    const ks2 = new KS2(path.join(isoSessState, "knowledge.sqlite"));
    const ps2 = new PS2(path.join(isoSessState, "platform.sqlite"), ks2);
    const sc2 = scopeFor(isoSessWs);
    // Legacy Session A started working earlier with its own observation & entity
    ks2.upsertSession({
      id: "ses_a_legacy",
      scope: sc2,
      cwd: isoSessWs,
      status: "active",
      updatedAt: "2026-12-01T10:00:00.000Z",
    });
    const obsA = ks2.recordObservation({
      id: "obs-a-legacy",
      sessionId: "ses_a_legacy",
      scope: sc2,
      tool: "shell",
      input: { command: "echo anip" },
      output: "ANIP output\n",
      success: true,
      timestamp: "2026-12-01T10:01:00.000Z",
    });
    ps2.upsertEntity(sc2, {
      type: "domain",
      key: "anip.example",
      observationIds: [obsA.id],
    });
    const pluginMod = jiti(path.join(CORE, "opencode/plugin.ts")).default;
    await loadPlugin(pluginMod, sessFix.ctx);
    const callMission = (sesId, input) =>
      sessFix.tools.get("cyber_mission").execute(input, {
        sessionID: sesId,
        agent: "build",
        messageID: "m",
        id: "c-" + sesId,
        progress: () => {},
        signal: new AbortController().signal,
      });
    const callTasks = (sesId, input) =>
      sessFix.tools.get("cyber_tasks").execute(input, {
        sessionID: sesId,
        agent: "build",
        messageID: "m",
        id: "t-" + sesId,
        progress: () => {},
        signal: new AbortController().signal,
      });
    const callInvestigation = (sesId, input) =>
      sessFix.tools.get("cyber_investigation").execute(input, {
        sessionID: sesId,
        agent: "build",
        messageID: "m",
        id: "i-" + sesId,
        progress: () => {},
        signal: new AbortController().signal,
      });
    // Session B creates Mission B (binds ses_b -> Mission B and sets active_missions -> Mission B)
    const missionB = JSON.parse(
      (
        await callMission("ses_b", {
          action: "create",
          title: "PGS Grove Isolated",
          boundaries: "Target: pgs.example only.",
        })
      ).content,
    );
    const taskB = JSON.parse(
      (await callTasks("ses_b", { action: "add", title: "PGS secret branch" })).content,
    );
    ks2.upsertSession({
      id: "ses_b",
      scope: sc2,
      cwd: isoSessWs,
      status: "active",
      updatedAt: new Date().toISOString(),
    });
    const obsB = ks2.recordObservation({
      id: "obs-b-pgs",
      sessionId: "ses_b",
      scope: sc2,
      tool: "shell",
      input: { command: "echo pgs" },
      output: "PGS output\n",
      success: true,
      timestamp: new Date().toISOString(),
    });
    ps2.upsertEntity(sc2, {
      type: "domain",
      key: "pgs.example",
      observationIds: [obsB.id],
    });

    // Session A (legacy unbound) must NOT be hijacked by Mission B or see Mission B tasks
    const evtA = sessFix.contextEvent({ sessionID: "ses_a_legacy" });
    await sessFix.hooks.get("context")(evtA);
    const textA = evtA.system
      .map((b) => (typeof b?.text === "string" ? b.text : ""))
      .join("\n");
    assert.equal(textA.includes(missionB.id), false, "Session A is never hijacked by Session B's mission");
    assert.equal(textA.includes("pgs.example"), false, "Session A never receives Session B's entities");
    assert.equal(textA.includes("obs-b-pgs"), false, "Session A never inherits Session B's observations");
    assert.equal(textA.includes("PGS secret branch"), false, "Session A never sees Mission B's tasks in continuity");

    const tasksListA = JSON.parse((await callTasks("ses_a_legacy", { action: "list" })).content);
    assert.equal(
      tasksListA.tasks.some((t) => t.id === taskB.id),
      false,
      "cyber_tasks list from Session A hides Mission B's tasks",
    );
    await assert.rejects(
      () => callTasks("ses_a_legacy", { action: "start", id: taskB.id }),
      /different mission/i,
      "Session A cannot mutate Mission B's task",
    );
    await assert.rejects(
      () => callTasks("ses_a_legacy", { action: "remove", id: taskB.id }),
      /different mission/i,
      "Session A cannot remove Mission B's task",
    );
    const taskUnboundA = JSON.parse(
      (await callTasks("ses_a_legacy", { action: "add", title: "ANIP unbound note" })).content,
    );
    const tasksListB = JSON.parse((await callTasks("ses_b", { action: "list" })).content);
    assert.equal(
      tasksListB.tasks.some((t) => t.id === taskUnboundA.id),
      false,
      "Mission B does not see unbound Session A tasks",
    );
    const invA = JSON.parse((await callInvestigation("ses_a_legacy", { action: "status" })).content);
    assert.equal(
      JSON.stringify(invA).includes("PGS secret branch"),
      false,
      "cyber_investigation status from Session A excludes Mission B tasks",
    );

    // cyber_mission status is read-only and does NOT bind Session A to Mission B
    await callMission("ses_a_legacy", { action: "status", id: missionB.id });
    const evtAAfterStatus = sessFix.contextEvent({ sessionID: "ses_a_legacy" });
    await sessFix.hooks.get("context")(evtAAfterStatus);
    const textAAfterStatus = evtAAfterStatus.system
      .map((b) => (typeof b?.text === "string" ? b.text : ""))
      .join("\n");
    assert.equal(
      textAAfterStatus.includes(missionB.id),
      false,
      "cyber_mission status stays read-only and does not bind Session A to Mission B",
    );

    // Brand-new top-level Session C must NOT inherit Session B's owned mission either
    const evtC = sessFix.contextEvent({ sessionID: "ses_c_new" });
    await sessFix.hooks.get("context")(evtC);
    const textC = evtC.system
      .map((b) => (typeof b?.text === "string" ? b.text : ""))
      .join("\n");
    assert.equal(textC.includes(missionB.id), false, "new unrelated top-level Session C does not inherit Session B's owned mission");
    assert.equal(textC.includes("PGS secret branch"), false, "new Session C never sees Mission B tasks");

    // Subagent of Session B (parentID = "ses_b") DOES inherit Mission B
    const evtSubB = sessFix.contextEvent({ sessionID: "ses_sub_b" });
    await sessFix.hooks.get("context")(evtSubB);
    const textSubB = evtSubB.system
      .map((b) => (typeof b?.text === "string" ? b.text : ""))
      .join("\n");
    assert.ok(textSubB.includes(missionB.id), "subagent inherits parent session's bound mission");
    assert.ok(textSubB.includes("pgs.example"), "subagent sees parent mission entities");
    assert.ok(textSubB.includes("PGS secret branch"), "subagent sees parent mission tasks");
    assert.equal(textSubB.includes("anip.example"), false, "subagent of Mission B does not leak Mission A entities");
    assert.equal(textSubB.includes("ANIP unbound note"), false, "subagent of Mission B does not see Session A unbound tasks");

    // Continuity deduplication if context hook runs twice on same event
    await sessFix.hooks.get("context")(evtSubB);
    assert.equal(
      evtSubB.system.filter((b) => typeof b?.text === "string" && b.text.startsWith("Continuity.")).length,
      1,
      "Continuity block is replaced rather than duplicated across double context hook runs",
    );
    ks2.close();
    ps2.close();
  } finally {
    await unloadPlugins();
    if (prevStateRoot === undefined) delete process.env.HARNESS_STATE_ROOT;
    else process.env.HARNESS_STATE_ROOT = prevStateRoot;
    fs.rmSync(isoSessWs, { recursive: true, force: true });
  }

  store.close();
  await unloadPlugins();
  fs.rmSync(workspace, { recursive: true, force: true });
};
