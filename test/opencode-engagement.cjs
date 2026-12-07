/**
 * An engagement driven by OpenCode, on the same proof as the Pi harness.
 *
 * The scope is a gate, the stages are ordered, a finding is anchored on
 * observations, and it stays unverified until an independent verification
 * stage says otherwise.
 */
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { makeContext, loadPlugin, unloadPlugins } = require("./opencode-fixture.cjs");

const CORE = path.resolve(__dirname, "..");
const PLUGIN = path.join(CORE, "opencode", "plugin.ts");

module.exports = async ({ assert, jiti }) => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "harness-engagement-"));
  const state = path.join(workspace, "state");
  fs.mkdirSync(state, { recursive: true });
  process.env.HARNESS_STATE_ROOT = state;
  process.env.HARNESS_CORE = CORE;

  const plugin = jiti(PLUGIN).default;
  const { KnowledgeStore } = jiti(path.join(CORE, "src", "store.ts"));
  const { PlatformStore } = jiti(path.join(CORE, "src", "platform-store.ts"));
  const { scopeFor } = jiti(path.join(CORE, "src", "util.ts"));

  const knowledge = new KnowledgeStore(path.join(state, "knowledge.sqlite"));
  const platform = new PlatformStore(
    path.join(state, "platform.sqlite"),
    knowledge,
  );
  const scope = scopeFor(workspace);

  knowledge.upsertSession({
    id: "ses_eng",
    scope,
    cwd: workspace,
    status: "completed",
    updatedAt: new Date().toISOString(),
  });
  const observation = (id, output, success = true) =>
    knowledge.recordObservation({
      id,
      sessionId: "ses_eng",
      scope,
      tool: "shell",
      input: { command: id },
      output,
      success,
      timestamp: new Date().toISOString(),
    });
  const recon = observation("obs-recon", "recon done\n");
  const reproduction = observation("obs-repro", "XSS confirmed in /profile\n");
  // The control observes a benign input: a different output, or it would
  // prove nothing. It carries the same marker so the finding can cite it.
  const control = observation("obs-control", "XSS confirmed marker\n");
  let verification;

  const fixture = makeContext(workspace);
  await loadPlugin(plugin, fixture.ctx);
  assert.ok(fixture.tools.has("cyber_mission"), "the engagement is driven by a tool");
  assert.ok(fixture.tools.has("cyber_finding"), "the ledger is a tool");
  const missionTool = fixture.tools.get("cyber_mission");
  const findingTool = fixture.tools.get("cyber_finding");
  assert.match(
    missionTool.input.properties.node.description,
    /validation/,
    "cyber_mission node schema names the validation stage",
  );
  assert.match(
    missionTool.input.properties.findingIds.description,
    /cyber_verification/,
    "cyber_mission findingIds schema points to cyber_verification",
  );
  assert.match(
    findingTool.description,
    /validation[\s\S]*cyber_verification|cyber_verification[\s\S]*validation/,
    "cyber_finding description names cyber_verification and validation",
  );
  assert.match(
    findingTool.input.properties.verificationId.description,
    /cyber_verification/,
    "cyber_finding verificationId schema points to cyber_verification action=attest",
  );
  assert.match(
    findingTool.input.properties.verificationId.description,
    /validation/,
    "cyber_finding verificationId schema names node=validation",
  );

  const mission = (input) =>
    fixture.tools.get("cyber_mission").execute(input, {
      sessionID: "ses_eng",
      agent: "build",
      messageID: "msg_eng",
      id: "call_eng",
      progress: () => {},
      signal: new AbortController().signal,
    });
  const finding = (input) =>
    fixture.tools.get("cyber_finding").execute(input, {
      sessionID: "ses_eng",
      agent: "build",
      messageID: "msg_eng",
      id: "call_eng",
      progress: () => {},
      signal: new AbortController().signal,
    });

  // The engagement is declared with its boundaries.
  const created = JSON.parse(
    (
      await mission({
        action: "create",
        title: "Engagement de test",
        boundaries: "Cible: 10.0.0.1. Hors perimetre: tout le reste.",
      })
    ).content,
  );
  assert.ok(created.id, "the engagement has an id");
  const id = created.id;

  // The scope gate is closed until the operator opens it.
  const scopeNode = created.nodes.find(
    (node) => node.id === "scope-validation",
  );
  assert.equal(
    scopeNode.state,
    "WAITING_APPROVAL",
    "the scope waits for the operator",
  );
  await assert.rejects(
    () => mission({ action: "claim", node: "recon", owner: "recon-agent" }),
    /Node not ready/,
    "nothing is dispatched before the scope is approved",
  );

  // The approval opens it.
  await mission({ action: "approve-scope", id });
  const afterApproval = JSON.parse(
    (await mission({ action: "status", id })).content,
  );
  assert.equal(
    afterApproval.mission.nodes.find((node) => node.id === "scope-validation")
      .state,
    "COMPLETED",
    "the scope is approved",
  );

  // The stages are ordered.
  const lease = JSON.parse(
    (await mission({ action: "claim", node: "recon", owner: "recon-agent" }))
      .content,
  );
  assert.ok(lease, "the stage is taken with a lease");
  await assert.rejects(
    () => mission({ action: "claim", node: "verification", owner: "verification-agent" }),
    /Node not ready: unknown stage "verification".*validation/,
    "claiming non-existent stage 'verification' explains valid stage names including validation",
  );
  await assert.rejects(
    () => mission({ action: "claim", node: "analysis", owner: "analysis-agent" }),
    /Node not ready: stage "analysis" waits on unfinished dependencies: enumeration/,
    "a stage whose dependency is not closed names the unfinished dependencies",
  );
  await mission({
    action: "finish",
    node: "recon",
    lease,
    results: [
      {
        role: "recon-agent",
        status: "completed",
        summary: "Reconnaissance faite",
        observationIds: [recon.id],
      },
    ],
  });
  await assert.rejects(
    () =>
      mission({
        action: "finish",
        node: "recon",
        lease,
        results: [
          {
            role: "recon-agent",
            status: "completed",
            summary: "Encore",
            observationIds: [recon.id],
          },
        ],
      }),
    /lease/i,
    "a stage cannot be closed twice with the same lease",
  );

  // A source is what a finding cites.
  const chunks = platform.ingest(
    scope,
    "src-1",
    "https://cible.test/page",
    "Page de profil",
    "Le champ name est reflecte dans la reponse.",
  );
  assert.ok(chunks.length > 0, "the source is cut into chunks");

  // A finding is anchored on observations, and stays unverified.
  const proposal = {
    action: "create",
    missionId: id,
    title: "Input anomaly in profile field",
    severity: "high",
    description: "Le parametre revient dans la reponse.",
    limitations: "Non teste sur les autres pages.",
    evidence: [reproduction.id, control.id],
    sources: [chunks[0].id],
    checks: [
      {
        observationId: reproduction.id,
        contains: "XSS confirmed",
        purpose: "reproduction",
      },
      {
        observationId: control.id,
        contains: "XSS confirmed",
        purpose: "negative-control",
      },
    ],
  };
  await assert.rejects(
    () => finding({ ...proposal, evidence: ["obs-does-not-exist"] }),
    /Missing evidence/,
    "a finding cannot cite an observation that does not exist",
  );
  await assert.rejects(
    () =>
      finding({
        ...proposal,
        checks: [
          {
            observationId: reproduction.id,
            contains: "absent de la sortie",
            purpose: "reproduction",
          },
        ],
      }),
    /lacks observed evidence/,
    "a check that the output does not carry is refused",
  );
  // A negative control proves the procedure does not fire on a benign
  // input. It must observe a different output than the reproduction: the
  // same output would be both the claim and its refutation.
  await assert.rejects(
    () =>
      finding({
        ...proposal,
        checks: [
          {
            observationId: reproduction.id,
            contains: "XSS confirmed",
            purpose: "reproduction",
          },
          {
            observationId: reproduction.id,
            contains: "XSS confirmed",
            purpose: "negative-control",
          },
        ],
      }),
    /must observe a different output/,
    "a negative control cannot reuse the reproduction's observation",
  );
  // The twin: another observation, the same output. The control proves
  // nothing either, so it is refused.
  const twin = observation("obs-twin", "XSS confirmed in /profile\n");
  await assert.rejects(
    () =>
      finding({
        ...proposal,
        evidence: [reproduction.id, twin.id],
        checks: [
          {
            observationId: reproduction.id,
            contains: "XSS confirmed",
            purpose: "reproduction",
          },
          {
            observationId: twin.id,
            contains: "XSS confirmed",
            purpose: "negative-control",
          },
        ],
      }),
    /must observe a different output/,
    "a negative control cannot replay the same output under another observation",
  );
  // A request that routes to a method must load it before a finding is
  // recorded: the harness does not take the model's memory for a procedure.
  const routed = fixture.contextEvent({
    sessionID: "ses_eng",
    messages: [
      {
        info: { role: "user" },
        parts: [
          {
            type: "text",
            text: "the JWT alg header is none, can I forge an admin token?",
          },
        ],
      },
    ],
  });
  await fixture.hooks.get("context")(routed);
  assert.ok(
    routed.system.some((block) =>
      String(block.text).startsWith("Harness routing."),
    ),
    "the turn is routed to the method that covers it",
  );
  await assert.rejects(
    () => finding(proposal),
    /covers this request and none of them was loaded/,
    "a finding for a routed request needs the method loaded in the session",
  );
  // The host hands the context hook no request text, so the ledger routes on
  // the finding's own content: a JWT claim still needs the token method.
  await assert.rejects(
    () =>
      finding({
        ...proposal,
        title: "JWT alg none accepted",
        description: "The API accepts a token whose header claims alg none.",
      }),
    /covers this request and none of them was loaded/,
    "a finding whose content routes to a method needs that method loaded",
  );

  // Loading the method is what unblocks the ledger.
  await fixture.hooks.get("execute.after")({
    tool: "skill",
    sessionID: "ses_eng",
    id: "call-skill",
    status:"completed",
    input: { id: "harness-jwt" },
    result: { output: "skill content" },
  });
  const createdFinding = JSON.parse((await finding(proposal)).content);
  assert.equal(createdFinding.status, "unverified", "a finding starts unverified");
  await assert.rejects(
    () =>
      finding({
        ...proposal,
        title: "Reflected XSS in search parameter",
        description: "The search parameter reflects an unescaped XSS payload.",
      }),
    /harness-xss/,
    "an earlier loaded skill from another route does not bypass a newly matched enforced route",
  );
  assert.ok(
    createdFinding.confidence <= 0.75,
    "the confidence of a finding is bounded",
  );
  await assert.rejects(
    () => finding({ action: "verify", id: createdFinding.id }),
    /Independent verification-stage evidence is required.*validation.*verification-agent/,
    "a finding cannot be verified before the validation stage completes",
  );

  // The verification stage is independent, and it links the findings.
  for (const [node, role] of [
    ["enumeration", "recon-agent"],
    ["analysis", "recon-agent"],
  ]) {
    const taken = JSON.parse(
      (await mission({ action: "claim", node, owner: role })).content,
    );
    await mission({
      action: "finish",
      node,
      lease: taken,
      results: [
        {
          role,
          status: "completed",
          summary: `${node} fait`,
          observationIds: [recon.id],
        },
      ],
    });
  }
  knowledge.upsertSession({id:"ses_independent",scope,cwd:workspace,status:"active",updatedAt:new Date().toISOString()});
  // Each verification control observes its own output: the control has to
  // differ from the reproduction it refutes, as the finding's own control
  // does. The marker each one carries is the one the finding declared.
  const checks=proposal.checks.map((check,index)=>{const id=`obs-independent-${index}`;knowledge.recordObservation({id,sessionId:"ses_independent",scope,tool:"shell",input:{},output:check.purpose==="negative-control"?`${check.contains} (control)`:check.contains,success:true,timestamp:new Date().toISOString()});return {...check,observationId:id};});
  // Negative-control distinctness on cyber_verification attest & platform.verificationPayload:
  const dupVerifObs = "obs-independent-0";
  await assert.rejects(
    () =>
      fixture.tools.get("cyber_verification").execute(
        {
          action: "attest",
          findingId: createdFinding.id,
          checks: [
            { observationId: dupVerifObs, contains: "XSS confirmed", purpose: "reproduction" },
            { observationId: dupVerifObs, contains: "XSS confirmed", purpose: "negative-control" },
          ],
        },
        { sessionID: "ses_independent", agent: "build", messageID: "msg_verify_dup", id: "call_verify_dup" },
      ),
    /must observe a different output/,
    "cyber_verification attest refuses negative-control reusing reproduction observation",
  );
  const twinVerifId = "obs-independent-twin";
  knowledge.recordObservation({
    id: twinVerifId,
    sessionId: "ses_independent",
    scope,
    tool: "shell",
    input: {},
    output: "XSS confirmed",
    success: true,
    timestamp: new Date().toISOString(),
  });
  await assert.rejects(
    () =>
      fixture.tools.get("cyber_verification").execute(
        {
          action: "attest",
          findingId: createdFinding.id,
          checks: [
            { observationId: dupVerifObs, contains: "XSS confirmed", purpose: "reproduction" },
            { observationId: twinVerifId, contains: "XSS confirmed", purpose: "negative-control" },
          ],
        },
        { sessionID: "ses_independent", agent: "build", messageID: "msg_verify_twin", id: "call_verify_twin" },
      ),
    /must observe a different output/,
    "cyber_verification attest refuses negative-control replaying identical output",
  );
  verification=JSON.parse((await fixture.tools.get("cyber_verification").execute({action:"attest",findingId:createdFinding.id,checks},{sessionID:"ses_independent",agent:"build",messageID:"msg_verify",id:"call_verify"})).content);
  // The verification gate refuses a finding whose declared control cites the
  // reproduction's observation. The creation gate refuses such a finding, so
  // this is the row that predates it: the gate has to hold for it too. The
  // row is written the way it was before the creation gate, and the
  // verification gate is the one that has to refuse it.
  const { DatabaseSync } = require("node:sqlite");
  const writer = new DatabaseSync(path.join(state, "platform.sqlite"));
  const legacyId = "F-legacy-collision";
  writer
    .prepare(
      "INSERT INTO findings(id,scope,mission_id,title,severity,description,limitations,status,confidence,checks,created) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
    )
    .run(
      legacyId,
      scope,
      id,
      "Legacy collision",
      "low",
      "A control that cites the reproduction.",
      "Synthetic legacy row.",
      "unverified",
      0.5,
      JSON.stringify([
        {
          observationId: reproduction.id,
          contains: "XSS confirmed",
          purpose: "reproduction",
        },
        {
          observationId: reproduction.id,
          contains: "XSS confirmed",
          purpose: "negative-control",
        },
      ]),
      new Date().toISOString(),
    );
  // The row carries the evidence and the citation a real finding carries, so
  // the gate that has to refuse it is the one about the control.
  writer
    .prepare("INSERT INTO finding_evidence VALUES(?,?,?,?)")
    .run(
      legacyId,
      scope,
      reproduction.id,
      knowledge.evidence(scope, [reproduction.id])[0].hash,
    );
  writer
    .prepare("INSERT INTO finding_citations VALUES(?,?,?)")
    .run(legacyId, scope, chunks[0].id);
  writer.close();
  // The row now carries what a real finding carries.
  assert.equal(
    platform.finding(scope, legacyId).checks.length,
    2,
    "the legacy row carries the colliding controls",
  );
  // Its own attestation, so the gate that has to refuse it is the one about
  // the control and not the one about a stale hash.
  const legacyChecks = [
    {
      observationId: "obs-legacy-repro",
      contains: "XSS confirmed",
      purpose: "reproduction",
    },
    {
      observationId: "obs-legacy-control",
      contains: "XSS confirmed",
      purpose: "negative-control",
    },
  ];
  knowledge.recordObservation({ id: "obs-legacy-repro", sessionId: "ses_independent", scope, tool: "shell", input: {}, output: "XSS confirmed", success: true, timestamp: new Date().toISOString() });
  knowledge.recordObservation({ id: "obs-legacy-control", sessionId: "ses_independent", scope, tool: "shell", input: {}, output: "XSS confirmed (benign run)", success: true, timestamp: new Date().toISOString() });
  const legacyVerification = JSON.parse(
    (
      await fixture.tools.get("cyber_verification").execute(
        {
          action: "attest",
          findingId: legacyId,
          checks: legacyChecks,
        },
        { sessionID: "ses_independent", agent: "build", messageID: "msg_verify_legacy", id: "call_verify_legacy" },
      )
    ).content,
  );
  const validationLease = JSON.parse(
    (
      await mission({
        action: "claim",
        node: "validation",
        owner: "verification-agent",
        findingIds: [createdFinding.id, legacyId],
      })
    ).content,
  );
  // The stage reports its proof as observation ids. That is evidence: the
  // checkpoint must keep it, or a verification stage looks empty while it is
  // not, and no finding could ever be verified.
  await mission({
    action: "finish",
    node: "validation",
    lease: validationLease,
    results: [
      {
        role: "verification-agent",
        status: "completed",
        summary: "Verification independante",
        observationIds: [verification.id, legacyVerification.id],
      },
    ],
  });
  const stage = platform.mission(scope, id).nodes.find(
    (node) => node.id === "validation",
  );
  assert.ok(
    Array.isArray(stage.result) && stage.result[0].evidence.includes(verification.id),
    "the stage keeps the observation ids as evidence",
  );
  // The legacy row is refused by the verification gate.
  let legacyError = null;
  try {
    await finding({
      action: "verify",
      id: legacyId,
      verificationId: legacyVerification.id,
    });
  } catch (error) {
    legacyError = error;
  }
  assert.ok(
    legacyError !== null,
    "the verification gate refuses a control that cites the reproduction",
  );
  assert.match(
    String(legacyError?.message ?? ""),
    /must observe a different output/,
    "the verification gate refuses a control that cites the reproduction",
  );
  // The verification needs an observation that is not the finding's own.
  await assert.rejects(
    () => finding({ action: "verify", id: createdFinding.id }),
    /Choose an independent verification observation/,
    "the finding cannot be verified with its own evidence",
  );
  const verified = JSON.parse(
    (
      await finding({
        action: "verify",
        id: createdFinding.id,
        verificationId: verification.id,
      })
    ).content,
  );
  assert.equal(verified.status, "verified", "the finding is verified");

  // The checkpoints are the history of the engagement.
  const checkpoints = JSON.parse(
    (await mission({ action: "checkpoints", id })).content,
  );
  assert.ok(
    checkpoints.length >= 4,
    "the engagement keeps a checkpoint per stage",
  );
  assert.ok(
    checkpoints.some((entry) => entry.nodeId === "scope-validation"),
    "the approval is part of the history",
  );

  // The approval queue: an action that waits for the operator waits.
  const approval = (input) =>
    fixture.tools.get("cyber_approval").execute(input, {
      sessionID: "ses_eng",
      agent: "build",
      messageID: "msg_eng",
      id: "call_eng",
      progress: () => {},
      signal: new AbortController().signal,
    });
  await assert.rejects(
    () =>
      approval({
        action: "request",
        missionId: id,
        requestedAction: "Broadcast deauth",
      }),
    /why it needs the operator/,
    "an approval without its reason is refused",
  );
  const pending = JSON.parse(
    (
      await approval({
        action: "request",
        missionId: id,
        requestedAction: "Broadcast deauth sur le reseau de test",
        justification: "Degrade le reseau pour les autres utilisateurs.",
        requestedBy: "wireless-ble",
      })
    ).content,
  );
  assert.equal(pending.status, "pending", "the action waits for the operator");
  const queue = JSON.parse((await approval({ action: "list" })).content);
  assert.equal(queue.length, 1, "the queue holds the waiting action");
  fixture.ctx.permission.explicit = async () => "reject";
  await assert.rejects(
    () => approval({ action: "decide", id: pending.id, approve: true, decidedBy: "operator" }),
    /explicit operator decision/,
    "the agent cannot manufacture an operator decision",
  );
  fixture.ctx.permission.explicit = async () => "once";
  const decided = JSON.parse(
    (
      await approval({
        action: "decide",
        id: pending.id,
        approve: true,
        decidedBy: "operator",
      })
    ).content,
  );
  assert.equal(decided.status, "approved", "the decision is written down");
  assert.equal(decided.decidedBy, "operator", "the decision names who took it");
  await assert.rejects(
    () =>
      approval({
        action: "decide",
        id: pending.id,
        approve: false,
        decidedBy: "operator",
      }),
    /already decided/,
    "an approval cannot be decided twice",
  );

  // The same state, read from the store the Pi harness uses.
  assert.equal(
    platform.mission(scope, id).nodes.find(
      (node) => node.id === "scope-validation",
    ).state,
    "COMPLETED",
    "the engagement is in the shared ledger",
  );

  // An engagement the operator ends before its stages run is closed, not
  // completed: the closure carries its reason and the unrun stages stay visible.
  const ended = JSON.parse(
    (
      await mission({
        action: "create",
        title: "Engagement arrete",
        boundaries: "Cible: 10.0.0.2. Le client a annule la seance.",
      })
    ).content,
  );
  await mission({ action: "approve-scope", id: ended.id });
  await assert.rejects(
    () => mission({ action: "close", id: ended.id, reason: "court" }),
    /written reason/,
    "a closure without a written reason is refused",
  );
  const closed = JSON.parse(
    (
      await mission({
        action: "close",
        id: ended.id,
        reason: "Le client a annule la seance apres la reunion de cadrage.",
      })
    ).content,
  );
  assert.equal(closed.state, "CLOSED", "a closure is not a completion");
  assert.match(closed.closed.reason, /annule la seance/, "the closure keeps its reason");
  assert.equal(
    closed.nodes.filter((node) => node.state === "PENDING").length,
    closed.nodes.length - 1,
    "the stages that never ran are still visible as never run",
  );
  await assert.rejects(
    () =>
      mission({
        action: "close",
        id: ended.id,
        reason: "Encore une fois, pour verifier le refus.",
      }),
    /already closed/,
    "an engagement cannot be closed twice",
  );
  await assert.rejects(
    () => mission({ action: "claim", id: ended.id, node: "recon", owner: "recon-agent" }),
    /Mission is closed/,
    "a closed engagement cannot be worked",
  );
  assert.equal(
    platform.mission(scope, ended.id).state,
    "CLOSED",
    "the closure is in the shared ledger",
  );

  // Listing and reopening closed or completed missions for a second deep pass.
  const listed = JSON.parse((await mission({ action: "list" })).content);
  assert.equal(listed.missions.length, 2, "cyber_mission list returns both engagements in scope");
  const endedEntry = listed.missions.find((entry) => entry.id === ended.id);
  assert.equal(endedEntry?.state, "CLOSED", "list surfaces CLOSED state cleanly");
  assert.equal(
    listed.missions.find((entry) => entry.id === id)?.findingsCount >= 1,
    true,
    "list includes finding counts per mission",
  );

  await assert.rejects(
    () => mission({ action: "reopen", id: ended.id }),
    /needs a reason/,
    "reopening a mission without a reason is refused",
  );
  fixture.ctx.permission.explicit = async () => "reject";
  await assert.rejects(
    () =>
      mission({
        action: "reopen",
        id: ended.id,
        reason: "Reouverture refusee sans accord operateur.",
      }),
    /explicit operator decision/,
    "reopening a mission requires explicit operator approval",
  );
  fixture.ctx.permission.explicit = async () => "once";
  const reopenedClosed = JSON.parse(
    (
      await mission({
        action: "reopen",
        id: ended.id,
        reason: "Nouvelle passe approfondie sur tout le perimetre.",
      })
    ).content,
  );
  assert.equal(reopenedClosed.state, "PENDING", "reopened closed mission returns to PENDING");
  assert.equal(reopenedClosed.closed, undefined, "reopen clears the mission closure record");
  assert.equal(
    platform.boundMission(scope, "ses_eng")?.id,
    ended.id,
    "reopening binds the session to the reopened mission",
  );
  assert.ok(
    platform.checkpoints(scope, ended.id).some((cp) => cp.payload?.reopenedMission === true),
    "reopen writes an immutable checkpoint entry",
  );
  await assert.rejects(
    () =>
      mission({
        action: "reopen",
        id: ended.id,
        reason: "Deja ouverte.",
      }),
    /already open/,
    "reopening an already-open mission without node redirects to resume",
  );
  await assert.rejects(
    () =>
      mission({
        action: "reopen",
        id: ended.id,
        node: "scope-validation",
        reason: "Impossible.",
      }),
    /scope-validation cannot be reopened/,
    "scope-validation cannot be reopened",
  );

  // Reopening a completed stage via node resets that stage and all downstream stages while preserving findings.
  const reconDone = platform.mission(scope, id);
  assert.equal(
    reconDone.nodes.find((node) => node.id === "recon")?.state,
    "COMPLETED",
    "original mission completed recon",
  );
  const reopenedStage = JSON.parse(
    (
      await mission({
        action: "reopen",
        id,
        node: "recon",
        reason: "Deep pass sur les nouvelles cibles decouvertes.",
      })
    ).content,
  );
  assert.equal(
    reopenedStage.nodes.find((node) => node.id === "scope-validation")?.state,
    "COMPLETED",
    "reopening from recon preserves scope-validation approval",
  );
  for (const stageId of ["recon", "enumeration", "analysis", "validation", "evidence", "report"]) {
    assert.equal(
      reopenedStage.nodes.find((node) => node.id === stageId)?.state,
      "PENDING",
      `reopening from recon resets ${stageId} to PENDING`,
    );
  }
  assert.ok(
    platform.findings(scope, id).some((f) => f.id === createdFinding.id && f.status === "verified"),
    "reopening the mission for a deep pass preserves prior verified findings",
  );

  // Creating a mission with an engagement root initializes the canonical folder layout
  // and refuses any symlinked subfolder inside it.
  const layoutRoot = path.join(workspace, "engagement-layout-ok");
  fs.mkdirSync(layoutRoot, { recursive: true });
  const layoutMission = JSON.parse(
    (
      await mission({
        action: "create",
        title: "Canonical Layout Mission",
        boundaries: "10.0.0.50 only",
        root: layoutRoot,
      })
    ).content,
  );
  for (const rel of [
    "recon",
    "pocs",
    path.join("preuves", "captures"),
    path.join("preuves", "dumps"),
    path.join("preuves", "extraits"),
  ]) {
    const dir = path.join(layoutRoot, rel);
    assert.equal(
      fs.existsSync(dir) && fs.lstatSync(dir).isDirectory(),
      true,
      `create with root pre-creates canonical folder ${rel}`,
    );
  }
  const badLayoutRoot = path.join(workspace, "engagement-layout-symlink");
  const symOutside = path.join(workspace, "outside-pocs-target");
  fs.mkdirSync(badLayoutRoot, { recursive: true });
  fs.mkdirSync(symOutside, { recursive: true });
  fs.symlinkSync(symOutside, path.join(badLayoutRoot, "pocs"));
  await assert.rejects(
    () =>
      mission({
        action: "create",
        title: "Symlinked Subfolder Mission",
        boundaries: "10.0.0.51 only",
        root: badLayoutRoot,
      }),
    /Linked or special|not allowed/i,
    "create with root refuses a symlinked canonical folder inside engagement root",
  );
  assert.ok(layoutMission.id, "layout mission was created cleanly");

  // Seeding tasks enforces coverage before finishing analysis/validation and reminds on cyber_finding create.
  const gatedMission = JSON.parse(
    (
      await mission({
        action: "create",
        title: "Task Gated Mission",
        boundaries: "10.0.0.60 only",
        profile: "web",
      })
    ).content,
  );
  await mission({ action: "approve-scope", id: gatedMission.id });
  const reconObs = observation("obs-gated-ok", "probe ok\n");
  const findingWithPendingTasks = JSON.parse(
    (
      await finding({
        ...proposal,
        missionId: gatedMission.id,
        evidence: [reproduction.id, control.id],
      })
    ).content,
  );
  assert.match(
    String(findingWithPendingTasks._taskSyncReminder ?? ""),
    /pending.*cyber_tasks/i,
    "cyber_finding create reminds the model when all seeded mission tasks are still pending",
  );
  for (const [stg, role] of [
    ["recon", "recon-agent"],
    ["enumeration", "recon-agent"],
  ]) {
    const l = JSON.parse((await mission({ action: "claim", id: gatedMission.id, node: stg, owner: role })).content);
    await mission({
      action: "finish",
      id: gatedMission.id,
      node: stg,
      lease: l,
      results: [{ role, status: "completed", summary: `${stg} ok`, observationIds: [reconObs.id] }],
    });
  }
  const analysisLease = JSON.parse(
    (await mission({ action: "claim", id: gatedMission.id, node: "analysis", owner: "web-agent" })).content,
  );
  await assert.rejects(
    () =>
      mission({
        action: "finish",
        id: gatedMission.id,
        node: "analysis",
        lease: analysisLease,
        results: [{ role: "web-agent", status: "completed", summary: "done", observationIds: [reconObs.id] }],
      }),
    /task tree coverage is 0%/i,
    "analysis stage finish refuses to complete while seeded mission tasks remain at 0% coverage",
  );
  const seededTasks = JSON.parse(
    (
      await fixture.tools.get("cyber_tasks").execute(
        { action: "list" },
        { sessionID: "ses_eng", agent: "build", messageID: "msg_eng", id: "call_eng", progress: () => {}, signal: new AbortController().signal },
      )
    ).content,
  ).tasks;
  const leaves = seededTasks.filter((t) => t.parentId);
  for (const leaf of leaves.slice(0, Math.ceil(leaves.length * 0.65))) {
    await fixture.tools.get("cyber_tasks").execute(
      { action: "complete", id: leaf.id, evidence: [reconObs.id] },
      { sessionID: "ses_eng", agent: "build", messageID: "msg_eng", id: "call_eng", progress: () => {}, signal: new AbortController().signal },
    );
  }
  await mission({
    action: "finish",
    id: gatedMission.id,
    node: "analysis",
    lease: analysisLease,
    results: [{ role: "web-agent", status: "completed", summary: "done", observationIds: [reconObs.id] }],
  });
  const finishedAnalysis = platform.mission(scope, gatedMission.id);
  assert.equal(
    finishedAnalysis.nodes.find((n) => n.id === "analysis")?.state,
    "COMPLETED",
    "analysis finishes once >=60% of child task axes are addressed with evidence",
  );

  knowledge.close();
  platform.close();
  await unloadPlugins();
  fs.rmSync(workspace, { recursive: true, force: true });
};
