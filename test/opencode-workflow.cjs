/** Synthetic mission lifecycle; report bindings use a tiny fixture, real rendering is separate. */
const fs = require("node:fs"),
  path = require("node:path"),
  os = require("node:os"),
  { createHash } = require("node:crypto");
const { makeContext, loadPlugin, unloadPlugins } = require("./opencode-fixture.cjs");
module.exports = async ({ assert, jiti, skip }) => {
  const root = path.resolve(__dirname, ".."),
    work = fs.mkdtempSync(path.join(os.tmpdir(), "harness-workflow-")),
    state = path.join(work, "state");
  fs.mkdirSync(state);
  process.env.HARNESS_CORE = root;
  process.env.HARNESS_STATE_ROOT = state;
  const { KnowledgeStore } = jiti(path.join(root, "src/store.ts")),
    { PlatformStore } = jiti(path.join(root, "src/platform-store.ts")),
    { EngagementWorkflow } = jiti(
      path.join(root, "src/engagement-workflow.ts"),
    ),
    { scopeFor } = jiti(path.join(root, "src/util.ts")),
    { ProcessRegistry, processStatus } = jiti(
      path.join(root, "src/process.ts"),
    );
  const fixture = makeContext(work),
    unload = await jiti(path.join(root, "opencode/plugin.ts")).default.setup(
      fixture.ctx,
    ),
    store = new KnowledgeStore(path.join(state, "knowledge.sqlite")),
    platform = new PlatformStore(path.join(state, "platform.sqlite"), store),
    workflow = new EngagementWorkflow(state, platform, store),
    scope = scopeFor(work),
    registry = new ProcessRegistry(state);
  const context = (id = "call", sessionID = "ses_original") => ({
    sessionID,
    id,
    agent: "build",
    messageID: "msg_workflow",
    signal: new AbortController().signal,
  });
  const call = (name, input, c = context()) =>
    fixture.tools.get(name).execute(input, c);
  const session = (id) =>
    store.upsertSession({
      id,
      scope,
      cwd: work,
      status: "active",
      updatedAt: new Date().toISOString(),
    });
  const obs = (id, output, sessionId = "ses_original", success = true) => {
    session(sessionId);
    return store.recordObservation({
      id,
      sessionId,
      scope,
      tool: "shell",
      input: {},
      output,
      success,
      timestamp: new Date().toISOString(),
    });
  };
  const obsTool = (id, tool, input, output, sessionId = "ses_original") => {
    session(sessionId);
    return store.recordObservation({
      id,
      sessionId,
      scope,
      tool,
      input,
      output,
      success: true,
      timestamp: new Date().toISOString(),
    });
  };
  const finish = (m, node, role, evidence, findingIds = []) => {
    const lease = platform.claim(scope, m.id, node, role, findingIds);
    return platform.finish(scope, m.id, node, lease, [
      { role, status: "completed", summary: `Observed ${node}`, evidence },
    ]);
  };
  const digest = (file) =>
    createHash("sha256").update(fs.readFileSync(file)).digest("hex");
  const until = async (fn) => {
    const end = Date.now() + 8000;
    while (!fn() && Date.now() < end)
      await new Promise((r) => setTimeout(r, 30));
    assert.ok(fn(), "process finished");
  };
  const savedToolHome = process.env.HARNESS_TOOL_HOME;
  delete process.env.HARNESS_TOOL_HOME;
  try {
    for (const name of ["capitaliser-cyber", "rapports-cyber"])
      assert.ok(fixture.skills.has(name));
    assert.ok(
      fixture.tools
        .get("cyber_mission")
        .input.properties.action.enum.includes("reopen-validation"),
    );
    const okay = obs("obs-stage", "Étape de laboratoire observée"),
      m = platform.createMission(
        scope,
        "Mission synthétique de rapport",
        "Fixtures locales uniquement. Aucun système client.",
      );
    platform.approveScope(scope, m.id);
    const reconLease = platform.claim(scope, m.id, "recon", "recon-agent");
    assert.throws(
      () =>
        platform.finish(scope, m.id, "recon", reconLease, [
          {
            role: "recon-agent",
            status: "completed",
            summary: "No proof",
            evidence: [],
          },
        ]),
      /requires observed evidence/,
    );
    const failed = obs("obs-failed", "Échec du test", "ses_original", false);
    assert.throws(
      () =>
        platform.finish(scope, m.id, "recon", reconLease, [
          {
            role: "recon-agent",
            status: "completed",
            summary: "Failure only",
            evidence: [failed.id],
          },
        ]),
      /successful evidence/,
    );
    platform.finish(scope, m.id, "recon", reconLease, [
      {
        role: "recon-agent",
        status: "completed",
        summary: "Observed",
        evidence: [okay.id],
      },
    ]);
    finish(m, "enumeration", "recon-agent", [okay.id]);
    finish(m, "analysis", "recon-agent", [okay.id]);
    const source = platform.ingest(
        scope,
        "synthetic-source",
        "fixture:controls",
        "Fixture des contrôles",
        "Comparaison de deux sorties de laboratoire.",
      )[0],
      a = obs("obs-positive", "POSITIF résultat observé"),
      b = obs("obs-negative", "NEGATIF témoin observé");
    const proposal = {
      missionId: m.id,
      title: "Écart contrôlé dans la fixture",
      severity: "low",
      description: "Une fixture locale émet deux marqueurs différents.",
      limitations: "Résultat limité au banc local.",
      evidence: [a.id, b.id],
      sources: [source.id],
      checks: [
        {
          observationId: a.id,
          contains: "POSITIF résultat observé",
          purpose: "reproduction",
        },
        {
          observationId: b.id,
          contains: "NEGATIF témoin observé",
          purpose: "negative-control",
        },
      ],
    };
    await fixture.hooks.get("prompt")({
      sessionID: "ses_original",
      prompt: { text: "Vérifie ce JWT" },
    });
    await fixture.hooks.get("context")(
      fixture.contextEvent({ sessionID: "ses_original" }),
    );
    await fixture.hooks.get("execute.after")({
      tool: "skill",
      sessionID: "ses_original",
      id: "failed-load",
      input: { id: "harness-jwt" },
      status: "error",
      error: { message: "missing" },
    });
    await assert.rejects(
      () => call("cyber_finding", { action: "create", ...proposal }),
      /none of them was loaded/,
    );
    await fixture.hooks.get("prompt")({
      sessionID: "ses_original",
      prompt: { text: "Contrôles locaux synthétiques" },
    });
    await fixture.hooks.get("context")(
      fixture.contextEvent({ sessionID: "ses_original" }),
    );
    const finding = platform.createFinding(scope, proposal),
      get = JSON.parse(
        (await call("cyber_finding", { action: "get", id: finding.id }))
          .content,
      );
    assert.equal(get.sources[0].id, source.id);
    const va = obs(
        "obs-verify-positive",
        "POSITIF résultat observé",
        "ses_verifier",
      ),
      vb = obs("obs-verify-negative", "NEGATIF témoin observé", "ses_verifier"),
      checks = proposal.checks.map((c, i) => ({
        ...c,
        observationId: i ? vb.id : va.id,
      }));
    assert.throws(
      () =>
        platform.verificationPayload(
          scope,
          finding.id,
          "ses_original",
          proposal.checks,
        ),
      /distinct session|fresh/,
    );
    assert.throws(
      () =>
        platform.verificationPayload(
          scope,
          finding.id,
          "ses_original",
          checks,
        ),
      /same independent session/,
    );
    const vf = obs(
      "obs-verify-failed",
      "POSITIF résultat observé",
      "ses_verifier",
      false,
    );
    assert.throws(
      () =>
        platform.verificationPayload(scope, finding.id, "ses_verifier", [
          { ...checks[0], observationId: vf.id },
          checks[1],
        ]),
      /requires successful observations/,
    );
    const sameA = obs(
        "obs-same-session-a",
        "POSITIF résultat observé",
        "ses_original",
      ),
      sameB = obs(
        "obs-same-session-b",
        "NEGATIF témoin observé",
        "ses_original",
      );
    assert.throws(
      () =>
        platform.verificationPayload(scope, finding.id, "ses_original", [
          { ...checks[0], observationId: sameA.id },
          { ...checks[1], observationId: sameB.id },
        ]),
      /distinct session than the initial finding evidence/,
    );
    assert.throws(
      () =>
        platform.verificationPayload(scope, finding.id, "ses_verifier", [
          { ...checks[0], contains: "résultat observé" },
          checks[1],
        ]),
      /declared criterion.*declared:/,
    );
    assert.throws(
      () =>
        platform.verificationPayload(
          scope,
          finding.id,
          "ses_verifier",
          checks.map((c) => ({ ...c, contains: "unrelated output" })),
        ),
      /lacks observed evidence/,
    );
    const attestation = JSON.parse(
        (
          await call(
            "cyber_verification",
            { action: "attest", findingId: finding.id, checks },
            context("attest", "ses_verifier"),
          )
        ).content,
      ),
      unrelated = obs("obs-unrelated", "Résultat sans rapport", "ses_verifier");
    finish(
      m,
      "validation",
      "verification-agent",
      [attestation.id, unrelated.id],
      [finding.id],
    );
    assert.throws(
      () => platform.verifyFinding(scope, finding.id, unrelated.id),
      /linked verification/,
    );
    const verified = platform.verifyFinding(scope, finding.id, attestation.id);
    assert.equal(verified.status, "verified");
    assert.equal(verified.verification.humanApproval, null);
    finish(m, "evidence", "code-agent", [okay.id]);
    const reportLease = platform.claim(scope, m.id, "report", "report-agent");
    assert.throws(
      () =>
        platform.finish(scope, m.id, "report", reportLease, [
          {
            role: "report-agent",
            status: "completed",
            summary: "Narration only",
            evidence: [okay.id],
          },
        ]),
      /reviewed report artifact/,
    );
    const config = {
      title: "Rapport de validation locale",
      client: "Organisation de test",
      author: "Équipe de test",
      period: "4 novembre 2026",
      method: "Tests déterministes sur des fixtures locales.",
      findings: {
        [finding.id]: {
          classification: "vulnerability",
          asset: "Fixture locale",
          preconditions: "Accès au banc local",
          impact: "Différence de réponse prouvée dans la fixture.",
          steps: ["Exécuter le cas positif.", "Exécuter le contrôle négatif."],
          remediation: ["Conserver la séparation des cas."],
          closure: "Les deux contrôles passent.",
          cvss: {
            vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
            score: 4.3,
          },
          businessRisk: "Démonstration locale sans donnée client.",
          artifactIds: [],
        },
      },
    };
    const snapshot = workflow.snapshot(scope, m.id, config);
    if (process.env.HARNESS_REPORT_SMOKE_SNAPSHOT)
      fs.copyFileSync(snapshot.path, process.env.HARNESS_REPORT_SMOKE_SNAPSHOT);
    const target = path.join(work, "test-object");
    fs.writeFileSync(target, "Keep until restitution");
    assert.throws(
      () =>
        workflow.cleanupPlan(
          scope,
          snapshot.snapshot.id,
          "Too early",
          ["true"],
          ["true"],
        ),
      /before restitution/,
    );
    assert.equal(fs.existsSync(target), true);
    assert.throws(
      () =>
        workflow.recordRestitution(
          scope,
          snapshot.snapshot.id,
          okay.id,
          "operator",
          "Too early",
        ),
      /reviewed/,
    );
    assert.throws(
      () =>
        workflow.reviewReport(scope, snapshot.snapshot.id, {
          pagesReviewed: [1],
          decision: "approved",
          reviewer: "operator",
          notes: "No generated report",
        }),
      /Register generated/,
    );
    // Synthetic signatures exercise manifest binding only, not Office/PDF parsing.
    const docx = path.join(work, "fixture.docx"),
      pdf = path.join(work, "fixture.pdf"),
      png = path.join(work, "page-1.png"),
      qaFile = path.join(work, "qa.json");
    fs.writeFileSync(docx, "PK\u0003\u0004fixture");
    fs.writeFileSync(pdf, "%PDF-1.7\nfixture");
    fs.writeFileSync(png, Buffer.from("89504e470d0a1a0a", "hex"));
    const artifact = (file, kind) =>
        workflow.registerArtifact(
          scope,
          m.id,
          { path: file, kind, observationIds: [okay.id] },
          work,
        ),
      doc = artifact(docx, "report-docx"),
      paper = artifact(pdf, "report-pdf");
    fs.writeFileSync(
      qaFile,
      JSON.stringify({
        snapshotId: snapshot.snapshot.id,
        snapshotHash: snapshot.sha256,
        docxHash: doc.sha256,
        pdfHash: paper.sha256,
        pages: 1,
        structuredChecks: true,
        pageImages: [{ path: "page-1.png", sha256: digest(png) }],
      }),
    );
    const qa = artifact(qaFile, "report-qa");
    workflow.registerReport(scope, snapshot.snapshot.id, [
      doc.id,
      paper.id,
      qa.id,
    ]);
    assert.throws(
      () =>
        workflow.reviewReport(scope, snapshot.snapshot.id, {
          pagesReviewed: [],
          decision: "approved",
          reviewer: "operator",
          notes: "Incomplete",
        }),
      /every rendered page/,
    );
    const originalImage = fs.readFileSync(png);
    fs.appendFileSync(png, "changed");
    let permissionCalls = 0;
    fixture.ctx.permission.explicit = async () => {
      permissionCalls++;
      return "once";
    };
    await assert.rejects(
      () =>
        call("cyber_report", {
          action: "review",
          reportId: snapshot.snapshot.id,
          pagesReviewed: [1],
          decision: "approved",
          notes: "Changed page",
        }),
      /Rendered page changed/,
    );
    assert.equal(permissionCalls, 0, "preflight before approval");
    fs.writeFileSync(png, originalImage);
    fixture.ctx.permission.explicit = async () => "reject";
    await assert.rejects(
      () =>
        call("cyber_report", {
          action: "review",
          reportId: snapshot.snapshot.id,
          pagesReviewed: [1],
          decision: "approved",
          notes: "Synthetic review",
        }),
      /explicit operator/,
    );
    fixture.ctx.permission.explicit = async () => "once";
    await call("cyber_report", {
      action: "review",
      reportId: snapshot.snapshot.id,
      pagesReviewed: [1],
      decision: "approved",
      notes: "Synthetic manifest binding checked",
    });
    const originalDocx = fs.readFileSync(docx);
    fs.appendFileSync(docx, "changed");
    assert.throws(
      () =>
        platform.finish(scope, m.id, "report", reportLease, [
          {
            role: "report-agent",
            status: "completed",
            summary: "Changed file",
            evidence: [okay.id],
          },
        ]),
      /content changed/,
    );
    fs.writeFileSync(docx, originalDocx);
    const originalPage = fs.readFileSync(png);
    fs.appendFileSync(png, "changed");
    assert.throws(
      () =>
        platform.finish(scope, m.id, "report", reportLease, [
          {
            role: "report-agent",
            status: "completed",
            summary: "Changed page",
            evidence: [okay.id],
          },
        ]),
      /changed/,
      "a rendered page changed after the review blocks the stage",
    );
    fs.writeFileSync(png, originalPage);
    platform.finish(scope, m.id, "report", reportLease, [
      {
        role: "report-agent",
        status: "completed",
        summary: "Bound report reviewed",
        evidence: [okay.id],
      },
    ]);
    assert.equal(platform.mission(scope, m.id).state, "COMPLETED");
    assert.throws(
      () =>
        workflow.cleanupPlan(
          scope,
          snapshot.snapshot.id,
          "Still before restitution",
          ["true"],
          ["true"],
        ),
      /before restitution/,
    );
    assert.equal(fs.existsSync(target), true);
    await call("cyber_report", {
      action: "restitution",
      reportId: snapshot.snapshot.id,
      evidenceId: okay.id,
      statement: "Restitution synthétique effectuée",
    });
    assert.equal(fs.existsSync(target), true);
    const cleanup = workflow.cleanupPlan(
      scope,
      snapshot.snapshot.id,
      "Remove the synthetic local object",
      [
        process.execPath,
        "-e",
        `require('node:fs').unlinkSync(${JSON.stringify(target)})`,
      ],
      [
        process.execPath,
        "-e",
        `process.exit(require('node:fs').existsSync(${JSON.stringify(target)})?1:0)`,
      ],
    );
    await assert.rejects(
      () => call("cyber_cleanup", { action: "verify", id: cleanup.id }),
      /Invalid cleanup transition/,
    );
    await assert.rejects(
      () => call("cyber_cleanup", { action: "result", id: cleanup.id }),
      /not been started/,
      "cleanup result rejects planned state clearly",
    );
    assert.equal(fs.existsSync(target), true);
    const { DatabaseSync } = require("node:sqlite"),
      fault = new DatabaseSync(path.join(state, "platform.sqlite"));
    fault.exec(
      "CREATE TRIGGER fail_cleanup_event BEFORE INSERT ON workflow_events WHEN new.event='cleanup.started' BEGIN SELECT RAISE(ABORT,'fixture event failure'); END",
    );
    await assert.rejects(
      () => call("cyber_cleanup", { action: "run", id: cleanup.id }),
      /fixture event failure/,
    );
    assert.equal(workflow.cleanup(scope, cleanup.id).status, "planned");
    assert.equal(fs.existsSync(target), true);
    fault.exec("DROP TRIGGER fail_cleanup_event");
    fault.close();
    // The cleanup runs the command through the supervisor, which owns a
    // process group and reads a durable terminal result: it runs on Linux
    // only. The workflow above it is checked everywhere.
    if (process.platform !== "linux")
      skip("traced command supervision is Linux-only");
    const run = JSON.parse(
      (await call("cyber_cleanup", { action: "run", id: cleanup.id })).content,
    );
    await until(
      () => processStatus(registry.get(scope, run.process.id)) === "succeeded",
    );
    await call("cyber_cleanup", { action: "result", id: cleanup.id });
    assert.equal(workflow.cleanup(scope, cleanup.id).status, "executed");
    assert.equal(fs.existsSync(target), false);
    const verification = JSON.parse(
      (await call("cyber_cleanup", { action: "verify", id: cleanup.id }))
        .content,
    );
    await until(
      () =>
        processStatus(registry.get(scope, verification.process.id)) ===
        "succeeded",
    );
    await call("cyber_cleanup", { action: "result", id: cleanup.id });
    assert.equal(workflow.cleanup(scope, cleanup.id).status, "completed");
    await assert.rejects(
      () => call("cyber_cleanup", { action: "result", id: cleanup.id }),
      /already settled/,
      "cleanup result rejects terminal completed state clearly",
    );
    const deadCleanup = workflow.cleanupPlan(
      scope,
      snapshot.snapshot.id,
      "Cleanup whose supervisor vanished before writing .result.json",
      [process.execPath, "-e", "process.exit(0)"],
      [process.execPath, "-e", "process.exit(1)"],
    );
    const deadRec = registry.prepare(scope, "ses_dead", "true", work, 5000);
    const deadStored = registry.add({ ...deadRec, pid: 2147483647 });
    workflow.cleanupStarted(scope, deadCleanup.id, deadStored.id, false);
    const pruneProtected = JSON.parse(
      (await call("cyber_process", { action: "prune" })).content,
    );
    assert.ok(
      pruneProtected.kept.includes(deadStored.id) &&
        !pruneProtected.archived.includes(deadStored.id),
      "cyber_process prune protects process referenced by active running cleanup",
    );
    const deadResult = JSON.parse((await call("cyber_cleanup", { action: "result", id: deadCleanup.id })).content);
    assert.equal(
      deadResult.status,
      "failed",
      "cyber_cleanup result settles dead/unknown process without .result.json as failed instead of deadlocking",
    );
    const cleanPlanMissing = workflow.cleanupPlan(
      scope,
      snapshot.snapshot.id,
      "Cleanup missing process settle test",
      [process.execPath, "-e", "process.exit(0)"],
      [process.execPath, "-e", "process.exit(1)"],
    );
    workflow.cleanupStarted(scope, cleanPlanMissing.id, "proc-missing-pruned", false);
    const settledMissing = JSON.parse(
      (await call("cyber_cleanup", { action: "result", id: cleanPlanMissing.id })).content,
    );
    assert.equal(
      settledMissing.status,
      "failed",
      "cyber_cleanup action=result settles missing/pruned process cleanly to failed instead of throwing Unknown process",
    );
    const cleanSupPlan = workflow.cleanupPlan(
      scope,
      snapshot.snapshot.id,
      "Supersede dead cleanup so workflow closingGate stays clear",
      [process.execPath, "-e", "process.exit(0)"],
      [process.execPath, "-e", "process.exit(1)"],
    );
    const okRun = registry.prepare(scope, "ses_sup", "true", work, 5000);
    const okVer = registry.prepare(scope, "ses_sup", "false", work, 5000);
    workflow.cleanupStarted(scope, cleanSupPlan.id, registry.add({ ...okRun, pid: 2147483647 }).id, false);
    workflow.cleanupResult(scope, cleanSupPlan.id, okRun.id, true);
    workflow.cleanupStarted(scope, cleanSupPlan.id, registry.add({ ...okVer, pid: 2147483647 }).id, true);
    workflow.cleanupResult(scope, cleanSupPlan.id, okVer.id, true);
    const samePos = obs("obs-cap-same", "POSITIF résultat observé", "ses_verifier");
    assert.throws(
      () =>
        workflow.capitalization(scope, m.id, {
          outcome: "validated",
          reason: "No tests",
          artifactIds: [doc.id],
          tests: [],
        }),
      /distinct/,
    );
    assert.throws(
      () =>
        workflow.capitalization(scope, m.id, {
          outcome: "validated",
          reason: "Two positives without negative",
          artifactIds: [doc.id],
          tests: [
            { observationId: va.id, contains: "POSITIF résultat", kind: "positive" },
            { observationId: samePos.id, contains: "POSITIF résultat", kind: "positive" },
          ],
        }),
      /distinct/,
    );
    assert.throws(
      () =>
        workflow.capitalization(scope, m.id, {
          outcome: "validated",
          reason: "Duplicate observation reused as negative",
          artifactIds: [doc.id],
          tests: [
            { observationId: va.id, contains: "POSITIF résultat", kind: "positive" },
            { observationId: va.id, contains: "POSITIF résultat", kind: "negative" },
          ],
        }),
      /distinct/,
    );
    assert.throws(
      () =>
        workflow.capitalization(scope, m.id, {
          outcome: "validated",
          reason: "Identical positive and negative outputs",
          artifactIds: [doc.id],
          tests: [
            { observationId: va.id, contains: "POSITIF résultat", kind: "positive" },
            { observationId: samePos.id, contains: "POSITIF résultat", kind: "negative" },
          ],
        }),
      /different output/,
    );
    const none = workflow.capitalization(scope, m.id, {
      outcome: "none",
      reason: "No reusable change justified",
      artifactIds: [],
      tests: [],
    });
    assert.equal(none.outcome, "none");
    const script = path.join(work, "parser.cjs");
    fs.writeFileSync(script, "// synthetic reusable artifact");
    const reusable = artifact(script, "script");
    const capitalized = workflow.capitalization(scope, m.id, {
      outcome: "validated",
      reason: "Synthetic parser tested",
      artifactIds: [reusable.id],
      tests: [
        {
          observationId: va.id,
          contains: "POSITIF résultat",
          kind: "positive",
        },
        { observationId: vb.id, contains: "NEGATIF témoin", kind: "negative" },
      ],
    });
    assert.equal(capitalized.outcome, "validated");
    assert.equal(workflow.status(scope, m.id).capitalizations.length, 1);
    const repeated = workflow.capitalization(scope, m.id, {
      outcome: "validated",
      reason: "Synthetic parser tested a second time",
      artifactIds: [reusable.id],
      tests: [
        {
          observationId: va.id,
          contains: "POSITIF résultat",
          kind: "positive",
        },
        { observationId: vb.id, contains: "NEGATIF témoin", kind: "negative" },
      ],
    });
    assert.equal(
      repeated.id,
      capitalized.id,
      "a repeated pass keeps the identity it was recorded under",
    );
    assert.equal(workflow.status(scope, m.id).capitalizations.length, 1);
    // A validated pass is copied into the configured toolbox journal. The
    // copy is keyed by the snapshot hash, so a repeat rewrites one block.
    const journal = path.join(work, "journal");
    fs.mkdirSync(journal);
    fs.writeFileSync(path.join(journal, "CHANGELOG.md"), "# Journal\n");
    fs.writeFileSync(path.join(journal, "LEÇONS.md"), "# Lecons\n");
    process.env.HARNESS_TOOL_HOME = journal;
    const lesson = {
      outcome: "validated",
      reason: "Parser rejouable, api_key=supersecretvalue",
      artifactIds: [reusable.id],
      tests: [
        {
          observationId: va.id,
          contains: "POSITIF résultat",
          kind: "positive",
        },
        { observationId: vb.id, contains: "NEGATIF témoin", kind: "negative" },
      ],
    };
    workflow.capitalization(scope, m.id, lesson);
    const changelog = () =>
      fs.readFileSync(path.join(journal, "CHANGELOG.md"), "utf8");
    const lessons = () =>
      fs.readFileSync(path.join(journal, "LEÇONS.md"), "utf8");
    assert.equal(
      (changelog().match(/<!-- harness-capitalization /g) || []).length,
      1,
      "the changelog gains one block",
    );
    assert.equal(
      (lessons().match(/<!-- harness-capitalization /g) || []).length,
      1,
      "the lessons file gains the same block",
    );
    assert.ok(changelog().startsWith("# Journal\n"), "the existing journal is kept");
    assert.ok(
      !changelog().includes("supersecretvalue"),
      "a secret in the reason is not copied",
    );
    assert.match(changelog(), /<REDACTED>/, "the redaction is what gets copied");
    const once = changelog();
    workflow.capitalization(scope, m.id, lesson);
    assert.equal(changelog(), once, "the same pass is not appended twice");
    workflow.capitalization(scope, m.id, {
      ...lesson,
      reason: "Second lesson kept once",
    });
    assert.equal(
      (changelog().match(/<!-- harness-capitalization /g) || []).length,
      1,
      "a rewritten pass replaces its block",
    );
    assert.match(changelog(), /Second lesson kept once/);
    assert.ok(!changelog().includes("Parser rejouable"));
    const toolsDir = path.join(journal, "01-test");
    fs.mkdirSync(toolsDir);
    const actualTool = path.join(toolsDir, "fixture-check.cjs");
    fs.writeFileSync(actualTool,
      "#!/usr/bin/env node\n// Synthetic differential fixture checker\nconsole.log(process.argv[2] === 'allow' ? 'fixture accepted' : 'fixture rejected');\n",
      { mode: 0o755 });
    const discovered = JSON.parse((await call("cyber_toolbox", {
      action: "discover", query: "fixture checker", refresh: true,
    })).content);
    assert.ok(discovered.tools.some((entry) => entry.command === actualTool),
      "the fixture is discoverable through the public toolbox");
    const { spawnSync } = require("node:child_process");
    const positive = spawnSync(process.execPath, [actualTool, "allow"], { encoding: "utf8" });
    const negative = spawnSync(process.execPath, [actualTool, "deny"], { encoding: "utf8" });
    assert.equal(positive.status, 0);
    assert.equal(negative.status, 0);
    assert.match(positive.stdout, /fixture accepted/);
    assert.match(negative.stdout, /fixture rejected/);
    const positiveObs = obs("obs-fixture-accepted", positive.stdout);
    const negativeObs = obs("obs-fixture-rejected", negative.stdout);
    const realArtifact = artifact(actualTool, "script");
    const recordedPass = JSON.parse((await call("cyber_capitalise", {
      action: "record", missionId: m.id, outcome: "validated",
      reason: "Synthetic differential checker validated",
      artifactIds: [realArtifact.id],
      tests: [
        { observationId: positiveObs.id, contains: "fixture accepted", kind: "positive" },
        { observationId: negativeObs.id, contains: "fixture rejected", kind: "negative" },
      ],
    })).content);
    assert.equal(recordedPass.outcome, "validated");
    assert.match(changelog(), /Synthetic differential checker validated/);
    assert.match(lessons(), /Synthetic differential checker validated/);
    delete process.env.HARNESS_TOOL_HOME;
    fixture.ctx.permission.explicit = async () => "reject";
    await assert.rejects(
      () =>
        call("cyber_mission", {
          action: "reopen-validation",
          id: m.id,
          reason: "Update finding proof",
        }),
      /explicit operator/,
    );
    fixture.ctx.permission.explicit = async () => "once";
    await new Promise((r) => setTimeout(r, 5));
    await call("cyber_mission", {
      action: "reopen-validation",
      id: m.id,
      reason: "Revalidate updated findings",
    });
    assert.equal(
      platform.mission(scope, m.id).nodes.find((n) => n.id === "validation")
        .state,
      "PENDING",
    );
    assert.equal(
      platform.mission(scope, m.id).nodes.find((n) => n.id === "report").state,
      "PENDING",
    );
    assert.equal(platform.finding(scope, finding.id).status, "unverified");
    assert.equal(platform.finding(scope, finding.id).verification, null);
    assert.equal(workflow.report(scope, snapshot.snapshot.id).reviewed, false);
    assert.equal(workflow.status(scope, m.id).restitutions.length, 1);
    assert.throws(
      () =>
        platform.verificationPayload(scope, finding.id, "ses_verifier", checks),
      /fresh observations/,
    );
    assert.throws(
      () =>
        workflow.recordRestitution(
          scope,
          snapshot.snapshot.id,
          okay.id,
          "operator",
          "Stale version",
        ),
      /stale/,
    );

    // The engagement root anchors the deliverables of a mission and is auto-created when plain and absent.
    const autoRoot = path.join(work, "auto-created", "nested-target");
    const autoAnchored = platform.createMission(
      scope,
      "Auto-Root Mission",
      "Local scope",
      undefined,
      autoRoot,
    );
    assert.ok(fs.statSync(autoRoot).isDirectory(), "missing engagement root directory is auto-created");
    assert.equal(
      platform.missionRoot(scope, autoAnchored.id),
      fs.realpathSync(autoRoot),
      "auto-created engagement root is stored with the mission",
    );
    assert.throws(
      () => platform.createMission(scope, "File-Root Mission", "Local scope", undefined, docx),
      /existing directory/,
      "an existing regular file is refused as an engagement root",
    );
    const symRoot = path.join(work, "sym-engagement");
    fs.symlinkSync(autoRoot, symRoot);
    assert.throws(
      () => platform.createMission(scope, "Sym-Root Mission", "Local scope", undefined, symRoot),
      /Linked or special/,
      "a symlinked engagement root is refused",
    );
    fs.rmSync(symRoot, { force: true });

    const engagement = path.join(work, "engagement");
    fs.mkdirSync(engagement, { recursive: true });
    const anchored = platform.createMission(
      scope,
      "Mission ancrée",
      "Fixtures locales uniquement.",
      undefined,
      engagement,
    );
    assert.equal(
      platform.missionRoot(scope, anchored.id),
      fs.realpathSync(engagement),
      "the engagement root is stored with the mission",
    );
    const artifactTool = (input) =>
      call("cyber_report", { missionId: anchored.id, ...input });
    await assert.rejects(
      () =>
        artifactTool({
          action: "artifact",
          path: docx,
          kind: "report-docx",
          observationIds: [okay.id],
        }),
      /rapport-vN/,
      "a report artifact outside the report folder is refused",
    );
    const topLevelReport = path.join(engagement, "rapport-v1");
    fs.copyFileSync(docx, topLevelReport);
    await assert.rejects(
      () =>
        artifactTool({
          action: "artifact",
          path: topLevelReport,
          kind: "report-docx",
          observationIds: [okay.id],
        }),
      /rapport-vN/,
      "a top-level file named rapport-v1 is not a rapport-vN directory",
    );
    fs.rmSync(topLevelReport, { force: true });
    const inFolder = path.join(engagement, "rapport-v1", "rapport.docx");
    fs.mkdirSync(path.dirname(inFolder), { recursive: true });
    fs.copyFileSync(docx, inFolder);
    const symReport = path.join(engagement, "rapport-v1", "sym.docx");
    fs.symlinkSync(inFolder, symReport);
    await assert.rejects(
      () =>
        artifactTool({
          action: "artifact",
          path: symReport,
          kind: "report-docx",
          observationIds: [okay.id],
        }),
      /Linked or special/,
      "a symlinked report artifact is refused",
    );
    fs.rmSync(symReport, { force: true });
    const registered = JSON.parse(
      (
        await artifactTool({
          action: "artifact",
          path: inFolder,
          kind: "report-docx",
          observationIds: [okay.id],
        })
      ).content,
    );
    assert.ok(
      registered.id,
      "a report artifact inside rapport-vN is accepted",
    );

    // A response body is an annex, and the kind decides the folder.
    const body = path.join(engagement, "delete-neg-999999999.txt");
    fs.writeFileSync(body, '{"code":"rest_post_invalid_id","data":{"status":404}}');
    await assert.rejects(
      () =>
        artifactTool({
          action: "artifact",
          path: body,
          kind: "capture",
          observationIds: [okay.id],
          caption: "404",
        }),
      /PNG or JPEG/,
      "a 404 body is not a capture",
    );
    await assert.rejects(
      () =>
        artifactTool({
          action: "artifact",
          path: body,
          kind: "poc",
          observationIds: [okay.id],
        }),
      /executable source/,
      "a text file is not a PoC",
    );
    const capturesDir = path.join(engagement, "preuves", "captures");
    fs.mkdirSync(capturesDir, { recursive: true });
    const shot = path.join(capturesDir, "trace-404.png");
    fs.copyFileSync(png, shot);
    const capture = JSON.parse(
      (
        await artifactTool({
          action: "artifact",
          path: shot,
          kind: "capture",
          observationIds: [okay.id],
          caption: "Trace enregistrée du 2026-11-09",
        })
      ).content,
    );
    assert.ok(capture.id, "an image inside preuves/captures is accepted");
    const misplaced = path.join(engagement, "shot.png");
    fs.copyFileSync(png, misplaced);
    await assert.rejects(
      () =>
        artifactTool({
          action: "artifact",
          path: misplaced,
          kind: "capture",
          observationIds: [okay.id],
          caption: "Trace enregistrée",
        }),
      /preuves\/captures/,
      "an image outside preuves/captures is refused",
    );
    const dumpsDir = path.join(engagement, "preuves", "dumps"),
      fixturesDir = path.join(engagement, "preuves", "fixtures");
    fs.mkdirSync(dumpsDir, { recursive: true });
    fs.mkdirSync(fixturesDir, { recursive: true });
    fs.copyFileSync(body, path.join(dumpsDir, "delete-neg-999999999.txt"));
    fs.copyFileSync(body, path.join(fixturesDir, "sample.json"));
    const dump = JSON.parse(
      (
        await artifactTool({
          action: "artifact",
          path: path.join(dumpsDir, "delete-neg-999999999.txt"),
          kind: "dump",
          observationIds: [okay.id],
          caption: "Corps 404 conservé comme annexe",
        })
      ).content,
    );
    const sample = JSON.parse(
      (
        await artifactTool({
          action: "artifact",
          path: path.join(fixturesDir, "sample.json"),
          kind: "fixture",
          observationIds: [okay.id],
        })
      ).content,
    );
    assert.ok(dump.id, "a body filed under preuves/dumps is accepted");
    assert.ok(
      sample.id,
      "a test file filed under preuves/fixtures is accepted",
    );

    // Wave 1 audit (#7): createFinding refuses secret-bearing checks[].contains, aligns max checks/length,
    // and verificationPayload error redacts unmatched criterion in thrown error.
    const secretObs = obs("obs-secret-check", "auth token: badpass header returned", "ses_original");
    assert.throws(
      () =>
        platform.createFinding(scope, {
          missionId: m.id,
          title: "Check redaction guard",
          severity: "medium",
          description: "Refuses redactable secret in contains",
          limitations: "Unit fixture",
          evidence: [secretObs.id],
          sources: [],
          checks: [
            {
              purpose: "reproduction",
              observationId: secretObs.id,
              contains: "token: badpass",
            },
          ],
        }),
      /must not contain redactable secrets/,
      "createFinding rejects checks[].contains that changes under redactText",
    );
    assert.throws(
      () =>
        platform.createFinding(scope, {
          missionId: m.id,
          title: "Too many checks",
          severity: "low",
          description: "Over check cap",
          limitations: "Unit fixture",
          evidence: [okay.id],
          sources: [],
          checks: Array.from({ length: 31 }, () => ({
            purpose: "reproduction",
            observationId: okay.id,
            contains: "Étape de laboratoire",
          })),
        }),
      /Invalid evidence\/citations\/checks/,
      "createFinding aligns check array cap to 30",
    );
    assert.throws(
      () =>
        platform.createFinding(scope, {
          missionId: m.id,
          title: "Contains length cap",
          severity: "low",
          description: "Over contains length cap",
          limitations: "Unit fixture",
          evidence: [okay.id],
          sources: [],
          checks: [
            {
              purpose: "reproduction",
              observationId: okay.id,
              contains: "x".repeat(201),
            },
          ],
        }),
      /at most 200 characters/,
      "createFinding caps checks[].contains at 200 characters",
    );
    const verifObsLeak = obs("obs-verif-leak", "auth token: secretleaktest header returned", "ses_verifier_leak");
    const verifObsNeg = obs("obs-verif-neg", "NEGATIF témoin observé", "ses_verifier_leak");
    let leakErr = "";
    try {
      platform.verificationPayload(scope, finding.id, "ses_verifier_leak", [
        {
          purpose: "reproduction",
          observationId: verifObsLeak.id,
          contains: "token: secretleaktest",
        },
        {
          purpose: "negative-control",
          observationId: verifObsNeg.id,
          contains: "NEGATIF témoin",
        },
      ]);
    } catch (e) {
      leakErr = e instanceof Error ? e.message : String(e);
    }
    assert.match(leakErr, /<REDACTED>/, "checkVerification error redacts secret-bearing criterion");
    assert.ok(!leakErr.includes("secretleaktest"), "checkVerification error never echoes unredacted secret");

    // Wave 3 audit (#18): cyber_finding create warns on incomplete verification prerequisites, and verificationPayload fails fast with exact gap
    const draftRes = JSON.parse(
      (
        await call("cyber_finding", {
          action: "create",
          missionId: m.id,
          title: "Unverified draft note",
          severity: "low",
          description: "Synthetic incomplete draft",
          limitations: "Citations intentionally omitted in unit fixture",
          evidence: [okay.id],
          sources: [],
          checks: [{ purpose: "reproduction", observationId: okay.id, contains: "Étape de laboratoire" }],
        })
      ).content,
    );
    assert.ok(
      Array.isArray(draftRes.verificationWarnings) && draftRes.verificationWarnings.length >= 2,
      "cyber_finding create warns when sources or negative-control check are missing",
    );
    const negDraftObs = obs("obs-draft-neg", "NEGATIF brouillon", "ses_verifier_draft");
    const posDraftObs = obs("obs-draft-pos", "Étape de laboratoire observée", "ses_verifier_draft");
    assert.throws(
      () =>
        platform.verificationPayload(scope, draftRes.id, "ses_verifier_draft", [
          { purpose: "reproduction", observationId: posDraftObs.id, contains: "Étape de laboratoire" },
          { purpose: "negative-control", observationId: negDraftObs.id, contains: "NEGATIF brouillon" },
        ]),
      /cannot be verified because it lacks sources, negative-control check/,
      "verificationPayload fails fast with exact missing prerequisites instead of only failing later in verifyFinding",
    );

    // Domain tool gate: a reverse-engineering claim on a binary target proven
    // with raw shell alone is refused; the same claim backed by a disassembler
    // observation is accepted; a web claim proven by curl is accepted.
    const gateProposal = (repro, neg) => ({
      missionId: m.id,
      title: "Gate domaine",
      severity: "high",
      description: "Affirmation de domaine couvert.",
      limitations: "Banc local.",
      evidence: [repro.id, neg.id],
      sources: [],
      checks: [
        { observationId: repro.id, contains: "REPRO", purpose: "reproduction" },
        { observationId: neg.id, contains: "TEMOIN", purpose: "negative-control" },
      ],
    });
    const reShellRepro = obsTool(
      "obs-gate-re-shell",
      "shell",
      { command: "cat /opt/app/lib/libtarget.so" },
      "REPRO ELF 64-bit LSB shared object libtarget.so",
    );
    const reNeg = obsTool(
      "obs-gate-re-neg",
      "shell",
      { command: "true" },
      "TEMOIN rien observe",
    );
    assert.throws(
      () => platform.createFinding(scope, gateProposal(reShellRepro, reNeg)),
      /reverse-engineering finding on a binary target/,
      "a binary finding proven with raw shell only is refused",
    );
    const reToolRepro = obsTool(
      "obs-gate-re-tool",
      "mcp__rea__procedure_pseudo_code",
      { binary: "/opt/app/lib/libtarget.so" },
      "REPRO decompiled libtarget.so pseudo-code of the vulnerable routine",
    );
    const reToolNeg = obsTool(
      "obs-gate-re-tool-neg",
      "mcp__rea__procedure_pseudo_code",
      { binary: "/bin/true" },
      "TEMOIN benign routine, no sink",
    );
    assert.ok(
      platform.createFinding(scope, gateProposal(reToolRepro, reToolNeg)).id,
      "a binary finding backed by a disassembler observation is accepted",
    );
    const webCurlRepro = obsTool(
      "obs-gate-web-curl",
      "shell",
      { command: "curl -i https://target.example/api/user/1" },
      "REPRO HTTP/1.1 200 OK leaked another user's record",
    );
    const webCurlNeg = obsTool(
      "obs-gate-web-neg",
      "shell",
      { command: "curl -i https://target.example/api/user/own" },
      "TEMOIN HTTP/1.1 200 OK own record only",
    );
    assert.ok(
      platform.createFinding(scope, gateProposal(webCurlRepro, webCurlNeg)).id,
      "a web finding proven with curl over https is accepted (curl counts)",
    );

    // CVE gate: a finding that names a CVE but is proven only by a CVE lookup /
    // version banner is refused; the same claim reproduced on the target with
    // an exploit is accepted. A non-web, non-RE target isolates this from the
    // domain gate.
    const cveProposal = (repro, neg) => ({
      missionId: m.id,
      title: "SMB service affected by CVE-2024-12345",
      severity: "high",
      description: "Version-affected service.",
      limitations: "Local bench.",
      evidence: [repro.id, neg.id],
      sources: [],
      checks: [
        { observationId: repro.id, contains: "REPRO", purpose: "reproduction" },
        { observationId: neg.id, contains: "TEMOIN", purpose: "negative-control" },
      ],
    });
    const cveLookupRepro = obsTool(
      "obs-gate-cve-lookup",
      "cyber_cve",
      { cve: "CVE-2024-12345" },
      "REPRO NVD says version 1.2.3 is affected by CVE-2024-12345",
    );
    const cveLookupNeg = obsTool(
      "obs-gate-cve-lookup-neg",
      "cyber_cve",
      { cve: "CVE-2024-12345" },
      "TEMOIN fixed version 1.2.4 not listed",
    );
    assert.throws(
      () => platform.createFinding(scope, cveProposal(cveLookupRepro, cveLookupNeg)),
      /must cite a reproduction that exercised the target/,
      "a CVE finding proven only by a lookup/version banner is refused",
    );
    const cveExploitRepro = obsTool(
      "obs-gate-cve-exploit",
      "cyber_process",
      { command: "python3 exploit.py 10.0.0.5" },
      "REPRO payload executed, CVE-2024-12345 gave a remote shell on 10.0.0.5",
    );
    const cveExploitNeg = obsTool(
      "obs-gate-cve-exploit-neg",
      "cyber_process",
      { command: "python3 exploit.py 10.0.0.6" },
      "TEMOIN patched host refused the payload",
    );
    assert.ok(
      platform.createFinding(scope, cveProposal(cveExploitRepro, cveExploitNeg)).id,
      "a CVE finding reproduced on the target with an exploit is accepted",
    );

    // Backing-service autostart: a failed MCP call whose error matches an
    // operator spec starts the service and nudges a retry on the next turn.
    fs.writeFileSync(
      path.join(state, "service-specs.json"),
      JSON.stringify([
        {
          id: "burp",
          toolMatch: "(?:^|__)burp",
          errorMatch: "control_unavailable",
          launch: ["true"],
        },
      ]),
    );
    await fixture.hooks.get("execute.after")({
      tool: "mcp__burp__burp_project",
      sessionID: "ses_original",
      id: "burp-health-fail",
      input: { action: "health" },
      status: "error",
      error: { message: '{"ok": false, "error": "control_unavailable"}' },
    });
    const svcEvent = fixture.contextEvent({ sessionID: "ses_original" });
    await fixture.hooks.get("context")(svcEvent);
    const retryBlock = svcEvent.system.find(
      (b) => typeof b?.text === "string" && b.text.startsWith("Backing service."),
    );
    assert.ok(retryBlock, "a failed MCP call with a matching spec injects a retry directive");
    assert.match(retryBlock.text, /burp/, "the retry directive names the started service");
    assert.match(retryBlock.text, /retry mcp__burp__burp_project/, "the retry directive names the tool to retry");
    // Shown once: a following turn no longer carries it.
    const svcEvent2 = fixture.contextEvent({ sessionID: "ses_original" });
    await fixture.hooks.get("context")(svcEvent2);
    assert.equal(
      svcEvent2.system.some((b) => typeof b?.text === "string" && b.text.startsWith("Backing service.")),
      false,
      "the retry directive is injected once, not every turn",
    );

    // Learned: a successful burp call soon after the launch confirms the
    // command, which is then cached as the learned launch for this scope.
    await fixture.hooks.get("execute.after")({
      tool: "mcp__burp__burp_project",
      sessionID: "ses_original",
      id: "burp-health-ok",
      input: { action: "health" },
      status: "completed",
      output: '{"ok": true}',
    });
    const learnedFile = path.join(state, "service-launch.json");
    assert.ok(fs.existsSync(learnedFile), "a confirmed launch is written to the learned cache");
    const learned = JSON.parse(fs.readFileSync(learnedFile, "utf8"));
    const learnedForScope = learned[scope] ?? {};
    assert.deepEqual(learnedForScope.burp, ["true"], "the learned launch is the command that worked");

    // Binary missing: a matching failure whose launch binary is absent starts
    // nothing and injects no directive, rather than spawning garbage.
    fs.writeFileSync(
      path.join(state, "service-specs.json"),
      JSON.stringify([
        {
          id: "ghost",
          toolMatch: "(?:^|__)ghostsvc",
          errorMatch: "no_backend",
          launch: ["definitely-not-a-real-binary-zzz-2718"],
        },
      ]),
    );
    await fixture.hooks.get("execute.after")({
      tool: "mcp__ghostsvc__do",
      sessionID: "ses_original",
      id: "ghost-fail",
      input: {},
      status: "error",
      error: { message: '{"error":"no_backend"}' },
    });
    const ghostEvent = fixture.contextEvent({ sessionID: "ses_original" });
    await fixture.hooks.get("context")(ghostEvent);
    assert.equal(
      ghostEvent.system.some((b) => typeof b?.text === "string" && b.text.startsWith("Backing service.")),
      false,
      "no autostart (and no directive) when the launch binary is not available",
    );

    // Already running: when the spec's readyPort is open, the service is up, so
    // a failure is a connection problem — never launch a second instance.
    const net = require("node:net");
    const guardSrv = net.createServer();
    await new Promise((resolve) => guardSrv.listen(0, "127.0.0.1", resolve));
    const openPort = guardSrv.address().port;
    const guardSpecFile = path.join(state, "service-specs.json");
    fs.writeFileSync(
      guardSpecFile,
      JSON.stringify([
        {
          id: "proxyguard",
          toolMatch: "(?:^|__)proxyx",
          errorMatch: "control_unavailable",
          launch: ["true"],
          readyPort: openPort,
        },
      ]),
    );
    // Force a distinct mtime so the spec cache (keyed on mtime) reloads even if
    // the prior write landed in the same filesystem tick.
    const future = new Date(Date.now() + 5000);
    fs.utimesSync(guardSpecFile, future, future);
    await fixture.hooks.get("execute.after")({
      tool: "mcp__proxyx__health",
      sessionID: "ses_original",
      id: "proxyx-fail",
      input: {},
      status: "error",
      error: { message: '{"ok": false, "error": "control_unavailable"}' },
    });
    const guardEvent = fixture.contextEvent({ sessionID: "ses_original" });
    await fixture.hooks.get("context")(guardEvent);
    guardSrv.close();
    const guardBlock = guardEvent.system.find(
      (b) => typeof b?.text === "string" && b.text.startsWith("Backing service."),
    );
    assert.ok(guardBlock, "a failure on an already-listening service still injects guidance");
    assert.match(guardBlock.text, /already running/, "it says the service is already up, not that it was started");
    assert.match(guardBlock.text, /do NOT start another/, "it forbids launching a second instance");
  } finally {
    if (savedToolHome === undefined) delete process.env.HARNESS_TOOL_HOME;
    else process.env.HARNESS_TOOL_HOME = savedToolHome;
    unload();
    workflow.close();
    platform.close();
    store.close();
    await unloadPlugins();
    fs.rmSync(work, { recursive: true, force: true });
  }
};
