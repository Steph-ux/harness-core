/**
 * A target is a tree, not a flat list.
 *
 * Tasks nest to a bounded depth, the tree renders as a Markdown map, and the
 * known assets can seed one branch each so nothing is silently skipped.
 */
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { makeContext, loadPlugin, unloadPlugins } = require("./opencode-fixture.cjs");

const CORE = path.resolve(__dirname, "..");

module.exports = async ({ assert, jiti }) => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "harness-tree-"));
  const state = path.join(workspace, "state");
  const engagement = path.join(workspace, "engagement");
  fs.mkdirSync(state, { recursive: true });
  fs.mkdirSync(engagement, { recursive: true });
  process.env.HARNESS_STATE_ROOT = state;
  process.env.HARNESS_CORE = CORE;
  process.env.HARNESS_CAPTURE_TERMINAL = "off";
  const { TaskStore } = jiti(path.join(CORE, "src", "tasks.ts"));
  const { PlatformStore } = jiti(path.join(CORE, "src", "platform-store.ts"));
  const { KnowledgeStore } = jiti(path.join(CORE, "src", "store.ts"));
  const { scopeFor } = jiti(path.join(CORE, "src", "util.ts"));
  const tasks = new TaskStore(state);
  const store = new KnowledgeStore(path.join(state, "knowledge.sqlite"));
  const platform = new PlatformStore(path.join(state, "platform.sqlite"), store);
  const scope = scopeFor(workspace);
  try {
    const target = tasks.add(scope, { title: "bank.test" });
    const surface = tasks.add(scope, {
      title: "surface",
      parent: target.id,
    });
    const leaf = tasks.add(scope, {
      title: "www.bank.test",
      parent: surface.id,
    });
    assert.equal(tasks.tree(scope).length, 1, "one root");
    const tree = tasks.tree(scope)[0];
    assert.equal(tree.children[0].id, surface.id, "the child is nested");
    assert.equal(
      tree.children[0].children[0].id,
      leaf.id,
      "the grandchild is nested",
    );
    assert.throws(
      () => tasks.add(scope, { title: "orphan", parent: "task-unknown" }),
      /Unknown parent/,
      "a task cannot attach to a missing parent",
    );
    let parent = target;
    for (let index = 0; index < 6; index += 1)
      parent = tasks.add(scope, {
        title: `level-${index}`,
        parent: parent.id,
      });
    assert.throws(
      () => tasks.add(scope, { title: "too-deep", parent: parent.id }),
      /too deep/,
      "the tree is bounded",
    );
    assert.throws(
      () => tasks.remove(scope, target.id),
      /subtasks/,
      "a parent with children is not removed",
    );
    const pair = tasks.add(scope, { title: "pair" });
    const pairChild = tasks.add(scope, {
      title: "pair-child",
      parent: pair.id,
    });
    assert.throws(
      () => tasks.complete(scope, pair.id, ["obs-pair"]),
      /subtasks/,
      "a branch closes only after its sub-steps",
    );
    tasks.complete(scope, pairChild.id, ["obs-pair-child"]);
    assert.equal(
      tasks.complete(scope, pair.id, ["obs-pair"]).status,
      "completed",
      "the branch closes once its sub-steps are done",
    );

    const held = tasks.add(scope, { title: "held" });
    const heldChild = tasks.add(scope, {
      title: "held-child",
      parent: held.id,
    });
    tasks.block(scope, heldChild.id, "WAF blocks probes");
    assert.equal(
      tasks.complete(scope, held.id, ["obs-held"]).status,
      "completed",
      "a branch closes when remaining sub-steps are blocked with a reason",
    );
    const stillOpen = tasks.add(scope, { title: "open-parent" });
    tasks.add(scope, { title: "pending-child", parent: stillOpen.id });
    assert.throws(
      () => tasks.complete(scope, stillOpen.id, ["obs-open"]),
      /subtasks/,
      "a pending sub-step still blocks the branch",
    );

    tasks.start(scope, leaf.id);
    tasks.complete(scope, leaf.id, ["obs-tree-1"]);
    tasks.block(scope, surface.id, "scope not approved");
    const markdown = tasks.markdown(scope);
    assert.match(markdown, /^# Coverage map/, "the map has a title");
    assert.match(markdown, /- \[x\] www\.bank\.test — obs-tree-1/, "a closed step carries its proof");
    assert.match(markdown, /- \[!\] surface — blocked: scope not approved/, "a blocked step carries its reason");
    assert.match(markdown, /^  - /m, "the outline is indented by level");

    const fixture = makeContext(workspace);
    const unload = await jiti(path.join(CORE, "opencode", "plugin.ts")).default.setup(
      fixture.ctx,
    );
    try {
      const context = {
        sessionID: "ses_tree",
        agent: "build",
        messageID: "msg_tree",
        id: "call_tree",
        progress: () => {},
        signal: new AbortController().signal,
      };
      const tool = fixture.tools.get("cyber_tasks");
      const rendered = await tool.execute({ action: "markdown" }, context);
      assert.match(String(rendered.content), /Coverage map/);
      await assert.rejects(
        () => tool.execute({ action: "export" }, context),
        /engagement root/,
        "writing the map needs a declared engagement",
      );

      store.upsertSession({
        id: "ses_tree",
        scope,
        cwd: workspace,
        status: "active",
        updatedAt: new Date().toISOString(),
      });
      const proof = store.recordObservation({
        id: "obs-tree-2",
        sessionId: "ses_tree",
        scope,
        tool: "shell",
        input: {},
        output: "read",
        success: true,
        timestamp: new Date().toISOString(),
      });
      platform.upsertEntity(scope, {
        type: "host",
        key: "www.bank.test",
        observationIds: [proof.id],
      });
      platform.upsertEntity(scope, {
        type: "domain",
        key: "bank.test",
        observationIds: [proof.id],
      });
      platform.createMission(
        scope,
        "Cible bank.test",
        "Fixture locale uniquement.",
        undefined,
        engagement,
      );
      const planted = JSON.parse(
        (await tool.execute({ action: "assets" }, context)).content,
      );
      assert.equal(planted.assets, 2, "both assets are seen");
      assert.equal(planted.created.length, 13, "each asset grows its own branch");
      const second = JSON.parse(
        (await tool.execute({ action: "assets" }, context)).content,
      );
      assert.equal(second.created.length, 0, "the planting is idempotent");
      platform.upsertEntity(scope, {
        type: "account",
        key: "github:someone",
        observationIds: [proof.id],
      });
      const accountPlanted = JSON.parse(
        (await tool.execute({ action: "assets" }, context)).content,
      );
      assert.equal(
        accountPlanted.created.length,
        5,
        "an account gets its own role",
      );
      const accountBranch = tasks
        .tree(scope)
        .find((node) => node.title === "account:github:someone");
      assert.deepEqual(
        accountBranch.children.map((node) => node.title.split(" — ").pop()),
        ["osint", "repos", "secrets", "validation"],
        "an account is OSINT, repositories, secrets, then validation",
      );
      const mobileCoverage = JSON.parse(
        (await tool.execute({ action: "coverage", profile: "mobile" }, context))
          .content,
      );
      assert.equal(mobileCoverage.steps, 14, "mobile coverage is deep and bounded");
      assert.equal(
        tasks
          .tree(scope)
          .find((node) => node.title === "Mobile application deep coverage")
          .children.length,
        14,
        "mobile coverage creates one task per control",
      );
      const again = JSON.parse(
        (await tool.execute({ action: "coverage", profile: "mobile" }, context))
          .content,
      );
      assert.equal(again.created.length, 0, "coverage planting is idempotent");
      assert.equal(
        tasks
          .tree(scope)
          .filter((node) => node.title === "Mobile application deep coverage")
          .length,
        1,
        "a second coverage call does not duplicate the profile",
      );
      const deepCoverage = JSON.parse(
        (await tool.execute({ action: "coverage", profile: "deep" }, context))
          .content,
      );
      assert.equal(deepCoverage.steps, 18, "deep profile seeds 18 full-spectrum branches");
      assert.equal(
        tasks
          .tree(scope)
          .find((node) => node.title === "Full-spectrum deep engagement coverage")
          .children.length,
        18,
        "deep profile plants all 18 full-spectrum domain checks",
      );
      const deepAgain = JSON.parse(
        (await tool.execute({ action: "coverage", profile: "deep" }, context))
          .content,
      );
      assert.equal(deepAgain.created.length, 0, "deep profile planting is idempotent");
      await assert.rejects(
        () => tool.execute({ action: "coverage", profile: "unknown" }, context),
        /Unknown coverage profile/,
        "unknown coverage cannot silently degrade",
      );
      const exported = JSON.parse(
        (await tool.execute({ action: "export" }, context)).content,
      );
      assert.ok(fs.existsSync(exported.path), "the map is written");
      assert.ok(fs.existsSync(exported.cherrytree), "the CherryTree .ctd map is written");
      assert.match(
        fs.readFileSync(exported.path, "utf8"),
        /host:www\.bank\.test/,
        "the map carries the asset branches",
      );
      const xml = fs.readFileSync(exported.cherrytree, "utf8");
      assert.match(xml, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
      assert.match(xml, /<cherrytree>/);
      assert.match(xml, /Coverage map — Cible bank\.test/);
      assert.match(xml, /Full-spectrum deep engagement coverage/);

      // Auto-sync writes couverture.md and couverture.ctd on add/complete without explicit export,
      // and mission isolation keeps Mission B completely separate from Mission A in the same scope.
      const engagementB = path.join(workspace, "engagement-b");
      fs.mkdirSync(engagementB, { recursive: true });
      const mB = platform.createMission(
        scope,
        "Cible beta.test & <xml>",
        "Mission B boundaries",
        undefined,
        engagementB,
      );
      const listB = JSON.parse((await tool.execute({ action: "list" }, context)).content);
      assert.equal(listB.tasks.length, 0, "new active mission starts with an empty isolated task tree");
      const covB = JSON.parse((await tool.execute({ action: "coverage", profile: "deep" }, context)).content);
      assert.equal(covB.created.length, 19, "deep profile can be seeded independently per mission");
      const autoMdB = path.join(engagementB, "couverture.md");
      const autoCtdB = path.join(engagementB, "couverture.ctd");
      assert.ok(fs.existsSync(autoMdB), "coverage auto-writes couverture.md");
      assert.ok(fs.existsSync(autoCtdB), "coverage auto-writes couverture.ctd");
      const specialNode = JSON.parse(
        (await tool.execute({
          action: "add",
          title: 'XSS <script> & "quotes"',
          parent: covB.created[0],
        }, context)).content,
      );
      await tool.execute({
        action: "complete",
        id: specialNode.id,
        evidence: [proof.id],
      }, context);
      const syncedCtdB = fs.readFileSync(autoCtdB, "utf8");
      assert.match(syncedCtdB, /Cible beta\.test &amp; &lt;xml&gt;/);
      assert.match(syncedCtdB, /\[x\] XSS &lt;script&gt; &amp; &quot;quotes&quot;/);
      assert.match(syncedCtdB, /obs-tree-2/);

      // TUI RPC contract & snapshot helpers
      const {
        TASK_TREE_RPC_DEFINITION,
        buildTaskTreeSnapshot,
        compactFooterText,
        formatProgressSummary,
        formatSidebarLine,
        sanitizeTerminalText,
      } = jiti(path.join(CORE, "opencode", "task-rpc-contract.ts"));
      assert.ok(
        !JSON.stringify(TASK_TREE_RPC_DEFINITION).includes('"pattern"'),
        "RPC schemas must never include pattern (OpenCode RPC validator requirement)",
      );
      assert.equal(sanitizeTerminalText("hello\x1b[31m\x07world\u202e"), "hello[31mworld");
      const snap = buildTaskTreeSnapshot({
        tasks: tasks.list(scope, mB.id),
        tree: tasks.tree(scope, mB.id),
        mission: { id: mB.id, title: mB.title },
        mdPath: autoMdB,
        ctdPath: autoCtdB,
      });
      assert.equal(snap.completed, 1);
      assert.equal(snap.total, 20);
      assert.match(formatProgressSummary(snap), /^1\/20 done/);
      assert.equal(compactFooterText(snap), "Tasks 1/20");
      assert.match(
        formatSidebarLine({ title: "A very long deep task branch title that exceeds sidebar width", status: "completed", depth: 1 }, 28),
        /^  ✓ .{1,24}…$/,
      );

      // Wave 4.15 regressions: buildTaskTreeSnapshot cycle guard + prioritizing open branches over completed nodes
      const cyclicNode = {
        id: "cyc-1",
        title: "Cyclic root",
        status: "in-progress",
        dependsOn: [],
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
        children: [],
      };
      cyclicNode.children.push(cyclicNode);
      const cycSnap = buildTaskTreeSnapshot({ tasks: [cyclicNode], tree: [cyclicNode] });
      assert.equal(cycSnap.nodes.length, 1, "cyclic task tree does not stack overflow");
      const manyTasks = [
        ...Array.from({ length: 26 }, (_, i) => ({
          id: `done-${i}`,
          title: `Done ${i}`,
          status: "completed",
          dependsOn: [],
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          children: [],
        })),
        {
          id: "open-tail",
          title: "Open tail branch",
          status: "in-progress",
          dependsOn: [],
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          children: [],
        },
      ];
      const prioSnap = buildTaskTreeSnapshot({ tasks: manyTasks, tree: manyTasks, maxNodes: 24 });
      assert.ok(
        prioSnap.nodes.some((n) => n.id === "open-tail"),
        "active/open branch stays visible even after >24 completed tasks",
      );

      // Sidebar compacts redundant parent prefix on child steps and keeps in-progress/pending ahead of blocked
      const prefixTree = [
        {
          id: "p-long",
          title: "host:long-domain.example.test",
          status: "in-progress",
          dependsOn: [],
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          children: [
            {
              id: "c-tls",
              title: "host:long-domain.example.test — tls",
              status: "pending",
              dependsOn: [],
              createdAt: "2026-01-01T00:00:00.000Z",
              updatedAt: "2026-01-01T00:00:00.000Z",
              children: [],
            },
          ],
        },
      ];
      const prefixSnap = buildTaskTreeSnapshot({ tasks: [prefixTree[0], prefixTree[0].children[0]], tree: prefixTree });
      assert.equal(prefixSnap.nodes[1].title, "tls", "child strips duplicated parent prefix for compact sidebar display");

      const blockedFlood = [
        ...Array.from({ length: 30 }, (_, i) => ({
          id: `blk-${i}`,
          title: `Blocked ${i}`,
          status: "blocked",
          reason: "out of scope",
          dependsOn: [],
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          children: [],
        })),
        {
          id: "live-active",
          title: "Live in-progress branch",
          status: "in-progress",
          dependsOn: [],
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          children: [],
        },
        {
          id: "live-pending",
          title: "Live pending branch",
          status: "pending",
          dependsOn: [],
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          children: [],
        },
      ];
      const floodSnap = buildTaskTreeSnapshot({ tasks: blockedFlood, tree: blockedFlood, maxNodes: 24 });
      assert.ok(floodSnap.nodes.some((n) => n.id === "live-active"), "in-progress branch beats blocked tasks in snapshot");
      assert.ok(floodSnap.nodes.some((n) => n.id === "live-pending"), "pending branch beats blocked tasks in snapshot");

      // Wave 3 audit (#13): prefix stripping >160 chars, ancestor preservation on truncation, blocked > completed priority
      const longParent = "host:" + "a".repeat(175) + ".example.test";
      const deepTree = [
        {
          id: "root-long",
          title: longParent,
          status: "completed",
          dependsOn: [],
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          children: [
            {
              id: "child-long",
              title: `${longParent} — tls audit`,
              status: "in-progress",
              dependsOn: [],
              createdAt: "2026-01-01T00:00:00.000Z",
              updatedAt: "2026-01-01T00:00:00.000Z",
              children: [],
            },
          ],
        },
        ...Array.from({ length: 4 }, (_, i) => ({
          id: `comp-pad-${i}`,
          title: `Completed ${i}`,
          status: "completed",
          dependsOn: [],
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          children: [],
        })),
        {
          id: "blk-tail",
          title: "Blocked tail item",
          status: "blocked",
          reason: "rate limited",
          dependsOn: [],
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          children: [],
        },
      ];
      const deepTasks = [
        deepTree[0],
        deepTree[0].children[0],
        ...deepTree.slice(1),
      ];
      const deepSnap = buildTaskTreeSnapshot({ tasks: deepTasks, tree: deepTree, maxNodes: 3 });
      assert.equal(deepSnap.nodes.find((n) => n.id === "child-long")?.title, "tls audit", "strips parent prefix longer than 160 chars");
      assert.ok(deepSnap.nodes.some((n) => n.id === "root-long"), "truncation preserves ancestor parent of kept active child");
      assert.ok(deepSnap.nodes.some((n) => n.id === "blk-tail"), "blocked node beats completed filler when truncating");

      // Concurrent lock retry succeeds when a live lock clears briefly, and still fails when permanently held
      const { Worker } = require("node:worker_threads");
      const lockFile = path.join(state, `tasks-${scope}.json.lock`);
      fs.writeFileSync(
        lockFile,
        JSON.stringify({ pid: process.pid, createdAt: Date.now() }),
        { mode: 0o600, flag: "wx" },
      );
      const sab = new SharedArrayBuffer(4);
      const ready = new Int32Array(sab);
      const worker = new Worker(
        `
        const fs = require("node:fs");
        const { workerData } = require("node:worker_threads");
        const readyArr = new Int32Array(workerData.sab);
        setTimeout(() => {
          try { fs.unlinkSync(workerData.lockFile); } catch {}
        }, 30);
        Atomics.store(readyArr, 0, 1);
        Atomics.notify(readyArr, 0);
        `,
        { eval: true, workerData: { lockFile, sab } },
      );
      Atomics.wait(ready, 0, 0, 2000);
      const recoveredTask = tasks.add(scope, { title: "recovered-after-short-lock" });
      assert.equal(
        recoveredTask.title,
        "recovered-after-short-lock",
        "TaskStore retries past brief live lock contention",
      );
      await worker.terminate();

      fs.writeFileSync(
        lockFile,
        JSON.stringify({ pid: process.pid, createdAt: Date.now() }),
        { mode: 0o600, flag: "wx" },
      );
      try {
        assert.throws(
          () => tasks.add(scope, { title: "should-fail-held-lock" }),
          /Concurrent task update/,
          "permanently held live lock still fails cleanly after backoff",
        );
      } finally {
        try { fs.unlinkSync(lockFile); } catch {}
      }

      // Regression: dead-PID stale .lock + dead-PID .lock.recover recovers cleanly
      fs.writeFileSync(
        lockFile,
        JSON.stringify({ pid: 99999999, createdAt: Date.now() }),
        { mode: 0o600, flag: "wx" },
      );
      fs.writeFileSync(
        `${lockFile}.recover`,
        JSON.stringify({ pid: 99999998, createdAt: Date.now() }),
        { mode: 0o600, flag: "wx" },
      );
      const afterStaleRecover = tasks.add(scope, { title: "recovered-after-dead-recover" });
      assert.equal(
        afterStaleRecover.title,
        "recovered-after-dead-recover",
        "TaskStore recovers from stale dead-PID .lock.recover sentinel",
      );

      // cyber_mission action=create defaults to an empty organic tree; profile="auto" opts into target-adaptive seeding
      const missionTool = fixture.tools.get("cyber_mission");
      const engEmptyDefault = path.join(workspace, "eng-organic-default");
      const createdDefault = JSON.parse(
        (await missionTool.execute({
          action: "create",
          title: "Organic Target",
          boundaries: "organic.test only",
          root: engEmptyDefault,
        }, context)).content,
      );
      assert.equal(
        tasks.list(scope, createdDefault.id).length,
        0,
        "mission create starts with an empty organic Coverage Tree by default",
      );

      const engAuto = path.join(workspace, "eng-auto-deep");
      const createdAuto = JSON.parse(
        (await missionTool.execute({
          action: "create",
          title: "Auto Deep Target",
          boundaries: "auto-deep.test only",
          root: engAuto,
          profile: "auto",
        }, context)).content,
      );
      const autoTree = tasks.tree(scope, createdAuto.id);
      assert.equal(autoTree.length, 1, "profile=auto creates one deep root");
      assert.equal(autoTree[0].title, "Full-spectrum deep engagement coverage");
      assert.equal(autoTree[0].children.length, 18, "profile=auto includes all 18 deep branches");
      assert.ok(fs.existsSync(path.join(engAuto, "couverture.md")), "profile=auto writes couverture.md");
      assert.ok(fs.existsSync(path.join(engAuto, "couverture.ctd")), "profile=auto writes couverture.ctd");

      const engNone = path.join(workspace, "eng-no-seed");
      const createdNone = JSON.parse(
        (await missionTool.execute({
          action: "create",
          title: "No Seed Target",
          boundaries: "none.test only",
          root: engNone,
          profile: "none",
        }, context)).content,
      );
      assert.equal(tasks.list(scope, createdNone.id).length, 0, "profile=none skips seeding");

      // Explicit profile=auto picks tailored profiles (`ad`, `web`) based on target boundaries
      const engAd = path.join(workspace, "eng-ad");
      const createdAd = JSON.parse(
        (await missionTool.execute({
          action: "create",
          title: "Corp AD Audit",
          boundaries: "Active Directory internal network, Kerberos & ADCS",
          root: engAd,
          profile: "auto",
        }, context)).content,
      );
      const adTree = tasks.tree(scope, createdAd.id);
      assert.equal(adTree[0].title, "Active Directory and internal network deep coverage");
      assert.equal(adTree[0].children.length, 14, "AD target with profile=auto seeds all 14 AD branches");

      const engWeb = path.join(workspace, "eng-web");
      const createdWeb = JSON.parse(
        (await missionTool.execute({
          action: "create",
          title: "SaaS Portal",
          boundaries: "https://app.example.test et *.example.test",
          root: engWeb,
          profile: "auto",
        }, context)).content,
      );
      const webTree = tasks.tree(scope, createdWeb.id);
      assert.equal(webTree[0].title, "Web and API deep engagement coverage");
      assert.equal(webTree[0].children.length, 15, "Web target with profile=auto seeds all 15 web/API branches");

      // Cross-mission isolation on task mutations, dependencies, and concurrent sessions
      const adTaskId = adTree[0].children[0].id;
      const webContext = { ...context, sessionID: "ses_web_tab" };
      const adContext = { ...context, sessionID: "ses_ad_tab" };
      // Bind AD and Web missions to two separate concurrent sessions in the same scope
      await missionTool.execute({ action: "resume", id: createdAd.id }, adContext);
      await missionTool.execute({ action: "resume", id: createdWeb.id }, webContext);
      assert.equal(platform.active(scope, "ses_ad_tab").id, createdAd.id, "session A stays bound to AD mission");
      assert.equal(platform.active(scope, "ses_web_tab").id, createdWeb.id, "session B stays bound to Web mission");
      const adList = JSON.parse((await tool.execute({ action: "list" }, adContext)).content);
      assert.ok(adList.tasks.some((t) => t.id === adTaskId), "session A sees AD mission tasks despite session B switching");

      await assert.rejects(
        () => tool.execute({ action: "complete", id: adTaskId, evidence: [proof.id] }, webContext),
        /different mission/,
        "cannot complete Mission A task while bound to Mission B",
      );
      await assert.rejects(
        () => tool.execute({ action: "start", id: adTaskId }, webContext),
        /different mission/,
        "cannot start Mission A task while bound to Mission B",
      );
      await assert.rejects(
        () => tool.execute({ action: "block", id: adTaskId, reason: "cross" }, webContext),
        /different mission/,
        "cannot block Mission A task while bound to Mission B",
      );
      await assert.rejects(
        () => tool.execute({ action: "remove", id: adTaskId }, webContext),
        /different mission/,
        "cannot remove Mission A task while bound to Mission B",
      );
      assert.throws(
        () => tasks.add(scope, { title: "Cross dep", dependsOn: [adTaskId], missionId: createdWeb.id }),
        /different mission/,
        "cannot depend on a task from another mission",
      );

      // TUI RPC routing & KnowledgeStore.sessionScope fallback
      store.upsertSession({
        id: "ses_tui_route",
        scope,
        cwd: workspace,
        status: "active",
        updatedAt: new Date().toISOString(),
      });
      assert.equal(store.sessionScope("ses_tui_route"), scope, "sessionScope resolves recorded session scope");
      assert.equal(store.sessionScope("ses_missing_999"), undefined, "sessionScope returns undefined for unknown session");
      assert.equal(store.sessionScope("   "), undefined, "sessionScope returns undefined for blank id");

      const tuiSource = fs.readFileSync(path.join(CORE, "opencode", "tui.tsx"), "utf8");
      assert.match(tuiSource, /props\?\.sessionID/, "TUI slots pass active sessionID");
      assert.match(tuiSource, /location:\s*\{\s*directory\s*\}/, "TUI RPC forwards session directory location");
      assert.match(tuiSource, /sessionId:\s*target\.sessionId/, "TUI RPC sends sessionId parameter");
      assert.doesNotMatch(tuiSource, /\buntracked\b/, "TUI avoids solid-js untracked missing in OpenTUI runtime");

      // Execute transpiled opencode/tui.tsx against a strict OpenTUI runtime mock
      // to catch missing solid-js exports or TDZ bugs during setup/session switch.
      const ts = require("typescript");
      const compiledTui = ts.transpileModule(tuiSource, {
        compilerOptions: {
          module: ts.ModuleKind.CommonJS,
          target: ts.ScriptTarget.ES2022,
          jsx: ts.JsxEmit.React,
          jsxFactory: "__h",
        },
      }).outputText;
      const tuiModule = { exports: {} };
      const tuiRequire = (spec) => {
        if (spec === "solid-js") {
          return new Proxy(
            {
              For: (p) => p,
              Show: (p) => p,
              createEffect: (fn) => fn(),
              createSignal: (init) => {
                let v = init;
                return [() => v, (next) => { v = typeof next === "function" ? next(v) : next; }];
              },
            },
            {
              get(target, prop) {
                if (!(prop in target)) {
                  throw new Error(`Export named '${String(prop)}' not found in module 'opentui:runtime-module:solid-js'`);
                }
                return target[prop];
              },
            },
          );
        }
        if (spec === "@opencode/plugin/tui") return { Plugin: { define: (p) => p } };
        if (spec === "./rpc.mjs") return { HarnessTasks: { id: "harness-tasks" } };
        if (spec === "./task-rpc-contract.ts") return jiti(path.join(CORE, "opencode", "task-rpc-contract.ts"));
        return require(spec);
      };
      const __h = (tag, props, ...children) =>
        typeof tag === "function"
          ? tag({ ...(props ?? {}), children })
          : { tag, props, children };
      new Function("exports", "require", "module", "__h", compiledTui)(
        tuiModule.exports,
        tuiRequire,
        tuiModule,
        __h,
      );
      const tuiPlugin = tuiModule.exports.default;
      const seenRpcCalls = [];
      const registeredSlots = [];
      const disposeTui = tuiPlugin.setup({
        theme: { text: { base: "#ffffff" } },
        renderer: { width: 100 },
        location: { directory: workspace },
        data: {
          session: {
            get: (sid) => ({ location: { directory: path.join(workspace, sid) } }),
          },
          location: { default: () => ({ directory: workspace }) },
        },
        client: {
          rpc: () => ({
            snapshot: async (params, opts) => {
              seenRpcCalls.push({ params, opts });
              return { missionTitle: "Test", total: 0, completed: 0, blocked: 0, inProgress: 0, pending: 0, pct: 0, truncated: 0, nodes: [] };
            },
            export: async () => ({ mdPath: null, ctdPath: null }),
          }),
        },
        ui: {
          slot: (slotDef) => {
            registeredSlots.push(slotDef);
            return () => {};
          },
          toast: { show: () => {} },
          dialog: { select: async () => undefined },
        },
        keymap: { layer: () => {} },
      });
      assert.equal(registeredSlots.length, 2, "TUI registers sidebar and compact footer slots");
      registeredSlots[0].render({ sessionID: "ses-tui-1" });
      registeredSlots[1].render({ sessionID: "ses-tui-2" });
      assert.ok(
        seenRpcCalls.some((c) => c.params?.sessionId === "ses-tui-1"),
        "TUI sidebar render switches active session without TDZ error",
      );
      assert.ok(
        seenRpcCalls.some((c) => c.params?.sessionId === "ses-tui-2"),
        "TUI compact render switches active session cleanly",
      );
      disposeTui();

      const pluginSource = fs.readFileSync(path.join(CORE, "opencode", "plugin.ts"), "utf8");
      assert.match(pluginSource, /knowledge\.sessionScope\(sid\)/, "plugin RPC scope lookup falls back to KnowledgeStore.sessionScope");

      // cyber_tasks action=assets isolates old-mission entities from newer missions in the same workspace scope
      store.upsertSession({
        id: "ses_old_client",
        scope,
        cwd: workspace,
        status: "active",
        updatedAt: new Date().toISOString(),
      });
      const oldObs = store.recordObservation({
        id: "obs-old-client-1",
        sessionId: "ses_old_client",
        scope,
        tool: "shell",
        input: {},
        output: "old client host",
        success: true,
        timestamp: new Date().toISOString(),
      });
      platform.upsertEntity(scope, {
        type: "host",
        key: "old-client.test",
        observationIds: [oldObs.id],
      });
      await new Promise((r) => setTimeout(r, 15));
      const newClientCtx = { ...context, sessionID: "ses_new_client" };
      store.upsertSession({
        id: "ses_new_client",
        scope,
        cwd: workspace,
        status: "active",
        updatedAt: new Date().toISOString(),
      });
      const newMission = JSON.parse(
        (await missionTool.execute({
          action: "create",
          title: "Fresh Client Audit",
          boundaries: "new-target.test only",
          root: path.join(workspace, "eng-fresh-client"),
        }, newClientCtx)).content,
      );
      const newObs = store.recordObservation({
        id: "obs-new-client-1",
        sessionId: "ses_new_client",
        scope,
        tool: "shell",
        input: {},
        output: "new client host",
        success: true,
        timestamp: new Date().toISOString(),
      });
      platform.upsertEntity(scope, {
        type: "host",
        key: "new-target.test",
        observationIds: [newObs.id],
      });
      const isolatedAssets = JSON.parse(
        (await tool.execute({ action: "assets" }, newClientCtx)).content,
      );
      const isolatedTitles = tasks.list(scope, newMission.id).map((t) => t.title);
      assert.ok(isolatedAssets.assets === 1, "assets seeds only entity belonging to current mission/session");
      assert.ok(isolatedTitles.includes("host:new-target.test"), "current mission entity is seeded");
      assert.ok(!isolatedTitles.some((t) => t.includes("old-client.test")), "older client entity does not leak into new mission");

      // Wave 1 audit (#2/#3): intra-session mission switch ignores prior entities created in the same session,
      // picks up entities created after mission.createdAt by other/subagent sessions, and capsule() filters observations.
      const beforeM3Obs = store.recordObservation({
        id: "obs-before-m3-same-ses",
        sessionId: "ses_new_client",
        scope,
        tool: "shell",
        input: {},
        output: "client B prior session observation",
        success: true,
        timestamp: new Date().toISOString(),
      });
      platform.upsertEntity(scope, {
        type: "host",
        key: "same-ses-old.test",
        observationIds: [beforeM3Obs.id],
      });
      await new Promise((r) => setTimeout(r, 20));
      const m3 = JSON.parse(
        (await missionTool.execute({
          action: "create",
          title: "Third Client Audit",
          boundaries: "subagent-new.test only",
          root: path.join(workspace, "eng-third-client"),
        }, newClientCtx)).content,
      );
      await new Promise((r) => setTimeout(r, 15));
      store.upsertSession({
        id: "ses_subagent_new",
        scope,
        cwd: workspace,
        status: "active",
        updatedAt: new Date().toISOString(),
      });
      const subObs = store.recordObservation({
        id: "obs-subagent-m3",
        sessionId: "ses_subagent_new",
        scope,
        tool: "shell",
        input: {},
        output: "subagent observation in M3",
        success: true,
        timestamp: new Date().toISOString(),
      });
      platform.upsertEntity(scope, {
        type: "host",
        key: "subagent-new.test",
        observationIds: [subObs.id],
      });
      await tool.execute({ action: "assets" }, newClientCtx);
      const m3Titles = tasks.list(scope, m3.id).map((t) => t.title);
      assert.ok(
        !m3Titles.some((t) => t.includes("same-ses-old.test")),
        "same-session entity from before mission switch does not leak via sessionObsIds",
      );
      assert.ok(
        m3Titles.includes("host:subagent-new.test"),
        "post-mission subagent entity is planted when using mission.createdAt",
      );
      const { capsule } = jiti(path.join(CORE, "src/capsule.ts"));
      const m3Full = platform.mission(scope, m3.id);
      const isolatedCap = capsule(tasks, store, scope, "ses_new_client", {
        mission: {
          id: m3Full.id,
          title: m3Full.title,
          boundaries: m3Full.boundaries,
          state: m3Full.state,
          createdAt: m3Full.createdAt,
          isolated: true,
          stages: [],
        },
      });
      assert.ok(
        !isolatedCap.observations.some((o) => o.id === beforeM3Obs.id),
        "isolated capsule excludes prior-mission observations from the same session",
      );
      const unisolatedCap = capsule(tasks, store, scope, "ses_new_client", {
        mission: {
          id: m3Full.id,
          title: m3Full.title,
          boundaries: m3Full.boundaries,
          state: m3Full.state,
          createdAt: m3Full.createdAt,
          isolated: false,
          stages: [],
        },
      });
      assert.ok(
        unisolatedCap.observations.some((o) => o.id === beforeM3Obs.id),
        "negative control: non-isolated capsule preserves session observations",
      );

      // Selective asset promotion (keys/types/limit) + enriched CherryTree (.ctd & .md) with Asset inventory & Findings
      await new Promise((r) => setTimeout(r, 15));
      const engSelective = path.join(workspace, "eng-selective");
      fs.mkdirSync(engSelective, { recursive: true });
      const sesSel = "ses_selective_funnel";
      const ctxSel = { ...context, sessionID: sesSel };
      store.upsertSession({
        id: sesSel,
        scope,
        cwd: workspace,
        status: "active",
        updatedAt: new Date().toISOString(),
      });
      const selMission = JSON.parse(
        (await missionTool.execute({
          action: "create",
          title: "Selective Funnel Audit",
          boundaries: "api.bank.test & services",
          root: engSelective,
        }, ctxSel)).content,
      );
      await new Promise((r) => setTimeout(r, 15));
      const selObs = store.recordObservation({
        id: "obs-sel-funnel-1",
        sessionId: sesSel,
        scope,
        tool: "shell",
        input: {},
        output: "discovered api.bank.test, static-parked.bank.test, ssh:22",
        success: true,
        timestamp: new Date().toISOString(),
      });
      platform.upsertEntity(scope, { type: "host", key: "api.bank.test", observationIds: [selObs.id] });
      platform.upsertEntity(scope, { type: "host", key: "static-parked.bank.test", observationIds: [selObs.id] });
      platform.upsertEntity(scope, { type: "url", key: "https://api.bank.test/v1/orders", observationIds: [selObs.id] });
      platform.upsertEntity(scope, { type: "service", key: "ssh:22", observationIds: [selObs.id] });

      const selByKeys = JSON.parse(
        (await tool.execute({
          action: "assets",
          keys: ["api.bank.test", "url:https://api.bank.test/v1/orders"],
        }, ctxSel)).content,
      );
      assert.equal(selByKeys.assets, 2, "keys filter promotes only matching triaged assets");
      assert.ok(selByKeys.inventoryTotal >= 4, "inventoryTotal reports full mission asset count");
      const selTitles1 = tasks.list(scope, selMission.id).map((t) => t.title);
      assert.ok(selTitles1.includes("host:api.bank.test"));
      assert.ok(selTitles1.includes("url:https://api.bank.test/v1/orders"));
      assert.ok(!selTitles1.includes("host:static-parked.bank.test"), "parked host is omitted from task tree");
      assert.ok(!selTitles1.includes("service:ssh:22"), "unselected service is omitted by keys filter");

      const selByType = JSON.parse(
        (await tool.execute({ action: "assets", types: ["service"], limit: 1 }, ctxSel)).content,
      );
      assert.equal(selByType.assets, 1, "types+limit promotes selected entity type");
      assert.ok(tasks.list(scope, selMission.id).some((t) => t.title === "service:ssh:22"));
      assert.ok(!tasks.list(scope, selMission.id).some((t) => t.title === "host:static-parked.bank.test"));

      await assert.rejects(
        () => tool.execute({ action: "assets", types: ["not-a-type"] }, ctxSel),
        /Invalid asset types/,
        "negative control: invalid types filter is refused",
      );

      platform.createFinding(scope, {
        missionId: selMission.id,
        title: "Unauthenticated orders endpoint exposure",
        severity: "high",
        description: "Orders API returns sensitive items without auth.",
        limitations: "Lab fixture only.",
        evidence: [selObs.id],
        sources: [],
        checks: [{ purpose: "reproduction", observationId: selObs.id, contains: "discovered api.bank.test" }],
      });
      const selExport = JSON.parse((await tool.execute({ action: "export" }, ctxSel)).content);
      const selCtd = fs.readFileSync(selExport.cherrytree, "utf8");
      const selMd = fs.readFileSync(selExport.path, "utf8");
      assert.match(selCtd, /Asset inventory \(4\)/, "CherryTree XML includes full mission asset inventory branch");
      assert.match(selCtd, /static-parked\.bank\.test/, "CherryTree inventory preserves unpromoted raw assets");
      assert.match(selCtd, /Findings \(1\)/, "CherryTree XML includes mission findings branch");
      assert.match(selCtd, /\[HIGH\] Unauthenticated orders endpoint exposure/, "CherryTree findings branch lists severity and title");
      assert.ok(!selCtd.includes("subagent-new.test"), "negative control: CherryTree inventory stays isolated from prior missions");
      assert.match(selMd, /## Asset inventory \(4\)/, "couverture.md includes asset inventory section");
      assert.match(selMd, /## Findings \(1\)/, "couverture.md includes findings section");
    } finally {
      if (typeof unload === "function") unload();
    }

    // Coverage close gate: a pure predicate over the tree + asset count.
    const { coverageCloseReason, blockedLeafAddresses } = jiti(
      path.join(CORE, "src", "tasks.ts"),
    );
    const mkLeaf = (over) => ({
      id: over.id ?? "t1",
      title: over.title ?? "step",
      status: over.status ?? "pending",
      dependsOn: [],
      ...over,
    });
    const steps = ["reconnaissance, osint, dns and attack surface mapping"];
    assert.equal(
      coverageCloseReason([], 0, steps),
      null,
      "an empty tree never blocks closing",
    );
    assert.match(
      coverageCloseReason([mkLeaf({ status: "pending", title: "open work" })], 0, steps),
      /Coverage is incomplete/,
      "a pending leaf refuses closing",
    );
    assert.equal(
      coverageCloseReason([mkLeaf({ status: "blocked", reason: "Aucune cible correspondante dans ce mandat" })],
        0,
        steps,
      ),
      null,
      "a leaf blocked out-of-scope addresses coverage",
    );
    assert.match(
      coverageCloseReason([mkLeaf({ status: "blocked", reason: "l'appel Ghidra MCP get_program_info échoue" })],
        0,
        steps,
      ),
      /tool\/service failure/,
      "a leaf blocked on a tool failure refuses closing",
    );
    assert.equal(blockedLeafAddresses("hors périmètre, pas de cible"), true);
    assert.equal(blockedLeafAddresses("le service est indisponible"), false);
    // Depth gate: a thin generic step with many assets refuses; deepened passes.
    const thinGeneric = [
      mkLeaf({
        id: "g1",
        title: "Reconnaissance, OSINT, DNS and attack surface mapping",
        status: "completed",
        evidence: ["obs-" + "a".repeat(32)],
      }),
    ];
    assert.match(
      coverageCloseReason(thinGeneric, 30, steps),
      /never deepened/,
      "a single-obs generic step with 30 assets refuses closing",
    );
    assert.equal(
      coverageCloseReason(thinGeneric, 5, steps),
      null,
      "below the asset threshold the depth gate stays silent",
    );
    const deepened = [
      mkLeaf({ id: "g1", title: "Reconnaissance, OSINT, DNS and attack surface mapping", status: "completed", evidence: ["obs-" + "a".repeat(32)] }),
      mkLeaf({ id: "c1", parentId: "g1", title: "host-a", status: "completed", evidence: ["obs-" + "b".repeat(32)] }),
    ];
    assert.equal(
      coverageCloseReason(deepened, 30, steps),
      null,
      "a generic step deepened with an addressed child passes the depth gate",
    );
    assert.equal(
      coverageCloseReason(thinGeneric, 30, steps, { override: true }),
      null,
      "an explicit override closes despite incomplete coverage",
    );

    // Surface-depth gate: an asset with attack surface left at a single
    // observation refuses closing; probed or non-surface assets pass; override
    // bypasses.
    const { shallowSurfaceAssetsReason } = jiti(path.join(CORE, "src", "tasks.ts"));
    assert.equal(shallowSurfaceAssetsReason([]), null, "no assets never blocks");
    assert.match(
      shallowSurfaceAssetsReason([
        { type: "url", key: "https://a.test/login", surface: true, depth: 1 },
      ]),
      /Depth is missing on relevant surface/,
      "a surface asset at a single observation refuses closing",
    );
    assert.equal(
      shallowSurfaceAssetsReason([
        { type: "url", key: "https://a.test/login", surface: true, depth: 3 },
      ]),
      null,
      "a probed surface asset passes",
    );
    assert.equal(
      shallowSurfaceAssetsReason([
        { type: "domain", key: "dead.a.test", surface: false, depth: 1 },
      ]),
      null,
      "a shallow asset with no surface does not block (it is not relevant)",
    );
    assert.equal(
      shallowSurfaceAssetsReason(
        [{ type: "service", key: "ssh:22", surface: true, depth: 1 }],
        { override: true },
      ),
      null,
      "an explicit override bypasses the surface-depth gate",
    );
    // Domain-aware depth: a web surface touched many times but never with HTTP
    // evidence is still shallow; the same with HTTP evidence passes; a
    // non-web surface is not held to the HTTP requirement.
    assert.match(
      shallowSurfaceAssetsReason([
        { type: "url", key: "https://a.test/", surface: true, depth: 4, domain: "web", probed: false },
      ]),
      /no HTTP evidence/,
      "a web surface with observations but no HTTP tool is shallow",
    );
    assert.equal(
      shallowSurfaceAssetsReason([
        { type: "url", key: "https://a.test/", surface: true, depth: 4, domain: "web", probed: true },
      ]),
      null,
      "a web surface probed with HTTP evidence passes",
    );
    assert.equal(
      shallowSurfaceAssetsReason([
        { type: "service", key: "ssh:22", surface: true, depth: 3, domain: null, probed: true },
      ]),
      null,
      "a non-web surface is not held to the HTTP requirement",
    );

    // Mission-isolated asset inventory within one shared scope: an entity from
    // mission A's session must not appear in mission B's inventory, and vice
    // versa — this is what makes a single working directory isolate per mission.
    const { collectMissionEntities, missionSurfaceAssets } = jiti(
      path.join(CORE, "opencode", "ledger-tools.ts"),
    );
    const mIsoA = platform.createMission(scope, "Iso A", "Local fixtures only");
    const mIsoB = platform.createMission(scope, "Iso B", "Local fixtures only");
    platform.bindSessionMission(scope, "ses-isoA", mIsoA.id);
    platform.bindSessionMission(scope, "ses-isoB", mIsoB.id);
    const after = new Date(Date.now() + 1000).toISOString();
    for (const sid of ["ses-isoA", "ses-isoB"]) {
      store.upsertSession({ id: sid, scope, cwd: workspace, status: "active", updatedAt: after });
    }
    const obsIsoA = store.recordObservation({
      id: "obs-iso-a", sessionId: "ses-isoA", scope, tool: "shell", input: {},
      output: "host A discovered", success: true, timestamp: after,
    });
    const obsIsoB = store.recordObservation({
      id: "obs-iso-b", sessionId: "ses-isoB", scope, tool: "shell", input: {},
      output: "host B discovered", success: true, timestamp: after,
    });
    const hostA = platform.upsertEntity(scope, { type: "host", key: "a.iso.test", observationIds: [obsIsoA.id] });
    platform.upsertEntity(scope, { type: "host", key: "b.iso.test", observationIds: [obsIsoB.id] });
    const invA = collectMissionEntities({ platform, knowledge: store }, scope, mIsoA, "ses-isoA").map((e) => e.key);
    const invB = collectMissionEntities({ platform, knowledge: store }, scope, mIsoB, "ses-isoB").map((e) => e.key);
    assert.ok(invA.includes("a.iso.test"), "mission A inventory holds its own asset");
    assert.equal(invA.includes("b.iso.test"), false, "mission A inventory excludes mission B's asset");
    assert.ok(invB.includes("b.iso.test"), "mission B inventory holds its own asset");
    assert.equal(invB.includes("a.iso.test"), false, "mission B inventory excludes mission A's asset");

    // Surface + depth: a url is surface, and the host related to it becomes
    // surface too; depth counts the mission's own observations.
    const urlA = platform.upsertEntity(scope, { type: "url", key: "https://a.iso.test/login", observationIds: [obsIsoA.id] });
    platform.relate(scope, { from: hostA.id, to: urlA.id, kind: "serves", observationIds: [obsIsoA.id] });
    const surfA = missionSurfaceAssets({ platform, knowledge: store }, scope, mIsoA, "ses-isoA");
    const byKey = Object.fromEntries(surfA.map((a) => [a.key, a]));
    assert.equal(byKey["https://a.iso.test/login"].surface, true, "a url is surface");
    assert.equal(byKey["https://a.iso.test/login"].depth, 1, "depth counts the mission's own obs");
    assert.equal(byKey["https://a.iso.test/login"].domain, "web", "a url is web domain");
    assert.equal(byKey["a.iso.test"].surface, true, "a host related to a url inherits surface");
    assert.equal(byKey["a.iso.test"].domain, "web", "a host behind a url inherits the web domain");
    assert.match(
      shallowSurfaceAssetsReason(surfA) || "",
      /Depth is missing/,
      "the shallow single-obs surface assets refuse closing",
    );
    // A curl observation gives the url HTTP evidence -> probed true.
    const curlObs = store.recordObservation({
      id: "obs-iso-curl", sessionId: "ses-isoA", scope, tool: "shell",
      input: { command: "curl -i https://a.iso.test/login" },
      output: "HTTP/1.1 200 OK", success: true, timestamp: after,
    });
    platform.upsertEntity(scope, { type: "url", key: "https://a.iso.test/login", observationIds: [obsIsoA.id, curlObs.id] });
    const surfA2 = missionSurfaceAssets({ platform, knowledge: store }, scope, mIsoA, "ses-isoA");
    const urlA2 = surfA2.find((a) => a.key === "https://a.iso.test/login");
    assert.equal(urlA2.probed, true, "a url touched by curl is probed for its web domain");
    assert.ok(urlA2.depth >= 2, "the curl observation adds depth");
  } finally {
    platform.close();
    store.close();
    await unloadPlugins();
    fs.rmSync(workspace, { recursive: true, force: true });
  }
};
