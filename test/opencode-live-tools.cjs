const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { makeContext, loadPlugin, unloadPlugins } = require("./opencode-fixture.cjs");
const CORE = path.resolve(__dirname, "..");
module.exports = async ({ assert, jiti }) => {
  const { ToolRegistry } = jiti(path.join(CORE, "src", "tool-registry.ts"));
  const { toolNote } = jiti(path.join(CORE, "src", "tool-catalog.ts"));
  const { scopeFor } = jiti(path.join(CORE, "src", "util.ts"));
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "harness-live-tools-"));
  const state = path.join(base, "state");
  const scope = scopeFor(base);
  process.env.HARNESS_STATE_ROOT = state;
  process.env.HARNESS_CORE = CORE;
  // The scan reads the PATH of the machine. A suite that depends on the
  // tools the operator happens to have installed is not a test, so the
  // PATH is held to a directory of the fixture.
  const originalPath = process.env.PATH;
  const pathFixture = path.join(base, "path");
  fs.mkdirSync(pathFixture, { recursive: true });
  process.env.PATH = pathFixture;
  try {
    const registry = new ToolRegistry(state);
    assert.equal(registry.discover(scope, "definitelynotinstalled-92347").total, 0);
    // Context construction must not readdir PATH (regression: 31ms/turn).
    const originalScan = registry.scan.bind(registry);
    registry.scan = () => { throw new Error("context unexpectedly scanned PATH"); };
    assert.match(registry.context(scope, "fixture"), /^Harness capabilities\./);
    registry.scan = originalScan;
    const originalCustom = process.env.HARNESS_TOOL_HOME;
    process.env.HARNESS_TOOL_HOME = path.join(base, "missing-custom-tool-dir");
    assert.throws(() => registry.scan(true), /Configured tool directory is unavailable/);
    if (originalCustom === undefined) delete process.env.HARNESS_TOOL_HOME;
    else process.env.HARNESS_TOOL_HOME = originalCustom;
    // A configured tool directory has to be scanned only on explicit discovery.
    const custom = path.join(base, "my-tools");
    fs.mkdirSync(custom);
    const executable = path.join(custom, "fixture-cli");
    fs.writeFileSync(executable, "#!/bin/sh\necho fixture\n", { mode: 0o700 });
    process.env.HARNESS_TOOL_HOME = custom;
    assert.ok(registry.discover(scope, "fixture cli", [], 0, 15, true)
      .tools.some((entry) => entry.name === "fixture-cli"));
    // context() exposes cached HARNESS_TOOL_HOME scripts without ever calling scan() (PATH).
    const freshRegistry = new ToolRegistry(state);
    freshRegistry.scan = () => { throw new Error("context unexpectedly scanned PATH"); };
    const homeCtx = freshRegistry.context(scope, "fixture-cli");
    assert.match(homeCtx, /fixture-cli/, "context surfaces HARNESS_TOOL_HOME scripts without scanning PATH");
    if (originalCustom === undefined) delete process.env.HARNESS_TOOL_HOME;
    else process.env.HARNESS_TOOL_HOME = originalCustom;
    // A collection is categories, not a bin directory. One configured level down
    // is the collection; PATH stays flat, and a library directory is not a tool.
    const collection = path.join(base, "collection");
    fs.mkdirSync(path.join(collection, "01-enumeration"), { recursive: true });
    fs.mkdirSync(path.join(collection, "_lib"));
    fs.writeFileSync(
      path.join(collection, "01-enumeration", "ct-union.py"),
      '#!/usr/bin/env python3\n"""Union of certificate transparency sources for subdomain enumeration."""\nprint("ok")\n',
      { mode: 0o755 },
    );
    fs.writeFileSync(
      path.join(collection, "_lib", "helper.py"),
      '"""helper for subdomain enumeration internals"""\n',
      { mode: 0o755 },
    );
    fs.mkdirSync(path.join(pathFixture, "not-a-collection"));
    fs.writeFileSync(
      path.join(pathFixture, "not-a-collection", "path-hidden.py"),
      '"""subdomain enumeration hidden in PATH"""\n',
      { mode: 0o755 },
    );
    process.env.HARNESS_TOOL_HOME = collection;
    try {
      const nested = registry.scan(true);
      if (process.platform === "win32") {
        // Windows carries no executable bit: the extension decides, so a .py
        // staged in a collection is not a tool there (src/tool-registry.ts).
        // The library directory and PATH are still not descended.
        assert.ok(
          !nested.some((item) => item.name === "ct-union.py"),
          "a .py script is not a tool when the extension decides",
        );
        assert.ok(
          !nested.some((item) => item.name === "path-hidden.py"),
          "PATH is not descended",
        );
      } else {
        const union = nested.find((item) => item.name === "ct-union.py");
        assert.ok(union, "a script one category down is a tool");
        assert.match(
          union.description,
          /subdomain enumeration/,
          "the script header is the description, not a generic label",
        );
        assert.equal(
          union.command,
          path.join(collection, "01-enumeration", "ct-union.py"),
          "the command is the script, not the category",
        );
        assert.ok(
          !nested.some((item) => item.name === "helper.py"),
          "a library directory is not scanned",
        );
        assert.ok(
          !nested.some((item) => item.name === "path-hidden.py"),
          "PATH is not descended",
        );
        assert.ok(
          registry
            .discover(scope, "subdomain enumeration", [], 0, 15, true)
            .tools.some((item) => item.name === "ct-union.py"),
          "a query matches the script header",
        );
        assert.ok(
          registry.discover(scope, "sous-domaines", [], 0, 15, true)
            .tools.some((item) => item.name === "ct-union.py"),
          "French plural subdomain queries match English script descriptions",
        );
      }
    } finally {
      if (originalCustom === undefined) delete process.env.HARNESS_TOOL_HOME;
      else process.env.HARNESS_TOOL_HOME = originalCustom;
    }
    assert.throws(() => registry.propose("other", {
      name: "example", description: "Example script", language: "mjs", source: "console.log('ok')",
    }), /scope/);
    const candidate = registry.propose(scope, {
      name: "fixture-validator", description: "Parse and check a synthetic fixture",
      language: "mjs", source: "const value = process.argv[2]; if(value === 'positive') console.log('positive case passed'); else { console.log('negative case rejected'); }",
    });
    assert.equal(candidate.status, "candidate");
    assert.equal(registry.list(scope).length, 0, "candidate is not exposed");
    assert.throws(() => registry.activate(scope, candidate.id), /Validated/);
    assert.throws(() => registry.validate(scope, candidate.id, [], () => []),
      /positive and negative/);
    const { spawnSync } = require("node:child_process");
    const positives = spawnSync(process.execPath, [candidate.file, "positive"], { encoding: "utf8" });
    const negatives = spawnSync(process.execPath, [candidate.file, "negative"], { encoding: "utf8" });
    assert.equal(positives.status, 0);
    assert.equal(negatives.status, 0);
    const proofs = [
      { id: "good", scope, tool: "shell", success: positives.status === 0, output: positives.stdout,
        input: { command: "node " + candidate.file + " positive" } },
      { id: "bad", scope, tool: "shell", success: negatives.status === 0, output: negatives.stdout,
        input: { command: "node " + candidate.file + " negative" } },
    ];
    const tests = [
      { observationId: "good", contains: "positive case passed", kind: "positive" },
      { observationId: "bad", contains: "negative case rejected", kind: "negative" },
    ];
    assert.throws(() => registry.validate(scope, candidate.id, tests, () =>
      proofs.map((proof) => ({ ...proof, input: { command: "node someone-else.mjs" } }))),
      /exact candidate/);
    assert.throws(() => registry.validate(scope, candidate.id, tests, () =>
      proofs.map((proof) => ({ ...proof, scope: "global" }))),
      /scope-bound/);
    assert.throws(() => registry.validate(scope, candidate.id, tests, () =>
      proofs.map((proof) => ({
        ...proof, input: { command: "echo node " + candidate.file },
      }))), /exact candidate/, "echoed candidate command is not validation");
    assert.throws(() => registry.validate(scope, candidate.id, tests, () =>
      proofs.map((proof) => ({
        ...proof, input: { command: "node " + candidate.file + "; echo PASS" },
      }))), /exact candidate/, "chained commands cannot validate");
    assert.throws(
      () =>
        registry.validate(
          scope,
          candidate.id,
          [
            { observationId: "good", contains: "positive case passed", kind: "positive" },
            { observationId: "good2", contains: "positive case passed", kind: "positive" },
          ],
          () => [
            proofs[0],
            { ...proofs[0], id: "good2" },
          ],
        ),
      /positive and negative/,
      "two positives without a negative test cannot validate",
    );
    assert.throws(
      () =>
        registry.validate(
          scope,
          candidate.id,
          [
            { observationId: "good", contains: "positive case passed", kind: "positive" },
            { observationId: "good", contains: "positive case passed", kind: "negative" },
          ],
          () => proofs,
        ),
      /Distinct positive and negative/,
      "duplicate observationId across positive and negative tests is refused",
    );
    assert.throws(
      () =>
        registry.validate(
          scope,
          candidate.id,
          [
            { observationId: "good", contains: "positive case passed", kind: "positive" },
            { observationId: "bad", contains: "positive case passed", kind: "negative" },
          ],
          () => [
            proofs[0],
            { ...proofs[1], output: proofs[0].output },
          ],
        ),
      /different outputs/,
      "identical positive and negative outputs cannot validate",
    );
    const valid = registry.validate(scope, candidate.id, tests, () => proofs);
    assert.equal(valid.status, "validated");
    const active = registry.activate(scope, candidate.id);
    assert.equal(active.status, "active");
    const sibling = new ToolRegistry(state);
    assert.ok(sibling.discover(scope, "fixture validator").tools.some((t) =>
      t.name === "fixture-validator" && t.version === 1),
    "another registry instance sees the activation immediately");
    assert.equal(sibling.list(scope).length, 1);
    const otherScope = scopeFor(os.tmpdir());
    assert.equal(sibling.list(otherScope).length, 0,
      "different project cannot see local tools before promotion");
    assert.deepEqual(sibling.matchExecution(scope, { command: "node " + active.file }, "shell"), {
      name: "fixture-validator", version: 1, scope,
    });
    const second = registry.propose(scope, {
      name: "fixture-validator", description: "Improved synthetic validator",
      language: "mjs", source: "console.log('changed');",
    });
    assert.equal(second.version, 2);
    assert.equal(registry.list(scope)[0].version, 1,
      "unvalidated changes never replace a working script");
    const sourced = registry.propose(scope, {
      name: "fixture-adapted",
      description: "Adapted from a public script",
      language: "py",
      source: "print('adapted')\n",
      provenance: {
        url: "https://github.com/example/tool",
        commit: "abc1234",
        license: "MIT",
      },
    });
    assert.equal(sourced.provenance.url, "https://github.com/example/tool");
    assert.ok(
      registry
        .list(scope, true)
        .some(
          (item) =>
            item.name === "fixture-adapted" &&
            item.provenance?.license === "MIT",
        ),
      "the provenance is kept with the revision",
    );
    assert.throws(
      () =>
        registry.propose(scope, {
          name: "fixture-insecure",
          description: "Insecure source",
          language: "py",
          source: "print('x')\n",
          provenance: { url: "http://example.com/tool" },
        }),
      /https/,
      "an insecure provenance URL is refused",
    );
    assert.throws(
      () =>
        registry.propose(scope, {
          name: "fixture-secret",
          description: "Credential in the URL",
          language: "py",
          source: "print('x')\n",
          provenance: { url: "https://user:pass@example.com/tool" },
        }),
      /credentials/,
      "a provenance URL with credentials is refused",
    );
    fs.appendFileSync(second.file, "// tampered\n");
    assert.throws(() => registry.validate(scope, second.id, tests, () => proofs),
      /changed since proposal/);
    const shared = registry.activate(scope, candidate.id, true);
    assert.equal(shared.scope, "global");
    assert.equal(registry.list(otherScope).length, 1,
      "other project sees globally promoted version only");
    assert.equal(registry.list(otherScope)[0].scope, "global");
    registry.retire(scope, "fixture-validator", true);
    assert.equal(registry.list(otherScope).length, 0);
    registry.rollback(scope, "fixture-validator", shared.version, true);
    assert.equal(registry.list(otherScope).length, 1);
    assert.deepEqual(registry.prune(scope, [second.id]).removed, [second.id]);
    assert.deepEqual(registry.prune(scope, [active.id]).removed, [],
      "active tools cannot be pruned");
    assert.equal(registry.matchExecution(scope, { command: "echo " + active.file }, "shell"), null);
    assert.equal(registry.matchExecution(scope, { command: "node " + active.file }, "text-only"), null);
    // Kali ships many tools as symlinks: a linked executable is discovered.
    const bin = path.join(base, "bin");
    fs.mkdirSync(bin, { recursive: true });
    const realTool = path.join(bin, "real-tool");
    fs.writeFileSync(realTool, "#!/bin/sh\necho ok\n");
    fs.chmodSync(realTool, 0o755);
    fs.symlinkSync("real-tool", path.join(bin, "linked-tool"));
    const known = path.join(bin, "nmap");
    fs.writeFileSync(known, "");
    fs.chmodSync(known, 0o755);
    fs.symlinkSync("missing-tool", path.join(bin, "broken-tool"));
    fs.mkdirSync(path.join(bin, "a-directory"));
    // A configured directory may be a symlink (`/bin` -> `/usr/bin`).
    fs.symlinkSync(bin, path.join(base, "bin-link"));
    const savedPaths = process.env.HARNESS_TOOL_PATHS;
    process.env.HARNESS_TOOL_PATHS = path.join(base, "bin-link");
    try {
      const names = registry.scan(true).map((item) => item.name);
      assert.ok(
        names.includes("linked-tool"),
        "a symlinked executable is discovered",
      );
      assert.ok(names.includes("real-tool"), "a regular executable is discovered");
      assert.ok(!names.includes("broken-tool"), "a dangling link is ignored");
      assert.ok(!names.includes("a-directory"), "a directory is not a tool");
      const described = registry
        .scan(true)
        .find((item) => item.name === "nmap");
      assert.equal(
        described.description,
        toolNote("nmap"),
        "a known binary carries its purpose",
      );
      assert.equal(toolNote("no-such-tool"), undefined, "an unknown name has no note");
    } finally {
      if (savedPaths === undefined) delete process.env.HARNESS_TOOL_PATHS;
      else process.env.HARNESS_TOOL_PATHS = savedPaths;
    }

    // A PATH directory can hold more entries than any per-directory cap:
    // /usr/bin has more than 4000, so every executable must be seen.
    const many = path.join(base, "many");
    fs.mkdirSync(many);
    for (let index = 0; index < 3205; index += 1) {
      const file = path.join(many, `hc-${String(index).padStart(4, "0")}`);
      fs.writeFileSync(file, "");
      fs.chmodSync(file, 0o755);
    }
    const savedMany = process.env.HARNESS_TOOL_PATHS;
    process.env.HARNESS_TOOL_PATHS = many;
    try {
      const names = registry.scan(true).map((item) => item.name);
      assert.equal(
        names.filter((name) => name.startsWith("hc-")).length,
        3205,
        "no executable is dropped by a per-directory cap",
      );
    } finally {
      if (savedMany === undefined) delete process.env.HARNESS_TOOL_PATHS;
      else process.env.HARNESS_TOOL_PATHS = savedMany;
    }

    const plugin = jiti(path.join(CORE, "opencode", "plugin.ts")).default;
    const fixture = makeContext(base);
    await loadPlugin(plugin, fixture.ctx);
    assert.ok(fixture.tools.has("cyber_toolbox"));
    const toolbox = fixture.tools.get("cyber_toolbox");
    const context = {
      sessionID: "ses_toolbox", agent: "build", messageID: "msg_toolbox",
      id: "call_toolbox", signal: new AbortController().signal, progress: () => {},
    };
    let explicitCalls = 0;
    fixture.ctx.permission = {
      explicit: async () => {
        explicitCalls += 1;
        return "always";
      },
    };
    await assert.rejects(
      () => toolbox.execute({ action: "promote" }, context),
      /candidateId/,
      "promote validates candidateId before operator prompt",
    );
    await assert.rejects(
      () => toolbox.execute({ action: "rollback", name: "fixture-validator" }, context),
      /version/,
      "rollback validates version before operator prompt",
    );
    await assert.rejects(
      () => toolbox.execute({ action: "retire", name: "" }, context),
      /tool name/,
      "retire validates tool name before operator prompt",
    );
    assert.equal(explicitCalls, 0, "invalid toolbox inputs never prompt operator");
    await assert.rejects(
      () => toolbox.execute({ action: "ensure", name: "nmap" }, context),
      /explicit operator decision|once/,
      "ensure does not install without a once decision",
    );
    const savedKnowledge = process.env.HARNESS_KNOWLEDGE_DB;
    const dbPath = path.join(base, "reference.sqlite");
    const { DatabaseSync } = require("node:sqlite");
    const reference = new DatabaseSync(dbPath);
    reference.exec(`
      CREATE TABLE docs(id INTEGER PRIMARY KEY, shelf TEXT, kind TEXT, key TEXT, owner TEXT, text TEXT);
      CREATE VIRTUAL TABLE fts_cve USING fts5(text, content='');
      CREATE VIRTUAL TABLE fts_catalog USING fts5(text, content='');
      INSERT INTO docs VALUES(1,'cve','cve','CVE-2024-1234','','Synthetic web parsing flaw');
      INSERT INTO docs VALUES(2,'catalog','cwe','CWE-79','','Synthetic web scripting weakness');
      INSERT INTO fts_cve(rowid,text) VALUES(1,'Synthetic web parsing flaw');
      INSERT INTO fts_catalog(rowid,text) VALUES(2,'Synthetic web scripting weakness');
    `);
    reference.close();
    process.env.HARNESS_KNOWLEDGE_DB = dbPath;
    try {
      const exact = JSON.parse((await toolbox.execute({
        action: "knowledge-search", query: "CVE-2024-1234",
      }, context)).content);
      assert.equal(exact.results[0].key, "CVE-2024-1234");
      assert.match(exact.limitations, /not.*finding/i);
      const text = JSON.parse((await toolbox.execute({
        action: "knowledge-search", query: "web scripting",
      }, context)).content);
      assert.equal(text.results[0].key, "CWE-79");
      const absent = JSON.parse((await toolbox.execute({
        action: "knowledge-search", query: "nonexistentfixture",
      }, context)).content);
      assert.deepEqual(absent.results, []);
      await assert.rejects(() => toolbox.execute({
        action: "knowledge-search", query: "",
      }, context), /query/i);
    } finally {
      if (savedKnowledge === undefined) delete process.env.HARNESS_KNOWLEDGE_DB;
      else process.env.HARNESS_KNOWLEDGE_DB = savedKnowledge;
    }
    const exposed = JSON.parse((await toolbox.execute({
      action: "discover", query: "fixture validator",
    }, context)).content);
    assert.ok(exposed.tools.some((item) => item.origin === "managed"));
    const coverage = JSON.parse((await toolbox.execute({
      action: "plan", objectives: ["fixture validator", "uniquely-not-installed-123abc"],
    }, context)).content);
    assert.equal(coverage[0].status, "candidate-tools");
    assert.equal(coverage[1].status, "unmatched");
    const prompt = fixture.contextEvent({
      sessionID: context.sessionID,
      messages: [{ info: { role: "user" }, parts: [{
        type: "text", text: "validate fixture validator",
      }] }],
    });
    await fixture.hooks.get("context")(prompt);
    assert.ok(prompt.system.some((entry) =>
      String(entry.text).includes("Harness capabilities.")), "live catalogue injected");
    // A new version is validated after the plugin and session already exist.
    // The next context read must see it, without reload or a new session ID.
    const live = registry.propose(scope, {
      name: "fixture-validator", description: "Live refresh validator",
      language: "mjs", source: "console.log(process.argv[2] === 'positive' ? 'positive case passed' : 'negative case rejected');",
    });
    assert.equal(live.version, 3);
    const liveGood = spawnSync(process.execPath, [live.file, "positive"], { encoding: "utf8" });
    const liveBad = spawnSync(process.execPath, [live.file, "negative"], { encoding: "utf8" });
    const liveTests = [
      { observationId: "live-good", contains: "positive case passed", kind: "positive" },
      { observationId: "live-bad", contains: "negative case rejected", kind: "negative" },
    ];
    registry.validate(scope, live.id, liveTests, () => [
      { id: "live-good", scope, tool: "shell", success: liveGood.status === 0,
        output: liveGood.stdout, input: { command: "node " + live.file + " positive" } },
      { id: "live-bad", scope, tool: "shell", success: liveBad.status === 0,
        output: liveBad.stdout, input: { command: "node " + live.file + " negative" } },
    ]);
    registry.activate(scope, live.id);
    const liveDiscover = JSON.parse((await toolbox.execute({
      action: "discover", query: "fixture validator",
    }, context)).content);
    assert.ok(liveDiscover.tools.some((item) => item.origin === "managed" &&
      item.scope === scope && item.version === 3),
      "already-running plugin sees a newly activated version");
    const secondPrompt = fixture.contextEvent({
      sessionID: context.sessionID, messages: prompt.messages,
    });
    await fixture.hooks.get("context")(secondPrompt);
    assert.ok(secondPrompt.system.some((entry) =>
      String(entry.text).includes("fixture-validator v3")),
      "same session sees the newest activated version");

    // Regression: when embedded in a standalone host binary, process.execPath is
    // not node. `.mjs` syntax checks must still resolve the real Node binary.
    const realExecPath = process.execPath;
    const origExecPathDesc = Object.getOwnPropertyDescriptor(process, "execPath");
    const savedPath = process.env.PATH;
    try {
      process.env.PATH = path.dirname(realExecPath);
      Object.defineProperty(process, "execPath", {
        value: path.join(base, "fake-standalone-host"),
        configurable: true,
      });
      const hostMjs = registry.propose(scope, {
        name: "non-node-execpath-check",
        description: "Verify mjs syntax check resolves node when process.execPath is a host binary",
        language: "mjs",
        source: "export const ok = 1;\n",
      });
      assert.equal(hostMjs.language, "mjs");
      assert.equal(hostMjs.status, "candidate");
    } finally {
      if (origExecPathDesc) Object.defineProperty(process, "execPath", origExecPathDesc);
      process.env.PATH = savedPath;
    }

    // Active MCP server namespaces are always surfaced and not evicted by many local PATH scripts.
    const manyBin = path.join(base, "many-scripts");
    fs.mkdirSync(manyBin, { recursive: true });
    for (let i = 0; i < 15; i += 1) {
      fs.writeFileSync(path.join(manyBin, `recon-script-${String(i).padStart(2, "0")}`), "#!/bin/sh\n# recon scanner\n", { mode: 0o755 });
    }
    const savedPathMcp = process.env.PATH;
    try {
      process.env.PATH = manyBin;
      const hostMcpTools = [
        { name: "burpsuite_proxy_history", description: "Read Burp proxy history for recon" },
        { name: "burpsuite_start_scan", description: "Start active scan" },
        { name: "burpsuite_get_scan_issues", description: "List scan issues" },
        { name: "maltego_osint_domain_to_dns", description: "OSINT domain to DNS entities recon" },
        { name: "maltego_osint_ip_analyze", description: "OSINT IP analysis" },
        { name: "playwright_browser_navigate", description: "Navigate browser for web recon" },
        { name: "playwright_browser_snapshot", description: "Capture DOM snapshot" },
        { name: "chrome-devtools_list_network_requests", description: "Inspect browser network requests" },
        { name: "chrome-devtools_evaluate_script", description: "Run page script" },
      ];
      const mcpCtx = registry.context(scope, "recon", hostMcpTools);
      assert.match(
        mcpCtx,
        /Active MCP servers \(4\): burpsuite\(3\), chrome-devtools\(2\), maltego\(2\), playwright\(2\)/,
        "context header summarizes all active MCP server namespaces",
      );
      assert.match(mcpCtx, /burpsuite_proxy_history/, "reserved MCP tool is not evicted by local path scripts");
      assert.match(mcpCtx, /maltego_osint_domain_to_dns/, "second reserved MCP tool stays visible");

      const dottedMcpTools = [
        { name: "burpsuite.repeater_send_request", description: "Send HTTP request via Burp Repeater" },
        { name: "chrome-devtools.navigate_page", description: "Navigate Chrome DevTools page" },
        { name: "maltego.osint_run_pipeline", description: "Run OSINT transform pipeline" },
        { name: "playwright.browser_navigate", description: "Navigate Playwright browser" },
      ];
      const dottedCtx = registry.context(scope, "recon", dottedMcpTools);
      assert.match(
        dottedCtx,
        /Active MCP servers \(4\): burpsuite\(1\), chrome-devtools\(1\), maltego\(1\), playwright\(1\)/,
        "context header counts OpenCode v2 dotted MCP namespaces accurately",
      );
      assert.match(
        dottedCtx,
        /search\(\{ namespace: "<server>"/,
        "context header gives explicit execute search({ namespace }) syntax",
      );
      assert.match(
        dottedCtx,
        /tools\.<server>\.<tool>\(\.\.\.\) \(or tools\["<server>"\]\.<tool>\(\.\.\.\)/,
        "context header documents tools.<server>.<tool> and hyphenated bracket syntax",
      );

      // Underscore MCP server names, built-in snake_case tools not stealing reserved slots,
      // 2-letter CLI names (az, nc), hyphenated synonyms (ssh-mcp, evil-winrm), and optional tool-paths resilience.
      const mixedTools = [
        { name: "read_file", description: "Read local file" },
        { name: "apply_patch", description: "Apply code patch" },
        { name: "edit_file", description: "Edit local file" },
        { name: "find_files", description: "Find workspace files" },
        { name: "mcp__ssh_mcp__ssh_exec", description: "Execute SSH command via ssh-mcp" },
        { name: "ssh_mcp.ssh_tunnel", description: "Open SSH port forward tunnel" },
        { name: "burpsuite.repeater_send_request", description: "Send Burp Repeater request" },
        { name: "az", description: "Azure CLI" },
        { name: "nc", description: "Netcat TCP utility" },
        { name: "evil-winrm", description: "Windows Remote Management shell" },
      ];
      const mixedCtx = registry.context(scope, "recon", mixedTools);
      assert.match(
        mixedCtx,
        /Active MCP servers \(2\): burpsuite\(1\), ssh_mcp\(2\)/,
        "underscore server names count under ssh_mcp and ignore snake_case built-ins",
      );
      assert.ok(
        mixedCtx.includes("burpsuite.repeater_send_request") && mixedCtx.includes("ssh_mcp"),
        "single-occurrence built-ins never crowd out real MCP slots in reservedMcp",
      );
      assert.equal(
        registry.discover(scope, "az", mixedTools).tools.some((t) => t.name === "az"),
        true,
        "2-letter security CLI az is discoverable",
      );
      assert.equal(
        registry.discover(scope, "nc", mixedTools).tools.some((t) => t.name === "nc"),
        true,
        "2-letter security CLI nc is discoverable",
      );
      assert.equal(
        registry.discover(scope, "tunnel", mixedTools).tools.some((t) => t.name.includes("ssh_mcp")),
        true,
        "hyphenated synonym ssh-mcp matches tunnel query",
      );
      const toolPathsFile = path.join(state, "tool-paths");
      fs.writeFileSync(toolPathsFile, path.join(base, "deleted-optional-tools") + "\n");
      assert.doesNotThrow(
        () => registry.scan(true),
        "stale directory listed in optional state/tool-paths does not crash discover/scan",
      );
      fs.rmSync(toolPathsFile, { force: true });
    } finally {
      process.env.PATH = savedPathMcp;
    }

    // Wave 4.14 regression: ToolRegistry.mutate recovers from dead-PID .lock + .lock.recover
    const regLock = path.join(state, "capabilities", ".lock");
    fs.writeFileSync(regLock, JSON.stringify({ pid: 99999999, createdAt: Date.now() }), { mode: 0o600 });
    fs.writeFileSync(`${regLock}.recover`, JSON.stringify({ pid: 99999998, createdAt: Date.now() }), { mode: 0o600 });
    const recoveredTool = registry.propose(scope, {
      name: "lock-recover-check",
      description: "Verify ToolRegistry lock recovery after crash.",
      language: "mjs",
      source: "console.log('ok');\n",
    });
    assert.equal(recoveredTool.name, "lock-recover-check", "ToolRegistry recovers stale lock + recover sentinel");
  } finally {
    await unloadPlugins();
    if (originalPath === undefined) delete process.env.PATH;
    else process.env.PATH = originalPath;
    fs.rmSync(base, { recursive: true, force: true });
  }
};
