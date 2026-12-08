/**
 * The visual attestation, on the OpenCode surface.
 *
 * A capture shows one window, never the desktop, and it is linked to the
 * observation it attests. The rules are checked on their own, and then against
 * a real window of the display when there is one.
 */
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { makeContext, loadPlugin, unloadPlugins } = require("./opencode-fixture.cjs");

const CORE = path.resolve(__dirname, "..");
const PLUGIN = path.join(CORE, "opencode", "plugin.ts");

module.exports = async ({ assert, jiti, skip }) => {
  const savedEnv = {
    HARNESS_STATE_ROOT: process.env.HARNESS_STATE_ROOT,
    HARNESS_CORE: process.env.HARNESS_CORE,
    HARNESS_CAPTURE_TERMINAL: process.env.HARNESS_CAPTURE_TERMINAL,
  };
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "harness-capture-"));
  const state = path.join(workspace, "state");
  fs.mkdirSync(state, { recursive: true });
  process.env.HARNESS_STATE_ROOT = state;
  process.env.HARNESS_CORE = CORE;
  // The suite never opens a terminal window: the printed rendering is tested here.
  process.env.HARNESS_CAPTURE_TERMINAL = "off";

  let unload;
  try {
    const plugin = jiti(PLUGIN).default;
  const {
    assertNotRoot,
    captureDestination,
    captureLink,
    captureName,
    isFramed,
    selectWindow,
    selectWindowById,
  } = jiti(path.join(CORE, "src", "capture.ts"));

  // The window is chosen by its exact title, and the choice must be unique.
  const windows = [
    { id: "1", title: "Firefox" },
    { id: "2", title: "Terminal" },
    { id: "3", title: "Terminal" },
  ];
  assert.equal(
    selectWindow(windows, "Firefox").id,
    "1",
    "the window is chosen by its title",
  );
  assert.throws(
    () => selectWindow(windows, "Absent"),
    /No window carries that title/,
    "a window that is not there is refused",
  );
  const { commandArguments } = jiti(path.join(CORE, "opencode", "display.ts"));
  assert.throws(
    () => commandArguments(["curl", "-w", "line1\nline2"]),
    /newline/,
    "commandArguments names newline rejection explicitly",
  );
  assert.throws(
    () => selectWindow(windows, "Terminal"),
    /Several windows carry that title/,
    "an ambiguous title is refused",
  );
  assert.equal(
    selectWindowById(windows, "2").title,
    "Terminal",
    "the window is chosen by its id",
  );

  // The desktop is never a subject, regardless of hex/decimal formatting.
  assert.throws(
    () => assertNotRoot("0x4dd", "0x4dd"),
    /desktop is not a subject/,
    "the root window is refused",
  );
  assert.throws(
    () => assertNotRoot("0x4dd", "1245"),
    /desktop is not a subject/,
    "the decimal equivalent of the hex root window is refused",
  );
  assert.throws(
    () => assertNotRoot("0x4dd", "0x04dd"),
    /desktop is not a subject/,
    "the zero-padded hex root window is refused",
  );
  assert.throws(
    () => assertNotRoot("1245", "0x4dd"),
    /desktop is not a subject/,
    "the hex equivalent of a decimal root window is refused",
  );
  assert.throws(
    () => assertNotRoot("0x4dd", "0x4DD"),
    /desktop is not a subject/,
    "the uppercase hex root window is refused",
  );
  assert.throws(
    () => assertNotRoot("0x4dd", " 1245 "),
    /desktop is not a subject/,
    "the whitespace-padded decimal root window is refused",
  );
  assert.throws(
    () => assertNotRoot("0x4dd", " 0x04DD "),
    /desktop is not a subject/,
    "the whitespace-padded zero-padded hex root window is refused",
  );
  assert.throws(
    () => assertNotRoot("0x4dd", "0x0"),
    /desktop is not a subject/,
    "the zero id is refused",
  );
  assert.throws(
    () => assertNotRoot("0x4dd", "0"),
    /desktop is not a subject/,
    "the decimal zero id is refused",
  );
  assert.throws(
    () => assertNotRoot("0x4dd", "0x00"),
    /desktop is not a subject/,
    "the zero-padded zero id is refused",
  );
  assert.doesNotThrow(() => assertNotRoot("0x4dd", "0x4600095"));
  assert.doesNotThrow(() => assertNotRoot("0x4dd", "1246"));

  // The capture lands in the capture root and nowhere else.
  const root = path.join(workspace, "captures");
  const dest = captureDestination(root, "obs-12345678");
  assert.equal(path.dirname(dest), path.resolve(root), "the capture stays in its root");
  assert.throws(
    () => captureDestination(root, "../escape"),
    /Invalid capture name/,
    "a name that escapes the root is refused",
  );
  assert.equal(
    captureName("obs-abcdef1234", "Mon Preuve"),
    "obs-abcdef1234-mon-preuve",
    "the name carries the observation it attests",
  );

  // The framing is the point: the picture has the size of the window.
  assert.equal(
    isFramed({ width: 604, height: 264 }, { width: 604, height: 264 }),
    true,
    "a capture of the size of the window is framed",
  );
  assert.equal(
    isFramed({ width: 1920, height: 1080 }, { width: 604, height: 264 }),
    false,
    "a capture of the size of the desktop is not framed",
  );
  assert.equal(
    isFramed({ width: 1, height: 1 }, { width: 1, height: 1 }),
    false,
    "a minimized window is not a subject",
  );
  assert.equal(
    isFramed({ width: 600, height: 264 }, { width: 604, height: 264 }),
    true,
    "a capture within the tolerance is framed",
  );

  // The link carries the observation it attests.
  const link = captureLink(
    "obs-abcdef1234",
    {
      path: dest,
      bytes: 1234,
      window: "0x4600095",
      title: "Firefox",
      width: 604,
      height: 264,
    },
    "2026-10-21T22:00:00.000Z",
  );
  assert.equal(link.observationId, "obs-abcdef1234", "the link names the observation");
  assert.equal(link.width, 604, "the link carries the size of the capture");

  // The tool, on a real display when there is one.
  const fixture = makeContext(workspace);
  unload = await loadPlugin(plugin, fixture.ctx);
  const { observationId } = jiti(path.join(CORE, "src", "observation-id.ts"));
  const captureObservation = observationId("ses_cap", "call-capture-source");
  await fixture.hooks.get("execute.after")({
    tool: "shell", sessionID: "ses_cap", id: "call-capture-source",
    input: { command: "echo marqueur-harness" }, status: "completed",
    result: { content: [{ type: "text", text: "marqueur-harness" }], metadata: { exit: 0 } },
  });
  assert.ok(fixture.tools.has("cyber_capture"), "the plugin exposes the capture");
  const call = (input) =>
    fixture.tools.get("cyber_capture").execute(input, {
      sessionID: "ses_cap",
      agent: "build",
      messageID: "msg_cap",
      id: "call-cap",
      progress: () => {},
      signal: new AbortController().signal,
    });
  // A capture renders the recorded trace of a finished command, and the proof
  // it rests on is the observation of that read, never the launch.
  const command = (input) =>
    fixture.tools.get("cyber_process").execute(input, {
      sessionID: "ses_cap",
      agent: "build",
      messageID: "msg_cap",
      id: "call-process",
      progress: () => {},
      signal: new AbortController().signal,
    });
  // The engagement owns the captures. A mission without a root keeps the
  // historical location under the harness state.
  const engagement = path.join(workspace, "engagement");
  fs.mkdirSync(engagement, { recursive: true });
  await fixture.tools.get("cyber_mission").execute(
    {
      action: "create",
      title: "Capture du harnais",
      boundaries: "Fixtures locales uniquement.",
      root: engagement,
    },
    {
      sessionID: "ses_cap",
      agent: "build",
      messageID: "msg_cap",
      id: "call-mission",
      progress: () => {},
      signal: new AbortController().signal,
    },
  );
  const { ProcessRegistry, processStatus } = jiti(
    path.join(CORE, "src", "process.ts"),
  );
  const registry = new ProcessRegistry(state);
  // The supervisor owns a process group and reads a durable terminal
  // result: it runs on Linux only. The capture rules above it are checked
  // everywhere.
  if (process.platform !== "linux")
    skip("traced command supervision is Linux-only");
  const ran = JSON.parse(
    (
      await command({
        action: "run",
        argv: [process.execPath, "-e", `console.log("marqueur-harness")`],
      })
    ).content,
  );
  const until = async (predicate) => {
    const end = Date.now() + 8000;
    while (!predicate() && Date.now() < end)
      await new Promise((resolve) => setTimeout(resolve, 30));
    assert.ok(predicate(), "the command reached a terminal state");
  };
  await until(() =>
    ["succeeded", "failed", "timed_out", "stopped"].includes(
      processStatus(registry.get(ran.scope, ran.id)),
    ),
  );
  const readContext = {
    sessionID: "ses_cap",
    agent: "build",
    messageID: "msg_cap",
    id: "call-read",
    progress: () => {},
    signal: new AbortController().signal,
  };
  const captureTool = fixture.tools.get("cyber_capture");
  assert.match(captureTool.description, /playwright.*chrome-devtools/i, "cyber_capture directs web inspection to playwright/chrome-devtools MCP first");
  assert.match(captureTool.input.properties.observationId.description, /evidence.*browser|browser.*evidence/i, "observationId documents browser and evidence requirement");
  const read = JSON.parse(
    (
      await fixture.tools
        .get("cyber_process")
        .execute({ action: "read", id: ran.id }, readContext)
    ).content,
  );
  assert.match(read.trace, /marqueur-harness/, "the trace carries the output");
  assert.equal(
    read.observationId,
    observationId("ses_cap", "call-read"),
    "the read names the observation a capture binds to",
  );
  await fixture.hooks.get("execute.after")({
    tool: "cyber_process",
    sessionID: "ses_cap",
    id: "call-read",
    input: { action: "read", id: ran.id },
    status: "completed",
    result: { content: JSON.stringify(read), metadata: { evidenceSuccess: true } },
  });
  const readObservation = read.observationId;

  // The observation must be the read of the process that is rendered.
  await assert.rejects(
    () =>
      call({
        action: "evidence",
        processId: ran.id,
        observationId: captureObservation,
      }),
    /observation of this process read/,
    "an unrelated command cannot be rendered as visual evidence",
  );
  await assert.rejects(
    () =>
      call({
        action: "evidence",
        processId: "process-absent",
        observationId: readObservation,
      }),
    /observation of this process read/,
    "another process id does not inherit the read",
  );

  // The rendered trace is the visual attestation of the finished command. It
  // needs no display: the image is drawn from the recorded bytes, not re-run.
  const shot = JSON.parse(
    (
      await call({
        action: "evidence",
        processId: ran.id,
        observationId: readObservation,
      })
    ).content,
  );
  assert.equal(
    shot.observationId,
    readObservation,
    "the capture is linked to the observation it attests",
  );
  assert.equal(shot.processId, ran.id, "the capture names the process it renders");
  assert.match(
    String(shot.traceHash ?? ""),
    /^[0-9a-f]{64}$/,
    "the capture binds the whole recorded trace",
  );
  assert.equal(shot.renderer, "printed", "the trace is rendered, not re-run");
  assert.ok(shot.bytes > 1000, "the capture has content");
  assert.ok(
    shot.width >= 200 && shot.height >= 40,
    "the capture is a readable image",
  );
  assert.ok(fs.existsSync(shot.path), "the capture file exists");
  assert.ok(
    shot.path.startsWith(path.join(engagement, "preuves", "captures")),
    "the capture stays in the engagement that owns it",
  );

  // Regression: bounded waitMs on cyber_process action=read removes the run->read race in execute,
  // and cyber_capture action=evidence on a running process explains liveStatus + waitMs.
  await assert.rejects(
    () => command({ action: "read", id: ran.id, waitMs: -1 }),
    /Invalid waitMs/,
  );
  await assert.rejects(
    () => command({ action: "read", id: ran.id, waitMs: 30001 }),
    /Invalid waitMs/,
  );
  const delayed = JSON.parse(
    (
      await command({
        action: "run",
        argv: [process.execPath, "-e", 'setTimeout(() => console.log("waitms-ok"), 250)'],
        timeout: 10,
      })
    ).content,
  );
  const waitedRead = JSON.parse(
    (
      await fixture.tools
        .get("cyber_process")
        .execute({ action: "read", id: delayed.id, waitMs: 5000 }, { ...readContext, id: "call-read-wait" })
    ).content,
  );
  assert.equal(waitedRead.status, "succeeded", "waitMs waits cleanly for short process completion");
  assert.match(waitedRead.trace, /waitms-ok/);

  const stillRunning = JSON.parse(
    (
      await command({
        action: "run",
        argv: [process.execPath, "-e", 'setTimeout(() => console.log("slow"), 1500)'],
        timeout: 10,
      })
    ).content,
  );
  const earlyRead = JSON.parse(
    (
      await fixture.tools
        .get("cyber_process")
        .execute({ action: "read", id: stillRunning.id }, { ...readContext, id: "call-read-early" })
    ).content,
  );
  await fixture.hooks.get("execute.after")({
    tool: "cyber_process",
    sessionID: "ses_cap",
    id: "call-read-early",
    input: { action: "read", id: stillRunning.id },
    status: "completed",
    result: { content: JSON.stringify(earlyRead) },
  });
  await assert.rejects(
    () =>
      call({
        action: "evidence",
        processId: stillRunning.id,
        observationId: earlyRead.observationId,
      }),
    /A capture requires a finished, verified trace.*currently running.*waitMs/,
    "capture evidence on a running process guides caller to waitMs",
  );
  await command({ action: "stop", id: stillRunning.id });
  assert.equal(
    shot.path.startsWith(path.join(state, "captures")),
    false,
    "the capture is not left in the state of the harness",
  );

  // The link is in the store, so a later session can find it.
  const { KnowledgeStore } = jiti(path.join(CORE, "src", "store.ts"));
  const { scopeFor } = jiti(path.join(CORE, "src", "util.ts"));
  const store = new KnowledgeStore(path.join(state, "knowledge.sqlite"));
  const scope = scopeFor(workspace);
  const audits = store.audits(scope, "capture", 10);
  assert.equal(audits.length, 1, "the capture is recorded in the store");
  assert.match(
    audits[0].detail,
    new RegExp(readObservation),
    "the record names the observation it attests",
  );
  store.close();

    // Browser capture: register an existing PNG file as evidence.
    // Create a minimal valid PNG (1×1 white pixel) for testing.
    const pngHeader = Buffer.from([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, // PNG signature
      0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, // IHDR chunk
      0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // 1×1
      0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, // 8-bit RGB
      0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, // IDAT
      0x54, 0x08, 0xd7, 0x63, 0xf8, 0xcf, 0xc0, 0x00,
      0x00, 0x00, 0x02, 0x00, 0x01, 0xe2, 0x21, 0xbc,
      0x33, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, // IEND
      0x44, 0xae, 0x42, 0x60, 0x82,
    ]);
    const testPng = path.join(workspace, "test-browser-capture.png");
    fs.writeFileSync(testPng, pngHeader);
    const browserShot = JSON.parse(
      (
        await call({
          action: "browser",
          file: testPng,
          observationId: readObservation,
          label: "browser-test",
        })
      ).content,
    );
    assert.equal(browserShot.kind, "browser-capture", "browser capture has the right kind");
    assert.equal(browserShot.observationId, readObservation, "browser capture links to the observation");
    assert.ok(browserShot.sha256 && browserShot.sha256.length === 64, "browser capture has a hash");
    assert.ok(fs.existsSync(browserShot.path), "browser capture file exists on disk");
    assert.ok(
      browserShot.path.includes("captures"),
      "browser capture lands in the captures directory",
    );

    // Browser capture rejects a non-PNG file.
    const fakePng = path.join(workspace, "not-a-png.png");
    fs.writeFileSync(fakePng, "this is not a PNG");
    await assert.rejects(
      () =>
        call({
          action: "browser",
          file: fakePng,
          observationId: readObservation,
          label: "fake",
        }),
      /not a valid PNG/,
      "browser capture rejects a non-PNG file",
    );

    // Browser capture rejects a 32-byte truncated PNG header missing IDAT/IEND.
    const truncatedPng = path.join(workspace, "truncated-header.png");
    fs.writeFileSync(truncatedPng, pngHeader.subarray(0, 32));
    await assert.rejects(
      () =>
        call({
          action: "browser",
          file: truncatedPng,
          observationId: readObservation,
          label: "truncated",
        }),
      /not a valid PNG/,
      "browser capture rejects a truncated header-only PNG",
    );

    // Browser capture rejects a failed observation (success === false).
    await fixture.hooks.get("execute.after")({
      tool: "shell",
      sessionID: "ses_cap",
      id: "call-failed-obs",
      input: { command: "false" },
      status: "completed",
      result: { content: [{ type: "text", text: "failed" }], metadata: { exit: 1 } },
    });
    const failedObsId = observationId("ses_cap", "call-failed-obs");
    await assert.rejects(
      () =>
        call({
          action: "browser",
          file: testPng,
          observationId: failedObsId,
          label: "failed-obs",
        }),
      /requires a successful observation/,
      "browser capture rejects a failed observation",
    );

    // Browser capture requires a valid scoped observation.
    await assert.rejects(
      () => call({ action: "browser", file: testPng }),
      /observation/,
      "browser capture requires an observation",
    );
    await assert.rejects(
      () => call({ action: "browser", file: testPng, observationId: "obs-missing-capture" }),
      /Missing evidence/,
      "browser capture refuses an unknown observation",
    );

    // Browser capture rejects a missing file.
    await assert.rejects(
      () =>
        call({
          action: "browser",
          file: "/nonexistent/file.png",
          observationId: readObservation,
        }),
      /does not exist/,
      "browser capture rejects a missing file",
    );

    // The browser capture is in the audit log.
    const store2 = new KnowledgeStore(path.join(state, "knowledge.sqlite"));
    const audits2 = store2.audits(scope, "capture", 10);
    assert.ok(
      audits2.some((a) => a.detail.includes("browser-capture")),
      "the browser capture is in the audit log",
    );
    store2.close();

    // Lot A regressions: MCP isError marks observation failed; non-process MCP/shell
    // observations can be rendered with action=evidence (without processId), while passive tools are refused.
    const mcpErrObsId = observationId("ses_cap", "call-mcp-err");
    await fixture.hooks.get("execute.after")({
      tool: "burpsuite_repeater_send_request",
      sessionID: "ses_cap",
      id: "call-mcp-err",
      input: { host: "example.test" },
      status: "completed",
      result: { isError: true, content: [{ type: "text", text: "Connection refused" }] },
    });
    const storeMcp = new KnowledgeStore(path.join(state, "knowledge.sqlite"));
    const mcpErrObs = storeMcp.evidence(scope, [mcpErrObsId])[0];
    assert.equal(mcpErrObs.success, false, "MCP result.isError === true records failed observation");
    storeMcp.close();
    await assert.rejects(
      () => call({ action: "evidence", observationId: mcpErrObsId }),
      /successful observation/,
      "failed MCP observation is refused for evidence capture",
    );

    const mcpOkObsId = observationId("ses_cap", "call-mcp-ok");
    await fixture.hooks.get("execute.after")({
      tool: "burpsuite_repeater_send_request",
      sessionID: "ses_cap",
      id: "call-mcp-ok",
      input: { host: "example.test", port: 443 },
      status: "completed",
      result: { content: [{ type: "text", text: "HTTP/1.1 200 OK\r\nX-Test: confirmed" }] },
    });
    const mcpShot = JSON.parse(
      (await call({ action: "evidence", observationId: mcpOkObsId, label: "burp" })).content,
    );
    assert.equal(mcpShot.kind, "rendered-observation", "non-process MCP observation renders cleanly");
    assert.equal(mcpShot.observationId, mcpOkObsId, "MCP capture links to observationId");
    assert.match(String(mcpShot.traceHash ?? ""), /^[0-9a-f]{64}$/, "MCP capture binds output hash");
    assert.ok(fs.existsSync(mcpShot.path), "MCP capture PNG exists on disk");

    const readObsId = observationId("ses_cap", "call-read-file");
    await fixture.hooks.get("execute.after")({
      tool: "read_file",
      sessionID: "ses_cap",
      id: "call-read-file",
      input: { path: "pocs/xss.py" },
      status: "completed",
      result: { content: "print(1)" },
    });
    await assert.rejects(
      () => call({ action: "evidence", observationId: readObsId }),
      /requires an execution or external tool observation/,
      "passive read_file observation is refused by evidence capture",
    );
    const skillObsId = observationId("ses_cap", "call-skill-load");
    await fixture.hooks.get("execute.after")({
      tool: "skill",
      sessionID: "ses_cap",
      id: "call-skill-load",
      input: { name: "harness-xss" },
      status: "completed",
      result: { content: "loaded skill text" },
    });
    await assert.rejects(
      () => call({ action: "evidence", observationId: skillObsId }),
      /requires an execution or external tool observation/,
      "internal skill load observation is refused by evidence capture",
    );
    const execObsId = observationId("ses_cap", "call-execute-fake");
    await fixture.hooks.get("execute.after")({
      tool: "execute",
      sessionID: "ses_cap",
      id: "call-execute-fake",
      input: { code: 'return "fake poc"' },
      status: "completed",
      result: { content: "fake poc" },
    });
    await assert.rejects(
      () => call({ action: "evidence", observationId: execObsId }),
      /requires an execution or external tool observation/,
      "raw execute observation is refused by evidence capture",
    );

    await assert.rejects(
      () =>
        call({
          action: "shot",
          window: "Google Chrome",
          observationId: readObservation,
        }),
      /operator display is not a capture subject/,
      "shot refuses a browser window on the operator display",
    );

    // cdpScreenshot waitReady captures cleanly after readyDeadline instead of throwing CDP timeout when readyState stays interactive
    const { cdpScreenshot } = await import(path.join(CORE, "scripts", "capture_browser.mjs"));
    const PrevWebSocket = globalThis.WebSocket;
    let screenshotSent = false;
    class MockCdpWebSocket {
      static OPEN = 1;
      constructor() {
        this.readyState = 1;
        setTimeout(() => this.onopen?.(), 5);
      }
      send(raw) {
        const msg = JSON.parse(raw);
        setTimeout(() => {
          if (msg.method === "Runtime.evaluate") {
            this.onmessage?.({ data: JSON.stringify({ id: msg.id, result: { result: { value: "interactive" } } }) });
          } else if (msg.method === "Page.captureScreenshot") {
            screenshotSent = true;
            this.onmessage?.({ data: JSON.stringify({ id: msg.id, result: { data: "AQIDBA==" } }) });
          }
        }, 5);
      }
      close() {
        this.readyState = 3;
      }
    }
    globalThis.WebSocket = MockCdpWebSocket;
    try {
      const b64 = await cdpScreenshot("ws://127.0.0.1:9222/devtools/page/1", 1500, true);
      assert.equal(screenshotSent, true, "cdpScreenshot triggers capture after readyDeadline");
      assert.equal(b64, "AQIDBA==", "cdpScreenshot returns PNG payload even on interactive-stalled page");
    } finally {
      globalThis.WebSocket = PrevWebSocket;
    }

    const display = process.env.DISPLAY?.trim();
    if (!display) {
      console.log("  note: no DISPLAY; skipping live window display checks");
      skip("no display; real window capture is not exercised");
    } else {
      // The windows of the operator, before the harness does anything.
      const before = JSON.parse((await call({ action: "windows" })).content);
      assert.ok(Array.isArray(before), "the windows are listed");
      assert.equal(
        before.filter((window) => window.title === "harness-evidence").length,
        0,
        "no terminal of the harness is on the display of the operator",
      );

      // The desktop is refused, even when it is asked for by name or decimal id.
      const rootWindow = /Window id:\s*(0x[0-9a-f]+)/i.exec(
        spawnSync("xwininfo", ["-root"], { encoding: "utf8" }).stdout ?? "",
      );
      assert.ok(rootWindow, "xwininfo reports the root window id");
      await assert.rejects(
        () => call({ action: "shot", window: rootWindow[1] }),
        /desktop is not a subject/,
        "the desktop is refused as a subject",
      );
      await assert.rejects(
        () => call({ action: "shot", window: String(parseInt(rootWindow[1], 16)) }),
        /desktop is not a subject/,
        "the decimal root id is refused as a subject",
      );

      // Nothing appeared on the display of the operator.
      const after = JSON.parse((await call({ action: "windows" })).content);
      assert.equal(
        after.filter((window) => window.title === "harness-evidence").length,
        0,
        "the harness leaves no window on the display of the operator",
      );
    }
  } finally {
    // The plugin goes away; the rendered images stay on disk.
    if (typeof unload === "function") unload();
    await unloadPlugins();
    for (const [key, val] of Object.entries(savedEnv)) {
      if (val === undefined) delete process.env[key];
      else process.env[key] = val;
    }
    fs.rmSync(workspace, { recursive: true, force: true });
  }
};
