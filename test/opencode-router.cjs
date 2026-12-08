/**
 * A catalogue of skills is inert; a route is a decision.
 *
 * The request must be mapped to the method that covers it by the harness, from
 * the request text alone, with no model call and a bounded block.
 */
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { makeContext, loadPlugin, unloadPlugins } = require("./opencode-fixture.cjs");

const CORE = path.resolve(__dirname, "..");
const PLUGIN = path.join(CORE, "opencode", "plugin.ts");

module.exports = async ({ assert, jiti }) => {
  const savedEnv = {
    HARNESS_STATE_ROOT: process.env.HARNESS_STATE_ROOT,
    HARNESS_CORE: process.env.HARNESS_CORE,
  };
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "harness-routing-"));
  const state = path.join(workspace, "state");
  fs.mkdirSync(state, { recursive: true });
  process.env.HARNESS_STATE_ROOT = state;
  process.env.HARNESS_CORE = CORE;

  try {

  const { ROUTES, ROUTER_MARKER, routeFor, enforcedSkillGroupsFor, routingTable, requestText } = jiti(
    path.join(CORE, "src", "routing.ts"),
  );

  // The matcher selects the method, not the loudest word.
  const jwt = routeFor("the JWT alg header is none, can I forge an admin token?");
  assert.ok(jwt.ids.includes("token"), "a token request routes to the token method");
  assert.equal(jwt.ids.length, 1, "one method, not a library");
  assert.match(jwt.block, /harness-jwt/, "the matched skill is named in the block");
  assert.match(jwt.block, /Next:.*\(harness-/, "chained follow-up routes include exact skill IDs");
  assert.ok(jwt.block.length <= 900, "a matched block stays a decision");
  assert.ok(
    jwt.required.includes("harness-jwt"),
    "the token row carries the evidence format: its skill must be loaded",
  );

  // Wave 1 audit (#6): trigger disambiguation + specialist vs generic API precedence.
  const iosJb = routeFor("iOS jailbreak detection bypass with frida");
  assert.ok(iosJb.ids.includes("mobile") && !iosJb.ids.includes("llm"), "iOS jailbreak detection routes to mobile, not llm");
  const ollamaRest = routeFor("Audit Ollama REST API endpoint");
  assert.ok(ollamaRest.ids.includes("llm") && !ollamaRest.ids.includes("api"), "Ollama REST API routes to llm over generic api");
  const specificApi = routeFor("Audit Swagger OpenAPI undocumented endpoints");
  assert.ok(specificApi.ids.includes("api"), "negative control: Swagger OpenAPI audit still routes to api");
  const xssWidget = routeFor("reflected XSS in customer chatbot widget");
  assert.ok(xssWidget.ids.includes("xss") && !xssWidget.ids.includes("llm"), "XSS in customer chatbot widget routes to web-xss");
  const enforcedMixed = enforcedSkillGroupsFor("Ollama LLM endpoint with blind SSRF");
  assert.ok(
    enforcedMixed.some((g) => g.includes("harness-web-deep")),
    "enforcedSkillGroupsFor surfaces web-deep even when paired with non-enforced llm triggers",
  );
  assert.deepEqual(
    enforcedSkillGroupsFor("Audit Ollama REST API endpoint"),
    [],
    "negative control: non-enforced Ollama route alone adds no enforced skill group",
  );

  // LLM / prompt injection routes match both inference servers and RAG targets without stealing mcp plugin config.
  const ollamaRoute = routeFor("test ollama llama3.2:3b prompt injection");
  assert.ok(ollamaRoute.ids.includes("llm"), "ollama prompt injection routes to llm");
  assert.ok(ollamaRoute.skills.includes("harness-llm-security"));
  const ragRoute = routeFor("audit rag indirect prompt injection and guardrail");
  assert.ok(ragRoute.ids.includes("llm"), "rag indirect prompt injection routes to llm");
  const mcpCfgRoute = routeFor("configure mcp plugin and agent config");
  assert.ok(mcpCfgRoute.ids.includes("opencode"), "mcp plugin config still routes to opencode");
  assert.ok(!mcpCfgRoute.ids.includes("llm"), "bare mcp plugin config does not trigger llm");
  assert.deepEqual(
    routeFor("map the attack surface of the domain, subdomain first").required,
    [],
    "a recon row names a skill but does not gate a finding on it",
  );

  const ssrf = routeFor("blind SSRF on the image proxy, how do I see the callback?");
  assert.ok(ssrf.ids.includes("web-deep"), "ssrf routes to the deep web method");

  // A red-team stage selects the emulation method, and the row is enforced:
  // a callback, a survival or a click without its control stays a candidate.
  const c2 = routeFor("set up a C2 beacon and test exfiltration on the named host");
  assert.ok(c2.ids.includes("redteam"), "a C2 request routes to the red-team method");
  assert.ok(
    c2.required.includes("harness-red-team"),
    "a red-team finding needs its method loaded",
  );
  const social = routeFor("phishing simulation on the approved recipient list");
  assert.ok(social.ids.includes("redteam"), "a pretext simulation routes to its method");
  assert.ok(
    social.required.includes("harness-social-engineering"),
    "a social-engineering finding needs its method loaded",
  );

  const recon = routeFor("map the attack surface of the domain, subdomain first");
  assert.ok(recon.ids.includes("recon"), "recon routes to the surface method");

  // No signal means the map, never a guess.
  const none = routeFor("bonjour, comment vas-tu aujourd'hui");
  assert.deepEqual(none.ids, [], "a request with no signal matches no row");
  assert.match(none.block, /^Harness routing\./, "the table is the fallback");
  const fullTable = routingTable();
  assert.ok(fullTable.length <= 2450, `the table stays bounded with margin (${fullTable.length}/2500)`);
  assert.match(fullTable, /MCP: burpsuite, maltego/, "the table advertises active MCP tools");
  assert.match(
    fullTable,
    /a 200 is not a finding\.$/,
    "the closing guidance survives the cap: a new row must be paid for, not truncate the rule",
  );
  const idorRoute = routeFor("test IDOR on /api/users/2");
  assert.match(idorRoute.block, /burpsuite\.repeater_send_request/, "IDOR/authz routes surface Burp Repeater MCP");
  assert.ok(idorRoute.block.length <= 900, "authz matched route stays bounded");
  const osintRoute = routeFor("osint email and username investigation");
  assert.match(osintRoute.block, /maltego\.osint_run_pipeline/, "OSINT route surfaces Maltego MCP");
  assert.ok(osintRoute.block.length <= 900, "OSINT matched route stays bounded");
  const counterDirect = routeFor("audit counter-logic inversion pre-mortem");
  assert.ok(counterDirect.ids.includes("counter-logic"), "counter-logic route triggers directly on inversion/pre-mortem");
  assert.match(counterDirect.block, /counter-logic/, "direct matched block surfaces counter-logic skill");
  const counterPaired = routeFor("test payment state machine TOCTOU race condition", 2);
  assert.ok(counterPaired.ids.includes("logic"), "business logic route matches payment state machine");
  assert.ok(counterPaired.skills.includes("counter-logic"), "paired business logic route includes counter-logic skill");

  // Lot A: enforced specialist routes & modern offensive triggers
  const adcs = routeFor("exploit ADCS ESC8 via certipy");
  assert.ok(adcs.ids.includes("ad"), "ADCS/certipy routes to ad");
  assert.ok(adcs.required.includes("harness-ad-enum"), "ad route enforces harness-ad-enum");
  const cspt = routeFor("test Next.js Server Actions and client-side path traversal (cspt)");
  assert.ok(cspt.ids.includes("web-deep"), "Next.js/CSPT routes to web-deep");
  const pivotRoute = routeFor("set up evil-winrm and ssh tunnel via ssh-mcp");
  assert.ok(pivotRoute.ids.includes("pivot"), "evil-winrm/ssh-mcp routes to pivot");
  assert.ok(pivotRoute.required.includes("harness-network-pivot"), "pivot enforces harness-network-pivot");
  const cveRoute = routeFor("forge a CVE PoC for component vulnerability");
  assert.ok(cveRoute.required.includes("harness-component-cve"), "component route enforces harness-component-cve");
  assert.match(fullTable, /ssh-mcp, ghidra/, "routing table advertises ssh-mcp and ghidra MCP servers");

  // A short keyword must not fire inside a longer word.
  const capital = routeFor("the capital of the country is unknown");
  assert.ok(!capital.ids.includes("api"), "boundary matching keeps 'api' out of 'capital'");

  // One incidental word inside a pasted document is not a request for a method.
  const pasted = routeFor(
    "| ASN | Nom | Rôle | IPs v4 |\n" + "ligne de tableau sans consigne\n".repeat(40),
  );
  assert.deepEqual(
    pasted.ids,
    [],
    "a single hit inside a long document does not force a skill",
  );
  assert.match(pasted.block, /^Harness routing\./, "the map is still there");

  // Every skill named by a route must be accounted for. The two authored
  // procedures ship with this repository; the methods below belong to the
  // host and are declared, so the contract is checked here rather than
  // against what one machine happens to have installed.
  const {
    EXTERNAL_METHODS,
    HOST_METHODS,
    SHIPPED_METHODS,
  } = jiti(path.join(CORE, "src", "routing.ts"));
  const repoSkills = path.join(CORE, ".opencode", "skills");
  for (const skill of SHIPPED_METHODS)
    assert.ok(
      fs.existsSync(path.join(repoSkills, skill)),
      `${skill} ships with the repository`,
    );
  const known = new Set([
    ...SHIPPED_METHODS,
    ...HOST_METHODS,
    ...EXTERNAL_METHODS,
  ]);
  for (const route of ROUTES) {
    for (const skill of route.skills) {
      assert.ok(
        known.has(skill),
        `route ${route.id} names a skill that exists: ${skill}`,
      );
    }
  }
  // The declaration and the routes agree both ways: a method that no route
  // names is a leftover, and a route that names an undeclared method is a
  // route whose finding could never be gated.
  const routed = new Set(ROUTES.flatMap((route) => route.skills));
  for (const method of known)
    assert.ok(
      routed.has(method),
      `the declared method ${method} is named by a route`,
    );
  // An enforced row gates a finding on its method: the method has to be
  // one the host can load, or the finding could never be recorded.
  for (const route of ROUTES.filter((entry) => entry.enforce))
    for (const skill of route.skills)
      assert.ok(
        known.has(skill),
        `enforced route ${route.id} names a loadable method: ${skill}`,
      );

  // The host shapes the request text can arrive in.
  assert.equal(
    requestText({
      messages: [{ info: { role: "user" }, parts: [{ type: "text", text: "check this graphql endpoint" }] }],
    }),
    "check this graphql endpoint",
    "the request is read from the host messages",
  );
  assert.equal(requestText({ messages: [] }), "", "no request, no guess");

  // The plugin injects the route for the turn.
  const plugin = jiti(PLUGIN).default;
  const fixture = makeContext(workspace);
  const { ctx, hooks, tools, sessions } = fixture;
  await loadPlugin(plugin, ctx);
  sessions.set("ses_router_enf", workspace);
  const { KnowledgeStore } = jiti(path.join(CORE, "src", "store.ts"));
  const { PlatformStore } = jiti(path.join(CORE, "src", "platform-store.ts"));
  const { scopeFor } = jiti(path.join(CORE, "src", "util.ts"));
  const kStore = new KnowledgeStore(path.join(state, "knowledge.sqlite"));
  const pStore = new PlatformStore(path.join(state, "platform.sqlite"), kStore);
  const rScope = scopeFor(workspace);
  kStore.upsertSession({
    id: "ses_router_enf",
    scope: rScope,
    cwd: workspace,
    status: "active",
    updatedAt: new Date().toISOString(),
  });
  const obsEnf = kStore.recordObservation({
    id: "obs-router-enf-1",
    sessionId: "ses_router_enf",
    scope: rScope,
    tool: "shell",
    input: {},
    output: "ssrf callback observed",
    success: true,
    timestamp: new Date().toISOString(),
  });
  const mEnf = pStore.createMission(rScope, "Router Enforcement Audit", "Local lab only");
  await assert.rejects(
    () =>
      tools.get("cyber_finding").execute(
        {
          action: "create",
          missionId: mEnf.id,
          title: "Ollama inference SSRF via webhook",
          severity: "high",
          description: "Ollama endpoint triggers blind SSRF callback",
          limitations: "lab only",
          evidence: [obsEnf.id],
          sources: [],
          checks: [{ purpose: "reproduction", observationId: obsEnf.id, contains: "ssrf callback" }],
        },
        { sessionID: "ses_router_enf", agent: "build", messageID: "m", id: "c", signal: new AbortController().signal },
      ),
    /harness-web-deep/,
    "cyber_finding refuses SSRF+Ollama finding when harness-web-deep is not loaded",
  );
  const trivialFindingRes = JSON.parse(
    (
      await tools.get("cyber_finding").execute(
        {
          action: "create",
          missionId: mEnf.id,
          title: "Trivial banner note on test staging",
          severity: "low",
          description: "Static welcome text observed.",
          limitations: "Synthetic fixture check only.",
          evidence: [obsEnf.id],
          sources: [],
          checks: [{ purpose: "reproduction", observationId: obsEnf.id, contains: "ssrf callback" }],
        },
        { sessionID: "ses_router_enf", agent: "build", messageID: "m2", id: "c2", signal: new AbortController().signal },
      )
    ).content,
  );
  assert.ok(trivialFindingRes.id, "positive control: cyber_finding create succeeds on trivial finding without enforced triggers");
  pStore.close();
  kStore.close();
  const onContext = hooks.get("context");
  assert.ok(hooks.has("context"), "the plugin still hooks the model request");

  const event = makeContext(workspace).contextEvent({
    sessionID: "ses_router",
    messages: [
      {
        info: { role: "user" },
        parts: [{ type: "text", text: "the sourcemap of the dashboard exposes the internal API" }],
      },
    ],
  });
  await onContext(event);

  const block = event.system.find((entry) => String(entry.text).startsWith(ROUTER_MARKER));
  assert.ok(block, "the route reaches the turn");
  assert.match(block.text, /harness-source-deep/, "the matching skill is named");
  assert.ok(block.text.length <= 900, "the injected route is bounded");

  // A request without text still gets the map, not silence.
  const blind = makeContext(workspace).contextEvent({ sessionID: "ses_router_blind" });
  await onContext(blind);
  const table = blind.system.find((entry) => String(entry.text).startsWith(ROUTER_MARKER));
  assert.ok(table, "the map is injected when the request is unknown");
  assert.match(table.text, /No row matched/, "the map says what to do when nothing matches");

  // Injected once, never twice.
  await onContext(blind);
  const count = blind.system.filter((entry) =>
    String(entry.text).startsWith(ROUTER_MARKER),
  ).length;
  assert.equal(count, 1, "the route is carried once per request");

  // Verbose findings (>800 chars) with a single specific trigger stay enforced under ignoreLengthNoise.
  const verboseFinding = "Reflected XSS in profile search endpoint\n" + "Technical detail line describing parameter reflection context and CSP header behavior. ".repeat(14);
  assert.ok(verboseFinding.length > 900, "fixture finding exceeds 800-char threshold");
  assert.deepEqual(enforcedSkillGroupsFor(verboseFinding), [], "default length-noise filter ignores 1-hit >800-char blobs");
  assert.ok(
    enforcedSkillGroupsFor(verboseFinding, { ignoreLengthNoise: true }).some((g) => g.includes("harness-xss")),
    "enforcedSkillGroupsFor with ignoreLengthNoise catches single-trigger >800-char findings",
  );

  // "reverse proxy" / "reverse geocoding" must NOT falsely enforce harness-ghidra,
  // while "reverse engineering" / "Ghidra" still routes to binary / harness-ghidra.
  assert.equal(
    routeFor("Google Maps API key allows reverse geocoding and reverse proxy header forwarding").skills.includes("harness-ghidra"),
    false,
    "reverse proxy and reverse geocoding do not falsely trigger harness-ghidra",
  );
  assert.equal(
    enforcedSkillGroupsFor("API key exposed with reverse geocoding behind nginx reverse-proxy", { ignoreLengthNoise: true })
      .some((g) => g.includes("harness-ghidra")),
    false,
    "web reverse-proxy/geocoding finding does not enforce harness-ghidra",
  );
  assert.ok(
    routeFor("Reverse engineering an ELF binary firmware image").skills.includes("harness-ghidra"),
    "reverse engineering ELF binary still routes to harness-ghidra",
  );
  } finally {
    await unloadPlugins();
    for (const [key, val] of Object.entries(savedEnv)) {
      if (val === undefined) delete process.env[key];
      else process.env[key] = val;
    }
    fs.rmSync(workspace, { recursive: true, force: true });
  }
};
