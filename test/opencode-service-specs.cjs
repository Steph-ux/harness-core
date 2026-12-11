/**
 * Backing-service specs: parsing is defensive, a match needs both the tool and
 * the error to fit, and the cooldown stops a relaunch storm.
 */
const path = require("node:path");
const CORE = path.resolve(__dirname, "..");

module.exports = async ({ assert, jiti }) => {
  const {
    parseServiceSpecs,
    matchServiceSpec,
    serviceLaunchAllowed,
    mergeServiceSpecs,
    resolveLaunch,
    DEFAULT_SERVICE_SPECS,
  } = jiti(path.join(CORE, "src", "service-specs.ts"));

  // Generic defaults exist so a service can start with no operator config.
  assert.ok(DEFAULT_SERVICE_SPECS.length >= 1, "there is at least one built-in default");
  const burpDefault = DEFAULT_SERVICE_SPECS.find((s) => s.id === "burp");
  assert.ok(burpDefault, "burp has a generic default");
  assert.deepEqual(burpDefault.launch, ["burpsuite"], "the default launch is a bare binary name, no host path");

  // Merge: operator config of the same id replaces a default; a new id adds.
  const merged = mergeServiceSpecs(DEFAULT_SERVICE_SPECS, [
    { id: "burp", toolMatch: "(?:^|__)burp", errorMatch: "x", launch: ["/opt/burp/burp"] },
    { id: "ghidra", toolMatch: "ghidra", errorMatch: "8082", launch: ["ghidra-server"] },
  ]);
  assert.equal(merged.find((s) => s.id === "burp").launch[0], "/opt/burp/burp", "config overrides the default by id");
  assert.ok(merged.some((s) => s.id === "ghidra"), "a new config id is added");

  // resolveLaunch: a learned command wins over the spec's own launch.
  assert.deepEqual(resolveLaunch(burpDefault, undefined), ["burpsuite"], "no learned command falls back to the spec launch");
  assert.deepEqual(
    resolveLaunch(burpDefault, { burp: ["burpsuite", "--project-file=/x.burp"] }),
    ["burpsuite", "--project-file=/x.burp"],
    "a learned command overrides the generic default",
  );
  assert.deepEqual(resolveLaunch(burpDefault, { burp: "bad" }), ["burpsuite"], "a malformed learned command is ignored");

  // Parsing
  assert.deepEqual(parseServiceSpecs(""), [], "empty config yields no specs");
  assert.deepEqual(parseServiceSpecs("not json"), [], "malformed JSON is inert");
  assert.deepEqual(
    parseServiceSpecs(JSON.stringify({ not: "an array" })),
    [],
    "a non-array config is inert",
  );

  const good = JSON.stringify([
    {
      id: "burp",
      toolMatch: "(?:^|__)burp",
      errorMatch: "control_unavailable|ECONNREFUSED",
      launch: ["burpsuite"],
      readyPort: 1337,
      cooldownMs: 120000,
    },
    { id: "bad-regex", toolMatch: "(", errorMatch: "x", launch: ["y"] },
    { id: "no-launch", toolMatch: "x", errorMatch: "y", launch: [] },
    { id: "burp", toolMatch: "dup", errorMatch: "dup", launch: ["dup"] },
  ]);
  const specs = parseServiceSpecs(good);
  assert.equal(specs.length, 1, "bad regex, empty launch and duplicate id are dropped");
  assert.equal(specs[0].id, "burp");
  assert.equal(specs[0].cooldownMs, 120000, "explicit cooldown kept");
  assert.equal(specs[0].readyPort, 1337, "ready port kept");

  const defaultCooldown = parseServiceSpecs(
    JSON.stringify([{ id: "g", toolMatch: "ghidra", errorMatch: "8082", launch: ["gh"] }]),
  );
  assert.equal(defaultCooldown[0].cooldownMs, 60000, "cooldown defaults to 60s");

  // Matching: both tool and error must fit
  assert.equal(
    matchServiceSpec(specs, "mcp__burp__burp_project", '{"error":"control_unavailable"}')?.id,
    "burp",
    "a burp tool with a service-unavailable error matches",
  );
  assert.equal(
    matchServiceSpec(specs, "mcp__burp__burp_project", "ordinary scan finding, 200 OK"),
    null,
    "a burp tool with an ordinary result does not match (no false service launch)",
  );
  assert.equal(
    matchServiceSpec(specs, "shell", '{"error":"control_unavailable"}'),
    null,
    "a non-burp tool does not match the burp spec",
  );

  // Cooldown
  assert.equal(serviceLaunchAllowed(specs[0], undefined, 1000), true, "first launch allowed");
  assert.equal(
    serviceLaunchAllowed(specs[0], 1000, 1000 + 119000),
    false,
    "within cooldown a relaunch is refused",
  );
  assert.equal(
    serviceLaunchAllowed(specs[0], 1000, 1000 + 120001),
    true,
    "after cooldown a relaunch is allowed",
  );
};
