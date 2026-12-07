/**
 * The router names a set of methods; each one has to be a real procedure.
 *
 * The catalogue is a contract, not a list that depends on what one machine
 * happens to have installed. The declarations live in `routing.ts`; every
 * declared method in the bundled directory is checked for the shape the ledger
 * accepts: frontmatter, a gate, steps, a done condition, and
 * the `cyber_process` + `argv` discipline. The broad profiles (mobile, cloud)
 * must carry their coverage checklist verbatim, so the profile the harness
 * seeds and the skill the operator reads cannot drift apart.
 */
const fs = require("node:fs");
const path = require("node:path");

const CORE = path.resolve(__dirname, "..");

module.exports = async ({ assert, jiti }) => {
  const { EXTERNAL_METHODS, SHIPPED_METHODS, ROUTES } = jiti(
    path.join(CORE, "src", "routing.ts"),
  );
  const { COVERAGE_PROFILES } = jiti(
    path.join(CORE, "src", "coverage-profiles.ts"),
  );

  // The shipped procedures always travel with the repository, so they are
  // checked here regardless of the host.
  for (const name of SHIPPED_METHODS)
    assert.ok(
      fs.existsSync(path.join(CORE, ".opencode", "skills", name, "SKILL.md")),
      `${name} ships with the repository`,
    );

  // Every method the router can select has to be reachable: a route names it,
  // and it is declared. This holds without any host installed.
  const routed = new Set(ROUTES.flatMap((route) => route.skills));
  for (const name of EXTERNAL_METHODS)
    assert.ok(
      routed.has(name),
      `the declared method ${name} is named by a route`,
    );
  assert.equal(
    new Set(EXTERNAL_METHODS).size,
    EXTERNAL_METHODS.length,
    "the external catalogue has no duplicate",
  );

  // Check the shipped bytes on a clean clone too, not a stale host installation.
  const explicitSkillsDir = process.env.HARNESS_SKILLS_DIR?.trim();
  if (
    process.env.HARNESS_SKILLS_DIR !== undefined &&
    process.env.HARNESS_SKILLS_DIR !== "" &&
    !explicitSkillsDir
  ) {
    throw new Error("HARNESS_SKILLS_DIR is set to whitespace only");
  }
  const skillsDir =
    explicitSkillsDir ||
    path.join(CORE, ".opencode", "skills");
  assert.ok(fs.existsSync(skillsDir), "the skill catalogue exists");

  const read = (name) => {
    const file = path.join(skillsDir, name, "SKILL.md");
    if (!fs.existsSync(file)) return null;
    return fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n");
  };

  // The external catalogue is a separate pack. A host that has its own skills
  // but none of the declared methods has not installed it: that is an absence,
  // not a malformed procedure, and it is reported as such. A partial pack still
  // fails, so a missing method is never hidden by the ones that are present.
  // When HARNESS_SKILLS_DIR is explicitly configured, an empty catalogue is an
  // error rather than a silent skip.
  if (EXTERNAL_METHODS.every((name) => read(name) === null)) {
    if (explicitSkillsDir) {
      throw new Error(
        `HARNESS_SKILLS_DIR (${skillsDir}) yielded 0 declared harness skills`,
      );
    }
    skip("external harness method catalogue is not installed");
  }

  for (const name of EXTERNAL_METHODS) {
    const body = read(name);
    assert.ok(body, `the declared method has a SKILL.md: ${name}`);
    assert.match(
      body,
      new RegExp(`^---\\nname: ${name}\\n`),
      `${name} carries its own frontmatter name`,
    );
    assert.match(body, /^## Gate\b/m, `${name} states its gate`);
    assert.match(body, /^## Steps\b/m, `${name} states its steps`);
    assert.match(body, /^## Done\b/m, `${name} states its done condition`);
    assert.ok(body.includes("cyber_process"), `${name} goes through cyber_process`);
    assert.ok(/\bargv\b/.test(body), `${name} passes an argv, not a shell string`);
    assert.match(body, /negative(?:[- ]|\s+)control/i, `${name} states a negative control`);
    assert.match(body, /cyber_finding/i, `${name} states its finding contract`);
  }

  // The two broad profiles seed a task branch; the skill and the profile are
  // one contract, so every profile step is a checklist item in the skill.
  const profiles = [
    ["mobile", "harness-mobile-pentest"],
    ["cloud", "harness-cloud-enum"],
  ];
  for (const [profile, skill] of profiles) {
    const body = read(skill);
    assert.ok(body, `${skill} exists`);
    for (const step of COVERAGE_PROFILES[profile].steps)
      assert.ok(
        body.includes(`- [ ] ${step}`),
        `${skill} checklist covers the ${profile} step: "${step}"`,
      );
  }

  // Lot B regressions: Linux null sink in harness-oauth2 and Burp MCP coverage in core web/auth skills.
  const oauthBody = read("harness-oauth2") ?? "";
  assert.doesNotMatch(
    oauthBody,
    /"-o","NUL"/,
    "harness-oauth2 uses /dev/null rather than Windows NUL in curl argv",
  );
  assert.ok(
    oauthBody.includes('"-o","/dev/null"'),
    "harness-oauth2 uses POSIX /dev/null in curl argv",
  );
  for (const skill of [
    "harness-sqli",
    "harness-xss",
    "harness-web-deep",
    "harness-idor",
    "harness-jwt",
    "harness-oauth2",
    "harness-business-logic",
    "harness-graphql",
    "harness-cache-poison",
    "harness-api-testing",
    "harness-websocket",
  ]) {
    const body = read(skill) ?? "";
    assert.match(
      body,
      /burpsuite\.(?:repeater_send_request|get_proxy_history|collaborator_generate_payload|intruder_start_attack|proxy_get_websockets)/,
      `${skill} documents Burp MCP workflow`,
    );
  }

  // Lot C regressions: broken CLI argv patterns remain fixed across bundled skills.
  for (const [skill, forbidden, reason] of [
    ["harness-mobile-pentest", /--no-pause/, "frida removes removed --no-pause flag"],
    ["harness-mobile-pentest", /argv=\["objection","--gadget","<pkg>","explore"\]/, "objection uses non-interactive -s command"],
    ["harness-attack-surface", /~\/nuclei-templates/, "nuclei argv does not use unexpanded ~"],
    ["harness-attack-surface", /"-l","<evidence-dir>\/httpx\.json"/, "tlsx/nuclei consume extracted URL list, not httpx JSON"],
    ["harness-attack-surface", /"hakrawler","-url"/, "crawling avoids broken hakrawler -url flag"],
    ["harness-red-team", /"sliver-client","generate"/, "sliver-client does not pass non-existent generate CLI subcommand"],
    ["harness-learned-0day", /"ls","-la","<evidence-dir>\/semgrep-\*\.json"/, "uses find rather than unexpanded glob in ls argv"],
    ["harness-wireless", /"zbdump","-f","15","-c","zigbee_capture\.pcap","-w"/, "zbdump passes pcap filename to -w"],
    ["harness-ghidra", /"support\/analyzeHeadless"/, "ghidra uses portable analyzeHeadless"],
  ]) {
    const body = read(skill) ?? "";
    assert.doesNotMatch(body, forbidden, `${skill}: ${reason}`);
  }
};
