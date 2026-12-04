const path = require("node:path");

const CORE = path.resolve(__dirname, "..");

module.exports = async ({ assert, jiti }) => {
  const { COVERAGE_CONTRACTS, COVERAGE_PROFILES, coverageContract, coverageProfile } = jiti(
    path.join(CORE, "src", "coverage-profiles.ts"),
  );
  assert.deepEqual(Object.keys(COVERAGE_PROFILES), ["deep", "mobile", "cloud", "harness", "gaps"]);
  assert.deepEqual(
    Object.keys(COVERAGE_CONTRACTS),
    Object.keys(COVERAGE_PROFILES),
    "every profile has a proof contract",
  );
  assert.equal(coverageProfile("DEEP").steps.length, 18, "deep profile covers 18 full-spectrum branches");
  assert.ok(
    coverageProfile("deep").steps.includes("controlled exploitation, attack chaining and impact PoCs"),
    "deep coverage includes controlled exploitation and chaining",
  );
  assert.ok(
    coverageProfile("deep").steps.includes("business logic, state machines, race conditions and tenant isolation"),
    "deep coverage includes business logic and tenant isolation",
  );
  assert.equal(
    coverageContract("DEEP").missingTool,
    "not-tested-with-reason",
    "deep gaps stay explicit with a reason",
  );
  assert.ok(
    coverageProfile("MOBILE").steps.includes("WebView, JavaScript bridges and file access"),
    "mobile coverage includes WebView and bridge review",
  );
  assert.ok(
    coverageProfile("cloud").steps.includes("IAM principals, roles and trust policies"),
    "cloud coverage includes IAM and trust policies",
  );
  assert.ok(
    coverageProfile("harness").steps.includes("finding reproduction and negative controls"),
    "harness coverage includes proof controls",
  );
  assert.equal(
    coverageContract("CLOUD").missingTool,
    "evidence-only-and-not-tested",
    "cloud gaps never become implied coverage",
  );
  assert.ok(
    coverageProfile("gaps").steps.includes("approved LLM application boundary"),
    "gap coverage includes the LLM boundary",
  );
  assert.throws(() => coverageProfile("unknown"), /Unknown coverage profile/);
};
