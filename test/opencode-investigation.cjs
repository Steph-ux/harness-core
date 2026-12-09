/**
 * The investigation engine is an arbiter, not a suggestion box.
 *
 * A model that loops on one tool, leaves hypotheses untested, or concludes
 * before covering the surface must be told so from the state, not from its
 * own story. These checks prove the signals fire on the bad state and stay
 * silent on the good one.
 */
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const CORE = path.resolve(__dirname, "..");

module.exports = async ({ assert, jiti }) => {
  const inv = jiti(path.join(CORE, "src", "investigation.ts"));
  const {
    HypothesisTracker,
    advanceHypothesis,
    canConfirmHypothesis,
    detectStagnation,
    CoverageMap,
    directives,
    investigationBlock,
    INVESTIGATION_MARKER,
    InvestigationStore,
    assembleInvestigation,
    addressedPct,
    CONCLUSION_THRESHOLD,
    surfacesFromTasks,
    taskCoverageSummary,
    mergedCoverageSummary,
    extractTechVersions,
  } = inv;
  const { closingGate } = jiti(path.join(CORE, "src", "capsule.ts"));
  const { detectPhase } = jiti(path.join(CORE, "src", "phases.ts"));

  // --- HypothesisTracker ---------------------------------------------------

  const tracker = new HypothesisTracker();
  const h = tracker.propose("H1", "SQLi on login form", "2024-01-01T00:00:00Z");
  assert.equal(h.id, "H1", "a proposed hypothesis carries its id");
  assert.equal(h.state, "proposed", "a new hypothesis starts proposed");
  assert.equal(h.evidence.length, 0, "a new hypothesis has no evidence");

  assert.throws(
    () => tracker.propose("H1", "other", "2024-01-01T00:00:00Z"),
    /already exists/,
    "a duplicate hypothesis id is refused",
  );

  const testing = tracker.test("H1", "2024-01-01T00:01:00Z");
  assert.equal(testing.state, "testing", "testing starts from proposed");
  const reproduced = tracker.addEvidence(
    "H1",
    "obs-123",
    "2024-01-01T00:02:00Z",
    "out-claim",
  );
  assert.equal(
    reproduced.state,
    "testing",
    "a successful observation does not confirm a hypothesis",
  );
  assert.deepEqual(reproduced.evidence, ["obs-123"], "the reproduction travels with the hypothesis");

  assert.throws(
    () =>
      tracker.addControl("H1", "obs-123", "2024-01-01T00:02:30Z", "out-other"),
    /cannot be the reproduction/,
    "the same observation cannot be both the claim and its control",
  );
  assert.throws(
    () =>
      tracker.addControl("H1", "obs-replay", "2024-01-01T00:02:30Z", "out-claim"),
    /different output/,
    "a control that observes the same output as the reproduction is refused",
  );

  const confirmed = tracker.addControl(
    "H1",
    "obs-ctrl",
    "2024-01-01T00:02:30Z",
    "out-benign",
  );
  assert.equal(
    confirmed.state,
    "confirmed",
    "reproduction plus a distinct control confirms a testing hypothesis",
  );
  assert.deepEqual(confirmed.control, ["obs-ctrl"], "the control travels with the hypothesis");

  assert.throws(
    () => tracker.addEvidence("H1", "obs-2", "2024-01-01T00:03:00Z", "out-2"),
    /already confirmed/,
    "a confirmed hypothesis is closed to new evidence",
  );
  assert.throws(
    () => tracker.refute("H1", "obs-neg", "2024-01-01T00:03:00Z"),
    /confirmed/,
    "a confirmed hypothesis cannot be reopened as refuted",
  );

  tracker.propose("H2", "SSRF via redirect", "2024-01-01T00:00:00Z");
  const refuted = tracker.refute("H2", "obs-neg", "2024-01-01T00:01:00Z");
  assert.equal(refuted.state, "refuted", "counter-evidence refutes a hypothesis");
  assert.deepEqual(refuted.counterEvidence, ["obs-neg"], "the refutation proof travels");

  // Stale detection: 30 minutes without movement.
  tracker.propose("H3", "old one", "2024-01-01T00:00:00Z");
  const stale = tracker.tick(Date.parse("2024-01-01T00:00:00Z") + 31 * 60 * 1000);
  assert.equal(stale.length, 1, "an untouched hypothesis goes stale");
  assert.equal(stale[0].state, "stale", "the stale transition is recorded");

  // A terminal hypothesis never goes stale.
  const stale2 = tracker.tick(Date.parse("2024-01-01T00:00:00Z") + 60 * 60 * 1000);
  assert.equal(stale2.length, 0, "confirmed and refuted hypotheses do not go stale");
  assert.equal(
    tracker.list().find((x) => x.id === "H1").state,
    "confirmed",
    "tick does not touch a confirmed hypothesis",
  );

  // advanceHypothesis: counter-evidence beats everything, stale only moves open ones.
  const base = {
    id: "X",
    text: "t",
    state: "testing",
    evidence: [],
    control: [],
    outputs: {},
    counterEvidence: [],
    createdAt: "2024-01-01T00:00:00Z",
    updatedAt: "2024-01-01T00:00:00Z",
  };
  assert.equal(
    advanceHypothesis({ ...base, counterEvidence: ["neg"] }, Date.parse(base.updatedAt)),
    "refuted",
    "counter-evidence refutes even a testing hypothesis",
  );
  assert.equal(
    advanceHypothesis(
      { ...base, evidence: ["obs-1"], outputs: { "obs-1": "out-1" } },
      Date.parse(base.updatedAt),
    ),
    "testing",
    "reproduction without a control stays testing",
  );
  assert.equal(
    advanceHypothesis(
      {
        ...base,
        evidence: ["obs-1"],
        control: ["obs-2"],
        outputs: { "obs-1": "out-1", "obs-2": "out-2" },
      },
      Date.parse(base.updatedAt),
    ),
    "confirmed",
    "reproduction and a distinct control confirm",
  );
  assert.equal(
    advanceHypothesis({ ...base, state: "confirmed" }, Date.now()),
    "confirmed",
    "a confirmed hypothesis stays confirmed",
  );

  // active() and refuted() partition the registry.
  const t2 = new HypothesisTracker();
  t2.propose("A", "active", "2024-01-01T00:00:00Z");
  t2.propose("B", "testing", "2024-01-01T00:00:00Z");
  t2.test("B", "2024-01-01T00:01:00Z");
  t2.propose("C", "done", "2024-01-01T00:00:00Z");
  t2.test("C", "2024-01-01T00:01:00Z");
  t2.addEvidence("C", "obs-1", "2024-01-01T00:02:00Z", "out-1");
  assert.equal(t2.active().length, 3, "evidence without a control stays active");
  t2.addControl("C", "obs-ctrl", "2024-01-01T00:02:30Z", "out-ctrl");
  assert.equal(t2.active().length, 2, "active filters proposed and testing");
  assert.equal(t2.refuted().length, 0, "refuted is empty when none was refuted");

  // --- Stagnation detector -------------------------------------------------

  const ts = "2024-01-01T00:00:00Z";
  assert.deepEqual(
    detectStagnation([], 5, 0, Date.now()),
    [],
    "a fresh session has no stagnation signal",
  );

  const loopCalls = Array.from({ length: 5 }, (_, i) => ({
    tool: "nmap",
    outputHash: `h${i}`,
    success: true,
    timestamp: ts,
  }));
  const loopSignals = detectStagnation(loopCalls, 3, 0, Date.parse(ts));
  assert.ok(
    loopSignals.some((s) => s.kind === "tool-loop"),
    "a tool called 5 times in the window is a loop",
  );
  assert.equal(
    loopSignals.find((s) => s.kind === "tool-loop").severity,
    "critical",
    "5 repeats is critical, not a hint",
  );

  const repeatCalls = Array.from({ length: 4 }, () => ({
    tool: "curl",
    outputHash: "deadbeef",
    success: true,
    timestamp: ts,
  }));
  assert.ok(
    detectStagnation(repeatCalls, 2, 0, Date.parse(ts)).some(
      (s) => s.kind === "output-repeat",
    ),
    "the same output hash 4 times is an output repeat",
  );

  const failCalls = Array.from({ length: 3 }, () => ({
    tool: "sqlmap",
    outputHash: "err1",
    success: false,
    timestamp: ts,
  }));
  assert.ok(
    detectStagnation(failCalls, 1, 0, Date.parse(ts)).some(
      (s) => s.kind === "same-failure",
    ),
    "a tool failing 3 times is a repeated failure",
  );

  const baseMs = Date.parse(ts);
  const slowCalls = Array.from({ length: 6 }, (_, i) => ({
    tool: `tool${i}`,
    outputHash: `h${i}`,
    success: true,
    timestamp: new Date(baseMs + i * 1000).toISOString(),
  }));
  assert.ok(
    detectStagnation(slowCalls, 5, 0, baseMs + 20 * 60 * 1000).some(
      (s) => s.kind === "no-progress",
    ),
    "open tasks and no completion for 15+ minutes is no progress",
  );

  const healthyCalls = [
    { tool: "nmap", outputHash: "a", success: true, timestamp: ts },
    { tool: "curl", outputHash: "b", success: true, timestamp: ts },
    { tool: "sqlmap", outputHash: "c", success: true, timestamp: ts },
  ];
  assert.deepEqual(
    detectStagnation(healthyCalls, 3, 1, Date.parse(ts)),
    [],
    "varied tools and a recent completion produce no signal",
  );

  // --- CoverageMap ---------------------------------------------------------

  const map = new CoverageMap([
    { id: "auth", label: "Authentication" },
    { id: "sqli", label: "SQL injection" },
  ]);
  const s0 = map.summary();
  assert.equal(s0.total, 2, "the map starts with its entries");
  assert.equal(s0.untested, 2, "every entry starts untested");
  assert.equal(s0.tested, 0, "nothing is tested at start");

  map.start("auth");
  assert.equal(map.summary().inProgress, 1, "start moves a surface to in-progress");
  map.complete("auth", ["obs-1"]);
  assert.equal(map.summary().tested, 1, "complete with evidence marks tested");
  assert.equal(map.summary().inProgress, 0, "a completed surface is no longer in-progress");

  map.block("sqli", "WAF blocks every probe");
  const s1 = map.summary();
  assert.equal(s1.blocked, 1, "block marks the surface blocked");
  assert.equal(
    s1.surfaces.find((x) => x.id === "sqli").reason,
    "WAF blocks every probe",
    "a blocked surface carries its reason",
  );

  assert.throws(
    () => map.complete("sqli", []),
    /at least one/,
    "a surface cannot be tested without an observation",
  );

  const map2 = new CoverageMap([
    { id: "a", label: "A" },
    { id: "b", label: "B" },
  ]);
  map2.complete("a", ["obs-1"]);
  const untested = map2.untested();
  assert.equal(untested.length, 1, "untested returns only untested surfaces");
  assert.equal(untested[0].id, "b", "the tested surface is not in untested");

  const map3 = new CoverageMap();
  map3.add("new", "New surface");
  assert.equal(map3.summary().total, 1, "add inserts a new surface");
  map3.add("new", "New surface");
  assert.equal(map3.summary().total, 1, "add does not duplicate");

  // --- Directives ----------------------------------------------------------

  const mkH = (id, state, extra = {}) => ({
    id,
    text: "t",
    state,
    evidence: [],
    counterEvidence: [],
    createdAt: "",
    updatedAt: "",
    ...extra,
  });
  const mkCov = (over = {}) => ({
    total: 0,
    tested: 0,
    inProgress: 0,
    blocked: 0,
    untested: 0,
    surfaces: [],
    ...over,
  });

  const good = directives({
    hypotheses: [mkH("H1", "testing")],
    stagnation: [],
    coverage: mkCov({ total: 10, tested: 8, inProgress: 2 }),
    completedWithEvidence: 3,
    observationCount: 20,
  });
  // The gauntlet fires every turn — but no OTHER directive fires when progressing.
  const goodNonGauntlet = good.filter((d) => !d.text.startsWith("COUNTER-LOGIC PROTOCOL"));
  assert.equal(goodNonGauntlet.length, 0, "a progressing session gets no directive besides the gauntlet");
  assert.ok(
    good.some((d) => d.text.startsWith("COUNTER-LOGIC PROTOCOL")),
    "the counter-logic gauntlet fires even when progressing",
  );

  // A blocked surface is a standing nudge: the blocker may no longer hold.
  const blockedNudge = directives({
    hypotheses: [mkH("H1", "testing")],
    stagnation: [],
    coverage: mkCov({ total: 10, tested: 7, inProgress: 2, blocked: 1 }),
    completedWithEvidence: 3,
    observationCount: 20,
  });
  assert.ok(
    blockedNudge.some((d) => d.priority === "recommended" && d.text.includes("blocked")),
    "a blocked surface provokes a review of its blocker",
  );

  const loopD = directives({
    hypotheses: [],
    stagnation: [{ kind: "tool-loop", detail: "nmap called 5 times", severity: "critical" }],
    coverage: mkCov(),
    completedWithEvidence: 0,
    observationCount: 5,
  });
  assert.ok(
    loopD.some((d) => d.priority === "mandatory" && d.text.includes("STAGNATION")),
    "a critical tool loop is a mandatory directive",
  );

  const noProgD = directives({
    hypotheses: [],
    stagnation: [{ kind: "no-progress", detail: "5 tasks open", severity: "critical" }],
    coverage: mkCov(),
    completedWithEvidence: 0,
    observationCount: 10,
  });
  assert.ok(
    noProgD.some((d) => d.priority === "mandatory" && d.text.includes("NO PROGRESS")),
    "no progress is a mandatory directive",
  );

  const failD = directives({
    hypotheses: [],
    stagnation: [{ kind: "same-failure", detail: "sqlmap failed 3 times", severity: "critical" }],
    coverage: mkCov(),
    completedWithEvidence: 0,
    observationCount: 5,
  });
  assert.ok(
    failD.some((d) => d.priority === "mandatory" && d.text.includes("REPEATED FAILURE")),
    "a repeated failure tells the model to move on",
  );

  const staleD = directives({
    hypotheses: [mkH("H1", "stale")],
    stagnation: [],
    coverage: mkCov({ total: 5, tested: 2, untested: 3 }),
    completedWithEvidence: 2,
    observationCount: 10,
  });
  assert.ok(
    staleD.some((d) => d.priority === "recommended" && d.text.includes("Stale")),
    "a stale hypothesis is advisory, not mandatory",
  );

  const noHypD = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({ total: 5, tested: 2, untested: 3 }),
    completedWithEvidence: 1,
    observationCount: 10,
  });
  assert.ok(
    noHypD.some((d) => d.text.includes("No active hypothesis")),
    "observations without a hypothesis provoke one",
  );

  const refutedD = directives({
    hypotheses: [mkH("H1", "refuted", { counterEvidence: ["neg-1"] })],
    stagnation: [],
    coverage: mkCov({ total: 5, tested: 2, untested: 3 }),
    completedWithEvidence: 1,
    observationCount: 10,
  });
  assert.ok(
    refutedD.some((d) => d.text.includes("All hypotheses refuted") && d.text.includes("Do not revisit")),
    "refuted hypotheses are not revisited",
  );

  const covD = directives({
    hypotheses: [mkH("H1", "testing")],
    stagnation: [],
    coverage: mkCov({
      total: 4,
      tested: 1,
      untested: 3,
      surfaces: [
        { id: "a", label: "Auth", state: "tested", evidence: ["o1"] },
        { id: "b", label: "SQLi", state: "untested", evidence: [] },
        { id: "c", label: "XSS", state: "untested", evidence: [] },
        { id: "d", label: "SSRF", state: "untested", evidence: [] },
      ],
    }),
    completedWithEvidence: 1,
    observationCount: 15,
  });
  assert.ok(
    covD.some((d) => d.text.includes("Coverage:") && d.text.includes("SQLi")),
    "untested surfaces are named so the model picks one",
  );

  const premature = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({
      total: 10,
      tested: 3,
      inProgress: 1,
      untested: 6,
      surfaces: Array.from({ length: 10 }, (_, i) => ({
        id: `s${i}`,
        label: `S${i}`,
        state: i < 3 ? "tested" : i === 3 ? "in-progress" : "untested",
        evidence: i < 3 ? ["o1"] : [],
      })),
    }),
    completedWithEvidence: 2,
    observationCount: 20,
  });
  assert.ok(
    premature.some((d) => d.priority === "mandatory" && d.text.includes("PREMATURE CONCLUSION")),
    "under 60% coverage, a conclusion is premature",
  );

  const mature = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({
      total: 10,
      tested: 7,
      inProgress: 1,
      untested: 2,
      surfaces: Array.from({ length: 10 }, (_, i) => ({
        id: `s${i}`,
        label: `S${i}`,
        state: i < 7 ? "tested" : i === 7 ? "in-progress" : "untested",
        evidence: i < 7 ? ["o1"] : [],
      })),
    }),
    completedWithEvidence: 5,
    observationCount: 30,
  });
  assert.ok(
    !mature.some((d) => d.text.includes("PREMATURE CONCLUSION")),
    "above 60% coverage the conclusion guard stays silent",
  );

  // --- Deepening directives -------------------------------------------------

  // Confirmed findings with no active follow-up → deepen.
  const deepenD = directives({
    hypotheses: [
      mkH("H1", "confirmed", { evidence: ["obs-1"] }),
    ],
    stagnation: [],
    coverage: mkCov({
      total: 5,
      tested: 2,
      untested: 3,
      surfaces: Array.from({ length: 5 }, (_, i) => ({
        id: `s${i}`, label: `S${i}`,
        state: i < 2 ? "tested" : "untested",
        evidence: i < 2 ? ["o1"] : [],
      })),
    }),
    completedWithEvidence: 1,
    observationCount: 10,
  });
  assert.ok(
    deepenD.some((d) => d.text.includes("DEEPEN") && d.text.includes("escalation")),
    "a confirmed finding with no active hypothesis triggers deepening",
  );

  // Escalation paths: a confirmed SQLi hypothesis gets specific paths.
  const sqliDeepen = directives({
    hypotheses: [
      mkH("H1", "confirmed", { text: "SQLi on /api/login", evidence: ["obs-1"] }),
    ],
    stagnation: [],
    coverage: mkCov({
      total: 5, tested: 2, untested: 3,
      surfaces: Array.from({ length: 5 }, (_, i) => ({
        id: `s${i}`, label: `S${i}`,
        state: i < 2 ? "tested" : "untested",
        evidence: i < 2 ? ["o1"] : [],
      })),
    }),
    completedWithEvidence: 1,
    observationCount: 10,
  });
  assert.ok(
    sqliDeepen.some((d) => d.text.includes("DEEPEN") && d.text.includes("file read")),
    "a confirmed SQLi gets specific escalation paths (file read)",
  );
  assert.ok(
    sqliDeepen.some((d) => d.text.includes("harness-sqli")),
    "a confirmed SQLi directive recommends the harness-sqli skill",
  );

  // XSS escalation paths.
  const xssDeepen = directives({
    hypotheses: [
      mkH("H1", "confirmed", { text: "Reflected XSS on search param", evidence: ["obs-1"] }),
    ],
    stagnation: [],
    coverage: mkCov({
      total: 5, tested: 2, untested: 3,
      surfaces: Array.from({ length: 5 }, (_, i) => ({
        id: `s${i}`, label: `S${i}`,
        state: i < 2 ? "tested" : "untested",
        evidence: i < 2 ? ["o1"] : [],
      })),
    }),
    completedWithEvidence: 1,
    observationCount: 10,
  });
  assert.ok(
    xssDeepen.some((d) => d.text.includes("session hijacking")),
    "a confirmed XSS gets session hijacking as an escalation path",
  );
  assert.ok(
    xssDeepen.some((d) => d.text.includes("harness-xss")),
    "a confirmed XSS directive recommends the harness-xss skill",
  );

  // Unknown type: generic deepen without specific paths.
  const unknownDeepen = directives({
    hypotheses: [
      mkH("H1", "confirmed", { text: "Misconfigured CORS headers", evidence: ["obs-1"] }),
    ],
    stagnation: [],
    coverage: mkCov({
      total: 5, tested: 2, untested: 3,
      surfaces: Array.from({ length: 5 }, (_, i) => ({
        id: `s${i}`, label: `S${i}`,
        state: i < 2 ? "tested" : "untested",
        evidence: i < 2 ? ["o1"] : [],
      })),
    }),
    completedWithEvidence: 1,
    observationCount: 10,
  });
  const unknownText = unknownDeepen.find((d) => d.text.includes("DEEPEN"))?.text ?? "";
  assert.ok(unknownText.includes("DEEPEN"), "unknown type still triggers deepen");
  assert.ok(
    !unknownText.includes("file read") && !unknownText.includes("session hijacking"),
    "unknown type does not get specific escalation paths",
  );

  // Two confirmed findings with no active → cross-reference.
  const crossD = directives({
    hypotheses: [
      mkH("H1", "confirmed", { evidence: ["obs-1"] }),
      mkH("H2", "confirmed", { evidence: ["obs-2"] }),
    ],
    stagnation: [],
    coverage: mkCov({
      total: 5,
      tested: 3,
      untested: 2,
      surfaces: Array.from({ length: 5 }, (_, i) => ({
        id: `s${i}`, label: `S${i}`,
        state: i < 3 ? "tested" : "untested",
        evidence: i < 3 ? ["o1"] : [],
      })),
    }),
    completedWithEvidence: 2,
    observationCount: 15,
  });
  assert.ok(
    crossD.some((d) => d.text.includes("CROSS-REFERENCE")),
    "two confirmed findings trigger a cross-reference directive",
  );

  // An active follow-up hypothesis silences the deepen/cross directives.
  const noDeepen = directives({
    hypotheses: [
      mkH("H1", "confirmed", { evidence: ["obs-1"] }),
      mkH("H2", "testing"),
    ],
    stagnation: [],
    coverage: mkCov({ total: 5, tested: 3, untested: 2 }),
    completedWithEvidence: 2,
    observationCount: 15,
  });
  assert.ok(
    !noDeepen.some((d) => d.text.includes("DEEPEN")),
    "an active hypothesis silences the deepen directive",
  );

  // Shallow testing: all surfaces tested but most with 1 observation.
  const shallowD = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({
      total: 4,
      tested: 4,
      untested: 0,
      surfaces: [
        { id: "a", label: "Auth", state: "tested", evidence: ["o1"] },
        { id: "b", label: "SQLi", state: "tested", evidence: ["o1"] },
        { id: "c", label: "XSS", state: "tested", evidence: ["o1"] },
        { id: "d", label: "SSRF", state: "tested", evidence: ["o1", "o2", "o3"] },
      ],
    }),
    completedWithEvidence: 4,
    observationCount: 20,
  });
  assert.ok(
    shallowD.some((d) => d.text.includes("SHALLOW TESTING")),
    "surfaces tested with a single observation trigger the shallow guard",
  );

  // Deep testing: surfaces with multiple observations → no shallow guard.
  const deepTestD = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({
      total: 3,
      tested: 3,
      untested: 0,
      surfaces: [
        { id: "a", label: "Auth", state: "tested", evidence: ["o1", "o2"] },
        { id: "b", label: "SQLi", state: "tested", evidence: ["o1", "o2"] },
        { id: "c", label: "XSS", state: "tested", evidence: ["o1", "o2"] },
      ],
    }),
    completedWithEvidence: 3,
    observationCount: 20,
  });
  assert.ok(
    !deepTestD.some((d) => d.text.includes("SHALLOW TESTING")),
    "surfaces tested with multiple observations do not trigger the shallow guard",
  );

  // --- CVE lookup nudge -----------------------------------------------------

  const cveD = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({ total: 5, tested: 1, untested: 4 }),
    completedWithEvidence: 0,
    observationCount: 8,
    toolsUsed: ["nmap", "curl", "gobuster"],
  });
  assert.ok(
    cveD.some((d) => d.text.includes("CVE CHECK")),
    "recon tools without CVE lookup triggers the CVE nudge",
  );

  // A session with cyber_cve lookup silences the nudge.
  const cveSilent = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({ total: 5, tested: 1, untested: 4 }),
    completedWithEvidence: 0,
    observationCount: 8,
    toolsUsed: ["nmap", "curl", "cyber_cve"],
  });
  assert.ok(
    !cveSilent.some((d) => d.text.includes("CVE CHECK")),
    "a CVE lookup silences the CVE nudge",
  );

  // trivy also silences it.
  const trivySilent = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({ total: 5, tested: 1, untested: 4 }),
    completedWithEvidence: 0,
    observationCount: 8,
    toolsUsed: ["nmap", "trivy"],
  });
  assert.ok(
    !trivySilent.some((d) => d.text.includes("CVE CHECK")),
    "trivy also silences the CVE nudge",
  );

  // No recon tools = no nudge even without CVE lookup.
  const noRecon = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({ total: 5, tested: 1, untested: 4 }),
    completedWithEvidence: 0,
    observationCount: 8,
    toolsUsed: ["sqlmap", "cyber_tasks"],
  });
  assert.ok(
    !noRecon.some((d) => d.text.includes("CVE CHECK")),
    "no recon tools means no CVE nudge",
  );

  // --- Data flow analysis nudge --------------------------------------------

  const flowD = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({
      total: 5, tested: 1, untested: 4,
      surfaces: Array.from({ length: 5 }, (_, i) => ({
        id: `s${i}`, label: `S${i}`,
        state: i < 1 ? "tested" : "untested",
        evidence: i < 1 ? ["o1"] : [],
      })),
    }),
    completedWithEvidence: 0,
    observationCount: 12,
  });
  assert.ok(
    flowD.some((d) => d.text.includes("DATA FLOW")),
    "many observations with no flow hypothesis triggers the data flow nudge",
  );

  // A hypothesis mentioning 'sink' or 'parameter' silences the nudge.
  const flowSilent = directives({
    hypotheses: [mkH("H1", "testing", { text: "parameter q reaches SQL sink" })],
    stagnation: [],
    coverage: mkCov({
      total: 5, tested: 1, untested: 4,
      surfaces: Array.from({ length: 5 }, (_, i) => ({
        id: `s${i}`, label: `S${i}`,
        state: i < 1 ? "tested" : "untested",
        evidence: i < 1 ? ["o1"] : [],
      })),
    }),
    completedWithEvidence: 0,
    observationCount: 12,
  });
  assert.ok(
    !flowSilent.some((d) => d.text.includes("DATA FLOW")),
    "a flow hypothesis silences the data flow nudge",
  );

  // --- addressedPct: a blocked surface is addressed ------------------------

  assert.equal(addressedPct({ total: 0, tested: 0, blocked: 0 }), null, "no surface means no percentage");
  assert.equal(addressedPct({ total: 10, tested: 3, blocked: 4 }), 70, "tested plus blocked is addressed");
  assert.equal(addressedPct({ total: 10, tested: 0, blocked: 10 }), 100, "all blocked with a reason is fully addressed");
  assert.equal(CONCLUSION_THRESHOLD, 60, "the conclusion threshold is 60%");

  // Blocked-with-reason surfaces lift the guard even when few are tested.
  const blockedAddressed = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({
      total: 10,
      tested: 3,
      blocked: 4,
      untested: 3,
      surfaces: Array.from({ length: 10 }, (_, i) => ({
        id: `s${i}`,
        label: `S${i}`,
        state: i < 3 ? "tested" : i < 7 ? "blocked" : "untested",
        evidence: i < 3 ? ["o1"] : [],
        ...(i >= 3 && i < 7 ? { reason: "out of scope" } : {}),
      })),
    }),
    completedWithEvidence: 2,
    observationCount: 20,
  });
  assert.ok(
    !blockedAddressed.some((d) => d.text.includes("PREMATURE CONCLUSION")),
    "70% addressed (tested+blocked) does not trigger the premature guard",
  );

  // --- closingGate: hard blockers from the investigation -------------------

  const mkCapsule = (investigation, mission) => ({
    scope: "project-test",
    sessionID: "ses_test",
    tasks: [],
    open: 0,
    blocked: 0,
    observations: [],
    ...(mission ? { mission } : {}),
    ...(investigation ? { investigation } : {}),
  });

  // Untouched declared surfaces block a conclusion.
  const untestedGate = closingGate(
    mkCapsule({ untested: 3, staleHypotheses: 0, coveragePct: 40 }),
  );
  assert.match(untestedGate, /3 declared surface\(s\) never tested nor blocked/, "untested surfaces block the gate");
  assert.match(untestedGate, /under the 60% conclusion threshold/, "low coverage blocks the gate");

  // Stale hypotheses no longer block the gate — they are advisory.
  const staleGate = closingGate(
    mkCapsule({ untested: 0, staleHypotheses: 2, coveragePct: 100 }),
  );
  assert.equal(staleGate, "", "stale hypotheses do not block the gate");

  // Fully addressed coverage with no stale hypothesis: the gate is silent.
  const resolvedGate = closingGate(
    mkCapsule({ untested: 0, staleHypotheses: 0, coveragePct: 100 }),
  );
  assert.equal(resolvedGate, "", "a fully addressed investigation does not block the gate");

  // Nothing declared: no coverage blocker (cannot force declaration here).
  const noneGate = closingGate(
    mkCapsule({ untested: 0, staleHypotheses: 0, coveragePct: null }),
  );
  assert.equal(noneGate, "", "no declared surface means no coverage blocker");

  // A closed engagement is over by decision: it owes no investigation block.
  const closedGate = closingGate(
    mkCapsule(
      { untested: 5, staleHypotheses: 3, coveragePct: 10 },
      { id: "m1", title: "t", boundaries: "b", state: "CLOSED", stages: [] },
    ),
  );
  assert.ok(
    !/declared surface|left stale|conclusion threshold/.test(closedGate),
    "a closed engagement owes no investigation blocker",
  );

  // Wave 3 audit (#21): CLOSED mission skips tasks, cleanups, and reports while still flagging owned processes/approvals.
  const closedFullGate = closingGate({
    scope: "project-test",
    sessionID: "ses_test",
    tasks: [{ id: "t-open", title: "Open step", status: "pending" }],
    open: 1,
    blocked: 0,
    observations: [],
    findings: [{ id: "f1", title: "f", severity: "low", status: "unverified" }],
    mission: { id: "m-closed", title: "Closed", boundaries: "b", state: "CLOSED", stages: [{ id: "recon", state: "PENDING" }] },
    investigation: { untested: 2, staleHypotheses: 0, coveragePct: 0 },
    workflow: {
      reports: [{ id: "rep-1", version: 1, reviewed: false }],
      restitutions: [],
      cleanup: [{ id: "c-1", status: "running" }],
      capitalizations: [],
    },
  });
  assert.equal(closedFullGate, "", "CLOSED mission suppresses task, cleanup, report, finding, and coverage blockers");

  const closedLiveProcGate = closingGate({
    scope: "project-test",
    sessionID: "ses_test",
    tasks: [],
    open: 0,
    blocked: 0,
    observations: [],
    mission: { id: "m-closed", title: "Closed", boundaries: "b", state: "CLOSED", stages: [] },
    processes: [{ id: "p-live", command: "sleep 10", status: "running" }],
    approvals: [{ id: "a-1", action: "deploy", justification: "test" }],
  });
  assert.match(closedLiveProcGate, /command\(s\) still owned/, "negative control: CLOSED mission still blocks on running host process");
  assert.match(closedLiveProcGate, /action\(s\) wait for the operator/, "negative control: CLOSED mission still blocks on pending approval");

  // --- investigationBlock --------------------------------------------------

  assert.equal(investigationBlock([]), "", "no directive means no block");
  const block = investigationBlock([
    { priority: "mandatory", text: "Stop looping." },
    { priority: "recommended", text: "Consider XSS." },
  ]);
  assert.ok(block.startsWith(INVESTIGATION_MARKER), "the block carries its marker");
  assert.ok(block.includes("[MANDATORY] Stop looping."), "mandatory directives are labelled");
  assert.ok(block.includes("[RECOMMENDED] Consider XSS."), "recommended directives are labelled");
  assert.ok(
    block.indexOf("[MANDATORY]") < block.indexOf("[RECOMMENDED]"),
    "mandatory directives precede recommended ones",
  );

  // --- surfacesFromTasks: coverage from the task tree -----------------------

  const tasks = [
    { id: "t1", title: "Recon", status: "completed", evidence: ["obs-1"] },
    { id: "t2", title: "Auth", status: "blocked", reason: "no creds" },
    { id: "t3", title: "SQLi", status: "in-progress" },
    { id: "t4", title: "XSS", status: "pending" },
    { id: "t5", title: "sub-step", status: "pending", parentId: "t4" },
  ];
  const surfaces = surfacesFromTasks(tasks);
  assert.equal(surfaces.length, 4, "only root tasks become surfaces");
  assert.equal(surfaces.find((s) => s.id === "t1").state, "tested", "completed with evidence is tested");
  assert.equal(surfaces.find((s) => s.id === "t2").state, "blocked", "blocked is blocked");
  assert.equal(surfaces.find((s) => s.id === "t3").state, "in-progress", "in-progress is in-progress");
  assert.equal(surfaces.find((s) => s.id === "t4").state, "untested", "pending is untested");

  const tCov = taskCoverageSummary(tasks);
  assert.equal(tCov.total, 4, "task coverage counts root branches");
  assert.equal(tCov.tested, 1, "task coverage tested from evidence");
  assert.equal(tCov.blocked, 1, "task coverage blocked from status");
  assert.equal(tCov.inProgress, 1, "task coverage in-progress");
  assert.equal(tCov.untested, 1, "task coverage untested from pending");

  // A completed task without evidence is untested — not proven.
  const unproven = surfacesFromTasks([
    { id: "t1", title: "Done", status: "completed" },
  ]);
  assert.equal(unproven[0].state, "untested", "a completion without evidence is untested");

  // --- InvestigationStore persistence --------------------------------------

  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "harness-investigation-"));
  const store = new InvestigationStore(ws);
  const scope = "project-test000000000000000000";

  const ph = store.proposeHypothesis(scope, "IDOR on /api/user", "H-IDOR");
  assert.equal(ph.state, "proposed", "the store proposes a hypothesis");
  assert.equal(store.hypotheses(scope).length, 1, "the hypothesis is persisted");

  store.testHypothesis(scope, "H-IDOR");
  store.evidenceHypothesis(scope, "H-IDOR", "obs-9", "hash-claim");
  assert.equal(
    store.hypotheses(scope).find((x) => x.id === "H-IDOR").state,
    "testing",
    "evidence without a control does not confirm through the store",
  );
  store.controlHypothesis(scope, "H-IDOR", "obs-10", "hash-benign");
  assert.equal(
    store.hypotheses(scope).find((x) => x.id === "H-IDOR").state,
    "confirmed",
    "reproduction plus a distinct control confirms through the store",
  );

  store.proposeHypothesis(scope, "open redirect", "H-REDIR");
  store.refuteHypothesis(scope, "H-REDIR", "obs-neg");
  assert.equal(
    store.hypotheses(scope).find((x) => x.id === "H-REDIR").state,
    "refuted",
    "refutation persists",
  );

  store.addSurface(scope, "auth", "Authentication");
  store.addSurface(scope, "idor", "IDOR");
  store.startSurface(scope, "auth");
  store.completeSurface(scope, "auth", ["obs-9"]);
  store.blockSurface(scope, "idor", "needs second account");
  const cov = store.coverageSummary(scope);
  assert.equal(cov.total, 2, "surfaces persist");
  assert.equal(cov.tested, 1, "a completed surface is tested");
  assert.equal(cov.blocked, 1, "a blocked surface keeps its reason");

  // A fresh store instance reads the same file: resume finds the state.
  const store2 = new InvestigationStore(ws);
  assert.equal(store2.hypotheses(scope).length, 2, "a resumed store reads hypotheses");
  assert.equal(store2.coverageSummary(scope).total, 2, "a resumed store reads coverage");

  assert.throws(
    () => store.completeSurface(scope, "idor", []),
    /at least one/,
    "the store refuses a tested surface without evidence",
  );

  // --- assembleInvestigation -----------------------------------------------

  const nowMs = Date.parse("2024-01-01T01:00:00Z");
  const loopObs = Array.from({ length: 5 }, (_, i) => ({
    tool: "nmap",
    hash: `h${i}`,
    success: true,
    timestamp: new Date(nowMs - (5 - i) * 1000).toISOString(),
  }));
  const assembled = assembleInvestigation({
    observations: loopObs,
    tasks: [
      { status: "in-progress", updatedAt: new Date(nowMs - 20 * 60 * 1000).toISOString() },
    ],
    hypotheses: [],
    coverage: mkCov({ total: 4, tested: 1, untested: 3 }),
    nowMs,
  });
  assert.equal(assembled.observationCount, 5, "assembly counts observations");
  assert.ok(
    assembled.stagnation.some((s) => s.kind === "tool-loop"),
    "assembly detects the loop from the observation stream",
  );
  const assembledDirectives = directives(assembled);
  assert.ok(
    assembledDirectives.some((d) => d.priority === "mandatory"),
    "the assembled state produces a mandatory directive",
  );

  // A healthy stream assembles to silence.
  const healthyObs = [
    { tool: "nmap", hash: "a", success: true, timestamp: new Date(nowMs - 3000).toISOString() },
    { tool: "curl", hash: "b", success: true, timestamp: new Date(nowMs - 2000).toISOString() },
    { tool: "sqlmap", hash: "c", success: true, timestamp: new Date(nowMs - 1000).toISOString() },
  ];
  const healthyAssembled = assembleInvestigation({
    observations: healthyObs,
    tasks: [{ status: "completed", evidence: ["o1"], updatedAt: new Date(nowMs - 1000).toISOString() }],
    hypotheses: [mkH("H1", "testing")],
    coverage: mkCov({ total: 10, tested: 8, inProgress: 2 }),
    nowMs,
  });
  const healthyDirectives = directives(healthyAssembled);
  const healthyNonGauntlet = healthyDirectives.filter(
    (d) => !d.text.startsWith("COUNTER-LOGIC PROTOCOL"),
  );
  assert.deepEqual(
    healthyNonGauntlet,
    [],
    "a healthy assembled state stays silent (except the permanent gauntlet)",
  );
  assert.ok(
    healthyDirectives.some((d) => d.text.startsWith("COUNTER-LOGIC PROTOCOL")),
    "the gauntlet fires even on a healthy assembled state",
  );

  // Empty coverage tree with observations emits recommended TASK TREE nudge; populated tree does not.
  const emptyTreeD = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov(),
    completedWithEvidence: 0,
    observationCount: 4,
  });
  assert.ok(
    emptyTreeD.some((d) => d.priority === "recommended" && d.text.includes("TASK TREE:")),
    "observations without a task tree nudge seeding cyber_tasks",
  );
  const seededTreeD = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({ total: 2, tested: 0, untested: 2 }),
    completedWithEvidence: 0,
    observationCount: 4,
  });
  assert.ok(
    !seededTreeD.some((d) => d.text.includes("TASK TREE:")),
    "seeded task tree silences the TASK TREE nudge",
  );
  const openSyncD = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({ total: 2, tested: 0, untested: 2 }),
    completedWithEvidence: 0,
    observationCount: 6,
  });
  assert.ok(
    openSyncD.some((d) => d.priority === "recommended" && d.text.includes("TASK TREE SYNC:")),
    "open seeded task tree with >= 5 observations fires TASK TREE SYNC",
  );

  // cyber_process exploit failures trigger BACKTRACK
  const procFailObs = [1, 2, 3].map((i) => ({
    tool: "cyber_process",
    hash: `pf${i}`,
    success: false,
    timestamp: new Date(nowMs - (4 - i) * 1000).toISOString(),
    input: { action: "run", argv: ["sqlmap", "-u", `https://example.test/${i}`] },
  }));
  const procAssembled = assembleInvestigation({
    observations: procFailObs,
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  assert.equal(procAssembled.consecutiveExploitFailures, 3, "cyber_process exploit argv counts toward exploit failure streak");
  assert.ok(
    directives(procAssembled).some((d) => d.text.includes("BACKTRACK")),
    "3 consecutive cyber_process sqlmap failures trigger BACKTRACK",
  );

  const mcpFailObs = [1, 2, 3].map((i) => ({
    tool: "burpsuite_intruder_start_attack",
    hash: `mf${i}`,
    success: false,
    timestamp: new Date(nowMs - (4 - i) * 1000).toISOString(),
  }));
  const mcpAssembled = assembleInvestigation({
    observations: mcpFailObs,
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  assert.equal(mcpAssembled.consecutiveExploitFailures, 3, "Burp MCP intruder failures count toward exploit failure streak");

  // Burp / Chrome DevTools MCP underscore tool names count as HTTP tools for DATA FLOW
  const mcpFlowD = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({ total: 3, tested: 1, untested: 2 }),
    completedWithEvidence: 0,
    observationCount: 12,
    toolsUsed: ["burpsuite_repeater_send_request", "chrome-devtools_navigate_page"],
  });
  assert.ok(
    mcpFlowD.some((d) => d.text.includes("DATA FLOW")),
    "burpsuite_* and chrome-devtools_* trigger DATA FLOW nudge",
  );

  // mergedCoverageSummary combines explicit surfaces and open task-tree branches without hiding gaps
  const merged = mergedCoverageSummary(
    mkCov({
      total: 1,
      tested: 1,
      untested: 0,
      surfaces: [{ id: "auth", label: "Authentication", state: "tested", evidence: ["o1"] }],
    }),
    [
      { id: "t-dup", title: "Authentication", status: "pending" },
      { id: "t-open", title: "SQL Injection", status: "pending" },
    ],
  );
  assert.equal(merged.total, 2, "merged coverage combines explicit surfaces and task branches and deduplicates matching labels");
  assert.equal(merged.tested, 1, "merged coverage preserves tested explicit surface");
  assert.equal(merged.untested, 1, "merged coverage exposes open task branch instead of hiding it behind explicit coverage");

  // Wave 3.9 regressions: stale stays stale across ticks, assembleInvestigation uses rawHash, __proto__ guarded
  const staleHt = new HypothesisTracker();
  const hStaleFix = staleHt.propose("H-no-heal", "Session fixation", "2026-01-01T00:00:00.000Z");
  staleHt.tick(Date.parse("2026-01-01T00:35:00.000Z"));
  staleHt.tick(Date.parse("2026-01-01T00:36:00.000Z"));
  assert.equal(
    staleHt.list().find((x) => x.id === hStaleFix.id)?.state,
    "stale",
    "stale hypothesis stays stale on follow-up tick instead of self-healing to testing",
  );
  assert.throws(
    () => staleHt.addControl("H-no-heal", "__proto__", "2026-01-01T00:37:00.000Z", "fp-1"),
    /Invalid observation id/,
    "__proto__ is rejected as observation id",
  );
  assert.throws(
    () => staleHt.refute("H-no-heal", "", "2026-01-01T00:37:00.000Z"),
    /Invalid observation id/,
    "empty observation id is rejected in refute()",
  );
  assert.equal(
    canConfirmHypothesis({
      id: "H-proto",
      text: "Proto",
      state: "testing",
      evidence: ["__proto__"],
      control: ["obs-c"],
      outputs: { "obs-c": "same" },
      counterEvidence: [],
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    }),
    false,
    "__proto__ inherited Object.prototype property cannot satisfy canConfirmHypothesis",
  );
  const repeatAssembled = assembleInvestigation({
    observations: [1, 2, 3].map((i) => ({
      tool: "shell",
      hash: `unique-obs-hash-${i}`,
      rawHash: "identical-output-digest",
      success: true,
      timestamp: new Date(nowMs - (4 - i) * 1000).toISOString(),
    })),
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  assert.ok(
    repeatAssembled.stagnation.some((s) => s.kind === "output-repeat"),
    "assembleInvestigation feeds rawHash to output-repeat stagnation detector",
  );

  // Wave 1 audit: InvestigationStore isolates hypotheses & surfaces per missionId.
  store.addSurface(scope, "auth", "Mission A Auth", "mission-a");
  store.proposeHypothesis(scope, "Mission A SQLi", "hyp-a", "mission-a");
  assert.equal(store.hypotheses(scope, "mission-b").length, 0, "mission-b sees no hypotheses from mission-a");
  assert.equal(store.coverageSummary(scope, "mission-b").total, 0, "mission-b sees no surfaces from mission-a");
  store.addSurface(scope, "auth", "Mission B Auth", "mission-b");
  store.completeSurface(scope, "auth", ["obs-b1"], "mission-b");
  const covA = store.coverageSummary(scope, "mission-a");
  const covB = store.coverageSummary(scope, "mission-b");
  assert.equal(covA.untested, 1, "mission-a retains its own untested surface");
  assert.equal(covB.tested, 1, "mission-b tracks its own completed surface independently");
  assert.equal(covB.untested, 0, "mission-b has no untested leak from mission-a");
  assert.throws(
    () => store.coverageSummary(scope, "../escape"),
    /Invalid investigation mission id/,
    "path-traversal mission ids are rejected",
  );

  // Lot A regressions: async cyber_process launch vs read failure, wrapper unwrapping,
  // platform findings driving DEEPEN/post-exploit, subtask vectors, and escalation boundaries.
  const asyncLaunchObs = [1, 2, 3].map((i) => ({
    tool: "cyber_process",
    hash: `run-${i}`,
    success: false,
    timestamp: new Date(nowMs - (4 - i) * 1000).toISOString(),
    input: { action: "run", argv: ["sqlmap", "-u", `https://example.test/${i}`] },
    output: JSON.stringify({ id: `p-${i}`, status: "running", command: `sqlmap -u https://example.test/${i}` }),
  }));
  const asyncAssembled = assembleInvestigation({
    observations: asyncLaunchObs,
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  assert.equal(
    asyncAssembled.consecutiveExploitFailures,
    0,
    "concurrent async cyber_process action=run launches do not falsely count as exploit failures",
  );

  const readFailObs = [1, 2, 3].map((i) => ({
    tool: "cyber_process",
    hash: `rf-${i}`,
    success: false,
    timestamp: new Date(nowMs - (4 - i) * 1000).toISOString(),
    input: { action: "read", id: `p-${i}` },
    output: JSON.stringify({
      id: `p-${i}`,
      status: "failed",
      exitCode: 1,
      command: `proxychains4 -q sqlmap -u https://example.test/${i}`,
    }),
  }));
  const readFailAssembled = assembleInvestigation({
    observations: readFailObs,
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  assert.equal(
    readFailAssembled.consecutiveExploitFailures,
    3,
    "terminal cyber_process action=read exploit failures unwrap proxychains4 and count toward backtrack",
  );
  assert.ok(readFailAssembled.toolsUsed.includes("sqlmap"), "unwrapped binary sqlmap recorded in toolsUsed");

  // Platform findings drive DEEPEN even with cov.untested === 0 and trigger CROSS-REFERENCE / post-exploit
  const findingOnlyAssembled = assembleInvestigation({
    observations: [
      { tool: "httpx", hash: "o1", success: true, timestamp: new Date(nowMs - 3000).toISOString() },
      { tool: "ssh-mcp_ssh_exec", hash: "o2", success: true, timestamp: new Date(nowMs - 2000).toISOString() },
    ],
    tasks: [
      { title: "Root Web", status: "completed", evidence: ["o1"], updatedAt: new Date(nowMs - 1000).toISOString() },
      { title: "Test Payment TOCTOU", parentId: "root-1", status: "pending", updatedAt: new Date(nowMs - 1000).toISOString() },
    ],
    hypotheses: [],
    findings: [
      { id: "f1", title: "Reflected XSS in profile search", severity: "high", status: "draft" },
      { id: "f2", title: "SSTI in Jinja2 invoice template", severity: "critical", status: "draft" },
    ],
    coverage: mkCov({ total: 1, tested: 1, untested: 0 }),
    nowMs,
  });
  const findingDirs = directives(findingOnlyAssembled);
  assert.ok(
    findingDirs.some((d) => d.text.includes("DEEPEN:") && d.text.includes("2 confirmed")),
    "platform findings drive DEEPEN even when hypotheses are empty and untested === 0",
  );
  assert.ok(
    findingDirs.some((d) => d.text.includes("CROSS-REFERENCE:")),
    "multiple platform findings trigger CROSS-REFERENCE",
  );
  assert.ok(
    findingOnlyAssembled.subtaskLabels.includes("Test Payment TOCTOU"),
    "open child task titles are collected into subtaskLabels without inflating root coverage",
  );

  // Word-boundary negative controls on escalationFor()
  assert.equal(inv.escalationFor("Source code review of utility"), null, "'source' does not false-match 'rce'");
  assert.equal(inv.escalationFor("E-commerce catalog timeout"), null, "'commerce' does not false-match 'rce'");
  assert.equal(inv.escalationFor("Author biography spelling"), null, "'author' does not false-match 'auth'");
  assert.ok(inv.escalationFor("SSTI in Jinja2 template")?.paths.some((p) => /sandbox/i.test(p)), "SSTI gets specific escalation path");
  assert.ok(inv.escalationFor("ADCS ESC8 NTLM relay")?.skills.includes("harness-ad-enum"), "ADCS gets harness-ad-enum");
  assert.ok(inv.escalationFor("JWT alg none forge")?.skills.includes("harness-jwt"), "JWT gets harness-jwt");

  // Follow-up audit regressions: real publicProcess action=run output omits `status`,
  // disproven/duplicate findings are excluded from DEEPEN/confirmedFindingsCount,
  // and single-quoted paths with spaces remain intact.
  const realLaunchObs = [1, 2, 3].map((i) => ({
    tool: "cyber_process",
    hash: `pubrun-${i}`,
    success: false,
    timestamp: new Date(nowMs - (4 - i) * 1000).toISOString(),
    input: { action: "run", argv: ["sqlmap", "-u", `https://example.test/${i}`] },
    output: JSON.stringify({
      id: `proc-${i}`,
      pid: 1000 + i,
      command: `'sqlmap' '-u' 'https://example.test/${i}'`,
      startedAt: new Date(nowMs).toISOString(),
      trace: `/tmp/proc-${i}.log`,
    }),
  }));
  const realLaunchState = assembleInvestigation({
    observations: realLaunchObs,
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  assert.equal(
    realLaunchState.consecutiveExploitFailures,
    0,
    "real publicProcess action=run output (id+pid without status) does not trigger BACKTRACK",
  );

  const disprovenState = assembleInvestigation({
    observations: [{ tool: "httpx", hash: "o1", success: true, timestamp: new Date(nowMs).toISOString() }],
    tasks: [],
    hypotheses: [],
    findings: [
      { id: "f1", title: "SQLi", severity: "high", status: "disproven" },
      { id: "f2", title: "XSS", severity: "high", status: "rejected" },
      { id: "f3", title: "SSRF", severity: "high", status: "duplicate" },
    ],
    coverage: mkCov({ total: 1, tested: 1, untested: 0 }),
    nowMs,
  });
  assert.equal(disprovenState.confirmedFindingsCount ?? 0, 0, "disproven/rejected/duplicate findings excluded");
  assert.ok(!directives(disprovenState).some((d) => d.text.includes("DEEPEN:")), "disproven findings do not trigger DEEPEN");

  const spacedPocFail = [1, 2, 3].map((i) => ({
    tool: "cyber_process",
    hash: `sp-${i}`,
    success: false,
    timestamp: new Date(nowMs - (4 - i) * 1000).toISOString(),
    input: { action: "read", id: `p-${i}` },
    output: JSON.stringify({ status: "failed", exitCode: 1, command: "'python3' '/tmp/my dir/pocs/my poc.py'" }),
  }));
  const spacedState = assembleInvestigation({
    observations: spacedPocFail,
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  assert.equal(spacedState.consecutiveExploitFailures, 3, "quoted path with spaces counts toward failed PoC streak");
  assert.ok(spacedState.toolsUsed.includes("poc-script"), "quoted path with spaces resolves to poc-script");

  // Code Mode execute sandbox extracts real tools.<ns>.<tool>() and tools.cyber_*() calls
  const sandboxState = assembleInvestigation({
    observations: [
      {
        tool: "execute",
        hash: "exec-1",
        success: true,
        timestamp: new Date(nowMs - 4000).toISOString(),
        input: {
          code: [
            '// fake comment tools.burpsuite.intruder_start_attack()',
            'const hint = "tools.maltego.osint_run_pipeline()";',
            'await tools["chrome-devtools"].navigate_page({ url: "https://example.test" });',
            'await tools.burpsuite.repeater_send_request({ host: "example.test", port: 443 });',
            'await tools.cyber_cve({ action: "lookup", ecosystem: "npm", package: "next" });',
          ].join("\n"),
        },
      },
      {
        tool: "execute",
        hash: "exec-2",
        success: true,
        timestamp: new Date(nowMs - 3000).toISOString(),
        input: {
          code: 'await tools["ssh-mcp"].ssh_exec({ host: "10.0.0.5", command: "id" });',
        },
      },
    ],
    tasks: [],
    hypotheses: [],
    coverage: mkCov({ total: 1, tested: 0, untested: 1 }),
    nowMs,
  });
  assert.ok(sandboxState.toolsUsed.includes("burpsuite.repeater_send_request"), "execute sandbox extracts burpsuite.repeater_send_request");
  assert.ok(sandboxState.toolsUsed.includes("chrome-devtools.navigate_page"), "execute sandbox extracts hyphenated chrome-devtools.navigate_page");
  assert.ok(sandboxState.toolsUsed.includes("ssh-mcp.ssh_exec"), "execute sandbox extracts hyphenated ssh-mcp.ssh_exec");
  assert.ok(sandboxState.toolsUsed.includes("cyber_cve"), "execute sandbox extracts tools.cyber_cve()");
  assert.equal(sandboxState.toolsUsed.includes("burpsuite.intruder_start_attack"), false, "commented MCP calls inside execute are ignored");
  assert.equal(sandboxState.toolsUsed.includes("maltego.osint_run_pipeline"), false, "string-literal MCP calls inside execute are ignored");
  const sandboxPhaseInput = {
    toolsUsed: sandboxState.toolsUsed,
    recentTools: sandboxState.recentTools,
    observationCount: sandboxState.observationCount,
    surfacesTotal: sandboxState.coverage.total,
    surfacesTested: sandboxState.coverage.tested,
    surfacesUntested: sandboxState.coverage.untested,
    surfacesInProgress: sandboxState.coverage.inProgress,
    confirmedFindings: sandboxState.confirmedFindingsCount ?? 0,
    consecutiveExploitFailures: sandboxState.consecutiveExploitFailures ?? 0,
  };
  assert.equal(
    detectPhase(sandboxPhaseInput),
    "exploit",
    "extracted burpsuite.repeater_send_request drives detectPhase to exploit",
  );
  assert.equal(
    detectPhase({ ...sandboxPhaseInput, confirmedFindings: 1 }),
    "post-exploit",
    "extracted ssh-mcp.ssh_exec drives detectPhase to post-exploit with confirmed findings",
  );

  const execDirs = directives(
    assembleInvestigation({
      observations: Array.from({ length: 6 }, (_, i) => ({
        tool: "execute",
        hash: `ex-cve-${i}`,
        success: true,
        timestamp: new Date(nowMs - (7 - i) * 1000).toISOString(),
        input: {
          code: i === 0
            ? 'await tools.maltego.osint_domain_to_dns({ domain: "example.test" });'
            : 'await tools.cyber_cve({ action: "search", query: "nginx" });',
        },
      })),
      tasks: [],
      hypotheses: [],
      coverage: mkCov({ total: 1, tested: 0, untested: 1 }),
      nowMs,
    }),
  );
  assert.equal(
    execDirs.some((d) => d.text.includes("CVE CHECK:")),
    false,
    "tools.cyber_cve() called inside execute suppresses redundant CVE CHECK nudge",
  );

  // Regex literals with quotes, template ${...} interpolations, search() MCP tools, CLI calls inside execute,
  // chained `cd /tmp && sqlmap`, `curl -o pocs/fake.py`, and `prune` bookkeeping.
  const advState = assembleInvestigation({
    observations: [
      {
        tool: "execute",
        hash: "exec-adv-1",
        success: true,
        timestamp: new Date(nowMs - 4000).toISOString(),
        input: {
          code: [
            'const re = /"/;',
            'const s = `prefix ${await tools.burpsuite.repeater_send_request({ host: "x" })} suffix`;',
            'await tools.github.search({ q: "leak" });',
            'await tools.bash({ command: "nmap -sV 10.0.0.1" });',
          ].join("\n"),
        },
      },
      {
        tool: "bash",
        hash: "bash-chain-1",
        success: true,
        timestamp: new Date(nowMs - 3000).toISOString(),
        input: { command: "cd /tmp && sqlmap -u https://example.test --batch" },
      },
      {
        tool: "bash",
        hash: "bash-curl-1",
        success: true,
        timestamp: new Date(nowMs - 2000).toISOString(),
        input: { command: "curl -o pocs/fake.py https://example.test/x" },
      },
      {
        tool: "cyber_process",
        hash: "proc-prune",
        success: false,
        timestamp: new Date(nowMs - 1000).toISOString(),
        input: { action: "prune" },
        output: JSON.stringify({ archived: [], kept: [] }),
      },
    ],
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  assert.ok(advState.toolsUsed.includes("burpsuite.repeater_send_request"), "execute scanner survives /\"/ regex and template ${...}");
  assert.ok(advState.toolsUsed.includes("github.search"), "execute scanner keeps MCP tools literally named search()");
  assert.ok(advState.toolsUsed.includes("nmap"), "execute scanner extracts CLI binary from tools.bash");
  assert.ok(advState.toolsUsed.includes("sqlmap"), "chained cd /tmp && sqlmap unwraps to sqlmap");
  assert.equal(advState.toolsUsed.includes("poc-script"), false, "curl -o pocs/fake.py is not classified as poc-script");
  assert.equal(advState.recentTools.includes("cyber_process"), false, "cyber_process prune is ignored as non-terminal bookkeeping");

  // Single-root profile container maps child axes as surfaces rather than stalling at 0/1 (0%).
  const profileTasks = [
    { id: "root-web", title: "Web and API deep engagement coverage", status: "pending" },
    { id: "c1", parentId: "root-web", title: "Recon", status: "completed", evidence: ["obs-1"] },
    { id: "c2", parentId: "root-web", title: "SQLi", status: "blocked", reason: "No SQL backend" },
    { id: "c3", parentId: "root-web", title: "XSS", status: "pending" },
  ];
  const profileCov = taskCoverageSummary(profileTasks);
  assert.equal(profileCov.total, 3, "single-root container profile tracks child axes as surfaces");
  assert.equal(profileCov.tested, 1, "completed child with evidence increments tested");
  assert.equal(profileCov.blocked, 1, "blocked child increments blocked");
  assert.equal(profileCov.untested, 1, "pending child stays untested");
  assert.equal(addressedPct(profileCov), 67, "single-root profile reaches 67% once 2/3 children are addressed");

  // TASK TREE SYNC still fires (and escalates to mandatory at 12+ obs) even when stagnation is non-empty.
  const stalledSyncD = directives({
    hypotheses: [],
    stagnation: [{ kind: "no-progress", detail: "16 tasks open", severity: "critical" }],
    coverage: mkCov({ total: 15, tested: 0, untested: 15 }),
    completedWithEvidence: 0,
    observationCount: 18,
  });
  assert.ok(
    stalledSyncD.some((d) => d.priority === "mandatory" && d.text.includes("TASK TREE SYNC:")),
    "TASK TREE SYNC escalates to mandatory and is not silenced by stagnation",
  );

  // SHALLOW TESTING triggers before 100% coverage when 3+ axes have only 1 observation each.
  const partialShallowD = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({
      total: 6,
      tested: 3,
      untested: 3,
      surfaces: [
        { id: "a", label: "CORS", state: "tested", evidence: ["o1"] },
        { id: "b", label: "Headers", state: "tested", evidence: ["o2"] },
        { id: "c", label: "Session", state: "tested", evidence: ["o3"] },
        { id: "d", label: "SQLi", state: "untested", evidence: [] },
        { id: "e", label: "IDOR", state: "untested", evidence: [] },
        { id: "f", label: "SSRF", state: "untested", evidence: [] },
      ],
    }),
    completedWithEvidence: 3,
    observationCount: 16,
  });
  assert.ok(
    partialShallowD.some((d) => d.text.includes("SHALLOW TESTING:")),
    "SHALLOW TESTING fires before 100% coverage when 3+ surfaces are rubber-stamped with 1 observation",
  );

  // ENTITY INVENTORY, DEEP COVERAGE / TOOL BREADTH, and STAGE SYNC directives.
  const shallowCurlD = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({ total: 5, tested: 0, untested: 5 }),
    completedWithEvidence: 0,
    observationCount: 30,
    toolsUsed: ["curl", "shell"],
    entityCount: 0,
    missionOpenStage: "recon",
    confirmedFindingsCount: 2,
    availableMcpServers: ["burpsuite", "playwright"],
  });
  assert.ok(
    shallowCurlD.some((d) => d.priority === "mandatory" && d.text.includes("ENTITY INVENTORY:")),
    "0 entities after 20+ observations emits mandatory ENTITY INVENTORY directive",
  );
  const breadthD = shallowCurlD.find((d) => d.text.includes("DEEP COVERAGE / TOOL BREADTH:"));
  assert.ok(breadthD && breadthD.priority === "mandatory", "curl/shell-only HTTP testing emits mandatory tool breadth directive");
  assert.ok(
    breadthD.text.includes("burpsuite") && breadthD.text.includes("playwright"),
    "tool breadth directive hints available active MCP servers",
  );
  assert.ok(
    shallowCurlD.some((d) => d.priority === "mandatory" && d.text.includes("STAGE SYNC:")),
    "open recon stage with findings emits mandatory STAGE SYNC directive",
  );

  const deepToolsD = directives({
    hypotheses: [],
    stagnation: [],
    coverage: mkCov({ total: 5, tested: 1, untested: 4 }),
    completedWithEvidence: 1,
    observationCount: 30,
    toolsUsed: ["curl", "burpsuite.repeater_send_request", "ffuf"],
    entityCount: 4,
    missionOpenStage: "validation",
  });
  assert.equal(
    deepToolsD.some((d) => d.text.includes("DEEP COVERAGE / TOOL BREADTH:")),
    false,
    "specialized enumerators and Burp MCP silence DEEP COVERAGE / TOOL BREADTH",
  );
  assert.equal(
    deepToolsD.some((d) => d.text.includes("ENTITY INVENTORY:")),
    false,
    "populated entityCount silences ENTITY INVENTORY",
  );
  assert.equal(
    deepToolsD.some((d) => d.text.includes("STAGE SYNC:")),
    false,
    "validation stage does not trigger recon STAGE SYNC",
  );

  // Multi-command bash -lc extraction + mission-wide persistent signals (CVE, Lab, Subdomain, Payment, XSS/SQLi)
  const chainedTools = inv.allToolNamesFromShellCommand(
    "cd /tmp; jq -r '.host' dnsx.json | sort -u > hosts.txt; wc -l hosts.txt; httpx -l hosts.txt -silent; naabu -list ips.txt",
  );
  assert.ok(chainedTools.includes("httpx"), "chained shell extraction captures httpx past jq/wc");
  assert.ok(chainedTools.includes("naabu"), "chained shell extraction captures naabu");
  assert.equal(chainedTools.includes("jq"), false, "shell noise helper jq is omitted");

  const wrappedBashTools = inv.allExecutedTools({
    tool: "cyber_process",
    input: {
      action: "run",
      argv: ["bash", "-lc", "cd /tmp && subfinder -d example.test -all && dnsx -l c.txt -resp"],
    },
  });
  assert.ok(
    wrappedBashTools.includes("subfinder") && wrappedBashTools.includes("dnsx"),
    "bash -lc wrapper recursively extracts subfinder and dnsx",
  );

  const surfaceObs = [];
  for (let i = 0; i < 14; i++) {
    surfaceObs.push({
      tool: "cyber_process",
      hash: `surf-${i}`,
      success: true,
      timestamp: new Date(nowMs - (20 - i) * 1000).toISOString(),
      input:
        i === 0
          ? { action: "run", argv: ["bash", "-lc", "subfinder -d example.test -all; httpx -l hosts.txt -tech-detect"] }
          : { action: "run", argv: ["curl", "-sS", `https://shop.example.test/api/v1/items?id=${i}`] },
      output:
        i === 0
          ? "Server: Apache/2.4.58\nWordPress 7.1.4\nKeycloak 24.6.1\nhttps://checkout.example.test/payment"
          : `{"url":"https://shop.example.test/api/v1/items?id=${i}","status":200}`,
    });
  }
  const surfaceState = assembleInvestigation({
    observations: surfaceObs,
    tasks: [
      { title: "Recon example.test", status: "completed", evidence: ["o1"], updatedAt: new Date(nowMs - 5000).toISOString() },
      { title: "Checkout and billing flow", status: "pending", updatedAt: new Date(nowMs - 4000).toISOString() },
    ],
    hypotheses: [],
    entities: [
      { type: "domain", key: "example.test", label: "Example apex" },
      { type: "host", key: "checkout.example.test", label: "Checkout portal" },
    ],
    missionBoundaries: ["*.example.test", "example.test"],
    coverage: mkCov({ total: 2, tested: 1, untested: 1 }),
    nowMs,
    missionOpenStage: "recon",
  });
  const surfaceDirs = directives(surfaceState);
  const cveDir = surfaceDirs.find((d) => d.text.includes("CVE CHECK:"));
  assert.ok(
    cveDir && cveDir.priority === "mandatory" && /WordPress 7\.1\.4|Keycloak 24\.6\.1|Apache 2\.4\.58/.test(cveDir.text),
    "detected versioned technologies trigger mandatory CVE CHECK naming components",
  );
  assert.ok(
    surfaceDirs.some((d) => d.priority === "mandatory" && d.text.includes("SUBDOMAIN COMPLETENESS:")),
    "single subdomain source on apex scope triggers mandatory SUBDOMAIN COMPLETENESS",
  );
  assert.ok(
    surfaceDirs.some((d) => d.text.includes("PAYMENT & WORKFLOW LOGIC:")),
    "detected payment/checkout surface triggers PAYMENT & WORKFLOW LOGIC directive",
  );
  assert.ok(
    surfaceDirs.some((d) => d.text.includes("INPUT VALIDATION COVERAGE:") && /XSS/.test(d.text) && /SQLi/.test(d.text)),
    "parameterized HTTP/API endpoints without XSS/SQLi probes trigger INPUT VALIDATION COVERAGE",
  );

  // Adding cyber_cve hit without verification triggers LAB & ADVISORY FOLLOW-UP, and clears checked tech
  const afterCveObs = [
    ...surfaceObs,
    {
      tool: "cyber_cve",
      hash: "cve-hit-1",
      success: true,
      timestamp: new Date(nowMs - 2000).toISOString(),
      input: { action: "search", technology: "Keycloak", version: "24.6.1" },
      output: JSON.stringify({
        query: "Keycloak",
        results: [{ id: "CVE-2024-8883", source: "nvd", summary: "Keycloak advisory" }],
      }),
    },
  ];
  const afterCveState = assembleInvestigation({
    observations: afterCveObs,
    tasks: [],
    hypotheses: [],
    coverage: mkCov({ total: 2, tested: 1, untested: 1 }),
    nowMs,
  });
  assert.equal(
    (afterCveState.detectedTechnologies || []).some((t) => /keycloak/i.test(t)),
    false,
    "queried technology is removed from unchecked detectedTechnologies",
  );
  assert.ok(
    directives(afterCveState).some(
      (d) => d.text.includes("LAB & ADVISORY FOLLOW-UP:") && d.text.includes("CVE-2024-8883"),
    ),
    "unverified CVE hit emits LAB & ADVISORY FOLLOW-UP directive",
  );

  // MISSING TOOL self-install directive fires on command-not-found and clears after install/success
  const missingToolObs = [
    {
      tool: "cyber_process",
      hash: "mt-1",
      success: false,
      timestamp: new Date(nowMs - 5000).toISOString(),
      input: { action: "read", id: "proc-mt-1" },
      output: JSON.stringify({
        status: "failed",
        exitCode: 127,
        trace: "bash: line 4: redis-cli: command not found\n",
      }),
    },
  ];
  const missingState = assembleInvestigation({
    observations: missingToolObs,
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  const missingDir = directives(missingState).find((d) => d.text.includes("MISSING TOOL:"));
  assert.ok(
    missingDir && missingDir.priority === "mandatory" && missingDir.text.includes("redis-cli"),
    "command-not-found failure emits mandatory MISSING TOOL directive for redis-cli",
  );

  const resolvedToolState = assembleInvestigation({
    observations: [
      ...missingToolObs,
      {
        tool: "cyber_toolbox",
        hash: "mt-2",
        success: true,
        timestamp: new Date(nowMs - 3000).toISOString(),
        input: { action: "ensure", name: "redis-cli" },
        output: JSON.stringify([{ name: "redis-cli", wasPresent: false, installed: true, method: "apt" }]),
      },
    ],
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  assert.equal(
    directives(resolvedToolState).some((d) => d.text.includes("MISSING TOOL:")),
    false,
    "MISSING TOOL directive clears once cyber_toolbox ensure installs the binary",
  );

  // SUBDOMAIN COMPLETENESS triggers even when 0 subdomain sources ran on a wildcard/apex scope
  const zeroSubObs = Array.from({ length: 12 }, (_, i) => ({
    tool: "playwright_browser_evaluate",
    hash: `zsub-${i}`,
    success: true,
    timestamp: new Date(nowMs - (15 - i) * 1000).toISOString(),
    input: { function: "() => location.href" },
    output: "https://www.example.test/app",
  }));
  const zeroSubState = assembleInvestigation({
    observations: zeroSubObs,
    tasks: [],
    hypotheses: [],
    missionBoundaries: ["*.example.test", "example.test"],
    coverage: mkCov(),
    nowMs,
    missionOpenStage: "recon",
  });
  const zeroSubDir = directives(zeroSubState).find((d) =>
    d.text.includes("SUBDOMAIN COMPLETENESS:"),
  );
  assert.ok(
    zeroSubDir && zeroSubDir.priority === "mandatory",
    "wildcard/apex mission with 0 subdomain sources still emits mandatory SUBDOMAIN COMPLETENESS",
  );

  // Router / appliance versions (e.g. RouterOS 7.16.1) trigger CVE CHECK with version reminder
  const routerObs = Array.from({ length: 10 }, (_, i) => ({
    tool: "cyber_process",
    hash: `rtr-${i}`,
    success: true,
    timestamp: new Date(nowMs - (12 - i) * 1000).toISOString(),
    input: { action: "read", id: `proc-rtr-${i}` },
    output:
      i === 0
        ? "SNMP sysDescr: RouterOS RB2011UiAS | MikroTik RouterOS 7.16.1 (stable)"
        : "probe ok",
  }));
  const routerState = assembleInvestigation({
    observations: routerObs,
    tasks: [],
    hypotheses: [],
    entities: [{ type: "technology", key: "RouterOS 7.16.1", label: "RouterOS 7.16.1" }],
    coverage: mkCov(),
    nowMs,
  });
  const routerCveDir = directives(routerState).find((d) => d.text.includes("CVE CHECK:"));
  assert.ok(
    routerCveDir && routerCveDir.priority === "mandatory" && routerCveDir.text.includes("RouterOS 7.16.1"),
    "router/appliance version RouterOS 7.16.1 triggers mandatory CVE CHECK naming exact version",
  );

  // Extended web/admin/app stack detection (phpMyAdmin 5.2.1, OnlyOffice 9.4.0)
  const adminStackObs = Array.from({ length: 8 }, (_, i) => ({
    tool: "curl",
    hash: `adm-${i}`,
    success: true,
    timestamp: new Date(nowMs - (10 - i) * 1000).toISOString(),
    input: { url: "https://app.example.test/" },
    output:
      i === 0
        ? "Server header: phpMyAdmin 5.2.1 | OnlyOffice 9.4.0"
        : "HTTP/1.1 200 OK",
  }));
  const adminStackState = assembleInvestigation({
    observations: adminStackObs,
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  const adminCveDir = directives(adminStackState).find((d) => d.text.includes("CVE CHECK:"));
  assert.ok(
    adminCveDir &&
      adminCveDir.priority === "mandatory" &&
      adminCveDir.text.includes("phpMyAdmin 5.2.1") &&
      adminCveDir.text.includes("OnlyOffice 9.4.0"),
    "phpMyAdmin 5.2.1 and OnlyOffice 9.4.0 trigger mandatory CVE CHECK naming exact versions",
  );

  // Multi-target tools with distinct targets do NOT trigger tool-loop; repeated identical target still triggers critical
  const distinctCveCalls = [
    { tool: "cyber_cve", outputHash: "c1", success: true, timestamp: ts, input: { action: "search", technology: "Jenkins", version: "2.555.2" } },
    { tool: "cyber_cve", outputHash: "c2", success: true, timestamp: ts, input: { action: "search", technology: "Grafana", version: "12.4.3" } },
    { tool: "cyber_cve", outputHash: "c3", success: true, timestamp: ts, input: { action: "search", technology: "PHP", version: "8.3.33" } },
    { tool: "cyber_cve", outputHash: "c4", success: true, timestamp: ts, input: { action: "search", technology: "phpMyAdmin", version: "5.2.1" } },
    { tool: "cyber_cve", outputHash: "c5", success: true, timestamp: ts, input: { action: "search", technology: "Keycloak" } },
  ];
  assert.equal(
    detectStagnation(distinctCveCalls, 3, 1, Date.parse(ts)).some((s) => s.kind === "tool-loop"),
    false,
    "5 cyber_cve calls on distinct technologies produce no tool-loop stagnation signal",
  );
  const repeatedCveCalls = Array.from({ length: 5 }, (_, i) => ({
    tool: "cyber_cve",
    outputHash: `rc-${i}`,
    success: true,
    timestamp: ts,
    input: { action: "search", technology: "Jenkins", version: "2.555.2" },
  }));
  const repeatedCveSignals = detectStagnation(repeatedCveCalls, 3, 0, Date.parse(ts));
  assert.equal(
    repeatedCveSignals.find((s) => s.kind === "tool-loop")?.severity,
    "critical",
    "5 cyber_cve calls on the same technology still trigger critical tool-loop",
  );

  // Structural tech/version extraction covers arbitrary unlisted products while filtering noise
  const headerExtracted = extractTechVersions(
    [
      "HTTP/1.1 200 OK",
      "Server: CustomEdge/4.2.1 (Ubuntu)",
      "X-Powered-By: Phusion Passenger 6.0.19",
      "X-Odoo-Version: 17.0",
      "X-RateLimit: 100.0",
      "User-Agent: Mozilla/5.0 Chrome/124.0.0.0",
    ].join("\n"),
  );
  assert.ok(headerExtracted.includes("CustomEdge 4.2.1"), "Server header yields unwhitelisted product");
  assert.ok(headerExtracted.includes("Passenger 6.0.19"), "X-Powered-By yields product version");
  assert.ok(headerExtracted.includes("Odoo 17.0"), "X-Odoo-Version yields Odoo 17.0");
  assert.equal(
    headerExtracted.some((t) => /^(?:HTTP|Mozilla|Chrome|Ubuntu|X-RateLimit)\b/i.test(t)),
    false,
    "noise tokens HTTP/Mozilla/Chrome/Ubuntu/X-RateLimit are filtered out",
  );

  const metaExtracted = extractTechVersions(
    '<meta name="generator" content="PrestaShop 8.1.2" /><meta content="Backdrop CMS 1.27.1" name="generator">',
  );
  assert.ok(metaExtracted.includes("PrestaShop 8.1.2"), "meta generator yields PrestaShop 8.1.2");
  assert.ok(metaExtracted.includes("Backdrop CMS 1.27.1"), "reversed meta generator yields multi-word product");

  const scannerExtracted = extractTechVersions(
    [
      "8069/tcp open  http    Odoo 17.0",
      "Service Info: CPE: cpe:/a:cacti:cacti:1.2.26",
      "https://app.example.test [200] [Dolibarr:18.0.5] Matomo[5.0.3]",
      "SSH-2.0-dropbear_2022.83",
    ].join("\n"),
  );
  assert.ok(scannerExtracted.some((t) => t.toLowerCase() === "odoo 17.0"), "nmap -sV line yields Odoo 17.0");
  assert.ok(scannerExtracted.some((t) => t.toLowerCase() === "cacti 1.2.26"), "nmap cpe:/ yields cacti 1.2.26");
  assert.ok(scannerExtracted.some((t) => t.toLowerCase() === "dolibarr 18.0.5"), "httpx -td yields Dolibarr 18.0.5");
  assert.ok(scannerExtracted.some((t) => t.toLowerCase() === "matomo 5.0.3"), "whatweb yields Matomo 5.0.3");
  assert.ok(scannerExtracted.some((t) => t.toLowerCase() === "dropbear 2022.83"), "SSH banner yields dropbear 2022.83");

  // Unwhitelisted typed technology entities automatically trigger mandatory CVE CHECK
  const unlistedEntityState = assembleInvestigation({
    observations: Array.from({ length: 8 }, (_, i) => ({
      tool: "curl",
      hash: `unl-${i}`,
      success: true,
      timestamp: new Date(nowMs - (10 - i) * 1000).toISOString(),
      input: { url: "https://erp.example.test/" },
      output: "HTTP/1.1 200 OK",
    })),
    tasks: [],
    hypotheses: [],
    entities: [
      { type: "technology", key: "Dolibarr 18.0.5", label: "Dolibarr 18.0.5" },
      { type: "technology", key: "UnknownERP 3.4.2", label: "UnknownERP 3.4.2" },
    ],
    coverage: mkCov(),
    nowMs,
  });
  const unlistedCveDir = directives(unlistedEntityState).find((d) => d.text.includes("CVE CHECK:"));
  assert.ok(
    unlistedCveDir &&
      unlistedCveDir.priority === "mandatory" &&
      unlistedCveDir.text.includes("Dolibarr 18.0.5") &&
      unlistedCveDir.text.includes("UnknownERP 3.4.2"),
    "unwhitelisted typed technology entities trigger mandatory CVE CHECK",
  );

  // Distinct execute scripts and distinct cyber_process commands produce 0 tool-loop stagnation signals
  const binaryCmds = ["sfdisk", "losetup", "unsquashfs", "objdump", "readelf"];
  const variedExecObs = [];
  for (let i = 0; i < 5; i++) {
    variedExecObs.push({
      tool: "execute",
      hash: `ex-${i}`,
      success: true,
      timestamp: new Date(nowMs - (12 - i * 2) * 1000).toISOString(),
      input: { code: `const cmd = "${binaryCmds[i]} /tmp/sample-${i}"; return tools.cyber_process({action:"run", argv:["bash","-c",cmd]});` },
      output: `trace-${i}`,
    });
    variedExecObs.push({
      tool: "cyber_process",
      hash: `cp-${i}`,
      success: true,
      timestamp: new Date(nowMs - (11 - i * 2) * 1000).toISOString(),
      input: { action: "read", id: `proc-var-${i}` },
      output: JSON.stringify({ id: `proc-var-${i}`, command: `${binaryCmds[i]} /tmp/sample-${i}`, trace: `ok-${i}` }),
    });
  }
  const variedExecState = assembleInvestigation({
    observations: variedExecObs,
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  assert.equal(
    variedExecState.stagnation.some((s) => s.kind === "tool-loop"),
    false,
    "5 distinct execute scripts and 5 distinct cyber_process commands emit 0 tool-loop signals",
  );
  const repeatedExecCalls = Array.from({ length: 5 }, (_, i) => ({
    tool: "execute",
    outputHash: `rex-${i}`,
    success: true,
    timestamp: ts,
    input: { code: 'return tools.curl({ url: "http://127.0.0.1/" });' },
  }));
  assert.equal(
    detectStagnation(repeatedExecCalls, 2, 0, Date.parse(ts)).find((s) => s.kind === "tool-loop")?.severity,
    "critical",
    "5 identical execute scripts still trigger critical tool-loop",
  );

  // Binary / firmware session does NOT receive web-only DEEP COVERAGE / INPUT VALIDATION web directives
  const binarySessionObs = Array.from({ length: 16 }, (_, i) => ({
    tool: i < 4 ? "cyber_process" : "curl",
    hash: `bin-${i}`,
    success: true,
    timestamp: new Date(nowMs - (20 - i) * 1000).toISOString(),
    input:
      i < 4
        ? { action: "read", id: `proc-bin-${i}` }
        : { url: "http://127.0.0.1:18083/?id=1" },
    output:
      i < 4
        ? JSON.stringify({
            id: `proc-bin-${i}`,
            command: ["objdump -d /tmp/www", "readelf -sW /tmp/www", "unsquashfs -l /tmp/img", "qemu-system-x86_64 -kernel vmlinuz"][i],
            trace: "binary analysis ok",
          })
        : "HTTP/1.1 200 OK",
  }));
  const binarySessionState = assembleInvestigation({
    observations: binarySessionObs,
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  const binaryDirs = directives(binarySessionState);
  assert.equal(
    binaryDirs.some((d) => d.text.includes("DEEP COVERAGE / TOOL BREADTH:")),
    false,
    "binary/firmware analysis session suppresses web-scanner DEEP COVERAGE directive",
  );
  assert.equal(
    binaryDirs.some((d) => d.text.includes("INPUT VALIDATION COVERAGE:")),
    false,
    "binary/firmware analysis session without web scanners suppresses XSS INPUT VALIDATION directive",
  );

  // Synthetic placeholder versions are rejected and cyber_cve advisory text does not pollute detectedTechnologies
  const synthFiltered = extractTechVersions(
    [
      "Server: nginx/1.24.0",
      "grafana 99.99.99",
      "jenkins 2.999.999",
      "FakeApp 0.0.0",
      "SSH-2.0-dropbear_2022.83",
    ].join("\n"),
  );
  assert.ok(synthFiltered.includes("nginx 1.24.0"), "real version survives filter");
  assert.ok(synthFiltered.includes("dropbear 2022.83"), "legitimate calendar version 2022.83 survives filter");
  assert.equal(
    synthFiltered.some((v) => /99\.99|2\.999|0\.0\.0/.test(v)),
    false,
    "synthetic placeholder versions (99.99.99, 2.999.999, 0.0.0) are filtered out",
  );
  const cveNoPolluteState = assembleInvestigation({
    observations: [
      {
        tool: "curl",
        hash: "p1",
        success: true,
        timestamp: new Date(nowMs - 5000).toISOString(),
        input: { url: "https://ci.example.test/" },
        output: "X-Jenkins: 2.555.2",
      },
      {
        tool: "cyber_cve",
        hash: "p2",
        success: true,
        timestamp: new Date(nowMs - 4000).toISOString(),
        input: { action: "search", technology: "Jenkins", version: "2.555.2" },
        output: JSON.stringify({
          results: [{ id: "CVE-2026-84650", summary: "In Jenkins 2.579 and earlier, Grafana 12.4.9, ..." }],
        }),
      },
    ],
    tasks: [],
    hypotheses: [],
    coverage: mkCov(),
    nowMs,
  });
  assert.deepEqual(
    cveNoPolluteState.detectedTechnologies ?? [],
    [],
    "cyber_cve advisory output never introduces false unverified versions into detectedTechnologies",
  );

  // historicalTools and historicalCveInputs preserve CVE & recon memory past the 200-observation window
  const tailCurlObs = Array.from({ length: 18 }, (_, i) => ({
    tool: "curl",
    hash: `hist-${i}`,
    success: true,
    timestamp: new Date(nowMs - (20 - i) * 1000).toISOString(),
    input: { url: "https://app.example.test/" },
    output: "Server: RouterOS/7.16.1",
  }));
  const histState = assembleInvestigation({
    observations: tailCurlObs,
    tasks: [],
    hypotheses: [],
    historicalTools: ["cyber_cve", "subfinder", "ffuf", "nuclei"],
    historicalCveInputs: [JSON.stringify({ action: "search", technology: "RouterOS", version: "7.16.1" })],
    coverage: mkCov(),
    nowMs,
  });
  const histDirs = directives(histState);
  assert.equal(
    histDirs.some((d) => d.text.includes("CVE CHECK:") && d.text.includes("RouterOS 7.16.1")),
    false,
    "historicalCveInputs suppress redundant CVE CHECK past observation window",
  );
  assert.equal(
    histDirs.some((d) => d.text.includes("DEEP COVERAGE / TOOL BREADTH:")),
    false,
    "historicalTools (ffuf/nuclei) suppress redundant DEEP COVERAGE directive",
  );

  // KnowledgeStore.sessionToolSummary preserves early cyber_cve & scanner usage beyond 210 observations
  const { KnowledgeStore } = jiti(path.join(CORE, "src", "store.ts"));
  const histDbPath = path.join(ws, "hist-store.sqlite");
  const hks = new KnowledgeStore(histDbPath);
  const hScope = "project-a1b2c3d4e5f60718293a4b5c";
  const hSid = "ses-hist-summary";
  hks.upsertSession({
    id: hSid,
    scope: hScope,
    cwd: ws,
    status: "active",
    updatedAt: "2024-01-01T00:00:00Z",
  });
  hks.recordObservation({
    id: "obs-h-cve",
    sessionId: hSid,
    scope: hScope,
    tool: "cyber_cve",
    input: JSON.stringify({ action: "search", technology: "RouterOS", version: "7.16.1" }),
    output: JSON.stringify({ results: [] }),
    success: true,
    timestamp: "2024-01-01T00:00:01Z",
  });
  hks.recordObservation({
    id: "obs-h-sub",
    sessionId: hSid,
    scope: hScope,
    tool: "cyber_process",
    input: JSON.stringify({ action: "read", id: "proc-sub" }),
    output: JSON.stringify({ id: "proc-sub", command: "subfinder -d example.test", trace: "a.example.test" }),
    success: true,
    timestamp: "2024-01-01T00:00:02Z",
  });
  for (let i = 0; i < 210; i++) {
    hks.recordObservation({
      id: `obs-h-tail-${i}`,
      sessionId: hSid,
      scope: hScope,
      tool: "curl",
      input: JSON.stringify({ url: `https://example.test/${i}` }),
      output: "ok",
      success: true,
      timestamp: new Date(Date.parse("2024-01-01T00:01:00Z") + i * 1000).toISOString(),
    });
  }
  const summary = hks.sessionToolSummary(hSid, hScope);
  assert.ok(summary.tools.includes("cyber_cve"), "sessionToolSummary remembers cyber_cve beyond 200-obs window");
  assert.ok(summary.tools.includes("subfinder"), "sessionToolSummary remembers subfinder beyond 200-obs window");
  assert.equal(summary.cveInputs.length, 1, "sessionToolSummary retains historical cyber_cve input");
  hks.close();

  fs.rmSync(ws, { recursive: true, force: true });
};
