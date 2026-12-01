/**
 * The text injected when a method matches, and the proof an exploit finding owes.
 */
const path = require("node:path");

module.exports = async ({ assert, jiti }) => {
  const {
    isBrowserWindowTitle,
    isPocEvidence,
    learnedMethodsBlock,
    procedureBlock,
    procedureExcerpt,
    proofGaps,
  } = jiti(path.join(__dirname, "..", "src", "prompt-inject.ts"));

  assert.equal(procedureExcerpt("", 100), "", "empty markdown is not a procedure");
  assert.equal(
    procedureExcerpt("---\nname: x\n---\nDo the work.", 100),
    "Do the work.",
    "frontmatter is not part of the procedure",
  );
  assert.match(
    procedureExcerpt(
      "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november",
      60,
    ),
    /…$/,
    "a long procedure is cut",
  );

  const block = procedureBlock(
    [{ id: "harness-xss", body: "Context first. One payload." }],
    4000,
  );
  assert.match(block, /^Harness procedure\./, "the procedure block is marked");
  assert.match(block, /harness-xss/, "the procedure names the method");
  assert.equal(procedureBlock([], 4000), "", "no method, no block");
  assert.equal(
    learnedMethodsBlock([], 2000),
    "",
    "no learned method, no block, so an empty turn is unchanged",
  );
  assert.match(
    learnedMethodsBlock([{ name: "waf-body", body: "A 200 can be a rejection." }], 2000),
    /Learned methods\./,
    "an active method is injected as learned, not as an operator rule",
  );

  assert.equal(isBrowserWindowTitle("Google Chrome"), true, "Chrome is the operator browser");
  assert.equal(isBrowserWindowTitle("harness-evidence"), false, "the harness terminal is not a browser");
  assert.equal(
    isPocEvidence({ path: "pocs/xss.py" }, "wrote"),
    true,
    "a write under pocs/ is a PoC",
  );
  assert.equal(
    isPocEvidence({ command: "curl https://example.test" }, "200"),
    false,
    "a probe is not a PoC",
  );

  const evidence = [
    { id: "obs-r", success: true, input: {}, output: "payload executed" },
  ];
  assert.match(
    proofGaps({
      skills: ["harness-xss"],
      evidence,
      captures: [],
    }).join(" "),
    /capture linked/,
    "an exploit finding without a capture is refused",
  );
  assert.match(
    proofGaps({
      skills: ["harness-xss"],
      evidence,
      captures: [{ observationId: "obs-r" }],
    }).join(" "),
    /pocs\//,
    "a capture without a PoC script is still refused",
  );
  assert.deepEqual(
    proofGaps({
      skills: ["harness-xss"],
      evidence: [
        ...evidence,
        {
          id: "obs-poc",
          success: true,
          input: { command: "python3 pocs/xss.py" },
          output: "ran pocs/xss.py",
        },
      ],
      captures: [{ observationId: "obs-r" }],
    }),
    [],
    "a linked capture and a pocs/ script satisfy the gate",
  );
  assert.deepEqual(
    proofGaps({
      skills: ["harness-dns-enum"],
      evidence,
      captures: [],
    }),
    [],
    "a non-exploit route does not owe a PoC",
  );
  assert.match(
    proofGaps({
      skills: ["harness-headers"],
      evidence,
      captures: [],
    }).join(" "),
    /capture linked/,
    "a visual finding owes a capture",
  );
  assert.equal(
    proofGaps({
      skills: ["harness-headers"],
      evidence,
      captures: [{ observationId: "obs-other" }],
    }).length,
    1,
    "a capture of another observation does not count",
  );
};
