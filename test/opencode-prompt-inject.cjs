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
  assert.equal(
    procedureExcerpt("---\r\nname: x\r\n---\r\nDo the work.", 100),
    "Do the work.",
    "CRLF frontmatter is also stripped from the procedure",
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
  assert.doesNotMatch(
    block,
    /already loaded/i,
    "the procedure excerpt header must not claim the skill tool already ran",
  );
  assert.match(
    block,
    /skill tool/i,
    "the procedure excerpt reminds the model to load via the skill tool before cyber_finding",
  );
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
  assert.equal(isBrowserWindowTitle("Example - Google Chrome"), true, "Chrome page title is refused");
  assert.equal(isBrowserWindowTitle("Login — Mozilla Firefox"), true, "Firefox page title is refused");
  assert.equal(
    isBrowserWindowTitle("App - Google Chrome (Incognito)"),
    true,
    "Incognito Chrome window is refused",
  );
  assert.equal(
    isBrowserWindowTitle("Firefox — Private Browsing"),
    true,
    "Private Firefox prefix window is refused",
  );
  assert.equal(isBrowserWindowTitle("harness-evidence"), false, "the harness terminal is not a browser");
  assert.equal(
    isBrowserWindowTitle("qterminal: ~/chrome-devtools"),
    false,
    "terminal working inside a chrome-named directory is not a browser window",
  );
  assert.equal(
    isBrowserWindowTitle("vim capture_chrome.py"),
    false,
    "editor window on a chrome helper script is not a browser window",
  );
  assert.equal(
    isBrowserWindowTitle("Burp Suite — Firefox proxy config"),
    false,
    "proxy tool window mentioning firefox in document title is not a browser window",
  );
  assert.equal(
    isPocEvidence({ path: "pocs/xss.py" }, "wrote", "write"),
    false,
    "writing a PoC script without executing it does not satisfy the PoC gate",
  );
  assert.equal(
    isPocEvidence({ command: "python3 pocs/xss.py" }, "ran", "shell"),
    true,
    "executing a relative script under pocs/ is a PoC",
  );
  assert.equal(
    isPocEvidence({ command: "python3 /home/moon/mission/pocs/sqli.py" }, "ok", "cyber_process"),
    true,
    "an absolute path script execution under pocs/ is a PoC",
  );
  assert.equal(
    isPocEvidence({ argv: ["python3", "/abs/path/pocs/exploit.py"] }, "ok", "cyber_process"),
    true,
    "an argv absolute path script execution under pocs/ is a PoC",
  );
  assert.equal(
    isPocEvidence({ path: "C:\\lab\\pocs\\sqli.py" }, "wrote", "write_file"),
    false,
    "a Windows write_file without execution does not satisfy the PoC gate",
  );
  assert.equal(
    isPocEvidence({ code: "await tools.cyber_process({argv:['python3','pocs/sqli.py']})" }, "ok", "execute"),
    true,
    "execute running a pocs/ script counts as a PoC",
  );
  assert.equal(
    isPocEvidence({ command: "ls pocs/" }, "pocs/xss.py", "cyber_process"),
    false,
    "listing pocs/ directory does not count as running a PoC",
  );
  assert.equal(
    isPocEvidence({ command: "echo pocs/fake.py" }, "pocs/fake.py", "cyber_process"),
    false,
    "echoing a pocs/ filename does not count as a PoC",
  );
  assert.equal(
    isPocEvidence({ command: "cat pocs/xss.py" }, "print(1)", "cyber_process"),
    false,
    "reading a pocs/ script with cat does not count as running a PoC",
  );
  assert.equal(
    isPocEvidence({ command: "curl https://example.test/pocs/xss.py" }, "200", "cyber_process"),
    false,
    "a URL containing /pocs/ is not a local PoC script",
  );
  assert.equal(
    isPocEvidence({ path: "pocs/xss.py" }, "print(1)", "read_file"),
    false,
    "read_file on a pocs/ script does not satisfy the PoC gate",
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
  assert.match(
    proofGaps({
      skills: ["harness-xss"],
      evidence: [
        ...evidence,
        {
          id: "obs-read-poc",
          tool: "read_file",
          success: true,
          input: { path: "pocs/xss.py" },
          output: "print(1)",
        },
      ],
      captures: [{ observationId: "obs-r" }],
    }).join(" "),
    /pocs\//,
    "read_file on a PoC script does not satisfy proofGaps",
  );
  assert.match(
    proofGaps({
      skills: ["harness-xss"],
      evidence: [
        ...evidence,
        {
          id: "obs-write-poc",
          tool: "write",
          success: true,
          input: { path: "pocs/xss.py" },
          output: "wrote",
        },
      ],
      captures: [{ observationId: "obs-r" }],
    }).join(" "),
    /pocs\//,
    "write without execution does not satisfy proofGaps",
  );
  assert.deepEqual(
    proofGaps({
      skills: ["harness-xss"],
      evidence: [
        ...evidence,
        {
          id: "obs-poc",
          tool: "cyber_process",
          success: true,
          input: { command: "python3 /abs/pocs/xss.py" },
          output: "ran /abs/pocs/xss.py",
        },
      ],
      captures: [{ observationId: "obs-r" }],
    }),
    [],
    "a linked capture and an absolute-path pocs/ script satisfy the gate",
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

  // Wave 1.1 regressions: cyber_process action=read JSON command proof + bypass blocking
  const processReadObs = {
    id: "obs-proc-read",
    tool: "cyber_process",
    success: true,
    input: { action: "read", id: "proc-123" },
    output: JSON.stringify({
      id: "proc-123",
      status: "succeeded",
      exitCode: 0,
      command: "'python3' 'pocs/xss.py'",
    }),
  };
  assert.equal(
    isPocEvidence(processReadObs.input, processReadObs.output, processReadObs.tool),
    true,
    "cyber_process action=read with succeeded JSON command counts as PoC execution",
  );
  assert.deepEqual(
    proofGaps({
      skills: ["harness-xss"],
      evidence: [...evidence, processReadObs],
      captures: [{ observationId: "obs-r" }],
    }),
    [],
    "cyber_process action=read proof clears proofGaps for exploit findings",
  );
  for (const bypassInput of [
    { command: "curl https://target", description: "pocs/fake.py" },
    { command: "touch pocs/fake.py" },
    { command: "env echo pocs/fake.py" },
    { command: "curl https://target # pocs/fake.py" },
  ]) {
    assert.equal(
      isPocEvidence(bypassInput, "ok", "shell"),
      false,
      `non-execution Poc mention is rejected: ${JSON.stringify(bypassInput)}`,
    );
  }
  assert.equal(
    isPocEvidence({ command: "env FOO=1 python3 pocs/xss.py" }, "ok", "shell"),
    true,
    "env wrapper executing real python3 PoC is accepted",
  );

  // Lot A regressions: inline bash -c passive spoof, download output flags, sudo wrappers,
  // and cache-poison / websocket PoC requirements
  for (const spoof of [
    { command: 'bash -c "echo pocs/fake.py"' },
    { command: 'sh -c "cat pocs/fake.py"' },
    { command: 'sh -c "true # pocs/fake.py"' },
    { argv: ["bash", "-c", "echo pocs/fake.py"] },
    { command: "curl -o pocs/fake.py https://example.test/x" },
    { command: "wget -O pocs/fake.py https://example.test/x" },
    { command: "python3 -c 'print(1)' > pocs/fake.py" },
    { command: "sudo echo pocs/fake.py" },
  ]) {
    assert.equal(
      isPocEvidence(spoof, "ok", "shell"),
      false,
      `spoofed non-execution PoC claim is rejected: ${JSON.stringify(spoof)}`,
    );
  }
  assert.equal(
    isPocEvidence({ command: 'bash -c "cd /tmp && python3 pocs/real.py"' }, "ok", "shell"),
    true,
    "bash -c chained real PoC execution is accepted",
  );
  assert.equal(
    isPocEvidence({ command: "python3 pocs/real.py -o /tmp/out.json" }, "ok", "shell"),
    true,
    "real PoC script writing unrelated -o output file is still accepted",
  );
  for (const exploitSkill of ["harness-cache-poison", "harness-websocket"]) {
    assert.match(
      proofGaps({
        skills: [exploitSkill],
        evidence,
        captures: [{ observationId: "obs-r" }],
      }).join(" "),
      /pocs\//,
      `${exploitSkill} requires a PoC script in proofGaps`,
    );
  }

  // Follow-up audit regressions: combined shell flags (-ec), inline interpreter flags (-c/-e/-m/-r),
  // HTTP clients carrying headers/body mentioning pocs/, and hash/VCS tools.
  for (const bypass of [
    { command: 'bash -ec "echo pocs/fake.py"' },
    { command: `python3 -c "print('pocs/fake.py')"` },
    { command: `python3 -c "open('pocs/fake.py','w').write('1')"` },
    { command: `node -e "console.log('pocs/fake.py')"` },
    { command: "python3 -m http.server --directory pocs/fake.py" },
    { command: 'curl -H "X-Ref: pocs/fake.py" https://example.test' },
    { command: 'curl -d "pocs/fake.py" https://example.test' },
    { command: "git status pocs/fake.py" },
    { command: "sha256sum pocs/fake.py" },
    { command: `bash -ec "python3 -c 'print(\\"pocs/fake.py\\")'"` },
    { command: `python3 -c"print('pocs/fake.py')"` },
    { command: `bash -c"echo pocs/fake.py"` },
    { command: `node --eval="console.log('pocs/fake.py')"` },
    { command: `perl -e"print 'pocs/fake.py'"` },
    { command: `php -r"echo 'pocs/fake.py';"` },
    { command: `python3.12 -c "print('pocs/fake.py')"` },
    { command: `sh -c "bash -c 'echo pocs/fake.py'"` },
    { command: `sh -c "x=pocs/fake.py"` },
    { command: "xargs echo pocs/fake.py" },
    { command: 'bash -c "eval echo pocs/fake.py"' },
    { command: 'bash -c "eval \\"echo pocs/fake.py\\""' },
    { command: 'bash -c "command echo pocs/fake.py"' },
    { command: 'bash -c "builtin echo pocs/fake.py"' },
    { command: "exec echo pocs/fake.py" },
    { command: 'powershell -Command "Write-Host pocs/fake.py"' },
    { command: "python3 --version pocs/fake.py" },
    { command: "python3 -V pocs/fake.py" },
    { command: "python3 --help pocs/fake.py" },
    { command: "node -v pocs/fake.py" },
    { command: "node --version pocs/fake.py" },
    { command: "bash --version pocs/fake.py" },
  ]) {
    assert.equal(
      isPocEvidence(bypass, "ok", "shell"),
      false,
      `inline/passive PoC spoof rejected: ${JSON.stringify(bypass)}`,
    );
  }
  for (const fakeCode of [
    { code: "// pocs/fake.py\nconsole.log(1)" },
    { code: 'console.log("pocs/fake.py")' },
    { code: 'return "run() pocs/fake.py"' },
    { code: 'await tools.write({ path: "pocs/xss.py", content: "x" }); /a/.exec("a");' },
    { code: 'await tools.bash({ command: "echo pocs/fake.py" })' },
    { code: 'await tools.cyber_process({ action: "run", argv: ["python3", "pocs/xss.py"] })' },
  ]) {
    assert.equal(
      isPocEvidence(fakeCode, '{"id":"proc-1"}', "execute"),
      false,
      `non-executing code mention rejected: ${JSON.stringify(fakeCode)}`,
    );
  }
  assert.equal(
    isPocEvidence({ code: 'run("pocs/xss.py")' }, "ok", "burpsuite.burp_import_bambda"),
    false,
    "non-execute MCP tool with code property is not accepted as PoC execution",
  );
  assert.equal(
    isPocEvidence({ code: 'await tools["bash"]({ command: "python3 pocs/xss.py" })' }, "ok", "execute"),
    true,
    "execute bracketed tools['bash'] running pocs/ script is accepted",
  );
  assert.equal(
    isPocEvidence(
      { code: 'await tools.cyber_process({ action: "read", id: "proc-1", waitMs: 5000 })' },
      JSON.stringify({ id: "proc-1", status: "succeeded", exitCode: 0, command: "python3 pocs/xss.py" }),
      "execute",
    ),
    true,
    "execute calling cyber_process action=read with succeeded JSON command is accepted",
  );

  for (const shellSpoof of [
    { command: 'bash -c "command -v ./pocs/fake.py"' },
    { command: "command -V ./pocs/fake.py" },
    { command: "python3 -VV pocs/fake.py" },
    { command: "python3 -uV pocs/fake.py" },
    { command: "bash -n pocs/fake.sh" },
    { command: "node --check pocs/fake.js" },
    { command: "php -l pocs/fake.php" },
    { command: "ruby -c pocs/fake.rb" },
    { command: "perl -c pocs/fake.pl" },
    { command: 'bash -c "true || python3 pocs/fake.py"' },
    { command: 'bash -c "false && python3 pocs/fake.py || true"' },
    { command: "time -p echo pocs/fake.py" },
    { command: "sudo --user root echo pocs/fake.py" },
    { command: "timeout 10 -- echo pocs/fake.py" },
    { command: "xargs --max-args 1 echo pocs/fake.py" },
    { command: 'bash -o errexit -c "true" pocs/fake.py' },
    { command: "whoami &> pocs/fake.py" },
  ]) {
    assert.equal(
      isPocEvidence(shellSpoof, "ok", "shell"),
      false,
      `hardened shell spoof rejected: ${JSON.stringify(shellSpoof)}`,
    );
  }
  for (const shellValid of [
    { command: "powershell -ExecutionPolicy Bypass -File pocs/real.ps1" },
    { command: 'bash -o pipefail -c "python3 pocs/real.py"' },
    { command: 'env -S "python3 pocs/real.py"' },
  ]) {
    assert.equal(
      isPocEvidence(shellValid, "ok", "shell"),
      true,
      `genuine wrapped PoC execution accepted: ${JSON.stringify(shellValid)}`,
    );
  }
  for (const valid of [
    { command: "python3 -u pocs/real.py" },
    { command: "node pocs/real.js -e foo" },
    { command: 'bash -ec "python3 pocs/real.py"' },
    { command: "python3 'pocs/my poc.py'" },
    { command: "python3 pocs/real.py --help" },
    { command: "python3 -v pocs/real.py" },
    { code: "bash -c \"eval 'python3 pocs/real.py'\"" },
  ]) {
    const payload = valid.code ? { command: valid.code } : valid;
    assert.equal(
      isPocEvidence(payload, "ok", "shell"),
      true,
      `genuine PoC execution accepted: ${JSON.stringify(valid)}`,
    );
  }
};
