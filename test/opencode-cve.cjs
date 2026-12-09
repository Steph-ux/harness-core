/**
 * A version is not a vulnerability until the public database says so.
 *
 * The OSV answer is bounded before it reaches the model, and the lookup itself
 * is a tool call, so it leaves the observation a finding can cite.
 */
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const childProcess = require("node:child_process");
const { mock } = require("node:test");
const { syncBuiltinESMExports } = require("node:module");
const { makeContext, loadPlugin, unloadPlugins } = require("./opencode-fixture.cjs");

const CORE = path.resolve(__dirname, "..");

module.exports = async ({ assert, jiti }) => {
  const { summarizeOsv } = jiti(path.join(CORE, "src", "osv.ts"));
  const sample = {
    vulns: [
      {
        id: "CVE-2024-0001",
        summary: "Example vulnerability",
        aliases: ["GHSA-aaaa", 42],
        severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
        affected: [
          { ranges: [{ events: [{ introduced: "0" }, { fixed: "1.2.3" }] }] },
          { ranges: [{ events: [{ fixed: "1.2.3" }, { fixed: "2.0.0" }] }] },
        ],
      },
      { id: "CVE-2024-0002", summary: "Second", database_specific: { severity: "HIGH" } },
      { nope: true },
    ],
  };
  const out = summarizeOsv(sample);
  assert.equal(out.length, 2, "only rows with an id are kept");
  assert.equal(out[0].id, "CVE-2024-0001");
  assert.equal(out[0].summary, "Example vulnerability");
  assert.deepEqual(out[0].aliases, ["GHSA-aaaa"], "non-string aliases are dropped");
  assert.match(String(out[0].severity), /^CVSS:3\.1\//, "the CVSS vector is kept");
  assert.deepEqual(
    out[0].fixed,
    ["1.2.3", "2.0.0"],
    "every fixed version is kept, without duplicates",
  );
  assert.equal(out[1].severity, "HIGH", "a database severity is a fallback");
  const dualOsv = summarizeOsv({
    vulns: [
      {
        id: "GHSA-crit-v4",
        summary: "Critical CVSS4 fallback",
        severity: [{ type: "CVSS_V4", score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" }],
        database_specific: { severity: "CRITICAL" },
      },
    ],
  });
  assert.equal(dualOsv[0].severityLabel, "CRITICAL", "database_specific.severity is preserved alongside vector");
  const {
    scoreCvss3Vector,
    classifyCvePriority: classifyPriorityWave2,
  } = jiti(path.join(CORE, "src", "cve-sources.ts"));
  assert.equal(
    scoreCvss3Vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    9.8,
    "scores CVSS 3.1 Critical vector accurately",
  );
  assert.equal(
    scoreCvss3Vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    6.1,
    "scores CVSS 3.1 Medium scope-changed vector accurately",
  );
  assert.equal(scoreCvss3Vector("invalid"), -1, "invalid vector returns -1");
  assert.equal(
    classifyPriorityWave2({ severity: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }),
    "elevated",
    "OSV CVSS 3.1 9.8 vector promotes finding to elevated without needing EPSS/KEV",
  );
  assert.equal(
    classifyPriorityWave2({ severity: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" }),
    "standard",
    "negative control: 6.1 medium CVSS vector stays standard without KEV/EPSS",
  );
  assert.equal(
    classifyPriorityWave2(dualOsv[0]),
    "elevated",
    "severityLabel CRITICAL promotes CVSS4 OSV entry to elevated",
  );
  assert.deepEqual(summarizeOsv(null), [], "no payload, no vulnerability");
  assert.deepEqual(summarizeOsv({ vulns: "nope" }), []);

  // --- OSV bounds and truncation caps -------------------------------------
  const longId = "CVE-" + "1".repeat(80);
  const longAlias = "GHSA-" + "a".repeat(80);
  const longFixed = "9.".repeat(60) + "1";
  const cappedOsv = summarizeOsv({
    vulns: [
      { id: "   ", summary: "blank id skipped" },
      {
        id: longId,
        summary: "S".repeat(600),
        aliases: [
          ...Array.from({ length: 12 }, (_, i) => (i === 0 ? longAlias : `GHSA-${i}`)),
        ],
        affected: [
          // 49 empty affected entries (indices 0..48)
          ...Array.from({ length: 49 }, () => ({ ranges: [] })),
          // index 49 (50th affected entry) IS within MAX_AFFECTED = 50
          {
            ranges: [
              // 49 empty ranges (indices 0..48)
              ...Array.from({ length: 49 }, () => ({ events: [] })),
              // index 49 (50th range) IS within MAX_RANGES = 50
              {
                events: [
                  ...Array.from({ length: 199 }, () => ({ introduced: "0" })),
                  // index 199 (200th event) IS within MAX_EVENTS = 200
                  { fixed: longFixed },
                  // index 200 (201st event) MUST be ignored by MAX_EVENTS = 200
                  { fixed: "201.0.0" },
                ],
              },
              // index 50 (51st range) MUST be ignored by MAX_RANGES = 50
              { events: [{ fixed: "51-range.0.0" }] },
            ],
          },
          // index 50 (51st affected) MUST be ignored by MAX_AFFECTED = 50
          { ranges: [{ events: [{ fixed: "51-affected.0.0" }] }] },
        ],
      },
    ],
  });
  assert.equal(cappedOsv.length, 1, "blank OSV id is skipped");
  assert.equal(cappedOsv[0].id.length, 64, "OSV row.id is capped at 64 chars");
  assert.equal(cappedOsv[0].summary.length, 500, "OSV summary is capped at 500 chars");
  assert.equal(cappedOsv[0].aliases.length, 10, "OSV aliases are capped at 10");
  assert.equal(cappedOsv[0].aliases[0].length, 64, "each OSV alias is capped at 64 chars");
  assert.deepEqual(
    cappedOsv[0].fixed,
    [longFixed.slice(0, 100)],
    "OSV fixed strings are capped at 100 chars and affected/ranges/events loops stop at 50/50/200",
  );

  // Verify affected index 50 and range index 50 are ignored even when fixed is empty before them
  const beyondAffected = summarizeOsv({
    vulns: [
      {
        id: "CVE-2024-BOUND-1",
        affected: [
          ...Array.from({ length: 50 }, () => ({ ranges: [] })),
          { ranges: [{ events: [{ fixed: "9.9.9" }] }] },
        ],
      },
      {
        id: "CVE-2024-BOUND-2",
        affected: [
          {
            ranges: [
              ...Array.from({ length: 50 }, () => ({ events: [] })),
              { events: [{ fixed: "8.8.8" }] },
            ],
          },
        ],
      },
    ],
  });
  assert.deepEqual(beyondAffected[0].fixed, [], "affected past index 50 is ignored");
  assert.deepEqual(beyondAffected[1].fixed, [], "ranges past index 50 is ignored");

  // --- Multi-source: categorizeTech, queryNvd, searchsploit, multiSource --

  const {
    categorizeTech,
    nvdSeverity,
    queryNvd,
    querySearchsploit,
    multiSourceLookup,
    classifyCveScope,
    detectDistroBackport,
    classifyCvePriority,
    queryCisaKev,
    queryFirstEpss,
    enrichCveResults,
    resolveKnownCpe,
    splitTechnologyAndVersion,
    pickCpePrefixFromProducts,
    resolveDynamicCpe,
  } = jiti(path.join(CORE, "src", "cve-sources.ts"));
  assert.equal(categorizeTech("Apache 2.4.49"), "service", "apache is a service");
  assert.equal(categorizeTech("OpenSSH 8.2"), "service", "openssh is a service");
  assert.equal(categorizeTech("nginx 1.21"), "service", "nginx is a service");
  assert.equal(categorizeTech("WordPress 6.4"), "service", "wordpress is a service");
  assert.equal(categorizeTech("IIS 10.0"), "service", "iis is a service");
  assert.equal(categorizeTech("some-random-thing"), "unknown", "unknown technology is unknown");
  assert.equal(categorizeTech("   "), "unknown", "blank technology is unknown");
  assert.equal(categorizeTech("Jenkins 2.401"), "service", "jenkins is a service");
  assert.equal(categorizeTech("Cisco IOS 15.1"), "service", "cisco is a service");
  for (const pkgTech of [
    "@scope/pkg",
    "@babel/core 7.20.0",
    "npm:express",
    "pypi:django",
    "go:github.com/gin-gonic/gin",
    "crates:serde",
    "maven:org.springframework:spring-core",
    "packagist:laravel/framework",
    "rubygems:rails",
    "nuget:Newtonsoft.Json",
    "pkg:npm/lodash",
  ]) {
    assert.equal(categorizeTech(pkgTech), "package", `${pkgTech} is categorized as package`);
  }

  // nvdSeverity supports CVSS v3.1, v4.0, v3.0, and v2.0
  assert.equal(
    nvdSeverity({
      cve: {
        id: "CVE-1",
        metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL" } }] },
      },
    }),
    "CVSS:3.1 9.8 CRITICAL",
  );
  assert.equal(
    nvdSeverity({
      cve: {
        id: "CVE-4",
        metrics: { cvssMetricV40: [{ cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL" } }] },
      },
    }),
    "CVSS:4.0 9.8 CRITICAL",
  );
  assert.equal(
    nvdSeverity({
      cve: {
        id: "CVE-2",
        metrics: { cvssMetricV30: [{ cvssData: { baseScore: 7.5, baseSeverity: "HIGH" } }] },
      },
    }),
    "CVSS:3.0 7.5 HIGH",
  );
  assert.equal(
    nvdSeverity({
      cve: {
        id: "CVE-3",
        metrics: { cvssMetricV2: [{ cvssData: { baseScore: 6.8 }, baseSeverity: "MEDIUM" }] },
      },
    }),
    "CVSS:2.0 6.8 MEDIUM",
  );
  assert.equal(
    nvdSeverity({
      cve: {
        id: "CVE-4",
        metrics: { cvssMetricV2: [{ cvssData: { baseScore: 5.0 } }] },
      },
    }),
    "CVSS:2.0 5",
  );
  assert.equal(nvdSeverity({ cve: { id: "CVE-5" } }), null);

  // Scope, backport detection, and priority classification
  assert.equal(classifyCveScope("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), "local_only");
  assert.equal(classifyCveScope("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), "local_only");
  assert.equal(classifyCveScope("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), "external");
  assert.equal(classifyCveScope("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), "external");
  assert.equal(
    classifyCveScope(null, "In the Linux kernel, the following vulnerability has been resolved: net: fix leak"),
    "local_only",
  );
  assert.equal(
    classifyCveScope(null, "Allows a local attacker to achieve local privilege escalation"),
    "local_only",
  );
  assert.equal(
    classifyCveScope(null, "Remote unauthenticated attackers can exploit local privilege escalation"),
    "unclear",
  );
  assert.match(String(detectDistroBackport("OpenSSH", "8.2p1 Ubuntu-4ubuntu0.5")), /backported/i);
  assert.match(String(detectDistroBackport("nginx", "1.18.0")), /backported/i);
  assert.equal(detectDistroBackport("npm:lodash", "4.17.20"), null);
  assert.equal(detectDistroBackport("keycloak"), null);
  assert.equal(classifyCvePriority({ attackScope: "local_only", kev: true }), "local-only");
  assert.equal(classifyCvePriority({ attackScope: "external", kev: true }), "hot");
  assert.equal(classifyCvePriority({ attackScope: "external", hasPublicExploit: true }), "hot");
  assert.equal(classifyCvePriority({ attackScope: "external", epss: 0.25 }), "elevated");
  assert.equal(classifyCvePriority({ attackScope: "external", severity: "CVSS:3.1 8.8 HIGH" }), "elevated");
  assert.equal(classifyCvePriority({ attackScope: "external", severity: "CVSS:3.1 5.3 MEDIUM" }), "standard");

  // Mocked queryNvd & multiSourceLookup tests
  const savedNvdKey = process.env.NVD_API_KEY;
  const savedStateRoot = process.env.HARNESS_STATE_ROOT;
  const nvdStateDir = fs.mkdtempSync(path.join(os.tmpdir(), "harness-nvd-state-"));
  process.env.HARNESS_STATE_ROOT = nvdStateDir;
  delete process.env.NVD_API_KEY;
  const nvdFetch = mock.method(globalThis, "fetch", async () =>
    new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 }),
  );
  try {
    // 1. NVD_API_KEY header included only when non-empty; redirect: "error"
    process.env.NVD_API_KEY = "nvd-secret-key-test";
    const seenHeaders = [];
    const seenUrls = [];
    nvdFetch.mock.mockImplementation(async (url, init) => {
      seenUrls.push(String(url));
      seenHeaders.push(init.headers ?? null);
      assert.equal(init.redirect, "error", "queryNvd sets redirect: error");
      return new Response(
        JSON.stringify({
          vulnerabilities: [
            {
              cve: {
                id: "CVE-2021-41773",
                descriptions: [{ lang: "en", value: "Apache HTTP Server 2.4.49 path traversal" }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.5, baseSeverity: "HIGH" } }] },
              },
            },
          ],
        }),
        { status: 200 },
      );
    });
    const keyed = await queryNvd("Apache", "2.4.49");
    assert.equal(keyed.results.length, 1);
    assert.equal(keyed.results[0].severity, "CVSS:3.1 7.5 HIGH");
    assert.equal(seenHeaders[0]?.apiKey, "nvd-secret-key-test", "NVD_API_KEY sets apiKey header");
    assert.match(seenUrls[0], /virtualMatchString=cpe%3A2\.3%3Aa%3Aapache%3Ahttp_server%3A2\.4\.49/);

    // Persistent state/nvd-api-key fallback when NVD_API_KEY env is unset
    delete process.env.NVD_API_KEY;
    const keyFile = path.join(nvdStateDir, "nvd-api-key");
    fs.writeFileSync(keyFile, "# comment\nnvd-state-file-key\n", { mode: 0o600 });
    seenHeaders.length = 0;
    await queryNvd("nginx");
    assert.equal(seenHeaders[0]?.apiKey, "nvd-state-file-key", "state/nvd-api-key provides apiKey fallback");
    // Env wins over state/nvd-api-key
    process.env.NVD_API_KEY = "nvd-env-wins";
    seenHeaders.length = 0;
    await queryNvd("nginx");
    assert.equal(seenHeaders[0]?.apiKey, "nvd-env-wins", "NVD_API_KEY env overrides state/nvd-api-key");
    fs.unlinkSync(keyFile);

    // Without NVD_API_KEY or state/nvd-api-key, no apiKey header is sent
    delete process.env.NVD_API_KEY;
    seenHeaders.length = 0;
    await queryNvd("nginx");
    assert.equal(seenHeaders[0], null, "no apiKey header when NVD_API_KEY is unset");

    // 2. Direct CPE lookup (cpe:... -> virtualMatchString param, no keywordSearch fallback)
    seenUrls.length = 0;
    nvdFetch.mock.mockImplementation(async (url, init) => {
      seenUrls.push(String(url));
      assert.equal(init.redirect, "error");
      return new Response(
        JSON.stringify({
          vulnerabilities: [
            {
              cve: {
                id: "CVE-2021-42013",
                descriptions: [{ lang: "en", value: "Path traversal in Apache 2.4.49/2.4.50" }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL" } }] },
              },
            },
            {
              cve: {
                id: "CVE-2021-41524",
                descriptions: [{ lang: "en", value: "Null pointer deref in Apache 2.4.49" }],
                metrics: { cvssMetricV30: [{ cvssData: { baseScore: 5.3, baseSeverity: "MEDIUM" } }] },
              },
            },
          ],
        }),
        { status: 200 },
      );
    });
    const cpeRes = await queryNvd("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*");
    assert.equal(seenUrls.length, 1, "CPE lookup makes single virtualMatchString request");
    assert.match(seenUrls[0], /virtualMatchString=cpe%3A2\.3%3Aa%3Aapache%3Ahttp_server/);
    assert.ok(!seenUrls[0].includes("keywordSearch="), "CPE lookup uses virtualMatchString instead of keywordSearch");
    assert.deepEqual(
      cpeRes.results.map((r) => r.id),
      ["CVE-2021-42013", "CVE-2021-41524"],
      "CPE results sorted by CVSS descending",
    );
    assert.equal(cpeRes.results[1].severity, "CVSS:3.0 5.3 MEDIUM");

    // 2b. NVD references extraction: prioritized, deduplicated, capped at 5, non-HTTP rejected.
    nvdFetch.mock.mockImplementation(async () =>
      new Response(
        JSON.stringify({
          vulnerabilities: [
            {
              cve: {
                id: "CVE-2024-9999",
                descriptions: [{ lang: "en", value: "Sample RCE flaw" }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL" } }] },
                references: [
                  { url: "javascript:alert(1)", tags: ["Exploit"] },
                  { url: "file:///etc/passwd", tags: ["Third Party Advisory"] },
                  { url: "https://other.example/misc-1", tags: [] },
                  { url: "https://other.example/misc-2", tags: [] },
                  { url: "https://poc.example/exploit-1", tags: ["Exploit"] },
                  { url: "https://vendor.example/advisory", tags: ["Vendor Advisory"] },
                  { url: "https://vendor.example/patch", tags: ["Patch"] },
                  { url: "https://vendor.example/advisory", tags: ["Vendor Advisory"] },
                  { url: "https://thirdparty.example/writeup", tags: ["Third Party Advisory"] },
                ],
              },
            },
          ],
        }),
        { status: 200 },
      ),
    );
    const refsRes = await queryNvd("sample");
    assert.deepEqual(
      refsRes.results[0].references,
      [
        "https://poc.example/exploit-1",
        "https://vendor.example/advisory",
        "https://vendor.example/patch",
        "https://thirdparty.example/writeup",
        "https://other.example/misc-1",
      ],
      "queryNvd preserves prioritized, deduplicated HTTP(S) references bounded to top 5",
    );
    const { extractNvdReferences } = jiti(path.join(CORE, "src", "cve-sources.ts"));
    assert.deepEqual(
      extractNvdReferences({ cve: { id: "CVE-0", references: [{ url: "ftp://bad" }, { url: "" }] } }),
      [],
      "negative control: non-HTTP(S) and empty reference URLs are rejected",
    );

    // 3. Version fallback on unmapped product + CPE range & summary matching + sorting
    seenUrls.length = 0;
    nvdFetch.mock.mockImplementation(async (url) => {
      const u = String(url);
      seenUrls.push(u);
      const q = new URL(u).searchParams.get("keywordSearch");
      if (q === "SampleWeb 2.4.49") {
        return new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
      }
      assert.equal(q, "SampleWeb", "fallback queries bounded keywordSearch=cleanKeyword");
      return new Response(
        JSON.stringify({
          vulnerabilities: [
            {
              cve: {
                id: "CVE-EXCLUDED-FIXED",
                descriptions: [{ lang: "en", value: "Fixed in SampleWeb 2.4.49" }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 10.0, baseSeverity: "CRITICAL" } }] },
                configurations: [
                  {
                    nodes: [
                      {
                        cpeMatch: [
                          {
                            vulnerable: true,
                            criteria: "cpe:2.3:a:sampleweb:http_server:*:*:*:*:*:*:*:*",
                            versionEndExcluding: "2.4.49",
                          },
                        ],
                      },
                    ],
                  },
                ],
              },
            },
            {
              cve: {
                id: "CVE-SUMMARY-BEFORE-EXCLUDED",
                descriptions: [{ lang: "en", value: "SampleWeb 2.4.x before 2.4.48 issue" }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.5, baseSeverity: "CRITICAL" } }] },
              },
            },
            {
              cve: {
                id: "CVE-NEGATED-NODE",
                descriptions: [{ lang: "en", value: "Unrelated node" }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.0, baseSeverity: "CRITICAL" } }] },
                configurations: [
                  {
                    nodes: [
                      {
                        negate: true,
                        cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:sampleweb:http_server:2.4.49:*:*:*:*:*:*:*" }],
                      },
                      {
                        cpeMatch: [{ vulnerable: false, criteria: "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*" }],
                      },
                    ],
                  },
                ],
              },
            },
            {
              cve: {
                id: "CVE-SUMMARY-MATCH",
                descriptions: [{ lang: "en", value: "SampleWeb HTTP Server 2.4.0 through 2.4.50 flaw" }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.9, baseSeverity: "CRITICAL" } }] },
              },
            },
            {
              cve: {
                id: "CVE-CPE-EXACT",
                descriptions: [{ lang: "en", value: "Exact CPE match" }],
                metrics: { cvssMetricV2: [{ cvssData: { baseScore: 5.0 }, baseSeverity: "MEDIUM" }] },
                configurations: [
                  {
                    nodes: [
                      {
                        cpeMatch: [
                          {
                            vulnerable: true,
                            criteria: "cpe:2.3:a:sampleweb:http_server:2.4.49:*:*:*:*:*:*:*",
                          },
                        ],
                      },
                    ],
                  },
                ],
              },
            },
            {
              cve: {
                id: "CVE-CPE-RANGE-LOW",
                descriptions: [{ lang: "en", value: "Range lower score" }],
                metrics: { cvssMetricV30: [{ cvssData: { baseScore: 7.5, baseSeverity: "HIGH" } }] },
                configurations: [
                  {
                    nodes: [
                      {
                        cpeMatch: [
                          {
                            vulnerable: true,
                            criteria: "cpe:2.3:a:sampleweb:http_server:*:*:*:*:*:*:*:*",
                            versionStartExcluding: "2.4.48",
                            versionEndIncluding: "2.4.49",
                          },
                        ],
                      },
                    ],
                  },
                ],
              },
            },
            {
              cve: {
                id: "CVE-CPE-RANGE-HIGH",
                descriptions: [{ lang: "en", value: "Range higher score" }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL" } }] },
                configurations: [
                  {
                    nodes: [
                      {
                        cpeMatch: [
                          {
                            vulnerable: true,
                            criteria: "cpe:2.3:a:sampleweb:http_server:*:*:*:*:*:*:*:*",
                            versionStartIncluding: "2.4.0",
                            versionEndExcluding: "2.4.50",
                          },
                        ],
                      },
                    ],
                  },
                ],
              },
            },
          ],
        }),
        { status: 200 },
      );
    });
    const fallbackRes = await queryNvd("SampleWeb", "2.4.49", { resolveCpe: false });
    assert.equal(seenUrls.length, 2, "falls back to keywordSearch=cleanKeyword when version query returns 0");
    assert.deepEqual(
      fallbackRes.results.map((r) => r.id),
      ["CVE-CPE-RANGE-HIGH", "CVE-CPE-RANGE-LOW", "CVE-CPE-EXACT", "CVE-SUMMARY-MATCH"],
      "filters excluded versions and ranks CPE matches ahead of summary matches sorted by CVSS descending",
    );

    // 4. HTTP errors, size limit, malformed payload, invalid query
    nvdFetch.mock.mockImplementation(async () => new Response("rate limit", { status: 429 }));
    const err429 = await queryNvd("nginx");
    assert.deepEqual(err429, { results: [], error: "nvd-429" });

    nvdFetch.mock.mockImplementation(
      async () =>
        new Response("x".repeat(4 * 1024 * 1024 + 16), { status: 200 }),
    );
    const errStreamSize = await queryNvd("nginx");
    assert.deepEqual(errStreamSize.results, []);
    assert.match(String(errStreamSize.error), /too-large/);

    nvdFetch.mock.mockImplementation(async () => new Response("{broken-json", { status: 200 }));
    const errJson = await queryNvd("nginx");
    assert.deepEqual(errJson.results, []);
    assert.ok(errJson.error, "malformed JSON returns error");

    nvdFetch.mock.mockImplementation(
      async () => new Response(JSON.stringify({ vulnerabilities: "not-array" }), { status: 200 }),
    );
    const errShape = await queryNvd("nginx");
    assert.deepEqual(errShape, { results: [], error: "invalid-nvd-payload" });

    const errEmpty = await queryNvd("   ");
    assert.deepEqual(errEmpty, { results: [], error: "invalid-nvd-query" });

    // Tail pagination: when totalResults exceeds NVD_PAGE_SIZE (100), queryNvd
    // fetches the newest tail page (startIndex = totalResults - 100) and ranks 2026 CVEs first.
    const paginatedUrls = [];
    nvdFetch.mock.mockImplementation(async (url) => {
      const u = String(url);
      paginatedUrls.push(u);
      const parsed = new URL(u);
      const startIndex = Number(parsed.searchParams.get("startIndex") ?? "0");
      if (startIndex === 0) {
        return new Response(
          JSON.stringify({
            totalResults: 260,
            vulnerabilities: [
              {
                cve: {
                  id: "CVE-2018-7445",
                  descriptions: [{ lang: "en", value: "Legacy RouterOS SMB buffer overflow before 6.41.3." }],
                  metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL" } }] },
                },
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          totalResults: 260,
          vulnerabilities: [
            {
              cve: {
                id: "CVE-2026-84411",
                descriptions: [
                  { lang: "en", value: "The web management service in affected RouterOS versions contains a pre-auth RCE integer underflow." },
                ],
                metrics: {
                  cvssMetricV31: [
                    { cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL", vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } },
                  ],
                },
                configurations: [
                  {
                    nodes: [
                      {
                        cpeMatch: [
                          {
                            vulnerable: true,
                            criteria: "cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*",
                            versionStartIncluding: "7.0",
                            versionEndExcluding: "7.18",
                          },
                        ],
                      },
                    ],
                  },
                ],
              },
            },
          ],
        }),
        { status: 200 },
      );
    });
    const tailRes = await queryNvd("RouterOS");
    assert.ok(
      paginatedUrls.some((u) => u.includes("startIndex=160")),
      "queryNvd fetches tail page (startIndex=160 when totalResults=260)",
    );
    assert.equal(tailRes.results[0]?.id, "CVE-2026-84411", "recent 2026 CVE from tail page ranks ahead of 2018 entry");

    // Known CPE virtualMatchString + supplemental tail keywordSearch for awaiting-analysis CVEs:
    // "RouterOS", "7.16.1" queries virtualMatchString=cpe:2.3:o:mikrotik:routeros:7.16.1
    // AND supplements from tail keywordSearch="RouterOS" so both CPE-matched CVEs and
    // recent awaiting-analysis CVEs (configurations: [], no version string in prose) are kept.
    const verUrls = [];
    nvdFetch.mock.mockImplementation(async (url) => {
      const u = String(url);
      verUrls.push(u);
      const parsed = new URL(u);
      const vms = parsed.searchParams.get("virtualMatchString") ?? "";
      const startIndex = Number(parsed.searchParams.get("startIndex") ?? "0");
      if (vms) {
        return new Response(
          JSON.stringify({
            totalResults: 1,
            vulnerabilities: [
              {
                cve: {
                  id: "CVE-2026-86060",
                  descriptions: [{ lang: "en", value: "RouterOS SSH argument-handling flaw." }],
                  metrics: {
                    cvssMetricV40: [
                      { cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL", vectorString: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" } },
                    ],
                  },
                  configurations: [
                    {
                      nodes: [
                        {
                          cpeMatch: [
                            {
                              vulnerable: true,
                              criteria: "cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*",
                              versionStartIncluding: "7.0",
                              versionEndExcluding: "7.22",
                            },
                          ],
                        },
                      ],
                    },
                  ],
                },
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (startIndex === 0) {
        return new Response(
          JSON.stringify({
            totalResults: 260,
            vulnerabilities: [
              {
                cve: {
                  id: "CVE-2018-7445",
                  descriptions: [{ lang: "en", value: "Legacy RouterOS before 6.41.3" }],
                  metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL" } }] },
                },
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          totalResults: 260,
          vulnerabilities: [
            {
              cve: {
                id: "CVE-2026-84411",
                descriptions: [{ lang: "en", value: "The web management service in affected RouterOS versions contains an integer underflow." }],
                metrics: {
                  cvssMetricV40: [
                    { cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL", vectorString: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" } },
                  ],
                },
                configurations: [],
              },
            },
          ],
        }),
        { status: 200 },
      );
    });
    const routerVerRes = await queryNvd("RouterOS", "7.16.1");
    assert.ok(
      verUrls.some((u) => u.includes("virtualMatchString=cpe%3A2.3%3Ao%3Amikrotik%3Arouteros%3A7.16.1")),
      "known product+version queries NVD virtualMatchString CPE",
    );
    assert.ok(verUrls.some((u) => u.includes("startIndex=160")), "supplemental keywordSearch also fetches NVD tail page");
    assert.deepEqual(
      routerVerRes.results.map((r) => r.id),
      ["CVE-2026-86060", "CVE-2026-84411"],
      "retains CPE-matched CVEs plus recent awaiting-analysis RouterOS CVEs without configurations while excluding 2018 mismatches",
    );

    // PHP 8.3.33 keeps virtualMatchString PHP CVEs and rejects unrelated unanalyzed web-app summaries mentioning .php
    nvdFetch.mock.mockImplementation(async (url) => {
      const parsed = new URL(String(url));
      if (parsed.searchParams.get("virtualMatchString")) {
        return new Response(
          JSON.stringify({
            totalResults: 1,
            vulnerabilities: [
              {
                cve: {
                  id: "CVE-2026-93682",
                  descriptions: [{ lang: "en", value: "In PHP before 8.3.34, HTTP stream wrapper issue." }],
                  metrics: { cvssMetricV31: [{ cvssData: { baseScore: 8.1, baseSeverity: "HIGH" } }] },
                },
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          totalResults: 1,
          vulnerabilities: [
            {
              cve: {
                id: "CVE-2026-142691",
                descriptions: [{ lang: "en", value: "Dolibarr ERP CRM 8.0.0 through 24.0.4 allows auth bypass via admin/user.php" }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 8.1, baseSeverity: "HIGH" } }] },
              },
            },
          ],
        }),
        { status: 200 },
      );
    });
    const phpRes = await queryNvd("PHP", "8.3.33");
    assert.deepEqual(
      phpRes.results.map((r) => r.id),
      ["CVE-2026-93682"],
      "PHP 8.3.33 returns real PHP CPE CVEs and rejects unrelated .php app advisories",
    );

    // Dynamic CPE resolution via /cpes/2.0: pickCpePrefixFromProducts + cached resolveDynamicCpe + queryNvd
    assert.equal(
      pickCpePrefixFromProducts("Cacti", [
        { cpe: { cpeName: "cpe:2.3:a:cacti:cacti:1.2.25:*:*:*:*:*:*:*" } },
        { cpe: { cpeName: "cpe:2.3:a:cacti:cacti:1.2.26:*:*:*:*:*:*:*" } },
        { cpe: { cpeName: "cpe:2.3:a:cacti:superlinks:1.4:*:*:*:*:*:*:*" } },
      ]),
      "cpe:2.3:a:cacti:cacti",
      "pickCpePrefixFromProducts picks dominant matching product CPE prefix",
    );
    assert.equal(
      pickCpePrefixFromProducts("Dolibarr", [
        {
          cpe: {
            cpeName: "cpe:2.3:a:dolibarr:dolibarr:3.1.0:*:*:*:*:*:*:*",
            deprecated: true,
            deprecatedBy: [{ cpeName: "cpe:2.3:a:dolibarr:dolibarr_erp\\/crm:3.1.0:*:*:*:*:*:*:*" }],
          },
        },
        {
          cpe: {
            cpeName: "cpe:2.3:a:dolibarr:dolibarr:3.2.0:*:*:*:*:*:*:*",
            deprecated: true,
            deprecatedBy: [{ cpeName: "cpe:2.3:a:dolibarr:dolibarr_erp\\/crm:3.2.0:*:*:*:*:*:*:*" }],
          },
        },
      ]),
      "cpe:2.3:a:dolibarr:dolibarr_erp\\/crm",
      "pickCpePrefixFromProducts follows deprecatedBy redirect for deprecated CPEs",
    );
    assert.equal(
      pickCpePrefixFromProducts("Zyxel", [
        { cpe: { cpeName: "cpe:2.3:h:zyxel:p-660hw:1.0:*:*:*:*:*:*:*" } },
        { cpe: { cpeName: "cpe:2.3:h:zyxel:p-660hw_t3:1.0:*:*:*:*:*:*:*" } },
      ]),
      null,
      "pickCpePrefixFromProducts rejects vendor-only hardware model mismatches",
    );

    const dynCachePath = path.join(nvdStateDir, "cve-cache", "cpe-prefixes.json");
    let cpeApiCalls = 0;
    const dynVms = [];
    nvdFetch.mock.mockImplementation(async (url) => {
      const parsed = new URL(String(url));
      if (parsed.pathname.includes("/cpes/")) {
        cpeApiCalls += 1;
        const q = parsed.searchParams.get("keywordSearch") ?? "";
        if (q === "Dolibarr") {
          return new Response(
            JSON.stringify({
              totalResults: 2,
              products: [
                {
                  cpe: {
                    cpeName: "cpe:2.3:a:dolibarr:dolibarr:3.1.0:*:*:*:*:*:*:*",
                    deprecated: true,
                    deprecatedBy: [{ cpeName: "cpe:2.3:a:dolibarr:dolibarr_erp\\/crm:3.1.0:*:*:*:*:*:*:*" }],
                  },
                },
                {
                  cpe: {
                    cpeName: "cpe:2.3:a:dolibarr:dolibarr:3.2.0:*:*:*:*:*:*:*",
                    deprecated: true,
                    deprecatedBy: [{ cpeName: "cpe:2.3:a:dolibarr:dolibarr_erp\\/crm:3.2.0:*:*:*:*:*:*:*" }],
                  },
                },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            totalResults: 2,
            products: [
              { cpe: { cpeName: "cpe:2.3:h:zyxel:p-660hw:1.0:*:*:*:*:*:*:*" } },
            ],
          }),
          { status: 200 },
        );
      }
      const vms = parsed.searchParams.get("virtualMatchString") ?? "";
      if (vms) dynVms.push(vms);
      return new Response(
        JSON.stringify({
          totalResults: 1,
          vulnerabilities: [
            {
              cve: {
                id: "CVE-2026-142691",
                descriptions: [{ lang: "en", value: "Dolibarr ERP CRM 8.0.0 through 24.0.4 auth bypass." }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 8.1, baseSeverity: "HIGH" } }] },
              },
            },
          ],
        }),
        { status: 200 },
      );
    });
    const dyn1 = await queryNvd("Dolibarr", "18.0.5", { cpeCachePath: dynCachePath });
    assert.equal(cpeApiCalls, 1, "first lookup for unlisted product queries NVD /cpes/2.0 once");
    assert.equal(
      dynVms[0],
      "cpe:2.3:a:dolibarr:dolibarr_erp\\/crm:18.0.5",
      "dynamically resolved CPE dispatches virtualMatchString query",
    );
    assert.equal(dyn1.results[0]?.id, "CVE-2026-142691");
    assert.ok(fs.existsSync(dynCachePath), "dynamic CPE prefix cache file is persisted on disk");

    const dyn2Resolved = await resolveDynamicCpe("Dolibarr", "19.0.1", { cachePath: dynCachePath });
    assert.equal(
      dyn2Resolved,
      "cpe:2.3:a:dolibarr:dolibarr_erp\\/crm:19.0.1",
      "second lookup hits disk cache for newly discovered prefix",
    );
    assert.equal(cpeApiCalls, 1, "cached prefix makes 0 extra /cpes/2.0 calls");

    const zyxelRes = await queryNvd("Zyxel", "1.0", { cpeCachePath: dynCachePath });
    assert.equal(cpeApiCalls, 2, "vendor-only Zyxel checks /cpes/2.0 once");
    assert.ok(Array.isArray(zyxelRes.results), "vendor-only rejection falls back cleanly to keywordSearch");
  } finally {
    nvdFetch.mock.restore();
    if (savedNvdKey === undefined) delete process.env.NVD_API_KEY;
    else process.env.NVD_API_KEY = savedNvdKey;
    if (savedStateRoot === undefined) delete process.env.HARNESS_STATE_ROOT;
    else process.env.HARNESS_STATE_ROOT = savedStateRoot;
    fs.rmSync(nvdStateDir, { recursive: true, force: true });
  }

  // Test the adapter and multiSourceLookup deterministically, without assuming a Kali host/database.
  const execution = mock.method(childProcess, "execFileSync", (binary, argv, options) => {
    assert.equal(binary, "searchsploit");
    assert.deepEqual(argv, ["-j", "apache", "2.4.49"]);
    assert.equal(options.timeout, 15000);
    assert.equal(options.maxBuffer, 2 * 1024 * 1024);
    return JSON.stringify({
      RESULTS_EXPLOIT: [{
        Title: "Synthetic test entry",
        "EDB-ID": "123456",
        Path: "/synthetic/entry.txt",
        Codes: "CVE-2024-0001;not-a-cve",
      }],
    });
  });
  syncBuiltinESMExports();
  try {
    const ssResult = querySearchsploit("apache", "2.4.49");
    assert.equal(ssResult.results[0]?.source, "searchsploit");
    assert.equal(ssResult.results[0].id, "EDB-123456");
    assert.equal(ssResult.results[0].summary, "Synthetic test entry");
    assert.deepEqual(ssResult.results[0].aliases, ["CVE-2024-0001"]);
    execution.mock.mockImplementation(() => JSON.stringify({ RESULTS_EXPLOIT: [] }));
    assert.deepEqual(querySearchsploit("apache", "2.4.49"), { results: [] });
    execution.mock.mockImplementation(() => {
      const error = new Error("spawnSync searchsploit ENOENT");
      error.code = "ENOENT";
      throw error;
    });
    assert.deepEqual(querySearchsploit("apache", "2.4.49"), {
      results: [], error: "searchsploit not installed",
    });
    execution.mock.mockImplementation(() => "invalid json");
    const malformed = querySearchsploit("apache", "2.4.49");
    assert.deepEqual(malformed.results, []);
    assert.ok(malformed.error, "malformed output is not a clean empty lookup");

    // multiSourceLookup: service queries NVD + searchsploit; package skips NVD
    const msFetch = mock.method(globalThis, "fetch", async () =>
      new Response(
        JSON.stringify({
          vulnerabilities: [
            {
              cve: {
                id: "CVE-2024-9999",
                descriptions: [{ lang: "en", value: "Apache 2.4.49 test" }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 8.1, baseSeverity: "HIGH" } }] },
              },
            },
          ],
        }),
        { status: 200 },
      ),
    );
    execution.mock.mockImplementation(() =>
      JSON.stringify({
        RESULTS_EXPLOIT: [
          { Title: "Multi exploit", "EDB-ID": "55555", Path: "/x/55555.py", Codes: "CVE-2024-9999" },
        ],
      }),
    );
    try {
      const svcLookup = await multiSourceLookup("Apache", "2.4.49");
      assert.deepEqual(svcLookup.sources, ["nvd", "searchsploit"]);
      assert.equal(svcLookup.results.length, 2);
      assert.equal(svcLookup.results[0].source, "nvd");
      assert.equal(svcLookup.results[1].source, "searchsploit");

      const pkgLookup = await multiSourceLookup("npm:express", "4.17.1");
      assert.deepEqual(pkgLookup.sources, ["searchsploit"], "package tech skips NVD in multiSourceLookup");
      assert.equal(pkgLookup.results.length, 1);
      assert.equal(pkgLookup.results[0].source, "searchsploit");
    } finally {
      msFetch.mock.restore();
    }

    // CISA KEV cache + FIRST EPSS + enrichCveResults + enriched multiSourceLookup
    const enrichDir = fs.mkdtempSync(path.join(os.tmpdir(), "harness-kev-cache-"));
    const kevCacheFile = path.join(enrichDir, "cisa-kev.json");
    let kevCalls = 0;
    const intelFetch = mock.method(globalThis, "fetch", async (url, init) => {
      const u = String(url);
      assert.equal(init.redirect, "error");
      if (u.includes("known_exploited_vulnerabilities.json")) {
        kevCalls++;
        return new Response(
          JSON.stringify({
            vulnerabilities: [
              { cveID: "CVE-2024-1111", dateAdded: "2024-01-01", dueDate: "2024-01-22", knownRansomwareCampaignUse: "Known" },
            ],
          }),
          { status: 200 },
        );
      }
      if (u.includes("api.first.org/data/v1/epss")) {
        return new Response(
          JSON.stringify({
            data: [
              { cve: "CVE-2024-1111", epss: "0.91", percentile: "0.99" },
              { cve: "CVE-2024-2222", epss: "0.35", percentile: "0.85" },
            ],
          }),
          { status: 200 },
        );
      }
      if (u.includes("services.nvd.nist.gov")) {
        return new Response(
          JSON.stringify({
            vulnerabilities: [
              {
                cve: {
                  id: "CVE-2024-3333",
                  descriptions: [{ lang: "en", value: "Local issue" }],
                  metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.8, baseSeverity: "HIGH", vectorString: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" } }] },
                },
              },
              {
                cve: {
                  id: "CVE-2024-2222",
                  descriptions: [{ lang: "en", value: "Remote issue" }],
                  metrics: { cvssMetricV31: [{ cvssData: { baseScore: 5.5, baseSeverity: "MEDIUM", vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N" } }] },
                },
              },
              {
                cve: {
                  id: "CVE-2024-1111",
                  descriptions: [{ lang: "en", value: "KEV remote issue" }],
                  metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.5, baseSeverity: "HIGH", vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" } }] },
                },
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });
    try {
      const kev1 = await queryCisaKev({ cachePath: kevCacheFile });
      assert.equal(kevCalls, 1);
      assert.equal(kev1.cached, false);
      assert.equal(kev1.entries.get("CVE-2024-1111")?.ransomware, true);
      const kev2 = await queryCisaKev({ cachePath: kevCacheFile });
      assert.equal(kevCalls, 1, "KEV uses warm disk cache within TTL");
      assert.equal(kev2.cached, true);

      const epssRes = await queryFirstEpss(["cve-2024-1111", "CVE-2024-2222", "not-a-cve"]);
      assert.equal(epssRes.scores.get("CVE-2024-1111")?.epss, 0.91);

      const enriched = await multiSourceLookup("OpenSSH", "8.2p1 Ubuntu-4ubuntu0.5", {
        enrich: true,
        filterLocalOnly: true,
        kevCachePath: kevCacheFile,
      });
      assert.ok(enriched.warnings?.length === 1 && /backported/i.test(enriched.warnings[0]));
      assert.ok(enriched.sources.includes("cisa-kev"));
      assert.ok(enriched.sources.includes("first-epss"));
      assert.ok(!enriched.results.some((r) => r.id === "CVE-2024-3333"), "filterLocalOnly omits AV:L CVE");
      assert.equal(enriched.results[0].id, "CVE-2024-1111", "KEV/hot CVE ranks first");
      assert.equal(enriched.results[0].priority, "hot");
      assert.equal(enriched.results[0].kev, true);

      const offlineErr = await enrichCveResults(
        [{ id: "CVE-2024-4444", source: "nvd", summary: "Remote bug", severity: "CVSS:3.1 6.5 MEDIUM", aliases: [], fixed: [], vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" }],
        { skipNetwork: true },
      );
      assert.equal(offlineErr.results[0].attackScope, "external");
      assert.equal(offlineErr.results[0].priority, "standard");

      // Invalid KEV payload rejected
      intelFetch.mock.mockImplementation(async () =>
        new Response(JSON.stringify({ vulnerabilities: [{ cve: { id: "CVE-1" } }] }), { status: 200 }),
      );
      const badKev = await queryCisaKev({ cachePath: path.join(enrichDir, "bad-kev.json") });
      assert.equal(badKev.error, "invalid-kev-payload");

      // Wave 3 audit (#20): empty KEV feed and future-dated cache are rejected
      intelFetch.mock.mockImplementation(async () =>
        new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 }),
      );
      const emptyKev = await queryCisaKev({ cachePath: path.join(enrichDir, "empty-kev.json") });
      assert.equal(emptyKev.error, "invalid-kev-payload", "empty KEV vulnerabilities list is rejected");

      const futureCache = path.join(enrichDir, "future-kev.json");
      fs.writeFileSync(
        futureCache,
        JSON.stringify({
          fetchedAt: Date.now() + 86_400_000,
          vulnerabilities: [{ cveID: "CVE-2024-8888", knownRansomwareCampaignUse: "Known" }],
        }),
      );
      let futureRefetched = false;
      intelFetch.mock.mockImplementation(async () => {
        futureRefetched = true;
        return new Response(
          JSON.stringify({
            vulnerabilities: [{ cveID: "CVE-2024-1111", knownRansomwareCampaignUse: "Known" }],
          }),
          { status: 200 },
        );
      });
      const futRes = await queryCisaKev({ cachePath: futureCache });
      assert.equal(futureRefetched, true, "future-dated KEV cache is rejected and refetched");
      assert.equal(futRes.cached, false);

      // Wave 3 audit (#14 & #20): queryFirstEpss chunks >50 CVEs into batches of 50 and validates [0,1] bounds
      const epssBatches = [];
      intelFetch.mock.mockImplementation(async (url) => {
        const u = String(url);
        if (u.includes("api.first.org/data/v1/epss")) {
          const parsed = new URL(u);
          const list = (parsed.searchParams.get("cve") ?? "").split(",").filter(Boolean);
          epssBatches.push(list.length);
          return new Response(
            JSON.stringify({
              data: [
                ...list.map((cve) => ({ cve, epss: "0.25", percentile: "0.8" })),
                { cve: "CVE-2024-9901", epss: "1.5", percentile: "0.9" },
                { cve: "CVE-2024-9902", epss: "", percentile: "0.5" },
                { cve: "CVE-2024-9903", epss: null, percentile: "0.5" },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response("not found", { status: 404 });
      });
      const cve65 = Array.from({ length: 65 }, (_, idx) => `CVE-2024-${1000 + idx}`);
      const epssBatchRes = await queryFirstEpss(cve65);
      assert.deepEqual(epssBatches, [50, 15], "queryFirstEpss chunks 65 CVEs into batches of 50 and 15");
      assert.equal(epssBatchRes.scores.get("CVE-2024-1064")?.epss, 0.25, "65th CVE score is populated");
      assert.equal(epssBatchRes.scores.get("CVE-2024-9901"), undefined, "out-of-range epss > 1 rejected");
      assert.equal(epssBatchRes.scores.get("CVE-2024-9902"), undefined, "blank epss rejected");
      assert.equal(epssBatchRes.scores.get("CVE-2024-9903"), undefined, "null epss rejected");

      // Wave 3 audit (#15): CVSS v2 AV:L, remote Linux kernel exception, distro tags & tech version, alias local_only propagation, case-insensitive searchsploit CVE
      assert.equal(classifyCveScope("(AV:L/AC:L/Au:N/C:C/I:C/A:C)"), "local_only", "CVSS v2 AV:L classifies as local_only");
      assert.notEqual(
        classifyCveScope(null, "In the Linux kernel, the following vulnerability has been resolved: remote unauthenticated RCE over a network"),
        "local_only",
        "remote network kernel CVE is not misclassified as local_only",
      );
      assert.ok(detectDistroBackport("OpenSSH 8.2"), "embedded daemon version in tech string triggers backport warning");
      assert.ok(detectDistroBackport("curl", "7.88.1-10+deb12u5"), "deb12u5 tag triggers backport warning");
      assert.ok(detectDistroBackport("httpd", "2.4.37-65.el8_10"), "el8_10 tag triggers backport warning");

      const aliasProp = await enrichCveResults(
        [
          { id: "CVE-2024-7777", source: "nvd", summary: "Local escalation", severity: "CVSS:3.1 7.8 HIGH", vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", aliases: [], fixed: [] },
          { id: "EDB-7777", source: "searchsploit", summary: "Exploit for local bug", severity: null, aliases: ["CVE-2024-7777"], fixed: [], hasPublicExploit: true },
        ],
        { skipNetwork: true },
      );
      assert.equal(
        aliasProp.results.find((r) => r.id === "EDB-7777")?.attackScope,
        "local_only",
        "searchsploit row inherits local_only attackScope from matching NVD CVE alias",
      );

      // Wave 3 audit (#16): CPE skips searchsploit & queryNvd honors aborted signal
      execution.mock.mockImplementation(() =>
        JSON.stringify({ RESULTS_EXPLOIT: [{ Title: "lowercase code", "EDB-ID": "99", Codes: "cve-2024-0099" }] }),
      );
      assert.deepEqual(querySearchsploit("nginx").results[0]?.aliases, ["CVE-2024-0099"], "querySearchsploit uppercases CVE aliases");
      const aborted = new AbortController();
      aborted.abort(new Error("cancelled"));
      const abortedNvd = await queryNvd("nginx", undefined, { signal: aborted.signal });
      assert.match(String(abortedNvd.error), /cancelled|aborted/i, "queryNvd honors aborted options.signal");
      let ssCalledForCpe = false;
      execution.mock.mockImplementation(() => {
        ssCalledForCpe = true;
        return JSON.stringify({ RESULTS_EXPLOIT: [] });
      });
      intelFetch.mock.mockImplementation(async () =>
        new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 }),
      );
      const cpeRes = await multiSourceLookup("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*");
      assert.equal(ssCalledForCpe, false, "CPE query skips searchsploit");
      assert.ok(!cpeRes.sources.includes("searchsploit"));
    } finally {
      intelFetch.mock.restore();
      fs.rmSync(enrichDir, { recursive: true, force: true });
    }
  } finally {
    execution.mock.restore();
    syncBuiltinESMExports();
  }

  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "harness-cve-"));
  process.env.HARNESS_STATE_ROOT = path.join(workspace, "state");
  process.env.HARNESS_CORE = CORE;
  try {
    const fixture = makeContext(workspace);
    const unload = await jiti(path.join(CORE, "opencode", "plugin.ts")).default.setup(
      fixture.ctx,
    );
    try {
      const tool = fixture.tools.get("cyber_cve");
      assert.ok(tool, "the CVE tool is registered");
      const context = {
        sessionID: "ses_cve",
        agent: "build",
        messageID: "msg_cve",
        id: "call_cve",
        progress: () => {},
        signal: new AbortController().signal,
      };
      await assert.rejects(
        () =>
          tool.execute(
            { action: "lookup", ecosystem: "Wrong", package: "x" },
            context,
          ),
        /ecosystem/,
        "an unknown ecosystem is refused",
      );
      await assert.rejects(
        () =>
          tool.execute(
            { action: "lookup", ecosystem: "PyPI", package: "bad name!" },
            context,
          ),
        /package name/,
        "an invalid package name is refused",
      );
      await assert.rejects(
        () =>
          tool.execute(
            {
              action: "lookup",
              ecosystem: "PyPI",
              package: "requests",
              version: "1 2",
            },
            context,
          ),
        /version/,
        "an invalid version is refused",
      );

      // search action validation
      await assert.rejects(
        () => tool.execute({ action: "search" }, context),
        /technology/,
        "search without a technology name is refused",
      );
      await assert.rejects(
        () => tool.execute({ action: "search", technology: "" }, context),
        /technology/,
        "search with an empty technology name is refused",
      );
      const prevSearchFetch = globalThis.fetch;
      globalThis.fetch = async () =>
        new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
      try {
        const aliasSearch = JSON.parse(
          (await tool.execute({ action: "search", query: "nginx" }, context)).content,
        );
        assert.ok(
          Array.isArray(aliasSearch.results),
          "cyber_cve action=search accepts query as alias for technology",
        );
      } finally {
        globalThis.fetch = prevSearchFetch;
      }

      // Distro banner version stripping (8.9p1-3ubuntu0.6 == 8.9p1), CPE product filtering, and partial EPSS scores.
      const { compareVersions, multiSourceLookup: cveLookup } = jiti(
        path.join(CORE, "src", "cve-sources.ts"),
      );
      assert.equal(
        compareVersions("8.9p1-3ubuntu0.6", "8.9p1"),
        0,
        "distro packaging revision -3ubuntu0.6 strips cleanly from OpenSSH banner",
      );
      assert.equal(
        compareVersions("2.4.52-1ubuntu4.7", "2.4.52"),
        0,
        "distro packaging revision -1ubuntu4.7 strips cleanly from Apache banner",
      );
      let epssCalls = 0;
      const prevFetch = globalThis.fetch;
      globalThis.fetch = async (url) => {
        const u = String(url);
        if (u.includes("services.nvd.nist.gov")) {
          const vulns = Array.from({ length: 55 }, (_, idx) => ({
            cve: {
              id: `CVE-2024-${1000 + idx}`,
              descriptions: [{ lang: "en", value: "OpenSSH 8.9p1 issue" }],
              metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.5, baseSeverity: "HIGH" } }] },
              configurations: [
                {
                  nodes: [
                    {
                      cpeMatch: [
                        {
                          vulnerable: true,
                          criteria: idx === 0
                            ? "cpe:2.3:a:unrelated_vendor:unrelated_app:*:*:*:*:*:*:*:*"
                            : "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                          versionEndIncluding: "8.9p1",
                        },
                      ],
                    },
                  ],
                },
              ],
            },
          }));
          return new Response(JSON.stringify({ vulnerabilities: vulns }), { status: 200 });
        }
        if (u.includes("api.first.org")) {
          epssCalls += 1;
          if (epssCalls === 1) {
            return new Response(
              JSON.stringify({ data: [{ cve: "CVE-2024-1001", epss: "0.42", percentile: "0.9" }] }),
              { status: 200 },
            );
          }
          return new Response("upstream error", { status: 503 });
        }
        if (u.includes("cisa.gov")) {
          return new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
        }
        return new Response("{}", { status: 404 });
      };
      try {
        const out = await cveLookup("openssh", "8.9p1-3ubuntu0.6", { enrich: true });
        assert.equal(
          out.results.some((r) => r.id === "CVE-2024-1000"),
          false,
          "unrelated CPE vendor/product is filtered out from cpe-match",
        );
        const matchedCve = out.results.find((r) => r.id === "CVE-2024-1001");
        assert.ok(matchedCve, "OpenSSH distro banner matches <=8.9p1 CPE range");
        assert.equal(matchedCve.epss, 0.42, "partial EPSS scores from batch 1 survive batch 2 error");
      } finally {
        globalThis.fetch = prevFetch;
      }

      // Inline version extraction & splitTechnologyAndVersion / resolveKnownCpe helpers
      assert.deepEqual(
        splitTechnologyAndVersion("Jenkins", "Jenkins 2.555.2", undefined),
        { tech: "Jenkins", version: "2.555.2" },
        "splitTechnologyAndVersion extracts trailing version from query when technology omits it",
      );
      assert.deepEqual(
        splitTechnologyAndVersion(undefined, "Grafana 12.4.3", undefined),
        { tech: "Grafana", version: "12.4.3" },
        "splitTechnologyAndVersion extracts technology + version from query alone",
      );
      assert.equal(
        resolveKnownCpe("phpMyAdmin", "5.2.1"),
        "cpe:2.3:a:phpmyadmin:phpmyadmin:5.2.1",
      );

      const inlineUrls = [];
      const prevInlineFetch = globalThis.fetch;
      globalThis.fetch = async (url) => {
        const u = String(url);
        inlineUrls.push(u);
        return new Response(JSON.stringify({ totalResults: 0, vulnerabilities: [] }), { status: 200 });
      };
      try {
        const jenkinsSearch = JSON.parse(
          (await tool.execute({ action: "search", technology: "Jenkins", query: "Jenkins 2.555.2" }, context)).content,
        );
        assert.equal(jenkinsSearch.query, "Jenkins");
        assert.equal(jenkinsSearch.version, "2.555.2", "cyber_cve search extracts version from query");
        assert.ok(
          inlineUrls.some((u) => u.includes("virtualMatchString=cpe%3A2.3%3Aa%3Ajenkins%3Ajenkins%3A2.555.2")),
          "cyber_cve dispatches parsed Jenkins version to NVD virtualMatchString",
        );

        const grafanaSearch = JSON.parse(
          (await tool.execute({ action: "search", query: "Grafana 12.4.3" }, context)).content,
        );
        assert.equal(grafanaSearch.query, "Grafana");
        assert.equal(grafanaSearch.version, "12.4.3", "cyber_cve search extracts version from standalone query");
        assert.ok(
          inlineUrls.some((u) => u.includes("virtualMatchString=cpe%3A2.3%3Aa%3Agrafana%3Agrafana%3A12.4.3")),
          "cyber_cve dispatches parsed Grafana version to NVD virtualMatchString",
        );
      } finally {
        globalThis.fetch = prevInlineFetch;
      }

      // Direct CVE-ID lookup via queryNvd + cyber_cve(action="lookup"|"search", cve="CVE-...")
      const seenNvdUrls = [];
      const prevFetch2 = globalThis.fetch;
      globalThis.fetch = async (url) => {
        const u = String(url);
        if (u.includes("services.nvd.nist.gov")) {
          seenNvdUrls.push(u);
          return new Response(
            JSON.stringify({
              vulnerabilities: [
                {
                  cve: {
                    id: "CVE-2024-27956",
                    descriptions: [{ lang: "en", value: "SQL injection in WordPress Automatic plugin." }],
                    metrics: {
                      cvssMetricV31: [
                        {
                          cvssData: {
                            baseScore: 9.8,
                            baseSeverity: "CRITICAL",
                            vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                          },
                        },
                      ],
                    },
                  },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (u.includes("api.first.org")) {
          return new Response(JSON.stringify({ data: [] }), { status: 200 });
        }
        if (u.includes("cisa.gov")) {
          return new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
        }
        return new Response("{}", { status: 404 });
      };
      try {
        const cveTool = fixture.tools.get("cyber_cve");
        const directLookup = JSON.parse(
          (await cveTool.execute({ action: "lookup", cve: "cve-2024-27956" }, { sessionID: "ses-cve-id" })).content,
        );
        assert.equal(directLookup.query, "CVE-2024-27956", "direct cve lookup normalizes CVE id");
        assert.ok(
          seenNvdUrls.some((u) => u.includes("cveId=CVE-2024-27956")),
          "direct CVE id queries NVD v2 using cveId parameter",
        );
        assert.ok(
          directLookup.results.some((r) => r.id === "CVE-2024-27956"),
          "direct cve lookup returns matched NVD entry",
        );

        const directSearch = JSON.parse(
          (await cveTool.execute({ action: "search", cve: "CVE-2024-27956" }, { sessionID: "ses-cve-id" })).content,
        );
        assert.ok(
          directSearch.results.some((r) => r.id === "CVE-2024-27956"),
          "action=search also accepts cve parameter",
        );

        await assert.rejects(
          () => cveTool.execute({ action: "lookup", cve: "not-a-cve" }, { sessionID: "ses-cve-id" }),
          /Invalid CVE identifier/,
          "malformed cve parameter is rejected cleanly",
        );
        await assert.rejects(
          () => cveTool.execute({ action: "lookup", technology: "Keycloak" }, { sessionID: "ses-cve-id" }),
          /action="search"/,
          "lookup with technology guides caller to action=search instead of cryptic ecosystem error",
        );
      } finally {
        globalThis.fetch = prevFetch2;
      }
    } finally {
      if (typeof unload === "function") unload();
    }
  } finally {
    await unloadPlugins();
    fs.rmSync(workspace, { recursive: true, force: true });
  }
};
