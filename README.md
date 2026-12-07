# Harness core

Evidence and mission-tracking kernel for OpenCode v2. Observations, findings,
tasks and methods live in a shared state that stays independent of the host.
The adapter is in `opencode/`; `src/` uses Node's native modules.
Node 24 or newer is required. Command supervision needs a `node` executable
the server can reach (`HARNESS_NODE` can pin its path). Off Linux, pass
`argv`; process-group ownership stays Linux-only.
A trace capture runs `qterminal` inside an isolated `Xvfb` display by default
(`HARNESS_CAPTURE_XVFB=off` disables it) so it never touches the operator's
desktop or steals foreground focus; without `Xvfb`/display, or with
`HARNESS_CAPTURE_TERMINAL=off`, a printed rendering is produced instead
(Python 3 and Pillow). `cyber_capture action="browser"` captures pages via an
isolated temporary Chromium profile under `Xvfb` (or `--headless=new`), an
explicit loopback CDP port, or an existing PNG file. Capturing an arbitrary
desktop window (`action="shot"`) needs X11 (`import`, `identify`) and a display.

## Install in OpenCode v2

The verified native version is **2.0.26**, npm package `@opencode/cli`, command
`opencode2`. The `opencode-ai` package belongs to the other version line.

Set `HARNESS_CORE` to the absolute path of this repository. Add the `opencode/`
**directory** to the `plugins` array of the existing configuration, keeping the
other settings and plugins:

```json
{
  "plugins": ["/absolute/path/harness-core/opencode"],
  "permissions": [
    {"action": "harness_operator", "resource": "*", "effect": "ask"}
  ]
}
```

The directory exposes `index.ts`. Discovery through
`~/.config/opencode/plugins/harness-core` is another option; choose a single
method to avoid a duplicate plugin identifier. Wait for the host to activate the
plugin before reading its catalogue. Then check `harness-core.proof` in
`plugin.list` and the two procedures in `skill.list`.

All procedures and methods shipped under `.opencode/skills/` (`capitaliser-cyber`,
`rapports-cyber`, `harness-cyber-playbooks`, and the 60 `harness-*` methods)
are registered dynamically by the plugin from the repository, alongside active
learned methods. The adapter also registers the TUI Coverage Tree sidebar/footer
panel (`opencode/tui.tsx`, `/tasks` and `/tasks-open` commands) using OpenTUI's
native `solid-js` exports (`For`, `Show`, `createEffect`, `createSignal`).
Shipped playbooks integrate Burp Suite MCP workflows (`burpsuite_repeater_send_request`,
`burpsuite_collaborator_*`, `burpsuite_intruder_start_attack`,
`burpsuite_get_proxy_history`, `burpsuite_proxy_get_websockets`) and cover
business-logic/adversarial auditing (`harness-counter-logic`), modern web/API/auth
checks (HTTP/2 single-packet concurrency, desync/cache deception, CSPT,
Next.js/RSC, SAML/MFA/recovery), Active Directory (`harness-ad-enum`, ADCS
ESC1–ESC16), pivoting (`harness-network-pivot`, `ssh-mcp`/Ligolo/Chisel),
read-only Cloud/Kubernetes boundaries, mobile (Android/iOS/Flutter), Post-Quantum
Crypto Readiness (`harness-crypto-tls` with browser-ordered `X25519MLKEM768`
probes and `sshamble`), multi-engine secret scanning (`harness-secret-scan` with
`gitleaks`, `trufflehog`, and `kingfisher`), and model-agnostic LLM/prompt-injection
assessment (`harness-llm-security` from small open-weight runtimes up to frontier
and agentic applications). To mirror them into `~/.config/opencode/skills/` as
well, run `node scripts/sync-skills.cjs` (`--dry-run` / `--check` supported).
The method catalogue is also declared in `src/routing.ts` (enforced on
`web`, `auth`, `logic`, `redteam`, `component`, `ad`, `pivot`, `mobile`, `binary`,
`container`, and `cloud` routes) with a cache-coherent import and fallback on
host reloads so `cyber_finding create` never accepts a missed load or crashes on
stale module caches.

## Guarantees and limits

- Operational observations are immutable and confined to their scope. The
  fingerprint covers the whole output, even beyond the kept excerpt. Inputs and
  outputs shown to the model are redacted, and MCP calls returning
  `result.isError === true` are recorded as failed observations (`success: false`).
- Exploit findings require both a linked capture and executed `pocs/` proof checked
  by `isPocEvidence()` (`src/prompt-inject.ts`), which recursively unwraps wrappers
  (`env`, `sudo`, `timeout`, `proxychains4`, `xargs`, `eval`, `exec`) and rejects
  passive utilities, inline `-c`/`-e`/`-m`/`-r` spoofs, info-only `--version`/`--help`
  flags, and non-executing `code` mentions.
- The investigation engine (`src/investigation.ts`, `src/phases.ts`) isolates state
  per mission, uses recent-window phase detection (`recentTools`), excludes
  in-flight `cyber_process` launches/polls from `BACKTRACK` failure streaks, drives
  `DEEPEN`/`CROSS-REFERENCE` and word-boundary escalation hints from both hypotheses
  and active platform findings (ignoring `disproven`/`rejected`/`duplicate`), and
  matches counter-logic vectors against open child subtasks.
- Launching a command does not prove it succeeded. `cyber_process read`
  (with optional bounded `waitMs` waiting and fail-closed PID/zombie identity
  checks) reads the whole trace and only reports a successful result after a
  clean exit with code 0. States: `running`, `succeeded`, `failed`, `timed_out`,
  `stopped`, `unknown`. An old process without a reliable result stays `unknown`.
- The Node supervisor is independent of the server. Default deadline: 120 s;
  maximum: 600 s. On Linux, descendants in the group that outlive their parent
  are killed and make the result fail. Off Linux the supervisor signals the
  child it spawned; a program that starts other processes is not fully owned.
- Registry commands and reads are redacted. Full traces, results and control
  files stay local, under restricted access. The control key of a run is never
  returned to the model.
- A lock covers every task mutation. A conflict asks for a retry. Tasks are not
  truncated to the last twenty. A missing or blocked dependency prevents
  starting; a closure without valid evidence stays visible as a blocker on
  resume.
- Verifying a finding binds its revision to fresh `reproduction` and
  `negative-control` observations with distinct outputs covering every declared
  criterion, attested via `cyber_verification action="attest"` **from that same
  independent session** after finding creation and after any reopened
  validation. Disproven or closed findings cannot be verified, and verification
  is not human approval. A marker proves the observed result; the analysis must
  justify the impact.
- **Untrusted target data & prompt-injection defense (`src/untrusted.ts`)**:
  strips invisible/bidi smuggling characters, runs bounded prompt-injection
  signal detection (EN/FR instruction overrides, workflow hijacks, report
  injection, and Llama-3/ChatML/XML role-boundary spoofing), and wraps untrusted
  content in random-nonce fences (`<<<UNTRUSTED_DATA ...>>>` via `fenceUntrusted`)
  across `lessonPrompt`, `cyber_review`, and remote HTTP(S) `SourceSynchronizer`
  ingestion.
- The harness tracks evidence and permissions. It is not a network sandbox and
  does not infer a target authorisation from a folder. Define the mandate and
  the scope in the mission.

Native shell permissions remain mandatory. On 2.0.26, the fallback through the
official CLI client checks that it reaches the same server PID. A different
private server is refused. Versions that expose `ctx.permission.assert` use it
directly. Operator transitions require a `once` answer to `harness_operator` in
`ask`; a remembered `allow` is not a human decision.

## Entities and pivots

`cyber_entity` records what an engagement learned as typed nodes and links
them: `domain`, `host`, `ip`, `url`, `org`, `person`, `account`, `repo`,
`secret`, `certificate`, `service`, `technology`. Every fact carries the
observations it was read from, and the same `type`/`key` merges instead of
duplicating. `relate` links two entities (`owns`, `resolves-to`, `member-of`,
`uses`, `leaks`, `chains-with`), and `path` returns the shortest chain between two of them —
the pivot a report cites as an attack path. `import` reads a collected dump
(`lines` hosts/URLs, `httpx` JSON lines, `json` typed facts) and records the
entities and relations in one call, bound to the observation of the command
that produced it; a dump outside the declared engagement is refused. The graph
is scope-local: another project sees nothing.

## Vulnerability lookup

`cyber_cve` supports three actions, all recorded as immutable observations and
enriched with **CISA KEV** (cached on disk for 24 h under
`state/cve-cache/cisa-kev.json`), **FIRST EPSS** scoring, `hasPublicExploit`
correlation against `searchsploit`, `attackScope` (`external` / `local_only` /
`unclear` from CVSS `AV:L`/`AV:P` or kernel-local wording), and deterministic
priority sorting (`hot` > `elevated` > `standard` > `local-only`):

- `lookup` / `batch` (up to 20 packages): queries OSV for open-source ecosystems
  (`PyPI`, `npm`, `Go`, `Debian`, `Ubuntu`, `Alpine`, `Packagist`, `Maven`,
  `NuGet`, `RubyGems`, `crates.io`, `Hex`, `GitHub Actions`). Answers are
  bounded (100 entries, 500 characters per summary, 512 KB response cap) and
  enriched with KEV/EPSS/priority.
- `search`: queries **NVD API v2** (supporting keyword search, direct `cpeName`
  lookup, CPE version-range matching fallback, CVSS v3.1/v3.0/v2.0 sorting,
  and up to 5 prioritized HTTP(S) `Exploit`/advisory/patch `references` per CVE)
  plus local **`searchsploit`** for services, servers, CMS, appliances, and
  firmware. Accepts `filterLocalOnly: true` to omit `local_only` CVEs and
  emits distribution-backport warnings (`detectDistroBackport`) for
  distro-packaged daemons/banners. To raise the public NVD rate limit, place
  your key once in `~/.local/share/harness-core/state/nvd-api-key` (`chmod 600`)
  or set `NVD_API_KEY` (the environment variable wins when set).

Pair lookups with the entity graph: a `technology` entity (`wordpress:6.5`), a
`vulnerability` entity (`CVE-2024-…`), and an `affected-by` relation. A version
is not a vulnerability until the lookup says so, and a lookup is not an exploit.

## The task tree and the coverage map

Tasks nest: `cyber_tasks add` takes a `parent`, to a bounded depth. `tree`
returns the hierarchy, `markdown` renders it as an indented checklist, and
`export` writes `couverture.md` and CherryTree `couverture.ctd` into the declared
engagement — with synchronized `Coverage map`, read-only `Asset inventory`
(grouped by asset type), and read-only `Findings` branches so the target, its
closed observations, and its blocked reasons stay inspectable outside the host.
`assets` selectively promotes entities into root branches (`types`, `keys`,
`limit`, returning `inventoryTotal` from the store) so high-volume discovery
stays in `cyber_entity` / `Asset inventory` while promoted targets expand into
attack-class sub-tasks (each host gets surface, DNS, TLS, HTTP, ports then
validation; an account gets OSINT, repositories, secrets then validation). Missions
start with an empty, organic Coverage Tree that the agent builds from real
discovered targets (`cyber_tasks add` and `assets`), while optional checklist
templates (`profile: "auto" | "web" | "ad" | "deep" | ...` on mission creation or
`cyber_tasks action="coverage"`) remain opt-in. The investigation arbiter still
emits stagnation/coverage directives and the Counter-Logic Gauntlet until every
declared surface is addressed or explicitly blocked. A branch closes only after
its sub-steps, so a target list becomes a checklist instead of a paragraph.

## Platforms and portability

- Linux is required for command supervision and for X11 captures. The core
  stores, the reports and the printed trace rendering are plain Node and Python.
- A tool directory may be a symlink (`/bin` to `/usr/bin`) and a tool may be a
  symlink (`msfconsole` to `/etc/alternatives/msfconsole`): both are resolved to
  a regular executable. Dangling links and directories are ignored.
- `HARNESS_TOOL_HOME`, `HARNESS_TOOL_PATHS`, and optional `<stateRoot>/tool-paths`
  (one ordinary directory per non-comment line) have no default and assume nothing
  about the operator's home. Both `cyber_toolbox discover` and `isPresent()`
  resolve executables in `PATH`, user-local bin directories (`GOBIN`, `~/go/bin`,
  `PIPX_BIN_DIR`, `~/.local/bin`, `~/.cargo/bin`, `~/.local/npm/bin`), and 1-level
  cloned-repository subdirectories inside configured tool directories.
- The real-terminal capture uses `qterminal` isolated inside `xvfb-run` when
  available (`HARNESS_CAPTURE_XVFB=off` disables Xvfb isolation). Elsewhere, set
  `HARNESS_CAPTURE_TERMINAL=off`: the trace is rendered as an image by Python 3
  and Pillow, without a display.
- `cyber_capture browser` with a `url` (and no `port`) launches Chromium in an
  isolated temporary `--user-data-dir` under `xvfb-run` (or `--headless=new`)
  with `--test-type`, never touching the operator's personal browser profile.
- `cyber_capture shot` needs X11 (`import`, `identify`) and a display.

## Reports and restitution

The `rapports-cyber` procedure describes this path:

1. Record observations, sources and findings. Produce the attestations with
   `cyber_verification`, then close the `validation` stage citing them and
   verify the findings with `cyber_finding verify`.
2. Create `cyber_report snapshot` with the editorial details. Vulnerabilities
   must be verified; observations and untested cases keep their classification.
   Sources and fingerprints are frozen.
3. Generate Word, PDF and images of every page with the provided script.
   Register the three artifacts and link them with `cyber_report register`.
4. Read every page and record the owner's decision. The `report` stage requires
   the latest approved report and its unchanged files. A change to the findings
   invalidates the review and reopens the report.
5. If validation must be reopened, use `cyber_mission reopen-validation` with a
   reason. After the operator's decision, the harness keeps the checkpoints,
   returns the findings to verification and reopens validation, evidence and
   report. The old verification observations cannot be reused as fresh
   evidence for that reopen. No external test is replayed automatically.
6. Record the effective restitution with the operator's agreement and its
   evidence. A planned restitution is not a performed one.
7. **Clean only after restitution** with `cyber_cleanup`:
   `plan` → `run` → `result` → `verify` → `result`.
   Execution and its verification use distinct processes. Until then, keep the
   evidence, accounts and test objects according to the mandate. No PoC,
   generator or capitalisation pass removes them automatically.

Transitions and their events are written in one transaction. Concurrent cleanup
transitions are refused before launch. Closing a report and the follow-up after
restitution are distinct: `cyber_report status` exposes restitution,
capitalisation and cleanup. Do not announce the folder as fully closed while
these actions remain.

The local generator does not run the snapshot's PoCs:

```bash
python3 -m pip install -r .opencode/skills/rapports-cyber/scripts/requirements.txt
# Also install LibreOffice, Poppler and DejaVu Sans Mono or an equivalent font.
python3 .opencode/skills/rapports-cyber/scripts/build_report.py /mission/snapshot.json --out /mission/rapport-v2
```

It refuses to overwrite an existing version and produces `rapport.docx`,
`rapport.pdf`, `page-N.png`, `qa.json`. `SOFFICE` can point at LibreOffice.
The manifest links the fingerprints and leaves the visual review pending.
The computation covers the **CVSS 3.1 base score only**, per
[FIRST](https://www.first.org/cvss/v3.1/specification-document). An unsupported
vector or an inconsistent score is refused. Justify the metrics and the
business risk separately.

`cyber_capture shot` photographs a real window. `evidence` renders a verified
recorded trace (`rendered-trace` with `processId`) or, when `processId` is
omitted, a successful non-passive execution/MCP observation (`rendered-observation`,
refusing internal ledger/memory/editor/skill observations) without re-running it.
Neither form may be presented as a native live browser capture.

## Capitalise Cyber

A bounded pass turns verified learnings into scripts, rules, fixtures or
procedures. `cyber_capitalise` records `none`, `candidate` or `validated`.
Validation requires an artifact plus distinct positive and negative tests. No
useful learning is a valid outcome. This pass does not change the model weights
and does not generate skills recursively.

Learned methods always require two supporting sessions and a confidence ≥ 0.75
to become active. Global promotion requires an operator decision and anonymised
examples. Capitalisation is not authorisation to clean up.

Automatic extraction waits for ten minutes of inactivity. It compares
observation fingerprints: a resumed session can be read again and a failure
retried after one minute. `HARNESS_VERIFIER` or `state/verifier` pins a single
model. Without a pinned model, the requesting session's provider is reused;
others are only considered in `HARNESS_VERIFIER_PROVIDERS`. At most three
candidates, 30 s per call and 24,000 characters of accepted answer. **The
stateless 2.0.26 API exposes no output token ceiling**; the character limit is
not a server billing cap.

## State and migration

`HARNESS_HOME` defaults to `~/.local/share/harness-core`.
`HARNESS_STATE_ROOT` can set the state directory directly.

| File | Contents |
|---|---|
| `knowledge.sqlite` | Sessions, observations, knowledge, rules and audits |
| `platform.sqlite` | Missions, findings, sources, artifacts, reports, restitutions and cleanup |
| `tasks-<scope>.json` | Tasks locked per scope |
| `investigation-<scope>.json` | Hypotheses and surface coverage per scope/mission |
| `tool-paths` | Optional custom tool directory list (one path per line) |
| `processes.json`, `traces/` | Runs, private traces, results and control files |
| `reports/` | Report snapshots kept by version |
| `skills/` | Revisions and learned methods |
| `verifier` | Optional single-line `provider/model` pin (`HARNESS_VERIFIER` wins) |
| `nvd-api-key` | Optional single-line NVD API v2 key (`NVD_API_KEY` wins) |
| `cve-cache/cisa-kev.json` | Cached CISA KEV catalog (24 h TTL) |

SQLite migrations are additive. No missing full hash is invented for old
observations, and no old process is turned into a success. Back up the state
before an upgrade; do not open a migrated database with an older version. An
abandoned lock needs an inspection, not an automatic removal.

## Verify

```bash
npm ci --ignore-scripts --no-audit --no-fund
npm run check             # TypeScript, host neutrality and procedure resources
npm test                  # standalone suites, no external model
npm run test:report       # render dependencies required
npm run verify            # the three checks above, in one command
OPENCODE_BINARY=/path/opencode2 node scripts/native-smoke.cjs
```

`npm run verify` finds the Python interpreter the machine has, so it runs on
every platform. To run the report contract on its own, use the same launcher:
`node scripts/run-python.cjs test/report-pipeline.py`.

`npm test` reports how many suites it skipped. The command supervision owns a
process group and reads a durable terminal result, so it runs on Linux only:
the suites that cover it are skipped elsewhere, with their reason, and they are
checked on Linux. A skipped suite is never a suite that passed.

The hosted workflow may be unavailable (Actions billing). The repository then
provides an equivalent local check, run before every push:

```bash
git config core.hooksPath .githooks   # once per clone
```

`.githooks/pre-push` runs `npm run verify`: TypeScript and neutrality, the
standalone suites, then the report contracts. A push that fails one of the
three is refused locally.

## Maintenance

Observations are the evidence of a finding: they are never pruned, and the audit
log is append-only by schema. Maintenance covers the transcript and disk space:

```bash
npm run prune -- --messages-days 180 --dry-run   # what would be removed
npm run prune -- --messages-days 180             # removal, then VACUUM
```

The script removes messages older than the window (the search index follows),
leaves observations and the audit log untouched, then compacts the database and
folds the WAL. It is run by hand: no model tool can trigger a deletion.

The tests use synthetic fixtures with no client target. The native 2.0.26 check
covers the catalogue, the tools within their scope and the refusal of the
private server. Execution events, `once` decisions and command results are
checked with a test host. No native run with an external model is claimed.
Captures of real windows require a display. The external Pi check remains
optional with `npm run test:gate` or `HARNESS_PI_GATE`.

The `.github/workflows/verify.yml` workflow runs three checks on pull requests:
kernel contracts, a real Word/PDF render and the native OpenCode 2.0.26 load.
The rendered pages are kept as a CI artifact for the human visual review.
There is one copy of it: the hosted workflow may be unavailable, and the
local gate covers the first check without it.

The local gate covers the kernel contracts and the report contract. The
Word/PDF render needs LibreOffice and Poppler, and the native load needs the
2.0.26 binary; both are run by the hosted workflow only, and both are
reported by it.

Decisions are in `DECISIONS.md`, the module map in `src/ARCHITECTURE.md`.

## Live tools: discovery, creation and reuse during a session

The OpenCode plugin exposes `cyber_toolbox`. Its shared registry is kept under
`HARNESS_STATE_ROOT/capabilities/registry.json`, outside the repository. A
mission can propose, test, validate and activate a script **without changing
session**. Open sessions re-read the index on the next context or call to
`cyber_toolbox discover`. Activated scripts are available **immediately**
through the existing shell/process tools and their permissions. The plugin does
not add a native OpenCode tool per script.

- `discover`: ranks commands from `PATH`, `HARNESS_TOOL_HOME`, `HARNESS_TOOL_PATHS`,
  `<stateRoot>/tool-paths` (including 1-level cloned-repo subdirectories), managed
  scripts and the host catalogue tools. A known binary carries its purpose
  (`nmap`: port, service and NSE script scanning) from `src/tool-catalog.ts`; an
  unknown one only says it is an executable. This is not proof of execution. Linked
  paths are followed when they resolve to a regular file.
- `knowledge-search`: searches a SQLite reference index read-only, by exact
  CVE, CWE, CAPEC or ATT&CK technique identifier, or by full-text terms.
  Set `HARNESS_KNOWLEDGE_DB` to its file; otherwise it looks for
  `memory_primary.sqlite` in `HARNESS_TOOL_HOME`. Results are bounded by
  `limit` (1–40), and include the source path, key and an excerpt. Index
  freshness and upstream provenance are not established; results are reference
  material, not findings or proof that a component is affected.
- `plan`: compares up to 25 objectives with the current inventory. A match only
  indicates a candidate tool, never a genuinely tested coverage.
- `list`: returns the versions of the scope, with candidates and history.
- `propose`: writes a **candidate** version, without executing it or making it
  available to other missions. Supported formats: `mjs`, `py`, `sh`.
  Candidates stay isolated under `capabilities/staging/`. An optional
  `provenance` records the source it was taken from or adapted from
  (`url` over https, `commit`, `license`); a URL carrying credentials is
  refused, and the provenance is kept with the revision.
- `validate`: checks the syntax without running the script, then requires two
  distinct successful observations (a positive test and a negative test with
  different observed outputs) from the same scope, directly invoking the
  candidate script via shell `command` or `cyber_process` `argv`. Both runs must
  first have been performed with the host's authorised tools; the mere output of a
  text generator is not evidence.
- `activate`: makes the validated version immediately visible to its project,
  removing the previous one from the active index. Published files are checked
  by SHA-256 before every use.
- `promote`: requires an explicit operator decision, copies the validated
  script into the global registry and checks for the absence of current target
  identifiers. The evidence stays in the source project.
- `rollback`: requires an explicit operator decision, and can only restore a
  version that was already validated. Pass `global: true` to restore a
  previously retired global version.
- `retire`: retires a project's active version, or the global catalogue's with
  `global: true`, after operator agreement.
- `prune`: removes abandoned candidates older than 30 days by default, or the
  candidates named by `candidateIds`, without touching validated or active
  versions. Quotas: 25 candidates and 250 revisions per project, 2,000 revisions
  in the registry. Saturation requires an explicit purge of candidates, not a
  silent overwrite.

The context shows a short selection of managed and native tools, **without
scanning PATH** on every message. The CLI scan is reserved for `discover` and
`plan`, with a 60-second cache, and `discover refresh:true` to force the update.
An unreachable `HARNESS_TOOL_HOME` or `HARNESS_TOOL_PATHS` path raises an
explicit error (unreadable `<stateRoot>/tool-paths` entries are ignored). Tools
with identical names are deduplicated by priority managed → host → PATH.

The catalogue is not an execution log. The existing immutable observations carry
the effective calls. `cyber_toolbox usage` exposes their results and a
conservative *candidateManagedCommand* hint: it never proves that a script
produced the expected effects. No extra audit row is written on each injection
of the capability block or each operational call.

Acquiring a missing capability follows a fixed order: inventory with `plan`, search
for an existing maintained tool (starting from the 76-entry verified static
catalog in `src/installable.ts` covering `apt`/`pipx`/`go`/`npm`/`cargo` tools
across AD/ADCS, pivoting, OOB callbacks, mobile, containers, web/API, and LLM
assessment; tools cloned from Git such as `jwt_tool` or `graphql-cop` stay
documented in `TOOL_NOTES` and discoverable via `tool-paths`),
judge the fit, then install it under a bounded rule (pinned version, verified
checksum, `~/.local/opt`, never root without the operator, never a remote script
piped into a shell) and record the URL, version, licence and sha256. Adapt only
when nothing fits, through `propose` with its provenance, then `validate` on
distinct positive and negative observations, then `activate`.

Creating files grants neither target authorisation nor extra system access.
Validation is not a substitute for a human security review. Execution evidence
and real-condition tests under Kali remain to be performed on the operator's
environment. No candidate tool is executed automatically by the registry.
