# Decisions

One entry per decision that is expensive to reverse. Each states what was
decided, why, and what it costs. New entries go at the top.


## 2026-12-04 — Full-spectrum deep coverage profile

**Decision.** Add `COVERAGE_PROFILES.deep` (`18` domain branches from authorized
boundaries, OSINT/DNS, ports/TLS/headers, content/JS/secrets, injections/API,
auth/authz/business-logic, CVE/source/binary/fuzzing, cloud/AD/mobile through
controlled exploitation, disposable artifact tracking, and independent proof
verification) alongside its `COVERAGE_CONTRACTS.deep` contract, and list
`profile=deep` first in `Continuity.`, `directives()`, and `cyber_tasks`.
**Why.** Without a full-spectrum engagement profile, agents had to invent domain
trees piecemeal and risked skipping entire attack categories (such as business
logic, JS/source taint, CVEs, or post-test verification); explicit `deep`
branches force every applicable domain to close against observations or record a
verified `blocked` reason.
**Cost.** Larger initial task trees (`18` root/child nodes) that require explicit
`blocked` reasons for non-applicable domains (e.g., mobile/AD on pure-web targets).


## 2026-12-04 — Configurable subagent parallelism (default 6), lock backoff, and Continuity delegation

**Decision.** `DEFAULT_CONFIG.maxParallel` is raised from `3` to `6`, governed
by `configuredMaxParallel()` (`HARNESS_MAX_PARALLEL`, clamped to `1..12`).
`TaskStore.acquireLock` and `InvestigationStore.acquireLock` use a bounded
backoff sequence (`[15, 25, 40, 60]` ms) before raising concurrent-update
errors. When at least two unblocked tasks are ready in `TaskStore.delegable()`
and `maxParallel >= 2`, `capsule()` / `Continuity.` exposes the ready branches
for specialized domain subagent delegation while keeping the main agent as
coordinator.
**Why.** The harness previously gave no prompt visibility to independent
branches and failed immediately on momentary lock contention when concurrent
subagents wrote to `tasks-<scope>.json` or `investigation-<scope>.json`.
**Cost.** Up to 140 ms worst-case blocking wait when a live process holds a
lock continuously, plus a small prompt block in `Continuity.` when two or more
independent branches are ready.


## 2026-12-02 — MCP routing/visibility, budget-safe routingTable, BACKTRACK on cyber_process, and merged coverage

**Decision.** Active MCP tools (`burpsuite_*`, `maltego_*`, `rea_*`,
`chrome-devtools`, `playwright`) are wired into matching routes in
`src/routing.ts` using OpenCode underscore names, added to
`SECURITY_SYNONYM_GROUPS` (`src/tool-catalog.ts`), reserved up to 3 distinct-MCP
slots in `ToolRegistry.context()` (with operator-browser scripts filtered out of
`path` suggestions), and classified in `classifyToolPhase()` / `isExploitTool()`
(`src/phases.ts`) and `hasHttpTools` (`src/investigation.ts`). `routingTable()`
keeps rows bounded so `routingTableFooter` can never be truncated past 2,500
chars. `assembleInvestigation()` resolves executed binaries inside `cyber_process`
and `shell`/`bash` for `consecutiveExploitFailures` (`BACKTRACK`), and
`mergedCoverageSummary()` combines explicit `cyber_investigation` surfaces with
`cyber_tasks` root branches.
**Why.** MCP servers configured on the host (such as Burp Suite and Maltego) were
crowded out by `HARNESS_TOOL_HOME` scripts and absent from routing, synonyms,
and phase detection; `routingTable()` sat at 2,490/2,500 chars near silent
footer truncation; `cyber_process` exploit failures never incremented `BACKTRACK`;
and declaring one explicit surface hid open task-tree branches.
**Cost.** Reserve-slot fairness changes `ToolRegistry.context()` ordering when
host MCP tools and local scripts both match; merged coverage requires addressing
both explicit surfaces and open root tasks before passing the coverage gate.


## 2026-12-02 — Hierarchical task tree in Continuity, compact gauntlet, and cross-session carryover

**Decision.** `Continuity.` (`capsuleText`) renders the `TaskStore` hierarchy
with bounded indentation and task IDs alongside `cyber_tasks` tree hints (and
an explicit `Task tree: empty` prompt when a mission/session has observations or
entities but zero tasks); `directives()` adds an advisory `TASK TREE` nudge when
three or more observations accumulate with no coverage tree. Cross-session
carryover includes `KnowledgeStore.observationsForScope` (when a resumed session
has no local observations yet) plus active-mission `findings` and scope
`entities` summaries in `Continuity.`, while keeping `assembleInvestigation`
session-local. `counterLogicGauntlet()` is compacted under ~2,000 characters
without dropping any pillar or check, `routeFor` `"full"` lines include target
skill IDs in `Next:`, and `procedureBlock`/`learnedMethodsBlock` prompt caps are
tightened (`3000`/`1800` chars).
**Why.** Models ignored flat step lists without IDs or hierarchy, skipped
`cyber_tasks` CherryTree coverage workflows (`assets`, `coverage`, `add parent`),
wasted ~1,800+ extra chars per turn on verbose gauntlet prose, and lost
cross-session awareness when resuming a scope in a fresh session.
**Cost.** Slightly larger `Continuity.` blocks on scopes with many nested open
tasks, active findings, and entities; requires maintaining compact test budgets.


## 2026-12-01 — Isolated-only proof captures, procedure excerpts, and exploit PoC gates

**Decision.** `cyber_capture` refuses CDP port attachment (`port`) and refuses
operator-display browser windows in `action: "shot"`; browser captures must run
in an isolated private Xvfb/headless profile via `url`, and `renderTrace` never
falls back to the operator's live X11 display. In `context` injection (when
`HARNESS_ROUTER` is not `off`), `procedureBlock` injects bounded matched
procedure excerpts and `learnedMethodsBlock` injects active learned methods,
while `cyber_finding create` keeps the explicit `skill`/`cyber_method` load
requirement (updating the `2026-10-23` note so both immediate guidance and
ledger auditability hold). Findings routed to exploit skills (`EXPLOIT_SKILLS`)
require both a linked capture and a non-passive `pocs/` script observation in
`evidence`; visual findings (`VISUAL_SKILLS`) require a linked capture.
**Why.** Capturing the operator's live browser risked leaking personal tabs/focus,
models frequently ignored bare skill names without an inline excerpt, and exploit
findings without a reproducible PoC script + capture could not be re-checked.
Disabling `procedureBlock` under `HARNESS_ROUTER=off` preserves A/B control
isolation.
**Cost.** Increased prompt budget when methods match or learned methods are
active; the model must still call `skill` before recording enforced findings;
finding creation rejects passive (`ls`, `cat`, `echo`, `read_file`) PoC citations.


## 2026-11-27 — No provider is hardcoded-blocked from serving the verifier

**Decision.** `verifierCandidates` in `opencode/plugin.ts` no longer hardcodes
an exclusion list for `opencode` or `opencode-go`, and falls back across all
models returned by `ctx.model.list()` when `HARNESS_VERIFIER_PROVIDERS` is
unset. `HARNESS_VERIFIER` / `state/verifier` (explicit pin) and
`HARNESS_VERIFIER_PROVIDERS` (explicit allowlist) remain honoured when set.
**Why.** Hardcoding provider exclusions blocked legitimate operator sessions
whenever the active provider matched an excluded name or when background
extraction ran without `HARNESS_VERIFIER_PROVIDERS`. Trying the session's
active model first and falling back on real runtime errors lets any configured
model serve reviews and learning extraction.
**Cost.** If a session runs on a provider that refuses direct calls, the first
candidate fails once before falling back to the next configured provider.


## 2026-11-27 — Tool registry `argv` validation, gap expansion, and technique cards

**Decision.** `ToolRegistry.validate` and `matchExecution` accept both
`cyber_process` `argv` arrays and shell `command`/`cmd` strings, require distinct
positive/negative outputs and non-trivial `contains` checks, and strip project
tests on global promotion. `context()` prioritizes local and managed tools ahead
of noisy MCP tools; `tool-catalog` and `tool-gap` preserve two-character security
terms and synonym aliases; `techniques.ts` defines structured technique cards and
tracks uncarded gaps.
**Why.** Managed scripts could never validate against `cyber_process` (`argv`
only), identical or trivial outputs allowed vacuous validation, and MCP tool
prefixes crowded out local CLI binaries and short security terms (`ad`, `js`,
`ip`, `s3`).
**Cost.** Inline evaluation flags (`-e`, `-c`) and shell redirections are refused
during validation; technique cards require explicit maintenance in `techniques.ts`.


## 2026-11-27 — Isolated Xvfb and temporary-profile browser captures

**Decision.** Terminal trace captures (`scripts/capture_terminal.sh`) and
isolated browser captures (`scripts/capture_browser.mjs --isolated --launch`,
`captureBrowserIsolated`) run under `xvfb-run` or `--headless=new` with a fresh
temporary `--user-data-dir` and `--test-type`, never attaching to the operator's
personal browser profile or live desktop focus. `assertNotRoot` normalizes hex
and decimal window IDs, and `cyber_capture` verifies PNG/IHDR headers, valid
ports (`1..65535`), and removes rejected `shot` files.
**Why.** Capturing on the live X11 display stole window focus, failed on
minimized or occluded windows, interpolated titles into `sh -c`, and opened
engagement URLs in the operator's personal browser with automation banners.
**Cost.** Isolated captures depend on `xvfb-run` or headless Chromium and launch
a fresh browser instance per unported URL capture.


## 2026-11-27 — Repo-wide skill serving and `cyber_process` stagnation exclusion

**Decision.** `ctx.skill.transform` registers all `.opencode/skills/` directories
containing `SKILL.md` frontmatter alongside active learned methods across active
session scopes and `instanceCwd` (deduplicated by ID), and `archiveUnused` also
curates `GLOBAL_SCOPE`. `detectStagnation()` excludes `cyber_process` non-`read`
actions (`run`, `list`, `stop`, `prune`), while `cyber_finding` checks full
session skill/`cyber_method` loads unless `HARNESS_ROUTER=off`.
**Why.** Registering only two shipped skills left 60 `harness-*` procedures and
playbooks stale or absent in host copies, and counting intentional
`evidenceSuccess: false` launches as stagnation penalized models for using
`cyber_process`.
**Cost.** The host plugin indexes the full repository skill catalogue and scans
paged session observations when gating enforced findings.


## 2026-11-24 — Installing a tool is an operator decision, not a launch

**Decision.** `cyber_process run` never installs a binary. A missing executable
is a failed command, recorded as such. `cyber_toolbox ensure` still exists,
and it requires a fresh `once` operator decision before `ensureMany` runs.
**Why.** Auto-install on spawn mixed provisioning with evidence: a timeout
check could not even run because `which true` failed and apt/go was attempted.
The ledger proves what executed, not what the plugin downloaded. `sudo apt-get
install -y` is not a side effect of `nmap`.
**Cost.** A missing tool stays missing until the operator approves `ensure`.
The model must say it wants an install instead of hoping a spawn provisions
the lab.


## 2026-11-24 — A traced command is proven by its result file, not by Linux

**Decision.** `spawnTraced` runs on Windows (and elsewhere) when `argv` is
given. The supervisor still writes a nonce-bound result and hashes every
trace byte. Process-group kill, descendant-outlived detection and `/proc`
identity remain Linux-only; off Linux the supervisor signals the child it
spawned, and a recovered PID without a result stays `unknown`.
**Why.** The operator's daily machine is Windows. Refusing to supervise
there meant the strongest proof never ran where the work happens. A launch
is still not a success: the result file is.
**Cost.** Descendants that leave the child are not owned on Windows. A
command that needs `/bin/sh -c` must pass `argv`. File modes are not
enforced on NTFS.


## 2026-11-24 — A branch closes when its sub-steps are addressed

**Decision.** A parent task may complete when every child is `completed` or
`blocked` with a reason. Pending and in-progress children still refuse.
Every observation cited to complete a task must have succeeded — one success
among failures is not proof. Planting a coverage profile is idempotent on the
profile title, like `assets`.
**Why.** A WAF-blocked HTTP step is work that was looked at, not an open
branch. Counting it as unfinished made the tree unclosable without inventing
evidence. A mixed evidence list let a failed run ride along with an unrelated
success. A second `coverage` call duplicated the whole checklist.
**Cost.** A blocked child without a reason still holds the parent. Closing a
branch no longer means every leaf was proven, only that none was skipped.
`dependsOn` still requires `completed`, not blocked: that edge is ordering,
not coverage.


## 2026-11-24 — A hypothesis is not confirmed by a successful observation

**Decision.** `advanceHypothesis` confirms a testing hypothesis only when it
has a reproduction and a negative control that observe different outputs. A
successful observation bound as `evidence` stays `testing`. The same
observation cannot be both, and a control that replays the same output is
refused. Comparison is on the output fingerprint, not on the observation id.
**Why.** A spawn that exits 0 is not a claim. The previous rule confirmed as
soon as any successful observation was attached, so the ledger ratified
fiction: the model could tick a box and the arbiter treated it as a finding.
The finding gate already required a distinct control; the hypothesis register
has to.
**Cost.** Confirmation takes two observed runs. An old testing row with only
evidence stays testing until a control is bound; a row already `confirmed`
stays terminal.


## 2026-11-11 - A negative control observes a different output

**Decision.** A finding cannot declare a negative control that observes the same
output as its reproduction, and the verification gate refuses the same.
**Why.** The control exists to show the procedure does not fire on a benign
input. If it observes the same output, the same output has to be both the claim
and its refutation, and the finding proves nothing while carrying the ledger's
proof. The comparison is made on the output and not on the observation it
cites: a control that replays the same run under another observation id is the
same defect.
**Cost.** A finding that wants a control on the same output has to observe a
second, separate case. The creation gate refuses it earlier than before, so a
model that reused an output is corrected at the point of the mistake.

## 2026-11-11 - A path is compared by the object it denotes

**Decision.** The path guards (`assertPlainPath`, the learned skill tree)
refuse a component that is a link, and they refuse a volume that is not the
one it is named as. The comparison of the component is made by the object it
denotes, not by the way it is spelled.
**Why.** Windows keeps a short name for the same directory
(`C:\Users\STEPHA~1` is `C:\Users\stephanea`): that is an alias, and a guard
that refuses it refuses the harness on the operator's own machine. A SUBST
drive points at another directory and can be remapped between two runs, so
the state would move without the path ever changing. A redirection is a
component that is a link, and a remapping is a volume that is not the one it
is named as.
**Cost.** The comparison of the component is made with lstat, which does not
follow the last link, and it needs two calls; a file that changes between
them is compared on its own state at each call. The symlink, junction and
hard link checks are unchanged and remain the ones that refuse a link.

## 2026-11-11 — The method catalogue is declared, not discovered

**Decision.** The methods the router names that the harness does not ship are
declared in `src/routing.ts` (`EXTERNAL_METHODS`, `HOST_METHODS`,
`SHIPPED_METHODS`).
**Why.** The route check looked for them in the skills directory of the
operator's home, so it passed on a machine that had them and failed on one
that had not: the test depended on the machine rather than on the code. A
declared catalogue is a contract that can be checked anywhere.
**Cost.** The declaration has to be kept in step with the routes, and the
enforced rows still gate a finding on a method the host must be able to load.

## 2026-11-11 — A suite that cannot run here is skipped, not failed

**Decision.** A suite that needs a platform the machine does not have is
skipped with its reason, and the runner reports the count of skipped suites.
**Why.** The command supervision owns a process group and reads a durable
terminal result; it runs on Linux only. Failing on every other platform made
the whole run red on a machine that cannot run those suites, which hides the
guarantees the other suites do cover.
**Cost.** A skipped suite is not a suite that passed. The run reports how many
were skipped, and the guarantee the skipped suites cover is checked on Linux.


## 2026-11-09 — A dump becomes a graph, not a paragraph

**Decision.** `cyber_entity import` reads a collected host/URL/httpx/JSON dump and
records its entities and relations in one call, bound to the observation that
produced it. A dump outside the declared engagement is refused.
**Why.** Re-typing forty hosts as forty upserts is where discipline collapses and
hosts get lost. The dump already exists as evidence; it should become graph
facts, not a summary.
**Cost.** One more parser to keep, and the graph inherits whatever the dump
contains: a wrong line becomes a wrong entity, tied to the wrong evidence.


## 2026-11-09 — A branch is a role, and it closes after its sub-steps

**Decision.** `cyber_tasks assets` seeds one branch per known entity, with the
steps its kind needs (`src/coverage-roles.ts`), and a task cannot be completed
while a sub-step under it is still open.
**Why.** A host is not "done" because someone looked at it once; it is done when
its ports, TLS, HTTP surface and validation are observed. A role is data, so the
checklist adapts to the kind of thing instead of being the same five words for
everything.
**Cost.** More tasks per asset and a stricter closure; a role that does not fit
falls back to surface plus validation, and the model still has to observe each
step.

## 2026-11-09 — A target is a tree, and its coverage is a file

**Decision.** Tasks nest to a bounded depth, `cyber_tasks assets` seeds one branch
per known host, domain or URL, and `export` writes `couverture.md` into the
declared engagement.
**Why.** A flat list lets a fifty-host target look covered after five steps. A
tree makes every branch visible, and the exported map is what a person reads to
see what was done, blocked, or never started.
**Cost.** More tasks to keep current, and a file that must be regenerated when
the list changes. The depth bound and the task capacity limit still apply.

## 2026-11-09 — A fact is a typed entity, and a pivot is a path

**Decision.** `cyber_entity` records typed nodes (`domain`, `host`, `ip`, `url`,
`org`, `person`, `account`, `repo`, `secret`, `certificate`, `service`,
`technology`) and typed relations, each bound to the observations it was read
from. The same `type`/`key` merges instead of duplicating; `path` returns the
shortest chain between two entities.
**Why.** A list of findings cannot answer "how do we reach this asset". OSINT and
recon produce relations, not only claims: partner → account → repository → host
is a pivot, and it must be queryable instead of retyped in prose.
**Cost.** Two more tables and a graph to keep current. An entity without an
observation is refused, so every node needs the read that produced it.

## 2026-11-09 — An artifact is typed and filed by its kind

**Decision.** An artifact carries one kind, and a mission that declared a root
stores it in the folder of that kind: `poc`/`script` under `pocs/`, `capture`
under `preuves/captures` and only as a PNG or JPEG, `dump` under
`preuves/dumps`, `fixture` under `preuves/fixtures`, `evidence` under
`preuves/extraits`, `rule` under `regles`. A capture whose bytes are not an
image, a PoC whose file is not executable source, and a kind filed in another
folder are refused.
**Why.** One folder for everything produced 34 text files and 75 response bodies
presented as evidence, and a 404 body cited as a proof. A body is an annex, not
a proof; the proof of a request is the observation of the command and the
capture of its recorded trace.
**Cost.** Every artifact now needs its folder and its real type; an engagement
created without a root keeps the old freedom until its next mission declares one.

## 2026-11-05 — The engagement root anchors the evidence

**Decision.** `cyber_mission action=create` takes a `root`: the directory that
owns the engagement. Captures are written under `<root>/preuves/captures`, the
report artifacts must stay under `<root>/rapport-vN`, and the snapshot returns
that `reportDir`. A mission created without a root keeps the session working
directory the harness used before.
**Why.** Evidence was landing wherever the agent happened to run: captures in
the harness state, PoCs in `/tmp`, reports next to the notes. A delivered
mission could not be told apart from its own working files.
**Cost.** The root is validated once, at creation (absolute, existing directory,
no symlink), and cannot be changed afterwards. A mission created without one
keeps the loose behaviour, so the anchor has to be declared deliberately.

## 2026-11-04 — A launch is not a proof outcome

**Decision.** The supervisor writes a nonce-bound terminal result carrying the
full trace hash, and `read` re-hashes every byte before trusting it. A recovered
PID without a reliable result stays `unknown`, and a command whose group outlives
it is `failed`.
**Why.** A spawn, a stop, or the displayed tail proves nothing on its own; only a
terminal result bound to the run key and to the whole trace can be cited.
**Cost.** One result file per command and a full read on every verification.
Legacy rows keep their weaker metadata instead of being rewritten.

## 2026-11-04 — Task locks cover the whole read-modify-write

**Decision.** A task mutation holds its lock across the complete read, check and
write; a missing dependency blocks execution; old tasks are never dropped by tail
slicing.
**Why.** Two concurrent updates could otherwise both read the same open state and
both close it.
**Cost.** The lock is held longer, and a closed task whose proof disappeared
stays a continuity blocker instead of being silently forgotten.

## 2026-11-04 — Verification, review and restitution are distinct

**Decision.** `cyber_finding verify` binds the current finding revision to fresh
reproduction and negative controls observed in a distinct session. The visual
review and the effective restitution are operator transitions, separate from the
technical verification.
**Why.** A technical reproduction is not a person approving a report, and a
restitution that was planned is not a restitution that happened.
**Cost.** More transitions to record. Reopening validation keeps the node's
previous result in the mission history but deletes the old verification links, so
fresh proof has to be produced.

## 2026-11-04 — Reports are versioned snapshots

**Decision.** A report starts from a snapshot bound to the source fingerprint,
then links Word, PDF and a QA manifest that covers every rendered page. The
latest approved report must stay unchanged; a changed finding invalidates the
review and reopens the snapshot.
**Why.** A report is a claim about a fixed state; if the state or the files move,
the approval no longer covers what would be delivered.
**Cost.** Every correction produces a new version and a new visual review.

## 2026-11-04 — Cleanup follows restitution, in two processes

**Decision.** Cleanup is allowed only after the restitution is recorded, and its
execution and verification are two separate traced processes.
**Why.** A planned restitution is not a performed one, and a cleanup that
verifies itself proves nothing.
**Cost.** Cleanup takes two commands, and the evidence, accounts and test objects
must be kept until restitution instead of being purged along the way.

## 2026-11-04 — The verifier is isolated and pinned

**Decision.** `HARNESS_VERIFIER`, or `state/verifier`, pins one model; a
cross-provider fallback is an explicit ordered list with a timeout and an
accepted response limit; the current model is remembered per session.
**Why.** A verification already in flight must not be silently re-routed, and the
stateless 2.0.26 API exposes no token ceiling, so a character limit cannot be
sold as a billing limit.
**Cost.** A bad pin fails loudly as that provider's refusal, and a concurrent
request cannot change the provider of a verification or an extraction already
running.

## 2026-10-26 — Idle, not status, decides that a session is finished

**Decision.** `pendingLessons` reads a session once it has been quiet for ten
minutes; the "status is not active" test is gone.
**Why.** Measured on the real store: 72 sessions had observations and had never
been read, most of them marked `active` because the host never closed them. The
old filter made them permanently invisible to the learning loop.
**Cost.** A session abandoned mid-work is read like a finished one; the
extractor sees partial evidence and proposes what it can, which the gates check.

## 2026-10-26 — The verifier is a setting, and it is named in the record

**Decision.** `HARNESS_VERIFIER`, or `state/verifier` when the environment says
nothing; every extraction records the model that answered.
**Why.** The host's own provider refuses a request of its own (free tier, Go
plans), and the operator chooses what a background call may cost. Without the
model in the record, "the loop ran" cannot be checked afterwards.
**Cost.** One more file to keep; a pin that stops working fails loudly as a
refusal from that provider.


## 2026-10-26 — Documentation inside the repository

**Decision.** The repository carries `AGENTS.md`, `src/ARCHITECTURE.md` and this
file; runtime state stays in the store.
**Why.** An agent opening `harness-core` found nothing: instructions were global,
state was in SQLite, and the module map existed only in a session's head.
**Cost.** Three files to keep current. We do **not** add `PROGRESS.md`,
`feature_list.json` or Makefile verification targets: they would duplicate the
store, and two sources of truth is the failure this harness exists to prevent.

## 2026-10-25 — A global tier for methods only

**Decision.** `GLOBAL_SCOPE = "global"`. `cyber_method {action:"promote"}` copies
an **active** method out of its project; the copy carries `promotedFrom` project
slugs and no evidence; `assertGloballyReusable` refuses text that names a host,
URL, IP, email, hash or token.
**Why.** Learning was per project, so a method proved on one target was invisible
on the next. Facts are the opposite case: what one target answered is worthless
elsewhere and would carry one engagement into another.
**Cost.** The global skill list grows in every project; a local candidate of the
same name hides the global method; promotion stays manual.

## 2026-10-25 — Ordered verifier candidates, with retry

**Decision.** A review and a lesson extraction try a list (requested → live →
configured providers) instead of one provider; `opencode` and `opencode-go` are
excluded; an empty list is an explicit refusal.
**Why.** 67 `lessons.failed` came from picking `opencode-go` alone (subscription,
data-training policy). The free tier was measured to refuse as well
("Free usage limit reached").
**Cost.** Several quick failures before the working provider is found.

## 2026-10-25 — No per-binary gate on `cyber_process`

**Decision.** Commands are not refused because a method was not loaded.
**Why.** The binding constraint is evidence: a task does not close and a finding
is not accepted without it. Blocking a binary adds friction to every engagement
for a benefit that is not measured.
**Cost.** A model can still skip the method and answer in prose; the ledger, not
the command, is what catches it.

## 2026-10-24 — Learning thresholds unchanged

**Decision.** `minimumSkillSessions: 2`, `minimumSkillConfidence: 0.75`.
**Why.** One session is an anecdote. Lowering it to make the loop look productive
would promote noise.
**Cost.** Single-shot projects produce candidates that never activate.

## 2026-10-23 — One route per request, controllable

**Decision.** `routeFor(text, 1)` with weighted triggers and an anti-noise guard
(> 800 chars and a single hit is not a route); `HARNESS_ROUTER=off` disables the
table and the load requirement.
**Why.** A catalogue is inert; a table is a decision. An off switch is what makes
an A/B measurement possible.
**Cost.** One row can miss a compound request; the calibration is re-run when the
routes change.

## 2026-10-23 — The model loads the skill itself

**Decision.** The injected context names the method; it does not paste the skill
body. `cyber_finding` refuses until the enforced skill was loaded in the session.
**Why.** Loading leaves a trace, and the model reads the whole skill instead of a
truncated excerpt. Silent injection made "did it follow the method?" unanswerable.
**Cost.** The instruction must be imperative ("The method is mandatory… call the
skill tool with that id"), or the model simply ignores the table — measured: 0
calls with the soft wording.

## 2026-10-23 — The finding gate routes on the finding's own text

**Decision.** When the host hands the hook no request text, the gate matches the
finding's title and description; the native prompt hook supplies the text when
the host does provide it.
**Why.** OpenCode does not pass the request (`event.messages[0].parts` empty). A
gate that cannot see the request must still be able to decide.
**Cost.** The gate is narrower than the request: it sees the claim, not the work
that led to it.

## 2026-10-22 — State outside the repository

**Decision.** `HARNESS_HOME` defaults to `~/.local/share/harness-core`.
**Why.** The evidence must outlive the host and the working directory; a store
inside a host's folder disappears with the host.
**Cost.** The repository alone is not self-describing — hence the docs above, and
`HARNESS_STATE_ROOT` for tests.

## 2026-10-22 — Observations, not transcripts

**Decision.** Every tool call becomes an immutable observation (id derived from
the session and the call); nothing rewrites one.
**Why.** A claim is only checkable if the thing it rests on cannot be edited
afterwards. A session log is a narrative; an observation is a datum.
**Cost.** Two stores and a strict scope rule: evidence never crosses a project.

## 2026-11-04 — Capitalisation is a bounded, validated pass

**Decision.** A capitalisation pass records one bounded outcome (`none`,
`candidate`, `validated`); `validated` requires artifacts and distinct positive
and negative observation tests. It never claims to change model weights, native
tools or permissions.
**Why.** A lesson is only reusable if something observed backs it, and a pass that
rewrites itself on every run cannot be audited.
**Cost.** More evidence per pass, and a repeated snapshot rewrites the same
capitalisation row instead of accumulating duplicates.


## 2026-12-11 — A finding owes the tool its domain requires

**Decision.** `createFinding` reads a finding's domain from the target in its
reproduction evidence (never from the tool used, which would be circular) and
refuses it when that domain needs a specialised tool and none of the successful
reproduction observations used one: a reverse-engineering claim on a binary
target needs a disassembler/decompiler/debugger, not raw shell; a web claim on
an http(s) target needs HTTP evidence (proxy, browser driver, or an HTTP client,
curl included). A domain the gate does not cover is never blocked (fail open).
**Why.** Routing only *suggests* depth and tools, so compliance was
model-dependent; the measured skill-load rate was 1.6% of routed turns and
specialised MCP tools were touched once then abandoned. Moving the requirement
onto the claim makes it enforced, not advised, and independent of the model.
**Cost.** The domain and accepted-tool lists in `phases.ts` must grow as new
domains (mobile/APK, cloud, wireless) deserve their own required evidence.

## 2026-12-11 — A mission does not close over an un-walked coverage tree

**Decision.** `cyber_mission close` refuses (`coverageCloseReason`) while the
engagement's CherryTree coverage tree has a leaf that is neither closed with
proof nor blocked out-of-scope, while a leaf is blocked only on a tool or
service failure (it must be reached another way first), or while a generic
profile step rests on a single observation though ≥20 assets are inventoried
(never deepened per asset/vector). An explicit `override` still closes, because
ending an engagement stays an operator decision; the gate only refuses a silent
surface pass.
**Why.** Coverage and depth were reported in the resume capsule but never
enforced: a real engagement closed with 441 assets inventoried behind six flat
generic tasks, and a failed MCP call was allowed to block a branch as if
addressed. Moving the floor onto the close makes depth a condition, not a hint.
**Cost.** Two tuned knobs in `tasks.ts` (the 20-asset threshold and the
out-of-scope / tool-failure block classifiers) that must track how operators
phrase a legitimately out-of-scope branch.

## 2026-12-11 — The coverage map refreshes on the turn, not only on cyber_tasks

**Decision.** The per-turn context hook re-exports the active mission's
couverture.md/.ctd at most once a minute (best-effort), so the tree and asset
inventory stay current across long tool-only bursts. A critical or high finding
is injected as a dedicated alert block every turn until it is disproven, with a
directive to state it to the operator immediately (audit `finding.critical.surfaced`).
**Why.** The coverage files only synced when the model called cyber_tasks, so a
real engagement ran 37 minutes of recon with a frozen TODO; and a severe finding
sat silently in the ledger until the report stage. Surfacing both on the turn
removes the dependence on the model remembering to do it.
**Cost.** A throttled file write per active session per minute, and one extra
injected block when severe findings exist.

## 2026-12-11 — A dead MCP backend is started, not abandoned

**Decision.** When an MCP tool fails because its server is not running, the host
matches the failure against operator-written specs (`state/service-specs.json`)
and starts the service detached, then injects a one-shot directive to retry the
tool. The core carries only host-neutral helpers (`service-specs.ts`:
`parseServiceSpecs`, `matchServiceSpec`, `serviceLaunchAllowed`); the launch
commands, ports and error patterns live in the operator's config, never in src/.
A matched launch respects a per-service cooldown; an absent config is inert.
**Why.** The behaviour was the model's to improvise and it was inconsistent — one
session fought through a closed Burp while another abandoned Ghidra as a blocked
branch. The service launch (the part the model kept failing to do) is now
deterministic; the retry stays the model's call but its blocker is removed.
**Cost.** The operator maintains the spec file for their machine, and the host
cannot auto-retry the call itself (the plugin API observes a result but cannot
re-issue an MCP call), so a one-turn nudge stands in for an in-place retry.

## 2026-12-11 — Service launch is a default plus a learned command, not hardcoded

**Decision.** The backing-service launch is resolved as learned > operator
config > built-in generic default. The defaults name a bare binary (e.g.
`burpsuite`), never a host path, so a service starts the first time with no
config; a launch confirmed to have worked (a success on the tool soon after the
start) is cached per scope in `state/service-launch.json` and then wins; the
config file is an optional override. A launch whose binary is not on PATH starts
nothing rather than spawning garbage.
**Why.** Hand-written static commands are brittle and go stale, and freezing them
contradicts the evidence-first model used everywhere else. Generic defaults cover
the first launch; the learned cache lets a refined command replace the default
without editing code or config.
**Cost.** The first launch still leans on the generic default (a recipe cannot be
learned before it has worked once), and the defaults list must grow as new tools
earn a plausible generic launch.

## 2026-12-11 — A mission's assets are its sessions', not the whole scope's

**Decision.** In a scope shared by many engagements (the operator stays in one
working directory and the model drives each mission), a mission's asset
inventory and the coverage depth gate count only entities whose observations
come from that mission's own bound sessions (`sessionsForMission` →
`observationIdsForSessions`, cut off at the mission's creation when prior
missions share the scope). Time-based inclusion survives only as a startup
fallback when the mission has no observations yet.
**Why.** Entities and observations carry no mission column, so the inventory had
filtered by a loose "updated since the mission started" heuristic that re-admitted
another engagement's assets active in the same window — a mission's map listed
other targets' hosts and domains, and the new depth gate would have counted them.
Keying on the mission's session set isolates per mission without changing the
operator's single-directory workflow or the directory-derived scope.
**Cost.** A closed mission loses its session bindings, so the filter applies to
active or resumed missions (exactly when the inventory and gate are used); the
per-type entity query cap (200) still bounds very large inventories.

## 2026-12-12 — Two gates: deepen relevant surface, and prove a CVE on the target

**Problem (measured on real sessions).** 582/628 (93%) of discovered host/domain
entities had exactly one observation — enumerated, never probed. 2643 distinct
CVEs were identified but ≥61% never appeared in any exploit/test context, only
in lookups/version banners; only 21 findings ever cited a CVE. The harness
injected advice but gated neither depth nor verification, so compliance was
model-dependent.

**Decision.**
1. *Surface-depth gate* (`shallowSurfaceAssetsReason`, fed by
   `missionSurfaceAssets`): a mission may not close while an asset with attack
   surface (a service/url, or a host/domain/ip related to one) sits at a single
   observation. Relevance = has surface; override bypasses.
2. *CVE gate* (`findingCveGateReason` in `createFinding`): a finding that names a
   CVE must cite a reproduction that exercised the target (a PoC, exploit or
   active scanner probe), not a CVE lookup, version banner or advisory read.

**Why.** These are the enforcement points that bite — close and finding
creation — rather than advisory injection. Surface is read from the entity
graph; a CVE lookup is read from the reproduction tool (cyber_cve/cve_cli/
searchsploit/websearch/webfetch/read…), both host-neutral.
**Cost.** The CVE gate keys on tool identity, so a real exploit wrapped in an
unrecognised tool name would need that tool added to the non-lookup set; the
surface gate depends on relations being recorded to mark a host surface.

## 2026-12-12 — Depth is domain-aware; a web surface needs HTTP evidence

**Problem (measured).** 93% of discovered hosts/domains had a single
observation; the agent enumerates then moves on. Tools are available (11/12 MCP
enabled, rea/playwright/burp demonstrably reachable) — OpenCode does not block.
The gap was the harness: it advised but never made the agent *use* a
domain-appropriate tool on a surface.

**Decision.** The surface-depth gate is now domain-aware. An asset with attack
surface is "probed" only when touched with a tool appropriate to its domain —
for web (a url, a web service, or a host/domain bound to one) that means HTTP
evidence (an intercepting proxy, a browser driver, or curl via
`isWebEvidenceTool`), not a generic shell listing. A web surface left without
HTTP evidence blocks closing even when it has several observations. A
mid-mission nudge re-injects the same signal every turn so enumerate-and-move-on
is interrupted, not only blocked at close. Non-web surface carries no tool
requirement the gate can name (fail-open).

**MCP health (same investigation).** exa self-resolved (401s predate the key).
ghidra is persistently down — `BACKEND_UNAVAILABLE` at 127.0.0.1:8080 (the
GhidraMCP backend / Ghidra with a loaded program is not running), the Burp-style
"open the service" case. rea's 19% is mostly 60s timeouts plus a missing
REA_JADX_MCP_JAR. burp's 8% is `control_unavailable` (Burp closed) and upstream
proxy config. These are environment issues, not harness code; ghidra/burp are
autostart (PR #7) candidates.

## 2026-12-12 — Autostart never launches a service that is already running

**Decision.** Before the backing-service autostart spawns anything, it probes the
spec's `readyPort` (loopback TCP). If the port is open the service is already up,
so the MCP failure is a connection/config problem, not a dead backend: it injects
a "do NOT start another instance — check the MCP connection" directive instead of
launching. The burp default spec carries `readyPort: 1337` (Burp's REST API).
**Why.** The operator saw "it started several Burps": each OpenCode session spawns
its own stdio MCP bridge (normal), and the autostart had no guard, so a failure
against an already-running Burp would spawn a duplicate. The retry marker is now
the neutral "Backing service." so one directive covers both "was started" and
"already running".
