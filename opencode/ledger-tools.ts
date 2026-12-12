/**
 * Task tree and investigation register, at the OpenCode boundary.
 *
 * A task closes only against successful observations. A hypothesis confirms
 * only with a reproduction and a negative control that observe different
 * outputs. The stores stay in the core; this file only registers the tools.
 */
import * as path from "node:path";
import { randomUUID } from "node:crypto";
import { assertPlainPath, atomicWrite } from "../src/util";
import { isWebEvidenceTool } from "../src/phases";

// A surface asset that speaks HTTP: a url, a web service, or something bound to
// one. Such an asset is only "probed" once it has HTTP evidence, not a generic
// shell listing. Non-web surface carries no tool requirement the gate can name.
const WEB_SERVICE_RE = /(?:^|[:_\/\s])(?:https?|www|web)\b|:(?:80|443|8000|8008|8080|8443|8888)(?:\b|$)/i;

const LEDGER_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$/;
const ASSET_ENTITY_TYPES = [
  "host",
  "domain",
  "ip",
  "url",
  "service",
  "technology",
  "certificate",
  "account",
  "repo",
  "org",
  "person",
] as const;

/**
 * A mission's own observation ids: those of every session bound to it plus the
 * calling one — not a time window (which captures another engagement active in
 * the same scope) nor only the calling session (which misses the mission's
 * other sessions). Cut off at mission creation when prior missions share the
 * scope. This is what makes a shared-directory scope isolate per mission.
 */
export function missionObservationIds(
  s: { platform?: any; knowledge?: any; ensureSession?: any },
  scope: string,
  mission: any,
  sessionID?: string,
): { obsIds: Set<string>; isolated: boolean; missionStart: number } {
  const missionStart = mission?.createdAt ? Date.parse(mission.createdAt) : NaN;
  const isolated = Boolean(
    mission &&
      typeof s.platform?.hasPriorMissions === "function" &&
      s.platform.hasPriorMissions(scope, mission.id),
  );
  const resolvedSessionId =
    typeof sessionID === "string" && sessionID.trim()
      ? typeof s.ensureSession === "function"
        ? s.ensureSession(sessionID, scope)
        : sessionID
      : "";
  const missionSessions = new Set<string>();
  if (mission) {
    if (resolvedSessionId) missionSessions.add(resolvedSessionId);
    try {
      if (typeof s.platform?.sessionsForMission === "function")
        for (const sid of s.platform.sessionsForMission(scope, mission.id))
          if (typeof sid === "string" && sid) missionSessions.add(sid);
    } catch {
      /* Binding lookup is best-effort. */
    }
  }
  let obsIds = new Set<string>();
  if (
    mission &&
    missionSessions.size &&
    typeof s.knowledge?.observationIdsForSessions === "function"
  ) {
    try {
      const since =
        isolated && Number.isFinite(missionStart) && mission?.createdAt
          ? String(mission.createdAt)
          : undefined;
      obsIds = s.knowledge.observationIdsForSessions(
        scope,
        [...missionSessions],
        since,
      );
    } catch {
      obsIds = new Set<string>();
    }
  }
  return { obsIds, isolated, missionStart };
}

export function collectMissionEntities(
  s: { platform?: any; knowledge?: any; ensureSession?: any },
  scope: string,
  mission: any,
  sessionID?: string,
  selectedTypes?: readonly string[],
): any[] {
  if (typeof s.platform?.entities !== "function") return [];
  const typesToQuery = selectedTypes?.length ? selectedTypes : ASSET_ENTITY_TYPES;
  const { obsIds: missionObsIds, isolated, missionStart } =
    missionObservationIds(s, scope, mission, sessionID);
  const seen = new Set<string>();
  const out: any[] = [];
  for (const type of typesToQuery) {
    for (const asset of s.platform.entities(scope, { type, limit: 200 })) {
      if (mission) {
        const fromMissionSessions =
          Array.isArray(asset.observationIds) &&
          asset.observationIds.some((id: string) => missionObsIds.has(id));
        // Time-based inclusion is a startup fallback only: it applies when the
        // mission has no recorded observations yet, never in steady state where
        // it would re-admit another engagement's assets.
        const updatedAt = Date.parse(String(asset.updated ?? ""));
        const noEvidenceYet = missionObsIds.size === 0;
        const fromMissionTimeFallback =
          noEvidenceYet &&
          Number.isFinite(missionStart) &&
          Number.isFinite(updatedAt) &&
          updatedAt >= missionStart;
        const unisolatedExport = !isolated && !sessionID;
        if (!fromMissionSessions && !fromMissionTimeFallback && !unisolatedExport)
          continue;
      }
      const idKey = `${asset.type}:${asset.key}`.slice(0, 200);
      if (seen.has(idKey)) continue;
      seen.add(idKey);
      out.push(asset);
    }
  }
  return out;
}

export interface SurfaceAsset {
  type: string;
  key: string;
  surface: boolean;
  depth: number;
  // "web" when the asset speaks HTTP and so needs HTTP evidence; null when no
  // domain-specific tool can be demanded.
  domain: "web" | null;
  // Whether the asset was probed with a tool appropriate to its domain. Always
  // true when domain is null (nothing specific is required).
  probed: boolean;
}

/**
 * Each of a mission's assets with whether it has attack surface (it is a
 * service/url, or a host/domain/ip related to one), how deep it was probed (the
 * number of the mission's own observations that cite it), its domain, and
 * whether a domain-appropriate tool was used. The depth gate uses this to
 * refuse closing while a surface-bearing asset was only discovered, or while a
 * web surface was never touched with HTTP evidence.
 */
export function missionSurfaceAssets(
  s: { platform?: any; knowledge?: any; ensureSession?: any },
  scope: string,
  mission: any,
  sessionID?: string,
): SurfaceAsset[] {
  const assets = collectMissionEntities(s, scope, mission, sessionID);
  if (!assets.length) return [];
  const { obsIds } = missionObservationIds(s, scope, mission, sessionID);
  // Url ids and web-service ids are the HTTP-speaking surface; a host/domain/ip
  // bound to one inherits both surface and the web domain.
  const urlIds = new Set<string>(
    assets.filter((a) => a.type === "url").map((a) => String(a.id)),
  );
  const serviceIds = new Set<string>(
    assets.filter((a) => a.type === "service").map((a) => String(a.id)),
  );
  const webServiceIds = new Set<string>(
    assets
      .filter(
        (a) =>
          a.type === "service" &&
          WEB_SERVICE_RE.test(`${a.key ?? ""} ${a.label ?? ""}`),
      )
      .map((a) => String(a.id)),
  );
  const relatedIds = (id: string): string[] => {
    if (typeof s.platform?.relations !== "function") return [];
    try {
      return s.platform
        .relations(scope, id)
        .map((rel: any) => String(rel.source === id ? rel.target : rel.source));
    } catch {
      return []; // A relation lookup failure must not block closing.
    }
  };
  // One lookup of tool+input for every mission observation cited by any asset,
  // so the web-evidence check costs a single query, not one per asset.
  const relevant = new Set<string>();
  for (const a of assets)
    if (Array.isArray(a.observationIds))
      for (const id of a.observationIds)
        if (!obsIds.size || obsIds.has(id)) relevant.add(id);
  let toolMap = new Map<string, { tool: string; input: string }>();
  if (relevant.size && typeof s.knowledge?.observationToolsByIds === "function") {
    try {
      toolMap = s.knowledge.observationToolsByIds(scope, [...relevant]);
    } catch {
      toolMap = new Map();
    }
  }
  return assets.map((a) => {
    const id = String(a.id);
    const ids: string[] = Array.isArray(a.observationIds) ? a.observationIds : [];
    const mine = obsIds.size ? ids.filter((o) => obsIds.has(o)) : ids;
    const depth = mine.length;
    const kin = relatedIds(id);
    const surface =
      a.type === "service" ||
      a.type === "url" ||
      ((a.type === "host" || a.type === "domain" || a.type === "ip") &&
        kin.some((o) => serviceIds.has(o) || urlIds.has(o)));
    const isWeb =
      a.type === "url" ||
      webServiceIds.has(id) ||
      ((a.type === "host" || a.type === "domain" || a.type === "ip") &&
        kin.some((o) => urlIds.has(o) || webServiceIds.has(o)));
    const domain: "web" | null = surface && isWeb ? "web" : null;
    const probed =
      domain !== "web"
        ? true
        : mine.some((o) => {
            const t = toolMap.get(o);
            return t ? isWebEvidenceTool(t.tool, t.input) : false;
          });
    return { type: String(a.type), key: String(a.key), surface, depth, domain, probed };
  });
}

function assertOptionalLedgerId(value: unknown, kind: string): void {
  if (value === undefined) return;
  if (typeof value !== "string" || !LEDGER_ID_RE.test(value))
    throw new Error(`Invalid ${kind} id`);
}

export function exportCoverageMaps(
  s: { platform: any; taskStore: any; knowledge?: any },
  scope: string,
  mission: any,
): { path: string; cherrytree: string } {
  const root = mission ? s.platform.missionRoot(scope, mission.id) : undefined;
  if (!root)
    throw new Error(
      "An engagement root is required to write the coverage map",
    );
  assertPlainPath(root);
  let assets: any[] = [];
  let findings: any[] = [];
  try {
    assets = collectMissionEntities(s, scope, mission);
  } catch {
    assets = [];
  }
  try {
    findings =
      mission && typeof s.platform?.findings === "function"
        ? s.platform.findings(scope, mission.id)
        : [];
  } catch {
    findings = [];
  }
  const extras = { assets, findings };
  const mdFile = path.join(root, "couverture.md");
  assertPlainPath(mdFile);
  atomicWrite(
    mdFile,
    s.taskStore.markdown(scope, mission?.id, mission?.title, extras),
  );
  const ctdFile = path.join(root, "couverture.ctd");
  assertPlainPath(ctdFile);
  atomicWrite(
    ctdFile,
    s.taskStore.cherryTreeXml(scope, mission?.id, mission?.title, extras),
  );
  return { path: mdFile, cherrytree: ctdFile };
}

export function seedCoverageProfile(
  s: {
    taskStore: any;
    platform: any;
    coverageProfile: (name: string) => any;
    coverageContract: (name: string) => any;
  },
  scope: string,
  mission: any,
  profileName: string,
  unboundTasksOnly = false,
): {
  profile: string;
  title: string;
  created: string[];
  steps: number;
  contract: any;
} {
  const listMissionId = mission?.id ?? (unboundTasksOnly ? null : undefined);
  const addMissionId = mission?.id ?? (unboundTasksOnly ? null : undefined);
  const profile = s.coverageProfile(profileName);
  const contract = s.coverageContract(profileName);
  const planted = s.taskStore
    .list(scope, listMissionId)
    .find(
      (entry: { title: string; parentId?: string }) =>
        entry.title === profile.title && !entry.parentId,
    );
  if (planted) {
    return {
      profile: profileName,
      title: profile.title,
      created: [],
      steps: profile.steps.length,
      contract,
    };
  }
  const root = s.taskStore.add(scope, {
    title: profile.title,
    missionId: addMissionId,
  });
  const created = [root.id];
  for (const step of profile.steps)
    created.push(
      s.taskStore.add(scope, {
        title: step,
        parent: root.id,
        missionId: addMissionId,
      }).id,
    );
  autoSyncCoverage(s, scope, mission);
  return {
    profile: profileName,
    title: profile.title,
    created,
    steps: profile.steps.length,
    contract,
  };
}

function autoSyncCoverage(
  s: { platform: any; taskStore: any },
  scope: string,
  mission: any,
): void {
  const root = mission ? s.platform.missionRoot(scope, mission.id) : undefined;
  if (!root) return;
  try {
    exportCoverageMaps(s, scope, mission);
  } catch {
    /* Best-effort sync; explicit action=export surfaces filesystem errors. */
  }
}

export function addLedgerTools(editor: any, s: any) {
  editor.add({
    name: "cyber_tasks",
    description:
      "Maintain the mission-isolated hierarchical engagement task tree (CherryTree-style coverage map auto-synced to couverture.md and couverture.ctd alongside mission Asset inventory and Findings). Keep high-volume discoveries in cyber_entity, triage into live high-value surfaces, and promote only those selected targets into cyber_tasks via action=assets (with optional keys/types/limit) or action=add (+ parent attack-class subtasks). Advance tasks with start, complete only against successful observation ids (cyber_memory recent), block with a reason, and export couverture.md + couverture.ctd.",
    input: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: [
            "add",
            "start",
            "complete",
            "block",
            "remove",
            "list",
            "review",
            "tree",
            "markdown",
            "export",
            "assets",
            "coverage",
          ],
          description:
            "What to do with the task list. tree reads the hierarchy, markdown renders it, export writes couverture.md and couverture.ctd into the engagement, assets creates one branch per known entity, coverage creates a bounded deep profile.",
        },
        profile: {
          type: "string",
          enum: Object.keys(s.COVERAGE_PROFILES),
          description: "Deep coverage profile: web, ad, mobile, cloud, binary, deep (full-spectrum), harness or gaps.",
        },
        title: { type: "string", description: "Task title, for add." },
        id: {
          type: "string",
          description: "Task id, for start, complete, block and remove.",
        },
        reason: { type: "string", description: "Why the task is blocked." },
        evidence: {
          type: "array",
          items: { type: "string" },
          description: "Observation ids that close the task.",
        },
        dependsOn: {
          type: "array",
          items: { type: "string" },
          description: "Tasks that must close first.",
        },
        parent: {
          type: "string",
          description: "The parent task, for add: a sub-step of a larger one.",
        },
        types: {
          type: "array",
          items: { type: "string" },
          description:
            "Optional entity types to promote for action=assets (e.g. host, url, service, technology, repo, account).",
        },
        keys: {
          type: "array",
          items: { type: "string" },
          description:
            "Optional triaged asset keys or type:key selectors to promote for action=assets so raw high-volume inventories stay in cyber_entity/CherryTree without flooding cyber_tasks.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 50,
          description:
            "Maximum number of asset branches to plant for action=assets (default 50).",
        },
      },
      required: ["action"],
      additionalProperties: false,
    },
    execute: async (input: any, context: any) => {
      const scope = await s.scopeOf(context.sessionID);
      const action = String(input.action);
      const mission =
        typeof s.resolveSessionMission === "function"
          ? await s.resolveSessionMission(scope, context.sessionID)
          : s.platform.active(scope, context.sessionID);
      const otherMissionActive = !mission && Boolean(s.platform.active(scope));
      const missionId = mission?.id;
      const taskMissionId = missionId ?? (otherMissionActive ? null : undefined);
      if (action === "add") {
        if (!input.title) throw new Error("add requires a title");
        const added = s.taskStore.add(scope, {
          title: input.title,
          dependsOn: input.dependsOn,
          parent: input.parent,
          missionId: taskMissionId,
        });
        autoSyncCoverage(s, scope, mission);
        return { content: JSON.stringify(added) };
      }
      if (action === "list") {
        return {
          content: JSON.stringify({
            tasks: s.taskStore.list(scope, taskMissionId),
            delegable: s.taskStore.delegable(scope, taskMissionId),
          }),
        };
      }
      if (action === "tree")
        return { content: JSON.stringify(s.taskStore.tree(scope, taskMissionId)) };
      if (action === "markdown")
        return {
          content: s.taskStore.markdown(scope, taskMissionId, mission?.title),
        };
      if (action === "export") {
        return {
          content: JSON.stringify(exportCoverageMaps(s, scope, mission)),
        };
      }
      if (action === "assets") {
        let selectedTypes: string[] | undefined;
        if (input.types !== undefined) {
          if (!Array.isArray(input.types))
            throw new Error("Invalid asset types");
          const valid: string[] = input.types
            .map((t: unknown) => String(t ?? "").trim().toLowerCase())
            .filter((t: string) =>
              (ASSET_ENTITY_TYPES as readonly string[]).includes(t),
            );
          if (input.types.length > 0 && valid.length === 0)
            throw new Error("Invalid asset types");
          if (valid.length > 0) selectedTypes = [...new Set<string>(valid)];
        }
        let keyFilter: Set<string> | undefined;
        if (input.keys !== undefined) {
          if (!Array.isArray(input.keys)) throw new Error("Invalid asset keys");
          const cleaned = input.keys
            .map((k: unknown) => String(k ?? "").trim().toLowerCase())
            .filter(Boolean);
          if (cleaned.length > 0) keyFilter = new Set(cleaned);
        }
        const maxAssets =
          input.limit !== undefined
            ? Math.min(50, Math.max(1, Math.floor(Number(input.limit) || 50)))
            : 50;
        const existing = new Set(
          s.taskStore.list(scope, taskMissionId).map((entry: any) => entry.title),
        );
        const inventory =
          mission || !otherMissionActive
            ? collectMissionEntities(s, scope, mission, context?.sessionID)
            : [];
        const pool = selectedTypes
          ? inventory.filter((a: any) => selectedTypes!.includes(a.type))
          : inventory;
        const seen = new Set<string>();
        const assets = pool
          .filter((asset: any) => {
            const title = `${asset.type}:${asset.key}`.slice(0, 200);
            if (keyFilter) {
              const bare = String(asset.key ?? "").trim().toLowerCase();
              if (!keyFilter.has(bare) && !keyFilter.has(title.toLowerCase()))
                return false;
            }
            if (existing.has(title) || seen.has(title)) return false;
            seen.add(title);
            return true;
          })
          .slice(0, maxAssets);
        const created: string[] = [];
        for (const asset of assets) {
          const title = `${asset.type}:${asset.key}`.slice(0, 200);
          const parent = s.taskStore.add(scope, {
            title,
            missionId: taskMissionId,
          });
          created.push(parent.id);
          for (const step of s.assetSteps(asset.type))
            created.push(
              s.taskStore.add(scope, {
                title: `${title} — ${step}`,
                parent: parent.id,
                missionId: taskMissionId,
              }).id,
            );
        }
        if (created.length) autoSyncCoverage(s, scope, mission);
        return {
          content: JSON.stringify({
            assets: assets.length,
            created,
            inventoryTotal: inventory.length,
          }),
        };
      }
      if (action === "coverage") {
        return {
          content: JSON.stringify(
            seedCoverageProfile(
              s,
              scope,
              mission,
              String(input.profile ?? ""),
              otherMissionActive,
            ),
          ),
        };
      }
      if (action === "review") {
        const packet = s.taskStore.review(scope, taskMissionId);
        const ids = [
          ...new Set(packet.closed.flatMap((entry: any) => entry.evidence)),
        ];
        return {
          content: JSON.stringify({
            ...packet,
            observations: s.knowledge.evidence(scope, ids).map((item: any) => ({
              id: item.id,
              tool: item.tool,
              success: item.success,
              output: item.output.slice(0, 2000),
            })),
          }),
        };
      }
      if (!input.id) throw new Error(`${action} requires a task id`);
      if (action === "start") {
        const started = s.taskStore.start(scope, input.id, taskMissionId);
        autoSyncCoverage(s, scope, mission);
        return { content: JSON.stringify(started) };
      }
      if (action === "remove") {
        s.taskStore.remove(scope, input.id, taskMissionId);
        autoSyncCoverage(s, scope, mission);
        return {
          content: JSON.stringify({
            removed: input.id,
            tasks: s.taskStore.list(scope, taskMissionId),
          }),
        };
      }
      if (action === "block") {
        if (!input.reason)
          throw new Error("a blocked task requires a reason");
        const blocked = s.taskStore.block(
          scope,
          input.id,
          input.reason,
          taskMissionId,
        );
        autoSyncCoverage(s, scope, mission);
        return { content: JSON.stringify(blocked) };
      }
      if (!input.evidence?.length)
        throw new Error(
          "a completed task requires the observation ids that prove it",
        );
      const proven = s.knowledge.evidence(scope, input.evidence);
      if (proven.some((item: any) => !item.success))
        throw new Error("task evidence must be successful observations");
      const completed = s.taskStore.complete(
        scope,
        input.id,
        input.evidence,
        taskMissionId,
      );
      autoSyncCoverage(s, scope, mission);
      return { content: JSON.stringify(completed) };
    },
  });

  editor.add({
    name: "cyber_investigation",
    description:
      "Drive the investigation itself: declare hypotheses and test them, track which surfaces are tested or blocked, and read the directives the harness derives from your observations. A hypothesis confirms only with a successful reproduction and a negative control that observe different outputs; a refuted one is not revisited. The harness injects mandatory directives when you loop, stagnate, or conclude before covering the surface.",
    input: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["hypothesis", "surface", "status"],
          description:
            "hypothesis manages the hypothesis register, surface manages coverage, status reads the assembled state and its directives.",
        },
        op: {
          type: "string",
          enum: [
            "propose",
            "test",
            "evidence",
            "control",
            "refute",
            "list",
            "add",
            "start",
            "complete",
            "block",
          ],
          description:
            "For hypothesis: propose/test/evidence/control/refute/list. For surface: add/start/complete/block/list.",
        },
        id: {
          type: "string",
          description:
            "Hypothesis or surface id. Omit on propose/add to generate one.",
        },
        text: {
          type: "string",
          description: "The hypothesis statement, for propose.",
        },
        label: { type: "string", description: "The surface label, for add." },
        reason: { type: "string", description: "Why a surface is blocked." },
        observationId: {
          type: "string",
          description:
            "The observation bound as reproduction, negative control, or refutation.",
        },
        evidence: {
          type: "array",
          items: { type: "string" },
          description: "Observation ids that prove a surface was tested.",
        },
      },
      required: ["action"],
      additionalProperties: false,
    },
    execute: async (input: any, context: any) => {
      const scope = await s.scopeOf(context.sessionID);
      const mission =
        typeof s.resolveSessionMission === "function"
          ? await s.resolveSessionMission(scope, context.sessionID)
          : s.platform.active(scope, context.sessionID);
      const otherMissionActive = !mission && Boolean(s.platform.active(scope));
      const missionId = mission?.id;
      const taskMissionId = missionId ?? (otherMissionActive ? null : undefined);
      const isolated = Boolean(
        mission &&
          typeof s.platform?.hasPriorMissions === "function" &&
          s.platform.hasPriorMissions(scope, mission.id),
      );
      const missionCutoff =
        isolated && mission?.createdAt ? Date.parse(mission.createdAt) : NaN;
      const action = String(input.action);
      const op = String(input.op ?? "");

      if (action === "status") {
        const nowMs = Date.now();
        s.investigation.tick(scope, nowMs, missionId);
        const explicitCov = s.investigation.coverageSummary(scope, missionId);
        const tasks = s.taskStore.list(scope, taskMissionId);
        const coverage =
          typeof s.mergedCoverageSummary === "function"
            ? s.mergedCoverageSummary(explicitCov, tasks)
            : explicitCov.total > 0
              ? explicitCov
              : s.taskCoverageSummary(tasks);
        const proofSessionID =
          typeof s.ensureSession === "function"
            ? s.ensureSession(context.sessionID, scope)
            : context.sessionID;
        let recentObs: any[] = [];
        try {
          recentObs = s.knowledge
            .observationsForSession(proofSessionID, scope, 30)
            .filter((o: any) => {
              if (!Number.isFinite(missionCutoff)) return true;
              const ts = Date.parse(o?.timestamp ?? "");
              return Number.isFinite(ts) && ts >= missionCutoff;
            });
        } catch {
          recentObs = [];
        }
        let missionFindings: any[] = [];
        try {
          if (mission && typeof s.platform?.findings === "function") {
            missionFindings = s.platform.findings(scope, mission.id);
          }
        } catch {
          missionFindings = [];
        }
        const state = s.assembleInvestigation({
          observations: recentObs,
          tasks,
          hypotheses: s.investigation.hypotheses(scope, missionId),
          findings: missionFindings,
          coverage,
          nowMs,
        });
        return {
          content: JSON.stringify({
            coverage: state.coverage,
            hypotheses: state.hypotheses,
            stagnation: state.stagnation,
            directives: s.directives(state),
          }),
        };
      }

      if (action === "hypothesis") {
        if (op === "list")
          return {
            content: JSON.stringify(
              s.investigation.hypotheses(scope, missionId),
            ),
          };
        if (op === "propose") {
          if (!input.text)
            throw new Error("propose requires a hypothesis text");
          assertOptionalLedgerId(input.id, "hypothesis");
          return {
            content: JSON.stringify(
              s.investigation.proposeHypothesis(
                scope,
                input.text,
                input.id,
                missionId,
              ),
            ),
          };
        }
        if (!input.id) throw new Error(`${op} requires a hypothesis id`);
        if (op === "test")
          return {
            content: JSON.stringify(
              s.investigation.testHypothesis(scope, input.id, missionId),
            ),
          };
        if (op === "evidence" || op === "control" || op === "refute") {
          if (!input.observationId)
            throw new Error(`${op} requires an observationId`);
          const [obs] = s.knowledge.evidence(scope, [input.observationId]);
          if (!obs)
            throw new Error("the observation does not exist in this scope");
          if ((op === "evidence" || op === "control") && !obs.success)
            throw new Error(
              op === "control"
                ? "a negative control must be a successful observation"
                : "a reproduction must be a successful observation",
            );
          const outputHash = s.hash(obs.output);
          return {
            content: JSON.stringify(
              op === "evidence"
                ? s.investigation.evidenceHypothesis(
                    scope,
                    input.id,
                    input.observationId,
                    outputHash,
                    missionId,
                  )
                : op === "control"
                  ? s.investigation.controlHypothesis(
                      scope,
                      input.id,
                      input.observationId,
                      outputHash,
                      missionId,
                    )
                  : s.investigation.refuteHypothesis(
                      scope,
                      input.id,
                      input.observationId,
                      missionId,
                    ),
            ),
          };
        }
        throw new Error(`unknown hypothesis op ${op}`);
      }

      if (action === "surface") {
        if (op === "list") {
          const ec = s.investigation.coverageSummary(scope, missionId);
          const tasks = s.taskStore.list(scope, taskMissionId);
          return {
            content: JSON.stringify(
              typeof s.mergedCoverageSummary === "function"
                ? s.mergedCoverageSummary(ec, tasks)
                : ec.total > 0
                  ? ec
                  : s.taskCoverageSummary(tasks),
            ),
          };
        }
        if (op === "add") {
          if (!input.label) throw new Error("add requires a surface label");
          assertOptionalLedgerId(input.id, "surface");
          const id =
            input.id ?? `surface-${Date.now().toString(36)}-${randomUUID().slice(0, 6)}`;
          s.investigation.addSurface(scope, id, input.label, missionId);
          return { content: JSON.stringify({ added: id }) };
        }
        if (!input.id) throw new Error(`${op} requires a surface id`);
        if (op === "start") {
          s.investigation.startSurface(scope, input.id, missionId);
          return { content: JSON.stringify({ started: input.id }) };
        }
        if (op === "block") {
          if (!input.reason)
            throw new Error("a blocked surface requires a reason");
          s.investigation.blockSurface(scope, input.id, input.reason, missionId);
          return { content: JSON.stringify({ blocked: input.id }) };
        }
        if (op === "complete") {
          if (!input.evidence?.length)
            throw new Error("a tested surface requires observation ids");
          const proven = s.knowledge.evidence(scope, input.evidence);
          if (!proven.length || !proven.every((item: any) => item.success))
            throw new Error(
              "surface evidence must be successful observations",
            );
          s.investigation.completeSurface(
            scope,
            input.id,
            input.evidence,
            missionId,
          );
          return { content: JSON.stringify({ tested: input.id }) };
        }
        throw new Error(`unknown surface op ${op}`);
      }

      throw new Error(`unknown investigation action ${action}`);
    },
  });
}
