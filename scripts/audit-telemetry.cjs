#!/usr/bin/env node
/**
 * Read-only telemetry aggregator for harness-core missions.
 *
 * Reads aggregate counts from knowledge.sqlite, platform.sqlite, and
 * tasks-*.json without exposing client payloads, URLs, tokens, or secrets.
 */
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

function parseArgs(argv) {
  let days = 7;
  let stateRoot =
    process.env.HARNESS_STATE_ROOT ||
    path.join(os.homedir(), ".local/share/harness-core/state");
  let jsonOut = false;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--json") {
      jsonOut = true;
    } else if (a === "--days" && argv[i + 1]) {
      const n = Number(argv[++i]);
      if (!Number.isInteger(n) || n < 1 || n > 3650) {
        throw new Error("--days must be an integer between 1 and 3650");
      }
      days = n;
    } else if (a === "--state" && argv[i + 1]) {
      stateRoot = path.resolve(argv[++i]);
    }
  }
  return { days, stateRoot, jsonOut };
}

function redactErrorLine(line) {
  return String(line ?? "")
    .replace(/https?:\/\/[^\s"'<>]+/gi, "<url>")
    .replace(/[0-9a-f-]{12,}/gi, "<id>")
    .trim()
    .slice(0, 96);
}

function summarizeErrors(rows, limit = 8) {
  const counts = new Map();
  for (const r of rows) {
    const first = String(r.output ?? "").split(/\r?\n/)[0] ?? "";
    const key = redactErrorLine(first) || "(empty error)";
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
    .map(([message, count]) => ({ message, count }));
}

function collectTelemetry({ days, stateRoot }) {
  const since = new Date(Date.now() - days * 86_400_000).toISOString();
  const knowledgePath = path.join(stateRoot, "knowledge.sqlite");
  const platformPath = path.join(stateRoot, "platform.sqlite");

  const recentMissions = [];
  const findingsByStatus = {};

  if (fs.existsSync(platformPath)) {
    const pdb = new DatabaseSync(platformPath, { readOnly: true });
    try {
      const mRows = pdb
        .prepare(
          "SELECT id, scope, title, created FROM missions ORDER BY created DESC LIMIT 12",
        )
        .all();
      for (const m of mRows) {
        const nodes = pdb
          .prepare("SELECT id, state FROM nodes WHERE mission_id=?")
          .all(m.id);
        const fRows = pdb
          .prepare(
            "SELECT status, COUNT(*) AS n FROM findings WHERE mission_id=? GROUP BY status",
          )
          .all(m.id);
        const fMap = {};
        for (const f of fRows) {
          fMap[String(f.status)] = Number(f.n);
        }
        recentMissions.push({
          id: String(m.id),
          title: String(m.title),
          created: String(m.created),
          completedStages: nodes
            .filter((n) => n.state === "COMPLETED")
            .map((n) => String(n.id)),
          activeStages: nodes
            .filter((n) =>
              ["RUNNING", "FAILED", "WAITING_APPROVAL"].includes(String(n.state)),
            )
            .map((n) => `${n.id}:${n.state}`),
          findings: fMap,
        });
      }
      const totalF = pdb
        .prepare(
          "SELECT status, COUNT(*) AS n FROM findings WHERE created >= ? GROUP BY status",
        )
        .all(since);
      for (const row of totalF) {
        findingsByStatus[String(row.status)] = Number(row.n);
      }
    } finally {
      pdb.close();
    }
  }

  const totalFindings = Object.values(findingsByStatus).reduce((a, b) => a + b, 0);
  const disprovenCount = findingsByStatus.disproven ?? 0;
  const disprovenPct =
    totalFindings > 0 ? Math.round((disprovenCount / totalFindings) * 1000) / 10 : 0;

  let topTools = [];
  let executeTotal = 0;
  let executeUnhandledErrors = 0;
  const mcpServers = [
    "burpsuite",
    "playwright",
    "chrome-devtools",
    "maltego",
    "ghidra",
    "ssh-mcp",
    "cloudflare",
    "rea",
  ];
  const mcpCounts = Object.fromEntries(mcpServers.map((m) => [m, 0]));
  const specTools = [
    "ffuf",
    "feroxbuster",
    "gobuster",
    "katana",
    "hakrawler",
    "arjun",
    "nuclei",
    "dalfox",
    "sqlmap",
    "httpx",
    "subfinder",
    "amass",
    "nmap",
    "naabu",
    "jwt_tool",
    "gitleaks",
    "trufflehog",
    "trivy",
    "testssl",
    "wafw00f",
    "nikto",
    "kiterunner",
    "graphql-cop",
    "interactsh-client",
  ];
  const cliCounts = Object.fromEntries(specTools.map((t) => [t, 0]));
  const loadedSkillCounts = {};
  let captureErrors = [];
  let cveErrors = [];
  let executeErrors = [];

  if (fs.existsSync(knowledgePath)) {
    const kdb = new DatabaseSync(knowledgePath, { readOnly: true });
    try {
      topTools = kdb
        .prepare(
          "SELECT tool, COUNT(*) AS total, SUM(CASE WHEN success=1 THEN 1 ELSE 0 END) AS ok FROM observations WHERE timestamp >= ? GROUP BY tool ORDER BY total DESC LIMIT 15",
        )
        .all(since)
        .map((r) => ({
          tool: String(r.tool),
          total: Number(r.total),
          ok: Number(r.ok),
          failPct:
            Number(r.total) > 0
              ? Math.round(((Number(r.total) - Number(r.ok)) / Number(r.total)) * 1000) / 10
              : 0,
        }));

      const execRows = kdb
        .prepare("SELECT input, output, success FROM observations WHERE tool=? AND timestamp >= ?")
        .all("execute", since);
      executeTotal = execRows.length;
      const execErrSamples = [];
      for (const e of execRows) {
        const inp = String(e.input ?? "");
        for (const m of mcpServers) {
          if (inp.includes(m)) mcpCounts[m] += 1;
        }
        const out = String(e.output ?? "").trimStart();
        if (!out.startsWith("Logs:")) {
          const match = out
            .slice(0, 600)
            .match(
              /^(?:(?:Syntax|Reference|Type|Range|URI|Eval)?Error):\s[^\r\n]+/m,
            );
          if (match) {
            executeUnhandledErrors += 1;
            execErrSamples.push({ output: match[0] });
          }
        }
      }
      executeErrors = summarizeErrors(execErrSamples);

      const procRows = kdb
        .prepare("SELECT input FROM observations WHERE tool IN (?, ?) AND timestamp >= ?")
        .all("shell", "cyber_process", since);
      for (const r of procRows) {
        const raw = String(r.input ?? "");
        for (const t of specTools) {
          if (new RegExp(`(?:^|[^a-z0-9_-])${t}(?:$|[^a-z0-9_-])`, "i").test(raw)) {
            cliCounts[t] += 1;
          }
        }
      }

      const skillRows = kdb
        .prepare("SELECT input FROM observations WHERE tool=? AND timestamp >= ?")
        .all("skill", since);
      for (const r of skillRows) {
        try {
          const parsed = JSON.parse(String(r.input ?? "{}"));
          const id = parsed?.id || parsed?.name;
          if (typeof id === "string" && id.trim()) {
            loadedSkillCounts[id] = (loadedSkillCounts[id] ?? 0) + 1;
          }
        } catch {
          /* ignore malformed skill input */
        }
      }

      captureErrors = summarizeErrors(
        kdb
          .prepare(
            "SELECT output FROM observations WHERE tool=? AND success=0 AND timestamp >= ?",
          )
          .all("cyber_capture", since),
      );
      cveErrors = summarizeErrors(
        kdb
          .prepare(
            "SELECT output FROM observations WHERE tool=? AND success=0 AND timestamp >= ?",
          )
          .all("cyber_cve", since),
      );
    } finally {
      kdb.close();
    }
  }

  const cliUsed = Object.entries(cliCounts)
    .filter(([, count]) => count > 0)
    .sort((a, b) => b[1] - a[1])
    .map(([tool, count]) => ({ tool, count }));
  const cliUnused = Object.entries(cliCounts)
    .filter(([, count]) => count === 0)
    .map(([tool]) => tool);

  const skillsDir = path.resolve(__dirname, "..", ".opencode", "skills");
  const catalogueNames = fs.existsSync(skillsDir)
    ? fs
        .readdirSync(skillsDir, { withFileTypes: true })
        .filter(
          (d) =>
            d.isDirectory() &&
            d.name.startsWith("harness-") &&
            d.name !== "harness-cyber-playbooks",
        )
        .map((d) => d.name)
    : [];
  const dormantPentest = catalogueNames.filter((name) => !loadedSkillCounts[name]);

  const allPendingMissions = [];
  if (fs.existsSync(stateRoot)) {
    for (const f of fs
      .readdirSync(stateRoot)
      .filter((x) => x.startsWith("tasks-") && x.endsWith(".json"))) {
      try {
        const rows = JSON.parse(fs.readFileSync(path.join(stateRoot, f), "utf8"));
        if (!Array.isArray(rows)) continue;
        const grouped = new Map();
        for (const r of rows) {
          const mid = r.missionId || "(unbound)";
          const arr = grouped.get(mid) ?? [];
          arr.push(r);
          grouped.set(mid, arr);
        }
        for (const [mid, items] of grouped) {
          if (mid === "(unbound)" || items.length === 0) continue;
          if (items.every((t) => t.status === "pending")) {
            allPendingMissions.push({ missionId: mid, pendingTasks: items.length });
          }
        }
      } catch {
        /* skip unreadable task files */
      }
    }
  }

  return {
    days,
    since,
    stateRoot,
    missions: {
      recent: recentMissions,
      findingsByStatus,
      disprovenPct,
    },
    tools: {
      top: topTools,
      executeTotal,
      executeUnhandledErrors,
    },
    mcpAndCli: {
      mcpCounts,
      cliUsed,
      cliUnused,
    },
    skills: {
      catalogueTotal: catalogueNames.length,
      distinctLoaded: Object.keys(loadedSkillCounts).length,
      topLoaded: Object.entries(loadedSkillCounts)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 15)
        .map(([skill, count]) => ({ skill, count })),
      dormantCount: dormantPentest.length,
    },
    tasks: {
      allPendingMissions,
    },
    topErrors: {
      capture: captureErrors,
      cve: cveErrors,
      execute: executeErrors,
    },
  };
}

function formatHuman(data) {
  const lines = [
    `Harness Telemetry (last ${data.days} day(s) since ${data.since.slice(0, 10)})`,
    `Findings (${JSON.stringify(data.missions.findingsByStatus)}) — disproven rate: ${data.missions.disprovenPct}%`,
    "",
    "Recent missions:",
  ];
  for (const m of data.missions.recent.slice(0, 8)) {
    lines.push(
      `  - ${m.created.slice(0, 10)} | ${m.title.slice(0, 42)} | done=${m.completedStages.length}/7 | active=${m.activeStages.join(",") || "-"} | findings=${JSON.stringify(m.findings)}`,
    );
  }
  lines.push("", "Top tools:");
  for (const t of data.tools.top.slice(0, 10)) {
    lines.push(`  - ${t.tool}: ${t.total} (fail ${t.failPct}%)`);
  }
  lines.push(
    `Execute unhandled JS/tool errors: ${data.tools.executeUnhandledErrors} / ${data.tools.executeTotal}`,
    "",
    `MCP calls in execute: ${JSON.stringify(data.mcpAndCli.mcpCounts)}`,
    `CLI used (${data.mcpAndCli.cliUsed.length}): ${data.mcpAndCli.cliUsed.map((c) => `${c.tool}:${c.count}`).join(", ") || "none"}`,
    `CLI unused (${data.mcpAndCli.cliUnused.length}): ${data.mcpAndCli.cliUnused.join(", ") || "none"}`,
    "",
    `Skills loaded: ${data.skills.distinctLoaded} distinct (dormant harness-* skills: ${data.skills.dormantCount}/${data.skills.catalogueTotal})`,
    `Missions with 100% pending task trees: ${data.tasks.allPendingMissions.length} (${data.tasks.allPendingMissions.map((m) => `${m.missionId}:${m.pendingTasks}`).join(", ") || "none"})`,
  );
  for (const [kind, errs] of Object.entries(data.topErrors)) {
    if (!errs.length) continue;
    lines.push("", `Top ${kind} errors:`);
    for (const e of errs.slice(0, 5)) lines.push(`  - [${e.count}x] ${e.message}`);
  }
  return lines.join("\n");
}

if (require.main === module) {
  const opts = parseArgs(process.argv.slice(2));
  const data = collectTelemetry(opts);
  console.log(opts.jsonOut ? JSON.stringify(data, null, 2) : formatHuman(data));
}

module.exports = { collectTelemetry, parseArgs };
