const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const CORE = path.resolve(__dirname, "..");
module.exports = async ({ assert, jiti }) => {
  const {
    lookupInstall,
    listInstallable,
    ensure,
    ensureSpec,
    validateDynamicSpec,
    isAutoInstallEnabled,
    isPresent,
  } = jiti(path.join(CORE, "src", "installable.ts"));
  const { TOOL_NOTES } = jiti(path.join(CORE, "src", "tool-catalog.ts"));

  // Catalog is populated.
  const all = listInstallable();
  assert.ok(all.length > 30, "catalog has >30 entries");

  // Lookup by name.
  const nmap = lookupInstall("nmap");
  assert.ok(nmap, "nmap is in the catalog");
  assert.equal(nmap.method, "apt");
  assert.equal(nmap.package, "nmap");

  const subfinder = lookupInstall("subfinder");
  assert.ok(subfinder, "subfinder is in the catalog");
  assert.equal(subfinder.method, "go");

  // Unknown tool.
  assert.equal(lookupInstall("definitely-not-a-tool-293847"), undefined);

  // Ensure on a tool already present (node is always there).
  // We test with "node" but it's not in the catalog, so ensure returns
  // an error. Instead test with a tool that's guaranteed present: "ls".
  // Actually, ensure checks the catalog first. For a present tool, it
  // just checks `which` and returns wasPresent: true.
  // The tricky part: ensure() calls `which` on the name. We can test
  // with any tool known to be present.
  //
  // "ls" is the POSIX shell builtin; Windows has no such entry on PATH, so
  // the present tool is the one every Windows installation carries.
  const presentTool = process.platform === "win32" ? "cmd" : "ls";
  const result = ensure(presentTool);
  // It is not in the catalog but which finds it, so wasPresent: true.
  assert.equal(result.wasPresent, true);
  assert.equal(result.installed, true);

  // Ensure on unknown tool — not present, not in catalog.
  const unknown = ensure("definitely-not-a-tool-293847");
  assert.equal(unknown.wasPresent, false);
  assert.equal(unknown.installed, false);
  assert.match(unknown.error, /Unknown tool/);

  // Every catalog entry has required fields.
  for (const entry of all) {
    assert.ok(entry.name, `entry has name: ${entry.name}`);
    assert.ok(entry.method, `entry has method: ${entry.name}`);
    assert.ok(entry.package, `entry has package: ${entry.name}`);
    assert.ok(entry.description, `entry has description: ${entry.name}`);
  }

  // No duplicate names in catalog.
  const names = all.map((e) => e.name);
  assert.equal(names.length, new Set(names).size, "no duplicate names");

  // External assessment and crypto/secrets tools added to catalog.
  for (const [toolName, expectedMethod] of [
    ["fingerprintx", "go"],
    ["sshamble", "go"],
    ["baddns", "pipx"],
    ["aardwolf", "pipx"],
    ["kingfisher", "pipx"],
    ["testssl.sh", "apt"],
    ["garak", "pipx"],
    ["promptfoo", "npm"],
  ]) {
    const entry = lookupInstall(toolName);
    assert.ok(entry, `${toolName} is in the installable catalog`);
    assert.equal(entry.method, expectedMethod, `${toolName} uses ${expectedMethod}`);
  }

  // Wave 2 audit (#10): cloud CLIs avoid PEP 668 pip failures via pipx, no dead script method, TOOL_NOTES includes ardpscan,
  // and isPresent checks user-local Go/pipx bin dirs beyond bare PATH.
  assert.equal(lookupInstall("aws")?.method, "pipx", "awscli installs via pipx");
  assert.equal(lookupInstall("az")?.method, "pipx", "azure-cli installs via pipx");
  assert.equal(
    all.some((e) => e.method === "script"),
    false,
    "unused script install method is absent from catalog",
  );
  assert.ok(
    typeof TOOL_NOTES.ardpscan === "string" && TOOL_NOTES.ardpscan.length > 0,
    "TOOL_NOTES documents ardpscan binary",
  );
  if (process.platform !== "win32") {
    const tmpBin = fs.mkdtempSync(path.join(os.tmpdir(), "harness-inst-bin-"));
    const saved = {
      GOBIN: process.env.GOBIN,
      PIPX_BIN_DIR: process.env.PIPX_BIN_DIR,
      PATH: process.env.PATH,
    };
    try {
      const dummyName = "dummy-harness-gobin-tool";
      const dummyPath = path.join(tmpBin, dummyName);
      fs.writeFileSync(dummyPath, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
      process.env.GOBIN = tmpBin;
      process.env.PATH = "/usr/bin:/bin";
      assert.equal(
        isPresent(dummyName),
        true,
        "isPresent locates executable in GOBIN even when omitted from PATH",
      );
      assert.equal(
        isPresent("definitely-missing-bin-xyz-999"),
        false,
        "negative control: non-existent executable returns false",
      );
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      fs.rmSync(tmpBin, { recursive: true, force: true });
    }
  }

  // Lot C regressions: expanded offensive tool catalog, AD/Pivot/Mobile/OOB binaries & synonym notes
  for (const [toolName, expectedMethod] of [
    ["interactsh-client", "go"],
    ["kerbrute", "go"],
    ["chisel", "go"],
    ["crane", "go"],
    ["kiterunner", "go"],
    ["certipy-ad", "pipx"],
    ["bloodyad", "pipx"],
    ["coercer", "pipx"],
    ["mitm6", "pipx"],
    ["bloodhound-python", "pipx"],
    ["frida-tools", "pipx"],
    ["objection", "pipx"],
    ["evil-winrm", "apt"],
    ["ligolo-ng", "apt"],
    ["proxychains4", "apt"],
    ["socat", "apt"],
    ["jadx", "apt"],
    ["apktool", "apt"],
    ["hcxdumptool", "apt"],
    ["krbrelayx", "apt"],
  ]) {
    const entry = lookupInstall(toolName);
    assert.ok(entry, `${toolName} is in the installable catalog`);
    assert.equal(entry.method, expectedMethod, `${toolName} uses ${expectedMethod}`);
  }
  assert.equal(lookupInstall("jwt_tool"), undefined, "PyPI-404 jwt_tool omitted from installable catalog");
  assert.equal(lookupInstall("graphql-cop"), undefined, "PyPI-404 graphql-cop omitted from installable catalog");
  assert.equal(lookupInstall("paramspider"), undefined, "PyPI-404 paramspider omitted from installable catalog");
  assert.ok(TOOL_NOTES.jwt_tool && TOOL_NOTES["graphql-cop"], "manual tools remain documented in TOOL_NOTES");
  assert.ok(lookupInstall("netexec")?.binaries?.includes("nxc"), "netexec resolves nxc alias binary");
  assert.ok(lookupInstall("impacket")?.binaries?.includes("impacket-ntlmrelayx"), "impacket declares impacket-ntlmrelayx");
  assert.match(TOOL_NOTES.certipy ?? "", /ESC1-ESC16/, "TOOL_NOTES.certipy covers ESC1-ESC16");
  assert.equal(
    lookupInstall("ligolo-ng")?.binaries?.includes("proxy"),
    false,
    "ligolo-ng does not claim generic 'proxy' binary name",
  );
  for (const entry of all) {
    assert.ok(
      typeof TOOL_NOTES[entry.name.toLowerCase()] === "string" &&
        TOOL_NOTES[entry.name.toLowerCase()].length > 0,
      `TOOL_NOTES covers installable tool ${entry.name}`,
    );
  }

  // Audit #4 regressions: persistent <stateRoot>/tool-paths + 1-level cloned-repo discovery.
  if (process.platform !== "win32") {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "harness-toolpaths-"));
    const savedEnv = {
      HARNESS_STATE_ROOT: process.env.HARNESS_STATE_ROOT,
      HARNESS_TOOL_PATHS: process.env.HARNESS_TOOL_PATHS,
      PATH: process.env.PATH,
    };
    try {
      const repoRoot = path.join(tmpRoot, "github");
      const toolSubdir = path.join(repoRoot, "custom_tool_repo");
      const stateDir = path.join(tmpRoot, "state");
      fs.mkdirSync(toolSubdir, { recursive: true });
      fs.mkdirSync(stateDir, { recursive: true });
      const binFile = path.join(toolSubdir, "cloned-custom-tool.py");
      fs.writeFileSync(binFile, "#!/usr/bin/env python3\nprint('ok')\n", { mode: 0o755 });
      fs.writeFileSync(path.join(stateDir, "tool-paths"), `${repoRoot}\n# comment\n`, { mode: 0o600 });
      process.env.HARNESS_STATE_ROOT = stateDir;
      delete process.env.HARNESS_TOOL_PATHS;
      process.env.PATH = "/usr/bin:/bin";
      assert.equal(
        isPresent("cloned-custom-tool.py"),
        true,
        "isPresent locates 1-level cloned tool via <stateRoot>/tool-paths",
      );
      assert.equal(
        isPresent("missing-custom-tool-999.py"),
        false,
        "negative control: absent cloned tool returns false",
      );
    } finally {
      for (const [k, v] of Object.entries(savedEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  }

  // Expanded protocol/DB/container/DNS catalog + alias lookup + dynamic validation + auto-install flag
  for (const [toolName, expectedMethod, expectedPkg] of [
    ["redis-cli", "apt", "redis-tools"],
    ["psql", "apt", "postgresql-client"],
    ["mysql", "apt", "default-mysql-client"],
    ["smbclient", "apt", "smbclient"],
    ["ldapsearch", "apt", "ldap-utils"],
    ["snmpwalk", "apt", "snmp"],
    ["podman", "apt", "podman"],
    ["docker", "apt", "docker.io"],
    ["alterx", "go", "github.com/projectdiscovery/alterx/cmd/alterx@latest"],
    ["shuffledns", "go", "github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"],
    ["puredns", "go", "github.com/d3mondev/puredns/v2@latest"],
    ["enum4linux-ng", "pipx", "enum4linux-ng"],
    ["mitmproxy", "pipx", "mitmproxy"],
  ]) {
    const entry = lookupInstall(toolName);
    assert.ok(entry, `${toolName} is in expanded installable catalog`);
    assert.equal(entry.method, expectedMethod, `${toolName} uses ${expectedMethod}`);
    assert.equal(entry.package, expectedPkg, `${toolName} maps to package ${expectedPkg}`);
  }
  assert.equal(lookupInstall("redis-tools")?.name, "redis-cli", "APT package alias resolves to redis-cli entry");
  assert.equal(lookupInstall("mariadb")?.name, "mysql", "binary alias mariadb resolves to mysql entry");
  assert.equal(lookupInstall("r2")?.name, "radare2", "binary alias r2 resolves to radare2 entry");

  // Dynamic package spec validation rejects shell metacharacters and leading flags
  assert.equal(validateDynamicSpec("redis-cli", "apt", "redis-tools").ok, true, "valid apt spec passes");
  assert.equal(validateDynamicSpec("mytool", "apt", "-oProxyCommand=id").ok, false, "leading dash apt pkg rejected");
  assert.equal(validateDynamicSpec("mytool", "apt", "pkg;id").ok, false, "shell metachar apt pkg rejected");
  assert.equal(validateDynamicSpec("mytool", "go", "example.com/pkg/cmd@latest").ok, true, "valid go spec passes");
  assert.equal(validateDynamicSpec("mytool", "go", "example.com/pkg/cmd").ok, false, "go spec without @version rejected");
  const badSpecRes = ensureSpec({ name: "bad;tool", method: "apt", package: "redis-tools" });
  assert.equal(badSpecRes.installed, false, "ensureSpec rejects invalid tool name");
  assert.match(badSpecRes.error ?? "", /Invalid tool name/);

  // isAutoInstallEnabled reads HARNESS_AUTO_INSTALL and <stateRoot>/auto-install
  const tmpAuto = fs.mkdtempSync(path.join(os.tmpdir(), "harness-autoinst-"));
  const savedAuto = process.env.HARNESS_AUTO_INSTALL;
  try {
    delete process.env.HARNESS_AUTO_INSTALL;
    assert.equal(isAutoInstallEnabled(tmpAuto), false, "auto-install defaults to false when unset");
    fs.writeFileSync(path.join(tmpAuto, "auto-install"), "# opt-in\n1\n", { mode: 0o600 });
    assert.equal(isAutoInstallEnabled(tmpAuto), true, "auto-install enabled by state/auto-install file");
    process.env.HARNESS_AUTO_INSTALL = "0";
    assert.equal(isAutoInstallEnabled(tmpAuto), false, "HARNESS_AUTO_INSTALL=0 overrides state file");
    process.env.HARNESS_AUTO_INSTALL = "1";
    assert.equal(isAutoInstallEnabled(path.join(tmpAuto, "empty")), true, "HARNESS_AUTO_INSTALL=1 enables auto-install");
  } finally {
    if (savedAuto === undefined) delete process.env.HARNESS_AUTO_INSTALL;
    else process.env.HARNESS_AUTO_INSTALL = savedAuto;
    fs.rmSync(tmpAuto, { recursive: true, force: true });
  }
};
