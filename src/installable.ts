/**
 * Catalog of installable security tools with their install commands.
 *
 * The ensure function checks whether a tool is present and installs it when
 * it is not. The host must obtain an operator decision before calling it;
 * a command launch never does. Install commands are non-destructive (they
 * add, never remove) and run with a timeout. The catalog is intentionally
 * static: a dynamic registry that fetches install instructions from the
 * network is a supply chain risk.
 */
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { stateRoot } from "./paths";
import { assertPlainPath } from "./util";

export type InstallMethod =
  | "apt"
  | "pipx"
  | "pip"
  | "go"
  | "npm"
  | "cargo";

export interface InstallEntry {
  name: string;
  method: InstallMethod;
  package: string;
  description: string;
  /** Alternative executable names installed by this package when the package name itself is not a binary. */
  binaries?: string[];
  /** Extra env vars for the install command. */
  env?: Record<string, string>;
}

const CATALOG: InstallEntry[] = [
  // --- ProjectDiscovery (Go) ---
  { name: "subfinder", method: "go", package: "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", description: "Passive subdomain discovery" },
  { name: "dnsx", method: "go", package: "github.com/projectdiscovery/dnsx/cmd/dnsx@latest", description: "DNS toolkit for bulk resolution" },
  { name: "httpx", method: "go", package: "github.com/projectdiscovery/httpx/cmd/httpx@latest", description: "HTTP probing and tech fingerprinting" },
  { name: "nuclei", method: "go", package: "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", description: "Template-driven vulnerability scanner" },
  { name: "katana", method: "go", package: "github.com/projectdiscovery/katana/cmd/katana@latest", description: "Web crawler for endpoints and JS" },
  { name: "naabu", method: "go", package: "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest", description: "Fast port scanner" },
  { name: "tlsx", method: "go", package: "github.com/projectdiscovery/tlsx/cmd/tlsx@latest", description: "TLS certificate inspection" },

  // --- Go tools ---
  { name: "ffuf", method: "go", package: "github.com/ffuf/ffuf/v2@latest", description: "Fast web fuzzer" },
  { name: "gobuster", method: "go", package: "github.com/OJ/gobuster/v3@latest", description: "Directory and DNS brute force" },
  { name: "hakrawler", method: "go", package: "github.com/hakluke/hakrawler@latest", description: "Web crawler for endpoints" },
  { name: "gau", method: "go", package: "github.com/lc/gau/v2/cmd/gau@latest", description: "Fetch known URLs from archives" },
  { name: "cariddi", method: "go", package: "github.com/edoardottt/cariddi/cmd/cariddi@latest", description: "Crawl for endpoints, secrets and strings" },
  { name: "dalfox", method: "go", package: "github.com/hahwul/dalfox/v2@latest", description: "XSS scanner" },
  { name: "gitleaks", method: "go", package: "github.com/gitleaks/gitleaks/v8@latest", description: "Secret detection in git history" },
  { name: "fingerprintx", method: "go", package: "github.com/praetorian-inc/fingerprintx/cmd/fingerprintx@latest", description: "Service fingerprinting on non-HTTP open ports" },
  { name: "sshamble", method: "go", package: "github.com/runZeroInc/sshamble@latest", description: "SSH handshake, host-key badkeys and pre-auth bypass audit" },
  { name: "interactsh-client", method: "go", package: "github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest", description: "Out-of-band HTTP/DNS interaction client" },
  { name: "kerbrute", method: "go", package: "github.com/ropnop/kerbrute@latest", description: "Kerberos username enumeration and password spraying" },
  { name: "chisel", method: "go", package: "github.com/jpillora/chisel@latest", description: "HTTP/WebSocket TCP/UDP tunnel for pivoting" },
  { name: "crane", method: "go", package: "github.com/google/go-containerregistry/cmd/crane@latest", description: "OCI container registry and manifest inspection CLI" },
  { name: "kiterunner", method: "go", package: "github.com/assetnote/kiterunner/cmd/kr@latest", binaries: ["kr", "kiterunner"], description: "Contextual API endpoint and route discovery" },
  { name: "assetfinder", method: "go", package: "github.com/tomnomnom/assetfinder@latest", description: "Passive domain and subdomain discovery" },
  { name: "alterx", method: "go", package: "github.com/projectdiscovery/alterx/cmd/alterx@latest", description: "Fast customizable subdomain wordlist permutation generator" },
  { name: "shuffledns", method: "go", package: "github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest", description: "Massdns wrapper for active DNS brute-force and resolution" },
  { name: "puredns", method: "go", package: "github.com/d3mondev/puredns/v2@latest", description: "Fast domain resolver and subdomain brute-forcer with wildcard filtering" },

  // --- Python (pipx) ---
  { name: "bbot", method: "pipx", package: "bbot", description: "Attack surface mapping" },
  { name: "baddns", method: "pipx", package: "baddns", description: "Dangling DNS and subdomain takeover detection" },
  { name: "aardwolf", method: "pipx", package: "aardwolf", binaries: ["ardpscan"], description: "RDP client and unauthenticated login-screen screenshot tool" },
  { name: "kingfisher", method: "pipx", package: "kingfisher-bin", binaries: ["kingfisher"], description: "Secret scanning with optional read-only provider validation" },
  { name: "garak", method: "pipx", package: "garak", description: "LLM vulnerability scanner for prompt injection, leaks and encoding bypasses" },
  { name: "arjun", method: "pipx", package: "arjun", description: "HTTP parameter discovery" },
  { name: "dirsearch", method: "pipx", package: "dirsearch", description: "Web path brute force" },
  { name: "waymore", method: "pipx", package: "waymore", description: "Collect URLs from archives" },
  { name: "sqlmap", method: "pipx", package: "sqlmap", description: "SQL injection detection and exploitation" },
  { name: "trufflehog", method: "pipx", package: "trufflehog", description: "Secret detection across repos and files" },
  { name: "semgrep", method: "pipx", package: "semgrep", description: "Static analysis for code and config" },
  { name: "prowler", method: "pipx", package: "prowler", description: "Cloud security posture assessment" },
  { name: "pacu", method: "pipx", package: "pacu", description: "AWS exploitation framework" },
  { name: "certipy-ad", method: "pipx", package: "certipy-ad", binaries: ["certipy", "certipy-ad"], description: "Active Directory Certificate Services (ADCS) ESC1-ESC16 audit" },
  { name: "bloodyad", method: "pipx", package: "bloodyAD", binaries: ["bloodyAD", "bloodyad"], description: "Active Directory privilege escalation and ACL manipulation tool" },
  { name: "coercer", method: "pipx", package: "coercer", binaries: ["Coercer", "coercer"], description: "Automated Windows authentication coercion over RPC" },
  { name: "mitm6", method: "pipx", package: "mitm6", description: "IPv6 DHCP/DNS takeover for WPAD and NTLM relay audits" },
  { name: "bloodhound-python", method: "pipx", package: "bloodhound", binaries: ["bloodhound-python"], description: "Python BloodHound ingestor for Active Directory paths" },
  { name: "frida-tools", method: "pipx", package: "frida-tools", binaries: ["frida", "frida-ps", "frida-trace"], description: "Dynamic mobile and native instrumentation toolkit" },
  { name: "objection", method: "pipx", package: "objection", description: "Runtime mobile exploration powered by Frida" },
  { name: "enum4linux-ng", method: "pipx", package: "enum4linux-ng", description: "SMB, RPC and NetBIOS enumeration for Windows/Samba hosts" },
  { name: "mitmproxy", method: "pipx", package: "mitmproxy", binaries: ["mitmproxy", "mitmdump"], description: "Interactive HTTPS/WebSocket intercepting proxy" },
  {
    name: "impacket",
    method: "pipx",
    package: "impacket",
    description: "Network protocol toolkit for Windows services",
    binaries: [
      "impacket-secretsdump",
      "impacket-psexec",
      "impacket-wmiexec",
      "impacket-smbexec",
      "impacket-smbclient",
      "impacket-ntlmrelayx",
      "impacket-getST",
      "impacket-GetNPUsers",
      "impacket-GetUserSPNs",
      "impacket-rbcd",
      "impacket-mssqlclient",
      "secretsdump.py",
      "GetUserSPNs.py",
    ],
  },

  // --- APT (Kali/Debian) ---
  { name: "nmap", method: "apt", package: "nmap", description: "Port, service and NSE script scanning" },
  { name: "masscan", method: "apt", package: "masscan", description: "High-speed port scanning" },
  { name: "feroxbuster", method: "apt", package: "feroxbuster", description: "Recursive content discovery" },
  { name: "nikto", method: "apt", package: "nikto", description: "Web server misconfiguration scanner" },
  { name: "hydra", method: "apt", package: "hydra", description: "Online credential testing" },
  { name: "john", method: "apt", package: "john", description: "Password hash cracking" },
  { name: "hashcat", method: "apt", package: "hashcat", description: "Password hash cracking (GPU)" },
  { name: "responder", method: "apt", package: "responder", description: "LLMNR/NBT-NS/mDNS poisoner" },
  { name: "netexec", method: "apt", package: "netexec", binaries: ["nxc", "netexec"], description: "Network service exploitation (SMB, LDAP, WinRM)" },
  { name: "bloodhound", method: "apt", package: "bloodhound", description: "AD relationship mapping" },
  { name: "evil-winrm", method: "apt", package: "evil-winrm", description: "Windows Remote Management shell for pentesting" },
  { name: "proxychains4", method: "apt", package: "proxychains4", binaries: ["proxychains4", "proxychains"], description: "Route TCP tools through SOCKS/HTTP pivot tunnels" },
  { name: "socat", method: "apt", package: "socat", description: "Bidirectional relay and port forwarding utility" },
  { name: "jadx", method: "apt", package: "jadx", description: "Android APK/DEX decompiler" },
  { name: "apktool", method: "apt", package: "apktool", description: "Android APK unpacking and smali disassembly" },
  { name: "hcxdumptool", method: "apt", package: "hcxdumptool", description: "Wireless PMKID and EAPOL handshake capture tool" },
  { name: "ligolo-ng", method: "apt", package: "ligolo-ng", binaries: ["ligolo-ng", "ligolo-proxy", "ligolo"], description: "TUN-based pivoting tunnel for internal networks" },
  { name: "krbrelayx", method: "apt", package: "krbrelayx", binaries: ["krbrelayx", "krbrelayx.py"], description: "Kerberos unconstrained delegation and RBCD relay toolkit" },
  { name: "wpscan", method: "apt", package: "wpscan", description: "WordPress vulnerability scanning" },
  { name: "exiftool", method: "apt", package: "libimage-exiftool-perl", description: "File metadata extraction" },
  { name: "binwalk", method: "apt", package: "binwalk", description: "Firmware analysis" },
  { name: "steghide", method: "apt", package: "steghide", description: "Steganography" },
  { name: "foremost", method: "apt", package: "foremost", description: "File carving" },
  { name: "amass", method: "apt", package: "amass", description: "Attack surface mapping" },
  { name: "whatweb", method: "apt", package: "whatweb", description: "Web technology fingerprinting" },
  { name: "wafw00f", method: "apt", package: "wafw00f", description: "WAF detection" },
  { name: "testssl.sh", method: "apt", package: "testssl.sh", binaries: ["testssl", "testssl.sh"], description: "Comprehensive TLS/SSL protocol, cipher and PQC KEM audit" },

  // --- Protocol clients, network & binary utilities (APT) ---
  { name: "redis-cli", method: "apt", package: "redis-tools", binaries: ["redis-cli"], description: "Redis protocol CLI client for service inspection" },
  { name: "psql", method: "apt", package: "postgresql-client", binaries: ["psql"], description: "PostgreSQL interactive CLI client" },
  { name: "mysql", method: "apt", package: "default-mysql-client", binaries: ["mysql", "mariadb"], description: "MySQL/MariaDB CLI client" },
  { name: "sqlite3", method: "apt", package: "sqlite3", description: "SQLite3 database inspection CLI" },
  { name: "smbclient", method: "apt", package: "smbclient", binaries: ["smbclient", "rpcclient"], description: "SMB/CIFS and RPC client for share and pipe inspection" },
  { name: "ldapsearch", method: "apt", package: "ldap-utils", binaries: ["ldapsearch", "ldapwhoami"], description: "LDAP directory search and bind CLI utilities" },
  { name: "snmpwalk", method: "apt", package: "snmp", binaries: ["snmpwalk", "snmpget"], description: "SNMP OID enumeration client" },
  { name: "onesixtyone", method: "apt", package: "onesixtyone", description: "Fast SNMP community string scanner" },
  { name: "searchsploit", method: "apt", package: "exploitdb", binaries: ["searchsploit"], description: "Offline Exploit-DB vulnerability and advisory search" },
  { name: "tshark", method: "apt", package: "tshark", description: "Terminal packet analyzer for PCAP inspection" },
  { name: "tcpdump", method: "apt", package: "tcpdump", description: "Network packet capture and traffic filtering" },
  { name: "ncat", method: "apt", package: "ncat", description: "Flexible TCP/UDP networking utility with TLS and proxy support" },
  { name: "dig", method: "apt", package: "dnsutils", binaries: ["dig", "nslookup"], description: "DNS lookup and zone query utility" },
  { name: "whois", method: "apt", package: "whois", description: "Domain and IP registration lookup" },
  { name: "openssl", method: "apt", package: "openssl", description: "TLS/SSL handshake, cipher and X.509 certificate inspection" },
  { name: "jq", method: "apt", package: "jq", description: "Command-line JSON processor for structured evidence parsing" },
  { name: "7z", method: "apt", package: "p7zip-full", binaries: ["7z", "7za"], description: "Archive extraction utility for firmware and artifact analysis" },
  { name: "podman", method: "apt", package: "podman", description: "Rootless OCI container runtime for isolated local labs" },
  { name: "docker", method: "apt", package: "docker.io", binaries: ["docker"], description: "Container runtime CLI for isolated local labs and image inspection" },
  { name: "gdb", method: "apt", package: "gdb", description: "GNU debugger for native binary analysis" },
  { name: "radare2", method: "apt", package: "radare2", binaries: ["r2", "radare2"], description: "Reverse engineering framework and disassembler" },
  { name: "checksec", method: "apt", package: "checksec", description: "Binary hardening and mitigation inspection" },

  // --- Cloud CLIs ---
  { name: "aws", method: "pipx", package: "awscli", description: "AWS command-line interface" },
  { name: "az", method: "pipx", package: "azure-cli", description: "Azure command-line interface" },
  { name: "kubectl", method: "apt", package: "kubectl", description: "Kubernetes CLI" },
  { name: "trivy", method: "apt", package: "trivy", description: "Container and dependency vulnerability scanning" },

  // --- NPM ---
  { name: "retire", method: "npm", package: "retire", description: "JS dependency vulnerability scanner" },
  { name: "promptfoo", method: "npm", package: "promptfoo", description: "LLM red-teaming and prompt-injection evaluation harness" },

  // --- Cargo ---
  { name: "rustscan", method: "cargo", package: "rustscan", description: "Fast port discovery with nmap handoff" },
];

const INDEX = new Map(CATALOG.map((e) => [e.name, e]));
const BINARY_INDEX = new Map<string, InstallEntry>();
for (const entry of CATALOG) {
  for (const bin of entry.binaries ?? []) {
    if (!INDEX.has(bin) && !BINARY_INDEX.has(bin)) {
      BINARY_INDEX.set(bin, entry);
    }
  }
  if (
    entry.method === "apt" &&
    !INDEX.has(entry.package) &&
    !BINARY_INDEX.has(entry.package)
  ) {
    BINARY_INDEX.set(entry.package, entry);
  }
}

export function lookupInstall(name: string): InstallEntry | undefined {
  return INDEX.get(name) ?? BINARY_INDEX.get(name);
}

export function listInstallable(): InstallEntry[] {
  return [...CATALOG];
}

function userBinDirs(): string[] {
  if (process.platform === "win32") return [];
  const home = os.homedir();
  const raw: (string | undefined)[] = [
    process.env.GOBIN?.trim(),
    (() => {
      const gopath = process.env.GOPATH?.split(path.delimiter)[0]?.trim();
      return gopath ? path.join(gopath, "bin") : path.join(home, "go", "bin");
    })(),
    process.env.PIPX_BIN_DIR?.trim(),
    path.join(home, ".local", "bin"),
    path.join(
      process.env.CARGO_HOME?.trim() || path.join(home, ".cargo"),
      "bin",
    ),
    path.join(
      process.env.NPM_CONFIG_PREFIX?.trim() || path.join(home, ".local", "npm"),
      "bin",
    ),
  ];
  return [...new Set(raw.filter((d): d is string => Boolean(d)))];
}

/**
 * Host-neutral custom tool directories configured via environment
 * (`HARNESS_TOOL_HOME`, `HARNESS_TOOL_PATHS`) or `<stateRoot>/tool-paths`.
 */
export function configuredToolDirs(root = stateRoot()): string[] {
  const dirs: string[] = [];
  const push = (raw: string | undefined) => {
    const clean = raw?.trim();
    if (!clean || /[\u0000-\u001f\u007f]/.test(clean)) return;
    dirs.push(path.resolve(clean));
  };
  push(process.env.HARNESS_TOOL_HOME);
  for (const entry of (process.env.HARNESS_TOOL_PATHS ?? "").split(path.delimiter)) {
    push(entry);
  }
  try {
    const file = path.join(root, "tool-paths");
    if (fs.existsSync(file)) {
      assertPlainPath(file);
      if (fs.statSync(file).isFile()) {
        const lines = fs.readFileSync(file, "utf8").split(/\r?\n/).slice(0, 64);
        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed || trimmed.startsWith("#")) continue;
          push(trimmed);
        }
      }
    }
  } catch {
    /* Optional configuration file; ignore unreadable/non-plain paths cleanly. */
  }
  return [...new Set(dirs)];
}

/**
 * Whether a program can be found the way the operator's shell would find it.
 *
 * Shelling out to `which` is not portable: Windows has no `which`, and its
 * `where.exe` refuses an absolute path. The lookup is therefore done here —
 * an absolute path is checked as a file, a bare name is looked up in PATH,
 * standard user binary directories, and configured custom tool directories
 * (including 1-level repo folders) so `ensure` answers accurately everywhere.
 */
export function isPresent(name: string): boolean {
  const extensions =
    process.platform === "win32"
      ? ["", ...(process.env.PATHEXT ?? ".COM;.EXE;.BAT;.CMD").split(";").filter(Boolean)]
      : [""];
  const candidates = (base: string) =>
    extensions.map((extension) =>
      name.toLowerCase().endsWith(extension.toLowerCase())
        ? base
        : base + extension,
    );
  if (path.isAbsolute(name) || name.includes("/") || name.includes("\\"))
    return candidates(name).some((candidate) => isFile(candidate));
  const customDirs = configuredToolDirs();
  const searchDirs = [
    ...new Set([
      ...(process.env.PATH ?? "").split(path.delimiter).filter(Boolean),
      ...userBinDirs(),
      ...customDirs,
    ]),
  ];
  if (
    searchDirs.some((directory) =>
      candidates(path.join(directory, name)).some((candidate) => isFile(candidate)),
    )
  ) {
    return true;
  }
  // Also inspect 1-level subdirectories in configured custom tool directories (cloned repos).
  for (const customDir of customDirs) {
    try {
      const real = fs.realpathSync(customDir);
      assertPlainPath(real);
      if (!fs.statSync(real).isDirectory()) continue;
      for (const entry of fs.readdirSync(real, { withFileTypes: true })) {
        if (!entry.isDirectory() || entry.name.startsWith(".")) continue;
        const child = path.join(real, entry.name);
        if (candidates(path.join(child, name)).some((candidate) => isFile(candidate))) {
          return true;
        }
      }
    } catch {
      /* Ignore inaccessible or non-plain custom tool directory. */
    }
  }
  return false;
}

function isFile(candidate: string): boolean {
  try {
    const stat = fs.statSync(candidate);
    if (!stat.isFile()) return false;
    if (process.platform !== "win32") return Boolean(stat.mode & 0o111);
    return true;
  } catch {
    return false;
  }
}

function which(name: string): boolean {
  return isPresent(name);
}

function isInstalled(entry: InstallEntry): boolean {
  if (which(entry.name)) return true;
  return Boolean(entry.binaries?.some((bin) => which(bin)));
}

function installCommand(entry: InstallEntry): { cmd: string; args: string[] } {
  switch (entry.method) {
    case "apt":
      if (typeof process.getuid === "function" && process.getuid() === 0)
        return { cmd: "apt-get", args: ["install", "-y", entry.package] };
      return {
        cmd: "sudo",
        args: [
          "-n",
          "env",
          "DEBIAN_FRONTEND=noninteractive",
          "apt-get",
          "install",
          "-y",
          entry.package,
        ],
      };
    case "pipx":
      return { cmd: "pipx", args: ["install", entry.package] };
    case "pip":
      return { cmd: "pip", args: ["install", "--user", entry.package] };
    case "go":
      return { cmd: "go", args: ["install", entry.package] };
    case "npm":
      return { cmd: "npm", args: ["install", "-g", entry.package] };
    case "cargo":
      return { cmd: "cargo", args: ["install", entry.package] };
  }
}

export interface EnsureResult {
  name: string;
  wasPresent: boolean;
  installed: boolean;
  method?: InstallMethod;
  package?: string;
  error?: string;
}

export interface EnsureSpec {
  name: string;
  method?: InstallMethod;
  package?: string;
  allowAptFallback?: boolean;
}

const VALID_METHODS = new Set<InstallMethod>([
  "apt",
  "pipx",
  "pip",
  "go",
  "npm",
  "cargo",
]);
const VALID_TOOL_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,80}$/;
const VALID_APT_PKG_RE = /^[a-z0-9][a-z0-9.+~:-]{0,120}$/;
const VALID_GO_PKG_RE = /^[A-Za-z0-9._/-]+@[A-Za-z0-9._+-]+$/;
const VALID_GENERIC_PKG_RE = /^[A-Za-z0-9@][A-Za-z0-9._/@+-]{0,160}$/;

export function validateDynamicSpec(
  name: string,
  method: InstallMethod,
  pkg: string,
): { ok: true; entry: InstallEntry } | { ok: false; error: string } {
  const cleanName = String(name ?? "").trim();
  const cleanPkg = String(pkg ?? "").trim();
  if (!VALID_TOOL_NAME_RE.test(cleanName)) {
    return { ok: false, error: "Invalid tool name" };
  }
  if (!VALID_METHODS.has(method)) {
    return { ok: false, error: `Unsupported install method "${String(method)}"` };
  }
  const validPkg =
    method === "apt"
      ? VALID_APT_PKG_RE.test(cleanPkg)
      : method === "go"
        ? VALID_GO_PKG_RE.test(cleanPkg)
        : VALID_GENERIC_PKG_RE.test(cleanPkg);
  if (!validPkg || cleanPkg.startsWith("-") || cleanPkg.includes("..")) {
    return {
      ok: false,
      error: `Invalid package specifier for method "${method}"`,
    };
  }
  return {
    ok: true,
    entry: {
      name: cleanName,
      method,
      package: cleanPkg,
      description: `On-demand ${method} package`,
    },
  };
}

/**
 * Whether non-interactive auto-install of missing tools is enabled via
 * `HARNESS_AUTO_INSTALL=1` or `<stateRoot>/auto-install`.
 */
export function isAutoInstallEnabled(root = stateRoot()): boolean {
  const envVal = process.env.HARNESS_AUTO_INSTALL?.trim().toLowerCase();
  if (envVal === "1" || envVal === "true" || envVal === "allow") return true;
  if (envVal === "0" || envVal === "false" || envVal === "deny") return false;
  try {
    const file = path.join(root, "auto-install");
    if (!fs.existsSync(file)) return false;
    assertPlainPath(file);
    if (!fs.statSync(file).isFile()) return false;
    const line =
      fs
        .readFileSync(file, "utf8")
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find((l) => l.length > 0 && !l.startsWith("#"))
        ?.toLowerCase() ?? "";
    return line === "1" || line === "true" || line === "allow";
  } catch {
    return false;
  }
}

function aptUpdateCommand(): { cmd: string; args: string[] } {
  if (typeof process.getuid === "function" && process.getuid() === 0) {
    return { cmd: "apt-get", args: ["update", "-qq"] };
  }
  return {
    cmd: "sudo",
    args: [
      "-n",
      "env",
      "DEBIAN_FRONTEND=noninteractive",
      "apt-get",
      "update",
      "-qq",
    ],
  };
}

function runInstallEntry(entry: InstallEntry, timeout = 300_000): EnsureResult {
  const { cmd, args } = installCommand(entry);
  const missingPrereq =
    entry.method === "apt" && cmd === "sudo"
      ? (!which("sudo") ? "sudo" : !which("apt-get") ? "apt-get" : null)
      : !which(cmd)
        ? cmd
        : null;
  if (missingPrereq)
    return {
      name: entry.name,
      wasPresent: false,
      installed: false,
      method: entry.method,
      package: entry.package,
      error: `Install method "${entry.method}" unavailable: ${missingPrereq} not found`,
    };
  const extraEnv: Record<string, string> = {};
  if (process.platform !== "win32") {
    const mergedPath = [
      ...new Set([
        ...(process.env.PATH ?? "").split(path.delimiter).filter(Boolean),
        ...userBinDirs(),
      ]),
    ];
    extraEnv.PATH = mergedPath.join(path.delimiter);
    if (
      entry.method === "npm" &&
      typeof process.getuid === "function" &&
      process.getuid() !== 0 &&
      !process.env.NPM_CONFIG_PREFIX?.trim()
    ) {
      const prefix = path.join(os.homedir(), ".local", "npm");
      fs.mkdirSync(path.join(prefix, "bin"), { recursive: true });
      extraEnv.NPM_CONFIG_PREFIX = prefix;
    }
  }
  const runEnv = {
    ...process.env,
    ...extraEnv,
    ...(entry.method === "apt" ? { DEBIAN_FRONTEND: "noninteractive" } : {}),
    ...(entry.env ?? {}),
  };
  let result = spawnSync(cmd, args, {
    timeout,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    env: runEnv,
  });
  if (
    entry.method === "apt" &&
    !result.error &&
    result.status !== 0 &&
    /Unable to locate package|Failed to fetch|404\s+Not Found/i.test(
      String(result.stderr ?? ""),
    )
  ) {
    const upd = aptUpdateCommand();
    spawnSync(upd.cmd, upd.args, {
      timeout: Math.min(timeout, 120_000),
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      env: runEnv,
    });
    result = spawnSync(cmd, args, {
      timeout,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      env: runEnv,
    });
  }
  if (result.error || result.status !== 0) {
    const stderr = String(result.stderr ?? result.error?.message ?? "").slice(0, 500);
    return {
      name: entry.name,
      wasPresent: false,
      installed: false,
      method: entry.method,
      package: entry.package,
      error: `Install failed (exit ${result.status}): ${stderr}`,
    };
  }
  const present = isInstalled(entry);
  return {
    name: entry.name,
    wasPresent: false,
    installed: present,
    method: entry.method,
    package: entry.package,
    ...(present ? {} : { error: "Install command succeeded but binary not found in PATH" }),
  };
}

export function ensure(name: string, timeout = 300_000): EnsureResult {
  const entry = lookupInstall(name);
  if (entry ? isInstalled(entry) : which(name))
    return { name, wasPresent: true, installed: true };
  if (!entry)
    return {
      name,
      wasPresent: false,
      installed: false,
      error: "Unknown tool — not in installable catalog",
    };
  return runInstallEntry(entry, timeout);
}

export function ensureSpec(spec: EnsureSpec, timeout = 300_000): EnsureResult {
  const name = String(spec?.name ?? "").trim();
  if (!name) {
    return {
      name: "",
      wasPresent: false,
      installed: false,
      error: "Invalid tool name",
    };
  }
  const hasExplicit = Boolean(spec.method || spec.package);
  const catalogEntry = !hasExplicit ? lookupInstall(name) : undefined;
  if (catalogEntry) {
    if (isInstalled(catalogEntry)) {
      return { name, wasPresent: true, installed: true };
    }
    return runInstallEntry(catalogEntry, timeout);
  }
  if (!hasExplicit && which(name)) {
    return { name, wasPresent: true, installed: true };
  }
  if (spec.method) {
    const pkg = (spec.package ?? name).trim();
    const checked = validateDynamicSpec(name, spec.method, pkg);
    if (checked.ok === false) {
      return {
        name,
        wasPresent: false,
        installed: false,
        method: spec.method,
        error: "error" in checked ? checked.error : "Invalid package specifier",
      };
    }
    if (isInstalled(checked.entry)) {
      return { name, wasPresent: true, installed: true };
    }
    return runInstallEntry(checked.entry, timeout);
  }
  if (
    spec.allowAptFallback &&
    process.platform !== "win32" &&
    VALID_TOOL_NAME_RE.test(name) &&
    which("apt-cache") &&
    which("apt-get")
  ) {
    const lowerName = name.toLowerCase();
    if (VALID_APT_PKG_RE.test(lowerName)) {
      const probe = spawnSync("apt-cache", ["show", "--", lowerName], {
        timeout: 15_000,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      });
      if (
        !probe.error &&
        probe.status === 0 &&
        /^Package:/m.test(String(probe.stdout ?? ""))
      ) {
        return runInstallEntry(
          {
            name,
            method: "apt",
            package: lowerName,
            description: "On-demand APT package",
          },
          timeout,
        );
      }
    }
  }
  return {
    name,
    wasPresent: false,
    installed: false,
    error:
      "Unknown tool — not in installable catalog (specify method and package to install a custom package)",
  };
}

export function ensureMany(names: string[], timeout = 300_000): EnsureResult[] {
  return names.map((n) => ensure(n, timeout));
}

export function ensureManySpecs(
  specs: EnsureSpec[],
  timeout = 300_000,
): EnsureResult[] {
  return specs.map((s) => ensureSpec(s, timeout));
}
