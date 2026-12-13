/**
 * Deterministic routing from a request to the method that covers it.
 *
 * A catalogue of skills is inert: a model that is handed sixty of them picks
 * the tool it already knows. This module turns the catalogue into a decision
 * the harness can inject per turn — no model call, no I/O, bounded output.
 *
 * Two shapes are produced:
 *   - routingTable(): the compact map, injected when the request is unknown.
 *   - routeFor(text): the two rows that match, injected when it is known.
 */

export const ROUTER_MARKER = "Harness routing.";

/**
 * The methods the router names that this repository does not ship.
 *
 * The two authored procedures (rapports-cyber, capitaliser-cyber) travel
 * with the core. The methods below are the host's: the harness routes to
 * them and refuses a finding whose method was not loaded, but it does not
 * carry them. They are declared here so the catalogue is a contract that
 * can be checked, not a list that depends on what one machine happens to
 * have installed.
 */
export const EXTERNAL_METHODS = [
  "harness-access-control",
  "harness-ad-enum",
  "harness-api-testing",
  "harness-attack-surface",
  "harness-automotive-can",
  "harness-breach-osint",
  "harness-business-logic",
  "harness-cloud-enum",
  "harness-compliance",
  "harness-component-cve",
  "harness-container",
  "harness-ct-logs",
  "harness-detection",
  "harness-dns-enum",
  "harness-email-osint",
  "harness-exiftool",
  "harness-forensics",
  "harness-ghidra",
  "harness-graphql",
  "harness-hypervisor",
  "harness-iam",
  "harness-ics-ot",
  "harness-idor",
  "harness-iot",
  "harness-jwt",
  "harness-learned-0day",
  "harness-llm-security",
  "harness-logic-cve",
  "harness-mainframe",
  "harness-maigret",
  "harness-mobile-pentest",
  "harness-network-pivot",
  "harness-oauth2",
  "harness-phone-osint",
  "harness-red-team",
  "harness-secret-scan",
  "harness-shadow-api",
  "harness-social-engineering",
  "harness-source-deep",
  "harness-sqli",
  "harness-subdomain-enum",
  "harness-supply-chain",
  "harness-sap",
  "harness-satellite",
  "harness-smart-contracts",
  "harness-vuln-triage",
  "harness-voip",
  "harness-cache-poison",
  "harness-chip-off",
  "harness-credential-spray",
  "harness-crypto-tls",
  "harness-deserialization",
  "harness-file-upload",
  "harness-csrf",
  "harness-headers",
  "harness-web-deep",
  "harness-websocket",
  "harness-wireless",
  "harness-xss",
  "harness-thick-client",
  "harness-windows-kernel",
] as const;

/**
 * The skills the router names that the host itself provides.
 *
 * They are the methods of the host, not of the harness: the routing table
 * points at them, and the host decides whether they are installed.
 */
export const HOST_METHODS = [
  "code-review",
  "diagnosing-bugs",
  "opencode",
  "tdd",
] as const;

/** The skills that travel with this repository. */
export const SHIPPED_METHODS = [
  "capitaliser-cyber",
  "counter-logic",
  "rapports-cyber",
] as const;

export interface Route {
  /** Stable id, also used in the audit record. */
  id: string;
  /** Skill ids to load, in order. They must exist in the skill catalogue. */
  skills: string[];
  /** Exact tool paths worth preferring over a shell fallback. */
  tools: string[];
  /** Matched case-insensitively on word boundaries against the request. */
  triggers: string[];
  /** One imperative line, shown when the row matches. */
  hint: string;
  /** Three or four words for the table. */
  label: string;
  /**
   * The row carries the evidence format the ledger accepts: a finding for a
   * request that matched it needs the skill actually loaded in the session.
   */
  enforce?: boolean;
  /** Route ids to suggest as follow-up when this route's work completes. */
  chain?: string[];
}

export const ROUTES: readonly Route[] = [
  {
    id: "reporting",
    skills: ["rapports-cyber"],
    tools: ["cyber_report", "cyber_verification"],
    triggers: ["rapport", "rapports", "report", "restitution"],
    hint: "Freeze verified evidence, generate Word/PDF and review every page. Cleanup only after restitution.",
    label: "rapports et restitution",
  },
  {
    id: "capitalization",
    skills: ["capitaliser-cyber"],
    tools: ["cyber_capitalise"],
    triggers: [
      "capitaliser",
      "capitalisation",
      "capitalization",
      "lessons learned",
    ],
    hint: "One bounded pass, validated with positive and negative tests.",
    label: "capitalisation de mission",
  },
  {
    id: "xss",
    enforce: true,
    skills: ["harness-xss"],
    tools: [
      "burpsuite.repeater_send_request",
      "burpsuite.collaborator_generate_payload",
      "rea.inspect_web_page",
    ],
    triggers: [
      "xss",
      "cross site scripting",
      "reflected xss",
      "stored xss",
      "dom xss",
      "blind xss",
      "csp bypass",
      "content security policy",
      "dom clobbering",
      "mutation xss",
      "trusted types",
      "innerhtml",
      "onerror",
      "dalfox",
    ],
    hint: "Context detection first, then one payload per context. OOB callback or DOM capture — reflected canary alone is a lead.",
    label: "xss",
    chain: ["source", "triage"],
  },
  {
    id: "sqli",
    enforce: true,
    skills: ["harness-sqli"],
    tools: [
      "burpsuite.repeater_send_request",
      "burpsuite.intruder_start_attack",
    ],
    triggers: [
      "sqli",
      "sql injection",
      "sqlmap",
      "blind sql",
      "union select",
      "error based",
      "time based",
      "nosql injection",
      "injection sql",
      "second order",
    ],
    hint: "Differential proof (true vs false), bounded extraction (version+table), 3 consistent samples for time-based. sqlmap only after manual confirmation.",
    label: "sqli",
    chain: ["triage"],
  },
  {
    id: "web-deep",
    enforce: true,
    skills: [
      "harness-web-deep",
      "harness-file-upload",
      "harness-deserialization",
      "harness-websocket",
      "harness-cache-poison",
    ],
    tools: [
      "burpsuite.repeater_send_request",
      "burpsuite.collaborator_generate_payload",
      "rea.inspect_web_page",
    ],
    triggers: [
      "ssrf",
      "server-side request forgery",
      "server side request forgery",
      "ssti",
      "template injection",
      "server-side template injection",
      "xxe",
      "xml external entity",
      "deserialization",
      "deserialisation",
      "prototype pollution",
      "race condition",
      "toctou",
      "injection de template",
      "pollution de prototype",
      "condition de course",
      "request smuggling",
      "cache poisoning",
      "websocket",
      "file upload",
      "path traversal",
      "directory traversal",
      "lfi",
      "local file inclusion",
      "rfi",
      "remote file inclusion",
      "cors",
      "open redirect",
      "open-redirect",
      "web shell",
      "polyglot",
      "mime type",
      "cswsh",
      "socket hijack",
      "unkeyed header",
      "http desync",
      "gadget chain",
      "pickle",
      "ysoserial",
      "phpggc",
      "phar",
      "viewstate",
      "rce",
      "remote code execution",
      "command injection",
      "os command",
      "cspt",
      "client-side path traversal",
      "cache deception",
      "web cache deception",
      "next.js",
      "server actions",
      "rsc",
      "php filter",
      "single-packet",
      "h2 desync",
      "client-side desync",
    ],
    hint: "One field per mutation, OOB control. Covers SSRF, SSTI, XXE, deser, file upload, websocket, cache poison, smuggling, prototype pollution, race, traversal.",
    label: "web-deep",
    chain: ["triage"],
  },
  {
    id: "api",
    skills: ["harness-api-testing", "harness-shadow-api"],
    tools: [
      "burpsuite.get_proxy_history",
      "burpsuite.repeater_send_request",
      "rea.inspect_web_page",
    ],
    triggers: [
      "api",
      "endpoint",
      "rest",
      "swagger",
      "openapi",
      "undocumented",
      "shadow api",
      "bola",
      "bfla",
      "mass assignment",
      "kiterunner",
      "webhook",
    ],
    hint: "Inventory, auth, authorization, input — each with a negative control.",
    label: "api inventory/authz",
    chain: ["authz", "web-deep", "triage"],
  },
  {
    id: "authz",
    enforce: true,
    skills: ["harness-idor", "harness-access-control", "harness-iam"],
    tools: [
      "burpsuite.repeater_send_request",
      "burpsuite.get_proxy_history",
    ],
    triggers: [
      "idor",
      "tenant",
      "another user",
      "other user",
      "access control",
      "privilege",
      "role",
      "owner",
      "autre utilisateur",
      "proprietaire",
      "controle d acces",
      "sso",
      "rbac",
      "pam",
      "identity provider",
      "entra",
      "privilege escalation",
      "horizontal",
      "vertical",
      "escalade de privilege",
    ],
    hint: "Compare the owner's response with a second authorized identity. Covers IDOR, RBAC, SSO, PAM, privilege escalation.",
    label: "idor/access/iam",
    chain: ["token", "triage"],
  },
  {
    id: "token",
    enforce: true,
    skills: ["harness-jwt", "harness-oauth2"],
    tools: [
      "burpsuite.repeater_send_request",
      "burpsuite.decoder_decode",
    ],
    triggers: [
      "jwt",
      "token",
      "oauth",
      "oidc",
      "claim",
      "refresh",
      "assertion",
      "saml",
      "xsw",
      "mfa",
      "passkey",
      "webauthn",
      "account takeover",
      "password reset",
      "magic link",
      "session puzzling",
      "jeton",
      "pkce",
      "redirect_uri",
      "session fixation",
      "jwt_tool",
    ],
    hint: "Decoded claims versus what the server actually accepts.",
    label: "jwt/oauth2",
    chain: ["authz", "triage"],
  },
  {
    id: "logic",
    enforce: true,
    skills: ["harness-business-logic", "counter-logic", "harness-logic-cve"],
    tools: [
      "burpsuite.repeater_send_request",
      "burpsuite.intruder_start_attack",
    ],
    triggers: [
      "price",
      "amount",
      "quantity",
      "workflow",
      "state machine",
      "coupon",
      "refund",
      "business rule",
      "payment",
      "montant",
      "prix",
      "tarif",
      "quantite",
      "remboursement",
      "panier",
      "paiement",
      "counter-logic",
      "race condition",
      "toctou",
      "single-packet",
      "last-byte sync",
      "idempotency",
      "logique metier",
      "double spend",
      "quota",
      "credit",
      "billing",
      "subscription",
      "trial",
      "limit bypass",
    ],
    hint: "Mutate one business field and show the server persisted the illegal state.",
    label: "business logic",
    chain: ["triage"],
  },
  {
    id: "counter-logic",
    skills: ["counter-logic"],
    tools: ["cyber_investigation", "cyber_tasks"],
    triggers: [
      "counter-logic",
      "counter logic",
      "inversion",
      "pre-mortem",
      "2nd-order",
      "cobra effect",
      "adversarial reasoning",
      "race condition",
      "toctou",
      "idempotency",
    ],
    hint: "Invert assumptions across all 4 pillars (Inversion, State/TOCTOU, Client Entropy, 2nd-Order Cobra Effects) before concluding.",
    label: "counter-logic",
    chain: ["logic", "triage"],
  },
  {
    id: "graphql",
    enforce: true,
    skills: ["harness-graphql"],
    tools: ["burpsuite.repeater_send_request"],
    triggers: [
      "graphql",
      "introspection",
      "mutation",
      "resolver",
      "graphql-cop",
      "batching",
      "__schema",
    ],
    hint: "Introspection, an allowed field, then a field the identity must not read.",
    label: "graphql",
    chain: ["authz", "sqli", "triage"],
  },
  {
    id: "source",
    enforce: true,
    skills: ["harness-source-deep", "harness-secret-scan"],
    tools: [
      "rea.analyze_javascript_application",
      "rea.export_web_scripts",
      "rea.recover_javascript_sources",
      "rea.trace_javascript_semantics",
    ],
    triggers: [
      "sourcemap",
      "bundle",
      "javascript",
      "js file",
      "sink",
      "taint",
      "minified",
      "webpack",
      "code source js",
      "fichier js",
      "chunk",
      "api route from js",
      "endpoint extract",
      "source map",
      ".js.map",
      "vite",
      "gitleaks",
      "trufflehog",
      "leaked",
      "git history",
      "hardcoded secret",
      "hardcoded credential",
      "exposed secret",
      "secret in code",
      "secret scanning",
      "revue de securite du code",
      "revue de code securite",
      "security code review",
      "secure code review",
      "audit de code source",
      "sast",
    ],
    hint: "Taint from request to sink in shipped bytes; scan git history and source for leaked secrets. Use js-endpoint-extract.py for regex pass, REA for AST-level analysis.",
    label: "js/source audit",
    chain: ["web-deep", "api"],
  },
  {
    id: "recon",
    skills: [
      "harness-attack-surface",
      "harness-subdomain-enum",
      "harness-dns-enum",
      "harness-ct-logs",
    ],
    tools: ["maltego.osint_domain_to_dns", "rea.inspect_web_page"],
    triggers: [
      "subdomain",
      "subdomains",
      "recon",
      "asset",
      "attack surface",
      "dns",
      "certificate",
      "ct log",
      "footprint",
      "sous-domaine",
      "sous-domaines",
      "sous domaines",
      "surface d attaque",
      "cartographie",
      "shodan",
      "fingerprint",
      "passive intel",
      "tech version",
      "port scan",
      "cpe",
      "whois",
      "ipinfo",
      "internetdb",
      "enrichissement",
      "empreinte",
    ],
    hint: "Full pipeline: collect → merge → DNS → HTTP → Shodan/ipinfo intel → JS extraction. Each step has its own trace.",
    label: "recon/asset map",
    chain: ["source", "api"],
  },
  {
    id: "cloud",
    enforce: true,
    skills: ["harness-cloud-enum"],
    tools: [
      "cloudflare.cf_security",
      "cloudflare.cf_radar",
      "cloudflare.cf_dns",
      "cloudflare.cf_compute",
      "cloudflare.cf_storage",
    ],
    triggers: [
      "aws",
      "azure",
      "gcp",
      "cloud",
      "s3",
      "bucket",
      "iam",
      "cloudflare",
      "worker",
      "r2",
      "d1",
      "waf",
      "tunnel",
      "zero trust",
      "trivy",
      "container scan",
      "metadata service",
      "imds",
      "role assumption",
      "lambda",
      "ec2",
      "ssm",
    ],
    hint: "Enum + offensive: metadata SSRF, role assumption, bucket exposure. Cloudflare MCP for CF assets. trivy for images.",
    label: "cloud enum",
    chain: ["container", "authz"],
  },
  {
    id: "binary",
    enforce: true,
    skills: ["harness-ghidra"],
    tools: [
      "rea.open_binary",
      "ghidra.decompile_function",
      "craft-anything.core_target_open",
      "craft-anything.core_investigation_show",
    ],
    triggers: [
      "ghidra",
      "binary",
      "firmware",
      "disassembly",
      "decompile",
      "elf",
      "pe file",
      "reverse engineering",
      "reverse-engineer",
      "reverse engineer",
      "reversing",
      "electron",
      "asar",
      "node sea",
    ],
    hint: "Report only functions, strings and xrefs the tool output shows. Use craft-anything for Electron/ASAR targets.",
    label: "binary/ghidra",
    chain: ["component"],
  },
  {
    id: "mobile",
    enforce: true,
    skills: ["harness-mobile-pentest"],
    tools: [],
    triggers: [
      "android",
      "ios",
      "apk",
      "ipa",
      "frida",
      "mobile app",
      "emulator",
      "adb",
      "smali",
      "objection",
      "jadx",
      "ssl pinning",
      "certificate pinning",
      "jailbreak detection",
      "jailbroken",
    ],
    hint: "Static first; runtime or pinning only on the authorized test device.",
    label: "mobile",
    chain: ["api", "source", "triage"],
  },
  {
    id: "osint",
    skills: [
      "harness-email-osint",
      "harness-maigret",
      "harness-phone-osint",
      "harness-breach-osint",
    ],
    tools: ["maltego.osint_run_pipeline", "maltego.osint_extract_entities"],
    triggers: [
      "email",
      "username",
      "handle",
      "phone",
      "breach",
      "leak",
      "identity",
      "osint",
      "person",
    ],
    hint: "Two independent sources before calling a profile confirmed.",
    label: "osint identity",
    chain: ["recon"],
  },
  {
    id: "triage",
    enforce: true,
    skills: ["harness-vuln-triage"],
    tools: ["cyber_finding"],
    triggers: [
      "scanner",
      "nuclei",
      "http 200",
      "false positive",
      "triage",
      "confirm",
      "is it real",
      "faux positif",
      "est-ce reel",
    ],
    hint: "A reproducible observation plus a negative control, or it stays a lead.",
    label: "triage/confirm",
  },
  {
    id: "bug",
    skills: ["diagnosing-bugs"],
    tools: [],
    triggers: [
      "bug",
      "broken",
      "fails",
      "failing",
      "error",
      "regression",
      "slow",
      "crash",
      "does not work",
    ],
    hint: "Three hypotheses, then trace from the source.",
    label: "debug/diagnose",
  },
  {
    id: "build",
    skills: ["tdd", "code-review"],
    tools: [],
    triggers: [
      "feature",
      "implement",
      "add support",
      "refactor",
      "test first",
      "review the changes",
      "pull request",
    ],
    hint: "Test first, then the smallest change that passes it.",
    label: "feature/tdd/review",
  },
  {
    id: "opencode",
    skills: ["opencode"],
    tools: [],
    triggers: [
      "opencode",
      "mcp",
      "plugin",
      "agent config",
      "skill file",
      "provider",
    ],
    hint: "Check how the host actually loads it before editing a config.",
    label: "host/plugin config",
  },
  {
    id: "ad",
    enforce: true,
    skills: ["harness-ad-enum"],
    tools: ["cyber_process"],
    triggers: [
      "active directory",
      "kerberos",
      "kerberoast",
      "asreproast",
      "ldap",
      "domain controller",
      "bloodhound",
      "annuaire ad",
      "ntlm",
      "ntlm relay",
      "net-exec",
      "netexec",
      "nxc",
      "impacket",
      "sharphound",
      "rubeus",
      "mimikatz",
      "dcsync",
      "golden ticket",
      "silver ticket",
      "pass the hash",
      "pass the ticket",
      "adcs",
      "certipy",
      "esc1",
      "esc4",
      "esc8",
      "rbcd",
      "shadow credentials",
      "sccm",
      "coercer",
      "mitm6",
      "bloodyad",
      "evil-winrm",
      "mssql",
      "gpo abuse",
      "acl abuse",
    ],
    hint: "Read-only from an approved domain-joined foothold; no destructive write.",
    label: "ad enum",
    chain: ["pivot", "authz"],
  },
  {
    id: "pivot",
    enforce: true,
    skills: ["harness-network-pivot"],
    tools: ["ssh-mcp.ssh_exec", "ssh-mcp.ssh_tunnel", "cyber_process"],
    triggers: [
      "pivot",
      "lateral movement",
      "mouvement lateral",
      "internal network",
      "reseau interne",
      "foothold",
      "post-exploitation",
      "post exploitation",
      "port forwarding",
      "tunnel",
      "chisel",
      "ligolo",
      "proxychains",
      "socks",
      "smb relay",
      "ssh-mcp",
      "ssh tunnel",
      "wmiexec",
      "psexec",
      "evil-winrm",
      "smbexec",
      "secretsdump",
    ],
    hint: "Bounded discovery from an approved foothold; never destructive.",
    label: "network pivot",
    chain: ["ad", "cloud", "redteam"],
  },

  {
    id: "component",
    enforce: true,
    skills: ["harness-component-cve", "harness-learned-0day"],
    tools: [],
    triggers: [
      "cve",
      "forge a cve",
      "component vulnerability",
      "vulnerabilite composant",
      "security advisory",
      "0day",
      "zero-day",
      "zero day",
      "capitalize hunter",
      "learned pattern",
      "motif appris",
    ],
    hint: "Reproduce in a local lab, then one controlled crash or logic bypass. Learned patterns abstracted into reusable knowledge.",
    label: "cve/0-day",
    chain: ["triage", "detection"],
  },
  {
    id: "container",
    enforce: true,
    skills: ["harness-container"],
    tools: [],
    triggers: ["docker", "kubernetes", "container", "pod", "dockerfile"],
    hint: "Read-only image or manifest review. No push, no escape attempt.",
    label: "container",
    chain: ["supply", "cloud"],
  },

  {
    id: "forensics",
    skills: ["harness-forensics", "harness-exiftool"],
    tools: [],
    triggers: [
      "forensic",
      "forensics",
      "memory dump",
      "pcap",
      "autopsy",
      "exiftool",
      "exif",
      "file metadata",
      "metadonnees",
      "image metadata",
      "volatility",
      "disk image",
      "carving",
    ],
    hint: "Hash the collected artifact, then quote only the parser output. Covers memory, disk, pcap, and file metadata.",
    label: "forensics/metadata",
    chain: ["detection"],
  },
  {
    id: "detection",
    skills: ["harness-detection"],
    tools: [],
    triggers: ["sigma", "yara", "detection rule", "regle de detection"],
    hint: "A rule matches the reproduction and misses the clean control.",
    label: "detection",
    chain: ["compliance"],
  },
  {
    id: "llm",
    skills: ["harness-llm-security"],
    tools: [],
    triggers: [
      "llm",
      "prompt injection",
      "indirect prompt injection",
      "injection de prompt",
      "agent app",
      "modele de langage",
      "ollama",
      "ollama api",
      "vllm",
      "vllm api",
      "openai api",
      "llm api",
      "ai chatbot",
      "llm chatbot",
      "rag",
      "rag api",
      "guardrail",
      "llm jailbreak",
      "jailbreak prompt",
      "system prompt",
      "mcp tool poisoning",
      "garak",
      "promptfoo",
    ],
    hint: "Fingerprint the API/model first, test direct/template/indirect/tool boundaries with canary markers and negative controls. No real-user data.",
    label: "llm app",
    chain: ["api", "triage"],
  },
  {
    id: "compliance",
    skills: ["harness-compliance"],
    tools: [],
    triggers: ["compliance", "iso 27001", "pci", "soc 2", "nist csf"],
    hint: "A control passes only with an observation. A gap is not a finding.",
    label: "compliance",
  },
  {
    id: "supply",
    skills: ["harness-supply-chain"],
    tools: [],
    triggers: ["sbom", "supply chain", "lockfile", "chaine d approvisionnement"],
    hint: "Pin plus lookup plus a dependency the lookup does not flag.",
    label: "supply chain",
    chain: ["container", "component"],
  },
  {
    id: "iot",
    skills: ["harness-iot"],
    tools: [],
    triggers: ["iot", "firmware", "embedded device", "objet connecte"],
    hint: "Hash collected firmware. No radio disruption, no live exploit.",
    label: "iot device",
    chain: ["binary", "supply"],
  },
  {
    id: "redteam",
    enforce: true,
    skills: ["harness-red-team", "harness-social-engineering"],
    tools: ["cyber_process"],
    triggers: [
      "red team",
      "red-team",
      "c2",
      "command and control",
      "c2 beacon",
      "adversary emulation",
      "emulation adversaire",
      "post-exploitation",
      "post exploitation",
      "exfiltration",
      "defense evasion",
      "evasion de defense",
      "phishing simulation",
      "social engineering",
      "ingenierie sociale",
      "sliver",
      "cobalt strike",
      "havoc",
      "mythic",
      "meterpreter",
      "persistence",
      "credential harvesting",
      "data exfiltration",
      "edr bypass",
      "amsi bypass",
      "living off the land",
      "lolbin",
    ],
    hint: "Named hosts, written authorization, one artifact at a time, teardown proven. Social engineering stays canary-only.",
    label: "red team",
    chain: ["detection", "reporting"],
  },
  {
    id: "headers",
    enforce: true,
    skills: ["harness-headers"],
    tools: ["burpsuite.repeater_send_request", "rea.inspect_web_page"],
    triggers: [
      "cors",
      "csp",
      "content security policy",
      "clickjacking",
      "x-frame-options",
      "security headers",
      "hsts",
      "cookie flags",
      "samesite",
      "httponly",
      "referrer policy",
      "permissions policy",
      "entetes de securite",
    ],
    hint: "Audit CORS reflection, CSP bypass, clickjacking, cookie flags, and missing security headers. PoC for each exploitable misconfiguration.",
    label: "headers/cors/csp",
    chain: ["xss", "triage"],
  },
  {
    id: "csrf",
    enforce: true,
    skills: ["harness-csrf"],
    tools: [
      "burpsuite.repeater_send_request",
      "burpsuite.get_proxy_history",
    ],
    triggers: [
      "csrf",
      "xsrf",
      "cross site request forgery",
      "cross-site request forgery",
      "falsification de requete",
      "requete intersite",
      "anti-csrf",
      "double submit",
      "login csrf",
      "state-changing request",
    ],
    hint: "Proof is a forged cross-origin request the server accepted plus the persisted state change — remove/swap the token, test SameSite and Origin, with a control that a protected path rejects.",
    label: "csrf",
    chain: ["token", "authz", "triage"],
  },
  {
    id: "wireless",
    enforce: true,
    skills: ["harness-wireless"],
    tools: ["cyber_process"],
    triggers: [
      "wifi",
      "wpa",
      "wpa2",
      "wpa3",
      "wps",
      "deauth",
      "evil twin",
      "ble",
      "bluetooth",
      "zigbee",
      "z-wave",
      "lorawan",
      "aircrack",
      "airmon",
      "kismet",
      "hostapd",
      "pmkid",
      "handshake capture",
      "wireless",
      "sans fil",
    ],
    hint: "Bounded capture window, approved SSID only. PMKID first (no deauth). Deauth only on approved test network with no other users.",
    label: "wireless",
    chain: ["recon", "triage"],
  },
  {
    id: "credential",
    enforce: true,
    skills: ["harness-credential-spray"],
    tools: ["cyber_process"],
    triggers: [
      "password spray",
      "credential stuffing",
      "brute force",
      "login bypass",
      "account lockout",
      "rate limit",
      "mfa bypass",
      "otp brute",
      "user enumeration",
      "timing attack",
      "authentication bypass",
      "spray de mot de passe",
      "hydra",
      "medusa",
      "patator",
    ],
    hint: "Max 10 attempts per account. Stop on lockout. Test accounts only. Report the missing protection, not the found password.",
    label: "credential spray",
    chain: ["authz", "triage"],
  },
  {
    id: "crypto",
    enforce: true,
    skills: ["harness-crypto-tls"],
    tools: ["cyber_process"],
    triggers: [
      "tls",
      "ssl",
      "cipher",
      "certificate",
      "certificat",
      "testssl",
      "sslscan",
      "hsts",
      "pfs",
      "forward secrecy",
      "heartbleed",
      "poodle",
      "beast",
      "sweet32",
      "key management",
      "crypto audit",
      "audit crypto",
      "chiffrement",
    ],
    hint: "Read-only TLS/crypto analysis. testssl.sh as primary evidence. Protocol weakness, cipher audit, certificate chain, key management.",
    label: "crypto/tls",
    chain: ["recon", "compliance"],
  },
  {
    id: "sap",
    enforce: true,
    skills: ["harness-sap"],
    tools: [],
    triggers: ["sap", "netweaver", "abap", "icm", "rfc gateway", "sicf"],
    hint: "Read-only SID/ICM/RFC enum. No transport, no production write.",
    label: "sap landscape",
    chain: ["triage", "supply"],
  },
  {
    id: "ics",
    enforce: true,
    skills: ["harness-ics-ot"],
    tools: [],
    triggers: [
      "ics",
      "scada",
      "modbus",
      "dnp3",
      "opc-ua",
      "plc",
      "ot network",
    ],
    hint: "Identify protocol, one named poll. Never write a coil.",
    label: "ics/ot",
    chain: ["detection", "triage"],
  },
  {
    id: "kernel",
    enforce: true,
    skills: ["harness-windows-kernel"],
    tools: [],
    triggers: ["ioctl", "windows driver", ".sys", "kernel exploit", "byovd"],
    hint: "Lab VM snapshot. One IOCTL. Never production.",
    label: "windows kernel",
    chain: ["binary", "triage"],
  },
  {
    id: "thick",
    skills: ["harness-thick-client"],
    tools: [],
    triggers: [
      "thick client",
      "win32 app",
      "wpf",
      "desktop client",
      "named pipe",
    ],
    hint: "Hash the client, one local mutation. No production crash.",
    label: "thick client",
    chain: ["binary", "api", "triage"],
  },
  {
    id: "mainframe",
    enforce: true,
    skills: ["harness-mainframe"],
    tools: [],
    triggers: ["mainframe", "z/os", "zos", "tn3270", "racf", "ibm i"],
    hint: "Banner and one named inquiry. No JCL submit.",
    label: "mainframe",
    chain: ["triage"],
  },
  {
    id: "satellite",
    enforce: true,
    skills: ["harness-satellite"],
    tools: [],
    triggers: ["satellite", "ground station", "satcom", "s-band"],
    hint: "Receive-only or documented ground API. Never transmit.",
    label: "satellite/ground",
    chain: ["api", "triage"],
  },
  {
    id: "contracts",
    enforce: true,
    skills: ["harness-smart-contracts"],
    tools: [],
    triggers: [
      "smart contract",
      "solidity",
      "ethereum",
      "slither",
      "reentrancy",
    ],
    hint: "Pinned source, one analyzer, view-call only on mainnet.",
    label: "smart contracts",
    chain: ["source", "triage"],
  },
  {
    id: "hypervisor",
    enforce: true,
    skills: ["harness-hypervisor"],
    tools: [],
    triggers: ["hypervisor", "vm escape", "kvm", "esxi", "vsock", "virtio"],
    hint: "Lab guest, one interface, snapshot restore.",
    label: "hypervisor",
    chain: ["kernel", "container", "triage"],
  },
  {
    id: "can",
    enforce: true,
    skills: ["harness-automotive-can"],
    tools: [],
    triggers: ["can bus", "uds", "obd", "automotive", "ecu"],
    hint: "Bench only. One DID. Never actuate a road vehicle.",
    label: "automotive can",
    chain: ["iot", "triage"],
  },
  {
    id: "voip",
    enforce: true,
    skills: ["harness-voip"],
    tools: [],
    triggers: ["voip", "sip", "rtp", "asterisk", "pbx"],
    hint: "OPTIONS and one test extension. No PSTN, no flood.",
    label: "voip/sip",
    chain: ["triage"],
  },
  {
    id: "chipoff",
    skills: ["harness-chip-off"],
    tools: [],
    triggers: ["chip-off", "chip off", "nand dump", "emmc dump"],
    hint: "Hash a dump already collected. Never desolder production.",
    label: "chip-off dump",
    chain: ["forensics", "iot", "binary"],
  },
];

/** Words that carry no routing signal and would match too much. */
const NOISE = new Set([
  "le",
  "la",
  "les",
  "un",
  "une",
  "des",
  "de",
  "du",
  "et",
  "en",
  "the",
  "a",
  "an",
  "of",
  "to",
  "in",
  "on",
  "for",
  "with",
  "and",
  "is",
  "it",
  "this",
  "that",
  "ce",
]);

function normalise(text: string): string {
  return text
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}

function matchSpans(haystack: string, trigger: string): [number, number][] {
  const needle = normalise(trigger);
  if (!needle || NOISE.has(needle)) return [];
  const needStart = /[a-z0-9]/.test(needle[0]);
  const needEnd = /[a-z0-9]/.test(needle[needle.length - 1]);
  const spans: [number, number][] = [];
  let from = 0;
  while (true) {
    const index = haystack.indexOf(needle, from);
    if (index < 0) break;
    const before = index === 0 ? " " : haystack[index - 1];
    const after = haystack[index + needle.length] ?? " ";
    if ((!needStart || !/[a-z0-9]/.test(before)) && (!needEnd || !/[a-z0-9]/.test(after)))
      spans.push([index, index + needle.length]);
    from = index + 1;
  }
  return spans;
}

function hit(haystack: string, trigger: string): boolean {
  return matchSpans(haystack, trigger).length > 0;
}

/**
 * The request text the host hands to the context hook, whatever shape it uses.
 * Returns an empty string when the turn carries no request, which is the cue
 * to inject the table instead of a guess.
 */
export function requestText(event: any): string {
  const out: string[] = [];
  const push = (value: unknown) => {
    if (out.length < 3 && typeof value === "string" && value.trim())
      out.push(value.slice(0, 4000));
  };
  const pushParts = (parts: unknown) => {
    if (!Array.isArray(parts)) return;
    for (const part of parts) {
      if (out.length >= 3) break;
      if (typeof part === "string") push(part);
      else if (part?.type === "text" || part?.type === "input_text")
        push(part.text ?? part.content);
    }
  };

  for (const key of ["prompt", "text", "message"]) push(event?.[key]);

  push(event?.prompt?.text);
  pushParts(event?.prompt?.parts);
  pushParts(event?.message?.content);
  const messages = Array.isArray(event?.messages) ? event.messages : [];
  for (
    let index = messages.length - 1;
    index >= 0 && out.length < 3;
    index -= 1
  ) {
    const message = messages[index];
    const role = message?.info?.role ?? message?.role;
    if (role !== "user") continue;
    push(message?.content);
    pushParts(message?.content);
    pushParts(message?.parts);
  }
  return out.join("\n");
}

export interface Routing {
  ids: string[];
  /** The skills the matched rows name, for the host to check against a load. */
  skills: string[];
  /** The skills whose row is enforced: a finding needs the method loaded. */
  required: string[];
  block: string;
}

function deduplicateMatches(haystack: string, triggers: readonly string[]): string[] {
  const withSpans = [...new Set(triggers)]
    .map((trigger) => ({ trigger, normLen: normalise(trigger).length, spans: matchSpans(haystack, trigger) }))
    .filter((entry) => entry.spans.length > 0)
    .sort((a, b) => b.normLen - a.normLen);
  const covered: [number, number][] = [];
  const kept: string[] = [];
  for (const entry of withSpans) {
    const independent = entry.spans.filter(
      ([s, e]) => !covered.some(([cs, ce]) => s >= cs && e <= ce),
    );
    if (!independent.length) continue;
    kept.push(entry.trigger);
    covered.push(...independent);
  }
  return kept;
}

function formatRouteLine(
  route: Route,
  detail: "full" | "labels-chain" | "no-chain" | "hint-only" | "compact",
): string {
  const skills = route.skills.join(", ");
  if (detail === "compact") return `- ${route.label}: load ${skills}.`;
  if (detail === "hint-only") return `- ${route.label}: load ${skills}. ${route.hint}`;
  const tools = route.tools.length ? ` Tools: ${route.tools.join(", ")}.` : "";
  if (detail === "no-chain") return `- ${route.label}: load ${skills}. ${route.hint}${tools}`;
  const chainRoutes = (route.chain ?? [])
    .map((id) => ROUTES.find((r) => r.id === id))
    .filter(Boolean) as Route[];
  const chain = chainRoutes.length
    ? detail === "full"
      ? ` Next: ${chainRoutes.map((r) => `${r.label} (${r.skills[0]})`).join(" → ")}.`
      : ` Next: ${chainRoutes.map((r) => r.label).join(" → ")}.`
    : "";
  return `- ${route.label}: load ${skills}. ${route.hint}${tools}${chain}`;
}

function renderMatchedBlock(chosen: Route[]): { block: string; included: Route[] } {
  const header =
    chosen.length === 1
      ? `${ROUTER_MARKER} One method covers this request. Call the skill tool with its id before you answer or run a command: the skill carries the procedure and the evidence format this ledger accepts.`
      : `${ROUTER_MARKER} Matched methods cover this request. Call the skill tool with each id before you answer or run a command: the skills carry the procedure and the evidence format this ledger accepts.`;
  const footer =
    "Load the skill before acting; a 200 is not a finding without an observation id.";
  const budget = 900;
  for (const detail of ["full", "labels-chain", "no-chain", "hint-only", "compact"] as const) {
    const block = [
      header,
      ...chosen.map((route) => formatRouteLine(route, detail)),
      footer,
    ].join("\n");
    if (block.length <= budget) return { block, included: chosen };
  }
  // If many routes were requested, keep as many compact lines as fit without ever cutting the closing imperative.
  const lines: string[] = [];
  const included: Route[] = [];
  for (const route of chosen) {
    const candidate = formatRouteLine(route, "compact");
    const test = [header, ...lines, candidate, footer].join("\n");
    if (test.length <= budget) {
      lines.push(candidate);
      included.push(route);
    } else if (!lines.length) {
      const avail = Math.max(20, budget - header.length - footer.length - 3);
      lines.push(candidate.slice(0, avail));
      included.push(route);
      break;
    } else {
      break;
    }
  }
  return { block: [header, ...lines, footer].join("\n"), included };
}

const GENERIC_API_TRIGGERS = new Set(["api", "endpoint", "rest"]);

function scoreRoutes(text: string): {
  haystack: string;
  scored: { route: Route; hits: number; weight: number; isGenericOnly: boolean }[];
  noise: boolean;
} {
  const haystack = normalise(text.replace(/\s+/g, " ").slice(0, 4000));
  const scored = ROUTES.map((route) => {
    const matched = deduplicateMatches(haystack, route.triggers);
    const isGenericOnly =
      route.id === "api" &&
      matched.length > 0 &&
      matched.every((t) => GENERIC_API_TRIGGERS.has(normalise(t)));
    return {
      route,
      hits: matched.length,
      // A longer trigger is a rarer word: "sourcemap" outweighs "api".
      weight: matched.reduce(
        (sum, trigger) => sum + normalise(trigger).length,
        0,
      ),
      isGenericOnly,
    };
  })
    .filter((entry) => entry.hits > 0)
    .sort(
      (left, right) =>
        Number(left.isGenericOnly) - Number(right.isGenericOnly) ||
        right.weight - left.weight ||
        right.hits - left.hits,
    );
  const maxHits = scored.reduce((m, e) => Math.max(m, e.hits), 0);
  // A pasted document carries incidental words — an ASN table with "role" in
  // a header, a phone number next to "reverse". One hit inside a long text is
  // noise: the map stays available, no skill is forced.
  const noise = haystack.length > 800 && maxHits < 2;
  return { haystack, scored, noise };
}

/** One row, so the injection stays a decision and not a library. */
export function routeFor(text: string, limit = 1): Routing {
  const { scored, noise } = scoreRoutes(text);
  const maxRoutes = Number.isSafeInteger(limit) ? Math.max(1, limit) : 1;

  const chosen = noise
    ? []
    : scored.slice(0, maxRoutes).map((entry) => entry.route);
  if (!chosen.length) {
    return { ids: [], skills: [], required: [], block: routingTable() };
  }

  const { block, included } = renderMatchedBlock(chosen);
  return {
    ids: included.map((route) => route.id),
    skills: [...new Set(included.flatMap((route) => route.skills))],
    required: [
      ...new Set(
        included
          .filter((route) => route.enforce)
          .flatMap((route) => route.skills),
      ),
    ],
    block,
  };
}

/** Return skill groups for every non-noise enforced route matched in `text`. */
export function enforcedSkillGroupsFor(
  text: string,
  options?: { ignoreLengthNoise?: boolean },
): string[][] {
  const { scored, noise } = scoreRoutes(text);
  if (noise && !options?.ignoreLengthNoise) return [];
  return scored
    .filter((entry) => !(noise && entry.isGenericOnly))
    .map((entry) => entry.route)
    .filter((route) => Boolean(route.enforce && route.skills.length))
    .map((route) => [...route.skills]);
}

/**
 * The always-available map. It is what stops a request from falling through to
 * the model's habits when the host hands over no request text at all.
 *
 * The table is capped, so the closing guidance is written last and kept whole:
 * a row that would push it past the cap fails `opencode-router` instead of
 * silently cutting the rule that says what to do when nothing matches.
 */
export const ROUTING_TABLE_BUDGET = 2500;

export const routingTableHeader = `${ROUTER_MARKER} Mandatory method map. If a row matches, call that skill id before acting: it carries the procedure and evidence contract.`;

export const routingTableFooter =
  "No row matched: ignore for ordinary dev; for security work say no row matched. MCP: burpsuite, maltego, playwright, chrome-devtools, cloudflare, rea, ssh-mcp, ghidra (execute: tools.<ns>.<tool>). Evidence: cyber_finding needs observation ids; a 200 is not a finding.";

export function routingTable(): string {
  const keptRows: string[] = [];
  for (const route of ROUTES) {
    const row = `${route.label} -> ${route.skills.join(", ")}`;
    const candidate = [routingTableHeader, ...keptRows, row, routingTableFooter].join("\n");
    if (candidate.length > ROUTING_TABLE_BUDGET) break;
    keptRows.push(row);
  }
  return [routingTableHeader, ...keptRows, routingTableFooter]
    .join("\n")
    .slice(0, ROUTING_TABLE_BUDGET);
}
