/**
 * Bounded coverage profiles for surfaces that need more than one generic task.
 * These are checklists, not claims that a pass was performed: every leaf still
 * needs its own successful observation before it can close.
 */
export const COVERAGE_PROFILES = {
  deep: {
    title: "Full-spectrum deep engagement coverage",
    steps: [
      "scope authorization and engagement boundaries",
      "reconnaissance, OSINT, DNS and attack surface mapping",
      "network, bounded port discovery and exposed services",
      "TLS, cryptographic posture and security headers (CORS/CSP)",
      "content, directory, endpoint and parameter discovery",
      "client-side JavaScript bundles, source maps and secrets",
      "web application injections (XSS, SQLi, SSRF, SSTI, XXE, upload, deser, cache)",
      "API security (REST, GraphQL, WebSocket, shadow APIs, mass assignment)",
      "authentication, sessions, JWT, OAuth2, OIDC, SAML and MFA",
      "authorization, IDOR/BOLA, RBAC/ABAC and privilege escalation",
      "business logic, state machines, race conditions and tenant isolation",
      "known CVEs, component vulnerabilities and supply chain / CI-CD",
      "source code, reverse engineering, binary and controlled fuzzing",
      "cloud, container, Kubernetes and Active Directory / enterprise IAM",
      "mobile application static and dynamic surfaces",
      "controlled exploitation, attack chaining and impact PoCs",
      "disposable test artifacts traceability and cleanup list",
      "independent verification, negative controls and evidence review",
    ],
  },
  mobile: {
    title: "Mobile application deep coverage",
    steps: [
      "scope and package identity",
      "version, hash and signing certificate",
      "manifest and exported components",
      "permissions, intents and deep links",
      "backup, debuggable and cleartext settings",
      "network security, TLS and pinning",
      "API endpoints, auth and session handling",
      "WebView, JavaScript bridges and file access",
      "local storage, logs, screenshots and secrets",
      "dependencies, updates and supply chain",
      "native libraries and binary review",
      "runtime device checks and instrumentation approval",
      "authorization, business logic and abuse cases",
      "negative controls and evidence review",
    ],
  },
  cloud: {
    title: "Cloud and platform deep coverage",
    steps: [
      "scope, account and approved read-only identity",
      "evidence inventory and provider detection",
      "IAM principals, roles and trust policies",
      "storage buckets, containers and snapshots",
      "compute, images, containers and Kubernetes",
      "serverless functions and managed services",
      "network, security groups, firewalls and ingress",
      "DNS, certificates, load balancers and public exposure",
      "secrets, KMS keys and secret references",
      "logging, monitoring, audit trails and alerting",
      "CI/CD, registries and infrastructure as code",
      "metadata endpoints and workload identity",
      "read-only negative controls and dry-run validation",
      "evidence review and cleanup boundary",
    ],
  },
  harness: {
    title: "Harness and method deep audit",
    steps: [
      "method catalogue and route completeness",
      "tool discovery, availability and provenance",
      "scope, permissions and approval gates",
      "command supervision and failure diagnosis",
      "redaction, immutable observations and retention",
      "task dependencies, branches and closure rules",
      "finding reproduction and negative controls",
      "mobile, cloud and binary coverage wiring",
      "portability and missing-tool behavior",
      "report, restitution and cleanup gates",
    ],
  },
  gaps: {
    title: "Missing surface coverage",
    steps: [
      "container image and workload identity",
      "SSO, RBAC and PAM boundary",
      "collected forensic artifact",
      "detection rule and clean control",
      "approved LLM application boundary",
      "compliance control map",
      "lockfile, SBOM and dependency lookup",
      "approved IoT firmware and interface",
    ],
  },
} as const;

export type CoverageProfile = keyof typeof COVERAGE_PROFILES;

/**
 * The checklist is intentionally small, while this contract carries the
 * decision support around it: what closes a surface, which method owns the
 * proof, and what to do when a provider/tool is unavailable.
 */
export const COVERAGE_CONTRACTS = {
  deep: {
    proof: "observation-per-surface-plus-negative-control-and-poc",
    methods: [
      "harness-attack-surface",
      "harness-web-deep",
      "harness-api-testing",
      "harness-source-deep",
      "harness-idor",
      "harness-jwt",
      "harness-business-logic",
      "harness-sqli",
      "harness-xss",
      "harness-headers",
      "harness-component-cve",
      "harness-logic-cve",
      "harness-vuln-triage",
    ],
    toolFamilies: [
      "cyber_toolbox",
      "burpsuite",
      "maltego",
      "playwright",
      "chrome-devtools",
      "rea",
      "cyber_cve",
      "cyber_process",
    ],
    missingTool: "not-tested-with-reason",
  },
  mobile: {
    proof: "observation-per-surface-plus-negative-control",
    methods: [
      "harness-mobile-pentest",
      "harness-source-deep",
      "harness-secret-scan",
      "harness-api-testing",
      "harness-access-control",
      "harness-idor",
      "harness-jwt",
      "harness-ghidra",
    ],
    toolFamilies: ["apktool/jadx", "adb/frida", "REA/Ghidra", "cyber_process"],
    missingTool: "not-tested-with-reason",
  },
  cloud: {
    proof: "evidence-plus-live-read-plus-negative-control",
    methods: [
      "harness-cloud-enum",
      "harness-secret-scan",
      "harness-api-testing",
      "harness-access-control",
      "harness-vuln-triage",
    ],
    toolFamilies: [
      "AWS CLI",
      "gcloud",
      "Azure CLI",
      "kubectl",
      "trivy",
      "cyber_process",
    ],
    missingTool: "evidence-only-and-not-tested",
  },
  harness: {
    proof: "successful-observation-and-negative-control",
    methods: ["harness-cyber-playbooks", "harness-vuln-triage", "rapports-cyber"],
    toolFamilies: ["cyber_process", "cyber_source", "cyber_finding", "cyber_report"],
    missingTool: "record-gap-never-guess",
  },
  gaps: {
    proof: "observation-per-surface-plus-negative-control",
    methods: [
      "harness-container",
      "harness-iam",
      "harness-forensics",
      "harness-detection",
      "harness-llm-security",
      "harness-compliance",
      "harness-supply-chain",
      "harness-iot",
    ],
    toolFamilies: ["trivy", "kubectl", "tshark", "cyber_cve", "cyber_process"],
    missingTool: "not-tested-with-reason",
  },
} as const;

export function coverageProfile(name: string): (typeof COVERAGE_PROFILES)[CoverageProfile] {
  const key = String(name ?? "").toLowerCase();
  if (!Object.hasOwn(COVERAGE_PROFILES, key))
    throw new Error("Unknown coverage profile");
  return COVERAGE_PROFILES[key as CoverageProfile];
}

export function coverageContract(name: string): (typeof COVERAGE_CONTRACTS)[CoverageProfile] {
  const key = String(name ?? "").toLowerCase();
  if (!Object.hasOwn(COVERAGE_CONTRACTS, key))
    throw new Error("Unknown coverage profile");
  return COVERAGE_CONTRACTS[key as CoverageProfile];
}
