---
name: harness-subdomain-enum
description: "Passive subdomain enum of an approved apex: three sources, merge, dnsx re-resolve, CT cross-check; no brute; one-source names stay candidates."
---

# Subdomain — passive-only, dedup + re-resolve

Source: BBOT, Amass, subfinder, dnsx. Brute is out of this pass.

## Gate

Approved scope must include the apex. Every command goes through `cyber_process` with `argv`. Do not build a shell string. `BBOT --no-deps`. No `dnsbrute`, `naabu`, `ffuf` here. Do not probe names absent from the apex.

## Steps

### 1. Multi-source passive and archive union (never stop at one collector)

Each source is its own observation. Combine all installed independent collectors:

```
cyber_process argv=["bbot","-t","<apex>","-p","subdomain-enum","-rf","passive","-em","dnsbrute","dnsbrute_mutations","--no-deps","-y","--json","-o","<evidence-dir>"]
cyber_process argv=["amass","enum","-d","<apex>","-passive","-o","<evidence-dir>/amass.txt"]
cyber_process argv=["subfinder","-d","<apex>","-all","-o","<evidence-dir>/subfinder.txt"]
cyber_process argv=["assetfinder","--subs-only","<apex>"]
cyber_process argv=["gau","--subs","<apex>"]
cyber_process argv=["waymore","-i","<apex>","-mode","U","-oU","<evidence-dir>/waymore.txt"]
```

Also extract hostnames from CT logs (`harness-ct-logs`), TLS SANs (`tlsx`), and `tools.maltego.osint_domain_to_dns` / `tools.maltego.osint_run_pipeline` when the Maltego MCP is active. Missing tool → `not-tested` for that source, continue with all other installed sources.

### 2. Merge

Unique, only `*.apex`. Rest = out-of-scope. Normalize trailing dots, IDN/punycode, case. Observation for `candidates.txt`.

### 3. Re-resolve (with ANSI-safe output and resolver fallback)

```
cyber_process argv=["dnsx","-l","<evidence-dir>/candidates.txt","-resp","-nc","-o","<evidence-dir>/dnsx.txt"]
```

If default local DNS resolution returns 0 records on a non-empty candidate list, retry explicitly with `-r 1.1.1.1,8.8.8.8,9.9.9.9` and record both observations. Only dnsx-resolved names advance, and **100% of resolved hosts** must be probed with `httpx -tech-detect -status-code -tls-probe` before closing discovery. NXDOMAIN stays candidate.

### 4. CT cross-check

Names in CT (`harness-ct-logs`) but absent from dnsx are **not live**. Do not register a dangling CNAME.

### 5. Negative control

Keep: one out-of-scope name, one NXDOMAIN, one name seen in only one source. Two independent passive sources must agree before `confirmed`.

### 6. Finding contract

This method does **not** create `cyber_finding`. Takeover/exposure → DNS/web/triage with live obs. A CNAME to a cloud provider is a pivot lead, not ownership.

### Name states

| State | Meaning |
|---|---|
| candidate | seen in ≥1 passive source |
| in-scope | under approved apex after normalize |
| resolved | dnsx answered |
| live | httpx/tls later, not this method |
| not-tested | tool missing or brute forbidden |

Two sources must agree before `confirmed`. A CT-only name is not live.

### Merge rules

Trailing dots, IDN/punycode, case fold before unique. Only `*.apex`. CNAME to a cloud provider is a pivot lead, not ownership — do not register it.

Missing bbot/amass/subfinder → `not-tested` for that source, continue. Two remaining sources can still confirm.

```
cyber_process argv=["dnsx","-l","<evidence-dir>/candidates.txt","-resp","-o","<evidence-dir>/dnsx.json"]
```

This method does not file `cyber_finding`. Takeover/exposure needs live obs from DNS/web/triage.

### Stop

dnsbrute, naabu, ffuf, probing off-apex, treating CT-only as live.

### Evidence ids

Each passive tool, candidates.txt, dnsx. Out-of-scope, NXDOMAIN, one-source names kept as controls.

### Reproduction recipe

Three passive sources, dnsx, two-source confirm. No brute. Not a finding method.

## Verification scenarios

Preserve per-source provenance before de-duplication.
Use a label-boundary suffix check, not a substring match, for the approved apex.
DNS resolution is an active verification phase even when discovery is passive.

| Scenario | Evidence compared | Expected classification |
|---|---|---|
| Two tools reuse the same CT record | underlying source fingerprint | not independent corroboration |
| Name ends in `example.test.evil.test` | parsed DNS labels | out-of-scope |
| Random approved lab name also resolves | wildcard response and candidate response | wildcard ambiguity |
| Name returns SERVFAIL | resolver and response code | indeterminate, not NXDOMAIN |
| CNAME points outside the apex | owner name and target | retain link, no automatic permission to probe target |

Mark a confirmed candidate independently from DNS-resolved and HTTP-live states.
Check Amass/BBOT CLI version before invoking version-dependent passive flags.
The dnsx examples emit text unless JSON output is explicitly selected and validated.
Keep the actual output format in the artifact name and parser contract.
Inventory completeness depends on available sources; tool absence is a coverage gap.

## Done

Subdomain list cites three tool observations + dnsx. One-source or non-apex names stay candidates.
