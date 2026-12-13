---
name: harness-vuln-triage
description: "Promote a scanner hit or HTTP 200 only when the claimed effect is in the body, a fresh reproduction matches, and a named negative control differs."
---

# Triage — 200 ≠ finding

Source: error pages that return 200. Scanner severity is not CVSS.

## Gate

One reproduction of an already approved request. Every command via `cyber_process` `argv` when a repro is needed. Do not promote nuclei/dalfox/trivy by itself. Do not use timing alone.

## Steps

### 1. One-sentence claim

Plus offered observation ids. Evidence them: the body must show the claimed data or state change, **not only status**.

### 2. Name the control first

Examples: unauth `401`, wrong id `404`, flipped JWT `401`, recomputed price `400`. None recorded → **candidate**, no finding.

### 3. Reproduce once

```
cyber_process argv=["curl","-sS","-D","-","-H","X-Request-Id: <fresh>","<approved-url>"]
```

Fresh request-id. Same relevant field. New observation. Preserve status, content-type, body hash.

### 4. Visual if needed

Stored XSS, receipt total, banner: `cyber_capture` **linked** to the reproduction. No id = refused. Capture never replaces HTTP/CLI.

### 5. Classify

- **confirmed** — effect in body/state/callback/capture + control differs
- **candidate** — signal exists, control or runtime missing
- **false positive** — control explains it
- **not-tested** — scope or tooling blocked repro

### 6. Finding contract

`cyber_finding` only when original + control + reproduction agree. Each check: `observationId` + `contains` (field/state, not status) + `purpose`. Sources via `cyber_source`. Map OWASP/MITRE only when the behavior supports it. Name what was **not** proven.

### What never promotes

Scanner severity, HTTP 200, response time, WAF 403, reflected canary without execution, OpenAPI "might be IDOR". Those stay candidates or false positives.

### Freshness

The reproduction observation must be after the original claim observation. Reusing the scanner's request id is not a fresh repro.

### Classification table

| Class | Body/state | Control | Action |
|---|---|---|---|
| confirmed | claimed effect | differs | cyber_finding |
| candidate | signal | missing | no finding |
| false positive | explained | matches noise | close |
| not-tested | blocked | n/a | name the gap |

```
cyber_process argv=["curl","-sS","-D","-","-H","X-Request-Id: <fresh>","<approved-url>"]
```

Reproduction after the original claim. Capture linked to repro if visual. `contains` is the field, not `200`.

### Stop

Promoting nuclei severity, timing-only, reusing scanner id as repro.

### Evidence ids

Original, named negative control, fresh reproduction.

### Reproduction recipe

Name the control first. Fresh request-id. contains is the field not 200.

## Verification scenarios

Apply this decision table to synthetic or previously collected evidence first.
Changing an observation id does not make an old request a fresh reproduction.
Distinguish technical confirmation from the independent finding-verification stage.

| Scenario | Evidence available | Expected classification |
|---|---|---|
| Scanner reports critical; response is a login page | status 200, no effect | false positive or unsupported |
| Marker appears in the response but never executes | reflected bytes only | candidate, not XSS |
| Effect repeats with a new request and clean control differs | correlated effect observations | technically reproduced |
| Control and reproduction have identical output | different ids, same output | reject verification pair |
| Reproduction cannot run because test identity expired | original signal only | not-tested for reproduction |

For timing, collect interleaved baseline and probe samples before inferring an effect.
For caches, compare authoritative state rather than a stale browser view.
For asynchronous effects, bind callback id, event time and originating request.
Do not equate one failed transport with application rejection.

### Anti-False-Positive Pre-Finding Checklist

Before calling `cyber_finding action="create"` (especially for `medium`/`high`/`critical`), confirm every item below so claims are not later `disproven` during independent verification:
1. **Exploited effect, not surface signal**: a missing security header, permissive `CORS` on public data, verbose `4xx`/`5xx`, or scanner template alone is at most `informational`/`candidate` unless a concrete unauthorized read/write/ATO/RCE is demonstrated.
2. **Real output delta**: the reproduction observation and negative-control observation show distinct server behavior (`contains` matches an actual data/state delta in the body, never just `200`).
3. **Executable PoC + capture ready**: exploit findings cite a standalone reproducible script executed from `pocs/` plus an isolated visual capture (`cyber_capture`).
4. **Update `cyber_tasks`**: mark the covered branch `complete` (with observation id) or `block` (with reason) right after triaging.

### Version-to-CVE and Local Lab Escalation

Whenever reconnaissance exposes a versioned service, CMS, plugin, or runtime (`httpx -tech-detect`, headers, JS bundles, `nmap -sV`):
1. Run `cyber_cve` (`action="search"` with `technology` + `version`, or `action="lookup"` with `cve="CVE-YYYY-NNNN"` or OSV `ecosystem` + `package`) before closing analysis.
2. **Do not stop at the version banner.** Before conceding a `candidate`, run one non-destructive live probe (`harness-component-cve` step 1b): request the route the advisory names, capture the version-specific behaviour that separates the vulnerable build from a patched one, and pair it with a negative control (a route the advisory does not cover, or a patched peer). A benign canary — OOB callback, reflected marker, auth-bypass read — is allowed; a fuzz/crash/write payload against the live host is not. A reachability + differential + control that holds is `confirmed-reachable` (exploitation not performed), which outranks a bare banner.
3. If the vulnerable route is **absent or closed** on the live host (feature disabled, endpoint `404`), classify `exploit-path-unreachable` and name the surface that would have to reopen — a closed surface is not a failed test.
4. When an advisory matches the deployed version and the route is reachable but standard verification does not reproduce, transition to `harness-component-cve` to reproduce the exact public build in an isolated local sandbox (`/tmp/cve-lab-*` container or native runtime) and diagnose whether a WAF rule, configuration flag, route prerequisite, or distro backport explains the difference.

### Finding packet

Attach claim, original request, fresh reproduction, negative control and limitation.
Use only markers visible in the cited observations.
Keep `cyber_finding` unverified until the harness's independent attestation succeeds.
Human report approval and actual restitution are later, distinct decisions.

## Done

Ledger is a finding (three citations) or an explicit candidate with the missing control named.
