---
name: harness-component-cve
description: "Forge a CVE on a public component already in evidence: inventory the pin, reproduce in an isolated lab, one sink class, patched-lab negative control. Never fuzz the live host."
---

# Component CVE — lab only, one sink, patched control

Source: patch diff, white-box reachability, black-box canary. A NVD row is a lead.

## Gate

The component (plugin, theme, WHMCS/Plesk/XenForo module, service binary, container image) must already be in evidence or on an approved public registry. Every command goes through `cyber_process` with `argv`. Do not build a shell string.

**No destructive testing against production.** The live engagement host is never a fuzz target, and a public exploit PoC is never run against it. A lab is the only target for fuzzing, adaptive payloads, and any crash / RCE / file-write proof.

**But a version match is not the end of the work.** Before you downgrade a confirmed version to an unverified candidate, you owe one **non-destructive live probe** — reachability plus a version differential, with a benign canary — because confirming the vulnerable code path is actually reachable is itself evidence (`confirmed-reachable`), and a bare NVD banner is not. That probe is allowed and expected on the live host (step 1b); only fuzzing and exploit PoCs are not. No proprietary source outside boundaries.

## Steps

### 1. Inventory the exact pin

From bundles, `httpx` tech, `tlsx`, or:

```
cyber_process argv=["trivy","fs","<evidence-dir>"]
```

Record name + version as written (`Plesk 18.0.81`, `XenForo 2.1.10 P2`). One inventory observation. If Trivy flagged a CVE, cite it; otherwise `no NVD CVE at this version`.

### 1b. Safe live verification — non-destructive, before you concede "unverified"

Run this when a lab cannot be built (no container runtime, component not publicly installable) **or** before investing in a lab. It confirms the vulnerable code path is reachable on the live host **without triggering the sink** — no fuzzing, no crash/write/RCE payload.

1. **Reachability + version differential.** Request the route the advisory names and capture the version-specific behavior (header, response shape, error string, asset hash) that separates the vulnerable build from a patched one:

```
cyber_process argv=["curl","-sS","-D","-","-o","/dev/null","<url>/<advisory-path>"]
```

2. **Benign canary only**, when the sink class permits a read-only or out-of-band confirmation that causes no state change: an SSRF to your own `burpsuite.collaborator_generate_payload` host, a reflected marker `CVE-CANARY-<id>`, or an auth-bypass **read**. One marker, one request. Never a write/crash/RCE payload against production.

3. **Negative control.** The same probe against a route or parameter the advisory does not cover — or a known-patched peer host — must not show the version-specific behavior. Without this control the live probe is a lead, not `confirmed-reachable`.

If the vulnerable route is **absent or closed** on the live host (the posting form is down, the endpoint `404`s, the feature is disabled), stop and record `exploit-path-unreachable`. A surface that does not currently exist cannot carry a confirmed finding — that is the honest classification, not a failed test. Re-check if the surface reopens.

Outcome tiers: a successful reachability + differential + control is `confirmed-reachable` (the finding states exploitation was **not** performed, by safety/scope); a bare version banner with no reachable probe stays a `version-only candidate`; a closed route is `exploit-path-unreachable`. Full exploit proof still requires the lab (steps 2–6).

### 2. Lab of the same public version (container or local native sandbox)

If a container runtime (`docker` or `podman`) is installed:

```
cyber_process argv=["docker","pull","<public-image>:<tag>"]
```

If no container runtime is installed on the host, build an isolated local native sandbox in `/tmp/cve-lab-<name>` using the exact public release archive or git tag, pinned dependencies (`python3 -m venv`, `npm ci`, PHP built-in server, or Java JAR), and bind strictly to `127.0.0.1:<lab-port>` with no outbound network access. Record image digest, archive SHA-256, or commit hash. The lab is the only fuzz/adaptation target.

### 2b. Root-cause differential when a matching version resists standard verification

When `cyber_cve` (`action="search"` or `action="lookup"` with `cve="CVE-YYYY-NNNN"`) flags a known advisory for a version confirmed in evidence, yet standard verification does not reproduce on the live host, do not stop at a single failed check:

1. **Reproduce the exact component version in the local sandbox** (container or `/tmp/cve-lab-<name>` native runtime) and confirm the advisory trigger works in the clean default configuration first.
2. **Isolate the blocking differential** one factor at a time: reverse-proxy/WAF header or path normalization, feature flags or config settings, authentication or route-prefix prerequisites, or vendor/distro security backports (inspect changelog / upstream patch diff).
3. **Iterate in the lab only**: adjust request framing, route path, or configuration parameters in the local sandbox to verify whether an alternative reachable code path exists under the observed deployment constraints.
4. **Confirm with paired controls**: require a fresh positive reproduction with a new canary marker, a benign-input control, and a patched-version negative control where the identical input misses cleanly.

### 3. White-box — one sink class

Same discipline as `harness-source-deep`, **one** class: deserialize, SSRF, auth bypass, or file write.

```
cyber_process argv=["semgrep","--config","p/<lang>","<lab-src>"]
```

Keep hits where source → sink is reachable from an unauthenticated route. Reachability is a hypothesis until black-box agrees.

### 4. Black-box — one field, one marker

Against the lab, one payload at a time (`harness-web-deep`):

```
cyber_process argv=["curl","-sS","-D","-","--data-binary","@payload.json","http://127.0.0.1:<lab-port>/<path>"]
```

Marker `CVE-CANARY-<id>`. A crash is a stack marker or `503` with duration vs WAF-fast `503` (`diff-control`). Timeout alone is not a crash.

### 5. Reproduction + controls

Replay successful payload with a **fresh** marker. Control: original value, no trigger. If impact is file write/RCE, the only written file is `/tmp/cve-canary-<id>.txt` **in the lab**.

Patched-lab negative control: apply the one-line fix (or next vendor version), re-run the payload — must not fire. `trivy fs` on the patched lab must not be used as that control; the **same payload** must miss.

### 6. Finding contract

`cyber_finding` with inventory, semgrep/gf, lab payload, original-value control, patched-lab miss, lab `cyber_source` (function `file:line` or Dockerfile). Include a minimal patch. No live host is the proof target. Not novel until patched control holds.

### Lab isolation

Network-isolated container/VM. Same public version as inventory. Hash image/commit. One sink class (SSRF / deser / auth bypass / file write). Canary file only in `/tmp/cve-canary-<id>.txt` in the lab.

```
cyber_process argv=["docker","pull","<public-image>:<tag>"]
cyber_process argv=["semgrep","--config","p/<lang>","<lab-src>"]
```

Original-value control and patched-lab miss required. Live engagement host is never the fuzz target.

### Stop

Fuzzing production, publishing a working exploit, proprietary source outside boundaries.

### Evidence ids

Inventory, lab identity, white-box, lab payload, original-value control, patched miss, `file:line` chunk.

### Reproduction recipe

Lab same pin, one sink, original-value and patched-lab miss. Never live host.

## Verification scenarios

Keep the component pin, lab configuration and exact reproduction fixture immutable.
Use synthetic marker files rather than real system files for read/write claims.
A patched miss supports remediation; novelty needs a separate prior-art/advisory check.

| Scenario | Evidence compared | Expected classification |
|---|---|---|
| Scanner lists no advisory for the version | scanner/database state | no match found, not “no CVE exists” |
| Live route reachable + version differential confirmed, sink not triggered | reachability + differential + control | confirmed-reachable (exploitation not performed) |
| Version banner only, vulnerable route never probed | banner alone | version-only candidate |
| Vulnerable route absent/closed on the live host | route 404 / feature disabled | exploit-path-unreachable |
| Lab uses a different configuration from inventory | digests and feature flags | applicability unresolved |
| Same trigger works only in the vulnerable build | vulnerable/fixed traces | patch differential supported |
| Fixed build fails every request, including benign input | functional positive control | broken control, not proof of fix |
| Request times out without a process crash | process log and exit state | timeout, not confirmed crash |

Check that authentication, parser and feature prerequisites match the actual deployed component.
Check vendor/distro security backports (RPM/DEB changelog or behavioral differential) rather than assuming a banner string alone implies vulnerability; inspect NVD `references` returned by `cyber_cve` for vendor advisories and upstream patches, and document WAF responses separately from application acceptance.
Record both original-value and fixed-build controls; neither replaces a fresh reproduction.
Use offline or approved cached semgrep rules when the lab is network-isolated.
Attach source location, root cause, minimal patch and affected-version limits.
Do not claim vendor confirmation, CVE assignment or public disclosure that has not occurred.

## Done

A full `exploited` finding holds inventory, lab identity, white-box hits, one successful lab payload, original-value control, patched-lab miss. Without a lab, a `confirmed-reachable` finding holds inventory plus the step 1b reachability + version differential + benign control (exploitation not performed, stated in the finding). A bare version banner stays a `version-only candidate`; a closed route is `exploit-path-unreachable`. No finding from an advisory alone.
