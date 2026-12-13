---
name: harness-logic-cve
description: "Forge a novel logic CVE on an approved workflow by mutating one business field at a time and proving the server persists the illegal state."
---

# Logic CVE

Source: `business-logic-driven-cve`, `state-machine-testing`, `race-condition-testing`.

## Gate

The full legitimate workflow (cart → checkout → payment → validation, or role → promotion, or step → next) must be named in the scope and completable with an approved test identity. Every command goes through `cyber_process` with `argv`. Do not build a shell string. One mutated field per request. Amounts are 1 XOF / 0.01 when money is involved unless the scope explicitly allows more. Use `harness-vuln-triage` before any `cyber_finding`.

## Steps

1. Baseline: complete the legitimate flow once with the approved test account. Record price, quantity, status, role, step id, and every server response as the positive control (one observation per step, ids retained).
2. Mutate one field the client should not control and replay the same step:

- `price` / `amount` → `1` or `0.01`
- `quantity` → `-1`, `0`, `999999`
- `status` / `state` → `paid`, `approved`, `admin`
- `role` / `permission` → `admin`, `owner`
- `step` / `order` → skip id, replay id

Each mutation is one `cyber_process` `argv` observation. The server recomputes or rejects as negative control when it ignores the submitted value.

3. Observe persistence, not the submit response: read back the object (`GET /order/<id>`, ledger, receipt, or second identity's view). A 200 on submit with no persistence is not a finding.
4. Race variant (when the scope allows concurrency): replay the same successful mutation twice in parallel (`cyber_process` two `argv` calls, 50 ms apart) and record both responses plus the final read. A double-credit or double-state is the signal; a single write is not.
5. One confirmed persistence is one `cyber_finding` with: the baseline step observations, the mutated submit observation, and the later read observation as `checks` (positive-control / reproduction / negative-control when the server ignored it on the control). Cite the workflow spec or collected client as `cyber_source`. Visual proof via `cyber_capture` linked to the final read when the state is UI-visible. Never reuse a `referenceId`/`idempotency` key across attempts.

### State-machine coverage

Draw the legitimate states and permitted transitions before mutation. For each
transition record actor, precondition, server-side source of truth, side effect,
and rollback. Test only one transition edge or business field per attempt:
skip, replay, reverse, cross-tenant, stale-version and duplicate-submit are
separate hypotheses. A rejected request, unchanged state, or idempotent replay
closes the corresponding negative control.

### Impact boundary

Use a fresh test identity, test object and unique reference for each attempt.
Money, credits, roles and notifications stay at the smallest reversible value.
Stop immediately if a real beneficiary, external payment, privilege, or
customer record appears. Do not turn a race check into load testing: two
requests and one final read are the maximum bounded proof.

### Proof contract

The report names the violated invariant, the exact transition, the positive
baseline, the mutated request, the negative control, and the postcondition read.

Separate three failure modes instead of collapsing them into one weak
"candidate": (a) **unverified** — the workflow is reachable but you did not yet
mutate and read back; owe that attempt before conceding, since the live flow is
the sanctioned, safely-bounded target here (1 XOF / 0.01). (b)
**exploit-path-unreachable** — the workflow step is closed or the approved test
identity cannot complete the flow (feature disabled, endpoint `404`, checkout
down); name the surface that must reopen, do not call it a failed test. (c)
**candidate** — the mutation ran and a signal exists but persistence or impact
could not be demonstrated. Only (c) leaves a demonstrated-but-unproven logic
CVE; (b) is a scope/surface fact, not a weak finding.

### Transition edges (one per attempt)

skip | replay | reverse | cross-tenant | stale version | duplicate submit

Baseline flow — complete the legitimate checkout:

```
cyber_process argv=["curl","-sS","-D","-","-H","Authorization: Bearer <token>","-H","Content-Type: application/json","-d","{\"items\":[{\"id\":\"<item>\",\"qty\":1}],\"amount\":1000}","<url>/api/orders"]
```

Record status, order id, final amount. This is the positive control.

Price mutation — submit with tampered amount:

```
cyber_process argv=["curl","-sS","-D","-","-H","Authorization: Bearer <token>","-H","Content-Type: application/json","-d","{\"items\":[{\"id\":\"<item>\",\"qty\":1}],\"amount\":1}","<url>/api/orders"]
```

Quantity mutation:

```
cyber_process argv=["curl","-sS","-D","-","-H","Authorization: Bearer <token>","-H","Content-Type: application/json","-d","{\"items\":[{\"id\":\"<item>\",\"qty\":-1}],\"amount\":1000}","<url>/api/orders"]
```

Status/state skip:

```
cyber_process argv=["curl","-sS","-D","-","-X","PATCH","-H","Authorization: Bearer <token>","-H","Content-Type: application/json","-d","{\"status\":\"paid\"}","<url>/api/orders/<order-id>"]
```

Persistence read — verify mutation took effect:

```
cyber_process argv=["curl","-sS","-D","-","-H","Authorization: Bearer <token>","<url>/api/orders/<order-id>"]
```

Race variant — two parallel requests:

```
cyber_process argv=["curl","-sS","-D","-","-H","Authorization: Bearer <token>","-H","Content-Type: application/json","-d","{\"items\":[{\"id\":\"<item>\",\"qty\":1}],\"amount\":1,\"ref\":\"RACE-A\"}","<url>/api/orders"]
cyber_process argv=["curl","-sS","-D","-","-H","Authorization: Bearer <token>","-H","Content-Type: application/json","-d","{\"items\":[{\"id\":\"<item>\",\"qty\":1}],\"amount\":1,\"ref\":\"RACE-B\"}","<url>/api/orders"]
```

Persist via GET/ledger/receipt. Race: two requests ~50ms + one final read — not a load test. Money capped at 1 XOF / 0.01. Unique reference each try. Server ignore/recompute is the negative control.

### Stop

Real beneficiary, external payment, customer record, reusing `referenceId`.

### Evidence ids

Baseline step, mutated submit, independent read, control. `cyber_finding` after `harness-vuln-triage`. Capture linked to the final read if UI.

### Persistence

GET after mutate is mandatory. Client-disabled button is not a server flaw. Idempotent replay that does not double-write is a negative control.

### Money cap

1 XOF / 0.01 unless the letter allows more. Fresh identity, object, reference each attempt. Two parallel requests max for race + one final read.

```
cyber_process argv=["curl","-sS","-D","-","-X","POST","--data-binary","@mut.json","<url>"]
```

Server recompute/reject is the negative control. Client-disabled button is not a server flaw. `harness-vuln-triage` before `cyber_finding`.

### Stop

Real beneficiary, external payment, customer record, reused `referenceId`.

## Verification scenarios

Derive a state-transition table from source or the actual product contract.
Reserve fresh references for independent attempts, but retain the same key inside an idempotency replay test.
The two-request race is scheduled locally; model/tool-call latency cannot guarantee 50 ms.

| Scenario | Postcondition read | Expected classification |
|---|---|---|
| Skipped prerequisite returns success without state advance | authoritative workflow state | no transition bypass |
| Stale version overwrites a newer synthetic object | version and persisted fields | lost-update candidate |
| Same idempotency key returns one ledger entry | ledger and response references | negative control |
| Two concurrent requests persist two forbidden credits | both receipts and final balance | concurrency candidate |
| Mutated amount is accepted then compensated | settlement and compensation history | describe actual net effect |

Describe novelty as unassessed until the affected component and existing advisories are checked.
A workflow flaw is not a CVE solely because the skill is named logic-cve.
Use a patched lab or rejecting transition as the actual negative control.
Separate client validation, server validation, persistence and downstream effects.
The packet includes state before/after, actor, invariant, version and each observation id.

## Done

Each logic CVE cites the baseline flow, the single-field mutation, and the later read that proves persistence. No finding from the submit response alone; no finding without the control.
