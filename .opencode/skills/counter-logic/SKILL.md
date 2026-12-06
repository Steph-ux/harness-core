---
name: counter-logic
description: >
  Adversarial reasoning, architectural inversion, and offensive business logic auditing for Web, Mobile, and Distributed Systems.
  Stress-tests solutions by thinking like an adversary: uncovers 2nd-order side effects, state-machine bypasses,
  concurrency race conditions (TOCTOU), mobile lifecycle glitches, and client-server desynchronization before shipping to production.
  Use when: reviewing designs, debugging elusive logic bugs, hardening payment/auth flows, stress-testing APIs, or evaluating critical PRs.
---

# Counter-Logic Protocol (Adversarial Engineering & Inversion)

> *"Invert, always invert: Turn a situation or problem upside down. What happens if we reverse it? What if we focus on what we want to avoid rather than what we want to achieve?"* — Carl Jacobi

Counter-Logic is a cognitive protocol and systematic stress-testing methodology. It forces developers, architects, and security auditors to abandon confirmation bias, invert assumptions, and deliberately attack designs from an adversarial posture before real-world traffic or attackers do.

---

## The 4 Pillars of Counter-Logic

```
               ┌──────────────────────────────────────────────────┐
               │              THE INVERSION GAUNTLET              │
               └───────────────────────┬──────────────────────────┘
                                       │
         ┌─────────────────────────────┼─────────────────────────────┐
         ▼                             ▼                             ▼
┌──────────────────┐         ┌──────────────────┐         ┌──────────────────┐
│  Pillar 1:       │         │  Pillar 2:       │         │  Pillar 3:       │
│  Inversion &     │         │  Offensive Logic │         │  Mobile & Client │
│  Pre-Mortem      │         │  & State Exploit │         │  Entropy         │
└──────────────────┘         └──────────────────┘         └──────────────────┘
         │                             │                             │
         └─────────────────────────────┼─────────────────────────────┘
                                       ▼
                             ┌──────────────────┐
                             │  Pillar 4:       │
                             │  2nd-Order &     │
                             │  Cobra Effects   │
                             └──────────────────┘
```

---

## Pillar 1: Inversion & The Pre-Mortem (Failure by Design)

Never start by asking: *"How do we make this feature work?"*  
**Invert and ask**: *"How do we guarantee this feature fails catastrophically in production at 3:00 AM with zero logs?"*

### Core Inversion Checklist
1. **The Unstated Trust Fallacy**: What is assumed to never be null, never be empty, never be delayed, and never be hostile?
2. **The Happy-Path Deception**: Does the architecture only hold together if every external network call succeeds in < 200ms with a valid HTTP 200 payload?
3. **Out-of-Order Execution**: What happens when step 3 completes before step 2 finishes? What if the webhook arrives before the database record commits?
4. **The "Infinite Resource" Illusion**: What happens when disk, RAM, thread pool, database connection pool, or API rate limits hit 100% capacity?
5. **⚡ Rapid Inversion Probing**: Formulate falsifiable adversarial hypotheses (e.g., *"Does this logic permit state transition without prior verification?"*) and verify them with both a reproduction and an independent negative control observing a different output.

---

## Pillar 2: Offensive Business Logic & State-Machine Exploitation (Web & API)

Syntax errors and SQL injections are easy to catch with linters. **Business logic flaws** compile cleanly, pass unit tests, and yet allow attackers to steal funds, escalate privileges, or corrupt data.

### 1. State-Machine Skips & Premature Transitions
- **Forced Browsing / Step Skipping**: Can a user hit `POST /api/checkout/confirm` without passing through `POST /api/checkout/validate_payment`?
- **Callback Forgery**: Does the backend trust a client's claim that a payment succeeded, or does it cryptographically verify an asynchronous server-to-server webhook with signature validation and idempotency keys?
- **Status Rollbacks**: Can an entity in state `CANCELLED` or `REFUNDED` transition back to `ACTIVE` through a partial update or mass assignment (`PATCH /api/orders/123 { status: "ACTIVE" }`)?

### 2. Concurrency, Race Conditions & TOCTOU (Time-of-Check to Time-of-Use)
- **Parallel Double-Actions**: What happens if an API client sends 10 concurrent requests within 5 milliseconds to transfer the same account balance, claim the same one-time coupon, or withdraw the same voucher?
- **Non-Atomic DB Mutations**: Does the code perform `SELECT balance FROM accounts` followed by `UPDATE accounts SET balance = balance - X` in application memory instead of atomic database expressions (`UPDATE accounts SET balance = balance - X WHERE balance >= X`) or strict row-level locking (`SELECT ... FOR UPDATE`)?
- **Idempotency Leaks**: Is the `Idempotency-Key` checked and locked **before** external gateway calls begin, or does a network timeout allow duplicate execution?

### 3. Parameter Tampering & Type Juggling
- **Negative & Zero Bounds**: Can a quantity or price be `-1`? Can an array of items be empty (`items: []`) yet still trigger discount codes?
- **Precision Truncation**: Can fractional cents or floating-point rounding errors (`0.1 + 0.2 != 0.3`) accumulate into financial discrepancies?
- **IDOR on Nested Relationships**: Does `GET /api/tenant/A/orders/999` verify that order `999` actually belongs to tenant `A`, or does it simply look up `Order.findById(999)`?

---

## Pillar 3: Mobile & Client-Side Entropy (Flutter, Android, iOS)

Mobile devices are hostile, fragmented, and fundamentally unreliable environments.

### 1. UI & Gesture Race Conditions
- **Rapid Multi-Tap (The Hammer Test)**: What happens if a user taps a submit button 5 times within 100ms? Does it spawn 5 navigation routes or 5 backend transactions?
- **Unbounded Async Lifecycle**: If a network request finishes after the user pops the route (screen unmounted), does it trigger `setState() after dispose()` or crash the state machine?
- **Back-Gesture During Mutation**: What happens if the user swipes back while a payment or database migration is in progress?

### 2. Clock & Network Desynchronization
- **Device Clock Manipulation**: Does trial expiration, paywall access, or token renewal rely on local device time (`DateTime.now()`), allowing users to extend trials by changing their device clock?
- **Optimistic UI Collisions**: When offline, an item is marked deleted. Online, a concurrent push updates it. When reconnection occurs, which source of truth wins? How is the conflict resolved deterministically?
- **Network Flapping (Airplane Mode Torture)**: What happens if the network drops precisely between the socket write and the server response?

### 3. Memory & OS Eviction
- **Low Memory Activity Death**: When the OS kills the background activity to free RAM and the user returns, does state restoration crash due to un-serialized ephemeral fields?
- **Secure Storage Fallbacks**: When biometric authentication fails or is cancelled, does the app fall back to an unverified local state?

---

## Pillar 4: Second-Order Effects & The Cobra Effect

A fix that solves a 1st-order problem often causes a catastrophic 2nd-order disaster.

| 1st-Order "Solution" (Naive Logic) | 2nd-Order Consequence (Counter-Logic) | Resilient Remedy |
| :--- | :--- | :--- |
| **Add a short timeout** to unblock stuck threads | Cascading retries flood an already overloaded downstream server, creating a complete collapse. | Exponential backoff + Full Jitter + Circuit Breaker. |
| **Add an in-memory cache** to accelerate slow queries | RAM fills up, garbage collection pauses spike to 500ms, and invalidation bugs serve stale data. | Bounded LRU cache + TTL + Redis cluster with eviction policy. |
| **Strict rate-limiting** by client IP address | Legitimate corporate networks behind a single NAT/VPN gateway get mass-blocked together. | Multi-tier keys (IP + Authenticated User ID + API Token). |
| **Automatic background retry** on network failure | Mobile battery drains rapidly, and backend processes duplicate operations when offline. | Idempotent transaction tokens + Persistent background work queue (WorkManager). |

---

## The Counter-Logic Operating Ritual (The 4-Step Gauntlet)

When evaluating any pull request, system design, or critical bug fix, run this 4-step sequence:

### Step 1: The Assumption Audit
List the 3 strongest assumptions the author made about the environment.
- *Example*: "Assumes the database transaction isolation level is Serializable."
- *Example*: "Assumes user input is UTF-8 without non-printable control characters."

### Step 2: The Malicious or Chaotic Persona
Adopt one of three personas:
1. **The Greedy Attacker**: How do I duplicate value, skip paying, or access my competitor's data?
2. **The Chaotic Environment**: The network has 80% packet loss, clock drift is 45 minutes, disk is read-only, and memory is 99% full.
3. **The Frantic User**: The user is double-clicking every button, hammering back-navigation, and switching apps while data saves.

### Step 3: The Blast-Radius Trace
If this component fails, what downstream service, database table, or client view suffers collateral damage? Does failure degrade gracefully or take down the entire plane?

### Step 4: The Hardening Verdict
Prescribe the exact defense:
- Atomic database constraints (`UNIQUE`, `CHECK`, `UPDATE ... WHERE`).
- Idempotency key pattern with Redis reservation (`SET NX EX`).
- Strict state-machine guards with finite transitions (e.g., transition table rejecting invalid paths).
- Client debounce/throttle mechanics with disabled button states.

---

## Quick Reference Checklist

- [ ] **Can any step be skipped or called out of order?**
- [ ] **Can two identical actions execute concurrently and succeed twice?**
- [ ] **Are monetary/quantity values checked against `<= 0` and `NaN`?**
- [ ] **Does offline state resolve deterministically upon reconnection?**
- [ ] **Does a timeout trigger retry storms against a dying service?**
- [ ] **Are secrets or user identities taken from request bodies instead of verified tokens?**
- [ ] **Is state clean if the user navigates away mid-operation?**
