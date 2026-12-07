---
name: harness-oauth2
description: "Test an approved OAuth2/OIDC client: legit code exchange, unregistered redirect, state strip, PKCE downgrade, audience mismatch; never a production user."
---

# OAuth2/OIDC — redirect, state, PKCE, audience

Source: RFC 6749/8252, OIDC core. Missing `state` is a finding only if the stripped callback still creates a session.

## Gate

Every command goes through `cyber_process` with `argv`. Do not build a shell string. Approved `client_id`, `redirect_uri`, test account only. No device-code against a real user. One mutation per callback. Redact codes/tokens in the ledger (SHA256 only).

## Steps

### 1. Record the authorize URL

`client_id`, `redirect_uri`, `scope`, `response_type`, presence of `state`, `nonce`, PKCE. `cyber_source` the URL chunk (no code).

### 2. Positive control

Legit `code→token` with the test user:

```
cyber_process argv=["curl","-sS","-D","-","-X","POST","-d","grant_type=authorization_code","<token-endpoint>"]
```

Protected-resource request after that is the session proof.

### 3. Unregistered redirect

```
cyber_process argv=["curl","-sS","-D","-","-o","/dev/null","<authorize>?client_id=<id>&redirect_uri=https://attacker.example/cb&response_type=code"]
```

`400 invalid_redirect_uri` = negative control. `302` to unregistered with a `code` = signal.

### 4. State / PKCE

Callback with `state` removed or swapped. If the client still creates a session, record both. PKCE downgrade: strip `code_challenge`. Redeemed code replay must fail.

### 5. Audience

Client-A token on api-B. Acceptance = candidate → `harness-jwt` / triage. Implicit and device-code grants stay `not-tested` unless named.

### 6. Finding contract

`cyber_finding` with legit flow, one mutated flow, server/client decision, and (for session claims) a resource request. Sources: authorize URL shape. Checks: legit positive, bad-redirect negative, stripped reproduction.

### Mutation matrix

| Mutation | Negative control | Finding only if |
|---|---|---|
| Unregistered `redirect_uri` | `invalid_redirect_uri` | `302` with `code` to attacker |
| Missing `state` | session not created | session cookie issued |
| Swapped `state` | mismatch error | session for the other flow |
| Code replay | second exchange 400 | two tokens |
| Strip PKCE | verifier required | token without verifier |
| Wrong `aud` | api-B 401 | api-B 200 |

Implicit and device-code: `not-tested` unless named. Redact codes. Capture the callback only when it contains no token. A redirect to an error page is not account takeover.

```
cyber_process argv=["curl","-sS","-D","-","-G","<authorize>","--data-urlencode","redirect_uri=https://attacker.example/cb"]
```

### 7. Burp MCP, SAML, MFA & recovery checks

- Use `tools.burpsuite.repeater_send_request` to replay `redirect_uri` parser variations (trailing slash, `@`, path prefix, subdomain suffix) alongside `tools.burpsuite.collaborator_generate_payload` and `tools.burpsuite.collaborator_poll_interactions` for callback confirmation on an approved sink.
- SAML SP checks (when SAML SSO is in scope): compare a valid signed assertion against XML signature stripping, signature-element duplication/wrapping (XSW), and `Recipient`/`Audience` mismatch using an unsigned or wrong-audience control.
- MFA / WebAuthn / Passkey boundary: verify whether pre-MFA session tokens can access post-MFA endpoints directly (`401`/`403` = negative control) and verify challenge single-use enforcement.
- Account-recovery checks (test accounts only): test password-reset `Host` / `X-Forwarded-Host` normalization, case/Unicode email collision on synthetic accounts, and single-use magic-link invalidation.

### Evidence ids

Legit token exchange, mutated authorize/callback, resource request if session claimed. SHA256 of codes only. A 302 to an error page is not takeover.

### Grants

Authorization-code + PKCE is the default path. Implicit and device-code stay `not-tested` unless named. No production user on device-code.

### Stop

Redirect to a random Internet host with a real code, capturing tokens in screenshots, mixing three mutations in one callback.

### Reproduction recipe

Legit code exchange, one mutation, resource request if session claimed. Redact codes.

## Verification scenarios

Keep authorization-server validation separate from client callback validation.
Use an approved callback sink and synthetic accounts; never follow a redirect with a live code off-scope.
The abbreviated token example needs real code, redirect, client and PKCE inputs from the valid flow.
Use an actual response artifact instead of platform-specific `NUL` when saving headers.

| Scenario | Observation | Expected classification |
|---|---|---|
| State absent but another CSRF binding rejects the callback | client decision and session state | no demonstrated login CSRF |
| Missing verifier prevents code redemption | token error and code binding | PKCE negative control |
| Code replay fails with invalid_grant | fresh second exchange | single-use enforcement |
| Redirect reaches an error page without a code | Location and client state | no code leakage |
| Wrong-audience access token returns private API data | issuer/audience plus resource response | token boundary candidate |

A new session cookie alone is not proof of a session for the wrong identity.
Missing `state` is not conclusive if equivalent transaction-bound protections hold.
Keep ID-token `nonce`/audience verification separate from access-token audience checks.
The packet names the failing component, grant, binding, resulting identity and control.

## Done

Each flaw cites legit + altered flow. Missing `state` is weakness only when the stripped callback still creates a session.
