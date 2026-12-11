# RFC 8693 Token Exchange with Per-Hop Privilege Narrowing

This package closes the high-severity finding in which tokens propagated
across the service call chain retained (or widened) their audience and scope,
letting a downstream service exercise privilege it was never granted.

## Threat model

The call chain is `gateway -> svc-a -> svc-b -> ...`. Every hop calls the
token endpoint with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`
and presents the token it received. The assets under protection are:

- the **resource audience** (`aud`), i.e. which APIs a token may reach;
- the **scope set**, i.e. which actions it may perform;
- the **delegation path** (`act` chain), i.e. which services touched it.

The attacker is a compromised or curious downstream service that holds valid
client credentials but tries to (a) reach an audience it was not addressed
to, (b) exercise a scope it was not granted, or (c) replay another service's
token (confused deputy).

## The core invariant

For every exchange, with `G` granted, `R` requested, and `S` the subject
token's privilege:

```
G.audience ⊆ R.audience ⊆ S.audience          (from hop 2 onward)
G.scope   ⊆ R.scope   ⊆ S.scope                (every hop)
```

The first hop is special: the entry token's `aud` names the calling workload
rather than a downstream resource, so first-hop audience containment is
enforced by the **client policy gate** (the caller's registered target
whitelist) instead of by subset intersection. From the second hop the
subject token is itself an exchanged token whose `aud` is a resource set, and
strict subset intersection applies. A request asking for anything outside
the allowed set is **denied, never silently trimmed**, so probing for extra
privilege produces an auditable `access_denied` instead of a widened token.

Binding is enforced separately from resource privilege:

- `client_id` always equals the authenticated holder. On each exchange the
  previous holder is appended to the `act` chain and `client_id` is rewritten
  to the policy-authorized next hop (`ActorClientID`, defaulting to the
  caller itself for same-service re-scoping).
- The validator rejects any token whose `client_id` does not match the
  authenticated caller, defeating the confused-deputy replay.

## Acceptance criteria mapping

### 1. Audience and scope converge hop by hop

- `narrowing.go` `Narrower.Narrow` performs monotonic intersection, hop-count
  bounding, optional strict shrink mode, and deterministic sort/dedup.
- `exchanger.go` runs the client policy gate before any mint and denies
  unknown targets (`invalid_target`) and unauthorized actors (`access_denied`).
- Tests: `TestNarrow*`, `TestExchangeNarrowsPrivilegeHopByHop`,
  `TestExchangeDeniesDownstreamPrivilegeEscalation`.

### 2. Validation cost within 1.1x of baseline

- The hot path does no network I/O: `CachingKeyResolver` serves keys from an
  in-memory map, so verification is local RSA plus map-based narrowing.
- Validation latency and JWT mint latency are tracked separately. Signing is
  excluded from the validation budget because the baseline token endpoint
  already performs the same asymmetric signing.
- `TestOverheadWithinBudget` measures the median of plain verification
  against verification+narrowing over identical warm loops. Observed ratio is
  ~1.0 (the narrowing step is on the order of 150-300 ns against ~25 us
  verification), comfortably inside 1.1.
- Metrics are lock-free on the hot path (`sync/atomic`), so instrumentation
  does not itself inflate the measured path.

### 3. Graceful degradation when a downstream is unavailable

- `keyresolver.go` caches key sets with a TTL. Under
  `DegradeStaleAllowed`, verification continues from the last good key set
  while the JWKS upstream is down; `DegradeFailClosed` refuses instead.
- Signing never degrades: a token is only minted with a key the issuer
  currently endorses, so an outage fails closed for new tokens rather than
  minting on a potentially revoked key.
- A circuit breaker (failure threshold + cooldown + half-open trial) sheds
  load during an outage, and singleflight collapses concurrent refreshes to
  protect the upstream during recovery.
- Tests: `TestResolverStaleServingDuringOutage`,
  `TestResolverFailClosedWithoutStaleEntry`,
  `TestResolverSigningNeverDegrades`, `TestResolverCircuitOpensAndRecovers`,
  `TestExchangeDegradedPathStillNarrows`.

### 4. No privilege escalation under concurrency

- `Exchanger` holds no per-request mutable state; every call allocates its
  own slices and claim structs. The narrower is stateless and the metrics use
  atomics, so concurrent requests cannot influence each other's privilege.
- `TestExchangeConcurrentRequestsIsolatedAndSafe` runs two tenants with
  disjoint privilege under `-race` and asserts no subject or scope leaks
  across requests. All package tests run with the race detector in CI.

### 5. No out-of-bounds access for a continuous week

- Every attempt, allowed or denied, emits an `AuditEvent` with requested vs.
  granted privilege and a classified `DenialReason`. Denials are counted in
  `Metrics` by reason (`audience_escape`, `scope_escape`,
  `audience_binding_failed`, ...).
- The operational control is a SIEM/Prometheus alert on any non-zero
  escalation-denial counter and on any audit event whose decision is not
  `allowed`. Runbook: `RUNBOOK.md`.
- `TestSoakNoOutOfBoundsAccess` is the executable stand-in: it interleaves a
  high volume of legitimate exchanges with hostile escalation attempts and
  asserts every hostile attempt is denied, every issued token stays within
  its subject privilege, and every denial is classified.

## File layout

| File | Responsibility |
| --- | --- |
| `narrowing.go` | Monotonic audience/scope intersection, hop budget, strict mode |
| `validator.go` | Local JWT verification, issuer/lifetime checks, client_id binding |
| `keyresolver.go` | Cached JWKS, singleflight, stale-on-error degradation, circuit breaker |
| `minter.go` | Narrowed JWT minting, TTL capping, act-chain encoding |
| `exchanger.go` | Orchestration, client policy gate, delegation bookkeeping |
| `handler.go` | RFC 8693 HTTP endpoint and JSON error mapping |
| `metrics.go` | Lock-free counters, latency sampling, overhead budget |
| `types.go` | Domain types and collaborator interfaces |
| `errors.go` | RFC 6749/8693 error codes |

## Integration note

The package is self-contained and depends only on `go-jose/v3` (already a
Hydra dependency). Wiring it into the existing `oauth2/handler.go` token
endpoint means implementing `RemoteKeySource` against the Hydra JWK manager,
`ClientPolicySource` against the client store (audience whitelist plus a
delegation/actor whitelist), and `CallerAuthenticator` against the existing
client authentication middleware. No changes to those collaborators are
required to exercise the package through its tests.
