# Token Exchange Privilege-Narrowing Runbook

This runbook operationalizes the "no out-of-bounds access for a continuous
week" acceptance criterion. The code guarantees that an escalation cannot
mint a widened token; this runbook guarantees that any *attempt* is detected
and that the guarantee keeps holding in production for seven days.

## Metrics to export

`Metrics.Snapshot()` exposes the counters below; expose them through the
existing Prometheus registry.

| Metric | Meaning |
| --- | --- |
| `token_exchange_exchanged_total` | Successful narrowed exchanges |
| `token_exchange_denied_total` | Total denied attempts |
| `token_exchange_degraded_total` | Requests served from cached keys during an outage |
| `token_exchange_denied_total{reason}` | Denials classified by `DenialReason` |
| `token_exchange_validation_latency_*` | Verification+narrowing latency (median/max) |
| `token_exchange_mint_latency_*` | JWT signing latency, tracked separately |
| `token_exchange_overhead_ratio` | Validation latency vs. calibrated baseline |

## Alerts

1. **Privilege escalation attempt (page).** Fire on any increase of
   `token_exchange_denied_total{reason=~"audience_escape|scope_escape|
   audience_binding_failed|strict_narrowing_violation"}`. A single event is a
   potential active attack; the invariant blocked it, but it must be triaged.
2. **Overhead budget breach (ticket).** Fire when
   `token_exchange_overhead_ratio > 1.1` over a 5-minute window. Usually means
   the key cache is cold or network I/O leaked onto the hot path.
3. **Degraded mode active (page if sustained > 5 min).**
   `rate(token_exchange_degraded_total[5m]) > 0` means a JWKS upstream is
   down and verification is running on cached keys.
4. **Circuit open (page).** Pair with the key-source health check; signing is
   failing closed, so new exchanges return `temporarily_unavailable`.

## The seven-day control

1. In the audit sink, retain every `AuditEvent` for at least 14 days.
2. A daily scheduled job asserts, over the trailing 24h:
   - zero events with `Decision=denied` whose reason is an escalation class
     (any such event was blocked and must have an incident ticket);
   - for every `Decision=allowed` event,
     `GrantedAud ⊆ RequestedAud` and `GrantedScopes ⊆ RequestedScopes`.
3. The week passes only when seven consecutive daily jobs succeed with no
   un-ticketed escalation event. Track the streak in the compliance dashboard.

## Triage when an escalation alert fires

1. Open the matching `AuditEvent`: note `CallerID`, `Subject`, requested vs.
   granted privilege, and the reason.
2. Identify the calling workload from `CallerID` and pull its recent
   exchanges. Repeated denials from one caller indicate a compromised or
   misconfigured service.
3. If the caller should legitimately need the privilege, change its
   `ClientPolicy` (audience/actor whitelist) through the normal change
   process. Never widen the narrowing engine to silence an alert.
4. If it should not, rotate that workload's credentials and open a security
   incident. No token was widened, so there is no blast radius beyond the
   denied attempts.

## Degradation handling

- On a JWKS outage with `DegradeStaleAllowed`, verification continues on the
   cached key set and `token_exchange_degraded_total` rises. Restart-safe: the
   cache is in memory, so a process restart during a prolonged outage fails
   closed until the upstream recovers.
- Signing always fails closed. Expect `temporarily_unavailable` responses for
   new exchanges while the signing key source is down; callers should retry
   with backoff. The circuit breaker prevents retry storms.
- After recovery, confirm the failure counters reset to zero and the circuit
   closes (half-open trial succeeds), then verify the overhead ratio returns
   inside budget.

## Calibration

At deployment and on every signing-key rotation, run
`TestOverheadWithinBudget` in a staging environment and record the reported
median ratio as the baseline in the dashboard. The in-package assertion fails
the build if the ratio exceeds 1.1, so a regression cannot ship unnoticed.
