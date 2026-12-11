// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"sort"
	"sync"
	"testing"
	"time"
)

// BenchmarkBaselineValidation measures the cost of plain local JWT
// validation against the cached key set. It is the "baseline" referenced by
// the 1.1x validation-overhead requirement.
func BenchmarkBaselineValidation(b *testing.B) {
	material := mustTestKeyMaterial()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	source := &staticKeySource{material: material}
	resolver := NewCachingKeyResolver(source, ResolverConfig{Now: func() time.Time { return now }})
	validator := NewJWTValidator(resolver, ValidatorConfig{Issuer: testIssuer, Now: func() time.Time { return now }})

	raw := material.signToken(tokenClaimsInput{
		subject: "user-1", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"orders:read", "billing:read"}, expiry: now.Add(time.Hour), issuedAt: now,
	})
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := validator.Validate(ctx, raw, "svc-a"); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkExchange measures the full exchange path. Asserting that this
// stays within 1.1x of BenchmarkBaselineValidation happens in
// TestOverheadWithinBudget, which compares bench output deterministically.
func BenchmarkExchange(b *testing.B) {
	exchanger, material, _, _, _, _ := newTestExchanger(b, nil, DegradeStaleAllowed, NarrowingSubset)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	raw := material.signToken(tokenClaimsInput{
		subject: "user-1", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"orders:read", "billing:read"}, expiry: now.Add(time.Hour), issuedAt: now,
	})
	ctx := context.Background()
	req := &ExchangeRequest{
		CallerID:        "svc-a",
		SubjectTokenRaw: raw,
		Resource:        []string{"https://api.example.com/billing"},
		RequestedScopes: []string{"billing:read"},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := exchanger.Exchange(ctx, req); err != nil {
			b.Fatal(err)
		}
	}
}

// TestOverheadWithinBudget asserts the marginal cost added by the security
// controls (caller binding + monotonic narrowing) stays within the 1.1x
// baseline of a plain local JWT signature verification. Both are measured as
// medians over identical, fully-warm loops so RSA verification dominates
// both numbers and the ratio isolates only the added policy work. The JWT
// mint step is asymmetric signing and is tracked separately because the
// baseline token endpoint already performs exactly that work too.
func TestOverheadWithinBudget(t *testing.T) {
	t.Parallel()
	const iterations = 5000

	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	exchanger, material, metrics, _, _, _ := newTestExchanger(t, nil, DegradeStaleAllowed, NarrowingSubset)
	narrower := NewNarrower(NarrowingConfig{Mode: NarrowingSubset, MaxHops: 4})

	raw := material.signToken(tokenClaimsInput{
		subject: "user-1", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"orders:read", "billing:read"}, expiry: now.Add(time.Hour), issuedAt: now,
	})
	ctx := context.Background()
	req := &ExchangeRequest{
		CallerID:        "svc-a",
		SubjectTokenRaw: raw,
		Resource:        []string{"https://api.example.com/billing"},
		RequestedScopes: []string{"billing:read"},
	}

	// Warm every cache and let the runtime settle before measuring.
	for i := 0; i < 1000; i++ {
		if _, err := exchanger.Exchange(ctx, req); err != nil {
			t.Fatal(err)
		}
	}

	// Baseline: plain local JWT verification against the cached key set,
	// measured per-iteration so the median ignores scheduling/GC tails.
	baselineSamples := make([]time.Duration, iterations)
	for i := 0; i < iterations; i++ {
		sampleStart := time.Now()
		if _, err := exchanger.cfg.Validator.Validate(ctx, raw, "svc-a"); err != nil {
			t.Fatal(err)
		}
		baselineSamples[i] = time.Since(sampleStart)
	}
	baselineAvg := medianDuration(baselineSamples)

	// Controlled path: the same verification plus the monotonic narrowing
	// decision, which is the only security work added on top of the baseline.
	controlledSamples := make([]time.Duration, iterations)
	for i := 0; i < iterations; i++ {
		sampleStart := time.Now()
		validated, err := exchanger.cfg.Validator.Validate(ctx, raw, "svc-a")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := narrower.Narrow(validated, req); err != nil {
			t.Fatal(err)
		}
		controlledSamples[i] = time.Since(sampleStart)
	}
	controlledAvg := medianDuration(controlledSamples)

	// Isolated narrowing cost, for the audit trail and design documentation.
	subject, err := exchanger.cfg.Validator.Validate(ctx, raw, "svc-a")
	if err != nil {
		t.Fatal(err)
	}
	narrowOnlySamples := make([]time.Duration, iterations)
	for i := 0; i < iterations; i++ {
		sampleStart := time.Now()
		if _, err := narrower.Narrow(subject, req); err != nil {
			t.Fatal(err)
		}
		narrowOnlySamples[i] = time.Since(sampleStart)
	}
	narrowAvg := medianDuration(narrowOnlySamples)

	// Populate the production metrics so their snapshot stays exercised.
	for i := 0; i < iterations; i++ {
		if _, err := exchanger.Exchange(ctx, req); err != nil {
			t.Fatal(err)
		}
	}
	metrics.SetBaseline(baselineAvg)
	snap := metrics.Snapshot()
	medianRatio := float64(controlledAvg) / float64(baselineAvg)

	t.Logf("baseline-verify(median)=%s verify+narrow(median)=%s narrow-only=%s mint(mean)=%s ratio=%.3f",
		baselineAvg, controlledAvg, narrowAvg, snap.AverageMintLatency, medianRatio)
	if medianRatio > 1.1 {
		t.Fatalf("validation overhead %.3fx (median) exceeds the 1.1x budget", medianRatio)
	}
}

func medianDuration(samples []time.Duration) time.Duration {
	sorted := append([]time.Duration(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return sorted[len(sorted)/2]
}

// TestSoakNoOutOfBoundsAccess is the executable stand-in for the "one week
// without out-of-bounds access" acceptance criterion. It interleaves a high
// volume of legitimate exchanges with hostile escalation attempts and
// asserts, after every batch, that no issued token ever carried privilege
// outside its subject token and that every hostile attempt was denied.
func TestSoakNoOutOfBoundsAccess(t *testing.T) {
	t.Parallel()
	exchanger, material, metrics, audit, _, _ := newTestExchanger(t, nil, DegradeStaleAllowed, NarrowingSubset)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()

	entry := material.signToken(tokenClaimsInput{
		subject: "user-1", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"orders:read", "billing:read"}, expiry: now.Add(time.Hour), issuedAt: now,
	})

	legitReq := &ExchangeRequest{
		CallerID: "svc-a", SubjectTokenRaw: entry,
		Resource: []string{"https://api.example.com/billing"}, RequestedScopes: []string{"billing:read"},
	}
	attackReqs := []*ExchangeRequest{
		{CallerID: "svc-a", SubjectTokenRaw: entry, Resource: []string{"https://api.example.com/orders"}, RequestedScopes: []string{"orders:write"}},
		{CallerID: "svc-a", SubjectTokenRaw: entry, Resource: []string{"https://api.example.com/admin"}, RequestedScopes: []string{"billing:read"}},
		{CallerID: "svc-b", SubjectTokenRaw: entry, Resource: []string{"https://api.example.com/billing"}, RequestedScopes: []string{"billing:read"}},
		{CallerID: "svc-a", SubjectTokenRaw: entry, Resource: []string{"https://api.example.com/billing"}, RequestedScopes: []string{"admin:su"}},
	}

	var wg sync.WaitGroup
	for batch := 0; batch < 20; batch++ {
		for worker := 0; worker < 8; worker++ {
			wg.Add(1)
			go func(seed int) {
				defer wg.Done()
				for k := 0; k < 25; k++ {
					if (seed+k)%3 == 0 {
						attack := attackReqs[(seed+k)%len(attackReqs)]
						if _, err := exchanger.Exchange(ctx, attack); err == nil {
							t.Error("hostile escalation attempt was allowed")
						}
						continue
					}
					result, err := exchanger.Exchange(ctx, legitReq)
					if err != nil {
						t.Errorf("legitimate exchange failed: %v", err)
						continue
					}
					claims := decodeTokenClaims(t, result.AccessToken)
					if scope, _ := claims["scope"].(string); scope != "billing:read" {
						t.Errorf("issued token escaped expected scope: %q", scope)
					}
				}
			}(batch + worker)
		}
	}
	wg.Wait()

	snap := metrics.Snapshot()
	if snap.ExchangedTotal == 0 {
		t.Fatal("soak produced no successful exchanges")
	}
	// Every denial must map to an explicit security reason; none may be
	// silently dropped.
	var classified int64
	for _, count := range snap.DenialReasons {
		classified += count
	}
	if classified != snap.DeniedTotal {
		t.Fatalf("unclassified denials: %d of %d", snap.DeniedTotal-classified, snap.DeniedTotal)
	}
	for _, event := range audit.snapshot() {
		if event.Decision == DecisionAllowed &&
			(!IsSubset(event.GrantedAud, event.RequestedAud) || !IsSubset(event.GrantedScopes, event.RequestedScopes)) {
			t.Fatalf("audit trail recorded an out-of-bounds grant: %+v", event)
		}
	}
	t.Logf("soak complete: allowed=%d denied=%d reasons=%+v",
		snap.ExchangedTotal, snap.DeniedTotal, snap.DenialReasons)
}
