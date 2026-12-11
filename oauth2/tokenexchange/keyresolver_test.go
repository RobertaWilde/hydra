// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v3"
)

type countingKeySource struct {
	material   *testKeyMaterial
	fetchCalls atomic.Int64
	signCalls  atomic.Int64
	fail       atomic.Bool
	block      chan struct{}
}

func (s *countingKeySource) FetchVerificationKeys(ctx context.Context, _, _ string) ([]jose.JSONWebKey, error) {
	s.fetchCalls.Add(1)
	if s.block != nil {
		select {
		case <-s.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if s.fail.Load() {
		return nil, errors.New("upstream unavailable")
	}
	return []jose.JSONWebKey{s.material.publicJWK}, nil
}

func (s *countingKeySource) FetchSigningKey(context.Context) (jose.SigningKey, string, error) {
	s.signCalls.Add(1)
	if s.fail.Load() {
		return jose.SigningKey{}, "", errors.New("upstream unavailable")
	}
	return s.material.signingKey, s.material.kid, nil
}

func newTestResolver(t *testing.T, source RemoteKeySource, now func() time.Time, mode DegradationMode) *CachingKeyResolver {
	t.Helper()
	return NewCachingKeyResolver(source, ResolverConfig{
		TTL:              time.Minute,
		StaleTTL:         time.Hour,
		FailureThreshold: 3,
		OpenCooldown:     20 * time.Millisecond,
		Mode:             mode,
		Now:              now,
	})
}

func TestResolverServesFromCacheWithoutUpstreamCalls(t *testing.T) {
	t.Parallel()
	material := mustTestKeyMaterial()
	source := &countingKeySource{material: material}
	now := time.Now()
	resolver := newTestResolver(t, source, func() time.Time { return now }, DegradeFailClosed)

	for i := 0; i < 10; i++ {
		keys, err := resolver.VerificationKeys(context.Background(), testIssuer, material.kid)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(keys) != 1 {
			t.Fatalf("expected one key, got %d", len(keys))
		}
	}
	if calls := source.fetchCalls.Load(); calls != 1 {
		t.Fatalf("expected exactly one upstream fetch, got %d", calls)
	}
}

func TestResolverSingleflightCollapsesConcurrentFetches(t *testing.T) {
	t.Parallel()
	material := mustTestKeyMaterial()
	block := make(chan struct{})
	source := &countingKeySource{material: material, block: block}
	resolver := newTestResolver(t, source, time.Now, DegradeFailClosed)

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := resolver.VerificationKeys(context.Background(), testIssuer, material.kid); err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(block)
	wg.Wait()

	if calls := source.fetchCalls.Load(); calls != 1 {
		t.Fatalf("expected singleflight to collapse fetches to 1, got %d", calls)
	}
}

func TestResolverStaleServingDuringOutage(t *testing.T) {
	t.Parallel()
	material := mustTestKeyMaterial()
	source := &countingKeySource{material: material}
	now := time.Now()
	current := now
	resolver := newTestResolver(t, source, func() time.Time { return current }, DegradeStaleAllowed)

	if _, err := resolver.VerificationKeys(context.Background(), testIssuer, material.kid); err != nil {
		t.Fatalf("warm-up failed: %v", err)
	}

	// Age the entry past TTL and take the upstream down.
	current = now.Add(2 * time.Minute)
	source.fail.Store(true)

	keys, err := resolver.VerificationKeys(context.Background(), testIssuer, material.kid)
	if err != nil {
		t.Fatalf("expected stale cache to serve during outage, got %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected stale key, got %d keys", len(keys))
	}
}

func TestResolverFailClosedWithoutStaleEntry(t *testing.T) {
	t.Parallel()
	material := mustTestKeyMaterial()
	source := &countingKeySource{material: material}
	source.fail.Store(true)
	resolver := newTestResolver(t, source, time.Now, DegradeFailClosed)

	if _, err := resolver.VerificationKeys(context.Background(), testIssuer, "unknown"); err == nil {
		t.Fatal("expected fail-closed error with no cached key")
	}
}

func TestResolverSigningNeverDegrades(t *testing.T) {
	t.Parallel()
	material := mustTestKeyMaterial()
	source := &countingKeySource{material: material}
	now := time.Now()
	current := now
	resolver := newTestResolver(t, source, func() time.Time { return current }, DegradeStaleAllowed)

	if _, _, err := resolver.SigningKey(context.Background()); err != nil {
		t.Fatalf("warm-up signing fetch failed: %v", err)
	}
	current = now.Add(2 * time.Minute)
	source.fail.Store(true)

	if _, _, err := resolver.SigningKey(context.Background()); err == nil {
		t.Fatal("expected signing to fail closed when the upstream is unavailable")
	}
}

func TestResolverCircuitOpensAndRecovers(t *testing.T) {
	t.Parallel()
	material := mustTestKeyMaterial()
	source := &countingKeySource{material: material}
	source.fail.Store(true)
	now := time.Now()
	current := now
	resolver := newTestResolver(t, source, func() time.Time { return current }, DegradeFailClosed)

	// Burn through the failure threshold to open the circuit.
	for i := 0; i < 3; i++ {
		if _, err := resolver.VerificationKeys(context.Background(), testIssuer, "kid"); err == nil {
			t.Fatal("expected upstream failure")
		}
	}
	callsAtOpen := source.fetchCalls.Load()

	// While open, requests must be rejected without touching the upstream.
	_, err := resolver.VerificationKeys(context.Background(), testIssuer, "kid")
	if err == nil {
		t.Fatal("expected open circuit to reject the request")
	}
	if source.fetchCalls.Load() != callsAtOpen {
		t.Fatal("open circuit must not call the upstream")
	}

	// After cooldown, a half-open trial is allowed; recovering upstream closes it.
	current = now.Add(time.Second)
	source.fail.Store(false)
	if _, err := resolver.VerificationKeys(context.Background(), testIssuer, "kid"); err != nil {
		t.Fatalf("expected recovery after cooldown: %v", err)
	}
}
