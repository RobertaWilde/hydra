// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v3"
)

func decodeTokenClaims(t *testing.T, raw string) map[string]interface{} {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	return claims
}

func TestExchangeNarrowsPrivilegeHopByHop(t *testing.T) {
	t.Parallel()
	exchanger, material, metrics, audit, _, _ := newTestExchanger(t, nil, DegradeStaleAllowed, NarrowingSubset)
	ctx := context.Background()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	// Entry token: broad privilege, audience bound to svc-a.
	entry := material.signToken(tokenClaimsInput{
		subject:  "user-42",
		clientID: "svc-a",
		audience: []string{"svc-a"},
		scopes:   []string{"orders:read", "orders:write", "billing:read"},
		expiry:   now.Add(10 * time.Minute),
		issuedAt: now,
	})

	first, err := exchanger.Exchange(ctx, &ExchangeRequest{
		CallerID:        "svc-a",
		SubjectTokenRaw: entry,
		Resource:        []string{"https://api.example.com/orders", "https://api.example.com/billing"},
		ActorClientID:   "svc-b",
		RequestedScopes: []string{"orders:read", "billing:read"},
	})
	if err != nil {
		t.Fatalf("first hop failed: %v", err)
	}

	firstClaims := decodeTokenClaims(t, first.AccessToken)
	if scopes, _ := firstClaims["scope"].(string); scopes != "billing:read orders:read" {
		t.Fatalf("unexpected first-hop scope: %q", scopes)
	}
	aud, _ := firstClaims["aud"].([]interface{})
	if !containsAny(aud, "https://api.example.com/orders") ||
		!containsAny(aud, "https://api.example.com/billing") {
		t.Fatalf("first-hop audience missing targets: %v", aud)
	}

	// Second hop: svc-b is only registered for billing and must further narrow.
	second, err := exchanger.Exchange(ctx, &ExchangeRequest{
		CallerID:        "svc-b",
		SubjectTokenRaw: first.AccessToken,
		Resource:        []string{"https://api.example.com/billing"},
		RequestedScopes: []string{"billing:read"},
	})
	if err != nil {
		t.Fatalf("second hop failed: %v", err)
	}

	secondClaims := decodeTokenClaims(t, second.AccessToken)
	if scopes, _ := secondClaims["scope"].(string); scopes != "billing:read" {
		t.Fatalf("second hop did not narrow scope: %q", scopes)
	}
	secondAud, _ := secondClaims["aud"].([]interface{})
	if !containsAny(secondAud, "https://api.example.com/billing") {
		t.Fatalf("second-hop audience missing target: %v", secondAud)
	}
	for _, value := range secondAud {
		if value == "https://api.example.com/orders" {
			t.Fatalf("second-hop audience did not converge: %v", secondAud)
		}
	}
	if len(secondAud) != 1 {
		t.Fatalf("second hop did not narrow audience: %v", secondAud)
	}

	// The act chain records both services, outer actor first.
	act, ok := secondClaims["act"].(map[string]interface{})
	if !ok {
		t.Fatal("second-hop token missing act claim")
	}
	if act["sub"] != "svc-a" {
		t.Fatalf("expected svc-a as outer actor, got %v", act["sub"])
	}
	inner, _ := act["act"].(map[string]interface{})
	if inner == nil || inner["sub"] != "svc-b" {
		t.Fatalf("expected svc-b as inner actor, got %v", inner)
	}

	snap := metrics.Snapshot()
	if snap.ExchangedTotal != 2 || snap.DeniedTotal != 0 {
		t.Fatalf("unexpected metrics: %+v", snap)
	}
	for _, event := range audit.snapshot() {
		if event.Decision != DecisionAllowed {
			t.Fatalf("unexpected audit decision: %+v", event)
		}
	}
}

func TestExchangeDeniesDownstreamPrivilegeEscalation(t *testing.T) {
	t.Parallel()
	exchanger, material, metrics, _, _, _ := newTestExchanger(t, nil, DegradeStaleAllowed, NarrowingSubset)
	ctx := context.Background()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	entry := material.signToken(tokenClaimsInput{
		subject: "user-42", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"orders:read"}, expiry: now.Add(10 * time.Minute), issuedAt: now,
	})

	// 1. Scope not present in the subject token.
	_, err := exchanger.Exchange(ctx, &ExchangeRequest{
		CallerID: "svc-a", SubjectTokenRaw: entry,
		Resource: []string{"https://api.example.com/orders"}, RequestedScopes: []string{"orders:write"},
	})
	if err == nil {
		t.Fatal("expected scope escalation to be denied")
	}

	// 2. Audience not whitelisted for the caller policy.
	_, err = exchanger.Exchange(ctx, &ExchangeRequest{
		CallerID: "svc-b", SubjectTokenRaw: material.signToken(tokenClaimsInput{
			subject: "user-42", clientID: "svc-b", audience: []string{"svc-b"},
			scopes: []string{"orders:read", "billing:read"}, expiry: now.Add(10 * time.Minute), issuedAt: now,
		}),
		Resource:        []string{"https://api.example.com/orders"},
		RequestedScopes: []string{"orders:read"},
	})
	if err == nil {
		t.Fatal("expected policy gate to reject a non-whitelisted audience")
	}

	snap := metrics.Snapshot()
	if snap.DeniedTotal != 2 {
		t.Fatalf("expected two denials, got %d", snap.DeniedTotal)
	}
	if snap.DenialReasons[DenyScopeEscape] != 1 || snap.DenialReasons[DenyAudienceEscape] != 1 {
		t.Fatalf("denial reasons not classified correctly: %+v", snap.DenialReasons)
	}
}

func TestExchangeConcurrentRequestsIsolatedAndSafe(t *testing.T) {
	t.Parallel()
	exchanger, material, _, _, _, _ := newTestExchanger(t, nil, DegradeStaleAllowed, NarrowingSubset)
	ctx := context.Background()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	// Two tenants with disjoint privilege must never leak across requests.
	tokenA := material.signToken(tokenClaimsInput{
		subject: "tenant-a", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"orders:read", "billing:read"}, expiry: now.Add(10 * time.Minute), issuedAt: now,
	})
	tokenB := material.signToken(tokenClaimsInput{
		subject: "tenant-b", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"billing:read"}, expiry: now.Add(10 * time.Minute), issuedAt: now,
	})

	var wg sync.WaitGroup
	errs := make(chan error, 200)
	for i := 0; i < 100; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			res, err := exchanger.Exchange(ctx, &ExchangeRequest{
				CallerID: "svc-a", SubjectTokenRaw: tokenA,
				Resource: []string{"https://api.example.com/billing"}, RequestedScopes: []string{"billing:read"},
			})
			if err != nil {
				errs <- err
				return
			}
			claims := decodeTokenClaims(t, res.AccessToken)
			if claims["sub"] != "tenant-a" {
				errs <- contextError("tenant-a subject leaked/corrupted: " + claims["sub"].(string))
			}
		}()
		go func() {
			defer wg.Done()
			res, err := exchanger.Exchange(ctx, &ExchangeRequest{
				CallerID: "svc-a", SubjectTokenRaw: tokenB,
				Resource: []string{"https://api.example.com/billing"}, RequestedScopes: []string{"billing:read"},
			})
			if err != nil {
				errs <- err
				return
			}
			claims := decodeTokenClaims(t, res.AccessToken)
			if claims["sub"] != "tenant-b" {
				errs <- contextError("tenant-b subject leaked/corrupted: " + claims["sub"].(string))
			}
			if scope, _ := claims["scope"].(string); strings.Contains(scope, "orders:read") {
				errs <- contextError("privilege leaked across concurrent requests: " + scope)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestExchangeDegradedPathStillNarrows(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	// Verification simulates an outage; signing stays healthy so the
	// end-to-end exchange can complete on a stale verification key.
	var flaky *flakyKeySource
	source := &splitSource{
		verification: nil,
		signing:      nil,
	}
	exchanger, material, metrics, audit, _, clock := newTestExchanger(t, source, DegradeStaleAllowed, NarrowingSubset)
	flaky = &flakyKeySource{material: material}
	source.verification = flaky
	source.signing = &staticKeySource{material: material}
	ctx := context.Background()

	entry := material.signToken(tokenClaimsInput{
		subject: "user-1", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"orders:read", "billing:read"}, expiry: now.Add(10 * time.Minute), issuedAt: now,
	})

	// Warm the verification cache while the "upstream" is healthy.
	if _, err := exchanger.Exchange(ctx, &ExchangeRequest{
		CallerID:        "svc-a",
		SubjectTokenRaw: entry,
		Resource:        []string{"https://api.example.com/billing"},
		RequestedScopes: []string{"billing:read"},
	}); err != nil {
		t.Fatalf("warm-up exchange failed: %v", err)
	}

	// Take the verification upstream down and age the cache past its TTL.
	flaky.failuresRemaining = 99
	advanceClock(clock, 2*time.Minute)

	result, err := exchanger.Exchange(ctx, &ExchangeRequest{
		CallerID:        "svc-a",
		SubjectTokenRaw: entry,
		Resource:        []string{"https://api.example.com/billing"},
		RequestedScopes: []string{"billing:read"},
	})
	if err != nil {
		t.Fatalf("expected degraded exchange to succeed from stale keys: %v", err)
	}

	claims := decodeTokenClaims(t, result.AccessToken)
	if scope, _ := claims["scope"].(string); scope != "billing:read" {
		t.Fatalf("degraded exchange must still narrow scope, got %q", scope)
	}
	if metrics.Snapshot().DeniedTotal != 0 {
		t.Fatal("degraded exchange must not be counted as a denial")
	}
	for _, event := range audit.snapshot() {
		if event.Decision == DecisionDenied {
			t.Fatalf("unexpected denial during degradation: %+v", event)
		}
	}
}

func contextError(message string) error {
	return &Error{Code: ErrAccessDenied, Hint: message, StatusCode: 403}
}

func containsAny(values []interface{}, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

type splitSource struct {
	verification RemoteKeySource
	signing      RemoteKeySource
}

func (s *splitSource) FetchVerificationKeys(ctx context.Context, issuer, keyID string) ([]jose.JSONWebKey, error) {
	return s.verification.FetchVerificationKeys(ctx, issuer, keyID)
}

func (s *splitSource) FetchSigningKey(ctx context.Context) (jose.SigningKey, string, error) {
	return s.signing.FetchSigningKey(ctx)
}
