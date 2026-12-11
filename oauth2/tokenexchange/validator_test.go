// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"testing"
	"time"
)

func newValidatorWithMaterial(t *testing.T, material *testKeyMaterial) (*JWTValidator, time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	source := &staticKeySource{material: material}
	resolver := NewCachingKeyResolver(source, ResolverConfig{Now: func() time.Time { return now }})
	return NewJWTValidator(resolver, ValidatorConfig{
		Issuer:    testIssuer,
		ClockSkew: time.Second,
		Now:       func() time.Time { return now },
	}), now
}

func TestValidatorAcceptsTokenBoundToCaller(t *testing.T) {
	t.Parallel()
	material := mustTestKeyMaterial()
	validator, now := newValidatorWithMaterial(t, material)

	raw := material.signToken(tokenClaimsInput{
		subject:  "user-1",
		clientID: "svc-a",
		audience: []string{"svc-a"},
		scopes:   []string{"orders:read"},
		expiry:   now.Add(time.Minute),
		issuedAt: now.Add(-time.Minute),
	})

	subject, err := validator.Validate(context.Background(), raw, "svc-a")
	if err != nil {
		t.Fatalf("expected validation to succeed: %v", err)
	}
	if subject.ClientID != "svc-a" || subject.Subject != "user-1" {
		t.Fatalf("unexpected subject token: %+v", subject)
	}
}

func TestValidatorRejectsConfusedDeputy(t *testing.T) {
	t.Parallel()
	material := mustTestKeyMaterial()
	validator, now := newValidatorWithMaterial(t, material)

	// Token minted for svc-a, presented by svc-b.
	raw := material.signToken(tokenClaimsInput{
		subject:  "user-1",
		clientID: "svc-a",
		audience: []string{"svc-a"},
		scopes:   []string{"orders:read"},
		expiry:   now.Add(time.Minute),
		issuedAt: now,
	})

	_, err := validator.Validate(context.Background(), raw, "svc-b")
	if err == nil {
		t.Fatal("expected audience binding to reject a foreign caller")
	}
	typed := err.(*Error)
	if typed.Code != ErrInvalidGrant {
		t.Fatalf("expected invalid_grant, got %s", typed.Code)
	}
}

func TestValidatorRejectsTamperedSignature(t *testing.T) {
	t.Parallel()
	material := mustTestKeyMaterial()
	other := mustTestKeyMaterial()
	validator, now := newValidatorWithMaterial(t, material)

	// Signed with a different key than the resolver holds.
	raw := other.signToken(tokenClaimsInput{
		subject:  "user-1",
		clientID: "svc-a",
		audience: []string{"svc-a"},
		scopes:   []string{"orders:read"},
		expiry:   now.Add(time.Minute),
		issuedAt: now,
	})

	if _, err := validator.Validate(context.Background(), raw, "svc-a"); err == nil {
		t.Fatal("expected signature verification to fail")
	}
}

func TestValidatorRejectsExpiredAndForeignIssuer(t *testing.T) {
	t.Parallel()
	material := mustTestKeyMaterial()
	validator, now := newValidatorWithMaterial(t, material)

	expired := material.signToken(tokenClaimsInput{
		subject: "user-1", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"s"}, expiry: now.Add(-time.Minute), issuedAt: now.Add(-2 * time.Minute),
	})
	if _, err := validator.Validate(context.Background(), expired, "svc-a"); err == nil {
		t.Fatal("expected expired token to be rejected")
	}

	foreign := material.signToken(tokenClaimsInput{
		subject: "user-1", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"s"}, expiry: now.Add(time.Minute), issuedAt: now,
		issuer: "https://attacker.example.com",
	})
	if _, err := validator.Validate(context.Background(), foreign, "svc-a"); err == nil {
		t.Fatal("expected foreign issuer to be rejected")
	}
}

func TestValidatorDecodesActorChain(t *testing.T) {
	t.Parallel()
	material := mustTestKeyMaterial()
	validator, now := newValidatorWithMaterial(t, material)

	nested := &actorClaim{
		ClientID:  "svc-a",
		ActorType: ActorTypeService,
		Actor: &actorClaim{
			ClientID:  "svc-b",
			ActorType: ActorTypeService,
		},
	}
	raw := material.signToken(tokenClaimsInput{
		subject: "user-1", clientID: "svc-b", audience: []string{"svc-b"},
		scopes: []string{"s"}, expiry: now.Add(time.Minute), issuedAt: now, actor: nested,
	})

	subject, err := validator.Validate(context.Background(), raw, "svc-b")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if subject.HopCount != 2 {
		t.Fatalf("expected hop count 2, got %d", subject.HopCount)
	}
	if subject.ActorChain[0].ClientID != "svc-a" || subject.ActorChain[1].ClientID != "svc-b" {
		t.Fatalf("actor chain decoded in wrong order: %+v", subject.ActorChain)
	}
}
