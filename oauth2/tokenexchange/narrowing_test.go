// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"errors"
	"testing"
)

func TestNarrowIntersectsWithSubjectPrivilege(t *testing.T) {
	t.Parallel()
	narrower := NewNarrower(NarrowingConfig{Mode: NarrowingSubset, MaxHops: 4})

	subject := &SubjectToken{
		Audience: []string{"https://api.example.com/orders", "https://api.example.com/billing", "https://api.example.com/users"},
		Scopes:   []string{"orders:read", "orders:write", "billing:read"},
		HopCount: 1,
	}
	req := &ExchangeRequest{
		Resource:        []string{"https://api.example.com/billing", "https://api.example.com/orders"},
		RequestedScopes: []string{"orders:read", "billing:read"},
	}

	priv, err := narrower.Narrow(subject, req)
	if err != nil {
		t.Fatalf("expected narrowing to succeed: %v", err)
	}

	if !IsSubset(priv.Audience, subject.Audience) {
		t.Fatalf("granted audience escaped subject audience: %v", priv.Audience)
	}
	if !IsSubset(priv.Scopes, subject.Scopes) {
		t.Fatalf("granted scopes escaped subject scopes: %v", priv.Scopes)
	}
	if !IsSubset(priv.Audience, req.Resource) || !IsSubset(priv.Scopes, req.RequestedScopes) {
		t.Fatalf("granted privilege exceeded the request: aud=%v scopes=%v", priv.Audience, priv.Scopes)
	}
}

func TestNarrowDeniesAudienceEscalation(t *testing.T) {
	t.Parallel()
	narrower := NewNarrower(NarrowingConfig{Mode: NarrowingSubset, MaxHops: 4})
	subject := &SubjectToken{
		Audience: []string{"https://api.example.com/orders"},
		Scopes:   []string{"orders:read"},
		HopCount: 1,
	}

	_, err := narrower.Narrow(subject, &ExchangeRequest{
		Resource:        []string{"https://api.example.com/admin"},
		RequestedScopes: []string{"orders:read"},
	})
	if err == nil {
		t.Fatal("expected audience escalation to be denied")
	}
	var typed *Error
	if !errors.As(err, &typed) || typed.Code != ErrAccessDenied {
		t.Fatalf("expected access_denied, got %v", err)
	}
}

func TestNarrowFirstHopReliesOnPolicyGate(t *testing.T) {
	t.Parallel()
	narrower := NewNarrower(NarrowingConfig{Mode: NarrowingSubset, MaxHops: 4})
	// First-hop subject token: audience is the caller binding, not the
	// downstream service. Audience containment is enforced by the Exchanger's
	// client-policy gate; scopes still must be contained.
	subject := &SubjectToken{
		Audience: []string{"svc-a"},
		Scopes:   []string{"orders:read"},
		HopCount: 0,
	}
	if _, err := narrower.Narrow(subject, &ExchangeRequest{
		Resource:        []string{"https://api.example.com/orders"},
		RequestedScopes: []string{"orders:read"},
	}); err != nil {
		t.Fatalf("first hop should defer audience containment to the policy gate: %v", err)
	}
	if _, err := narrower.Narrow(subject, &ExchangeRequest{
		Resource:        []string{"https://api.example.com/orders"},
		RequestedScopes: []string{"orders:write"},
	}); err == nil {
		t.Fatal("scope escalation must still be denied on the first hop")
	}
}

func TestNarrowDeniesScopeEscalation(t *testing.T) {
	t.Parallel()
	narrower := NewNarrower(NarrowingConfig{Mode: NarrowingSubset, MaxHops: 4})
	subject := &SubjectToken{
		Audience: []string{"https://api.example.com/orders"},
		Scopes:   []string{"orders:read"},
	}

	_, err := narrower.Narrow(subject, &ExchangeRequest{
		Resource:        []string{"https://api.example.com/orders"},
		RequestedScopes: []string{"orders:delete"},
	})
	if err == nil {
		t.Fatal("expected scope escalation to be denied")
	}
}

func TestNarrowStrictModeRequiresShrink(t *testing.T) {
	t.Parallel()
	narrower := NewNarrower(NarrowingConfig{Mode: NarrowingStrict, MaxHops: 4})
	subject := &SubjectToken{
		Audience: []string{"a", "b"},
		Scopes:   []string{"s1", "s2"},
		HopCount: 1,
	}

	// Keeping the full set on a non-first hop must be rejected in strict mode.
	_, err := narrower.Narrow(subject, &ExchangeRequest{
		Resource:        []string{"a", "b"},
		RequestedScopes: []string{"s1", "s2"},
	})
	if err == nil {
		t.Fatal("expected strict mode to reject an unchanged privilege set")
	}

	// A genuinely smaller set is accepted.
	_, err = narrower.Narrow(subject, &ExchangeRequest{
		Resource:        []string{"a"},
		RequestedScopes: []string{"s1"},
	})
	if err != nil {
		t.Fatalf("expected strict narrowing to succeed: %v", err)
	}
}

func TestNarrowHopBudget(t *testing.T) {
	t.Parallel()
	narrower := NewNarrower(NarrowingConfig{Mode: NarrowingSubset, MaxHops: 2})
	subject := &SubjectToken{
		Audience: []string{"a"},
		Scopes:   []string{"s"},
		HopCount: 2,
	}
	_, err := narrower.Narrow(subject, &ExchangeRequest{
		Resource:        []string{"a"},
		RequestedScopes: []string{"s"},
	})
	if err == nil {
		t.Fatal("expected hop budget to be enforced")
	}
}

func TestNarrowRejectsEmptyPrivilege(t *testing.T) {
	t.Parallel()
	narrower := NewNarrower(NarrowingConfig{Mode: NarrowingSubset, MaxHops: 4})
	subject := &SubjectToken{Audience: []string{"a"}, Scopes: []string{"s"}}

	if _, err := narrower.Narrow(subject, &ExchangeRequest{RequestedScopes: []string{"s"}}); err == nil {
		t.Fatal("expected empty audience request to be rejected")
	}
	if _, err := narrower.Narrow(subject, &ExchangeRequest{Resource: []string{"a"}}); err == nil {
		t.Fatal("expected empty scope request to be rejected")
	}
}

func TestNarrowDeduplicatesAndSorts(t *testing.T) {
	t.Parallel()
	narrower := NewNarrower(NarrowingConfig{Mode: NarrowingSubset, MaxHops: 4})
	subject := &SubjectToken{
		Audience: []string{"b", "a", "c"},
		Scopes:   []string{"s2", "s1", "s2"},
	}
	priv, err := narrower.Narrow(subject, &ExchangeRequest{
		Resource:        []string{"c", "a", "c", "b"},
		RequestedScopes: []string{"s2", "s1", "s1"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantAud := []string{"a", "b", "c"}
	if len(priv.Audience) != len(wantAud) {
		t.Fatalf("audience not deduplicated: %v", priv.Audience)
	}
	for i := range wantAud {
		if priv.Audience[i] != wantAud[i] {
			t.Fatalf("audience not sorted: %v", priv.Audience)
		}
	}
}
