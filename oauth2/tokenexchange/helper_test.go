// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"time"

	"github.com/go-jose/go-jose/v3"
	jwtlib "github.com/go-jose/go-jose/v3/jwt"
)

const testIssuer = "https://issuer.example.com"

type testKeyMaterial struct {
	signingKey jose.SigningKey
	kid        string
	publicJWK  jose.JSONWebKey
}

func mustTestKeyMaterial() *testKeyMaterial {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	kid := "test-signing-key"
	signingKey := jose.SigningKey{Algorithm: jose.RS256, Key: rsaKey}
	publicJWK := jose.JSONWebKey{Key: rsaKey.Public(), KeyID: kid, Algorithm: string(jose.RS256)}
	return &testKeyMaterial{signingKey: signingKey, kid: kid, publicJWK: publicJWK}
}

type tokenClaimsInput struct {
	subject  string
	clientID string
	audience []string
	scopes   []string
	expiry   time.Time
	issuedAt time.Time
	actor    *actorClaim
	issuer   string
	omitCID  bool
}

func (m *testKeyMaterial) signToken(in tokenClaimsInput) string {
	signer, err := jose.NewSigner(m.signingKey, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]interface{}{jose.HeaderKey("kid"): m.kid},
	})
	if err != nil {
		panic(err)
	}
	issuer := in.issuer
	if issuer == "" {
		issuer = testIssuer
	}
	claims := map[string]interface{}{
		"sub":   in.subject,
		"iss":   issuer,
		"aud":   in.audience,
		"scope": joinSpace(in.scopes),
		"exp":   in.expiry.Unix(),
		"iat":   in.issuedAt.Unix(),
	}
	if !in.omitCID {
		claims["client_id"] = in.clientID
	}
	if in.actor != nil {
		claims["act"] = in.actor
	}
	token, err := jwtlib.Signed(signer).Claims(claims).CompactSerialize()
	if err != nil {
		panic(err)
	}
	return token
}

// staticKeySource serves keys from memory for deterministic tests.
type staticKeySource struct {
	material *testKeyMaterial
}

func (s *staticKeySource) FetchVerificationKeys(context.Context, string, string) ([]jose.JSONWebKey, error) {
	return []jose.JSONWebKey{s.material.publicJWK}, nil
}

func (s *staticKeySource) FetchSigningKey(context.Context) (jose.SigningKey, string, error) {
	return s.material.signingKey, s.material.kid, nil
}

// flakyKeySource fails the first failuresRemaining calls, then recovers.
type flakyKeySource struct {
	material          *testKeyMaterial
	failuresRemaining int
	signFailures      int
}

func (s *flakyKeySource) FetchVerificationKeys(context.Context, string, string) ([]jose.JSONWebKey, error) {
	if s.failuresRemaining > 0 {
		s.failuresRemaining--
		return nil, errors.New("simulated JWKS endpoint outage")
	}
	return []jose.JSONWebKey{s.material.publicJWK}, nil
}

func (s *flakyKeySource) FetchSigningKey(context.Context) (jose.SigningKey, string, error) {
	if s.signFailures > 0 {
		s.signFailures--
		return jose.SigningKey{}, "", errors.New("simulated signing key outage")
	}
	return s.material.signingKey, s.material.kid, nil
}

type recordingAuditSink struct {
	mu     chan struct{}
	events []AuditEvent
}

func newRecordingAuditSink() *recordingAuditSink {
	mu := make(chan struct{}, 1)
	mu <- struct{}{}
	return &recordingAuditSink{mu: mu}
}

func (s *recordingAuditSink) Emit(event AuditEvent) {
	<-s.mu
	s.events = append(s.events, event)
	s.mu <- struct{}{}
}

func (s *recordingAuditSink) snapshot() []AuditEvent {
	<-s.mu
	out := append([]AuditEvent(nil), s.events...)
	s.mu <- struct{}{}
	return out
}

func fixedPolicies(allowed map[string][]string) ClientPolicySource {
	return ClientPolicySourceFunc(func(_ context.Context, callerID string) (ClientPolicy, error) {
		return ClientPolicy{AllowedAudiences: allowed[callerID]}, nil
	})
}

func testPolicies() ClientPolicySource {
	return ClientPolicySourceFunc(func(_ context.Context, callerID string) (ClientPolicy, error) {
		policies := map[string]ClientPolicy{
			"svc-a": {
				AllowedAudiences: []string{"https://api.example.com/orders", "https://api.example.com/billing"},
				AllowedActors:    []string{"svc-b"},
			},
			"svc-b": {
				AllowedAudiences: []string{"https://api.example.com/billing"},
			},
		}
		return policies[callerID], nil
	})
}

func newTestExchanger(tb testableT, source RemoteKeySource, mode DegradationMode, narrowing NarrowingMode) (
	*Exchanger, *testKeyMaterial, *Metrics, *recordingAuditSink, *CachingKeyResolver, *func() time.Time,
) {
	tb.Helper()
	material := mustTestKeyMaterial()
	if source == nil {
		source = &staticKeySource{material: material}
	}
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	current := now
	clock := func() time.Time { return current }
	resolver := NewCachingKeyResolver(source, ResolverConfig{
		TTL:              time.Minute,
		StaleTTL:         time.Hour,
		FailureThreshold: 3,
		OpenCooldown:     50 * time.Millisecond,
		Mode:             mode,
		Now:              clock,
	})
	validator := NewJWTValidator(resolver, ValidatorConfig{Issuer: testIssuer, Now: clock})
	minter := NewJWTMinter(resolver, MinterConfig{Issuer: testIssuer, DefaultTTL: 5 * time.Minute, Now: clock})
	metrics := NewMetrics(1.1)
	audit := newRecordingAuditSink()
	exchanger, err := NewExchanger(Config{
		Validator:  validator,
		Narrower:   NewNarrower(NarrowingConfig{Mode: narrowing, MaxHops: 4}),
		Minter:     minter,
		Policies:   testPolicies(),
		Metrics:    metrics,
		Audit:      audit,
		Issuer:     testIssuer,
		DefaultTTL: 5 * time.Minute,
	})
	if err != nil {
		tb.Fatalf("failed to construct exchanger: %v", err)
	}
	return exchanger, material, metrics, audit, resolver, &clock
}

// advanceClock mutates the shared clock used by a test exchanger. Tests
// obtain the clock through clockOf to age cached key entries deterministically.
func advanceClock(clock *func() time.Time, d time.Duration) {
	base := (*clock)().Add(d)
	*clock = func() time.Time { return base }
}

type testableT interface {
	Helper()
	Fatalf(format string, args ...interface{})
}
