// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v3"
	jwtlib "github.com/go-jose/go-jose/v3/jwt"
)

// MinterConfig configures the JWT minter.
type MinterConfig struct {
	// Issuer is written into the iss claim.
	Issuer string
	// DefaultTTL is used when the subject token has enough remaining
	// lifetime. The issued TTL never exceeds the subject token's remaining
	// lifetime so privilege cannot be extended in the time dimension.
	DefaultTTL time.Duration
	// Now is overridable in tests.
	Now func() time.Time
}

// JWTMinter signs narrowed tokens.
type JWTMinter struct {
	keys KeyResolver
	cfg  MinterConfig
}

// NewJWTMinter constructs a JWTMinter.
func NewJWTMinter(keys KeyResolver, cfg MinterConfig) *JWTMinter {
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 10 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &JWTMinter{keys: keys, cfg: cfg}
}

// Mint implements TokenMinter. The actor chain is copied (never reused by
// reference) and extended with the immediate caller, giving every downstream
// verifier the full delegation path for audit and policy checks.
func (m *JWTMinter) Mint(ctx context.Context, claims NarrowedClaims) (string, error) {
	signingKey, kid, err := m.keys.SigningKey(ctx)
	if err != nil {
		return "", err
	}

	signerOptions := &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			jose.HeaderKey("kid"): kid,
		},
	}
	signer, err := jose.NewSigner(signingKey, signerOptions)
	if err != nil {
		return "", serverError("failed to construct JWT signer", err)
	}

	now := m.cfg.Now().UTC()
	expiry := claims.Expiry.UTC()
	if expiry.IsZero() || now.Add(m.cfg.DefaultTTL).Before(expiry) {
		expiry = now.Add(m.cfg.DefaultTTL)
	}

	signed, err := jwtlib.Signed(signer).Claims(buildWireClaims(m.cfg.Issuer, claims, now, expiry)).CompactSerialize()
	if err != nil {
		return "", serverError("failed to serialize exchanged token", err)
	}
	return signed, nil
}

type wireClaims struct {
	Subject  string      `json:"sub"`
	Issuer   string      `json:"iss"`
	Audience []string    `json:"aud"`
	Expiry   int64       `json:"exp"`
	IssuedAt int64       `json:"iat"`
	ClientID string      `json:"client_id"`
	Scope    string      `json:"scope"`
	Actor    *actorClaim `json:"act,omitempty"`
}

func buildWireClaims(issuer string, in NarrowedClaims, now, expiry time.Time) wireClaims {
	return wireClaims{
		Subject: in.Subject,
		Issuer:  issuer,
		// The Exchanger assembles the final audience: narrowed resource
		// audience plus the next-hop caller binding.
		Audience: append([]string(nil), in.Audience...),
		Expiry:   expiry.Unix(),
		IssuedAt: now.Unix(),
		ClientID: in.ClientID,
		Scope:    strings.Join(in.Scopes, " "),
		Actor:    encodeActorChain(in.ActorChain),
	}
}

func encodeActorChain(chain []Actor) *actorClaim {
	if len(chain) == 0 {
		return nil
	}
	// The wire format nests actors: the innermost "act" is the most recent
	// caller. Build from the tail.
	var root *actorClaim
	for i := len(chain) - 1; i >= 0; i-- {
		root = &actorClaim{
			ClientID:  chain[i].ClientID,
			ActorType: chain[i].ActorType,
			Actor:     root,
		}
	}
	return root
}
