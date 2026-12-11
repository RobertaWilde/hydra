// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v3"
)

// ValidatorConfig configures subject token validation.
type ValidatorConfig struct {
	// Issuer is the only accepted iss value. Tokens from any other issuer
	// are rejected, closing the cross-issuer token-injection path.
	Issuer string
	// ClockSkew tolerates small clock differences between services.
	ClockSkew time.Duration
	// Now is overridable in tests.
	Now func() time.Time
}

// JWTValidator verifies incoming subject tokens locally. All cryptographic
// material comes from the KeyResolver cache, so a healthy steady state does
// no network I/O.
type JWTValidator struct {
	keys KeyResolver
	cfg  ValidatorConfig
}

// NewJWTValidator constructs a JWTValidator.
func NewJWTValidator(keys KeyResolver, cfg ValidatorConfig) *JWTValidator {
	if cfg.ClockSkew <= 0 {
		cfg.ClockSkew = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &JWTValidator{keys: keys, cfg: cfg}
}

type rfc8693Claims struct {
	Subject  string          `json:"sub"`
	Issuer   string          `json:"iss"`
	Audience json.RawMessage `json:"aud"`
	Scope    string          `json:"scope"`
	ClientID string          `json:"client_id"`
	Expiry   int64           `json:"exp"`
	IssuedAt int64           `json:"iat"`
	Actor    *actorClaim     `json:"act"`
}

type actorClaim struct {
	ClientID  string      `json:"sub"`
	ActorType string      `json:"act_type"`
	Actor     *actorClaim `json:"act"`
}

// Validate performs signature, binding, lifetime and claim checks and
// returns the normalized SubjectToken used by the narrowing engine.
//
// callerID binding is the anti-confused-deputy control: the token's
// client_id must equal the authenticated caller. On every exchange the
// previous holder is appended to the act chain and client_id is rewritten
// to the new holder, so a token minted for service A presented by service B
// fails here even if B holds valid client credentials. The aud claim stays a
// pure resource-audience privilege set enforced by the narrowing policy.
func (v *JWTValidator) Validate(ctx context.Context, raw, callerID string) (*SubjectToken, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, invalidRequest("subject_token is empty")
	}

	signed, err := jose.ParseSigned(raw)
	if err != nil {
		return nil, wrapError(ErrInvalidGrant, "subject_token is not a valid signed JWT", 400, err)
	}
	if len(signed.Signatures) == 0 {
		return nil, invalidGrant("subject_token carries no signature")
	}

	keyID := signed.Signatures[0].Header.KeyID
	jwkSet, err := v.keys.VerificationKeys(ctx, v.cfg.Issuer, keyID)
	if err != nil {
		return nil, err
	}

	payload, err := verifyWithAnyKey(signed, jwkSet)
	if err != nil {
		return nil, invalidGrant("subject_token signature verification failed")
	}

	var claims rfc8693Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, wrapError(ErrInvalidGrant, "subject_token claims are malformed", 400, err)
	}

	if claims.Issuer != v.cfg.Issuer {
		return nil, invalidGrant("subject_token issuer is not trusted")
	}

	audience, err := decodeAudience(claims.Audience)
	if err != nil {
		return nil, wrapError(ErrInvalidGrant, "subject_token audience claim is malformed", 400, err)
	}

	now := v.cfg.Now()
	expiry := time.Unix(claims.Expiry, 0).UTC()
	if !expiry.After(now.Add(-v.cfg.ClockSkew)) {
		return nil, invalidGrant("subject_token has expired")
	}

	chain := decodeActorChain(claims.Actor)
	if claims.ClientID == "" {
		return nil, invalidGrant("subject_token is missing the client_id claim")
	}
	if claims.ClientID != callerID {
		return nil, invalidGrant("subject_token was not issued for the calling service")
	}

	return &SubjectToken{
		Subject:    claims.Subject,
		ClientID:   claims.ClientID,
		Audience:   audience,
		Scopes:     splitSpace(claims.Scope),
		ActorChain: chain,
		Issuer:     claims.Issuer,
		Expiry:     expiry,
		IssuedAt:   time.Unix(claims.IssuedAt, 0).UTC(),
		HopCount:   len(chain),
		Raw:        raw,
	}, nil
}

func verifyWithAnyKey(signed *jose.JSONWebSignature, keys []jose.JSONWebKey) ([]byte, error) {
	var lastErr error
	for _, key := range keys {
		payload, err := signed.Verify(key.Public().Key)
		if err == nil {
			return payload, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = jose.ErrCryptoFailure
	}
	return nil, lastErr
}

func decodeAudience(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}, nil
	}
	var multi []string
	if err := json.Unmarshal(raw, &multi); err != nil {
		return nil, err
	}
	return multi, nil
}

func decodeActorChain(act *actorClaim) []Actor {
	if act == nil {
		return nil
	}
	var chain []Actor
	for current := act; current != nil; current = current.Actor {
		chain = append(chain, Actor{
			ClientID:  current.ClientID,
			ActorType: current.ActorType,
		})
	}
	return chain
}

func splitSpace(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return strings.Fields(value)
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
