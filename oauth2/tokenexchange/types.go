// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"time"

	"github.com/go-jose/go-jose/v3"
)

// TokenType values per RFC 8693 section 3.
const (
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeJWT         = "urn:ietf:params:oauth:token-type:jwt"
)

// ActorTypeService marks an actor that is an autonomous service account.
const ActorTypeService = "service"

// SubjectToken is the validated, normalized view of the caller's incoming
// token. Only fields relevant to narrowing decisions are retained.
type SubjectToken struct {
	// Subject is the original end-user or workload principal (sub).
	Subject string
	// ClientID is the OAuth client the subject token was issued to.
	ClientID string
	// Audience is the granted audience of the subject token.
	Audience []string
	// Scopes is the granted scope set of the subject token.
	Scopes []string
	// ActorChain is the act claim chain, innermost actor last. The first
	// element is the service that initiated the chain.
	ActorChain []Actor
	// Issuer is the issuer (iss) of the subject token.
	Issuer string
	// Expiry is the expiration time (exp) of the subject token.
	Expiry time.Time
	// IssuedAt is the issuance time (iat).
	IssuedAt time.Time
	// HopCount is the number of token-exchange hops already performed,
	// derived from the length of the actor chain.
	HopCount int
	// Raw is the original compact-serialized token, retained for audit
	// logging only and never copied into the issued token.
	Raw string
}

// Actor is one entry in the RFC 8693 act chain.
type Actor struct {
	ClientID  string
	ActorType string
}

// ExchangeRequest is the validated RFC 8693 request.
type ExchangeRequest struct {
	// CallerID is the authenticated service performing the exchange
	// (the token endpoint client / workload identity).
	CallerID string
	// SubjectTokenRaw is the compact-serialized subject token.
	SubjectTokenRaw string
	// Resource is the requested target audience (audience parameter).
	Resource []string
	// ActorClientID is the service the new token will be bound to as
	// client_id, i.e. the next hop in the call chain. It must be whitelisted
	// in the caller's client policy; otherwise the exchange is refused. When
	// empty it defaults to the authenticated caller (same-service re-scope).
	ActorClientID string
	// RequestedScopes is the requested scope set (scope parameter).
	RequestedScopes []string
	// RequestedTokenType maps to the requested_token_type parameter.
	RequestedTokenType string
}

// ExchangeResult is the narrowed token returned to the caller.
type ExchangeResult struct {
	// AccessToken is the newly minted, narrowed token.
	AccessToken string
	// IssuedTokenType is always an access token type per RFC 8693.
	IssuedTokenType string
	// TokenType is the RFC 6749 token type, always "Bearer".
	TokenType string
	// ExpiresIn is the token lifetime in seconds.
	ExpiresIn int64
	// Scope is the space-delimited granted scope set.
	Scope string
	// Audience is the granted (narrowed) audience.
	Audience []string
}

// NarrowedClaims is the claim set the mint is asked to sign. It is the
// single place where the post-narrowing privilege set is expressed.
type NarrowedClaims struct {
	Subject string
	Issuer  string
	// Audience is the target resource audience after narrowing. It is the
	// privilege set carried forward to the next hop.
	Audience   []string
	Scopes     []string
	ActorChain []Actor
	Expiry     time.Time
	IssuedAt   time.Time
	// ClientID is the immediate caller; it is added to the JWT audience as
	// a binding value so the next hop's validator can prove the token was
	// minted for that caller (anti-confused-deputy).
	ClientID string
}

// KeyResolver provides the public keys used to verify subject tokens and
// the signing key used to mint exchanged tokens. Implementations must be
// safe for concurrent use.
type KeyResolver interface {
	// VerificationKeys returns the active verification keys for an issuer
	// and key id. An empty keyID returns every active key of the issuer.
	// Returning a stale-but-valid key set during an upstream outage is
	// expected and is what enables graceful degradation.
	VerificationKeys(ctx context.Context, issuer, keyID string) ([]jose.JSONWebKey, error)
	// SigningKey returns the key used to sign exchanged tokens.
	SigningKey(ctx context.Context) (jose.SigningKey, string, error)
}

// TokenMinter signs a narrowed claim set into a compact JWT. Implementations
// must be safe for concurrent use.
type TokenMinter interface {
	Mint(ctx context.Context, claims NarrowedClaims) (string, error)
}

// AuditEvent is emitted for every exchange attempt, including denials. It
// feeds the "no out-of-bounds access for a week" control: SIEM rules alert
// on any event whose Decision is not DecisionAllowed.
type AuditEvent struct {
	Time            time.Time
	CallerID        string
	Subject         string
	Decision        Decision
	Reason          string
	RequestedAud    []string
	GrantedAud      []string
	RequestedScopes []string
	GrantedScopes   []string
	HopCount        int
}

// Decision is the outcome of an exchange attempt.
type Decision string

const (
	// DecisionAllowed means a narrowed token was minted.
	DecisionAllowed Decision = "allowed"
	// DecisionDenied means the attempt violated a policy and was refused.
	DecisionDenied Decision = "denied"
	// DecisionDegraded means the attempt was served from cached state
	// because an upstream dependency was unavailable.
	DecisionDegraded Decision = "degraded"
)

// AuditSink receives audit events. Implementations must never block the
// request path and must be safe for concurrent use.
type AuditSink interface {
	Emit(event AuditEvent)
}
