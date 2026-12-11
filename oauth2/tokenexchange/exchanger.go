// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"time"
)

// ClientPolicy describes what an authenticated caller is allowed to target.
// Policy evaluation happens before any token is minted and is independent of
// the subject token: even a valid token cannot reach an audience the caller
// is not registered for.
type ClientPolicy struct {
	// AllowedAudiences is the caller's registered target whitelist.
	AllowedAudiences []string
	// AllowedActors is the set of workload identities the caller may
	// delegate to by writing them into the new token's client_id claim.
	// An empty list means the caller may only re-scope tokens for itself.
	AllowedActors []string
}

// ClientPolicySource resolves the policy of an authenticated caller.
type ClientPolicySource interface {
	Policy(ctx context.Context, callerID string) (ClientPolicy, error)
}

// ClientPolicySourceFunc adapts a function to ClientPolicySource.
type ClientPolicySourceFunc func(ctx context.Context, callerID string) (ClientPolicy, error)

// Policy implements ClientPolicySource.
func (f ClientPolicySourceFunc) Policy(ctx context.Context, callerID string) (ClientPolicy, error) {
	return f(ctx, callerID)
}

// Config assembles the collaborators of an Exchanger.
type Config struct {
	Validator  *JWTValidator
	Narrower   *Narrower
	Minter     TokenMinter
	Policies   ClientPolicySource
	Metrics    *Metrics
	Audit      AuditSink
	Issuer     string
	DefaultTTL time.Duration
}

// Exchanger is the request-scoped orchestrator. It holds no per-request
// mutable state: every Exchange call allocates its own values, so concurrent
// calls cannot influence each other's privilege computation.
type Exchanger struct {
	cfg Config
}

// NewExchanger constructs an Exchanger and validates that every required
// collaborator is present (fail fast at startup, not at first request).
func NewExchanger(cfg Config) (*Exchanger, error) {
	if cfg.Validator == nil {
		return nil, newError(ErrServerError, "token exchange requires a validator", 500)
	}
	if cfg.Narrower == nil {
		return nil, newError(ErrServerError, "token exchange requires a narrower", 500)
	}
	if cfg.Minter == nil {
		return nil, newError(ErrServerError, "token exchange requires a minter", 500)
	}
	if cfg.Policies == nil {
		return nil, newError(ErrServerError, "token exchange requires a client policy source", 500)
	}
	if cfg.Metrics == nil {
		cfg.Metrics = NewMetrics(1.1)
	}
	return &Exchanger{cfg: cfg}, nil
}

// Exchange executes one RFC 8693 exchange with mandatory narrowing.
func (e *Exchanger) Exchange(ctx context.Context, req *ExchangeRequest) (result *ExchangeResult, err error) {
	started := time.Now()
	if req == nil || req.CallerID == "" {
		return nil, invalidRequest("exchange request is missing the authenticated caller")
	}

	audit := AuditEvent{
		Time:            started.UTC(),
		CallerID:        req.CallerID,
		RequestedAud:    append([]string(nil), req.Resource...),
		RequestedScopes: append([]string(nil), req.RequestedScopes...),
	}
	defer func() {
		if err != nil {
			audit.Decision = DecisionDenied
			if typed, ok := err.(*Error); ok {
				audit.Reason = string(typed.Code) + ": " + typed.Hint
			} else {
				audit.Reason = err.Error()
			}
		}
		e.emitAudit(audit)
	}()

	// 1. Caller policy gate: the target must be whitelisted for this client.
	policy, err := e.cfg.Policies.Policy(ctx, req.CallerID)
	if err != nil {
		return nil, serverError("failed to load client policy", err)
	}
	for _, target := range req.Resource {
		if !contains(policy.AllowedAudiences, target) {
			e.deny(DenyAudienceEscape, time.Since(started))
			return nil, invalidTarget("target audience is not allowed for the calling client")
		}
	}

	// The new token is bound to the next hop via client_id. The caller may
	// only target workloads it is explicitly trusted to delegate to.
	boundClient := req.ActorClientID
	if boundClient == "" {
		boundClient = req.CallerID
	}
	if boundClient != req.CallerID && !contains(policy.AllowedActors, boundClient) {
		e.deny(DenyBinding, time.Since(started))
		return nil, accessDenied("caller is not allowed to delegate to the requested actor")
	}

	// 2. Cryptographic validation plus caller binding (anti-confused-deputy).
	validationStart := time.Now()
	subject, err := e.cfg.Validator.Validate(ctx, req.SubjectTokenRaw, req.CallerID)
	if err != nil {
		e.deny(denialReasonFor(err), time.Since(validationStart))
		return nil, err
	}
	audit.Subject = subject.Subject
	audit.HopCount = subject.HopCount

	// 3. Monotonic narrowing: granted ⊆ requested ⊆ subject, always.
	priv, err := e.cfg.Narrower.Narrow(subject, req)
	if err != nil {
		e.deny(denialReasonFor(err), time.Since(validationStart))
		return nil, err
	}
	validationLatency := time.Since(validationStart)

	// 4. Delegation bookkeeping per RFC 8693 section 4.1. The previous
	// holder is appended to the act chain (seeding it on the first hop), and
	// client_id is rewritten to the policy-authorized next hop. The validator
	// binds strictly on client_id, while the chain gives every downstream
	// verifier the full, tamper-evident delegation path.
	chain := append([]Actor(nil), subject.ActorChain...)
	if last := lastActor(chain); last != subject.ClientID {
		chain = appendActors(chain, Actor{
			ClientID:  subject.ClientID,
			ActorType: ActorTypeService,
		})
	}
	claims := NarrowedClaims{
		Subject:    subject.Subject,
		Issuer:     e.cfg.Issuer,
		Audience:   priv.Audience,
		Scopes:     priv.Scopes,
		ActorChain: chain,
		Expiry:     subject.Expiry,
		IssuedAt:   time.Now().UTC(),
		ClientID:   boundClient,
	}
	mintStart := time.Now()
	token, err := e.cfg.Minter.Mint(ctx, claims)
	mintLatency := time.Since(mintStart)
	if err != nil {
		if typed, ok := err.(*Error); ok && typed.Code == ErrTemporarilyUnavailable {
			e.deny(DenyKeyUnavailable, validationLatency)
		}
		return nil, err
	}

	expiresIn := int64(time.Until(subject.Expiry).Seconds())
	if defaultTTL := int64(e.cfg.DefaultTTL.Seconds()); e.cfg.DefaultTTL > 0 &&
		(defaultTTL < expiresIn || expiresIn <= 0) {
		expiresIn = defaultTTL
	}

	result = &ExchangeResult{
		AccessToken:     token,
		IssuedTokenType: TokenTypeAccessToken,
		TokenType:       "Bearer",
		ExpiresIn:       expiresIn,
		Scope:           joinSpace(priv.Scopes),
		Audience:        append([]string(nil), priv.Audience...),
	}

	audit.Decision = DecisionAllowed
	audit.GrantedAud = result.Audience
	audit.GrantedScopes = priv.Scopes
	e.cfg.Metrics.RecordAllowed(validationLatency, mintLatency)
	return result, nil
}

// MarkDegraded is invoked by transport-level middleware when the key
// resolver served a stale key set for this request.
func (e *Exchanger) MarkDegraded() {
	e.cfg.Metrics.RecordDegraded()
}

func (e *Exchanger) deny(reason DenialReason, validationLatency time.Duration) {
	e.cfg.Metrics.RecordDenied(reason, validationLatency)
}

func (e *Exchanger) emitAudit(event AuditEvent) {
	if e.cfg.Audit != nil {
		e.cfg.Audit.Emit(event)
	}
}

func appendActors(chain []Actor, actor Actor) []Actor {
	out := make([]Actor, 0, len(chain)+1)
	out = append(out, chain...)
	return append(out, actor)
}

func lastActor(chain []Actor) string {
	if len(chain) == 0 {
		return ""
	}
	return chain[len(chain)-1].ClientID
}

func joinSpace(values []string) string {
	out := ""
	for i, value := range values {
		if i > 0 {
			out += " "
		}
		out += value
	}
	return out
}

func denialReasonFor(err error) DenialReason {
	typed, ok := err.(*Error)
	if !ok {
		return DenyAudienceEscape
	}
	switch typed.Hint {
	case "subject_token was not issued for the calling service":
		return DenyBinding
	case "subject_token has expired":
		return DenyExpired
	case "token exchange chain exceeds the maximum hop budget":
		return DenyHopBudget
	case "exchange request must name at least one target audience",
		"exchange request must retain at least one scope":
		return DenyEmptyRequest
	case "requested audience is not contained in the subject token audience":
		return DenyAudienceEscape
	case "requested scope is not contained in the subject token scope":
		return DenyScopeEscape
	case "strict narrowing requires the audience to shrink at every hop":
		return DenyStrictMode
	case "strict narrowing requires the scope set to shrink at every hop":
		return DenyStrictMode
	}
	switch typed.Code {
	case ErrInvalidTarget:
		return DenyAudienceEscape
	case ErrAccessDenied:
		return DenyScopeEscape
	case ErrTemporarilyUnavailable:
		return DenyKeyUnavailable
	default:
		return DenyEmptyRequest
	}
}
