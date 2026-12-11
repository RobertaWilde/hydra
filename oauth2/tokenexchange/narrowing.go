// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"sort"
)

// NarrowingMode controls how strictly each hop must attenuate.
type NarrowingMode int

const (
	// NarrowingSubset permits an equal privilege set between hops. This
	// still guarantees monotonic convergence: privilege can never grow,
	// but a hop may legally keep the full (already narrow) set.
	NarrowingSubset NarrowingMode = iota
	// NarrowingStrict requires every hop to remove at least one audience
	// value and one scope value. It is appropriate for hardened deployments
	// where each service must demonstrably down-scope. The first hop of a
	// chain (no actor chain yet) is exempt because the entry token is
	// issued by the authorization server rather than exchanged.
	NarrowingStrict
)

// NarrowingConfig configures the per-hop privilege attenuation policy.
type NarrowingConfig struct {
	// Mode selects subset versus strict per-hop narrowing.
	Mode NarrowingMode
	// MaxHops bounds the length of an exchange chain. A request whose
	// subject token already carries this many actors is refused, which
	// prevents both accidental loops and chain-confused-deputy attacks.
	MaxHops int
}

// NarrowedPrivilege is the result of a narrowing decision. Both slices are
// sorted and deduplicated so they can be compared cheaply downstream and
// embedded deterministically into the signed token.
type NarrowedPrivilege struct {
	Audience []string
	Scopes   []string
	// Unchanged is true when neither the audience nor the scope set was
	// reduced relative to the subject token. It feeds the strict-mode
	// check and the "no narrowing observed" metric.
	UnchangedAudience bool
	UnchangedScopes   bool
}

// Narrower performs monotonic privilege narrowing. It is stateless and thus
// inherently safe for concurrent use: all inputs are per-request values and
// the result is freshly allocated, never shared.
type Narrower struct {
	cfg NarrowingConfig
}

// NewNarrower constructs a Narrower. A zero MaxHops value defaults to 10,
// matching the practical ceiling for service mesh call chains.
func NewNarrower(cfg NarrowingConfig) *Narrower {
	if cfg.MaxHops <= 0 {
		cfg.MaxHops = 10
	}
	return &Narrower{cfg: cfg}
}

// Narrow computes the privilege set of the exchanged token.
//
// Invariant (the property that closes the high-severity finding):
//
//	granted_audience ⊆ requested_audience ⊆ subject_audience
//	granted_scopes   ⊆ requested_scopes   ⊆ subject_scopes
//
// On the first hop the subject token is an authorization-server-issued
// access token whose audience names the calling workload, not a downstream
// service; audience containment is therefore enforced there by the client
// policy gate in the Exchanger (the caller's registered target whitelist).
// From the second hop onward, when the subject token is itself an exchanged
// token, requested audience must be a subset of its audience, so every
// downstream hop provably converges. Scopes always intersect with the
// subject token, including on the first hop. A request asking for anything
// outside the allowed set is denied outright rather than silently widened
// or trimmed, so a compromised downstream cannot probe for extra privilege.
func (n *Narrower) Narrow(subject *SubjectToken, req *ExchangeRequest) (*NarrowedPrivilege, error) {
	if subject == nil {
		return nil, serverError("subject token is nil", nil)
	}
	if subject.HopCount >= n.cfg.MaxHops {
		return nil, accessDenied("token exchange chain exceeds the maximum hop budget")
	}

	requestedAud := uniqueSorted(req.Resource)
	if subject.HopCount > 0 {
		subjectAud := toSet(subject.Audience)
		for _, aud := range requestedAud {
			if _, ok := subjectAud[aud]; !ok {
				return nil, accessDenied(
					"requested audience is not contained in the subject token audience")
			}
		}
	}

	requestedScopes := uniqueSorted(req.RequestedScopes)
	subjectScopes := toSet(subject.Scopes)
	for _, scope := range requestedScopes {
		if _, ok := subjectScopes[scope]; !ok {
			return nil, accessDenied(
				"requested scope is not contained in the subject token scope")
		}
	}

	grantedAud := requestedAud
	grantedScopes := requestedScopes

	// An explicit empty request would mint a token with no privilege, which
	// is useless and usually signals a confused caller. Fail closed instead
	// of issuing an empty-audience token that middleboxes might misroute.
	if len(grantedAud) == 0 {
		return nil, invalidTarget("exchange request must name at least one target audience")
	}
	if len(grantedScopes) == 0 {
		return nil, accessDenied("exchange request must retain at least one scope")
	}

	priv := &NarrowedPrivilege{
		Audience:          grantedAud,
		Scopes:            grantedScopes,
		UnchangedAudience: equalSet(grantedAud, subject.Audience),
		UnchangedScopes:   equalSet(grantedScopes, subject.Scopes),
	}

	if n.cfg.Mode == NarrowingStrict && subject.HopCount > 0 {
		if priv.UnchangedAudience {
			return nil, accessDenied("strict narrowing requires the audience to shrink at every hop")
		}
		if priv.UnchangedScopes {
			return nil, accessDenied("strict narrowing requires the scope set to shrink at every hop")
		}
	}

	return priv, nil
}

func toSet(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	return set
}

func uniqueSorted(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	set := toSet(values)
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func equalSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	bSet := toSet(b)
	for _, value := range a {
		if _, ok := bSet[value]; !ok {
			return false
		}
	}
	return true
}

// Intersect is exported for callers (e.g. resource-server middleware) that
// need to prove that a presented token's privilege is contained in the
// privilege required by the local endpoint. It never mutates its inputs.
func Intersect(held, required []string) []string {
	heldSet := toSet(held)
	out := make([]string, 0, len(required))
	for _, value := range uniqueSorted(required) {
		if _, ok := heldSet[value]; ok {
			out = append(out, value)
		}
	}
	return out
}

// IsSubset reports whether every value in sub is contained in super.
func IsSubset(sub, super []string) bool {
	superSet := toSet(super)
	for _, value := range sub {
		if _, ok := superSet[value]; !ok {
			return false
		}
	}
	return true
}
