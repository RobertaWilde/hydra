// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package audience

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// Wildcard is the universal audience wildcard. A token whose allowed set
// contains Wildcard converges with every non-empty requester set.
const Wildcard = "*"

// Reason is the machine-readable outcome of a convergence check.
type Reason string

const (
	// ReasonOK means the intersection is non-empty (or the wildcard matched).
	ReasonOK Reason = "ok"
	// ReasonTokenNotDeclared means the table has no row for the presented token.
	ReasonTokenNotDeclared Reason = "token_not_declared"
	// ReasonEmptyAllowed means the token declared an empty allowed-audience set.
	ReasonEmptyAllowed Reason = "empty_allowed_audience"
	// ReasonEmptyRequester means no actual requester audience was resolved.
	ReasonEmptyRequester Reason = "empty_requester"
	// ReasonOutOfBounds means the allowed set and the requester set do not intersect.
	ReasonOutOfBounds Reason = "audience_out_of_bounds"
)

// Sentinel errors returned by [Verify] and by the HTTP wiring.
var (
	// ErrTokenNotDeclared is returned when a token has no issuance record.
	ErrTokenNotDeclared = errors.New("audience: token has no declared allowed-audience set")
	// ErrEmptyAllowedAudience is returned for a token with an empty audience set.
	ErrEmptyAllowedAudience = errors.New("audience: token declares an empty allowed-audience set")
	// ErrEmptyRequester is returned when the actual requester identity is missing.
	ErrEmptyRequester = errors.New("audience: no actual requester audience was provided")
	// ErrOutOfBounds is the out-of-bounds rejection: the requester is not in the token's set.
	ErrOutOfBounds = errors.New("audience: requester is outside the token's allowed audience set")
)

// Result is the three-way convergence record produced at introspection: it
// binds the token key, the token's allowed audience set and the actual
// requester set together with their intersection.
type Result struct {
	// TokenKey is the SHA-256 fingerprint of the presented raw token.
	TokenKey string `json:"token_key"`
	// Allowed is the normalized audience set declared for the token at issuance.
	Allowed []string `json:"allowed_audiences"`
	// Requester is the normalized audience set asserted by the actual caller.
	Requester []string `json:"requester_audiences"`
	// Matched is the intersection of Allowed and Requester (the converged set).
	Matched []string `json:"matched_audiences"`
	// Wildcard is true when an explicit "*" grant satisfied the check.
	Wildcard bool `json:"wildcard"`
	// Version is the table revision of the binding used for the check.
	Version uint64 `json:"version,omitempty"`
	// Permitted reports whether the convergence check passed.
	Permitted bool `json:"permitted"`
	// Reason is the machine-readable verdict reason.
	Reason Reason `json:"reason"`
}

// Error maps a non-OK [Result.Reason] to its sentinel error. It returns nil for
// an permitted result.
func (r Result) Error() error {
	if r.Permitted {
		return nil
	}
	switch r.Reason {
	case ReasonTokenNotDeclared:
		return ErrTokenNotDeclared
	case ReasonEmptyAllowed:
		return ErrEmptyAllowedAudience
	case ReasonEmptyRequester:
		return ErrEmptyRequester
	case ReasonOutOfBounds:
		return ErrOutOfBounds
	default:
		return ErrOutOfBounds
	}
}

// TokenKey derives the stable table key for a raw token string. Raw tokens are
// never stored in the ledger; only their SHA-256 fingerprint is retained.
func TokenKey(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// NormalizeAudiences trims surrounding whitespace, drops empty entries and
// de-duplicates values while preserving first-seen order. Audience values
// are treated as case-sensitive identifiers (typically URIs), so no casing
// normalization is applied.
func NormalizeAudiences(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		audience := strings.TrimSpace(raw)
		if audience == "" {
			continue
		}
		if _, ok := seen[audience]; ok {
			continue
		}
		seen[audience] = struct{}{}
		out = append(out, audience)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Converge computes the intersection between the token's declared allowed
// audience set and the actual requester's audience set.
//
// The check is fail-closed:
//   - an empty allowed set denies with [ReasonEmptyAllowed];
//   - an empty requester set denies with [ReasonEmptyRequester];
//   - the literal "*" in the allowed set permits every identified requester;
//   - allowed entries containing "*" are treated as case-sensitive glob
//     patterns (only the "*" wildcard is supported);
//   - otherwise the check permits exactly when the intersection is non-empty.
func Converge(allowed, requester []string) Result {
	allowedSet := NormalizeAudiences(allowed)
	requesterSet := NormalizeAudiences(requester)

	result := Result{
		Allowed:   allowedSet,
		Requester: requesterSet,
	}

	if len(allowedSet) == 0 {
		result.Reason = ReasonEmptyAllowed
		return result
	}
	if len(requesterSet) == 0 {
		result.Reason = ReasonEmptyRequester
		return result
	}

	for _, candidate := range allowedSet {
		if candidate == Wildcard {
			result.Wildcard = true
			result.Matched = append([]string(nil), requesterSet...)
			result.Permitted = true
			result.Reason = ReasonOK
			return result
		}
	}

	exact := make(map[string]struct{}, len(allowedSet))
	patterns := make([]string, 0)
	for _, candidate := range allowedSet {
		if strings.ContainsRune(candidate, '*') {
			patterns = append(patterns, candidate)
		} else {
			exact[candidate] = struct{}{}
		}
	}

	matched := make([]string, 0, len(requesterSet))
	seenMatched := make(map[string]struct{}, len(requesterSet))
	for _, candidate := range requesterSet {
		if _, ok := exact[candidate]; ok {
			appendMatch(&matched, seenMatched, candidate)
			continue
		}
		for _, pattern := range patterns {
			if wildcardMatch(pattern, candidate) {
				appendMatch(&matched, seenMatched, candidate)
				break
			}
		}
	}

	if len(matched) == 0 {
		result.Reason = ReasonOutOfBounds
		return result
	}

	result.Matched = matched
	result.Permitted = true
	result.Reason = ReasonOK
	return result
}

// Verify is the error-returning form of [Converge], convenient for callers
// that map a denial directly to an OAuth2 introspection error.
func Verify(allowed, requester []string) (Result, error) {
	result := Converge(allowed, requester)
	return result, result.Error()
}

func appendMatch(matched *[]string, seen map[string]struct{}, value string) {
	if _, ok := seen[value]; ok {
		return
	}
	seen[value] = struct{}{}
	*matched = append(*matched, value)
}

// wildcardMatch reports whether value matches a pattern containing "*"
// wildcards. The "*" segment matches any (possibly empty) run of characters;
// all other characters are matched literally and case-sensitively.
func wildcardMatch(pattern, value string) bool {
	if pattern == Wildcard {
		return true
	}
	segments := strings.Split(pattern, Wildcard)

	pos := 0
	for index, segment := range segments {
		if segment == "" {
			// Adjacent or leading/trailing wildcard: nothing literal to match.
			continue
		}
		offset := strings.Index(value[pos:], segment)
		if offset < 0 {
			return false
		}
		// The first segment is anchored at the start unless the pattern begins
		// with a wildcard (segments[0] == "").
		if index == 0 && segments[0] != "" && offset != 0 {
			return false
		}
		pos += offset + len(segment)
	}

	// The last segment is anchored at the end unless the pattern ends with a
	// wildcard (segments[len-1] == "").
	last := len(segments) - 1
	if segments[last] != "" {
		return strings.HasSuffix(value, segments[last])
	}
	return true
}
