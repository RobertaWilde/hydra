// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"net/url"
	"strings"

	"github.com/gobwas/glob"
	"golang.org/x/net/publicsuffix"
)

// WildcardLabel is the single label that may appear in an explicitly
// configured wildcard redirect URI. A wildcard is only honored inside the
// host component, where it must occupy a complete left-most DNS label
// (for example "https://*.example.com/callback"). Any other position, or the
// unbounded forms "https://*example.com" and "https://*.com", is rejected at
// client registration time.
const WildcardLabel = "*"

// RedirectURIAuditEvent describes a single redirect URI matching decision.
// It is emitted for every authorization request that carries a redirect_uri
// so that wildcard usage and rejected fuzzy matches leave an audit trail.
type RedirectURIAuditEvent struct {
	// ClientID is the OAuth 2.0 client the request was made for.
	ClientID string

	// Requested is the redirect_uri value received on the authorization request.
	Requested string

	// Matched is the registered redirect URI that authorized the request, or
	// the empty string when no entry matched.
	Matched string

	// Allowed reports whether the request was accepted.
	Allowed bool

	// Wildcard reports whether the matching registered entry uses a wildcard.
	Wildcard bool
}

// RedirectURIAuditLogger receives one event per redirect URI matching
// decision. Implementations must be safe for concurrent use.
type RedirectURIAuditLogger func(context.Context, RedirectURIAuditEvent)

// RedirectURIAuditLoggerProvider is implemented by configurations that want
// redirect URI matching decisions to be audited. Returning nil disables the
// audit hook.
type RedirectURIAuditLoggerProvider interface {
	GetRedirectURIAuditLogger(ctx context.Context) RedirectURIAuditLogger
}

// ErrInvalidRedirectURIPattern is returned when a wildcard redirect URI is
// registered in a position where it could match an attacker-controlled host.
var ErrInvalidRedirectURIPattern = ErrInvalidRequest.WithHint(
	"Wildcard redirect URIs are only allowed as a bounded left-most host label " +
		"(for example \"https://*.example.com/callback\").",
)

// RedirectURIPattern is a registered redirect URI after classification.
type RedirectURIPattern struct {
	// Raw is the redirect URI exactly as registered on the client.
	Raw string

	// HasWildcard reports whether Raw contains a wildcard label.
	HasWildcard bool

	// BoundedWildcard reports whether the wildcard is confined to a
	// sub-domain label of a registrable domain.
	BoundedWildcard bool

	compiled glob.Glob
}

// ParseRedirectURIPattern classifies a registered redirect URI. It returns an
// error when the value is not a valid absolute URI, contains a fragment, or
// carries a wildcard that is unbounded or placed anywhere other than the
// left-most host label.
func ParseRedirectURIPattern(raw string) (*RedirectURIPattern, error) {
	if strings.Contains(raw, "#") {
		return nil, ErrInvalidRequest.WithHint("Redirect URIs must not contain fragments (#).")
	}
	parsed, err := url.ParseRequestURI(raw)
	if err != nil {
		return nil, err
	}

	pattern := &RedirectURIPattern{Raw: raw}
	if !strings.Contains(raw, WildcardLabel) {
		return pattern, nil
	}

	pattern.HasWildcard = true
	if strings.Count(parsed.Host, WildcardLabel) != 1 ||
		!strings.HasPrefix(parsed.Host, WildcardLabel+".") ||
		strings.Contains(parsed.User.String(), WildcardLabel) ||
		strings.Contains(parsed.Path, WildcardLabel) ||
		strings.Contains(parsed.RawPath, WildcardLabel) ||
		strings.Contains(parsed.RawQuery, WildcardLabel) {
		return nil, ErrInvalidRedirectURIPattern
	}

	// The fixed part of the host is everything after the wildcard label. It
	// must itself be a registrable domain (eTLD+1), otherwise an attacker
	// could register a matching host (as with "*.com" or "*foo.com").
	base := strings.TrimPrefix(parsed.Host, WildcardLabel+".")
	if host, _, found := strings.Cut(base, ":"); found {
		base = host // Drop a trailing ":port".
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(base)); err != nil {
		return nil, ErrInvalidRedirectURIPattern
	}
	pattern.BoundedWildcard = true

	compiled, err := glob.Compile(globPatternForRedirectURI(raw), '.')
	if err != nil {
		return nil, ErrInvalidRedirectURIPattern
	}
	pattern.compiled = compiled
	return pattern, nil
}

// globPatternForRedirectURI escapes glob metacharacters that are legal in a
// redirect URI (the query separator "?", character classes in brackets and
// alternative lists in braces) so that only the intended wildcard label
// retains its glob meaning.
func globPatternForRedirectURI(raw string) string {
	escaped := make([]rune, 0, len(raw)+4)
	for _, r := range strings.ToLower(raw) {
		switch r {
		case '?', '[', ']', '{', '}':
			escaped = append(escaped, '\\', r)
		default:
			escaped = append(escaped, r)
		}
	}
	return string(escaped)
}

// Match reports whether requested equals the registered redirect URI (simple
// string comparison, as required by RFC 6749 section 3.1.2.3) or, when the
// registered URI is an explicitly configured bounded wildcard pattern,
// whether requested is matched by it.
func (p *RedirectURIPattern) Match(requested string) bool {
	if !p.HasWildcard {
		return p.Raw == requested
	}
	return p.compiled.Match(strings.ToLower(requested))
}

// MatchRedirectURI compares a requested redirect URI against pre-parsed
// registered redirect URIs. Registered URIs without a wildcard are matched
// with exact string comparison only; prefix, suffix and sub-domain guessing is
// never performed. Wildcard URIs are only honored when they were explicitly
// registered and validated as bounded at a registrable domain.
func MatchRedirectURI(requested string, registered []*RedirectURIPattern) (string, bool) {
	for _, pattern := range registered {
		if pattern.Match(requested) {
			return pattern.Raw, true
		}
	}
	return "", false
}
