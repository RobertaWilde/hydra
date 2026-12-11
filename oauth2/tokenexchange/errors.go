// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

// Package tokenexchange implements RFC 8693 OAuth 2.0 Token Exchange with
// mandatory per-hop audience and scope narrowing (privilege attenuation) for
// cross-service call chains.
//
// Every exchanged token is provably a strict subset of the token it was
// minted from: a downstream service can never receive an audience or a scope
// the upstream caller did not itself possess. See DESIGN.md for the threat
// model and the acceptance mapping against the high-severity pentest finding.
package tokenexchange

import "net/http"

// ErrorCode is an RFC 8693 / RFC 6749 token endpoint error code.
type ErrorCode string

const (
	// ErrInvalidRequest means the request is missing a required parameter or
	// is otherwise malformed.
	ErrInvalidRequest ErrorCode = "invalid_request"
	// ErrInvalidTarget means the requested audience is unknown or not
	// allowed for the calling client.
	ErrInvalidTarget ErrorCode = "invalid_target"
	// ErrInvalidGrant means the subject token is invalid, expired, revoked,
	// or was not issued for the calling service.
	ErrInvalidGrant ErrorCode = "invalid_grant"
	// ErrAccessDenied means a policy (narrowing, hop budget, degradation
	// policy) refused the exchange.
	ErrAccessDenied ErrorCode = "access_denied"
	// ErrServerError means an internal failure occurred.
	ErrServerError ErrorCode = "server_error"
	// ErrTemporarilyUnavailable means a required downstream component
	// (typically the issuer key source) is unavailable and the configured
	// degradation policy does not permit serving the request.
	ErrTemporarilyUnavailable ErrorCode = "temporarily_unavailable"
)

// Error is the error type returned by every component of this package. It
// carries an RFC 6749 error code so it can be serialized directly on the
// token endpoint, plus a safe, client-presentable hint. Internal details are
// never leaked through Hint.
type Error struct {
	Code       ErrorCode
	Hint       string
	StatusCode int
	wrap       error
}

func (e *Error) Error() string {
	if e.wrap != nil {
		return string(e.Code) + ": " + e.Hint + ": " + e.wrap.Error()
	}
	return string(e.Code) + ": " + e.Hint
}

// Unwrap exposes the underlying cause for errors.Is/errors.As.
func (e *Error) Unwrap() error { return e.wrap }

func newError(code ErrorCode, hint string, status int) *Error {
	return &Error{Code: code, Hint: hint, StatusCode: status}
}

func wrapError(code ErrorCode, hint string, status int, cause error) *Error {
	return &Error{Code: code, Hint: hint, StatusCode: status, wrap: cause}
}

func invalidRequest(hint string) *Error {
	return newError(ErrInvalidRequest, hint, http.StatusBadRequest)
}

func invalidTarget(hint string) *Error {
	return newError(ErrInvalidTarget, hint, http.StatusBadRequest)
}

func invalidGrant(hint string) *Error {
	return newError(ErrInvalidGrant, hint, http.StatusBadRequest)
}

func accessDenied(hint string) *Error {
	return newError(ErrAccessDenied, hint, http.StatusForbidden)
}

func unavailable(hint string) *Error {
	return newError(ErrTemporarilyUnavailable, hint, http.StatusServiceUnavailable)
}

func serverError(hint string, cause error) *Error {
	return wrapError(ErrServerError, hint, http.StatusInternalServerError, cause)
}
