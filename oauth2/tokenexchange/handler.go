// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"encoding/json"
	"net/http"
	"strings"
)

// CallerAuthenticator authenticates the token endpoint request and returns
// the workload identity (client ID) of the caller. In production this is
// backed by mTLS identity or OAuth client credentials; tests provide a stub.
type CallerAuthenticator interface {
	Authenticate(r *http.Request) (callerID string, err error)
}

// CallerAuthenticatorFunc adapts a function to CallerAuthenticator.
type CallerAuthenticatorFunc func(r *http.Request) (string, error)

// Authenticate implements CallerAuthenticator.
func (f CallerAuthenticatorFunc) Authenticate(r *http.Request) (string, error) {
	return f(r)
}

// HTTPHandler exposes the exchanger on an RFC 8693 token endpoint.
type HTTPHandler struct {
	exchanger     *Exchanger
	authenticator CallerAuthenticator
}

// NewHTTPHandler constructs the handler.
func NewHTTPHandler(exchanger *Exchanger, authenticator CallerAuthenticator) *HTTPHandler {
	return &HTTPHandler{exchanger: exchanger, authenticator: authenticator}
}

// ServeHTTP implements http.Handler.
func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, invalidRequest("token endpoint requires POST"))
		return
	}
	if err := r.ParseForm(); err != nil {
		writeError(w, invalidRequest("request body is not valid form-encoded data"))
		return
	}

	if grant := r.PostForm.Get("grant_type"); grant != "urn:ietf:params:oauth:grant-type:token-exchange" {
		writeError(w, invalidRequest("unsupported grant_type"))
		return
	}

	callerID, err := h.authenticator.Authenticate(r)
	if err != nil {
		if typed, ok := err.(*Error); ok {
			writeError(w, typed)
			return
		}
		writeError(w, wrapError(ErrAccessDenied, "caller authentication failed", http.StatusForbidden, err))
		return
	}

	req := &ExchangeRequest{
		CallerID:           callerID,
		SubjectTokenRaw:    r.PostForm.Get("subject_token"),
		Resource:           parseMultiValue(r.PostForm["resource"]),
		ActorClientID:      r.PostForm.Get("actor_client_id"),
		RequestedScopes:    strings.Fields(r.PostForm.Get("scope")),
		RequestedTokenType: r.PostForm.Get("requested_token_type"),
	}
	if req.SubjectTokenRaw == "" {
		writeError(w, invalidRequest("subject_token is required"))
		return
	}

	result, err := h.exchanger.Exchange(r.Context(), req)
	if err != nil {
		if typed, ok := err.(*Error); ok {
			writeError(w, typed)
			return
		}
		writeError(w, serverError("token exchange failed", err))
		return
	}

	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"access_token":      result.AccessToken,
		"issued_token_type": result.IssuedTokenType,
		"token_type":        result.TokenType,
		"expires_in":        result.ExpiresIn,
		"scope":             result.Scope,
		"audience":          result.Audience,
	})
}

func parseMultiValue(values []string) []string {
	var out []string
	for _, value := range values {
		out = append(out, strings.Fields(value)...)
	}
	return out
}

type errorBody struct {
	Error     string `json:"error"`
	ErrorHint string `json:"error_description,omitempty"`
}

func writeError(w http.ResponseWriter, err *Error) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(err.StatusCode)
	_ = json.NewEncoder(w).Encode(errorBody{
		Error:     string(err.Code),
		ErrorHint: err.Hint,
	})
}
