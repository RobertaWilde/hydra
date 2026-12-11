// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestHTTPHandlerExchange(t *testing.T) {
	t.Parallel()
	exchanger, material, _, _, _, _ := newTestExchanger(t, nil, DegradeStaleAllowed, NarrowingSubset)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	entry := material.signToken(tokenClaimsInput{
		subject: "user-9", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"orders:read", "billing:read"}, expiry: now.Add(10 * time.Minute), issuedAt: now,
	})

	handler := NewHTTPHandler(exchanger, CallerAuthenticatorFunc(func(*http.Request) (string, error) {
		return "svc-a", nil
	}))

	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":        {entry},
		"subject_token_type":   {TokenTypeAccessToken},
		"resource":             {"https://api.example.com/billing"},
		"scope":                {"billing:read"},
		"requested_token_type": {TokenTypeAccessToken},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["token_type"] != "Bearer" || body["access_token"] == "" {
		t.Fatalf("unexpected response body: %v", body)
	}
	if body["scope"] != "billing:read" {
		t.Fatalf("handler did not narrow scope: %v", body["scope"])
	}
}

func TestHTTPHandlerRejectsBadGrantAndEscalation(t *testing.T) {
	t.Parallel()
	exchanger, material, _, _, _, _ := newTestExchanger(t, nil, DegradeStaleAllowed, NarrowingSubset)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	entry := material.signToken(tokenClaimsInput{
		subject: "user-9", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"orders:read"}, expiry: now.Add(10 * time.Minute), issuedAt: now,
	})
	handler := NewHTTPHandler(exchanger, CallerAuthenticatorFunc(func(*http.Request) (string, error) {
		return "svc-a", nil
	}))

	rec := httptest.NewRecorder()
	badGrant := url.Values{"grant_type": {"client_credentials"}}
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(badGrant.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad grant, got %d", rec.Code)
	}

	escalation := url.Values{
		"grant_type":    {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token": {entry},
		"resource":      {"https://api.example.com/orders"},
		"scope":         {"orders:delete"},
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(escalation.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for scope escalation, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestHTTPHandlerAuthenticationFailure(t *testing.T) {
	t.Parallel()
	exchanger, _, _, _, _, _ := newTestExchanger(t, nil, DegradeStaleAllowed, NarrowingSubset)
	handler := NewHTTPHandler(exchanger, CallerAuthenticatorFunc(func(*http.Request) (string, error) {
		return "", accessDenied("mTLS identity missing")
	}))

	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}}
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
}

func TestHTTPHandlerRejectsUnauthorizedDelegation(t *testing.T) {
	t.Parallel()
	exchanger, material, _, _, _, _ := newTestExchanger(t, nil, DegradeStaleAllowed, NarrowingSubset)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	entry := material.signToken(tokenClaimsInput{
		subject: "user-9", clientID: "svc-a", audience: []string{"svc-a"},
		scopes: []string{"orders:read", "billing:read"}, expiry: now.Add(10 * time.Minute), issuedAt: now,
	})
	handler := NewHTTPHandler(exchanger, CallerAuthenticatorFunc(func(*http.Request) (string, error) {
		return "svc-a", nil
	}))

	// svc-c is not in svc-a's AllowedActors whitelist.
	form := url.Values{
		"grant_type":      {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":   {entry},
		"resource":        {"https://api.example.com/billing"},
		"actor_client_id": {"svc-c"},
		"scope":           {"billing:read"},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized delegation, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestMainlinePolicySourceAdapter(t *testing.T) {
	t.Parallel()
	source := ClientPolicySourceFunc(func(_ context.Context, id string) (ClientPolicy, error) {
		return ClientPolicy{AllowedAudiences: []string{id + "-aud"}}, nil
	})
	policy, err := source.Policy(context.Background(), "svc")
	if err != nil || len(policy.AllowedAudiences) != 1 {
		t.Fatalf("unexpected policy: %+v err=%v", policy, err)
	}
}
