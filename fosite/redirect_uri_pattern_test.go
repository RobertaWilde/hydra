// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package fosite_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/internal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gomock "go.uber.org/mock/gomock"
)

func mustPattern(t *testing.T, raw string) *fosite.RedirectURIPattern {
	t.Helper()
	pattern, err := fosite.ParseRedirectURIPattern(raw)
	require.NoError(t, err)
	return pattern
}

func TestParseRedirectURIPattern(t *testing.T) {
	t.Run("exact URIs are accepted without wildcard semantics", func(t *testing.T) {
		pattern, err := fosite.ParseRedirectURIPattern("https://example.com/callback")
		require.NoError(t, err)
		assert.False(t, pattern.HasWildcard)
		assert.False(t, pattern.BoundedWildcard)
	})

	t.Run("bounded host wildcards are accepted", func(t *testing.T) {
		pattern, err := fosite.ParseRedirectURIPattern("https://*.example.com/callback")
		require.NoError(t, err)
		assert.True(t, pattern.HasWildcard)
		assert.True(t, pattern.BoundedWildcard)
	})

	t.Run("bounded host wildcard keeps an explicit port", func(t *testing.T) {
		pattern, err := fosite.ParseRedirectURIPattern("https://*.example.com:8443/callback")
		require.NoError(t, err)
		assert.True(t, pattern.BoundedWildcard)
		assert.True(t, pattern.Match("https://app.example.com:8443/callback"))
		assert.False(t, pattern.Match("https://app.example.com/callback"))
	})

	for _, raw := range []string{
		"https://example.com/callback#frag",
		"https://*example.com/callback",
		"https://*.com/callback",
		"https://*.example.com/*",
		"https://example.*/callback",
		"https://*.example.com/cb?next=*",
		"https://foo.*.example.com/callback",
		"://not-a-url",
	} {
		t.Run("rejects "+raw, func(t *testing.T) {
			_, err := fosite.ParseRedirectURIPattern(raw)
			require.Error(t, err)
		})
	}
}

func TestMatchRedirectURIPattern(t *testing.T) {
	registered := []*fosite.RedirectURIPattern{
		mustPattern(t, "https://example.com/callback"),
		mustPattern(t, "https://*.example.com/wildcard"),
		mustPattern(t, "https://*.example.com/query?foo=bar"),
		mustPattern(t, "https://*.example.com/choices/{one}"),
	}

	for _, tc := range []struct {
		name      string
		requested string
		matched   bool
		matchedBy string
	}{
		{
			name:      "exact callback passes",
			requested: "https://example.com/callback",
			matched:   true,
			matchedBy: "https://example.com/callback",
		},
		{
			name:      "appended suffix is rejected",
			requested: "https://example.com/callback/attacker",
		},
		{
			name:      "appended path segment is rejected",
			requested: "https://example.com/callbackevil",
		},
		{
			name:      "different sub-domain is rejected by exact entry",
			requested: "https://evil.example.com/callback",
		},
		{
			name:      "unrelated host is rejected",
			requested: "https://evil.com/callback",
		},
		{
			name:      "explicit wildcard matches its sub-domain only",
			requested: "https://app.example.com/wildcard",
			matched:   true,
			matchedBy: "https://*.example.com/wildcard",
		},
		{
			name:      "wildcard does not match the bare registrable domain",
			requested: "https://example.com/wildcard",
		},
		{
			name:      "wildcard does not cross label boundaries",
			requested: "https://evil.com/wildcard",
		},
		{
			name:      "wildcard does not match a different path",
			requested: "https://app.example.com/other",
		},
		{
			name:      "wildcard matches exactly one sub-domain label",
			requested: "https://a.b.example.com/wildcard",
		},
		{
			name:      "wildcard query is matched literally",
			requested: "https://app.example.com/query?foo=bar",
			matched:   true,
			matchedBy: "https://*.example.com/query?foo=bar",
		},
		{
			name:      "question mark in a query is not a glob wildcard",
			requested: "https://app.example.com/queryXfoo=bar",
		},
		{
			name:      "braces in a path are matched literally",
			requested: "https://app.example.com/choices/{one}",
			matched:   true,
			matchedBy: "https://*.example.com/choices/{one}",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matchedBy, ok := fosite.MatchRedirectURI(tc.requested, registered)
			assert.Equal(t, tc.matched, ok)
			if tc.matched {
				assert.Equal(t, tc.matchedBy, matchedBy)
			}
		})
	}
}

func TestMatchRedirectURIWithClientRedirectURIsWildcard(t *testing.T) {
	client := &fosite.DefaultClient{
		RedirectURIs: []string{
			"https://example.com/callback",
			"https://*.example.com/wildcard",
		},
	}

	for _, tc := range []struct {
		name      string
		requested string
		isError   bool
		expected  string
	}{
		{name: "exact match", requested: "https://example.com/callback", expected: "https://example.com/callback"},
		{name: "suffix attack", requested: "https://example.com/callback/evil", isError: true},
		{name: "sub-domain attack against exact entry", requested: "https://evil.example.com/callback", isError: true},
		{name: "configured wildcard sub-domain", requested: "https://app.example.com/wildcard", expected: "https://*.example.com/wildcard"},
		{name: "wildcard label boundary attack", requested: "https://evilexample.com/wildcard", isError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			redirect, err := fosite.MatchRedirectURIWithClientRedirectURIs(tc.requested, client)
			if tc.isError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expected, redirect.String())
		})
	}
}

func TestRedirectURIAuditEvents(t *testing.T) {
	ctx := context.Background()
	client := &fosite.DefaultClient{
		ID:           "audit-client",
		RedirectURIs: []string{"https://example.com/callback", "https://*.example.com/wildcard"},
		Scopes:       []string{"openid"},
	}

	for _, tc := range []struct {
		name      string
		requested string
		allowed   bool
		wildcard  bool
		matched   string
	}{
		{name: "exact match is audited", requested: "https://example.com/callback", allowed: true, matched: "https://example.com/callback"},
		{name: "suffix attack is audited and rejected", requested: "https://example.com/callback/evil"},
		{name: "sub-domain attack is audited and rejected", requested: "https://evil.example.com/callback"},
		{name: "wildcard match is audited as wildcard", requested: "https://app.example.com/wildcard", allowed: true, wildcard: true, matched: "https://*.example.com/wildcard"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			store := internal.NewMockStorage(ctrl)
			clientManager := internal.NewMockClientManager(ctrl)
			store.EXPECT().FositeClientManager().Return(clientManager).AnyTimes()
			clientManager.EXPECT().GetClient(gomock.Any(), "audit-client").Return(client, nil).AnyTimes()

			var events []fosite.RedirectURIAuditEvent
			f := fosite.NewOAuth2Provider(store, &fosite.Config{
				ScopeStrategy: fosite.ExactScopeStrategy,
				RedirectURIAuditLogger: func(_ context.Context, event fosite.RedirectURIAuditEvent) {
					events = append(events, event)
				},
			})

			form := url.Values{
				"client_id":     {"audit-client"},
				"redirect_uri":  {tc.requested},
				"response_type": {"code"},
				"state":         {"strong-state"},
				"scope":         {"openid"},
			}
			req := httptest.NewRequest(http.MethodPost, "/authorize", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			_, err := f.NewAuthorizeRequest(ctx, req)
			if tc.allowed {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			require.Len(t, events, 1)
			assert.Equal(t, "audit-client", events[0].ClientID)
			assert.Equal(t, tc.requested, events[0].Requested)
			assert.Equal(t, tc.allowed, events[0].Allowed)
			assert.Equal(t, tc.wildcard, events[0].Wildcard)
			assert.Equal(t, tc.matched, events[0].Matched)
		})
	}
}
