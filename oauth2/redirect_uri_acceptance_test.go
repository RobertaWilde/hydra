// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/client"
	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/internal/testhelpers"
)

// TestRedirectURIExactMatchingAcceptance drives the authorization request
// through the wired fosite provider and verifies the three attack classes:
// only the exact callback passes, a suffix on the callback is rejected, and a
// different sub-domain is rejected. Wildcards only pass when explicitly
// registered.
func TestRedirectURIExactMatchingAcceptance(t *testing.T) {
	ctx := context.Background()
	reg := testhelpers.NewRegistryMemory(t, driver.WithConfigOptions())

	exactCallback := "https://example.com/callback"
	wildcardCallback := "https://*.example.com/wildcard"
	require.NoError(t, reg.ClientManager().CreateClient(ctx, &client.Client{
		ID:            "redirect-acceptance-client",
		Secret:        "secret-secret",
		RedirectURIs:  []string{exactCallback, wildcardCallback},
		ResponseTypes: []string{"code"},
		GrantTypes:    []string{"authorization_code"},
		Scope:         "openid",
	}))

	authorize := func(redirectURI string) error {
		form := url.Values{
			"client_id":     {"redirect-acceptance-client"},
			"redirect_uri":  {redirectURI},
			"response_type": {"code"},
			"state":         {"strong-state-value"},
			"scope":         {"openid"},
		}
		req := httptest.NewRequest(http.MethodGet, "/oauth2/auth?"+form.Encode(), nil)
		_, err := reg.OAuth2Provider().NewAuthorizeRequest(ctx, req)
		return err
	}

	require.NoError(t, authorize(exactCallback), "the exact registered callback must pass")
	require.Error(t, authorize("https://example.com/callback/attacker"), "an appended suffix must not pass")
	require.Error(t, authorize("https://evil.example.com/callback"), "a different sub-domain must not pass against the exact entry")
	require.Error(t, authorize("https://example.com/callbackevil"), "an appended path segment must not pass")

	require.NoError(t, authorize("https://app.example.com/wildcard"), "an explicitly configured bounded wildcard must pass")
	require.Error(t, authorize("https://app.example.com/other"), "the wildcard must not relax the path")
	require.Error(t, authorize("https://evilexample.com/wildcard"), "the wildcard must not cross DNS label boundaries")
}
