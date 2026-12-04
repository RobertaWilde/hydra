// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	hydra "github.com/ory/hydra-client-go/v2"
	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/internal"
	"github.com/ory/hydra/v2/internal/testhelpers"
	"github.com/ory/hydra/v2/oauth2"
	"github.com/ory/hydra/v2/x"
	"github.com/ory/x/configx"
	"github.com/ory/x/httprouterx"
)

func TestIntrospectionCacheRevocationIsImmediatelyVisible(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	reg := testhelpers.NewRegistryMemory(t, driver.WithConfigOptions(configx.WithValues(map[string]any{
		config.KeyScopeStrategy: "wildcard",
		config.KeyIssuerURL:     "https://issuer.example",
	})))
	testhelpers.MustEnsureRegistryKeys(t, reg, x.OpenIDConnectKeyName)
	internal.AddFositeExamples(t, reg)

	tokens := Tokens(reg.OAuth2ProviderConfig(), 2)
	createToken := func(t *testing.T, signature, generation string) {
		t.Helper()
		ar := fosite.NewAccessRequest(oauth2.NewTestSession(t, "alice"))
		ar.SetID(generation)
		ar.RequestedAt = time.Now().UTC().Round(time.Second)
		ar.Client = &fosite.DefaultClient{ID: "my-client"}
		ar.GrantedScope = fosite.Arguments{"read"}
		ar.Session.SetExpiresAt(fosite.AccessToken, time.Now().Add(time.Hour))
		require.NoError(t, reg.OAuth2Storage().CreateAccessTokenSession(ctx, signature, ar))
	}
	createToken(t, tokens[0].sig, "token-generation-to-revoke")
	createToken(t, tokens[1].sig, "token-generation-to-revoke-via-endpoint")

	handler := oauth2.NewHandler(reg)
	router := httprouterx.NewRouterAdminWithPrefix()
	handler.SetPublicRoutes(router.ToPublic(), func(h http.Handler) http.Handler { return h })
	handler.SetAdminRoutes(router)
	server := httptest.NewServer(router)
	defer server.Close()

	client := hydra.NewAPIClient(hydra.NewConfiguration())
	client.GetConfig().Servers = hydra.ServerConfigurations{{URL: server.URL}}

	introspect := func(t *testing.T, token string) *hydra.IntrospectedOAuth2Token {
		t.Helper()
		result, _, err := client.OAuth2API.IntrospectOAuth2Token(ctx).Token(token).Execute()
		require.NoError(t, err)
		return result
	}

	first := introspect(t, tokens[0].tok)
	require.True(t, first.Active)
	second := introspect(t, tokens[0].tok)
	require.True(t, second.Active, "the second introspection must be served from cache")

	require.NoError(t, reg.OAuth2Storage().RevokeAccessToken(ctx, "token-generation-to-revoke"))

	revoked := introspect(t, tokens[0].tok)
	assert.False(t, revoked.Active, "revocation must be visible to the very next introspection")

	require.True(t, introspect(t, tokens[1].tok).Active)
	_, err := client.OAuth2API.RevokeOAuth2Token(
		context.WithValue(ctx, hydra.ContextBasicAuth, hydra.BasicAuth{UserName: "my-client", Password: "foobar"}),
	).Token(tokens[1].tok).Execute()
	require.NoError(t, err)
	assert.False(t, introspect(t, tokens[1].tok).Active, "the revocation endpoint must also invalidate the cache")
}
