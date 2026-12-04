// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	hydra "github.com/ory/hydra-client-go/v2"
	"github.com/ory/hydra/v2/client"
	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/fosite/handler/openid"
	"github.com/ory/hydra/v2/fosite/token/jwt"
	"github.com/ory/hydra/v2/internal/testhelpers"
	"github.com/ory/hydra/v2/oauth2"
	"github.com/ory/x/configx"
	"github.com/ory/x/httprouterx"
)

func TestIntrospectionCacheServesRepeatedHandlerRequests(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	op := NewMockOAuth2Provider(ctrl)
	reg := testhelpers.NewRegistryMemory(t, driver.WithConfigOptions(configx.WithValues(map[string]any{
		config.KeyScopeStrategy: "wildcard",
		config.KeyIssuerURL:     "https://issuer.example",
	})), driver.WithOAuth2Provider(op))

	session := &oauth2.Session{
		DefaultSession: &openid.DefaultSession{
			Claims:    &jwt.IDTokenClaims{Subject: "alice"},
			Headers:   new(jwt.Headers),
			Subject:   "alice",
			ExpiresAt: map[fosite.TokenType]time.Time{fosite.AccessToken: time.Now().Add(time.Hour)},
		},
	}
	ar := &fosite.AccessRequest{Request: fosite.Request{
		ID:           "generation",
		RequestedAt:  time.Now(),
		Client:       &client.Client{ID: "client"},
		GrantedScope: fosite.Arguments{"read"},
		Session:      session,
	}}
	op.EXPECT().
		IntrospectToken(gomock.Any(), gomock.Eq("token"), gomock.Any(), gomock.Any(), gomock.Any()).
		Return(fosite.AccessToken, ar, nil).
		Times(1)

	handler := oauth2.NewHandler(reg)
	router := httprouterx.NewRouterAdminWithPrefix()
	handler.SetAdminRoutes(router)
	server := httptest.NewServer(router)
	defer server.Close()

	api := hydra.NewAPIClient(hydra.NewConfiguration())
	api.GetConfig().Servers = hydra.ServerConfigurations{{URL: server.URL}}

	first, _, err := api.OAuth2API.IntrospectOAuth2Token(context.Background()).Token("token").Execute()
	require.NoError(t, err)
	require.True(t, first.Active)
	second, _, err := api.OAuth2API.IntrospectOAuth2Token(context.Background()).Token("token").Execute()
	require.NoError(t, err)
	assert.True(t, second.Active)
	require.NotNil(t, first.Sub)
	require.NotNil(t, second.Sub)
	assert.Equal(t, *first.Sub, *second.Sub)
}
