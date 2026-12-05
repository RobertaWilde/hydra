// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	goauth2 "golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/ory/hydra/v2/audience"
	hc "github.com/ory/hydra/v2/client"
	"github.com/ory/hydra/v2/driver"
	"github.com/ory/hydra/v2/driver/config"
	"github.com/ory/hydra/v2/internal/testhelpers"
	"github.com/ory/x/configx"
)

const (
	httpAudA = "https://service-a.example/"
	httpAudB = "https://service-b.example/"
	httpAudC = "https://service-c.example/"
)

// introspectWithRequester calls the admin introspection endpoint while
// identifying the actual requesting resource server through the supported
// audience parameters and headers.
func introspectWithRequester(t *testing.T, token string, adminTS *httptest.Server, form url.Values, headers http.Header) (int, gjson.Result) {
	t.Helper()

	if form == nil {
		form = url.Values{}
	}
	form.Set("token", token)

	req, err := http.NewRequest(http.MethodPost, adminTS.URL+"/admin/oauth2/introspect", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for key, values := range headers {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}

	res, err := adminTS.Client().Do(req)
	require.NoError(t, err)
	defer res.Body.Close() //nolint:errcheck

	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return res.StatusCode, gjson.ParseBytes(body)
}

func gjsonStringArray(result gjson.Result, path string) []string {
	array := result.Get(path).Array()
	values := make([]string, 0, len(array))
	for _, item := range array {
		values = append(values, item.String())
	}
	return values
}

// TestAudienceConvergenceHTTP verifies the full product path: the token
// endpoint declares the granted audience set in the convergence table and
// the introspection endpoint intersects it with the actual requester. It
// reproduces the reported vulnerability (a service-A token accepted by
// service B) and asserts the out-of-bounds rejection.
func TestAudienceConvergenceHTTP(t *testing.T) {
	ctx := context.Background()
	reg := testhelpers.NewRegistryMemory(t,
		driver.WithConfigOptions(configx.WithValue(config.KeyAccessTokenStrategy, "opaque")),
	)
	public, admin := testhelpers.NewOAuth2Server(ctx, t, reg)

	createClient := func(t *testing.T, audiences []string) (*hc.Client, clientcredentials.Config) {
		t.Helper()
		client := &hc.Client{
			Secret:        uuid.Must(uuid.NewV4()).String(),
			RedirectURIs:  []string{public.URL + "/callback"},
			ResponseTypes: []string{"token"},
			GrantTypes:    []string{"client_credentials"},
			Scope:         "foobar",
			Audience:      audiences,
		}
		unhashedSecret := client.Secret
		require.NoError(t, reg.ClientManager().CreateClient(ctx, client))

		conf := clientcredentials.Config{
			ClientID:       client.GetID(),
			ClientSecret:   unhashedSecret,
			TokenURL:       reg.Config().OAuth2TokenURL(ctx).String(),
			Scopes:         []string{"foobar"},
			AuthStyle:      goauth2.AuthStyleInHeader,
			EndpointParams: url.Values{},
		}
		return client, conf
	}

	getToken := func(t *testing.T, conf clientcredentials.Config, requestedAudiences ...string) string {
		t.Helper()
		for _, aud := range requestedAudiences {
			conf.EndpointParams.Add("audience", aud)
		}
		token, err := conf.Token(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, token.AccessToken)
		return token.AccessToken
	}

	t.Run("service A token is rejected at service B via form audience", func(t *testing.T) {
		_, conf := createClient(t, []string{httpAudA})
		token := getToken(t, conf, httpAudA)

		status, result := introspectWithRequester(t, token, admin,
			url.Values{"audience": {httpAudA}}, nil)
		require.Equal(t, http.StatusOK, status)
		assert.True(t, result.Get("active").Bool(), "A requester should converge: %s", result.Raw)
		assert.True(t, result.Get("ext.audience_convergence.permitted").Bool(), result.Raw)
		assert.Equal(t, "ok", result.Get("ext.audience_convergence.reason").String())
		assert.Equal(t, []string{httpAudA}, gjsonStringArray(result, "ext.audience_convergence.matched_audiences"))

		status, result = introspectWithRequester(t, token, admin,
			url.Values{"audience": {httpAudB}}, nil)
		require.Equal(t, http.StatusOK, status)
		assert.False(t, result.Get("active").Bool(), "A token must not be active for B: %s", result.Raw)
	})

	t.Run("service B identity via header and resource parameter is rejected", func(t *testing.T) {
		_, conf := createClient(t, []string{httpAudA})
		token := getToken(t, conf, httpAudA)

		_, result := introspectWithRequester(t, token, admin, nil,
			http.Header{audience.HeaderAudience: {httpAudB}})
		assert.False(t, result.Get("active").Bool(), "X-Audience B must be rejected: %s", result.Raw)

		_, result = introspectWithRequester(t, token, admin,
			url.Values{"resource": {httpAudB}}, nil)
		assert.False(t, result.Get("active").Bool(), "resource indicator B must be rejected: %s", result.Raw)

		// The same header mechanism accepts the legitimate A requester.
		_, result = introspectWithRequester(t, token, admin, nil,
			http.Header{audience.HeaderResourceServer: {httpAudA}})
		assert.True(t, result.Get("active").Bool(), "X-Resource-Server A should converge: %s", result.Raw)
	})

	t.Run("legacy introspection without requester identity stays active", func(t *testing.T) {
		_, conf := createClient(t, []string{httpAudA})
		token := getToken(t, conf, httpAudA)

		result := testhelpers.IntrospectToken(t, token, admin)
		assert.True(t, result.Get("active").Bool(), result.Raw)
		assert.Empty(t, result.Get("ext.audience_convergence").Raw)
		assert.Equal(t, []string{httpAudA}, gjsonStringArray(result, "aud"))
	})

	t.Run("multi audience token converges for each declared service", func(t *testing.T) {
		_, conf := createClient(t, []string{httpAudA, httpAudB})
		token := getToken(t, conf, httpAudA, httpAudB)

		_, result := introspectWithRequester(t, token, admin,
			url.Values{"audience": {httpAudB}}, nil)
		assert.True(t, result.Get("active").Bool(), result.Raw)
		assert.Equal(t, []string{httpAudB}, gjsonStringArray(result, "ext.audience_convergence.matched_audiences"))

		_, result = introspectWithRequester(t, token, admin,
			url.Values{"audience": {httpAudC}}, nil)
		assert.False(t, result.Get("active").Bool(), "C is not among the token audiences: %s", result.Raw)
	})

	t.Run("empty audience token fails closed for identified requester", func(t *testing.T) {
		_, conf := createClient(t, nil)
		token := getToken(t, conf)

		// No audience was declared at issuance: an identified B caller cannot
		// converge and is rejected (fail-closed).
		_, result := introspectWithRequester(t, token, admin,
			url.Values{"audience": {httpAudB}}, nil)
		assert.False(t, result.Get("active").Bool(), "empty allowed set must deny B: %s", result.Raw)

		// The legacy path without requester identity preserves RFC 7662 behavior.
		legacy := testhelpers.IntrospectToken(t, token, admin)
		assert.True(t, legacy.Get("active").Bool(), legacy.Raw)
	})

	t.Run("concurrent audience modification changes verdict through introspection", func(t *testing.T) {
		_, conf := createClient(t, []string{httpAudA})
		token := getToken(t, conf, httpAudA)
		key := audience.TokenKey(token)
		table := reg.AudienceConvergenceTable()

		_, result := introspectWithRequester(t, token, admin,
			url.Values{"audience": {httpAudA}}, nil)
		assert.True(t, result.Get("active").Bool(), result.Raw)

		// An operator concurrently changes the token's allowed audience set.
		_, err := table.UpdateAudiences(key, []string{httpAudB})
		require.NoError(t, err)

		_, result = introspectWithRequester(t, token, admin,
			url.Values{"audience": {httpAudA}}, nil)
		assert.False(t, result.Get("active").Bool(), "A must be revoked after modification: %s", result.Raw)

		_, result = introspectWithRequester(t, token, admin,
			url.Values{"audience": {httpAudB}}, nil)
		assert.True(t, result.Get("active").Bool(), "B must be allowed after modification: %s", result.Raw)
	})
}
