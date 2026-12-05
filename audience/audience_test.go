// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package audience_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/audience"
)

const (
	audA = "https://service-a.example/"
	audB = "https://service-b.example/"
	audC = "https://service-c.example/"
)

func TestTokenKeyIsStableFingerprint(t *testing.T) {
	t.Parallel()

	assert.Len(t, audience.TokenKey("ory_at_abc"), 64)
	assert.Equal(t, audience.TokenKey("ory_at_abc"), audience.TokenKey("ory_at_abc"))
	assert.NotEqual(t, audience.TokenKey("ory_at_abc"), audience.TokenKey("ory_at_def"))
}

// TestConvergeBoundaries covers the four boundary classes called out by the
// task: empty audience, wildcard audience, multi-audience tokens and the
// cross-service (A token at B) out-of-bounds rejection.
func TestConvergeBoundaries(t *testing.T) {
	t.Parallel()

	t.Run("empty audience fails closed", func(t *testing.T) {
		t.Parallel()

		for name, allowed := range map[string][]string{
			"nil":          nil,
			"empty slice":  {},
			"blank values": {"   ", ""},
		} {
			t.Run(name, func(t *testing.T) {
				result := audience.Converge(allowed, []string{audB})

				assert.False(t, result.Permitted)
				assert.Equal(t, audience.ReasonEmptyAllowed, result.Reason)
				assert.Empty(t, result.Matched)
				assert.ErrorIs(t, result.Error(), audience.ErrEmptyAllowedAudience)

				_, err := audience.Verify(allowed, []string{audB})
				assert.ErrorIs(t, err, audience.ErrEmptyAllowedAudience)
			})
		}
	})

	t.Run("wildcard audience converges with any requester", func(t *testing.T) {
		t.Parallel()

		result := audience.Converge([]string{audience.Wildcard}, []string{audB})

		assert.True(t, result.Permitted)
		assert.Equal(t, audience.ReasonOK, result.Reason)
		assert.True(t, result.Wildcard)
		assert.Equal(t, []string{audB}, result.Matched)
		assert.NoError(t, result.Error())

		// Wildcard may coexist with explicit grants.
		mixed := audience.Converge([]string{audA, audience.Wildcard}, []string{audC})
		assert.True(t, mixed.Permitted)
		assert.True(t, mixed.Wildcard)
		assert.Equal(t, []string{audC}, mixed.Matched)
	})

	t.Run("glob wildcard pattern matches full audience string", func(t *testing.T) {
		t.Parallel()

		result := audience.Converge(
			[]string{"https://*.example.com"},
			[]string{"https://b.example.com"},
		)
		assert.True(t, result.Permitted)
		assert.Equal(t, []string{"https://b.example.com"}, result.Matched)

		denied := audience.Converge(
			[]string{"https://*.example.com"},
			[]string{"https://b.other.example.org"},
		)
		assert.False(t, denied.Permitted)
		assert.Equal(t, audience.ReasonOutOfBounds, denied.Reason)
	})

	t.Run("multi audience token intersects actual requester", func(t *testing.T) {
		t.Parallel()

		allowed := []string{audA, audB, audC}

		t.Run("requester matches one declared audience", func(t *testing.T) {
			result := audience.Converge(allowed, []string{audB})
			assert.True(t, result.Permitted)
			assert.Equal(t, audience.ReasonOK, result.Reason)
			assert.Equal(t, []string{audB}, result.Matched)
		})

		t.Run("requester set intersects with one of several", func(t *testing.T) {
			result := audience.Converge(allowed, []string{audB, "https://evil.example/"})
			assert.True(t, result.Permitted)
			assert.Equal(t, []string{audB}, result.Matched)
		})

		t.Run("token declaring both A and B is usable at B", func(t *testing.T) {
			result := audience.Converge([]string{audA, audB}, []string{audB})
			assert.True(t, result.Permitted)
			assert.Equal(t, []string{audB}, result.Matched)
		})
	})

	t.Run("A service token is rejected at B service", func(t *testing.T) {
		t.Parallel()

		// The headline attack: a token minted with audience A is presented to
		// resource server B. The intersection is empty and the check rejects.
		result := audience.Converge([]string{audA}, []string{audB})

		assert.False(t, result.Permitted)
		assert.False(t, result.Wildcard)
		assert.Empty(t, result.Matched)
		assert.Equal(t, audience.ReasonOutOfBounds, result.Reason)
		assert.ErrorIs(t, result.Error(), audience.ErrOutOfBounds)

		_, err := audience.Verify([]string{audA}, []string{audB})
		assert.ErrorIs(t, err, audience.ErrOutOfBounds)
	})

	t.Run("empty requester fails closed", func(t *testing.T) {
		t.Parallel()

		for name, requesters := range map[string][]string{
			"nil":         nil,
			"empty slice": {},
			"blank":       {"  "},
		} {
			t.Run(name, func(t *testing.T) {
				result := audience.Converge([]string{audA}, requesters)
				assert.False(t, result.Permitted)
				assert.Equal(t, audience.ReasonEmptyRequester, result.Reason)
				assert.ErrorIs(t, result.Error(), audience.ErrEmptyRequester)
			})
		}
	})

	t.Run("normalization trims and de-duplicates", func(t *testing.T) {
		t.Parallel()

		result := audience.Converge(
			[]string{" " + audA + " ", audA, audB, ""},
			[]string{audA, audA, " " + audA + " "},
		)
		assert.True(t, result.Permitted)
		assert.Equal(t, []string{audA, audB}, result.Allowed)
		assert.Equal(t, []string{audA}, result.Requester)
		assert.Equal(t, []string{audA}, result.Matched)
	})
}

func TestResolveRequester(t *testing.T) {
	t.Parallel()

	t.Run("repeated audience form values", func(t *testing.T) {
		t.Parallel()
		form := url.Values{}
		form.Add("token", "t")
		form.Add("audience", audA)
		form.Add("audience", audB)
		req := newFormRequest(t, form)

		requester := audience.ResolveRequester(req)
		assert.Equal(t, []string{audA, audB}, requester.Audiences)
	})

	t.Run("single space delimited audience value", func(t *testing.T) {
		t.Parallel()
		form := url.Values{"audience": {audA + " " + audB}}
		req := newFormRequest(t, form)
		assert.Equal(t, []string{audA, audB}, audience.ResolveRequester(req).Audiences)
	})

	t.Run("aud alias and resource indicators", func(t *testing.T) {
		t.Parallel()
		form := url.Values{}
		form.Set("aud", audA)
		form.Add("resource", audB)
		form.Add("resource", audC)
		req := newFormRequest(t, form)
		assert.Equal(t, []string{audA, audB, audC}, audience.ResolveRequester(req).Audiences)
	})

	t.Run("audience and resource server headers", func(t *testing.T) {
		t.Parallel()
		req, err := http.NewRequest(http.MethodPost, "/admin/oauth2/introspect", nil)
		require.NoError(t, err)
		req.Header.Set(audience.HeaderAudience, audA+", "+audB)
		req.Header.Set(audience.HeaderResourceServer, audC)
		req.Header.Add(audience.HeaderResource, "https://header-resource.example/")

		assert.Equal(t,
			[]string{audA, audB, audC, "https://header-resource.example/"},
			audience.ResolveRequester(req).Audiences,
		)
	})

	t.Run("no identity yields empty requester", func(t *testing.T) {
		t.Parallel()
		req := newFormRequest(t, url.Values{"token": {"t"}})
		assert.Empty(t, audience.ResolveRequester(req).Audiences)
		assert.Empty(t, audience.ResolveRequester(nil).Audiences)
	})
}

func newFormRequest(t *testing.T, form url.Values) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "/admin/oauth2/introspect", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}
