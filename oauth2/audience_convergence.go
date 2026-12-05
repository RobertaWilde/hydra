// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"net/http"

	"github.com/pkg/errors"

	"github.com/ory/hydra/v2/audience"
	"github.com/ory/hydra/v2/fosite"
)

// audienceConvergenceRegistry is implemented by the shared server registry
// (*driver.RegistrySQL). The public token router and the admin introspection
// router each construct their own [Handler], so the convergence ledger must
// live on the registry to be shared between issuance and introspection.
type audienceConvergenceRegistry interface {
	AudienceConvergenceTable() *audience.Table
}

// audienceConvergenceTable returns the registry-shared convergence table when
// available, falling back to the handler-local table for directly constructed
// handlers in unit tests.
func (h *Handler) audienceConvergenceTable() *audience.Table {
	if provider, ok := h.r.(audienceConvergenceRegistry); ok {
		if table := provider.AudienceConvergenceTable(); table != nil {
			return table
		}
	}
	if h.audienceTable == nil {
		h.audienceTable = audience.NewTable()
	}
	return h.audienceTable
}

// declareTokenAudience records the issuance-time audience declaration in the
// convergence table: the minted token key is bound to the set of audiences
// granted to it. It is called immediately after the access token response is
// created and before it is written to the client.
func (h *Handler) declareTokenAudience(accessToken string, requester fosite.AccessRequester) {
	if accessToken == "" || requester == nil {
		return
	}
	clientID := ""
	if requester.GetClient() != nil {
		clientID = requester.GetClient().GetID()
	}
	h.audienceConvergenceTable().Declare(
		audience.TokenKey(accessToken),
		requester.GetGrantedAudience(),
		clientID,
	)
}

// enforceAudienceConvergence performs the introspection-time comparison: it
// resolves the actual requesting resource server from the request, loads the
// token's declared allowed audience set from the convergence table and
// computes the intersection.
//
// When the request does not identify its requester audience, the historical
// introspection behavior is preserved and no enforcement is performed (the
// returned result is nil). Callers that assert their own audience via the
// audience/aud/resource parameters or the X-Audience/X-Resource-Server
// headers are strictly converged: an empty declared set, a wildcard-free miss
// or an empty intersection yields an [fosite.ErrInactiveToken], which the
// introspection writer renders as RFC 7662 `{"active":false}` with HTTP 200.
//
// The table is in-memory; if a token has no row (e.g. process restart or a
// token minted before this feature), the audience set persisted with the
// fosite access request is used as the declared set so enforcement still
// applies.
func (h *Handler) enforceAudienceConvergence(r *http.Request, presentedToken string, requester fosite.AccessRequester) (*audience.Result, error) {
	requesterIdentity := audience.ResolveRequester(r)
	if len(requesterIdentity.Audiences) == 0 {
		return nil, nil
	}

	tokenKey := audience.TokenKey(presentedToken)
	result := h.audienceConvergenceTable().Check(tokenKey, requesterIdentity.Audiences)

	if result.Reason == audience.ReasonTokenNotDeclared && requester != nil {
		result = audience.Converge(requester.GetGrantedAudience(), requesterIdentity.Audiences)
		result.TokenKey = tokenKey
	}

	if result.Permitted {
		return &result, nil
	}

	denied := fosite.ErrInactiveToken.
		WithHint("Token audience convergence rejected the introspection request: the requesting resource server is not in the token's allowed audience set.").
		WithDebugf(
			"convergence reason=%s token_key=%s allowed_audiences=%v requester_audiences=%v matched=%v",
			result.Reason,
			result.TokenKey,
			result.Allowed,
			result.Requester,
			result.Matched,
		)
	return &result, errors.WithStack(denied)
}

// convergenceExtra converts a [audience.Result] into the response `ext`
// payload so the computed intersection is observable to resource servers and
// operators.
func convergenceExtra(result *audience.Result) map[string]interface{} {
	if result == nil {
		return nil
	}
	return map[string]interface{}{
		"token_key":           result.TokenKey,
		"allowed_audiences":   result.Allowed,
		"requester_audiences": result.Requester,
		"matched_audiences":   result.Matched,
		"wildcard":            result.Wildcard,
		"version":             result.Version,
		"permitted":           result.Permitted,
		"reason":              string(result.Reason),
	}
}

// introspectionExtra returns the session extra claims augmented with the
// convergence result when a check ran. The base map is copied so the stored
// session is never mutated by introspection response rendering.
func introspectionExtra(base map[string]interface{}, result *audience.Result) map[string]interface{} {
	if result == nil {
		return base
	}
	merged := make(map[string]interface{}, len(base)+1)
	for key, value := range base {
		merged[key] = value
	}
	merged["audience_convergence"] = convergenceExtra(result)
	return merged
}
