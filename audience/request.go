// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package audience

import (
	"net/http"
	"net/url"
	"strings"
)

// Request parameter and header names accepted when a resource server
// identifies itself to the introspection endpoint.
const (
	// FormAudience is the primary parameter: repeated "audience" values (or a
	// single space-delimited value) carry the resource server's audience IDs.
	FormAudience = "audience"
	// FormAud is the compact JWT-style alias for FormAudience.
	FormAud = "aud"
	// FormResource is the RFC 8707 resource indicator parameter; a resource
	// server may assert its own resource URI here.
	FormResource = "resource"
	// HeaderAudience carries the same identity for header-only callers.
	HeaderAudience = "X-Audience"
	// HeaderResourceServer identifies the calling resource server by URI/name.
	HeaderResourceServer = "X-Resource-Server"
	// HeaderResource is an RFC 8707-style header companion.
	HeaderResource = "X-Resource"
)

// Requester is the identity of the actual party calling introspection (the
// resource server that wants to use the token).
type Requester struct {
	// Audiences is the normalized set of audience/resource identifiers the
	// requesting resource server asserts for itself.
	Audiences []string
}

// ResolveRequester extracts the actual requester's audience identities from
// an introspection HTTP request. Empty result means the caller did not
// identify itself; enforcement wiring treats that as the legacy,
// non-converged introspection path unless strict mode is enabled.
func ResolveRequester(r *http.Request) Requester {
	if r == nil {
		return Requester{}
	}

	values := r.PostForm
	if len(values) == 0 {
		// The introspection handler normally calls ParseMultipartForm first;
		// fall back to ParseForm for callers that use this helper directly.
		_ = r.ParseForm()
		values = r.Form
	}

	var raw []string
	raw = append(raw, AudiencesFromValues(values, FormAudience)...)
	raw = append(raw, AudiencesFromValues(values, FormAud)...)
	raw = append(raw, singleValues(values[FormResource])...)

	for _, header := range r.Header.Values(HeaderAudience) {
		raw = append(raw, splitCSV(header)...)
	}
	for _, header := range r.Header.Values(HeaderResourceServer) {
		raw = append(raw, strings.TrimSpace(header))
	}
	for _, header := range r.Header.Values(HeaderResource) {
		raw = append(raw, splitCSV(header)...)
	}

	return Requester{Audiences: NormalizeAudiences(raw)}
}

// AudiencesFromValues reads a audience parameter with the same encoding
// rules as OAuth2 audience parameters: a repeated key yields one value per
// occurrence; a single occurrence may be space-delimited.
func AudiencesFromValues(values url.Values, key string) []string {
	items := values[key]
	if len(items) == 0 {
		return nil
	}
	if len(items) > 1 {
		return NormalizeAudiences(items)
	}
	return NormalizeAudiences(strings.Fields(items[0]))
}

func singleValues(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func splitCSV(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
