// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package audience

import (
	"sync"
	"time"
)

// Binding is one row of the convergence table: it binds a token key to the
// audience set the token is allowed to be used by. The actual requester is
// not stored on the row; it is supplied at introspection and joined with the
// row's allowed set via [Converge].
type Binding struct {
	// TokenKey is the SHA-256 fingerprint of the raw token.
	TokenKey string
	// ClientID is the OAuth2 client that minted the token (issuing party).
	ClientID string
	// AllowedAudiences is the normalized, declared allowed-audience set.
	AllowedAudiences []string
	// Version is the monotonically increasing revision of the row.
	Version uint64
	// DeclaredAt is when the token audience was first declared at issuance.
	DeclaredAt time.Time
	// UpdatedAt is when the allowed set was last concurrently modified.
	UpdatedAt time.Time
}

// Table is the「令牌 - 允许受众集」convergence ledger. It is safe for
// concurrent use. Rows are published as immutable snapshots: updates replace
// the map entry with a new [Binding] revision, so a check that acquired a row
// never observes a half-modified audience set.
type Table struct {
	mu      sync.RWMutex
	records map[string]*Binding
}

// NewTable creates an empty convergence table.
func NewTable() *Table {
	return &Table{records: make(map[string]*Binding)}
}

// Declare records the issuance-time audience declaration for a token. A fresh
// token key is used for every minted token, so Declare normally inserts a
// version-1 row; re-declaring an existing key replaces the row and resets its
// revision to one (the issuance declaration is the authoritative birth record).
func (t *Table) Declare(tokenKey string, allowedAudiences []string, clientID string) *Binding {
	now := time.Now().UTC()
	binding := &Binding{
		TokenKey:         tokenKey,
		ClientID:         clientID,
		AllowedAudiences: NormalizeAudiences(allowedAudiences),
		Version:          1,
		DeclaredAt:       now,
		UpdatedAt:        now,
	}

	t.mu.Lock()
	t.records[tokenKey] = binding
	t.mu.Unlock()

	return cloneBinding(binding)
}

// UpdateAudiences atomically replaces the allowed-audience set of an existing
// row with a new revision. It is the entry point for concurrent audience
// modification (e.g. an operator revoking/expanding a service audience). The
// previous row remains unchanged for in-flight checks.
func (t *Table) UpdateAudiences(tokenKey string, allowedAudiences []string) (*Binding, error) {
	now := time.Now().UTC()

	t.mu.Lock()
	previous, ok := t.records[tokenKey]
	if !ok {
		t.mu.Unlock()
		return nil, ErrTokenNotDeclared
	}
	updated := &Binding{
		TokenKey:         previous.TokenKey,
		ClientID:         previous.ClientID,
		AllowedAudiences: NormalizeAudiences(allowedAudiences),
		Version:          previous.Version + 1,
		DeclaredAt:       previous.DeclaredAt,
		UpdatedAt:        now,
	}
	t.records[tokenKey] = updated
	t.mu.Unlock()

	return cloneBinding(updated), nil
}

// Get returns a copy of the binding for tokenKey. It returns false when no
// declaration exists.
func (t *Table) Get(tokenKey string) (Binding, bool) {
	t.mu.RLock()
	binding, ok := t.records[tokenKey]
	t.mu.RUnlock()
	if !ok {
		return Binding{}, false
	}
	return *cloneBinding(binding), true
}

// Delete removes a token row (for example when a token is revoked).
func (t *Table) Delete(tokenKey string) {
	t.mu.Lock()
	delete(t.records, tokenKey)
	t.mu.Unlock()
}

// Len returns the number of declared token rows.
func (t *Table) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.records)
}

// Check performs the introspection-time convergence: it loads the token's
// allowed set and intersects it with the actual requester's audiences. The
// returned [Result] carries the full three-way relation (token, allowed set,
// actual requester, intersection) and the row revision observed.
func (t *Table) Check(tokenKey string, requesterAudiences []string) Result {
	t.mu.RLock()
	binding, ok := t.records[tokenKey]
	var allowed []string
	var version uint64
	if ok {
		// The stored slice is never mutated after publication: updates build a
		// fresh normalized slice and a fresh Binding. Reading it after release
		// of the read lock is therefore safe.
		allowed = binding.AllowedAudiences
		version = binding.Version
	}
	t.mu.RUnlock()

	if !ok {
		result := Converge(nil, requesterAudiences)
		result.TokenKey = tokenKey
		result.Reason = ReasonTokenNotDeclared
		return result
	}

	result := Converge(allowed, requesterAudiences)
	result.TokenKey = tokenKey
	result.Version = version
	return result
}

func cloneBinding(binding *Binding) *Binding {
	clone := *binding
	if binding.AllowedAudiences != nil {
		clone.AllowedAudiences = append([]string(nil), binding.AllowedAudiences...)
	}
	return &clone
}
