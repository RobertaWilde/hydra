// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ory/hydra/v2/fosite"
)

const (
	DefaultIntrospectionCacheTTL          = 30 * time.Second
	DefaultIntrospectionCacheMaxEntries   = 1_000_000
	DefaultIntrospectionCacheShardCount   = 64
	DefaultIntrospectionCacheTombstoneTTL = 5 * time.Minute
)

// IntrospectionCacheKey is the complete identity of a cached introspection
// result. In particular, a token fingerprint alone is never sufficient: the
// issuer and the token generation are part of the key so that results can not
// leak across issuers or token generations.
type IntrospectionCacheKey struct {
	Issuer        string
	Generation    string
	TokenHash     [sha256.Size]byte
	TokenTypeHint fosite.TokenType
	Scopes        string
}

// String returns a human-readable representation of the key. The token itself
// is intentionally not part of the representation.
func (k IntrospectionCacheKey) String() string {
	return k.Issuer + "|" + k.Generation + "|" + hex.EncodeToString(k.TokenHash[:]) + "|" + string(k.TokenTypeHint) + "|" + k.Scopes
}

// IntrospectionCache stores successful introspection results in process. It is
// deliberately not a generic key-value cache: invalidation is only possible for
// a complete (issuer, generation) pair, never for an individual token.
type IntrospectionCache interface {
	Key(issuer, generation, token string, tokenTypeHint fosite.TokenType, scopes []string) IntrospectionCacheKey
	GetByKey(ctx context.Context, key IntrospectionCacheKey) (*Introspection, bool)
	PutByKey(ctx context.Context, key IntrospectionCacheKey, result *Introspection, expiresAt time.Time)
	LookupToken(ctx context.Context, issuer, token string, tokenTypeHint fosite.TokenType, scopes []string) (*Introspection, bool)
	StoreToken(ctx context.Context, issuer, generation, token string, tokenTypeHint fosite.TokenType, scopes []string, result *Introspection, expiresAt time.Time)
	InvalidateGeneration(ctx context.Context, issuer, generation string) int
}

type (
	IntrospectionCacheOption func(*introspectionCacheConfig)

	introspectionCacheConfig struct {
		ttl          time.Duration
		maxEntries   int
		shardCount   int
		tombstoneTTL time.Duration
		clock        func() time.Time
	}

	// DefaultIntrospectionCache is the sharded in-process implementation of
	// IntrospectionCache.
	DefaultIntrospectionCache struct {
		config introspectionCacheConfig
		shards []introspectionCacheShard

		// mu serializes writes and generation invalidation. Reads take the
		// read side so a generation invalidation can not complete while a
		// lookup is about to return a pre-revocation value.
		mu            sync.RWMutex
		generations   map[generationKey]*generationRecord
		entryCount    int
		invalidations int
	}

	introspectionCacheShard struct {
		mu      sync.RWMutex
		entries map[IntrospectionCacheKey]introspectionCacheEntry
		lookup  map[tokenLookupKey]generationKey
	}

	introspectionCacheEntry struct {
		result    *Introspection
		expiresAt time.Time
	}

	generationKey struct {
		issuer     string
		generation string
	}

	tokenLookupKey struct {
		issuer    string
		tokenHash [sha256.Size]byte
	}

	generationRecord struct {
		// entries is a reverse index used to remove every cached scope/hint
		// variant belonging to this generation.
		entries        map[IntrospectionCacheKey]tokenLookupKey
		tombstoneUntil time.Time
	}
)

// WithIntrospectionCacheTTL bounds how long an introspection result may be
// served from cache, independently of the token's own expiry.
func WithIntrospectionCacheTTL(ttl time.Duration) IntrospectionCacheOption {
	return func(c *introspectionCacheConfig) {
		if ttl > 0 {
			c.ttl = ttl
		}
	}
}

// WithIntrospectionCacheMaxEntries bounds the number of cached results. A
// non-positive value keeps the default.
func WithIntrospectionCacheMaxEntries(maxEntries int) IntrospectionCacheOption {
	return func(c *introspectionCacheConfig) {
		if maxEntries > 0 {
			c.maxEntries = maxEntries
		}
	}
}

// WithIntrospectionCacheShardCount configures the number of independent
// read/write shards used by the cache.
func WithIntrospectionCacheShardCount(shards int) IntrospectionCacheOption {
	return func(c *introspectionCacheConfig) {
		if shards > 0 {
			c.shardCount = shards
		}
	}
}

// WithIntrospectionCacheClock injects a clock, primarily for deterministic
// expiry tests.
func WithIntrospectionCacheClock(clock func() time.Time) IntrospectionCacheOption {
	return func(c *introspectionCacheConfig) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithIntrospectionCacheTombstoneTTL controls how long a generation tombstone
// prevents a concurrent, stale introspection from repopulating the cache after
// revocation.
func WithIntrospectionCacheTombstoneTTL(ttl time.Duration) IntrospectionCacheOption {
	return func(c *introspectionCacheConfig) {
		if ttl > 0 {
			c.tombstoneTTL = ttl
		}
	}
}

// NewIntrospectionCache creates an in-process introspection result cache.
func NewIntrospectionCache(opts ...IntrospectionCacheOption) *DefaultIntrospectionCache {
	cfg := introspectionCacheConfig{
		ttl:          DefaultIntrospectionCacheTTL,
		maxEntries:   DefaultIntrospectionCacheMaxEntries,
		shardCount:   DefaultIntrospectionCacheShardCount,
		tombstoneTTL: DefaultIntrospectionCacheTombstoneTTL,
		clock:        time.Now,
	}
	for _, opt := range opts {
		opt(&cfg)
	}

	c := &DefaultIntrospectionCache{
		config:      cfg,
		shards:      make([]introspectionCacheShard, cfg.shardCount),
		generations: make(map[generationKey]*generationRecord),
	}
	for i := range c.shards {
		c.shards[i].entries = make(map[IntrospectionCacheKey]introspectionCacheEntry)
		c.shards[i].lookup = make(map[tokenLookupKey]generationKey)
	}
	return c
}

var _ IntrospectionCache = (*DefaultIntrospectionCache)(nil)

func (c *DefaultIntrospectionCache) Key(issuer, generation, token string, tokenTypeHint fosite.TokenType, scopes []string) IntrospectionCacheKey {
	return IntrospectionCacheKey{
		Issuer:        issuer,
		Generation:    generation,
		TokenHash:     tokenHash(token),
		TokenTypeHint: tokenTypeHint,
		Scopes:        scopeKey(scopes),
	}
}

func (c *DefaultIntrospectionCache) GetByKey(ctx context.Context, key IntrospectionCacheKey) (*Introspection, bool) {
	c.mu.RLock()

	shard := c.shardFor(key.TokenHash)
	shard.mu.RLock()
	entry, ok := shard.entries[key]
	shard.mu.RUnlock()
	if !ok {
		c.mu.RUnlock()
		return nil, false
	}

	if !c.config.clock().Before(entry.expiresAt) {
		c.mu.RUnlock()
		c.deleteEntry(key)
		return nil, false
	}

	result := cloneIntrospection(entry.result)
	c.mu.RUnlock()
	return result, true
}

func (c *DefaultIntrospectionCache) PutByKey(ctx context.Context, key IntrospectionCacheKey, result *Introspection, expiresAt time.Time) {
	c.store(key, result, expiresAt)
}

func (c *DefaultIntrospectionCache) LookupToken(ctx context.Context, issuer, token string, tokenTypeHint fosite.TokenType, scopes []string) (*Introspection, bool) {
	c.mu.RLock()

	lookupKey := tokenLookupKey{issuer: issuer, tokenHash: tokenHash(token)}
	shard := c.shardFor(lookupKey.tokenHash)

	shard.mu.RLock()
	generation, ok := shard.lookup[lookupKey]
	if !ok {
		shard.mu.RUnlock()
		c.mu.RUnlock()
		return nil, false
	}
	key := IntrospectionCacheKey{
		Issuer:        issuer,
		Generation:    generation.generation,
		TokenHash:     lookupKey.tokenHash,
		TokenTypeHint: tokenTypeHint,
		Scopes:        scopeKey(scopes),
	}
	entry, ok := shard.entries[key]
	shard.mu.RUnlock()
	if !ok {
		c.mu.RUnlock()
		return nil, false
	}

	if !c.config.clock().Before(entry.expiresAt) {
		c.mu.RUnlock()
		c.deleteEntry(key)
		return nil, false
	}

	result := cloneIntrospection(entry.result)
	c.mu.RUnlock()
	return result, true
}

func (c *DefaultIntrospectionCache) StoreToken(ctx context.Context, issuer, generation, token string, tokenTypeHint fosite.TokenType, scopes []string, result *Introspection, expiresAt time.Time) {
	if generation == "" {
		return
	}
	key := c.Key(issuer, generation, token, tokenTypeHint, scopes)
	lookupKey := tokenLookupKey{issuer: issuer, tokenHash: key.TokenHash}
	c.storeWithLookup(key, lookupKey, result, expiresAt)
}

func (c *DefaultIntrospectionCache) InvalidateGeneration(ctx context.Context, issuer, generation string) int {
	if generation == "" {
		return 0
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	gk := generationKey{issuer: issuer, generation: generation}
	record := c.generations[gk]
	if record == nil {
		record = &generationRecord{entries: make(map[IntrospectionCacheKey]tokenLookupKey)}
		c.generations[gk] = record
	}
	record.tombstoneUntil = c.config.clock().Add(c.config.tombstoneTTL)

	removed := 0
	for key, lookupKey := range record.entries {
		shard := c.shardFor(key.TokenHash)
		shard.mu.Lock()
		if _, ok := shard.entries[key]; ok {
			delete(shard.entries, key)
			removed++
		}
		if current, ok := shard.lookup[lookupKey]; ok && current == gk {
			delete(shard.lookup, lookupKey)
		}
		shard.mu.Unlock()
		delete(record.entries, key)
	}
	c.entryCount -= removed
	if c.entryCount < 0 {
		c.entryCount = 0
	}

	// Keep the tombstone until it expires, but do not retain an empty reverse
	// index for every generation that was ever revoked.
	record.entries = make(map[IntrospectionCacheKey]tokenLookupKey)
	c.invalidations++
	if c.invalidations%1024 == 0 {
		c.evictExpiredTombstonesLocked()
	}
	return removed
}

func (c *DefaultIntrospectionCache) Entries() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entryCount
}

func (c *DefaultIntrospectionCache) deleteEntry(key IntrospectionCacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()

	shard := c.shardFor(key.TokenHash)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	if entry, ok := shard.entries[key]; ok && !c.config.clock().Before(entry.expiresAt) {
		delete(shard.entries, key)
		if record := c.generations[generationKey{issuer: key.Issuer, generation: key.Generation}]; record != nil {
			delete(record.entries, key)
			c.removeLookupIfUnusedLocked(shard, record, key)
		}
		c.entryCount--
		if c.entryCount < 0 {
			c.entryCount = 0
		}
	}
}

func (c *DefaultIntrospectionCache) storeWithLookup(key IntrospectionCacheKey, lookupKey tokenLookupKey, result *Introspection, expiresAt time.Time) {
	if result == nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	gk := generationKey{issuer: key.Issuer, generation: key.Generation}
	record := c.generations[gk]
	now := c.config.clock()
	if record != nil && now.Before(record.tombstoneUntil) {
		// A revocation raced with this introspection. The result may have been
		// read before the revocation committed, so it must not enter the cache.
		return
	}
	if record == nil {
		record = &generationRecord{entries: make(map[IntrospectionCacheKey]tokenLookupKey)}
		c.generations[gk] = record
	}

	maxExpiry := now.Add(c.config.ttl)
	if expiresAt.IsZero() || expiresAt.After(maxExpiry) {
		expiresAt = maxExpiry
	}
	if !now.Before(expiresAt) {
		return
	}

	shard := c.shardFor(key.TokenHash)
	shard.mu.Lock()
	if _, exists := shard.entries[key]; !exists {
		c.entryCount++
	}
	shard.entries[key] = introspectionCacheEntry{
		result:    cloneIntrospection(result),
		expiresAt: expiresAt,
	}
	shard.lookup[lookupKey] = gk
	shard.mu.Unlock()

	record.entries[key] = lookupKey
	c.evictEntriesLocked()
}

func (c *DefaultIntrospectionCache) store(key IntrospectionCacheKey, result *Introspection, expiresAt time.Time) {
	if result == nil || key.Generation == "" {
		return
	}
	lookupKey := tokenLookupKey{issuer: key.Issuer, tokenHash: key.TokenHash}
	c.storeWithLookup(key, lookupKey, result, expiresAt)
}

func (c *DefaultIntrospectionCache) evictEntriesLocked() {
	if c.config.maxEntries <= 0 || c.entryCount <= c.config.maxEntries {
		return
	}

	toEvict := c.entryCount - c.config.maxEntries
	for i := 0; i < len(c.shards) && toEvict > 0; i++ {
		shard := &c.shards[i]
		shard.mu.Lock()
		for key := range shard.entries {
			if toEvict == 0 {
				break
			}
			delete(shard.entries, key)
			c.entryCount--
			toEvict--
			gk := generationKey{issuer: key.Issuer, generation: key.Generation}
			if record := c.generations[gk]; record != nil {
				delete(record.entries, key)
				c.removeLookupIfUnusedLocked(shard, record, key)
			}
		}
		shard.mu.Unlock()
	}
}

func (c *DefaultIntrospectionCache) evictExpiredTombstonesLocked() {
	now := c.config.clock()
	for key, record := range c.generations {
		if len(record.entries) == 0 && !now.Before(record.tombstoneUntil) {
			delete(c.generations, key)
		}
	}
}

func (c *DefaultIntrospectionCache) shardFor(hash [sha256.Size]byte) *introspectionCacheShard {
	// The token hash is already uniformly distributed, so the first bytes are
	// a good shard selector without another hash function.
	return &c.shards[int(hash[0])%len(c.shards)]
}

// removeLookupIfUnusedLocked removes the token index once the last scope/hint
// variant for that token and generation has been removed. The caller must hold
// the shard write lock and the cache write lock.
func (c *DefaultIntrospectionCache) removeLookupIfUnusedLocked(shard *introspectionCacheShard, record *generationRecord, key IntrospectionCacheKey) {
	for other := range record.entries {
		if other.Issuer == key.Issuer && other.TokenHash == key.TokenHash {
			return
		}
	}
	lookupKey := tokenLookupKey{issuer: key.Issuer, tokenHash: key.TokenHash}
	if current, ok := shard.lookup[lookupKey]; ok && current.issuer == key.Issuer && current.generation == key.Generation {
		delete(shard.lookup, lookupKey)
	}
}

func tokenHash(token string) [sha256.Size]byte {
	return sha256.Sum256([]byte(token))
}

func scopeKey(scopes []string) string {
	if len(scopes) == 0 {
		return ""
	}
	out := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if scope == "" {
			continue
		}
		parts := strings.Fields(scope)
		if len(parts) == 0 {
			continue
		}
		out = append(out, parts...)
	}
	slices.Sort(out)
	return strings.Join(out, "\x1f")
}

func cloneIntrospection(in *Introspection) *Introspection {
	if in == nil {
		return nil
	}
	clone := *in
	clone.Audience = slices.Clone(in.Audience)
	if in.Extra != nil {
		clone.Extra = make(map[string]interface{}, len(in.Extra))
		for k, v := range in.Extra {
			clone.Extra[k] = v
		}
	}
	return &clone
}
