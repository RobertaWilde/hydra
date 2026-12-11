// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"context"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v3"
)

// RemoteKeySource is the upstream system that owns verification keys,
// typically Hydra's JWKS endpoint or a KMS-backed key set.
type RemoteKeySource interface {
	FetchVerificationKeys(ctx context.Context, issuer, keyID string) ([]jose.JSONWebKey, error)
	FetchSigningKey(ctx context.Context) (jose.SigningKey, string, error)
}

// DegradationMode defines behavior when the remote key source is
// unavailable.
type DegradationMode int

const (
	// DegradeFailClosed refuses exchanges when no fresh key can be
	// obtained and no cached key is available. This is the secure default.
	DegradeFailClosed DegradationMode = iota
	// DegradeStaleAllowed serves verification requests from the last
	// successfully fetched key set while the upstream is down. Signing
	// always fails closed because minting without a valid key is never
	// safe.
	DegradeStaleAllowed
)

// ResolverConfig configures the caching key resolver.
type ResolverConfig struct {
	// TTL is the fresh lifetime of a cached key set.
	TTL time.Duration
	// StaleTTL bounds how long a cached key set may be served after it
	// went stale under DegradeStaleAllowed. Zero means stale keys are
	// served indefinitely until the upstream recovers (keys rotate rarely
	// and verification is signature-based, so this remains safe as long as
	// revoked keys are rotated out on recovery).
	StaleTTL time.Duration
	// FailureThreshold opens the circuit after this many consecutive
	// upstream failures.
	FailureThreshold int
	// OpenCooldown is how long the circuit stays open before a trial
	// request is allowed.
	OpenCooldown time.Duration
	// Mode selects fail-closed versus stale-serving degradation.
	Mode DegradationMode
	// Now is overridable in tests.
	Now func() time.Time
}

type cacheEntry struct {
	keys      []jose.JSONWebKey
	fetchedAt time.Time
}

func (e *cacheEntry) freshAt(now time.Time, ttl time.Duration) bool {
	return now.Sub(e.fetchedAt) < ttl
}

func (e *cacheEntry) staleExpiredAt(now time.Time, staleTTL time.Duration) bool {
	return staleTTL > 0 && now.Sub(e.fetchedAt) >= staleTTL
}

type inflightFetch struct {
	done chan struct{}
	keys []jose.JSONWebKey
	err  error
}

// CachingKeyResolver keeps hot key sets in memory so the steady-state
// verification path performs no network I/O. A singleflight per cache key
// collapses concurrent refreshes, and a circuit breaker sheds load when the
// upstream is unhealthy.
type CachingKeyResolver struct {
	source RemoteKeySource
	cfg    ResolverConfig

	mu         sync.RWMutex
	verCache   map[string]*cacheEntry
	signEntry  *cacheEntry
	signingKey jose.SigningKey
	signingKID string

	// inFlight deduplicates concurrent upstream fetches for the same key.
	inFlightMu sync.Mutex
	inFlight   map[string]*inflightFetch

	breakMu             sync.Mutex
	consecutiveFailures int
	openedAt            time.Time
	halfOpen            bool
}

// NewCachingKeyResolver builds a resolver with sane production defaults.
func NewCachingKeyResolver(source RemoteKeySource, cfg ResolverConfig) *CachingKeyResolver {
	if cfg.TTL <= 0 {
		cfg.TTL = 10 * time.Minute
	}
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = 5
	}
	if cfg.OpenCooldown <= 0 {
		cfg.OpenCooldown = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &CachingKeyResolver{
		source:   source,
		cfg:      cfg,
		verCache: make(map[string]*cacheEntry),
		inFlight: make(map[string]*inflightFetch),
	}
}

func cacheKey(issuer, keyID string) string { return issuer + "#" + keyID }

// VerificationKeys implements KeyResolver. The hot path is a read-only map
// lookup; network access happens only on cold cache, refresh, or recovery.
func (r *CachingKeyResolver) VerificationKeys(ctx context.Context, issuer, keyID string) ([]jose.JSONWebKey, error) {
	key := cacheKey(issuer, keyID)
	now := r.cfg.Now()

	r.mu.RLock()
	entry, ok := r.verCache[key]
	r.mu.RUnlock()
	if ok && entry.freshAt(now, r.cfg.TTL) {
		return cloneKeys(entry.keys), nil
	}

	if r.circuitOpen(now) {
		if keys, degraded := r.serveStale(key, now); degraded {
			return keys, nil
		}
		return nil, unavailable("key source circuit is open and no cached key is available")
	}

	fetched, err := r.fetchVerification(ctx, key, issuer, keyID)
	if err == nil {
		r.recordSuccess()
		return fetched, nil
	}
	r.recordFailure(now)
	if keys, degraded := r.serveStale(key, now); degraded {
		return keys, nil
	}
	return nil, err
}

func (r *CachingKeyResolver) fetchVerification(ctx context.Context, key, issuer, keyID string) ([]jose.JSONWebKey, error) {
	r.inFlightMu.Lock()
	if flight, ok := r.inFlight[key]; ok {
		r.inFlightMu.Unlock()
		select {
		case <-flight.done:
			if flight.err != nil {
				return nil, flight.err
			}
			return cloneKeys(flight.keys), nil
		case <-ctx.Done():
			return nil, wrapError(ErrTemporarilyUnavailable, "timed out waiting for key fetch", 503, ctx.Err())
		}
	}
	flight := &inflightFetch{done: make(chan struct{})}
	r.inFlight[key] = flight
	r.inFlightMu.Unlock()

	keys, err := r.source.FetchVerificationKeys(ctx, issuer, keyID)
	if err == nil {
		if len(keys) == 0 {
			err = unavailable("remote key source returned an empty key set")
		} else {
			r.mu.Lock()
			r.verCache[key] = &cacheEntry{keys: cloneKeys(keys), fetchedAt: r.cfg.Now()}
			r.mu.Unlock()
		}
	}
	flight.keys, flight.err = keys, err
	close(flight.done)

	r.inFlightMu.Lock()
	delete(r.inFlight, key)
	r.inFlightMu.Unlock()

	if err != nil {
		return nil, wrapError(ErrTemporarilyUnavailable, "unable to fetch verification key", 503, err)
	}
	return cloneKeys(keys), nil
}

func (r *CachingKeyResolver) serveStale(key string, now time.Time) ([]jose.JSONWebKey, bool) {
	if r.cfg.Mode != DegradeStaleAllowed {
		return nil, false
	}
	r.mu.RLock()
	entry, ok := r.verCache[key]
	r.mu.RUnlock()
	if !ok || entry.staleExpiredAt(now, r.cfg.StaleTTL) {
		return nil, false
	}
	return cloneKeys(entry.keys), true
}

// SigningKey implements KeyResolver. Signing deliberately never degrades to
// stale state: a token must only be minted with a key the issuer currently
// endorses. The circuit breaker still protects the upstream from load.
func (r *CachingKeyResolver) SigningKey(ctx context.Context) (jose.SigningKey, string, error) {
	now := r.cfg.Now()

	r.mu.RLock()
	entry := r.signEntry
	r.mu.RUnlock()
	if entry != nil && entry.freshAt(now, r.cfg.TTL) {
		return r.signingKey, r.signingKID, nil
	}

	if r.circuitOpen(now) {
		return jose.SigningKey{}, "", unavailable("key source circuit is open; signing requires a live key source")
	}

	signingKey, kid, err := r.source.FetchSigningKey(ctx)
	if err != nil {
		r.recordFailure(now)
		return jose.SigningKey{}, "",
			wrapError(ErrTemporarilyUnavailable, "unable to fetch signing key", 503, err)
	}
	r.recordSuccess()

	r.mu.Lock()
	r.signingKey = signingKey
	r.signingKID = kid
	r.signEntry = &cacheEntry{fetchedAt: now}
	r.mu.Unlock()
	return signingKey, kid, nil
}

func (r *CachingKeyResolver) circuitOpen(now time.Time) bool {
	r.breakMu.Lock()
	defer r.breakMu.Unlock()
	if r.consecutiveFailures < r.cfg.FailureThreshold {
		return false
	}
	if r.halfOpen {
		return false
	}
	if now.Sub(r.openedAt) >= r.cfg.OpenCooldown {
		// Allow one trial request through; its outcome resets the breaker.
		r.halfOpen = true
		return false
	}
	return true
}

func (r *CachingKeyResolver) recordSuccess() {
	r.breakMu.Lock()
	r.consecutiveFailures = 0
	r.halfOpen = false
	r.breakMu.Unlock()
}

func (r *CachingKeyResolver) recordFailure(now time.Time) {
	r.breakMu.Lock()
	r.consecutiveFailures++
	if r.consecutiveFailures == r.cfg.FailureThreshold {
		r.openedAt = now
	}
	r.halfOpen = false
	r.breakMu.Unlock()
}

func cloneKeys(in []jose.JSONWebKey) []jose.JSONWebKey {
	out := make([]jose.JSONWebKey, len(in))
	copy(out, in)
	return out
}
