// Copyright © 2025 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/oauth2"
)

func testIntrospection(subject string) *oauth2.Introspection {
	return &oauth2.Introspection{
		Active:   true,
		ClientID: "client",
		Subject:  subject,
		Scope:    "read",
		Audience: []string{"api"},
		Extra:    map[string]interface{}{"source": subject},
	}
}

func TestIntrospectionCacheKeyIncludesIssuerAndGeneration(t *testing.T) {
	t.Parallel()

	cache := oauth2.NewIntrospectionCache()
	base := cache.Key("https://issuer-a", "generation-a", "token", fosite.AccessToken, []string{"read"})
	otherIssuer := cache.Key("https://issuer-b", "generation-a", "token", fosite.AccessToken, []string{"read"})
	otherGeneration := cache.Key("https://issuer-a", "generation-b", "token", fosite.AccessToken, []string{"read"})

	assert.NotEqual(t, base.String(), otherIssuer.String())
	assert.NotEqual(t, base.String(), otherGeneration.String())
	assert.Equal(t, "https://issuer-a", base.Issuer)
	assert.Equal(t, "generation-a", base.Generation)
}

func TestIntrospectionCacheKeyCollision(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cache := oauth2.NewIntrospectionCache()
	expiresAt := time.Now().Add(time.Hour)

	a := cache.Key("https://issuer-a", "generation-a", "same-token", fosite.AccessToken, []string{"read"})
	b := cache.Key("https://issuer-b", "generation-a", "same-token", fosite.AccessToken, []string{"read"})
	c := cache.Key("https://issuer-a", "generation-b", "same-token", fosite.AccessToken, []string{"read"})

	cache.PutByKey(ctx, a, testIntrospection("a"), expiresAt)
	cache.PutByKey(ctx, b, testIntrospection("b"), expiresAt)
	cache.PutByKey(ctx, c, testIntrospection("c"), expiresAt)

	for key, want := range map[oauth2.IntrospectionCacheKey]string{a: "a", b: "b", c: "c"} {
		got, ok := cache.GetByKey(ctx, key)
		require.True(t, ok)
		assert.Equal(t, want, got.Subject)
	}

	require.Equal(t, 1, cache.InvalidateGeneration(ctx, "https://issuer-a", "generation-a"))
	_, ok := cache.GetByKey(ctx, a)
	assert.False(t, ok)
	_, ok = cache.GetByKey(ctx, b)
	assert.True(t, ok)
	_, ok = cache.GetByKey(ctx, c)
	assert.True(t, ok)
}

func TestIntrospectionCacheGenerationInvalidation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cache := oauth2.NewIntrospectionCache()
	expiresAt := time.Now().Add(time.Hour)

	cache.StoreToken(ctx, "https://issuer", "generation", "token", fosite.AccessToken, nil, testIntrospection("alice"), expiresAt)
	cache.StoreToken(ctx, "https://issuer", "generation", "token", fosite.AccessToken, []string{"write"}, testIntrospection("alice"), expiresAt)
	cache.StoreToken(ctx, "https://issuer", "other-generation", "other-token", fosite.AccessToken, nil, testIntrospection("bob"), expiresAt)

	_, ok := cache.LookupToken(ctx, "https://issuer", "token", fosite.AccessToken, nil)
	require.True(t, ok)

	require.Equal(t, 2, cache.InvalidateGeneration(ctx, "https://issuer", "generation"))
	_, ok = cache.LookupToken(ctx, "https://issuer", "token", fosite.AccessToken, nil)
	assert.False(t, ok)
	_, ok = cache.LookupToken(ctx, "https://issuer", "token", fosite.AccessToken, []string{"write"})
	assert.False(t, ok)
	_, ok = cache.LookupToken(ctx, "https://issuer", "other-token", fosite.AccessToken, nil)
	assert.True(t, ok)
	assert.Equal(t, 1, cache.Entries())
}

func TestIntrospectionCacheExpiry(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Unix(100, 0)
	cache := oauth2.NewIntrospectionCache(
		oauth2.WithIntrospectionCacheClock(func() time.Time { return now }),
		oauth2.WithIntrospectionCacheTTL(time.Hour),
	)

	cache.StoreToken(ctx, "https://issuer", "generation", "token", fosite.AccessToken, nil, testIntrospection("alice"), now.Add(time.Second))
	_, ok := cache.LookupToken(ctx, "https://issuer", "token", fosite.AccessToken, nil)
	require.True(t, ok)

	now = now.Add(2 * time.Second)
	_, ok = cache.LookupToken(ctx, "https://issuer", "token", fosite.AccessToken, nil)
	assert.False(t, ok)
	assert.Zero(t, cache.Entries())
}

func TestIntrospectionCacheConcurrentRevocationAndLookup(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cache := oauth2.NewIntrospectionCache()
	expiresAt := time.Now().Add(time.Hour)
	cache.StoreToken(ctx, "https://issuer", "generation", "token", fosite.AccessToken, nil, testIntrospection("alice"), expiresAt)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if _, ok := cache.LookupToken(ctx, "https://issuer", "token", fosite.AccessToken, nil); !ok {
						cache.StoreToken(ctx, "https://issuer", "generation", "token", fosite.AccessToken, nil, testIntrospection("alice"), expiresAt)
					}
				}
			}
		}()
	}

	time.Sleep(50 * time.Millisecond)
	cache.InvalidateGeneration(ctx, "https://issuer", "generation")

	// A stale read or a stale store that started before the invalidation must
	// not repopulate the cache after InvalidateGeneration returns.
	for range 1000 {
		_, ok := cache.LookupToken(ctx, "https://issuer", "token", fosite.AccessToken, nil)
		require.False(t, ok)
	}
	close(stop)
	wg.Wait()

	_, ok := cache.LookupToken(ctx, "https://issuer", "token", fosite.AccessToken, nil)
	assert.False(t, ok)
}

func TestIntrospectionCacheHitP99Under1msWith100kEntries(t *testing.T) {
	if testing.Short() {
		t.Skip("performance assertion is skipped in short mode")
	}

	ctx := context.Background()
	cache := oauth2.NewIntrospectionCache(
		oauth2.WithIntrospectionCacheTTL(10*time.Minute),
		oauth2.WithIntrospectionCacheMaxEntries(100_000),
	)
	expiresAt := time.Now().Add(time.Hour)

	const entries = 100_000
	for i := range entries {
		cache.StoreToken(ctx, "https://issuer", fmt.Sprintf("generation-%d", i), fmt.Sprintf("token-%d", i), fosite.AccessToken, nil, testIntrospection("alice"), expiresAt)
	}
	require.Equal(t, entries, cache.Entries())

	const samples = 10_000
	latencies := make([]time.Duration, 0, samples)
	for i := range samples {
		token := fmt.Sprintf("token-%d", i%entries)
		start := time.Now()
		_, ok := cache.LookupToken(ctx, "https://issuer", token, fosite.AccessToken, nil)
		latencies = append(latencies, time.Since(start))
		require.True(t, ok)
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p99 := latencies[(len(latencies)*99/100)-1]
	assert.LessOrEqual(t, p99, time.Millisecond, "cache hit p99 must stay below 1ms")
}

func BenchmarkIntrospectionCacheHit100kEntries(b *testing.B) {
	ctx := context.Background()
	cache := oauth2.NewIntrospectionCache(
		oauth2.WithIntrospectionCacheTTL(10*time.Minute),
		oauth2.WithIntrospectionCacheMaxEntries(100_000),
	)
	expiresAt := time.Now().Add(time.Hour)
	const entries = 100_000
	for i := range entries {
		cache.StoreToken(ctx, "https://issuer", fmt.Sprintf("generation-%d", i), fmt.Sprintf("token-%d", i), fosite.AccessToken, nil, testIntrospection("alice"), expiresAt)
	}

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			token := fmt.Sprintf("token-%d", i%entries)
			if _, ok := cache.LookupToken(ctx, "https://issuer", token, fosite.AccessToken, nil); !ok {
				b.Fatal("expected cache hit")
			}
			i++
		}
	})
}
