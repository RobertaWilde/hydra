// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package audience_test

import (
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/audience"
)

// TestTable_ConcurrentAudienceModification hammers one token row with
// concurrent audience updates while readers perform convergence checks. It is
// designed to be run under `go test -race`; the table must never race, panic or
// return a partially modified audience set.
func TestTable_ConcurrentAudienceModification(t *testing.T) {
	t.Parallel()

	table := audience.NewTable()
	key := audience.TokenKey("concurrent-token")
	table.Declare(key, []string{audA}, "client-a")

	const (
		writers     = 4
		updatesPerW = 500
		readers     = 8
		checksPerR  = 2000
	)

	var wg sync.WaitGroup

	for writer := 0; writer < writers; writer++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < updatesPerW; i++ {
				allowed := []string{audA}
				if (i+id)%2 == 1 {
					allowed = []string{audB}
				}
				if _, err := table.UpdateAudiences(key, allowed); err != nil {
					t.Errorf("concurrent UpdateAudiences failed: %v", err)
					return
				}
			}
		}(writer)
	}

	requesterChoices := [][]string{{audA}, {audB}, {audC}}
	for reader := 0; reader < readers; reader++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < checksPerR; i++ {
				requesters := requesterChoices[(i+id)%len(requesterChoices)]
				result := table.Check(key, requesters)

				switch result.Reason {
				case audience.ReasonOK:
					if !result.Permitted || len(result.Matched) == 0 {
						t.Errorf("OK result without intersection: %+v", result)
						return
					}
					for _, matched := range result.Matched {
						if matched != audA && matched != audB {
							t.Errorf("matched audience %q is not part of either published set", matched)
							return
						}
					}
				case audience.ReasonOutOfBounds:
					if result.Permitted {
						t.Errorf("out-of-bounds result marked permitted: %+v", result)
						return
					}
				default:
					t.Errorf("unexpected convergence reason %q: %+v", result.Reason, result)
					return
				}
			}
		}(reader)
	}

	wg.Wait()

	// After the storm, a final deterministic modification is fully visible to
	// every subsequent check (no lost update / stale snapshot).
	_, err := table.UpdateAudiences(key, []string{audB, audC})
	require.NoError(t, err)
	assert.True(t, table.Check(key, []string{audA}).Reason == audience.ReasonOutOfBounds)
	assert.True(t, table.Check(key, []string{audB}).Permitted)
	assert.True(t, table.Check(key, []string{audC}).Permitted)
}

// TestTable_ConcurrentDeclareAndCheck grows the table from many goroutines
// while other goroutines look up rows, exercising map growth under the lock.
func TestTable_ConcurrentDeclareAndCheck(t *testing.T) {
	t.Parallel()

	table := audience.NewTable()
	const keys = 2000
	keysSlice := make([]string, keys)
	for i := 0; i < keys; i++ {
		keysSlice[i] = audience.TokenKey(fmt.Sprintf("concurrent-declare-%d", i))
	}

	var wg sync.WaitGroup
	for writer := 0; writer < 4; writer++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := id; i < keys; i += 4 {
				table.Declare(keysSlice[i], []string{audA, audB}, fmt.Sprintf("client-%d", i%7))
			}
		}(writer)
	}
	for reader := 0; reader < 4; reader++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < keys; i++ {
				_ = table.Check(keysSlice[(i+id)%keys], []string{audB})
			}
		}(reader)
	}
	wg.Wait()

	assert.Equal(t, keys, table.Len())
	for i, key := range keysSlice {
		result := table.Check(key, []string{audB})
		assert.Truef(t, result.Permitted, "key %d should converge after all declarations", i)
	}
}
