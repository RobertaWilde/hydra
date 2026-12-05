// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package audience_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/hydra/v2/audience"
)

// TestTableDeclareAndCheck exercises the「令牌-允许受众集」table end to end
// through its public API, including revision tracking and copy semantics.
func TestTableDeclareAndCheck(t *testing.T) {
	t.Parallel()

	table := audience.NewTable()
	key := audience.TokenKey("token-for-service-a")

	binding := table.Declare(key, []string{audA}, "client-a")
	require.Equal(t, key, binding.TokenKey)
	require.Equal(t, uint64(1), binding.Version)
	require.Equal(t, []string{audA}, binding.AllowedAudiences)
	require.Equal(t, 1, table.Len())

	// The returned binding is a snapshot: mutating it must not touch the table.
	binding.AllowedAudiences[0] = "mutated"
	stored, ok := table.Get(key)
	require.True(t, ok)
	assert.Equal(t, []string{audA}, stored.AllowedAudiences)

	// A token declared for A cannot converge with requester B.
	denied := table.Check(key, []string{audB})
	assert.False(t, denied.Permitted)
	assert.Equal(t, audience.ReasonOutOfBounds, denied.Reason)
	assert.Equal(t, uint64(1), denied.Version)

	// The legitimate requester A converges.
	allowed := table.Check(key, []string{audA})
	assert.True(t, allowed.Permitted)
	assert.Equal(t, []string{audA}, allowed.Matched)

	// Unknown token keys are reported as such (fail-closed).
	missing := table.Check(audience.TokenKey("never-issued"), []string{audA})
	assert.False(t, missing.Permitted)
	assert.Equal(t, audience.ReasonTokenNotDeclared, missing.Reason)
	assert.ErrorIs(t, missing.Error(), audience.ErrTokenNotDeclared)

	// Concurrent-style update produces a new revision and changes verdicts.
	updated, err := table.UpdateAudiences(key, []string{audA, audB})
	require.NoError(t, err)
	assert.Equal(t, uint64(2), updated.Version)

	assert.True(t, table.Check(key, []string{audB}).Permitted)
	assert.False(t, table.Check(key, []string{audC}).Permitted)

	updated, err = table.UpdateAudiences(key, []string{audB})
	require.NoError(t, err)
	assert.Equal(t, uint64(3), updated.Version)
	assert.False(t, table.Check(key, []string{audA}).Permitted)
	assert.True(t, table.Check(key, []string{audB}).Permitted)

	_, err = table.UpdateAudiences(audience.TokenKey("absent"), []string{audA})
	assert.ErrorIs(t, err, audience.ErrTokenNotDeclared)

	table.Delete(key)
	assert.Equal(t, 0, table.Len())
	_, ok = table.Get(key)
	assert.False(t, ok)
}

// TestPerformanceGate_100000ChecksUnder300Milliseconds enforces the task's
// performance acceptance threshold on the real table.Check hot path. The
// strict 300ms constant is provided by perf_gate_test.go in normal builds and
// relaxed by perf_gate_race_test.go under the race detector.
func TestPerformanceGate_100000ChecksUnder300Milliseconds(t *testing.T) {
	const checks = 100_000

	table := audience.NewTable()
	keys := make([]string, checks)
	requesters := []string{audB}

	for i := 0; i < checks; i++ {
		keys[i] = audience.TokenKey(fmt.Sprintf("perf-token-%06d", i))
		switch i % 8 {
		case 0:
			table.Declare(keys[i], []string{audience.Wildcard}, "client")
		case 1:
			table.Declare(keys[i], []string{audA, audB}, "client")
		case 2:
			table.Declare(keys[i], []string{audA}, "client")
		case 3:
			table.Declare(keys[i], nil, "client")
		case 4:
			table.Declare(keys[i], []string{audB}, "client")
		case 5:
			table.Declare(keys[i], []string{audA, audC}, "client")
		case 6:
			table.Declare(keys[i], []string{audB, audC}, "client")
		case 7:
			table.Declare(keys[i], []string{audA, audB, audC}, "client")
		}
	}
	require.Equal(t, checks, table.Len())

	start := time.Now()
	permitted := 0
	for i := 0; i < checks; i++ {
		if table.Check(keys[i], requesters).Permitted {
			permitted++
		}
	}
	elapsed := time.Since(start)

	t.Logf("100000 audience checks took %s (%.0f checks/s); permitted=%d",
		elapsed, float64(checks)/elapsed.Seconds(), permitted)

	// Five of every eight layout classes converge with requester B:
	// wildcard, {A,B}, {B}, {B,C}, {A,B,C}. This asserts the loop executed
	// the real intersection logic rather than being optimized away.
	assert.Equal(t, 5*checks/8, permitted)

	if elapsed > performanceGate {
		t.Fatalf("performance gate missed: 100,000 audience checks took %s, threshold is %s",
			elapsed, performanceGate)
	}
}
