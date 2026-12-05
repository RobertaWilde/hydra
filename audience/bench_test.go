// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package audience_test

import (
	"fmt"
	"testing"

	"github.com/ory/hydra/v2/audience"
)

// BenchmarkTableCheck measures the realistic introspection hot path: table
// lookup under RWMutex plus set intersection.
func BenchmarkTableCheck(b *testing.B) {
	table := audience.NewTable()
	const keyCount = 256
	keys := make([]string, keyCount)
	for i := range keys {
		keys[i] = audience.TokenKey(fmt.Sprintf("bench-token-%d", i))
		table.Declare(keys[i], []string{audA, audB, audC}, "client")
	}
	requesters := []string{audB}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = table.Check(keys[i%keyCount], requesters)
	}
}

// BenchmarkConvergeIntersection measures the pure intersection engine without
// table lookup or locking.
func BenchmarkConvergeIntersection(b *testing.B) {
	allowed := []string{audA, audB, audC}
	requesters := []string{audB}

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = audience.Converge(allowed, requesters)
	}
}

// BenchmarkConvergeWildcard measures the wildcard fast path.
func BenchmarkConvergeWildcard(b *testing.B) {
	allowed := []string{audience.Wildcard}
	requesters := []string{audB}

	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = audience.Converge(allowed, requesters)
	}
}
