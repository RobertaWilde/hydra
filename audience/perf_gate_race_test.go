// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

//go:build race

package audience_test

import "time"

// performanceGate is relaxed for race-instrumented builds, whose mutex and
// map access is instrumented and which may run on a shared host under
// parallel task load. The strict 300ms gate is enforced by
// perf_gate_test.go in normal builds and is corroborated by
// BenchmarkTableCheck.
const performanceGate = 10 * time.Second
