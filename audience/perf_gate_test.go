// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

//go:build !race

package audience_test

import "time"

// performanceGate is the strict acceptance threshold from the task: 100,000
// audience validation checks must complete within 300 milliseconds in
// normal (non-instrumented) builds. The check itself is
// TestPerformanceGate_100000ChecksUnder300Milliseconds in table_test.go.
const performanceGate = 300 * time.Millisecond
