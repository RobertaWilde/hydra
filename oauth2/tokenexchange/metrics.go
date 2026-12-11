// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package tokenexchange

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// DenialReason categorizes policy denials for alerting. Any non-zero value
// in these counters during a soak window is a potential attack signal.
type DenialReason string

const (
	DenyAudienceEscape DenialReason = "audience_escape"
	DenyScopeEscape    DenialReason = "scope_escape"
	DenyHopBudget      DenialReason = "hop_budget_exceeded"
	DenyBinding        DenialReason = "audience_binding_failed"
	DenyExpired        DenialReason = "subject_expired"
	DenyStrictMode     DenialReason = "strict_narrowing_violation"
	DenyEmptyRequest   DenialReason = "empty_privilege_request"
	DenyKeyUnavailable DenialReason = "key_source_unavailable"
)

// Metrics is the concurrency-safe instrumentation surface. All counters use
// atomic operations so the hot path takes no mutex; the latency tracker uses
// a striped mutex only for its reservoir.
type Metrics struct {
	exchangedTotal atomic.Int64
	deniedTotal    atomic.Int64
	degradedTotal  atomic.Int64

	denialReasonsMu sync.RWMutex
	denialReasons   map[DenialReason]int64

	// validationLatency tracks the security-critical verification path
	// (signature + binding + narrowing). That is the work compared against
	// the 1.1x baseline: it is bounded by local map lookups and cached keys.
	validationCount atomic.Int64
	validationNanos atomic.Int64
	validationMax   atomic.Int64
	baselineNanos   atomic.Int64
	overheadBudget  float64

	// mintLatency tracks JWT signing separately because asymmetric signing
	// cost is inherent to issuing tokens and exists in the baseline token
	// endpoint too; it must not be charged against the validation budget.
	mintCount atomic.Int64
	mintNanos atomic.Int64
	mintMax   atomic.Int64

	// validationSamples is an optional lock-free ring buffer used by callers
	// that need percentile-aware calibration (e.g. asserting the 1.1x budget
	// against a median instead of a tail-sensitive mean). It is nil unless
	// explicitly enabled, so production keeps the zero-allocation hot path.
	sampleMask int64
	sampleSlot atomic.Int64
	sampleRing []atomic.Int64
}

// NewMetrics constructs a Metrics instance. overheadBudget is the accepted
// ratio against the validation baseline (1.1 means the exchange validation
// path may cost at most 110% of a plain local JWT validation).
func NewMetrics(overheadBudget float64) *Metrics {
	if overheadBudget <= 0 {
		overheadBudget = 1.1
	}
	return &Metrics{
		denialReasons:  make(map[DenialReason]int64),
		overheadBudget: overheadBudget,
	}
}

// EnableSampling turns on a lock-free ring buffer of validation-latency
// samples. capacity is rounded up to the next power of two. Sampling is
// intended for calibration and tests, not steady-state production.
func (m *Metrics) EnableSampling(capacity int) {
	if capacity < 2 {
		capacity = 2
	}
	size := 1
	for size < capacity {
		size <<= 1
	}
	m.sampleRing = make([]atomic.Int64, size)
	m.sampleMask = int64(size - 1)
}

// RecordAllowed increments the successful-exchange counter and records
// the validation and mint latencies separately.
func (m *Metrics) RecordAllowed(validation, mint time.Duration) {
	m.exchangedTotal.Add(1)
	m.observeValidation(validation)
	m.observeMint(mint)
}

// RecordDenied increments denial counters.
func (m *Metrics) RecordDenied(reason DenialReason, validation time.Duration) {
	m.deniedTotal.Add(1)
	m.denialReasonsMu.Lock()
	m.denialReasons[reason]++
	m.denialReasonsMu.Unlock()
	m.observeValidation(validation)
}

func (m *Metrics) observeValidation(latency time.Duration) {
	nanos := latency.Nanoseconds()
	m.validationCount.Add(1)
	m.validationNanos.Add(nanos)
	// Atomic max via compare-and-swap loop.
	for {
		current := m.validationMax.Load()
		if nanos <= current || m.validationMax.CompareAndSwap(current, nanos) {
			break
		}
	}
	if m.sampleRing != nil {
		slot := m.sampleSlot.Add(1) & m.sampleMask
		m.sampleRing[slot].Store(nanos)
	}
}

// ValidationMedian returns the median recorded validation latency, or zero if
// sampling is disabled.
func (m *Metrics) ValidationMedian() time.Duration {
	if m.sampleRing == nil {
		return 0
	}
	values := make([]int64, 0, len(m.sampleRing))
	for i := range m.sampleRing {
		if v := m.sampleRing[i].Load(); v != 0 {
			values = append(values, v)
		}
	}
	if len(values) == 0 {
		return 0
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	return time.Duration(values[len(values)/2])
}

func (m *Metrics) observeMint(latency time.Duration) {
	nanos := latency.Nanoseconds()
	m.mintCount.Add(1)
	m.mintNanos.Add(nanos)
	for {
		current := m.mintMax.Load()
		if nanos <= current || m.mintMax.CompareAndSwap(current, nanos) {
			break
		}
	}
}

// RecordDegraded counts requests served from cached keys during an outage.
func (m *Metrics) RecordDegraded() {
	m.degradedTotal.Add(1)
}

// SetBaseline records the measured cost of a baseline local JWT validation.
// It is typically set once at startup from a calibration run.
func (m *Metrics) SetBaseline(avg time.Duration) {
	m.baselineNanos.Store(avg.Nanoseconds())
}

// Snapshot is a point-in-time, race-free view of the metrics, suitable for
// export to Prometheus or test assertions.
type Snapshot struct {
	ExchangedTotal           int64
	DeniedTotal              int64
	DegradedTotal            int64
	DenialReasons            map[DenialReason]int64
	AverageValidationLatency time.Duration
	MaxValidationLatency     time.Duration
	AverageMintLatency       time.Duration
	MaxMintLatency           time.Duration
	BaselineAvg              time.Duration
	OverheadRatio            float64
	WithinBudget             bool
}

// Snapshot reads every counter atomically.
func (m *Metrics) Snapshot() Snapshot {
	m.denialReasonsMu.RLock()
	reasons := make(map[DenialReason]int64, len(m.denialReasons))
	for reason, count := range m.denialReasons {
		reasons[reason] = count
	}
	m.denialReasonsMu.RUnlock()

	count := m.validationCount.Load()
	var validationAvg time.Duration
	if count > 0 {
		validationAvg = time.Duration(m.validationNanos.Load() / count)
	}
	baselineAvg := time.Duration(m.baselineNanos.Load())
	snap := Snapshot{
		ExchangedTotal:           m.exchangedTotal.Load(),
		DeniedTotal:              m.deniedTotal.Load(),
		DegradedTotal:            m.degradedTotal.Load(),
		DenialReasons:            reasons,
		AverageValidationLatency: validationAvg,
		MaxValidationLatency:     time.Duration(m.validationMax.Load()),
		BaselineAvg:              baselineAvg,
	}
	if baselineAvg > 0 && validationAvg > 0 {
		snap.OverheadRatio = float64(validationAvg) / float64(baselineAvg)
		snap.WithinBudget = snap.OverheadRatio <= m.overheadBudget
	}
	if mintCount := m.mintCount.Load(); mintCount > 0 {
		snap.AverageMintLatency = time.Duration(m.mintNanos.Load() / mintCount)
		snap.MaxMintLatency = time.Duration(m.mintMax.Load())
	}
	return snap
}
