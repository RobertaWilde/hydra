package idpmetadata

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const latencySampleCapacity = 1024
const loginLatencySampleCapacity = 4096

// Metrics contains concurrency-safe counters and bounded latency samples.
type Metrics struct {
	RefreshCalls      atomic.Int64
	RefreshExecutions atomic.Int64
	RefreshSucceeded  atomic.Int64
	RefreshFailed     atomic.Int64
	RefreshOverBudget atomic.Int64
	Rollbacks         atomic.Int64
	LoginsTotal       atomic.Int64
	LoginsSucceeded   atomic.Int64
	LoginsFailed      atomic.Int64

	maxRefreshLatencyNanos atomic.Int64

	refreshSampleMu sync.Mutex
	refreshSamples  []time.Duration
	refreshCount    int64

	loginSampleMu sync.Mutex
	loginSamples  []time.Duration
	loginCount    int64
}

// NewMetrics creates an empty metrics collector.
func NewMetrics() *Metrics {
	return &Metrics{}
}

func (m *Metrics) recordRefreshLatency(latency time.Duration) {
	if m == nil {
		return
	}
	nanos := latency.Nanoseconds()
	for {
		current := m.maxRefreshLatencyNanos.Load()
		if nanos <= current || m.maxRefreshLatencyNanos.CompareAndSwap(current, nanos) {
			break
		}
	}
	if latency > DefaultRefreshTimeout {
		m.RefreshOverBudget.Add(1)
	}

	m.refreshSampleMu.Lock()
	if len(m.refreshSamples) < latencySampleCapacity {
		m.refreshSamples = append(m.refreshSamples, latency)
	} else {
		m.refreshSamples[m.refreshCount%latencySampleCapacity] = latency
	}
	m.refreshCount++
	m.refreshSampleMu.Unlock()
}

func (m *Metrics) recordLoginLatency(latency time.Duration) {
	if m == nil {
		return
	}
	m.loginSampleMu.Lock()
	if len(m.loginSamples) < loginLatencySampleCapacity {
		m.loginSamples = append(m.loginSamples, latency)
	} else {
		m.loginSamples[m.loginCount%loginLatencySampleCapacity] = latency
	}
	m.loginCount++
	m.loginSampleMu.Unlock()
}

func percentile(samples []time.Duration, count int64, p float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	copied := make([]time.Duration, len(samples))
	copy(copied, samples)
	sort.Slice(copied, func(i, j int) bool { return copied[i] < copied[j] })

	if p <= 0 {
		return copied[0]
	}
	if p >= 1 {
		return copied[len(copied)-1]
	}
	rank := p * float64(count)
	index := int(rank)
	if rank > float64(index) {
		index++
	}
	if index < 1 {
		index = 1
	}
	if index > len(copied) {
		index = len(copied)
	}
	return copied[index-1]
}

// Stats is an immutable snapshot of metrics.
type Stats struct {
	RefreshCalls      int64         `json:"refresh_calls"`
	RefreshExecutions int64         `json:"refresh_executions"`
	RefreshSucceeded  int64         `json:"refresh_succeeded"`
	RefreshFailed     int64         `json:"refresh_failed"`
	RefreshOverBudget int64         `json:"refresh_over_budget"`
	Rollbacks         int64         `json:"rollbacks"`
	LoginsTotal       int64         `json:"logins_total"`
	LoginsSucceeded   int64         `json:"logins_succeeded"`
	LoginsFailed      int64         `json:"logins_failed"`
	LoginSuccessRate  float64       `json:"login_success_rate"`
	RefreshMax        time.Duration `json:"refresh_max"`
	RefreshP99        time.Duration `json:"refresh_p99"`
	LoginP99          time.Duration `json:"login_p99"`
}

// Stats returns a consistent-enough point-in-time metrics snapshot.
func (m *Metrics) Stats() Stats {
	if m == nil {
		return Stats{}
	}

	loginsTotal := m.LoginsTotal.Load()
	loginsSucceeded := m.LoginsSucceeded.Load()
	successRate := 0.0
	if loginsTotal > 0 {
		successRate = float64(loginsSucceeded) / float64(loginsTotal)
	}

	m.refreshSampleMu.Lock()
	refreshSamples := append([]time.Duration(nil), m.refreshSamples...)
	refreshCount := m.refreshCount
	m.refreshSampleMu.Unlock()

	m.loginSampleMu.Lock()
	loginSamples := append([]time.Duration(nil), m.loginSamples...)
	loginCount := m.loginCount
	m.loginSampleMu.Unlock()

	return Stats{
		RefreshCalls:      m.RefreshCalls.Load(),
		RefreshExecutions: m.RefreshExecutions.Load(),
		RefreshSucceeded:  m.RefreshSucceeded.Load(),
		RefreshFailed:     m.RefreshFailed.Load(),
		RefreshOverBudget: m.RefreshOverBudget.Load(),
		Rollbacks:         m.Rollbacks.Load(),
		LoginsTotal:       loginsTotal,
		LoginsSucceeded:   loginsSucceeded,
		LoginsFailed:      m.LoginsFailed.Load(),
		LoginSuccessRate:  successRate,
		RefreshMax:        time.Duration(m.maxRefreshLatencyNanos.Load()),
		RefreshP99:        percentile(refreshSamples, refreshCount, 0.99),
		LoginP99:          percentile(loginSamples, loginCount, 0.99),
	}
}
