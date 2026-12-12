package idpmetadata

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// DocumentValidator performs additional tenant-specific validation.
type DocumentValidator interface {
	ValidateMetadata(ctx context.Context, doc *Document) error
}

// DocumentValidatorFunc adapts a function to DocumentValidator.
type DocumentValidatorFunc func(ctx context.Context, doc *Document) error

// ValidateMetadata implements DocumentValidator.
func (f DocumentValidatorFunc) ValidateMetadata(ctx context.Context, doc *Document) error {
	return f(ctx, doc)
}

type options struct {
	fetcher         Fetcher
	parser          func([]byte) (*Document, error)
	clock           Clock
	refreshTimeout  time.Duration
	maxBytes        int64
	maxCertificates int
	gracePeriod     time.Duration
	historyLimit    int
	validators      []DocumentValidator
	metrics         *Metrics
}

// Option configures a Manager.
type Option func(*options)

// WithFetcher replaces the default HTTP metadata fetcher.
func WithFetcher(fetcher Fetcher) Option {
	return func(o *options) { o.fetcher = fetcher }
}

// WithParser replaces the default SAML metadata parser.
func WithParser(parser func([]byte) (*Document, error)) Option {
	return func(o *options) { o.parser = parser }
}

// WithClock injects a clock used for validity and grace decisions.
func WithClock(clock Clock) Option {
	return func(o *options) { o.clock = clock }
}

// WithRefreshTimeout sets the maximum refresh duration. Values above
// DefaultRefreshTimeout are clamped to 60 seconds because the SLO is a hard
// upper bound.
func WithRefreshTimeout(timeout time.Duration) Option {
	return func(o *options) { o.refreshTimeout = timeout }
}

// WithMaxMetadataBytes sets the HTTP response body limit.
func WithMaxMetadataBytes(limit int64) Option {
	return func(o *options) { o.maxBytes = limit }
}

// WithGracePeriod sets how long the previous generation's certificates remain
// trusted in a newly published snapshot.
func WithGracePeriod(grace time.Duration) Option {
	return func(o *options) { o.gracePeriod = grace }
}

// WithHistoryLimit sets the number of previous snapshots retained for
// Rollback. The default is one.
func WithHistoryLimit(limit int) Option {
	return func(o *options) { o.historyLimit = limit }
}

// WithValidator adds a document validator after built-in validation.
func WithValidator(validator DocumentValidator) Option {
	return func(o *options) {
		if validator != nil {
			o.validators = append(o.validators, validator)
		}
	}
}

// WithMetrics injects a metrics collector.
func WithMetrics(metrics *Metrics) Option {
	return func(o *options) {
		if metrics != nil {
			o.metrics = metrics
		}
	}
}

type tenantState struct {
	cfg TenantConfig

	mu            sync.RWMutex
	current       *Snapshot
	history       []*Snapshot
	lastError     error
	lastRefreshed time.Time
	lastLatency   time.Duration
}

type refreshCall struct {
	done     chan struct{}
	snapshot *Snapshot
	err      error
}

// Manager coordinates metadata refreshes and serves immutable snapshots for
// multiple tenants.
type Manager struct {
	opts options

	tenantsMu sync.RWMutex
	tenants   map[TenantID]*tenantState

	flightMu sync.Mutex
	flights  map[TenantID]*refreshCall
}

// NewManager creates a metadata rotation manager with safe defaults.
func NewManager(opts ...Option) *Manager {
	o := options{
		clock:           SystemClock{},
		refreshTimeout:  DefaultRefreshTimeout,
		maxBytes:        DefaultMaxMetadataBytes,
		maxCertificates: DefaultMaxCertificates,
		gracePeriod:     DefaultGracePeriod,
		historyLimit:    DefaultHistoryLimit,
		metrics:         NewMetrics(),
		parser:          ParseSAMLMetadata,
	}
	for _, option := range opts {
		option(&o)
	}
	if o.clock == nil {
		o.clock = SystemClock{}
	}
	if o.refreshTimeout <= 0 {
		o.refreshTimeout = DefaultRefreshTimeout
	}
	if o.refreshTimeout > DefaultRefreshTimeout {
		o.refreshTimeout = DefaultRefreshTimeout
	}
	if o.maxBytes <= 0 {
		o.maxBytes = DefaultMaxMetadataBytes
	}
	if o.maxCertificates <= 0 {
		o.maxCertificates = DefaultMaxCertificates
	}
	if o.gracePeriod < 0 {
		o.gracePeriod = DefaultGracePeriod
	}
	if o.historyLimit < 0 {
		o.historyLimit = DefaultHistoryLimit
	}
	if o.metrics == nil {
		o.metrics = NewMetrics()
	}
	if o.parser == nil {
		o.parser = ParseSAMLMetadata
	}
	if o.fetcher == nil {
		o.fetcher = NewHTTPFetcher(o.maxBytes)
	}

	return &Manager{
		opts:    o,
		tenants: make(map[TenantID]*tenantState),
		flights: make(map[TenantID]*refreshCall),
	}
}

// Metrics returns the manager's metrics collector.
func (m *Manager) Metrics() *Metrics {
	return m.opts.metrics
}

// RegisterTenant registers a tenant and its metadata source.
func (m *Manager) RegisterTenant(cfg TenantConfig) error {
	if cfg.ID == "" {
		return fmt.Errorf("tenant ID is required")
	}

	m.tenantsMu.Lock()
	defer m.tenantsMu.Unlock()
	if _, exists := m.tenants[cfg.ID]; exists {
		return fmt.Errorf("tenant %q is already registered", cfg.ID)
	}
	m.tenants[cfg.ID] = &tenantState{cfg: cfg}
	return nil
}

func (m *Manager) tenantState(tenantID TenantID) (*tenantState, error) {
	m.tenantsMu.RLock()
	state := m.tenants[tenantID]
	m.tenantsMu.RUnlock()
	if state == nil {
		return nil, fmt.Errorf("%w: %q", ErrTenantNotFound, tenantID)
	}
	return state, nil
}

// Current returns the active immutable snapshot for a tenant.
func (m *Manager) Current(tenantID TenantID) (*Snapshot, error) {
	state, err := m.tenantState(tenantID)
	if err != nil {
		return nil, err
	}
	state.mu.RLock()
	defer state.mu.RUnlock()
	if state.current == nil {
		return nil, fmt.Errorf("%w: %q", ErrNoSnapshot, tenantID)
	}
	return state.current, nil
}

// TenantStatus is a point-in-time view of one tenant's rotation state.
type TenantStatus struct {
	Tenant             TenantID
	Registered         bool
	HasCurrent         bool
	Generation         uint64
	HistoryGenerations []uint64
	LastRefreshedAt    time.Time
	LastLatency        time.Duration
	LastError          string
}

// TenantStatus returns status and bounded rollback history for a tenant.
func (m *Manager) TenantStatus(tenantID TenantID) (TenantStatus, error) {
	state, err := m.tenantState(tenantID)
	if err != nil {
		return TenantStatus{Tenant: tenantID}, err
	}

	state.mu.RLock()
	defer state.mu.RUnlock()
	status := TenantStatus{
		Tenant:          state.cfg.ID,
		Registered:      true,
		LastRefreshedAt: state.lastRefreshed,
		LastLatency:     state.lastLatency,
	}
	if state.lastError != nil {
		status.LastError = state.lastError.Error()
	}
	if state.current != nil {
		status.HasCurrent = true
		status.Generation = state.current.Generation
	}
	status.HistoryGenerations = make([]uint64, 0, len(state.history))
	for _, snapshot := range state.history {
		if snapshot != nil {
			status.HistoryGenerations = append(status.HistoryGenerations, snapshot.Generation)
		}
	}
	return status, nil
}

// Refresh fetches, validates, and atomically publishes a new metadata snapshot.
// Concurrent Refresh calls for the same tenant are coalesced into one fetch and
// publication. Different tenants refresh independently.
func (m *Manager) Refresh(ctx context.Context, tenantID TenantID) (*Snapshot, error) {
	state, err := m.tenantState(tenantID)
	if err != nil {
		return nil, err
	}
	m.opts.metrics.RefreshCalls.Add(1)

	m.flightMu.Lock()
	if call, exists := m.flights[tenantID]; exists {
		m.flightMu.Unlock()
		return m.waitForCall(ctx, call)
	}
	call := &refreshCall{done: make(chan struct{})}
	m.flights[tenantID] = call
	m.flightMu.Unlock()

	snapshot, refreshErr := m.refreshOnce(ctx, state)
	call.snapshot = snapshot
	call.err = refreshErr
	close(call.done)

	m.flightMu.Lock()
	delete(m.flights, tenantID)
	m.flightMu.Unlock()

	return snapshot, refreshErr
}

func (m *Manager) waitForCall(ctx context.Context, call *refreshCall) (*Snapshot, error) {
	select {
	case <-call.done:
		return call.snapshot, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (m *Manager) refreshOnce(parent context.Context, state *tenantState) (snapshot *Snapshot, err error) {
	m.opts.metrics.RefreshExecutions.Add(1)

	ctx, cancel := context.WithTimeout(parent, m.opts.refreshTimeout)
	defer cancel()

	start := m.opts.clock.Now()
	defer func() {
		latency := m.opts.clock.Now().Sub(start)
		m.opts.metrics.recordRefreshLatency(latency)
		if err != nil {
			m.opts.metrics.RefreshFailed.Add(1)
			state.mu.Lock()
			state.lastError = err
			state.mu.Unlock()
			return
		}
		m.opts.metrics.RefreshSucceeded.Add(1)
		state.mu.Lock()
		state.lastError = nil
		state.lastRefreshed = m.opts.clock.Now()
		state.lastLatency = latency
		state.mu.Unlock()
	}()

	raw, err := m.opts.fetcher.FetchMetadata(ctx, state.cfg.ID, state.cfg.MetadataURL)
	if err != nil {
		return nil, &RefreshFailure{Tenant: state.cfg.ID, Stage: "fetch", Cause: err}
	}

	doc, err := m.opts.parser(raw)
	if err != nil {
		return nil, &RefreshFailure{Tenant: state.cfg.ID, Stage: "parse", Cause: err}
	}

	now := m.opts.clock.Now()
	doc.TenantID = state.cfg.ID
	doc.URL = state.cfg.MetadataURL
	doc.FetchedAt = now

	if err := m.validateDocument(ctx, state, doc, now); err != nil {
		return nil, &RefreshFailure{Tenant: state.cfg.ID, Stage: "validate", Cause: err}
	}

	candidate := &Snapshot{Tenant: state.cfg.ID, Document: doc}
	if err := m.commit(state, candidate, now); err != nil {
		return nil, &RefreshFailure{Tenant: state.cfg.ID, Stage: "commit", Cause: err}
	}
	return candidate, nil
}

func (m *Manager) validateDocument(ctx context.Context, state *tenantState, doc *Document, now time.Time) error {
	if doc.EntityID == "" {
		return fmt.Errorf("%w: missing entity ID", ErrInvalidMetadata)
	}
	if state.cfg.ExpectedEntityID != "" && doc.EntityID != state.cfg.ExpectedEntityID {
		return fmt.Errorf("%w: got %q want %q", ErrEntityIDMismatch, doc.EntityID, state.cfg.ExpectedEntityID)
	}
	if !doc.ValidUntil.IsZero() && !now.Before(doc.ValidUntil) {
		return fmt.Errorf("%w: validUntil=%s", ErrMetadataExpired, doc.ValidUntil.UTC().Format(time.RFC3339))
	}
	if len(doc.Certificates) == 0 {
		return fmt.Errorf("%w", ErrNoValidCertificate)
	}
	if len(doc.Certificates) > m.opts.maxCertificates {
		return fmt.Errorf("%w: %d certificates exceed limit %d", ErrInvalidMetadata, len(doc.Certificates), m.opts.maxCertificates)
	}

	hasValidCertificate := false
	for _, cert := range doc.Certificates {
		if certificateValidAt(cert, now) {
			hasValidCertificate = true
			break
		}
	}
	if !hasValidCertificate {
		return fmt.Errorf("%w: all certificates are outside their validity window", ErrNoValidCertificate)
	}

	for _, validator := range m.opts.validators {
		if validator == nil {
			continue
		}
		if err := validator.ValidateMetadata(ctx, doc); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) commit(state *tenantState, candidate *Snapshot, now time.Time) error {
	state.mu.Lock()
	defer state.mu.Unlock()

	previous := state.current
	generation := uint64(1)
	if previous != nil {
		generation = previous.Generation + 1
	}
	candidate.Generation = generation
	candidate.ActivatedAt = now
	candidate.ExpectedAudience = state.cfg.ExpectedAudience
	candidate.Trust = m.buildTrustBundle(previous, candidate.Document, generation, now)

	if previous != nil {
		state.history = append([]*Snapshot{previous}, state.history...)
	}
	if m.opts.historyLimit >= 0 && len(state.history) > m.opts.historyLimit {
		state.history = state.history[:m.opts.historyLimit]
	}
	state.current = candidate
	return nil
}

func (m *Manager) buildTrustBundle(previous *Snapshot, doc *Document, generation uint64, now time.Time) *TrustBundle {
	entries := make([]TrustEntry, 0, len(doc.Certificates)+1)
	activeIDs := make(map[string]struct{}, len(doc.Certificates))

	for _, cert := range doc.Certificates {
		if cert == nil {
			continue
		}
		id := cert.Fingerprint()
		activeIDs[id] = struct{}{}
		retainUntil := cert.NotAfter
		if retainUntil.IsZero() {
			retainUntil = now.Add(DefaultRefreshTimeout)
		}
		entries = append(entries, TrustEntry{
			Certificate: cert,
			Generation:  generation,
			RetainUntil: retainUntil,
		})
	}

	if previous != nil && m.opts.gracePeriod > 0 && previous.Document != nil {
		for _, cert := range previous.Document.Certificates {
			if cert == nil {
				continue
			}
			id := cert.Fingerprint()
			if _, exists := activeIDs[id]; exists {
				continue
			}
			if !certificateValidAt(cert, now) {
				continue
			}
			retainUntil := now.Add(m.opts.gracePeriod)
			if !cert.NotAfter.IsZero() && cert.NotAfter.Before(retainUntil) {
				retainUntil = cert.NotAfter
			}
			if !retainUntil.After(now) {
				continue
			}
			entries = append(entries, TrustEntry{
				Certificate: cert,
				Generation:  previous.Generation,
				RetainUntil: retainUntil,
			})
		}
	}

	return &TrustBundle{Entries: entries}
}

// Rollback restores the most recently retained previous snapshot. The current
// snapshot becomes the first rollback candidate, so Rollback can toggle back
// and forth between the two latest generations.
func (m *Manager) Rollback(_ context.Context, tenantID TenantID) (*Snapshot, error) {
	state, err := m.tenantState(tenantID)
	if err != nil {
		return nil, err
	}

	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.history) == 0 || state.history[0] == nil {
		return nil, fmt.Errorf("%w: tenant=%q", ErrNoRollback, tenantID)
	}

	target := state.history[0]
	current := state.current

	newHistory := make([]*Snapshot, 0, len(state.history))
	if current != nil {
		newHistory = append(newHistory, current)
	}
	newHistory = append(newHistory, state.history[1:]...)
	if m.opts.historyLimit >= 0 && len(newHistory) > m.opts.historyLimit {
		newHistory = newHistory[:m.opts.historyLimit]
	}
	state.history = newHistory
	state.current = target
	m.opts.metrics.Rollbacks.Add(1)
	return target, nil
}

var _ DocumentValidator = DocumentValidatorFunc(nil)
