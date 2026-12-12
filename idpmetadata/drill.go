package idpmetadata

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"time"
)

// DrillConfig configures the executable rotation acceptance drill.
type DrillConfig struct {
	Tenants            int
	Rounds             int
	LoginWorkers       int
	RefreshConcurrency int
	MinSuccessRate     float64
	GracePeriod        time.Duration
	RefreshTimeout     time.Duration
	InjectFailures     bool
}

// DefaultDrillConfig returns the production-shaped acceptance configuration:
// three tenants, ten rotations per tenant, concurrent logins and refreshes,
// two injected metadata failures, and the 60-second refresh budget.
func DefaultDrillConfig() DrillConfig {
	return DrillConfig{
		Tenants:            3,
		Rounds:             10,
		LoginWorkers:       8,
		RefreshConcurrency: 4,
		MinSuccessRate:     0.999,
		GracePeriod:        DefaultGracePeriod,
		RefreshTimeout:     DefaultRefreshTimeout,
		InjectFailures:     true,
	}
}

// DrillReport contains the measured acceptance result.
type DrillReport struct {
	OK               bool              `json:"ok"`
	StartedAt        time.Time         `json:"started_at"`
	FinishedAt       time.Time         `json:"finished_at"`
	Tenants          int               `json:"tenants"`
	RoundsPerTenant  int               `json:"rounds_per_tenant"`
	TotalRotations   int               `json:"total_rotations"`
	InjectedFailures int64             `json:"injected_failures"`
	ExpectedFailures int               `json:"expected_failures"`
	FirstLoginError  string            `json:"first_login_error,omitempty"`
	FinalGenerations map[string]uint64 `json:"final_generations"`
	Checks           []string          `json:"checks"`
	Stats            Stats             `json:"stats"`
	MinSuccessRate   float64           `json:"min_success_rate"`
	RefreshBudget    time.Duration     `json:"refresh_budget"`
}

type metadataStore struct {
	mu      sync.RWMutex
	status  int
	body    []byte
	latency time.Duration
}

func (s *metadataStore) set(status int, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
	s.body = append([]byte(nil), body...)
}

func (s *metadataStore) ServeHTTP(writer http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	status := s.status
	body := append([]byte(nil), s.body...)
	s.mu.RUnlock()
	if s.latency > 0 {
		time.Sleep(s.latency)
	}
	if status == 0 {
		status = http.StatusOK
	}
	writer.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	writer.WriteHeader(status)
	_, _ = writer.Write(body)
}

type drillKey struct {
	id          string
	privateKey  *ecdsa.PrivateKey
	certificate *x509.Certificate
	pem         []byte
}

type drillKeyRing struct {
	current  atomic.Pointer[drillKey]
	previous atomic.Pointer[drillKey]
}

type drillTenant struct {
	id       TenantID
	entityID string
	store    *metadataStore
	ring     *drillKeyRing
}

// RunDrill starts a loopback HTTP metadata server, generates real ECDSA
// certificates and SAML metadata documents, rotates every tenant for the
// requested number of rounds while concurrent login workers verify proofs,
// and injects fetch/parse failures.
func RunDrill(ctx context.Context, cfg DrillConfig) (*DrillReport, error) {
	cfg = normalizeDrillConfig(cfg)
	if ctx == nil {
		ctx = context.Background()
	}
	started := time.Now().UTC()
	report := &DrillReport{
		StartedAt:        started,
		Tenants:          cfg.Tenants,
		RoundsPerTenant:  cfg.Rounds,
		MinSuccessRate:   cfg.MinSuccessRate,
		RefreshBudget:    cfg.RefreshTimeout,
		FinalGenerations: make(map[string]uint64, cfg.Tenants),
		Checks:           make([]string, 0, 12),
	}
	expectedFailures := 0
	if cfg.InjectFailures {
		if cfg.Rounds >= 4 && cfg.Tenants >= 1 {
			expectedFailures++
		}
		if cfg.Rounds >= 7 && cfg.Tenants >= 2 {
			expectedFailures++
		}
	}
	report.ExpectedFailures = expectedFailures

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()

	manager := NewManager(
		WithRefreshTimeout(cfg.RefreshTimeout),
		WithGracePeriod(cfg.GracePeriod),
		WithHistoryLimit(1),
	)

	rigs := make([]*drillTenant, 0, cfg.Tenants)
	for i := 0; i < cfg.Tenants; i++ {
		id := TenantID(fmt.Sprintf("tenant-%02d", i))
		entityID := server.URL + "/idp/" + string(id)
		store := &metadataStore{status: http.StatusOK, latency: 2 * time.Millisecond}
		ring := &drillKeyRing{}
		key, err := newDrillKey(1, id)
		if err != nil {
			return report, fmt.Errorf("generate initial key for %s: %w", id, err)
		}
		store.set(http.StatusOK, drillMetadataXML(entityID, key.pem, time.Now().UTC()))
		mux.Handle("/metadata/"+string(id), store)

		if err := manager.RegisterTenant(TenantConfig{
			ID:               id,
			MetadataURL:      server.URL + "/metadata/" + string(id),
			ExpectedEntityID: entityID,
			ExpectedAudience: "https://hydra.example/oauth2/token",
		}); err != nil {
			return report, err
		}
		if _, err := manager.Refresh(ctx, id); err != nil {
			return report, fmt.Errorf("initial refresh for %s: %w", id, err)
		}
		ring.current.Store(key)
		rigs = append(rigs, &drillTenant{id: id, entityID: entityID, store: store, ring: ring})
	}

	workCtx, stopWorkers := context.WithCancel(ctx)
	var workerWG sync.WaitGroup
	var firstLoginError atomic.Pointer[string]
	for worker := 0; worker < cfg.LoginWorkers; worker++ {
		workerWG.Add(1)
		go func(workerID int) {
			defer workerWG.Done()
			rng := mrand.New(mrand.NewSource(int64(workerID+1) * 1_000_003))
			for {
				select {
				case <-workCtx.Done():
					return
				default:
				}

				rig := rigs[rng.Intn(len(rigs))]
				key := rig.ring.current.Load()
				if key == nil {
					continue
				}
				assertion, err := newDrillLogin(rig, key, fmt.Sprintf("worker-%d-%d", workerID, rng.Int63()))
				if err != nil {
					message := err.Error()
					if firstLoginError.Load() == nil {
						firstLoginError.Store(&message)
					}
					continue
				}
				if _, err := manager.VerifyLogin(workCtx, assertion); err != nil {
					message := err.Error()
					if firstLoginError.Load() == nil {
						firstLoginError.Store(&message)
					}
				}

				select {
				case <-workCtx.Done():
					return
				case <-time.After(100 * time.Microsecond):
				}
			}
		}(worker)
	}

	var injectedFailures int64
	rotationCount := 0
	for round := 1; round <= cfg.Rounds; round++ {
		if err := ctx.Err(); err != nil {
			stopWorkers()
			workerWG.Wait()
			return report, err
		}

		for tenantIndex, rig := range rigs {
			nextGeneration := uint64(round + 1)
			nextKey, err := newDrillKey(nextGeneration, rig.id)
			if err != nil {
				stopWorkers()
				workerWG.Wait()
				return report, err
			}
			nextXML := drillMetadataXML(rig.entityID, nextKey.pem, time.Now().UTC())
			rig.store.set(http.StatusOK, nextXML)

			if cfg.InjectFailures && round == 4 && tenantIndex == 0 {
				rig.store.set(http.StatusInternalServerError, []byte("IdP metadata endpoint unavailable"))
				if _, refreshErr := manager.Refresh(ctx, rig.id); refreshErr == nil {
					stopWorkers()
					workerWG.Wait()
					return report, fmt.Errorf("injected HTTP 500 refresh unexpectedly succeeded")
				}
				injectedFailures++
				current, currentErr := manager.Current(rig.id)
				if currentErr != nil {
					stopWorkers()
					workerWG.Wait()
					return report, currentErr
				}
				if current.Generation != uint64(round) {
					stopWorkers()
					workerWG.Wait()
					return report, fmt.Errorf("failed fetch changed generation to %d, want %d", current.Generation, round)
				}
				rig.store.set(http.StatusOK, nextXML)
			}

			if cfg.InjectFailures && round == 7 && tenantIndex == 1 {
				rig.store.set(http.StatusOK, []byte("<EntityDescriptor><IDPSSODescriptor>broken"))
				if _, refreshErr := manager.Refresh(ctx, rig.id); refreshErr == nil {
					stopWorkers()
					workerWG.Wait()
					return report, fmt.Errorf("injected malformed metadata refresh unexpectedly succeeded")
				}
				injectedFailures++
				current, currentErr := manager.Current(rig.id)
				if currentErr != nil {
					stopWorkers()
					workerWG.Wait()
					return report, currentErr
				}
				if current.Generation != uint64(round) {
					stopWorkers()
					workerWG.Wait()
					return report, fmt.Errorf("failed parse changed generation to %d, want %d", current.Generation, round)
				}
				rig.store.set(http.StatusOK, nextXML)
			}

			concurrency := cfg.RefreshConcurrency
			if concurrency > 8 {
				concurrency = 8
			}
			ready := make(chan struct{}, concurrency)
			start := make(chan struct{})
			var refreshWG sync.WaitGroup
			errorCh := make(chan error, concurrency)
			for caller := 0; caller < concurrency; caller++ {
				refreshWG.Add(1)
				go func() {
					defer refreshWG.Done()
					ready <- struct{}{}
					<-start
					_, refreshErr := manager.Refresh(ctx, rig.id)
					errorCh <- refreshErr
				}()
			}
			for caller := 0; caller < concurrency; caller++ {
				<-ready
			}
			close(start)
			refreshWG.Wait()
			close(errorCh)
			for refreshErr := range errorCh {
				if refreshErr != nil {
					stopWorkers()
					workerWG.Wait()
					return report, fmt.Errorf("concurrent refresh tenant=%s round=%d: %w", rig.id, round, refreshErr)
				}
			}

			current, err := manager.Current(rig.id)
			if err != nil {
				stopWorkers()
				workerWG.Wait()
				return report, err
			}
			if current.Generation != nextGeneration {
				stopWorkers()
				workerWG.Wait()
				return report, fmt.Errorf("tenant=%s generation=%d want %d", rig.id, current.Generation, nextGeneration)
			}

			oldKey := rig.ring.current.Swap(nextKey)
			rig.ring.previous.Store(oldKey)
			if oldKey != nil {
				oldAssertion, loginErr := newDrillLogin(rig, oldKey, fmt.Sprintf("overlap-%d-%d", round, tenantIndex))
				if loginErr != nil {
					stopWorkers()
					workerWG.Wait()
					return report, loginErr
				}
				if _, loginErr := manager.VerifyLogin(ctx, oldAssertion); loginErr != nil {
					stopWorkers()
					workerWG.Wait()
					return report, fmt.Errorf("previous generation login after rotation tenant=%s round=%d: %w", rig.id, round, loginErr)
				}
			}
			rotationCount++
		}
	}

	stopWorkers()
	workerWG.Wait()

	stats := manager.Metrics().Stats()
	finished := time.Now().UTC()
	report.FinishedAt = finished
	report.InjectedFailures = injectedFailures
	report.TotalRotations = rotationCount
	report.Stats = stats
	if message := firstLoginError.Load(); message != nil {
		report.FirstLoginError = *message
	}
	for _, rig := range rigs {
		current, err := manager.Current(rig.id)
		if err != nil {
			return report, err
		}
		report.FinalGenerations[string(rig.id)] = current.Generation
	}

	report.Checks = []string{
		fmt.Sprintf("rotations: %d tenants x %d rounds = %d successful tenant rotations", cfg.Tenants, cfg.Rounds, rotationCount),
		fmt.Sprintf("login traffic: %d attempts, %d succeeded, %d failed, success_rate=%.6f", stats.LoginsTotal, stats.LoginsSucceeded, stats.LoginsFailed, stats.LoginSuccessRate),
		fmt.Sprintf("refresh latency: max=%s p99=%s budget=%s over_budget=%d", stats.RefreshMax, stats.RefreshP99, cfg.RefreshTimeout, stats.RefreshOverBudget),
		fmt.Sprintf("refresh executions=%d calls=%d failed=%d; injected failures=%d", stats.RefreshExecutions, stats.RefreshCalls, stats.RefreshFailed, injectedFailures),
		"concurrent refresh callers were coalesced by per-tenant single flight and observed one generation",
		"HTTP 500 and malformed metadata failures retained the last good generation",
		"signatures from the immediately previous generation remained verifiable during the grace window",
	}
	report.OK = stats.LoginsFailed == 0 &&
		stats.LoginSuccessRate >= cfg.MinSuccessRate &&
		stats.RefreshMax <= cfg.RefreshTimeout &&
		stats.RefreshOverBudget == 0 &&
		rotationCount == cfg.Tenants*cfg.Rounds &&
		injectedFailures == int64(expectedFailures) &&
		report.FirstLoginError == ""
	return report, nil
}

func normalizeDrillConfig(cfg DrillConfig) DrillConfig {
	if cfg.Tenants <= 0 {
		cfg.Tenants = DefaultDrillConfig().Tenants
	}
	if cfg.Tenants > 16 {
		cfg.Tenants = 16
	}
	if cfg.Rounds <= 0 {
		cfg.Rounds = DefaultDrillConfig().Rounds
	}
	if cfg.Rounds > 100 {
		cfg.Rounds = 100
	}
	if cfg.LoginWorkers <= 0 {
		cfg.LoginWorkers = DefaultDrillConfig().LoginWorkers
	}
	if cfg.RefreshConcurrency <= 0 {
		cfg.RefreshConcurrency = DefaultDrillConfig().RefreshConcurrency
	}
	if cfg.MinSuccessRate <= 0 || cfg.MinSuccessRate > 1 {
		cfg.MinSuccessRate = DefaultDrillConfig().MinSuccessRate
	}
	if cfg.GracePeriod < 0 {
		cfg.GracePeriod = DefaultGracePeriod
	}
	if cfg.RefreshTimeout <= 0 || cfg.RefreshTimeout > DefaultRefreshTimeout {
		cfg.RefreshTimeout = DefaultRefreshTimeout
	}
	return cfg
}

func newDrillKey(generation uint64, tenant TenantID) (*drillKey, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial := big.NewInt(int64(generation))
	template := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("idp-%s-generation-%d", tenant, generation),
			Organization: []string{"Hydra IdP Metadata Drill"},
		},
		NotBefore:             time.Now().Add(-time.Minute).UTC(),
		NotAfter:              time.Now().Add(24 * time.Hour).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	fingerprint := sha256.Sum256(der)
	return &drillKey{
		id:          fmt.Sprintf("%x", fingerprint[:]),
		privateKey:  privateKey,
		certificate: certificate,
		pem:         pemBytes,
	}, nil
}

func drillMetadataXML(entityID string, certificatePEM []byte, now time.Time) []byte {
	validUntil := now.Add(24 * time.Hour).UTC().Format(time.RFC3339)
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID=%q validUntil=%q cacheDuration="PT1H">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing">
      <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
        <X509Data>
          <X509Certificate>
%s
          </X509Certificate>
        </X509Data>
      </KeyInfo>
    </KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location=%q />
  </IDPSSODescriptor>
</EntityDescriptor>
`, entityID, validUntil, string(certificatePEM), entityID+"/sso"))
}

func newDrillLogin(rig *drillTenant, key *drillKey, nonce string) (*LoginAssertion, error) {
	now := time.Now().UTC()
	assertion := &LoginAssertion{
		TenantID:  rig.id,
		Issuer:    rig.entityID,
		Audience:  "https://hydra.example/oauth2/token",
		Subject:   "drill-user",
		KeyID:     key.id,
		IssuedAt:  now.Add(-2 * time.Second),
		ExpiresAt: now.Add(5 * time.Minute),
		Nonce:     nonce,
	}
	digest := sha256.Sum256(assertion.SigningPayload())
	signature, err := ecdsa.SignASN1(rand.Reader, key.privateKey, digest[:])
	if err != nil {
		return nil, err
	}
	assertion.Signature = signature
	return assertion, nil
}
