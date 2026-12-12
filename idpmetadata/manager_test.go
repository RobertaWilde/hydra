package idpmetadata

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type sequenceResponse struct {
	body []byte
	err  error
}

type sequenceFetcher struct {
	mu        sync.Mutex
	responses []sequenceResponse
	calls     atomic.Int32
}

func (f *sequenceFetcher) FetchMetadata(_ context.Context, _ TenantID, _ string) ([]byte, error) {
	call := f.calls.Add(1) - 1
	f.mu.Lock()
	defer f.mu.Unlock()
	if int(call) >= len(f.responses) {
		return nil, fmt.Errorf("unexpected refresh call %d", call+1)
	}
	response := f.responses[call]
	return append([]byte(nil), response.body...), response.err
}

type blockingFetcher struct {
	body    []byte
	calls   atomic.Int32
	started chan struct{}
	release chan struct{}
}

func (f *blockingFetcher) FetchMetadata(ctx context.Context, _ TenantID, _ string) ([]byte, error) {
	f.calls.Add(1)
	select {
	case f.started <- struct{}{}:
	default:
	}
	select {
	case <-f.release:
		return append([]byte(nil), f.body...), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestManagerRefreshCommitRollbackAndStatus(t *testing.T) {
	ctx := context.Background()
	base := time.Now().UTC()
	clock := &fakeClock{now: base}
	tenant := TenantID("tenant-rollback")
	entity := "https://idp.example/rollback"
	audience := "https://hydra.example/token"
	key1 := mustDrillKey(t, 1, tenant)
	key2 := mustDrillKey(t, 2, tenant)

	fetcher := &sequenceFetcher{responses: []sequenceResponse{
		{body: metadataFor(key1, entity)},
		{body: metadataFor(key2, entity)},
	}}
	manager := NewManager(
		WithFetcher(fetcher),
		WithClock(clock),
		WithGracePeriod(time.Minute),
		WithHistoryLimit(1),
	)
	if err := manager.RegisterTenant(TenantConfig{ID: tenant, ExpectedEntityID: entity, ExpectedAudience: audience}); err != nil {
		t.Fatalf("RegisterTenant: %v", err)
	}

	snapshot1, err := manager.Refresh(ctx, tenant)
	if err != nil {
		t.Fatalf("first Refresh: %v", err)
	}
	if snapshot1.Generation != 1 {
		t.Fatalf("generation = %d, want 1", snapshot1.Generation)
	}
	if len(snapshot1.Trust.Entries) != 1 {
		t.Fatalf("initial trust entries = %d, want 1", len(snapshot1.Trust.Entries))
	}

	snapshot2, err := manager.Refresh(ctx, tenant)
	if err != nil {
		t.Fatalf("second Refresh: %v", err)
	}
	if snapshot2.Generation != 2 {
		t.Fatalf("generation = %d, want 2", snapshot2.Generation)
	}
	if len(snapshot2.Trust.Entries) != 2 {
		t.Fatalf("rotation trust entries = %d, want active plus previous", len(snapshot2.Trust.Entries))
	}
	if snapshot1.Document.Certificates[0].ID != key1.id {
		t.Fatal("old snapshot certificate was mutated")
	}

	status, err := manager.TenantStatus(tenant)
	if err != nil {
		t.Fatalf("TenantStatus: %v", err)
	}
	if status.Generation != 2 || len(status.HistoryGenerations) != 1 || status.HistoryGenerations[0] != 1 {
		t.Fatalf("unexpected status: %+v", status)
	}

	rolledBack, err := manager.Rollback(ctx, tenant)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rolledBack.Generation != 1 {
		t.Fatalf("rollback generation = %d, want 1", rolledBack.Generation)
	}
	current, err := manager.Current(tenant)
	if err != nil || current.Generation != 1 {
		t.Fatalf("Current after rollback = %+v, err=%v", current, err)
	}

	rolledForward, err := manager.Rollback(ctx, tenant)
	if err != nil {
		t.Fatalf("second Rollback should toggle forward: %v", err)
	}
	if rolledForward.Generation != 2 {
		t.Fatalf("toggle generation = %d, want 2", rolledForward.Generation)
	}
}

func TestFailedRefreshRetainsLastGoodSnapshotAndLoginPath(t *testing.T) {
	ctx := context.Background()
	tenant := TenantID("tenant-failure")
	entity := "https://idp.example/failure"
	audience := "https://hydra.example/token"
	key := mustDrillKey(t, 1, tenant)
	networkErr := errors.New("connection reset by peer")

	fetcher := &sequenceFetcher{responses: []sequenceResponse{
		{body: metadataFor(key, entity)},
		{err: networkErr},
		{body: []byte("<EntityDescriptor><broken")},
	}}
	manager := NewManager(WithFetcher(fetcher), WithGracePeriod(time.Minute))
	if err := manager.RegisterTenant(TenantConfig{ID: tenant, ExpectedEntityID: entity, ExpectedAudience: audience}); err != nil {
		t.Fatal(err)
	}

	good, err := manager.Refresh(ctx, tenant)
	if err != nil {
		t.Fatalf("initial Refresh: %v", err)
	}

	_, err = manager.Refresh(ctx, tenant)
	if !errors.Is(err, networkErr) {
		t.Fatalf("fetch error = %v, want wrapped %v", err, networkErr)
	}
	current, _ := manager.Current(tenant)
	if current.Generation != good.Generation {
		t.Fatalf("failed fetch changed generation %d -> %d", good.Generation, current.Generation)
	}

	_, err = manager.Refresh(ctx, tenant)
	if err == nil || !errors.Is(err, ErrInvalidMetadata) {
		t.Fatalf("malformed refresh error = %v, want ErrInvalidMetadata", err)
	}
	current, _ = manager.Current(tenant)
	if current.Generation != 1 {
		t.Fatalf("failed parse changed generation to %d", current.Generation)
	}

	now := time.Now().UTC()
	assertion := signLogin(t, testLoginAssertion(tenant, entity, audience, key, now, "after-failure"), key)
	result, err := manager.VerifyLogin(ctx, assertion)
	if err != nil {
		t.Fatalf("login with retained good metadata failed: %v", err)
	}
	if result.Generation != 1 || result.CertificateID != key.id {
		t.Fatalf("unexpected login result: %+v", result)
	}

	stats := manager.Metrics().Stats()
	if stats.RefreshSucceeded != 1 || stats.RefreshFailed != 2 || stats.LoginsSucceeded != 1 {
		t.Fatalf("unexpected metrics: %+v", stats)
	}
}

func TestConcurrentRefreshCallsAreCoalesced(t *testing.T) {
	ctx := context.Background()
	tenant := TenantID("tenant-concurrent")
	key := mustDrillKey(t, 1, tenant)
	fetcher := &blockingFetcher{
		body:    metadataFor(key, "https://idp.example/concurrent"),
		started: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	manager := NewManager(WithFetcher(fetcher), WithRefreshTimeout(5*time.Second))
	if err := manager.RegisterTenant(TenantConfig{ID: tenant, ExpectedEntityID: "https://idp.example/concurrent"}); err != nil {
		t.Fatal(err)
	}

	const callers = 16
	var wg sync.WaitGroup
	type result struct {
		snapshot *Snapshot
		err      error
	}
	results := make(chan result, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			snapshot, err := manager.Refresh(ctx, tenant)
			results <- result{snapshot: snapshot, err: err}
		}()
	}

	select {
	case <-fetcher.started:
	case <-time.After(2 * time.Second):
		t.Fatal("fetcher was not started")
	}
	time.Sleep(100 * time.Millisecond)
	close(fetcher.release)
	wg.Wait()
	close(results)

	var first *Snapshot
	count := 0
	for item := range results {
		if item.err != nil {
			t.Fatalf("concurrent Refresh returned error: %v", item.err)
		}
		if first == nil {
			first = item.snapshot
		} else if item.snapshot != first {
			t.Fatal("coalesced refresh callers received different snapshots")
		}
		count++
	}
	if count != callers {
		t.Fatalf("received %d results, want %d", count, callers)
	}
	if calls := fetcher.calls.Load(); calls != 1 {
		t.Fatalf("fetcher calls = %d, want exactly 1", calls)
	}
	stats := manager.Metrics().Stats()
	if stats.RefreshCalls != callers || stats.RefreshExecutions != 1 {
		t.Fatalf("metrics calls=%d executions=%d, want %d and 1", stats.RefreshCalls, stats.RefreshExecutions, callers)
	}
}

func TestRefreshTimeoutIsEnforcedAndClampedToSixtySeconds(t *testing.T) {
	ctx := context.Background()
	tenant := TenantID("tenant-timeout")
	fetcher := FetcherFunc(func(ctx context.Context, _ TenantID, _ string) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	manager := NewManager(WithFetcher(fetcher), WithRefreshTimeout(20*time.Millisecond))
	if err := manager.RegisterTenant(TenantConfig{ID: tenant}); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	_, err := manager.Refresh(ctx, tenant)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Refresh error = %v, want context deadline", err)
	}
	if elapsed > time.Second {
		t.Fatalf("timeout refresh took %s, expected about 20ms", elapsed)
	}

	clamped := NewManager(WithRefreshTimeout(2 * time.Minute))
	if clamped.opts.refreshTimeout != DefaultRefreshTimeout {
		t.Fatalf("long timeout = %s, want clamp to %s", clamped.opts.refreshTimeout, DefaultRefreshTimeout)
	}
	defaultManager := NewManager(WithRefreshTimeout(0))
	if defaultManager.opts.refreshTimeout != DefaultRefreshTimeout {
		t.Fatalf("default timeout = %s, want %s", defaultManager.opts.refreshTimeout, DefaultRefreshTimeout)
	}
}

func TestTenantRegistrationIsolation(t *testing.T) {
	ctx := context.Background()
	keyA := mustDrillKey(t, 1, "a")
	keyB := mustDrillKey(t, 1, "b")
	entityA := "https://idp.example/a"
	entityB := "https://idp.example/b"
	fetcher := FetcherFunc(func(_ context.Context, tenant TenantID, _ string) ([]byte, error) {
		switch tenant {
		case "a":
			return metadataFor(keyA, entityA), nil
		case "b":
			return metadataFor(keyB, entityB), nil
		default:
			return nil, fmt.Errorf("unknown tenant %q", tenant)
		}
	})
	manager := NewManager(WithFetcher(fetcher))
	if err := manager.RegisterTenant(TenantConfig{ID: "a", ExpectedEntityID: entityA}); err != nil {
		t.Fatal(err)
	}
	if err := manager.RegisterTenant(TenantConfig{ID: "b", ExpectedEntityID: entityB}); err != nil {
		t.Fatal(err)
	}
	if err := manager.RegisterTenant(TenantConfig{ID: "a"}); err == nil {
		t.Fatal("duplicate tenant registration should fail")
	}

	snapA, err := manager.Refresh(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	snapB, err := manager.Refresh(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	if snapA.Document.EntityID != entityA || snapB.Document.EntityID != entityB {
		t.Fatalf("tenant documents leaked: %q %q", snapA.Document.EntityID, snapB.Document.EntityID)
	}
	if _, err := manager.Current("missing"); !errors.Is(err, ErrTenantNotFound) {
		t.Fatalf("missing tenant error = %v, want ErrTenantNotFound", err)
	}
	if _, err := manager.Rollback(ctx, "missing"); !errors.Is(err, ErrTenantNotFound) {
		t.Fatalf("rollback missing tenant error = %v", err)
	}
}

func TestTenRotationsKeepBoundedHistoryAndLoginsSucceed(t *testing.T) {
	ctx := context.Background()
	tenant := TenantID("tenant-ten-rounds")
	entity := "https://idp.example/ten"
	audience := "https://hydra.example/token"
	keys := make([]*drillKey, 12)
	responses := make([]sequenceResponse, 0, 11)
	for generation := uint64(1); generation <= 11; generation++ {
		keys[generation] = mustDrillKey(t, generation, tenant)
		responses = append(responses, sequenceResponse{body: metadataFor(keys[generation], entity)})
	}
	fetcher := &sequenceFetcher{responses: responses}
	manager := NewManager(WithFetcher(fetcher), WithGracePeriod(time.Minute), WithHistoryLimit(1))
	if err := manager.RegisterTenant(TenantConfig{ID: tenant, ExpectedEntityID: entity, ExpectedAudience: audience}); err != nil {
		t.Fatal(err)
	}

	for generation := uint64(1); generation <= 11; generation++ {
		snapshot, err := manager.Refresh(ctx, tenant)
		if err != nil {
			t.Fatalf("rotation %d: %v", generation, err)
		}
		if snapshot.Generation != generation {
			t.Fatalf("rotation %d returned generation %d", generation, snapshot.Generation)
		}
		now := time.Now().UTC()
		assertion := signLogin(t, testLoginAssertion(tenant, entity, audience, keys[generation], now, fmt.Sprintf("round-%d", generation)), keys[generation])
		if _, err := manager.VerifyLogin(ctx, assertion); err != nil {
			t.Fatalf("login during generation %d failed: %v", generation, err)
		}
	}

	status, err := manager.TenantStatus(tenant)
	if err != nil {
		t.Fatal(err)
	}
	if status.Generation != 11 {
		t.Fatalf("final generation = %d, want 11", status.Generation)
	}
	if len(status.HistoryGenerations) != 1 || status.HistoryGenerations[0] != 10 {
		t.Fatalf("history = %v, want only generation 10", status.HistoryGenerations)
	}
	if stats := manager.Metrics().Stats(); stats.RefreshSucceeded != 11 || stats.LoginsSucceeded != 11 || stats.RefreshFailed != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestGracePeriodTrustExpiresWithClock(t *testing.T) {
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)
	clock := &fakeClock{now: base}
	tenant := TenantID("tenant-grace")
	entity := "https://idp.example/grace"
	audience := "https://hydra.example/token"
	key1 := mustDrillKey(t, 1, tenant)
	key2 := mustDrillKey(t, 2, tenant)
	fetcher := &sequenceFetcher{responses: []sequenceResponse{
		{body: metadataFor(key1, entity)},
		{body: metadataFor(key2, entity)},
	}}
	manager := NewManager(WithFetcher(fetcher), WithClock(clock), WithGracePeriod(time.Second))
	if err := manager.RegisterTenant(TenantConfig{ID: tenant, ExpectedEntityID: entity, ExpectedAudience: audience}); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Refresh(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Refresh(ctx, tenant); err != nil {
		t.Fatal(err)
	}

	oldAssertion := signLogin(t, testLoginAssertion(tenant, entity, audience, key1, clock.Now(), "old-within-grace"), key1)
	if _, err := manager.VerifyLogin(ctx, oldAssertion); err != nil {
		t.Fatalf("previous key should be trusted inside grace: %v", err)
	}

	clock.Advance(2 * time.Second)
	oldAssertion = signLogin(t, testLoginAssertion(tenant, entity, audience, key1, clock.Now(), "old-after-grace"), key1)
	if _, err := manager.VerifyLogin(ctx, oldAssertion); !errors.Is(err, ErrLoginRejected) {
		t.Fatalf("old key after grace error = %v, want ErrLoginRejected", err)
	}
	newAssertion := signLogin(t, testLoginAssertion(tenant, entity, audience, key2, clock.Now(), "new-after-grace"), key2)
	if _, err := manager.VerifyLogin(ctx, newAssertion); err != nil {
		t.Fatalf("new key should remain trusted: %v", err)
	}
}

func TestEntityIDMismatchRejectsCandidateAndKeepsNoSnapshot(t *testing.T) {
	ctx := context.Background()
	tenant := TenantID("tenant-mismatch")
	key := mustDrillKey(t, 1, tenant)
	fetcher := FetcherFunc(func(context.Context, TenantID, string) ([]byte, error) {
		return metadataFor(key, "https://idp.example/actual"), nil
	})
	manager := NewManager(WithFetcher(fetcher))
	if err := manager.RegisterTenant(TenantConfig{ID: tenant, ExpectedEntityID: "https://idp.example/expected"}); err != nil {
		t.Fatal(err)
	}
	_, err := manager.Refresh(ctx, tenant)
	if !errors.Is(err, ErrEntityIDMismatch) {
		t.Fatalf("Refresh error = %v, want ErrEntityIDMismatch", err)
	}
	if _, err := manager.Current(tenant); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("Current error = %v, want ErrNoSnapshot", err)
	}
}
