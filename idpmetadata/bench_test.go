package idpmetadata

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"testing"
	"time"
)

func BenchmarkVerifyLoginECDSA(b *testing.B) {
	tenant := TenantID("tenant-bench")
	entity := "https://idp.example/bench"
	audience := "https://hydra.example/token"
	key, err := newDrillKey(1, tenant)
	if err != nil {
		b.Fatal(err)
	}
	manager := NewManager(WithFetcher(FetcherFunc(func(context.Context, TenantID, string) ([]byte, error) {
		return metadataFor(key, entity), nil
	})))
	if err := manager.RegisterTenant(TenantConfig{ID: tenant, ExpectedEntityID: entity, ExpectedAudience: audience}); err != nil {
		b.Fatal(err)
	}
	if _, err := manager.Refresh(context.Background(), tenant); err != nil {
		b.Fatal(err)
	}

	now := time.Now().UTC()
	assertion := testLoginAssertion(tenant, entity, audience, key, now, "benchmark")
	digest := sha256.Sum256(assertion.SigningPayload())
	signature, err := ecdsa.SignASN1(nil, key.privateKey, digest[:])
	if err != nil {
		b.Fatal(err)
	}
	assertion.Signature = signature
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := manager.VerifyLogin(ctx, assertion); err != nil {
			b.Fatalf("VerifyLogin: %v", err)
		}
	}
}
