package idpmetadata

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func mustDrillKey(t *testing.T, generation uint64, tenant TenantID) *drillKey {
	t.Helper()
	key, err := newDrillKey(generation, tenant)
	if err != nil {
		t.Fatalf("newDrillKey: %v", err)
	}
	return key
}

func metadataFor(key *drillKey, entityID string) []byte {
	return drillMetadataXML(entityID, key.pem, time.Now().UTC())
}

func signLogin(t *testing.T, assertion *LoginAssertion, key *drillKey) *LoginAssertion {
	t.Helper()
	digest := sha256.Sum256(assertion.SigningPayload())
	signature, err := ecdsa.SignASN1(nil, key.privateKey, digest[:])
	if err != nil {
		t.Fatalf("sign login: %v", err)
	}
	assertion.Signature = signature
	return assertion
}

func testLoginAssertion(tenant TenantID, entityID, audience string, key *drillKey, now time.Time, nonce string) *LoginAssertion {
	return &LoginAssertion{
		TenantID:  tenant,
		Issuer:    entityID,
		Audience:  audience,
		Subject:   "tenant-user",
		KeyID:     key.id,
		IssuedAt:  now.Add(-time.Second),
		ExpiresAt: now.Add(5 * time.Minute),
		Nonce:     nonce,
	}
}
