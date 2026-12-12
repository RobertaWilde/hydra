package idpmetadata

import (
	"context"
	"crypto"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

func newVerifierTestManager(t *testing.T, key *drillKey, entityID, audience string) (*Manager, TenantID) {
	t.Helper()
	tenant := TenantID("tenant-verify")
	fetcher := FetcherFunc(func(context.Context, TenantID, string) ([]byte, error) {
		return metadataFor(key, entityID), nil
	})
	manager := NewManager(WithFetcher(fetcher))
	if err := manager.RegisterTenant(TenantConfig{ID: tenant, ExpectedEntityID: entityID, ExpectedAudience: audience}); err != nil {
		t.Fatalf("RegisterTenant: %v", err)
	}
	if _, err := manager.Refresh(context.Background(), tenant); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	return manager, tenant
}

func TestVerifyLoginAcceptsValidECDSAProof(t *testing.T) {
	entity := "https://idp.example/verify"
	audience := "https://hydra.example/token"
	key := mustDrillKey(t, 1, "tenant-verify")
	manager, tenant := newVerifierTestManager(t, key, entity, audience)

	assertion := signLogin(t, testLoginAssertion(tenant, entity, audience, key, time.Now().UTC(), "valid"), key)
	result, err := manager.VerifyLogin(context.Background(), assertion)
	if err != nil {
		t.Fatalf("VerifyLogin: %v", err)
	}
	if result.Generation != 1 || result.CertificateID != key.id {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestVerifyLoginRejectsInvalidProofs(t *testing.T) {
	entity := "https://idp.example/verify-reject"
	audience := "https://hydra.example/token"
	key := mustDrillKey(t, 1, "tenant-reject")
	otherKey := mustDrillKey(t, 2, "tenant-reject")
	manager, tenant := newVerifierTestManager(t, key, entity, audience)
	now := time.Now().UTC()

	t.Run("tampered signature", func(t *testing.T) {
		assertion := signLogin(t, testLoginAssertion(tenant, entity, audience, key, now, "tamper"), key)
		assertion.Signature[0] ^= 0xff
		_, err := manager.VerifyLogin(context.Background(), assertion)
		if !errors.Is(err, ErrLoginRejected) {
			t.Fatalf("error = %v, want ErrLoginRejected", err)
		}
	})

	t.Run("wrong signing key", func(t *testing.T) {
		assertion := signLogin(t, testLoginAssertion(tenant, entity, audience, otherKey, now, "wrong-key"), otherKey)
		_, err := manager.VerifyLogin(context.Background(), assertion)
		if !errors.Is(err, ErrLoginRejected) {
			t.Fatalf("error = %v, want ErrLoginRejected", err)
		}
	})

	t.Run("wrong issuer", func(t *testing.T) {
		assertion := signLogin(t, testLoginAssertion(tenant, "https://idp.example/other", audience, key, now, "issuer"), key)
		_, err := manager.VerifyLogin(context.Background(), assertion)
		if !errors.Is(err, ErrEntityIDMismatch) {
			t.Fatalf("error = %v, want ErrEntityIDMismatch", err)
		}
	})

	t.Run("wrong audience", func(t *testing.T) {
		assertion := signLogin(t, testLoginAssertion(tenant, entity, "https://other.example/audience", key, now, "audience"), key)
		_, err := manager.VerifyLogin(context.Background(), assertion)
		if err == nil {
			t.Fatal("expected audience rejection")
		}
	})

	t.Run("expired", func(t *testing.T) {
		assertion := testLoginAssertion(tenant, entity, audience, key, now.Add(-10*time.Minute), "expired")
		assertion.ExpiresAt = now.Add(-time.Minute)
		signLogin(t, assertion, key)
		_, err := manager.VerifyLogin(context.Background(), assertion)
		if !errors.Is(err, ErrLoginRejected) {
			t.Fatalf("error = %v, want ErrLoginRejected", err)
		}
	})

	t.Run("future issued", func(t *testing.T) {
		assertion := testLoginAssertion(tenant, entity, audience, key, now.Add(time.Hour), "future")
		signLogin(t, assertion, key)
		_, err := manager.VerifyLogin(context.Background(), assertion)
		if err == nil {
			t.Fatal("expected future assertion rejection")
		}
	})

	t.Run("nil assertion", func(t *testing.T) {
		if _, err := manager.VerifyLogin(context.Background(), nil); err == nil {
			t.Fatal("expected nil assertion error")
		}
	})
}

func TestVerifySignatureSupportsRSA(t *testing.T) {
	tenant := TenantID("tenant-rsa")
	entity := "https://idp.example/rsa"
	rsaKey, err := rsa.GenerateKey(crand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "rsa-idp-signer"},
		NotBefore:             time.Now().Add(-time.Minute).UTC(),
		NotAfter:              time.Now().Add(time.Hour).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(crand.Reader, &template, &template, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatalf("create RSA certificate: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	raw := []byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + entity + `">
<IDPSSODescriptor><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>
` + string(pemBytes) + `
</X509Certificate></X509Data></KeyInfo></KeyDescriptor></IDPSSODescriptor></EntityDescriptor>`)
	manager := NewManager(WithFetcher(FetcherFunc(func(context.Context, TenantID, string) ([]byte, error) {
		return raw, nil
	})))
	if err := manager.RegisterTenant(TenantConfig{ID: tenant, ExpectedEntityID: entity}); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Refresh(context.Background(), tenant); err != nil {
		t.Fatalf("Refresh RSA metadata: %v", err)
	}

	payload := []byte("canonical-login-payload")
	digest := sha256.Sum256(payload)
	signature, err := rsa.SignPKCS1v15(crand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("RSA sign: %v", err)
	}
	cert, err := manager.VerifySignature(context.Background(), tenant, payload, signature, "", time.Now().UTC())
	if err != nil {
		t.Fatalf("VerifySignature RSA: %v", err)
	}
	fingerprint := sha256.Sum256(der)
	if cert.ID != hex.EncodeToString(fingerprint[:]) {
		t.Fatalf("RSA certificate ID mismatch: got %s", cert.ID)
	}
}
