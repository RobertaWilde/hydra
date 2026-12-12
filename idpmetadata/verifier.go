package idpmetadata

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"time"
)

// VerifySignature verifies payload against any certificate currently trusted
// by the tenant's active snapshot. When keyID is empty, every trusted
// certificate is tried. A non-empty keyID is matched against Certificate.ID
// (the SHA-256 DER fingerprint) or Certificate.KeyID.
func (m *Manager) VerifySignature(_ context.Context, tenantID TenantID, payload, signature []byte, keyID string, now time.Time) (*Certificate, error) {
	snapshot, err := m.Current(tenantID)
	if err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = m.opts.clock.Now()
	}

	certificates := snapshot.Trust.CertificatesAt(now)
	if len(certificates) == 0 {
		return nil, &LoginError{Tenant: tenantID, Reason: "no trusted certificates", Cause: ErrNoValidCertificate}
	}

	digest := sha256.Sum256(payload)
	var lastErr error
	for _, cert := range certificates {
		if keyID != "" && cert.ID != keyID && cert.KeyID != keyID {
			continue
		}

		switch publicKey := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			if err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature); err == nil {
				return cert, nil
			} else {
				lastErr = err
			}
		case *ecdsa.PublicKey:
			if ecdsa.VerifyASN1(publicKey, digest[:], signature) {
				return cert, nil
			}
			lastErr = ErrLoginRejected
		case ed25519.PublicKey:
			if ed25519.Verify(publicKey, payload, signature) {
				return cert, nil
			}
			lastErr = ErrLoginRejected
		default:
			lastErr = &LoginError{Tenant: tenantID, Reason: "unsupported public key type"}
		}
	}

	if keyID != "" && lastErr == nil {
		return nil, &LoginError{Tenant: tenantID, Reason: "key ID not present in active trust set", Cause: ErrLoginRejected}
	}
	return nil, &LoginError{Tenant: tenantID, Reason: "signature verification failed", Cause: lastErr}
}

// VerifyLogin validates a canonical login assertion and its signature using the
// tenant's current rotation snapshot.
func (m *Manager) VerifyLogin(ctx context.Context, assertion *LoginAssertion) (result *LoginResult, err error) {
	if assertion == nil {
		return nil, &LoginError{Tenant: "", Reason: "nil assertion"}
	}
	metrics := m.opts.metrics
	metrics.LoginsTotal.Add(1)
	start := m.opts.clock.Now()
	verified := false
	defer func() {
		metrics.recordLoginLatency(m.opts.clock.Now().Sub(start))
		if verified {
			metrics.LoginsSucceeded.Add(1)
		} else {
			metrics.LoginsFailed.Add(1)
		}
	}()

	now := m.opts.clock.Now()
	snapshot, err := m.Current(assertion.TenantID)
	if err != nil {
		return nil, &LoginError{Tenant: assertion.TenantID, Reason: "active snapshot unavailable", Cause: err}
	}

	if assertion.Issuer == "" {
		return nil, &LoginError{Tenant: assertion.TenantID, Reason: "missing issuer"}
	}
	if assertion.Issuer != snapshot.Document.EntityID {
		return nil, &LoginError{
			Tenant: assertion.TenantID,
			Reason: "issuer does not match IdP entity ID",
			Cause:  ErrEntityIDMismatch,
		}
	}

	if assertion.Audience == "" {
		return nil, &LoginError{Tenant: assertion.TenantID, Reason: "missing audience"}
	}
	if snapshot.ExpectedAudience != "" && assertion.Audience != snapshot.ExpectedAudience {
		return nil, &LoginError{Tenant: assertion.TenantID, Reason: "audience does not match tenant configuration"}
	}

	skew := DefaultClockSkew
	if assertion.IssuedAt.IsZero() || assertion.ExpiresAt.IsZero() {
		return nil, &LoginError{Tenant: assertion.TenantID, Reason: "missing issued-at or expiry"}
	}
	if !assertion.ExpiresAt.After(assertion.IssuedAt) {
		return nil, &LoginError{Tenant: assertion.TenantID, Reason: "expiry must be after issued-at"}
	}
	if now.Before(assertion.IssuedAt.Add(-skew)) {
		return nil, &LoginError{Tenant: assertion.TenantID, Reason: "assertion issued in the future"}
	}
	if now.After(assertion.ExpiresAt.Add(skew)) {
		return nil, &LoginError{Tenant: assertion.TenantID, Reason: "assertion expired", Cause: ErrLoginRejected}
	}
	if len(assertion.Signature) == 0 {
		return nil, &LoginError{Tenant: assertion.TenantID, Reason: "missing signature"}
	}

	cert, err := m.VerifySignature(ctx, assertion.TenantID, assertion.SigningPayload(), assertion.Signature, assertion.KeyID, now)
	if err != nil {
		return nil, err
	}

	verified = true
	return &LoginResult{
		Tenant:        assertion.TenantID,
		Generation:    snapshot.Generation,
		CertificateID: cert.Fingerprint(),
		Subject:       cert.Subject,
		VerifiedAt:    now,
	}, nil
}
