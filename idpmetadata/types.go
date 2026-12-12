package idpmetadata

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

const (
	// DefaultRefreshTimeout is the hard upper budget for one complete refresh.
	// It includes fetching, parsing, validation, and snapshot publication.
	DefaultRefreshTimeout = 60 * time.Second

	// DefaultMaxMetadataBytes bounds one metadata response.
	DefaultMaxMetadataBytes int64 = 4 << 20

	// DefaultMaxCertificates bounds the number of signing certificates in one document.
	DefaultMaxCertificates = 16

	// DefaultGracePeriod keeps the immediately previous generation's signing
	// certificates trusted after a successful rotation.
	DefaultGracePeriod = 2 * time.Minute

	// DefaultHistoryLimit retains one previous snapshot for explicit rollback.
	DefaultHistoryLimit = 1

	// DefaultClockSkew allows small clock differences between IdP and login services.
	DefaultClockSkew = 30 * time.Second
)

// TenantID is the stable identifier of a tenant in the metadata registry.
type TenantID string

// Clock abstracts time so tests can exercise grace and expiry boundaries.
type Clock interface {
	Now() time.Time
}

// SystemClock uses the wall clock.
type SystemClock struct{}

// Now returns the current UTC time.
func (SystemClock) Now() time.Time { return time.Now().UTC() }

// TenantConfig is the static registration for one tenant IdP.
type TenantConfig struct {
	ID               TenantID
	MetadataURL      string
	ExpectedEntityID string
	ExpectedAudience string
}

// Certificate is one verified X.509 signing certificate extracted from metadata.
type Certificate struct {
	ID        string
	KeyID     string
	Subject   string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	PublicKey crypto.PublicKey
	DER       []byte
	PEM       []byte
}

// Fingerprint returns the SHA-256 fingerprint of the DER certificate.
func (c *Certificate) Fingerprint() string {
	if c == nil {
		return ""
	}
	if c.ID != "" {
		return c.ID
	}
	sum := sha256.Sum256(c.DER)
	return hex.EncodeToString(sum[:])
}

func certificateValidAt(cert *Certificate, now time.Time) bool {
	if cert == nil || len(cert.DER) == 0 {
		return false
	}
	if !cert.NotBefore.IsZero() && now.Before(cert.NotBefore) {
		return false
	}
	return cert.NotAfter.IsZero() || !now.After(cert.NotAfter)
}

// Document is the parsed and normalized IdP metadata document.
type Document struct {
	TenantID      TenantID
	EntityID      string
	URL           string
	FetchedAt     time.Time
	ValidUntil    time.Time
	CacheDuration time.Duration
	Certificates  []*Certificate
	Raw           []byte
	SHA256        string
}

// ValidCertificates returns signing certificates that are within their validity window.
func (d *Document) ValidCertificates(now time.Time) []*Certificate {
	if d == nil {
		return nil
	}
	out := make([]*Certificate, 0, len(d.Certificates))
	for _, cert := range d.Certificates {
		if certificateValidAt(cert, now) {
			out = append(out, cert)
		}
	}
	return out
}

// TrustEntry binds one certificate to the generation that introduced it and
// the time until which it remains trusted by a snapshot.
type TrustEntry struct {
	Certificate *Certificate
	Generation  uint64
	RetainUntil time.Time
}

// TrustBundle is the immutable trust set used by one metadata generation.
type TrustBundle struct {
	Entries []TrustEntry
}

// CertificatesAt returns all certificates still trusted at now.
func (b *TrustBundle) CertificatesAt(now time.Time) []*Certificate {
	if b == nil {
		return nil
	}
	seen := make(map[string]struct{}, len(b.Entries))
	out := make([]*Certificate, 0, len(b.Entries))
	for _, entry := range b.Entries {
		cert := entry.Certificate
		if cert == nil || !certificateValidAt(cert, now) {
			continue
		}
		if !entry.RetainUntil.IsZero() && now.After(entry.RetainUntil) {
			continue
		}
		id := cert.Fingerprint()
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, cert)
	}
	return out
}

// Snapshot is an immutable published metadata generation.
type Snapshot struct {
	Tenant           TenantID
	Generation       uint64
	ExpectedAudience string
	Document         *Document
	Trust            *TrustBundle
	ActivatedAt      time.Time
}

// LoginAssertion is the canonical login proof checked against IdP metadata.
//
// Production SAML/OIDC adapters map their signed assertion or token signature
// to Manager.VerifySignature. The fields here give the rotation component a
// complete, testable login decision path without depending on a SAML library.
type LoginAssertion struct {
	TenantID  TenantID
	Issuer    string
	Audience  string
	Subject   string
	KeyID     string
	IssuedAt  time.Time
	ExpiresAt time.Time
	Nonce     string
	Signature []byte
}

// SigningPayload returns the domain-separated canonical bytes covered by Signature.
func (a *LoginAssertion) SigningPayload() []byte {
	return []byte(strings.Join([]string{
		"idpmetadata-login-v1",
		string(a.TenantID),
		a.Issuer,
		a.Audience,
		a.Subject,
		a.IssuedAt.UTC().Format(time.RFC3339Nano),
		a.ExpiresAt.UTC().Format(time.RFC3339Nano),
		a.Nonce,
	}, "\n"))
}

// LoginResult describes a successful login verification.
type LoginResult struct {
	Tenant        TenantID
	Generation    uint64
	CertificateID string
	Subject       string
	VerifiedAt    time.Time
}
