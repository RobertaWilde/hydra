package idpmetadata

import (
	"crypto/ecdsa"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseSAMLMetadataExtractsSigningCertificates(t *testing.T) {
	key := mustDrillKey(t, 1, "tenant-a")
	entityID := "https://idp.example/tenant-a"
	raw := metadataFor(key, entityID)

	doc, err := ParseSAMLMetadata(raw)
	if err != nil {
		t.Fatalf("ParseSAMLMetadata returned error: %v", err)
	}
	if doc.EntityID != entityID {
		t.Fatalf("EntityID = %q, want %q", doc.EntityID, entityID)
	}
	if len(doc.Certificates) != 1 {
		t.Fatalf("len(Certificates) = %d, want 1", len(doc.Certificates))
	}
	cert := doc.Certificates[0]
	if cert.ID != key.id {
		t.Fatalf("certificate ID = %q, want fingerprint %q", cert.ID, key.id)
	}
	if cert.Subject != key.certificate.Subject.String() {
		t.Fatalf("Subject = %q, want %q", cert.Subject, key.certificate.Subject.String())
	}
	if _, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("PublicKey type %T, want *ecdsa.PublicKey", cert.PublicKey)
	}
	if cert.NotAfter.Before(time.Now()) {
		t.Fatalf("certificate NotAfter %s is in the past", cert.NotAfter)
	}
	if doc.ValidUntil.IsZero() || doc.ValidUntil.Before(time.Now()) {
		t.Fatalf("ValidUntil = %s, want future time", doc.ValidUntil)
	}
	if doc.CacheDuration != time.Hour {
		t.Fatalf("CacheDuration = %s, want 1h", doc.CacheDuration)
	}
}

func TestParseSAMLMetadataAcceptsRawBase64Certificate(t *testing.T) {
	key := mustDrillKey(t, 2, "tenant-b")
	encoded := base64.StdEncoding.EncodeToString(key.certificate.Raw)
	raw := []byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/b">
<IDPSSODescriptor>
<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>` + encoded + `</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
</IDPSSODescriptor></EntityDescriptor>`)

	doc, err := ParseSAMLMetadata(raw)
	if err != nil {
		t.Fatalf("ParseSAMLMetadata raw base64: %v", err)
	}
	if len(doc.Certificates) != 1 || doc.Certificates[0].ID != key.id {
		t.Fatalf("unexpected certificates: %+v", doc.Certificates)
	}
}

func TestParseSAMLMetadataSkipsEncryptionKeyDescriptor(t *testing.T) {
	signing := mustDrillKey(t, 1, "tenant-c")
	encryption := mustDrillKey(t, 2, "tenant-c")
	raw := []byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/c">
<IDPSSODescriptor>
<KeyDescriptor use="encryption"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>
` + string(encryption.pem) + `
</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>
` + string(signing.pem) + `
</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
</IDPSSODescriptor></EntityDescriptor>`)

	doc, err := ParseSAMLMetadata(raw)
	if err != nil {
		t.Fatalf("ParseSAMLMetadata: %v", err)
	}
	if len(doc.Certificates) != 1 {
		t.Fatalf("len(Certificates) = %d, want only signing cert", len(doc.Certificates))
	}
	if doc.Certificates[0].ID != signing.id {
		t.Fatalf("extracted %s, want signing key %s", doc.Certificates[0].ID, signing.id)
	}
}

func TestParseSAMLMetadataRejectsInvalidDocuments(t *testing.T) {
	validKey := mustDrillKey(t, 1, "tenant-d")
	badValidUntil := []byte(fmt.Sprintf(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x" validUntil="not-a-time">
<IDPSSODescriptor><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>
%s
</X509Certificate></X509Data></KeyInfo></KeyDescriptor></IDPSSODescriptor></EntityDescriptor>`, string(validKey.pem)))

	tests := []struct {
		name string
		raw  []byte
		want string
	}{
		{name: "empty", raw: nil, want: "empty document"},
		{name: "xml syntax", raw: []byte("<EntityDescriptor><unclosed>"), want: "XML decode"},
		{name: "missing entity", raw: []byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><IDPSSODescriptor/></EntityDescriptor>`), want: "entityID"},
		{name: "missing certificate", raw: []byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x"><IDPSSODescriptor/></EntityDescriptor>`), want: "no signing"},
		{name: "bad certificate", raw: []byte(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x"><IDPSSODescriptor><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>not-a-cert</X509Certificate></X509Data></KeyInfo></KeyDescriptor></IDPSSODescriptor></EntityDescriptor>`), want: "X509Certificate"},
		{name: "bad validUntil", raw: badValidUntil, want: "validUntil"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseSAMLMetadata(tt.raw)
			if err == nil {
				t.Fatalf("expected error containing %q", tt.want)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tt.want)
			}
		})
	}
}

func TestParseISODuration(t *testing.T) {
	tests := []struct {
		input string
		want  time.Duration
	}{
		{input: "PT1H", want: time.Hour},
		{input: "PT30M", want: 30 * time.Minute},
		{input: "PT1H30M", want: 90 * time.Minute},
		{input: "P1D", want: 24 * time.Hour},
		{input: "P7D", want: 7 * 24 * time.Hour},
		{input: "PT45S", want: 45 * time.Second},
		{input: "", want: 0},
	}
	for _, tt := range tests {
		if got := parseISODuration(tt.input); got != tt.want {
			t.Errorf("parseISODuration(%q) = %s, want %s", tt.input, got, tt.want)
		}
	}
}
