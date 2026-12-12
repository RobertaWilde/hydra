package idpmetadata

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ParseSAMLMetadata parses a SAML 2.0 EntityDescriptor document and extracts
// signing certificates from IDPSSODescriptor/KeyDescriptor elements.
//
// The parser uses local XML element names so it accepts the standard SAML and
// XML-DSIG namespace prefixes. Encryption-only key descriptors are ignored
// because they cannot verify login signatures.
func ParseSAMLMetadata(raw []byte) (*Document, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: empty document", ErrInvalidMetadata)
	}

	decoder := xml.NewDecoder(bytes.NewReader(raw))
	decoder.Strict = true

	doc := &Document{Raw: append([]byte(nil), raw...)}
	sum := sha256.Sum256(raw)
	doc.SHA256 = hex.EncodeToString(sum[:])

	currentKeyUse := ""
	inX509Certificate := false
	var certificateText strings.Builder

	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: XML decode: %v", ErrInvalidMetadata, err)
		}

		switch node := token.(type) {
		case xml.StartElement:
			switch node.Name.Local {
			case "EntityDescriptor":
				for _, attr := range node.Attr {
					switch attr.Name.Local {
					case "entityID":
						doc.EntityID = strings.TrimSpace(attr.Value)
					case "validUntil":
						validUntil, parseErr := parseXMLDateTime(strings.TrimSpace(attr.Value))
						if parseErr != nil {
							return nil, fmt.Errorf("%w: validUntil: %v", ErrInvalidMetadata, parseErr)
						}
						doc.ValidUntil = validUntil
					case "cacheDuration":
						doc.CacheDuration = parseISODuration(strings.TrimSpace(attr.Value))
					}
				}
			case "KeyDescriptor":
				currentKeyUse = ""
				for _, attr := range node.Attr {
					if attr.Name.Local == "use" {
						currentKeyUse = strings.ToLower(strings.TrimSpace(attr.Value))
					}
				}
			case "X509Certificate":
				inX509Certificate = true
				certificateText.Reset()
			}
		case xml.CharData:
			if inX509Certificate {
				_, _ = certificateText.Write(node)
			}
		case xml.EndElement:
			switch node.Name.Local {
			case "X509Certificate":
				inX509Certificate = false
				if currentKeyUse == "encryption" {
					certificateText.Reset()
					continue
				}
				cert, parseErr := parseCertificateText(certificateText.String())
				if parseErr != nil {
					return nil, fmt.Errorf("%w: X509Certificate: %v", ErrInvalidMetadata, parseErr)
				}
				doc.Certificates = append(doc.Certificates, cert)
			case "KeyDescriptor":
				currentKeyUse = ""
			}
		}
	}

	if doc.EntityID == "" {
		return nil, fmt.Errorf("%w: missing EntityDescriptor/@entityID", ErrInvalidMetadata)
	}
	if len(doc.Certificates) == 0 {
		return nil, fmt.Errorf("%w: no signing X.509 certificates", ErrInvalidMetadata)
	}
	if len(doc.Certificates) > DefaultMaxCertificates {
		return nil, fmt.Errorf("%w: too many certificates: %d > %d", ErrInvalidMetadata, len(doc.Certificates), DefaultMaxCertificates)
	}

	return doc, nil
}

func parseCertificateText(text string) (*Certificate, error) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil, fmt.Errorf("empty certificate")
	}

	var der []byte
	var pemBytes []byte
	if strings.Contains(trimmed, "-----BEGIN CERTIFICATE-----") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("invalid PEM certificate block")
		}
		der = block.Bytes
		pemBytes = pem.EncodeToMemory(block)
	} else {
		normalized := strings.NewReplacer("\r", "", "\n", "", "\t", "", " ", "").Replace(trimmed)
		decoded, err := base64.StdEncoding.DecodeString(normalized)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(normalized)
			if err != nil {
				return nil, fmt.Errorf("base64 decode: %v", err)
			}
		}
		der = decoded
		pemBytes = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}

	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("x509 parse: %v", err)
	}

	fingerprint := sha256.Sum256(der)
	return &Certificate{
		ID:        hex.EncodeToString(fingerprint[:]),
		Subject:   parsed.Subject.String(),
		Issuer:    parsed.Issuer.String(),
		NotBefore: parsed.NotBefore.UTC(),
		NotAfter:  parsed.NotAfter.UTC(),
		PublicKey: parsed.PublicKey,
		DER:       append([]byte(nil), der...),
		PEM:       pemBytes,
	}, nil
}

func parseXMLDateTime(value string) (time.Time, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	var lastErr error
	for _, layout := range layouts {
		parsed, err := time.Parse(layout, value)
		if err == nil {
			return parsed.UTC(), nil
		}
		lastErr = err
	}
	return time.Time{}, lastErr
}

// parseISODuration parses the subset of ISO-8601 durations commonly used by
// SAML metadata, such as PT1H, PT30M, P1D, and PT1H30M.
func parseISODuration(value string) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	negative := false
	if strings.HasPrefix(value, "-") {
		negative = true
		value = value[1:]
	}
	if !strings.HasPrefix(value, "P") {
		return 0
	}
	value = value[1:]

	var total time.Duration
	inTime := false
	var number strings.Builder
	flush := func(unit byte) {
		if number.Len() == 0 {
			return
		}
		n, err := strconv.ParseInt(number.String(), 10, 64)
		if err != nil {
			number.Reset()
			return
		}
		switch unit {
		case 'Y':
			total += time.Duration(n) * 365 * 24 * time.Hour
		case 'M':
			if inTime {
				total += time.Duration(n) * time.Minute
			} else {
				total += time.Duration(n) * 30 * 24 * time.Hour
			}
		case 'W':
			total += time.Duration(n) * 7 * 24 * time.Hour
		case 'D':
			total += time.Duration(n) * 24 * time.Hour
		case 'H':
			total += time.Duration(n) * time.Hour
		case 'S':
			total += time.Duration(n) * time.Second
		}
		number.Reset()
	}

	for i := 0; i < len(value); i++ {
		ch := value[i]
		if ch == 'T' {
			inTime = true
			continue
		}
		if ch >= '0' && ch <= '9' || ch == '.' {
			_ = number.WriteByte(ch)
			continue
		}
		flush(ch)
	}
	if negative {
		total = -total
	}
	return total
}
