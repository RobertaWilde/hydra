package idpmetadata

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Fetcher retrieves one metadata document for a tenant.
type Fetcher interface {
	FetchMetadata(ctx context.Context, tenant TenantID, location string) ([]byte, error)
}

// FetcherFunc adapts a function to Fetcher.
type FetcherFunc func(ctx context.Context, tenant TenantID, location string) ([]byte, error)

// FetchMetadata implements Fetcher.
func (f FetcherFunc) FetchMetadata(ctx context.Context, tenant TenantID, location string) ([]byte, error) {
	return f(ctx, tenant, location)
}

// HTTPFetcher downloads metadata over HTTP or HTTPS with a bounded body and
// redirect chain. The caller controls the overall deadline through ctx.
type HTTPFetcher struct {
	Client    *http.Client
	MaxBytes  int64
	UserAgent string
	Accept    string
}

// NewHTTPFetcher creates a production-ready default HTTP fetcher.
func NewHTTPFetcher(maxBytes int64) *HTTPFetcher {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxMetadataBytes
	}
	return &HTTPFetcher{
		Client: &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return fmt.Errorf("too many redirects")
				}
				if req.URL == nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
					return fmt.Errorf("unsupported redirect scheme %q", req.URL.Scheme)
				}
				return nil
			},
		},
		MaxBytes:  maxBytes,
		UserAgent: "ory-hydra-idpmetadata/1.0",
		Accept:    "application/samlmetadata+xml, application/xml;q=0.9, text/xml;q=0.8, application/json;q=0.7, */*;q=0.5",
	}
}

// FetchMetadata performs the HTTP GET and returns the bounded response body.
func (f *HTTPFetcher) FetchMetadata(ctx context.Context, _ TenantID, location string) ([]byte, error) {
	if f == nil {
		return nil, fmt.Errorf("nil HTTP fetcher")
	}
	location = strings.TrimSpace(location)
	if location == "" {
		return nil, fmt.Errorf("metadata URL is empty")
	}

	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}
	maxBytes := f.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxMetadataBytes
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	if f.UserAgent != "" {
		req.Header.Set("User-Agent", f.UserAgent)
	}
	if f.Accept != "" {
		req.Header.Set("Accept", f.Accept)
	}

	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
		return nil, fmt.Errorf("unexpected metadata HTTP status %d", response.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read metadata response: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("%w: response exceeds %d bytes", ErrMetadataTooLarge, maxBytes)
	}
	return body, nil
}
