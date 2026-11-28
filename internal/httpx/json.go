package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// DoJSON sends one JSON request and decodes a 2xx answer into out. name prefixes its errors, label names the endpoint in a transport error, auth sets the credential headers, and onError turns a non-2xx status and its body (capped at 1 MiB) into the error to return.
func DoJSON(ctx context.Context, hc *http.Client, name, method, endpoint, label string, auth func(*http.Request) error, body, out any, onError func(status int, raw []byte) error) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("%s: encoding request: %w", name, err)
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return fmt.Errorf("%s: building request: %w", name, err)
	}
	if err := auth(req); err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %s %s: %w", name, method, label, err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Cap the read: an error body is diagnostics, not a payload, and a misdirected endpoint should not be able to stream into memory.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%s: reading response: %w", name, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return onError(resp.StatusCode, raw)
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s: decoding response: %w", name, err)
	}
	return nil
}

// RedactedPath keeps scheme, host and path for diagnostics and drops the query, which on the cloud admin APIs carries resource ids supplied by the operator.
func RedactedPath(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "(unparseable url)"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

// Sleep waits for d, or until ctx is done.
func Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
