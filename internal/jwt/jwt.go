// Package jwt extracts claims from a JWT WITHOUT verifying its signature.
package jwt

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Claims are the subset of registered claims cloud-auth cares about.
type Claims struct {
	Issuer   string
	Subject  string
	Audience string // first audience (convenience); see Audiences for all
	// Audiences is every value of the aud claim.
	Audiences []string
	Expiry    time.Time
}

// HasAudience reports whether aud is one of the token's audiences.
func (c Claims) HasAudience(aud string) bool { return slices.Contains(c.Audiences, aud) }

// rawClaims mirrors the JSON payload; aud may be a string or []string.
type rawClaims struct {
	Iss string          `json:"iss"`
	Sub string          `json:"sub"`
	Aud json.RawMessage `json:"aud"`
	Exp float64         `json:"exp"` // NumericDate: RFC 7519 allows a fraction
}

// payload decodes the payload segment of a compact JWT into v.
func payload(token string, v any) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("jwt: expected 3 segments, got %d", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("jwt: decoding payload: %w", err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("jwt: unmarshaling claims: %w", err)
	}
	return nil
}

// ParseUnverified decodes the payload segment of a compact JWT.
func ParseUnverified(token string) (Claims, error) {
	var rc rawClaims
	if err := payload(token, &rc); err != nil {
		return Claims{}, err
	}
	c := Claims{Issuer: rc.Iss, Subject: rc.Sub}
	if rc.Exp > 0 {
		c.Expiry = time.Unix(int64(rc.Exp), 0)
	}
	c.Audiences, _ = stringOrSlice(rc.Aud)
	if len(c.Audiences) > 0 {
		c.Audience = c.Audiences[0]
	}
	return c, nil
}

// stringOrSlice normalizes a claim encoded as a JSON string or an array of strings; ok is false for any other shape.
func stringOrSlice(raw json.RawMessage) (values []string, ok bool) {
	// null is absence, and it has to be handled BEFORE the string attempt: encoding/json treats null as a no-op and returns no error, so a null claim would silently become []string{""} — one value, the empty string, rather than none.
	if len(raw) == 0 || string(raw) == "null" {
		return nil, true
	}
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return []string{single}, true
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil {
		return nil, false
	}
	return many, true
}

// StringOrSliceClaim reads a claim that a JWT may encode as either a string or an array of strings, and returns nothing when it is absent.
func StringOrSliceClaim(token, name string) ([]string, error) {
	var all map[string]json.RawMessage
	if err := payload(token, &all); err != nil {
		return nil, err
	}
	values, ok := stringOrSlice(all[name])
	if !ok {
		return nil, fmt.Errorf("jwt: claim %q is neither a string nor an array of strings", name)
	}
	return values, nil
}
