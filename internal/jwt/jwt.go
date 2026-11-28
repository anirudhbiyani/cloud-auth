// Package jwt extracts claims from a JWT WITHOUT verifying its signature. Decoding is github.com/golang-jwt/jwt/v5's ParseUnverified; this package only maps the claims cloud-auth reads.
package jwt

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"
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

// ParseUnverified decodes the claims of a compact JWT. The signature is never checked: the cloud the token is presented to does that.
func ParseUnverified(token string) (Claims, error) {
	claims := jwt.MapClaims{}
	// An algorithm the library has no verifier for is not an error here: nothing is verified.
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil && !errors.Is(err, jwt.ErrTokenUnverifiable) {
		return Claims{}, fmt.Errorf("jwt: %w", err)
	}
	// null is absence, for every claim.
	maps.DeleteFunc(claims, func(_ string, v any) bool { return v == nil })

	iss, err := claims.GetIssuer()
	if err != nil {
		return Claims{}, fmt.Errorf("jwt: %w", err)
	}
	sub, err := claims.GetSubject()
	if err != nil {
		return Claims{}, fmt.Errorf("jwt: %w", err)
	}
	exp, err := claims.GetExpirationTime()
	if err != nil {
		return Claims{}, fmt.Errorf("jwt: %w", err)
	}
	c := Claims{Issuer: iss, Subject: sub}
	// exp is optional, and a non-positive one is no expiry.
	if exp != nil && exp.Unix() > 0 {
		c.Expiry = exp.Time
	}
	// aud is a string or an array of strings; any other shape is no audience at all.
	c.Audiences, _ = claims.GetAudience()
	if len(c.Audiences) > 0 {
		c.Audience = c.Audiences[0]
	}
	return c, nil
}
