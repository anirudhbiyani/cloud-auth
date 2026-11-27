package jwt

import (
	"encoding/base64"
	"testing"
)

func TestFractionalExpIsAccepted(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"s","exp":1900000000.5}`))
	c, err := ParseUnverified("h." + payload + ".s")
	if err != nil || c.Expiry.Unix() != 1900000000 {
		t.Fatalf("claims = %+v, err = %v", c, err)
	}
}
