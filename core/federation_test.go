package core

import (
	"strings"
	"testing"
	"time"
)

func TestParseCloud(t *testing.T) {
	tests := []struct {
		in      string
		want    Cloud
		wantErr bool
	}{
		{"aws", AWS, false},
		{"AWS", AWS, false},
		{"gcp", GCP, false},
		{"azure", Azure, false},
		{" azure ", Azure, false},
		{"oracle", "", true},
		{"", "", true},
	}
	for _, tc := range tests {
		got, err := ParseCloud(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseCloud(%q): want error, got nil", tc.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseCloud(%q): unexpected error %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ParseCloud(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSourceTokenExpired(t *testing.T) {
	base := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
	tok := SourceToken{Expiry: base.Add(1 * time.Minute)}

	// Not yet expired, no skew.
	if tok.Expired(base, 0) {
		t.Error("token should not be expired 1m before expiry with no skew")
	}
	// Skew of 2m makes it count as expired early.
	if !tok.Expired(base, 2*time.Minute) {
		t.Error("token should be considered expired when skew exceeds remaining TTL")
	}
	// Past expiry.
	if !tok.Expired(base.Add(2*time.Minute), 0) {
		t.Error("token past expiry should be expired")
	}
	// Zero expiry means "no expiry known" -> never treated as expired.
	var noExp SourceToken
	if noExp.Expired(base, time.Hour) {
		t.Error("zero-expiry token should not be treated as expired")
	}
}

func TestCredentialsExpired(t *testing.T) {
	base := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
	c := Credentials{Expiry: base.Add(10 * time.Minute)}
	if c.Expired(base, time.Minute) {
		t.Error("creds valid for 10m should not be expired with 1m skew")
	}
	if !c.Expired(base.Add(10*time.Minute), time.Second) {
		t.Error("creds at expiry should be expired")
	}
}

func TestSystemClock(t *testing.T) {
	var c Clock = SystemClock{}
	before := time.Now()
	got := c.Now()
	after := time.Now()
	if got.Before(before) || got.After(after) {
		t.Errorf("SystemClock.Now() = %v, want between %v and %v", got, before, after)
	}
}

func TestFakeClock(t *testing.T) {
	base := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
	fc := NewFakeClock(base)
	if !fc.Now().Equal(base) {
		t.Errorf("FakeClock.Now() = %v, want %v", fc.Now(), base)
	}
	fc.Advance(5 * time.Minute)
	if !fc.Now().Equal(base.Add(5 * time.Minute)) {
		t.Errorf("after Advance, Now() = %v, want %v", fc.Now(), base.Add(5*time.Minute))
	}
}

// Credentials with an unknown expiry must count as expired.
func TestCredentialsWithUnknownExpiryAreExpired(t *testing.T) {
	c := Credentials{Cloud: AWS, AccessKeyID: "ASIA123"} // Expiry zero
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)

	if !c.Expired(now, 0) {
		t.Error("zero Expiry must count as expired")
	}
	if !c.Expired(now.AddDate(-100, 0, 0), 5*time.Minute) {
		t.Error("zero Expiry must count as expired regardless of the reference time")
	}
}

func TestCredentialsExpiryBoundary(t *testing.T) {
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	c := Credentials{Cloud: AWS, Expiry: now.Add(time.Hour)}

	if c.Expired(now, 0) {
		t.Error("valid for another hour, must not be expired")
	}
	if !c.Expired(now, time.Hour) {
		t.Error("a skew equal to the remaining life must count as expired")
	}
	if c.Expired(now, time.Hour-time.Nanosecond) {
		t.Error("one nanosecond inside the window must not be expired")
	}
}

// The opposite convention for SourceToken is deliberate, not an oversight: an AWSSigV4 proof has no exp claim, so failing closed on a zero Expiry would make every EC2 and ECS source permanently unusable.
func TestSourceTokenWithUnknownExpiryIsNotExpired(t *testing.T) {
	sigv4 := SourceToken{Kind: AWSSigV4, Value: `{"url":"..."}`}
	if sigv4.Expired(time.Now(), 0) {
		t.Error("a SigV4 proof carries no exp; it must not be treated as expired")
	}

	jwt := SourceToken{Kind: OIDC, Expiry: time.Now().Add(-time.Minute)}
	if !jwt.Expired(time.Now(), 0) {
		t.Error("an OIDC token past its exp must be expired")
	}
}

// ParseCloud used to reject five of this package's own Cloud constants, because it conflated "a cloud we know" with "a cloud we can obtain credentials for".
func TestParseCloudAcceptsEveryDeclaredCloud(t *testing.T) {
	for _, in := range []string{
		"aws", "gcp", "azure",
		"vault", "okta", "github_oidc", "kubernetes",
		"AWS", "  Azure  ",
	} {
		if _, err := ParseCloud(in); err != nil {
			t.Errorf("ParseCloud(%q) = %v, want nil", in, err)
		}
	}
	for _, in := range []string{"", "amazon", "gcloud", "aws2"} {
		if got, err := ParseCloud(in); err == nil {
			t.Errorf("ParseCloud(%q) = %q, want an error", in, got)
		}
	}
}

// A trust peer is a real cloud but not somewhere a workload can get credentials.
func TestParseFederationTargetRejectsTrustPeers(t *testing.T) {
	for _, in := range []string{"aws", "gcp", "azure"} {
		if _, err := ParseFederationTarget(in); err != nil {
			t.Errorf("ParseFederationTarget(%q) = %v, want nil", in, err)
		}
	}
	for _, in := range []string{"vault", "okta", "github_oidc", "kubernetes"} {
		_, err := ParseFederationTarget(in)
		if err == nil {
			t.Errorf("ParseFederationTarget(%q) should be refused", in)
			continue
		}
		if !strings.Contains(err.Error(), "trust peer") {
			t.Errorf("error for %q should explain why, got %v", in, err)
		}
	}
}
