package jwt

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func makeJWT(t *testing.T, payload map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	header := map[string]any{"alg": "RS256", "typ": "JWT"}
	return enc(header) + "." + enc(payload) + ".c2lnbmF0dXJl"
}

func TestParseUnverifiedExtractsClaims(t *testing.T) {
	exp := time.Date(2026, 7, 4, 13, 0, 0, 0, time.UTC).Unix()
	tok := makeJWT(t, map[string]any{
		"iss": "https://accounts.google.com",
		"sub": "1234567890",
		"aud": "sts.amazonaws.com",
		"exp": exp,
	})

	c, err := ParseUnverified(tok)
	if err != nil {
		t.Fatalf("ParseUnverified: %v", err)
	}
	if c.Issuer != "https://accounts.google.com" {
		t.Errorf("iss = %q", c.Issuer)
	}
	if c.Subject != "1234567890" {
		t.Errorf("sub = %q", c.Subject)
	}
	if c.Audience != "sts.amazonaws.com" {
		t.Errorf("aud = %q", c.Audience)
	}
	if !c.Expiry.Equal(time.Unix(exp, 0)) {
		t.Errorf("exp = %v, want %v", c.Expiry, time.Unix(exp, 0))
	}
}

func TestParseUnverifiedRejectsMalformed(t *testing.T) {
	for _, tok := range []string{"", "onlyonepart", "two.parts", "a.!!!notbase64!!!.c"} {
		if _, err := ParseUnverified(tok); err == nil {
			t.Errorf("ParseUnverified(%q): expected error, got nil", tok)
		}
	}
}

func TestParseUnverifiedAudienceArray(t *testing.T) {
	// OIDC aud may be a string OR an array of strings.
	tok := makeJWT(t, map[string]any{"aud": []string{"api://AzureADTokenExchange", "other"}})
	c, err := ParseUnverified(tok)
	if err != nil {
		t.Fatalf("ParseUnverified: %v", err)
	}
	if c.Audience != "api://AzureADTokenExchange" {
		t.Errorf("aud = %q, want first element of array", c.Audience)
	}
	if len(c.Audiences) != 2 || c.Audiences[0] != "api://AzureADTokenExchange" || c.Audiences[1] != "other" {
		t.Errorf("Audiences = %v, want both entries preserved", c.Audiences)
	}
	if !c.HasAudience("other") || c.HasAudience("missing") {
		t.Errorf("HasAudience membership wrong: %v", c.Audiences)
	}
}

func TestParseUnverifiedAudienceStringSetsSlice(t *testing.T) {
	tok := makeJWT(t, map[string]any{"aud": "sts.amazonaws.com"})
	c, _ := ParseUnverified(tok)
	if len(c.Audiences) != 1 || c.Audiences[0] != "sts.amazonaws.com" {
		t.Errorf("Audiences = %v, want single-element slice", c.Audiences)
	}
	if !c.HasAudience("sts.amazonaws.com") {
		t.Error("HasAudience should match the single string aud")
	}
}

// The aud claim's shapes.
func TestAudienceShapes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		aud     any
		want    []string
		wantOne string
	}{
		{"a single string", "sts.amazonaws.com", []string{"sts.amazonaws.com"}, "sts.amazonaws.com"},
		{"an array", []string{"a", "b"}, []string{"a", "b"}, "a"},
		{"an empty array", []string{}, []string{}, ""},
		// Not an audience of any kind.
		{"a number", 42, nil, ""},
		{"an object", map[string]any{"a": "b"}, nil, ""},
		{"an array of numbers", []int{1, 2}, nil, ""},
		// null is absence, for the same reason it is in StringOrSliceClaim: encoding/json treats it as a no-op, so without an explicit check it would silently become one audience that is the empty string.
		{"null", nil, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := ParseUnverified(makeJWT(t, map[string]any{
				"iss": "https://issuer.example.com", "sub": "s", "aud": tc.aud,
			}))
			if err != nil {
				t.Fatalf("ParseUnverified: %v", err)
			}
			if len(c.Audiences) != len(tc.want) {
				t.Fatalf("Audiences = %v, want %v", c.Audiences, tc.want)
			}
			for i := range c.Audiences {
				if c.Audiences[i] != tc.want[i] {
					t.Fatalf("Audiences = %v, want %v", c.Audiences, tc.want)
				}
			}
			if c.Audience != tc.wantOne {
				t.Errorf("Audience = %q, want %q", c.Audience, tc.wantOne)
			}
			// Whatever the shape, an audience nobody put in the token must not come back out — this is the check every exchanger relies on before transmitting a proof.
			if c.HasAudience("some-other-party") {
				t.Error("HasAudience returned true for an audience not in the token")
			}
		})
	}
}

// A missing aud is absence, and must not read as an audience of "".
func TestAudienceAbsent(t *testing.T) {
	c, err := ParseUnverified(makeJWT(t, map[string]any{"iss": "https://x", "sub": "s"}))
	if err != nil {
		t.Fatalf("ParseUnverified: %v", err)
	}
	if len(c.Audiences) != 0 || c.Audience != "" {
		t.Errorf("Audiences = %v, Audience = %q, want both empty", c.Audiences, c.Audience)
	}
	if c.HasAudience("") {
		t.Error("HasAudience(\"\") is true for a token with no aud claim")
	}
}

// exp is optional, and a token without one must parse with a zero expiry rather than fail — core.Credentials treats a zero expiry as already expired, which is the safe reading, and that decision belongs there rather than here.
func TestExpiryIsOptional(t *testing.T) {
	c, err := ParseUnverified(makeJWT(t, map[string]any{"iss": "https://x", "sub": "s"}))
	if err != nil {
		t.Fatalf("ParseUnverified: %v", err)
	}
	if !c.Expiry.IsZero() {
		t.Errorf("Expiry = %v, want the zero time", c.Expiry)
	}

	t.Run("a non-positive exp is also zero", func(t *testing.T) {
		for _, exp := range []int64{0, -1} {
			c, err := ParseUnverified(makeJWT(t, map[string]any{"exp": exp}))
			if err != nil {
				t.Fatalf("ParseUnverified: %v", err)
			}
			if !c.Expiry.IsZero() {
				t.Errorf("exp %d gave Expiry %v, want the zero time", exp, c.Expiry)
			}
		}
	})
}

// A payload that decodes from base64 but is not a JSON object.
func TestParseUnverifiedRejectsNonJSONPayload(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	header := enc([]byte(`{"alg":"RS256"}`))

	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"plain text", []byte("not json at all")},
		{"a JSON array", []byte(`["a","b"]`)},
		{"a bare string", []byte(`"hello"`)},
		{"a bare number", []byte(`42`)},
		{"truncated JSON", []byte(`{"iss":`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseUnverified(header + "." + enc(tc.payload) + ".c2ln")
			if err == nil {
				t.Fatal("a payload that is not a JSON object was accepted")
			}
			if !strings.Contains(err.Error(), "unmarshaling claims") {
				t.Errorf("error = %q, want it to distinguish a decode failure from a "+
					"parse failure", err)
			}
		})
	}
}

// StringOrSliceClaim reads a claim outside the registered set, for the one caller that needs it: "https://aws.amazon.com/roles", which STS reads for sts:RoleAuthorizedByIdp.

// rawJWT builds a token from an already-encoded payload segment, so a test can supply a payload that is not valid JSON.
func rawJWT(payloadSegment string) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]any{"alg": "RS256"}) + "." + payloadSegment + ".c2ln"
}

const rolesClaim = "https://aws.amazon.com/roles"

func TestStringOrSliceClaimShapes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload map[string]any
		want    []string
	}{
		{
			name:    "a single string",
			payload: map[string]any{rolesClaim: "arn:aws:iam::1:role/a"},
			want:    []string{"arn:aws:iam::1:role/a"},
		},
		{
			name: "an array",
			payload: map[string]any{rolesClaim: []string{
				"arn:aws:iam::1:role/a", "arn:aws:iam::1:role/b",
			}},
			want: []string{"arn:aws:iam::1:role/a", "arn:aws:iam::1:role/b"},
		},
		{
			name:    "an empty array is present but names nothing",
			payload: map[string]any{rolesClaim: []string{}},
			want:    []string{},
		},
		{
			name:    "an empty string is a value, not an absence",
			payload: map[string]any{rolesClaim: ""},
			want:    []string{""},
		},
		{
			// Absent is not an error.
			name:    "absent",
			payload: map[string]any{"sub": "s"},
			want:    nil,
		},
		{
			// null must read as absent, and getting there took two corrections.
			name:    "null is absent, not an empty role",
			payload: map[string]any{rolesClaim: nil},
			want:    nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := StringOrSliceClaim(makeJWT(t, tc.payload), rolesClaim)
			if err != nil {
				t.Fatalf("StringOrSliceClaim: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("got %v, want %v", got, tc.want)
					break
				}
			}
		})
	}
}

// A claim of the wrong JSON type must be an ERROR, not silently nothing.
func TestStringOrSliceClaimRejectsWrongTypes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
	}{
		{"a number", 42},
		{"a boolean", true},
		{"an object", map[string]any{"role": "arn:aws:iam::1:role/a"}},
		{"an array of numbers", []int{1, 2}},
		{"an array of objects", []map[string]string{{"a": "b"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := StringOrSliceClaim(makeJWT(t, map[string]any{rolesClaim: tc.value}), rolesClaim)
			if err == nil {
				t.Fatalf("a %s was accepted, returning %v — a malformed claim must not read "+
					"as an absent one", tc.name, got)
			}
			if !strings.Contains(err.Error(), "neither a string nor an array") {
				t.Errorf("error = %v", err)
			}
			if got != nil {
				t.Errorf("got %v alongside an error; a caller that ignores the error must not "+
					"receive a usable value", got)
			}
		})
	}
}

// Malformed tokens.
func TestStringOrSliceClaimRejectsMalformedTokens(t *testing.T) {
	for _, tc := range []struct {
		name   string
		token  string
		errHas string
	}{
		{"empty", "", "3 segments"},
		{"one segment", "abc", "3 segments"},
		{"two segments", "abc.def", "3 segments"},
		{"four segments", "a.b.c.d", "3 segments"},
		{"payload is not base64", "aGVhZGVy.!!!not-base64!!!.c2ln", "decoding payload"},
		// "+" and "/" belong to standard base64 and not to base64url, so a payload encoded with the wrong alphabet must be refused rather than silently decoded into something else.
		{"payload uses the standard base64 alphabet", "aGVhZGVy.eyJhIjoiYisvIn0=.c2ln", "decoding payload"},
		{"payload is padded", "aGVhZGVy.eyJhIjoiYiJ9==.c2ln", "decoding payload"},
		{"payload is not JSON", rawJWT(base64.RawURLEncoding.EncodeToString([]byte("not json"))), "unmarshaling"},
		{"payload is a JSON array, not an object", rawJWT(
			base64.RawURLEncoding.EncodeToString([]byte(`["a","b"]`))), "unmarshaling"},
		{"payload is a bare string", rawJWT(
			base64.RawURLEncoding.EncodeToString([]byte(`"hello"`))), "unmarshaling"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := StringOrSliceClaim(tc.token, rolesClaim)
			if err == nil {
				t.Fatalf("a malformed token was accepted, returning %v", got)
			}
			if !strings.Contains(err.Error(), tc.errHas) {
				t.Errorf("error = %q, want it to contain %q", err, tc.errHas)
			}
			if got != nil {
				t.Errorf("got %v alongside an error", got)
			}
		})
	}
}

// The claim name is data, not a path expression: a name containing dots or slashes must be looked up literally.
func TestStringOrSliceClaimNameIsLiteral(t *testing.T) {
	tok := makeJWT(t, map[string]any{
		"https://aws.amazon.com/roles": "outer",
		"aws":                          map[string]any{"amazon": map[string]any{"roles": "nested"}},
	})

	got, err := StringOrSliceClaim(tok, rolesClaim)
	if err != nil {
		t.Fatalf("StringOrSliceClaim: %v", err)
	}
	if len(got) != 1 || got[0] != "outer" {
		t.Errorf("got %v, want the literally-named claim", got)
	}

	// A name that does not exist is absent, not a traversal into a nested value.
	nested, err := StringOrSliceClaim(tok, "aws.amazon.roles")
	if err != nil {
		t.Fatalf("StringOrSliceClaim: %v", err)
	}
	if nested != nil {
		t.Errorf("a dotted name traversed into the payload: %v", nested)
	}
}

// A duplicate key is the last one, matching encoding/json — worth pinning because the alternative behaviours (first wins, or an error) are both plausible, and a token crafted with a duplicate is exactly how somebody would try to smuggle a second value past a reader that took the first.
func TestStringOrSliceClaimDuplicateKeyTakesTheLast(t *testing.T) {
	payload := `{"` + rolesClaim + `":"first","` + rolesClaim + `":"second"}`
	got, err := StringOrSliceClaim(rawJWT(base64.RawURLEncoding.EncodeToString([]byte(payload))), rolesClaim)
	if err != nil {
		t.Fatalf("StringOrSliceClaim: %v", err)
	}
	if len(got) != 1 || got[0] != "second" {
		t.Errorf("got %v, want the last value — encoding/json's documented behaviour", got)
	}
}

// This package never verifies a signature and its doc says so.
func TestSignatureIsNotInspected(t *testing.T) {
	tok := makeJWT(t, map[string]any{rolesClaim: "arn:aws:iam::1:role/a"})
	parts := strings.Split(tok, ".")
	tampered := parts[0] + "." + parts[1] + ".!!!not-a-signature!!!"

	got, err := StringOrSliceClaim(tampered, rolesClaim)
	if err != nil {
		t.Fatalf("the signature segment was inspected: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("got %v", got)
	}
}

func FuzzStringOrSliceClaim(f *testing.F) {
	f.Add(makeJWTNoT(map[string]any{rolesClaim: "arn:aws:iam::1:role/a"}), rolesClaim)
	f.Add(makeJWTNoT(map[string]any{rolesClaim: []string{"a", "b"}}), rolesClaim)
	f.Add(makeJWTNoT(map[string]any{"sub": "s"}), rolesClaim)
	f.Add("a.b.c", "aud")
	f.Add("", "")

	f.Fuzz(func(t *testing.T, token, name string) {
		got, err := StringOrSliceClaim(token, name)

		// Never both.
		if err != nil && got != nil {
			t.Fatalf("StringOrSliceClaim(%q, %q) returned both %v and %v", token, name, got, err)
		}
		// An error must name the package, so a caller wrapping it produces something traceable rather than a bare decoder message.
		if err != nil && !strings.HasPrefix(err.Error(), "jwt: ") {
			t.Fatalf("error is not attributed to this package: %v", err)
		}
	})
}

// makeJWTNoT is makeJWT without a *testing.T, for fuzz seeds.
func makeJWTNoT(payload map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]any{"alg": "RS256"}) + "." + enc(payload) + ".c2ln"
}

func TestFractionalExpIsAccepted(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"s","exp":1900000000.5}`))
	c, err := ParseUnverified("h." + payload + ".s")
	if err != nil || c.Expiry.Unix() != 1900000000 {
		t.Fatalf("claims = %+v, err = %v", c, err)
	}
}
