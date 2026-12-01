package cli

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

func TestCredentialProcessJSON(t *testing.T) {
	exp := time.Date(2026, 7, 4, 13, 0, 0, 0, time.UTC)
	creds := &core.Credentials{
		Cloud: core.AWS, AccessKeyID: "AKIA", SecretAccessKey: "sk", SessionToken: "st", Expiry: exp,
	}
	out, err := credentialProcessJSON(creds)
	if err != nil {
		t.Fatalf("credentialProcessJSON: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("not valid JSON: %v", err)
	}
	if got["Version"] != float64(1) {
		t.Errorf("Version = %v, want 1", got["Version"])
	}
	if got["AccessKeyId"] != "AKIA" || got["SecretAccessKey"] != "sk" || got["SessionToken"] != "st" {
		t.Errorf("fields wrong: %v", got)
	}
	if got["Expiration"] != "2026-07-04T13:00:00Z" {
		t.Errorf("Expiration = %v, want RFC3339 UTC", got["Expiration"])
	}
}

func TestFormatEnvAWS(t *testing.T) {
	creds := &core.Credentials{Cloud: core.AWS, AccessKeyID: "AKIA", SecretAccessKey: "sk", SessionToken: "st"}
	out, err := formatEnv(creds)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"export AWS_ACCESS_KEY_ID='AKIA'",
		"export AWS_SECRET_ACCESS_KEY='sk'",
		"export AWS_SESSION_TOKEN='st'",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("env output missing %q; got:\n%s", want, out)
		}
	}
}

func TestFormatEnvBearer(t *testing.T) {
	creds := &core.Credentials{Cloud: core.GCP, AccessToken: "tok"}
	out, err := formatEnv(creds)
	if err != nil || !strings.Contains(out, "tok") {
		t.Errorf("bearer env missing token; got:\n%s (%v)", out, err)
	}
}

// The output is eval'd, and the value comes from a remote endpoint: whatever it contains must reach the variable as data, never run.
func TestFormatEnvQuotesForTheShell(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on this platform")
	}
	for _, value := range []string{"$(echo pwned)", "a; echo pwned", "it's `id` \"x\" $HOME", "two  spaces", `back\slash`} {
		out, err := formatEnv(&core.Credentials{Cloud: core.GCP, AccessToken: value})
		if err != nil {
			t.Fatalf("%q: %v", value, err)
		}
		got, err := exec.Command(sh, "-c", out+`printf %s "$CLOUD_AUTH_ACCESS_TOKEN"`).Output()
		if err != nil || string(got) != value {
			t.Errorf("after eval the variable is %q, want %q (%v)\n%s", got, value, err, out)
		}
	}
	for _, value := range []string{"line\nbreak", "cr\rhere", "nul\x00byte"} {
		if out, err := formatEnv(&core.Credentials{Cloud: core.GCP, AccessToken: value}); err == nil {
			t.Errorf("%q was printed: %s", value, out)
		}
	}
}

// A bearer credential has no place in the credential_process shape; --format json must carry the token itself.
func TestBearerTokenJSONCarriesTheToken(t *testing.T) {
	out, err := bearerTokenJSON(&core.Credentials{Cloud: core.GCP, AccessToken: "ya29.token"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"access_token":"ya29.token"`) {
		t.Errorf("output %s does not carry the access token", out)
	}
}
