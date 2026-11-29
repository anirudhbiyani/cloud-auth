package cli

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// credentialProcessJSON emits the AWS credential_process contract so an existing AWS SDK config can invoke cloud-auth transparently.
func credentialProcessJSON(c *core.Credentials) ([]byte, error) {
	// This contract exists to hand plaintext credentials to an AWS SDK, so Reveal is the point rather than a leak.
	plain := c.Reveal()
	out := map[string]any{
		"Version":         1,
		"AccessKeyId":     plain.AccessKeyID,
		"SecretAccessKey": plain.SecretAccessKey,
		"SessionToken":    plain.SessionToken,
	}
	if !c.Expiry.IsZero() {
		out["Expiration"] = c.Expiry.UTC().Format(time.RFC3339)
	}
	return json.Marshal(out)
}

// bearerTokenJSON renders a bearer credential (GCP, Azure, Anthropic, OpenAI) as JSON. The credential_process shape has no field for one.
func bearerTokenJSON(c *core.Credentials) ([]byte, error) {
	out := map[string]any{
		"cloud":        string(c.Cloud),
		"access_token": c.Reveal().AccessToken,
	}
	if !c.Expiry.IsZero() {
		out["expiry"] = c.Expiry.UTC().Format(time.RFC3339)
	}
	return json.Marshal(out)
}

// formatEnv renders shell export lines for the credentials.
func formatEnv(c *core.Credentials) string {
	var b strings.Builder
	for _, kv := range credentialEnv(c) {
		b.WriteString("export " + kv + "\n")
	}
	return b.String()
}
