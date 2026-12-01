package cli

import (
	"encoding/json"
	"fmt"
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

// formatEnv renders shell export lines for the credentials. The output is meant for eval, and the values come from a remote endpoint, so each one is single-quoted: nothing inside single quotes is interpreted by a POSIX shell. A value with a NUL or a line break is refused, since no credential legitimately has one and a shell variable cannot hold the first.
func formatEnv(c *core.Credentials) (string, error) {
	var b strings.Builder
	for _, kv := range credentialEnv(c) {
		name, value, _ := strings.Cut(kv, "=")
		if strings.ContainsAny(value, "\x00\r\n") {
			return "", fmt.Errorf("refusing to print %s for a shell: the value contains a NUL or a line break", name)
		}
		b.WriteString("export " + name + "='" + strings.ReplaceAll(value, "'", `'\''`) + "'\n")
	}
	return b.String(), nil
}
