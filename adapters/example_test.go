package adapters_test

import (
	"context"
	"log"
	"net/http"

	"github.com/anthropics/anthropic-sdk-go"
	anthropicoption "github.com/anthropics/anthropic-sdk-go/option"

	"github.com/anirudhbiyani/cloud-auth/adapters"
	"github.com/anirudhbiyani/cloud-auth/core"
)

// A long-running program keeps one BearerProvider and never exchanges by hand: the SDK asks it for the token on every request, and it re-exchanges, with a fresh proof, before the token expires. Compiled, not run: it needs a workload identity and a federation rule.
func ExampleNewBearer() {
	// From source.Default().Detect(ctx) and target.For(core.Anthropic).
	var (
		src core.SourceProvider
		ex  core.Exchanger
	)

	bearer := adapters.NewBearer(src, ex, core.AnthropicTarget{
		FederationRuleID: "fdrl_01ABCDEFabcdef0123456789XY",
		OrganizationID:   "00000000-0000-0000-0000-000000000000",
		ServiceAccountID: "svac_01ABCDEFabcdef0123456789XY",
		TokenAudience:    "https://api.anthropic.com",
	})

	// In the SDK: its middleware hook. openai-go's option.WithMiddleware takes the same value.
	client := anthropic.NewClient(anthropicoption.WithMiddleware(bearer.Middleware))
	_ = client

	// In any other HTTP client: a RoundTripper.
	httpClient := &http.Client{Transport: bearer.Transport(nil)}
	_ = httpClient

	// Or the token itself.
	token, err := bearer.Token(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	_ = token
}
