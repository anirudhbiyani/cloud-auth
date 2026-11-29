// Package adapters wraps cloud-auth's mint→exchange flow in each cloud SDK's native credential interface, so a workload drops cloud-auth straight into its existing SDK config with no glue code. For the platforms whose credential is a bearer token (Anthropic, OpenAI), NewBearer is the same cache behind a Token method, an SDK middleware and an http.RoundTripper.
package adapters

import (
	"context"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// newCache builds a credential cache whose fetch mints a source proof and exchanges it at the target.
func newCache(src core.SourceProvider, ex core.Exchanger, target core.Target, opts []Option) *credCache {
	fetch := func(ctx context.Context) (*core.Credentials, error) {
		tok, err := src.Mint(ctx, target.Audience())
		if err != nil {
			return nil, err
		}
		return ex.Exchange(ctx, tok, target)
	}
	return newCredCache(fetch, opts...)
}
