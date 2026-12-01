package adapters

import (
	"context"
	"fmt"
	"slices"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// AzureProvider satisfies azcore.TokenCredential so it can be passed to any Azure SDK client.
type AzureProvider struct {
	cache *credCache
	// scope is the one scope the target's token is issued for; empty when the target is not an AzureTarget.
	scope string
}

func NewAzure(src core.SourceProvider, ex core.Exchanger, target core.Target, opts ...Option) *AzureProvider {
	p := &AzureProvider{cache: newCache(src, ex, target, opts)}
	if t, ok := target.(core.AzureTarget); ok {
		p.scope = t.Scope
	}
	return p
}

// GetToken returns the token for the target's scope. The exchange is bound to that one scope, so a request for any other is refused rather than answered with a token the service will reject: use one AzureProvider per scope.
func (p *AzureProvider) GetToken(ctx context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if p.scope != "" && len(opts.Scopes) > 0 && !slices.Contains(opts.Scopes, p.scope) {
		return azcore.AccessToken{}, fmt.Errorf("cloud-auth/adapters: this credential is bound to scope %q, but %v was requested; "+
			"build one AzureProvider per scope", p.scope, opts.Scopes)
	}
	c, err := p.cache.Get(ctx)
	if err != nil {
		return azcore.AccessToken{}, err
	}
	return azcore.AccessToken{
		Token:     c.Reveal().AccessToken,
		ExpiresOn: c.Expiry,
	}, nil
}

// Invalidate discards the cached credentials so the next call re-exchanges.
func (p *AzureProvider) Invalidate() { p.cache.Invalidate() }
