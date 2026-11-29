// Package exchange is the mint-then-exchange step the broker and the adapters share.
package exchange

import (
	"context"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// DefaultRetryDelay is the base wait before re-minting for a single-use-proof target.
const DefaultRetryDelay = 500 * time.Millisecond

// Do mints a proof for the target's audience and exchanges it. An Anthropic proof is single-use, so its exchanger never resends one; a transient failure is retried here instead, up to twice, with a freshly minted proof each time and a wait of retryDelay, then twice that.
func Do(ctx context.Context, src core.SourceProvider, ex core.Exchanger, target core.Target, retryDelay time.Duration) (*core.Credentials, error) {
	tok, err := src.Mint(ctx, target.Audience())
	if err != nil {
		return nil, err
	}
	creds, err := ex.Exchange(ctx, tok, target)
	for attempt := 1; err != nil && attempt <= 2 && target.Cloud() == core.Anthropic && core.IsRetryable(err); attempt++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt) * retryDelay):
		}
		if tok, err = src.Mint(ctx, target.Audience()); err != nil {
			return nil, err
		}
		creds, err = ex.Exchange(ctx, tok, target)
	}
	return creds, err
}
