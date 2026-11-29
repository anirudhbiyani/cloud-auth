package adapters

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// bearerRetryDelay is the base wait before re-minting for a single-use-proof target, as in the broker.
const bearerRetryDelay = 500 * time.Millisecond

// bearerHosts are the API hosts each bearer-token platform's token is sent to unless ForHosts says otherwise.
var bearerHosts = map[core.Cloud][]string{
	core.Anthropic: {"api.anthropic.com"},
	core.OpenAI:    {"api.openai.com"},
}

// BearerProvider keeps a bearer token for a target that issues one (Anthropic, OpenAI) fresh: it exchanges on first use, serves the cached token, and re-exchanges before it expires. Every exchange mints a new source proof, which is what a single-use proof needs.
//
// Token returns the token itself. Middleware and Transport attach it to requests, and only to requests for the platform's own API host over https; see ForHosts.
type BearerProvider struct {
	cache      *credCache
	cloud      core.Cloud
	hosts      []string
	retryDelay time.Duration
}

func NewBearer(src core.SourceProvider, ex core.Exchanger, target core.Target, opts ...Option) *BearerProvider {
	p := &BearerProvider{cloud: target.Cloud(), hosts: bearerHosts[target.Cloud()], retryDelay: bearerRetryDelay}
	fetch := func(ctx context.Context) (*core.Credentials, error) {
		tok, err := src.Mint(ctx, target.Audience())
		if err != nil {
			return nil, err
		}
		creds, err := ex.Exchange(ctx, tok, target)
		// An Anthropic proof is single-use, so its exchanger never resends one; a transient failure is retried here with a freshly minted proof, as the broker does.
		for attempt := 1; err != nil && attempt <= 2 && target.Cloud() == core.Anthropic && core.IsRetryable(err); attempt++ {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * p.retryDelay):
			}
			if tok, err = src.Mint(ctx, target.Audience()); err != nil {
				return nil, err
			}
			creds, err = ex.Exchange(ctx, tok, target)
		}
		return creds, err
	}
	p.cache = newCredCache(fetch, opts...)
	return p
}

// ForHosts replaces the hosts the token may be sent to, and returns the provider so it can be chained onto NewBearer. An entry is a host name, or host:port to pin the port too. Use it for a gateway or proxy in front of the platform's API; whatever is named here receives the token.
func (p *BearerProvider) ForHosts(hosts ...string) *BearerProvider {
	p.hosts = nil
	for _, h := range hosts {
		p.hosts = append(p.hosts, strings.ToLower(h))
	}
	return p
}

// Token returns a valid bearer token, exchanging for one if none is cached or the cached one has expired.
func (p *BearerProvider) Token(ctx context.Context) (string, error) {
	c, err := p.cache.Get(ctx)
	if err != nil {
		return "", err
	}
	token := c.Reveal().AccessToken
	if token == "" {
		return "", fmt.Errorf("cloud-auth/adapters: the %s target issued no bearer token; NewBearer is for targets that do (anthropic, openai)", c.Cloud)
	}
	return token, nil
}

// Invalidate discards the cached token so the next call re-exchanges.
func (p *BearerProvider) Invalidate() { p.cache.Invalidate() }

// Middleware sets the Authorization header on a request to the platform's API. Its signature is the Middleware type of both anthropic-sdk-go and openai-go, so it is passed to either SDK as option.WithMiddleware(p.Middleware).
func (p *BearerProvider) Middleware(req *http.Request, next func(*http.Request) (*http.Response, error)) (*http.Response, error) {
	req, err := p.authorize(req)
	if err != nil {
		return nil, err
	}
	return next(req)
}

// Transport wraps base (http.DefaultTransport when nil) in a RoundTripper that sets the Authorization header on requests to the platform's API, for a client that is not one of the SDKs.
func (p *BearerProvider) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return bearerTransport{p: p, base: base}
}

type bearerTransport struct {
	p    *BearerProvider
	base http.RoundTripper
}

func (t bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	out, err := t.p.authorize(req)
	if err != nil {
		// A RoundTripper closes the body even when it fails.
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	return t.base.RoundTrip(out)
}

// authorize returns req with the bearer token attached, or req itself, untouched, when it is not addressed to a host the token is for: a redirect or a shared client must not carry the token somewhere else.
func (p *BearerProvider) authorize(req *http.Request) (*http.Request, error) {
	if !p.sendsTo(req) {
		return req, nil
	}
	token, err := p.Token(req.Context())
	if err != nil {
		return nil, err
	}
	// Never the caller's request: a RoundTripper must not modify it.
	out := req.Clone(req.Context())
	out.Header.Set("Authorization", "Bearer "+token)
	if p.cloud == core.Anthropic {
		// The Anthropic SDK sends ANTHROPIC_API_KEY, when the environment has one, as X-Api-Key, and the API prefers it to the bearer token.
		out.Header.Del("X-Api-Key")
	}
	return out, nil
}

// sendsTo reports whether req goes to one of the provider's hosts over https (or over http to loopback, the rule the exchangers apply to their endpoints).
func (p *BearerProvider) sendsTo(req *http.Request) bool {
	if req.URL == nil {
		return false
	}
	name := strings.ToLower(req.URL.Hostname())
	switch req.URL.Scheme {
	case "https":
	case "http":
		if ip := net.ParseIP(name); name != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return false
		}
	default:
		return false
	}
	host := strings.ToLower(req.URL.Host)
	for _, allowed := range p.hosts {
		if allowed == host || allowed == name {
			return true
		}
	}
	return false
}
