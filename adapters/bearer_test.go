package adapters

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
	anthropicoption "github.com/anthropics/anthropic-sdk-go/option"
	"github.com/openai/openai-go/v3"
	openaioption "github.com/openai/openai-go/v3/option"

	"github.com/anirudhbiyani/cloud-auth/core"
)

var (
	anthropicTarget = core.AnthropicTarget{
		FederationRuleID: "fdrl_01ABCDEFabcdef0123456789XY",
		OrganizationID:   "00000000-0000-0000-0000-000000000000",
		ServiceAccountID: "svac_01ABCDEFabcdef0123456789XY",
		TokenAudience:    "https://api.anthropic.com",
	}
	openAITarget = core.OpenAITarget{IdentityProviderID: "idp_1", ServiceAccountID: "sa_1"}
)

// proofSource mints a different proof every time, the way a source with a jti does.
type proofSource struct {
	mu     sync.Mutex
	minted int
}

func (s *proofSource) Detect(context.Context) (*core.Runtime, error) {
	return &core.Runtime{Cloud: core.GitHubOIDC, Federatable: true}, nil
}

func (s *proofSource) Mint(_ context.Context, audience string) (*core.SourceToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.minted++
	return &core.SourceToken{Kind: core.OIDC, Value: fmt.Sprintf("proof-%d", s.minted), Audience: audience}, nil
}

// tokenExchanger records every proof it is handed and issues token-N for the Nth, valid for ttl from the clock; the first len(fail) exchanges fail with those errors instead.
type tokenExchanger struct {
	mu     sync.Mutex
	clock  core.Clock
	ttl    time.Duration
	fail   []error
	proofs []string
}

func (e *tokenExchanger) Exchange(_ context.Context, tok *core.SourceToken, target core.Target) (*core.Credentials, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.proofs = append(e.proofs, tok.Reveal())
	if n := len(e.proofs); n <= len(e.fail) {
		return nil, e.fail[n-1]
	}
	return &core.Credentials{
		Cloud:       target.Cloud(),
		AccessToken: fmt.Sprintf("token-%d", len(e.proofs)),
		Expiry:      e.clock.Now().Add(e.ttl),
	}, nil
}

func (e *tokenExchanger) seen() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string{}, e.proofs...)
}

func newBearerFixture(target core.Target, fail ...error) (*BearerProvider, *proofSource, *tokenExchanger, *core.FakeClock) {
	clk := core.NewFakeClock(time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC))
	src, ex := &proofSource{}, &tokenExchanger{clock: clk, ttl: time.Hour, fail: fail}
	p := NewBearer(src, ex, target, WithClock(clk), withJitter(0), withErrorTTL(0))
	p.retryDelay = 0
	return p, src, ex, clk
}

func TestBearerTokenCachesAndRefreshesWithAFreshProof(t *testing.T) {
	p, _, ex, clk := newBearerFixture(anthropicTarget)
	ctx := context.Background()

	for range 3 {
		tok, err := p.Token(ctx)
		if err != nil {
			t.Fatalf("Token: %v", err)
		}
		if tok != "token-1" {
			t.Errorf("token = %q, want the cached token-1", tok)
		}
	}
	if got := ex.seen(); len(got) != 1 {
		t.Fatalf("exchanged %d times within the token's lifetime, want 1: %v", len(got), got)
	}

	// Past expiry the next call re-exchanges, and with a proof that has not been presented before.
	clk.Advance(2 * time.Hour)
	tok, err := p.Token(ctx)
	if err != nil {
		t.Fatalf("Token after expiry: %v", err)
	}
	if tok != "token-2" {
		t.Errorf("token = %q, want the refreshed token-2", tok)
	}
	if got := ex.seen(); len(got) != 2 || got[0] == got[1] {
		t.Errorf("proofs presented = %v, want two different ones: a proof is single-use", got)
	}
}

// Inside the refresh buffer the cached token is still served while a refresh runs behind it, as the SDK adapters do.
func TestBearerRefreshesAheadOfExpiry(t *testing.T) {
	p, _, ex, clk := newBearerFixture(openAITarget)
	ctx := context.Background()
	if _, err := p.Token(ctx); err != nil {
		t.Fatal(err)
	}
	clk.Advance(56 * time.Minute) // inside the default 5m buffer of the 1h token
	tok, err := p.Token(ctx)
	if err != nil || tok != "token-1" {
		t.Fatalf("Token = %q, %v; want the still-valid token-1", tok, err)
	}
	if !eventually(func() bool { return len(ex.seen()) == 2 }) {
		t.Fatalf("no background refresh inside the buffer: %v", ex.seen())
	}
}

func TestBearerInvalidateReExchanges(t *testing.T) {
	p, _, ex, _ := newBearerFixture(openAITarget)
	ctx := context.Background()
	if _, err := p.Token(ctx); err != nil {
		t.Fatal(err)
	}
	p.Invalidate()
	tok, err := p.Token(ctx)
	if err != nil || tok != "token-2" {
		t.Fatalf("Token after Invalidate = %q, %v; want token-2", tok, err)
	}
	if got := ex.seen(); len(got) != 2 || got[0] == got[1] {
		t.Errorf("proofs = %v, want a fresh one for the re-exchange", got)
	}
}

// An Anthropic proof is single-use and its exchanger never resends one, so a transient failure is retried here, each time with a newly minted proof.
func TestBearerRetriesAnthropicWithAFreshProof(t *testing.T) {
	transient := core.Categorize(errors.New("503 from the token endpoint"), core.ErrCategoryNetwork, true)
	p, src, ex, _ := newBearerFixture(anthropicTarget, transient, transient)

	tok, err := p.Token(context.Background())
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if tok != "token-3" {
		t.Errorf("token = %q, want the third attempt's", tok)
	}
	got := ex.seen()
	if len(got) != 3 || got[0] == got[1] || got[1] == got[2] || got[0] == got[2] {
		t.Errorf("proofs = %v, want three different ones", got)
	}
	if src.minted != 3 {
		t.Errorf("minted %d proofs, want one per attempt", src.minted)
	}
}

func TestBearerRetryIsBounded(t *testing.T) {
	transient := core.Categorize(errors.New("503"), core.ErrCategoryNetwork, true)
	p, _, ex, _ := newBearerFixture(anthropicTarget, transient, transient, transient, transient)
	if _, err := p.Token(context.Background()); !core.IsRetryable(err) {
		t.Fatalf("err = %v, want the transient failure after the retries are spent", err)
	}
	if n := len(ex.seen()); n != 3 {
		t.Errorf("exchanged %d times, want the first attempt and two retries", n)
	}
}

// Only what the broker retries: a refusal is final, and the other exchangers retry with the same proof themselves.
func TestBearerDoesNotRetryWhatTheBrokerDoesNot(t *testing.T) {
	transient := core.Categorize(errors.New("503"), core.ErrCategoryNetwork, true)
	refused := core.Categorize(errors.New("401"), core.ErrCategoryAuth, false)
	for name, tc := range map[string]struct {
		target core.Target
		err    error
	}{
		"anthropic, refused":  {anthropicTarget, refused},
		"openai, transient":   {openAITarget, transient},
		"anthropic, uncoded":  {anthropicTarget, errors.New("boom")},
		"openai, refused 401": {openAITarget, refused},
	} {
		t.Run(name, func(t *testing.T) {
			p, _, ex, _ := newBearerFixture(tc.target, tc.err)
			if _, err := p.Token(context.Background()); err == nil {
				t.Fatal("Token succeeded")
			}
			if n := len(ex.seen()); n != 1 {
				t.Errorf("exchanged %d times, want 1", n)
			}
		})
	}
}

func TestBearerRefusesATargetWithNoBearerToken(t *testing.T) {
	clk := core.NewFakeClock(time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC))
	ex := &fakeExchanger{creds: &core.Credentials{Cloud: core.AWS, AccessKeyID: "AKIA", SecretAccessKey: "s", Expiry: clk.Now().Add(time.Hour)}}
	p := NewBearer(&fakeSource{}, ex, core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/r"}, WithClock(clk))
	if _, err := p.Token(context.Background()); err == nil || !strings.Contains(err.Error(), "no bearer token") {
		t.Fatalf("err = %v, want a refusal naming the missing bearer token", err)
	}
}

// recorder is a RoundTripper that keeps the requests it is given.
type recorder struct{ reqs []*http.Request }

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.reqs = append(r.reqs, req)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}, Request: req}, nil
}

func TestBearerTransportAttachesTheTokenToThePlatformHostOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		target core.Target
		url    string
		want   bool
	}{
		"anthropic api":                 {anthropicTarget, "https://api.anthropic.com/v1/messages", true},
		"anthropic api, explicit port":  {anthropicTarget, "https://api.anthropic.com:443/v1/messages", true},
		"anthropic api, upper case":     {anthropicTarget, "https://API.Anthropic.com/v1/messages", true},
		"openai api":                    {openAITarget, "https://api.openai.com/v1/models", true},
		"openai token to anthropic":     {openAITarget, "https://api.anthropic.com/v1/messages", false},
		"another host":                  {anthropicTarget, "https://example.com/v1/messages", false},
		"a look-alike suffix":           {anthropicTarget, "https://api.anthropic.com.example.com/v1/messages", false},
		"a subdomain":                   {anthropicTarget, "https://evil.api.anthropic.com/v1/messages", false},
		"plain http to the api host":    {anthropicTarget, "http://api.anthropic.com/v1/messages", false},
		"the host in the userinfo only": {anthropicTarget, "https://api.anthropic.com@example.com/v1/messages", false},
	} {
		t.Run(name, func(t *testing.T) {
			p, _, ex, _ := newBearerFixture(tc.target)
			rec := &recorder{}
			req, err := http.NewRequest(http.MethodPost, tc.url, strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Api-Key", "sk-from-env")
			if _, err := p.Transport(rec).RoundTrip(req); err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			sent := rec.reqs[0]
			if got := sent.Header.Get("Authorization"); (got == "Bearer token-1") != tc.want {
				t.Errorf("Authorization sent = %q, want attached = %v", got, tc.want)
			}
			if !tc.want {
				if sent != req {
					t.Error("a request for another host must be passed through untouched")
				}
				if len(ex.seen()) != 0 {
					t.Error("a request that gets no token must not cause an exchange")
				}
				return
			}
			// The caller's request is never modified.
			if req.Header.Get("Authorization") != "" || req.Header.Get("X-Api-Key") != "sk-from-env" {
				t.Errorf("the caller's request was modified: %v", req.Header)
			}
			// On Anthropic an API key would win over the bearer token; it is dropped from what is sent.
			if tc.target.Cloud() == core.Anthropic && sent.Header.Get("X-Api-Key") != "" {
				t.Error("X-Api-Key was sent alongside the bearer token")
			}
		})
	}
}

// ForHosts replaces the default host: a gateway named there gets the token, and the platform's own host no longer does.
func TestBearerForHosts(t *testing.T) {
	p, _, _, _ := newBearerFixture(anthropicTarget)
	p.ForHosts("LLM-Gateway.internal.example", "127.0.0.1:8443")
	for raw, want := range map[string]bool{
		"https://llm-gateway.internal.example/v1/messages": true,
		"https://127.0.0.1:8443/v1/messages":               true,
		"http://127.0.0.1:8443/v1/messages":                true, // loopback may be plain http
		"https://127.0.0.1:9000/v1/messages":               false,
		"http://llm-gateway.internal.example/v1/messages":  false,
		"https://api.anthropic.com/v1/messages":            false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.sendsTo(&http.Request{URL: u}); got != want {
			t.Errorf("sendsTo(%s) = %v, want %v", raw, got, want)
		}
	}
}

// A client that follows a redirect calls the transport again for the new host; the token must not go with it.
func TestBearerTransportDoesNotFollowARedirectWithTheToken(t *testing.T) {
	var leaked string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("Authorization")
	}))
	defer other.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token-1" {
			t.Errorf("the API host got Authorization %q", r.Header.Get("Authorization"))
		}
		http.Redirect(w, r, other.URL+"/elsewhere", http.StatusFound)
	}))
	defer api.Close()

	p, _, _, _ := newBearerFixture(openAITarget)
	p.ForHosts(strings.TrimPrefix(api.URL, "http://"))
	client := &http.Client{Transport: p.Transport(nil)}
	resp, err := client.Get(api.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if leaked != "" {
		t.Errorf("the redirect target received Authorization %q", leaked)
	}
}

func TestBearerTransportSurfacesAnExchangeFailure(t *testing.T) {
	refused := core.Categorize(errors.New("401"), core.ErrCategoryAuth, false)
	p, _, _, _ := newBearerFixture(openAITarget, refused)
	rec := &recorder{}
	body := &closeRecorder{Reader: strings.NewReader("{}")}
	req, _ := http.NewRequest(http.MethodPost, "https://api.openai.com/v1/responses", body)
	if _, err := p.Transport(rec).RoundTrip(req); err == nil {
		t.Fatal("RoundTrip succeeded without a token")
	}
	if len(rec.reqs) != 0 {
		t.Error("the request was sent without a token")
	}
	if !body.closed {
		t.Error("a RoundTripper must close the request body when it fails")
	}
}

type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error { c.closed = true; return nil }

var _ http.RoundTripper = bearerTransport{}

// The middleware is each SDK's own hook, and what the SDK then sends is the exchanged token, in place of any API key it found in the environment.
func TestBearerMiddlewareInTheAnthropicSDK(t *testing.T) {
	var gotAuth, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotKey = r.Header.Get("Authorization"), r.Header.Get("X-Api-Key")
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"m","content":[],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	defer srv.Close()
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-from-env")

	p, _, _, _ := newBearerFixture(anthropicTarget)
	p.ForHosts(strings.TrimPrefix(srv.URL, "http://"))
	client := anthropic.NewClient(
		anthropicoption.WithBaseURL(srv.URL),
		anthropicoption.WithMiddleware(p.Middleware),
		anthropicoption.WithMaxRetries(0),
	)
	_, err := client.Messages.New(context.Background(), anthropic.MessageNewParams{
		Model:     "m",
		MaxTokens: 1,
		Messages:  []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock("hi"))},
	})
	if err != nil {
		t.Fatalf("Messages.New: %v", err)
	}
	if gotAuth != "Bearer token-1" {
		t.Errorf("Authorization = %q, want the exchanged token", gotAuth)
	}
	if gotKey != "" {
		t.Errorf("X-Api-Key = %q was sent; it would win over the bearer token", gotKey)
	}
}

func TestBearerMiddlewareInTheOpenAISDK(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id":"m","object":"model","created":1,"owned_by":"o"}`))
	}))
	defer srv.Close()
	t.Setenv("OPENAI_API_KEY", "sk-from-env")

	p, _, _, _ := newBearerFixture(openAITarget)
	p.ForHosts(strings.TrimPrefix(srv.URL, "http://"))
	client := openai.NewClient(
		openaioption.WithBaseURL(srv.URL),
		openaioption.WithMiddleware(p.Middleware),
		openaioption.WithMaxRetries(0),
	)
	if _, err := client.Models.Get(context.Background(), "m"); err != nil {
		t.Fatalf("Models.Get: %v", err)
	}
	if gotAuth != "Bearer token-1" {
		t.Errorf("Authorization = %q, want the exchanged token in place of the environment's key", gotAuth)
	}
}
