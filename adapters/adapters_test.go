package adapters

import (
	"context"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/anirudhbiyani/cloud-auth/core"
	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"golang.org/x/oauth2"
)

// fakeSource / fakeExchanger let us test adapters without a live cloud.
type fakeSource struct{ minted int }

func (f *fakeSource) Detect(ctx context.Context) (*core.Runtime, error) {
	return &core.Runtime{Cloud: core.GCP, Federatable: true}, nil
}
func (f *fakeSource) Mint(ctx context.Context, audience string) (*core.SourceToken, error) {
	f.minted++
	return &core.SourceToken{Kind: core.OIDC, Value: "jwt", Audience: audience}, nil
}

type fakeExchanger struct {
	creds *core.Credentials
	calls int
}

func (f *fakeExchanger) Exchange(ctx context.Context, tok *core.SourceToken, target core.Target) (*core.Credentials, error) {
	f.calls++
	return f.creds, nil
}

func TestAWSAdapterRetrieveMapsAndCaches(t *testing.T) {
	base := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
	clk := core.NewFakeClock(base)
	src := &fakeSource{}
	ex := &fakeExchanger{creds: &core.Credentials{
		Cloud: core.AWS, AccessKeyID: "AKIA", SecretAccessKey: "sk", SessionToken: "st",
		Expiry: base.Add(time.Hour),
	}}
	target := core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/r"}

	p := NewAWS(src, ex, target, WithClock(clk))

	got, err := p.Retrieve(context.Background())
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	if got.AccessKeyID != "AKIA" || got.SecretAccessKey != "sk" || got.SessionToken != "st" {
		t.Errorf("mapped creds = %+v", got)
	}
	if !got.CanExpire || !got.Expires.Equal(base.Add(time.Hour)) {
		t.Errorf("expiry not propagated: canExpire=%v expires=%v", got.CanExpire, got.Expires)
	}
	// Second call within TTL is cached: no extra mint/exchange.
	if _, err := p.Retrieve(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ex.calls != 1 || src.minted != 1 {
		t.Errorf("expected 1 mint + 1 exchange (cached), got mint=%d exchange=%d", src.minted, ex.calls)
	}
}

// Compile-time proof the adapter satisfies the AWS SDK interface.
var _ awssdk.CredentialsProvider = (*AWSProvider)(nil)

// Each adapter must expose invalidation, or a caller holding a revoked session has no way to recover except waiting out the refresh buffer.
func TestAdaptersExposeInvalidate(t *testing.T) {
	src, ex := &fakeSource{}, &fakeExchanger{}
	target := core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/r"}
	type invalidator interface{ Invalidate() }
	for name, p := range map[string]invalidator{
		"aws":    NewAWS(src, ex, target),
		"gcp":    NewGCP(src, ex, target),
		"azure":  NewAzure(src, ex, target),
		"bearer": NewBearer(src, ex, target),
	} {
		if p == nil {
			t.Errorf("%s adapter does not expose Invalidate", name)
			continue
		}
		p.Invalidate() // must not panic on a cold cache
	}
}

func TestGCPAdapterTokenSource(t *testing.T) {
	base := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
	ex := &fakeExchanger{creds: &core.Credentials{Cloud: core.GCP, AccessToken: "gcp-tok", Expiry: base.Add(time.Hour)}}
	target := core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/1/x"}

	p := NewGCP(&fakeSource{}, ex, target, WithClock(core.NewFakeClock(base)))
	tok, err := p.Token()
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if tok.AccessToken != "gcp-tok" {
		t.Errorf("access token = %q", tok.AccessToken)
	}
	if !tok.Expiry.Equal(base.Add(time.Hour)) {
		t.Errorf("expiry = %v", tok.Expiry)
	}
}

func TestAzureAdapterGetToken(t *testing.T) {
	base := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
	ex := &fakeExchanger{creds: &core.Credentials{Cloud: core.Azure, AccessToken: "entra-tok", Expiry: base.Add(time.Hour)}}
	target := core.AzureTarget{
		Tenant:   "11111111-1111-1111-1111-111111111111",
		ClientID: "22222222-2222-2222-2222-222222222222",
		Scope:    "https://storage.azure.com/.default",
	}

	p := NewAzure(&fakeSource{}, ex, target, WithClock(core.NewFakeClock(base)))
	at, err := p.GetToken(context.Background(), policy.TokenRequestOptions{Scopes: []string{"https://storage.azure.com/.default"}})
	if err != nil {
		t.Fatalf("GetToken: %v", err)
	}
	if at.Token != "entra-tok" {
		t.Errorf("token = %q", at.Token)
	}
	if !at.ExpiresOn.Equal(base.Add(time.Hour)) {
		t.Errorf("expiresOn = %v", at.ExpiresOn)
	}
}

var (
	_ oauth2.TokenSource     = (*GCPProvider)(nil)
	_ azcore.TokenCredential = (*AzureProvider)(nil)
)

// The exchange is bound to one scope; a request for another must be refused, not answered with a token for the wrong service.
func TestAzureAdapterRefusesAnotherScope(t *testing.T) {
	base := time.Date(2026, 7, 4, 12, 0, 0, 0, time.UTC)
	ex := &fakeExchanger{creds: &core.Credentials{Cloud: core.Azure, AccessToken: "entra-tok", Expiry: base.Add(time.Hour)}}
	p := NewAzure(&fakeSource{}, ex, core.AzureTarget{Scope: "https://storage.azure.com/.default"}, WithClock(core.NewFakeClock(base)))

	_, err := p.GetToken(context.Background(), policy.TokenRequestOptions{Scopes: []string{"https://management.azure.com/.default"}})
	if err == nil {
		t.Error("a token for the storage scope was returned for a management request")
	}
}
