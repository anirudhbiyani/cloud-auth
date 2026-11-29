package broker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/source"
	"github.com/anirudhbiyani/cloud-auth/target"
)

type fakeProvider struct {
	rt      *core.Runtime
	detErr  error
	mintErr error
	mints   int
}

func (f *fakeProvider) Detect(ctx context.Context) (*core.Runtime, error) {
	return f.rt, f.detErr
}
func (f *fakeProvider) Mint(ctx context.Context, aud string) (*core.SourceToken, error) {
	if f.mintErr != nil {
		return nil, f.mintErr
	}
	// mints counts calls so a test can assert a FRESH proof per exchange, and the value carries the count so the exchanger can see they differ.
	f.mints++
	return &core.SourceToken{
		Kind: core.OIDC, Value: fmt.Sprintf("jwt-with-jti-%d", f.mints), Audience: aud,
		Expiry: time.Now().Add(time.Hour),
	}, nil
}

type fakeExchanger struct{ creds *core.Credentials }

func (f *fakeExchanger) Exchange(ctx context.Context, tok *core.SourceToken, tgt core.Target) (*core.Credentials, error) {
	return f.creds, nil
}

func TestExchangeDetectsMintsExchanges(t *testing.T) {
	prov := &fakeProvider{rt: &core.Runtime{Cloud: core.GCP, SubRuntime: "gke", Federatable: true}}
	want := &core.Credentials{Cloud: core.AWS, AccessKeyID: "AKIA"}

	b := New(
		WithRegistry(source.NewRegistry(prov)),
		WithExchangerFor(func(core.Cloud) (core.Exchanger, error) {
			return &fakeExchanger{creds: want}, nil
		}),
	)
	target := core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/r"}
	creds, rt, err := b.Exchange(context.Background(), target)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if creds.AccessKeyID != "AKIA" {
		t.Errorf("creds = %+v", creds)
	}
	if rt.SubRuntime != "gke" {
		t.Errorf("runtime = %+v", rt)
	}
}

func TestExchangeRejectsNonFederatableSource(t *testing.T) {
	// A detected but non-federatable source must fail before any exchange.
	prov := &fakeProvider{
		rt:      &core.Runtime{Cloud: core.AWS, SubRuntime: "eks-pod-identity", Federatable: false},
		mintErr: core.ErrNonFederatableSource,
	}
	b := New(
		WithRegistry(source.NewRegistry(prov)),
		WithExchangerFor(func(core.Cloud) (core.Exchanger, error) {
			return &fakeExchanger{creds: &core.Credentials{}}, nil
		}),
	)
	_, _, err := b.Exchange(context.Background(), core.GCPTarget{WorkloadIdentityPool: "//iam.googleapis.com/projects/1/x"})
	if !errors.Is(err, core.ErrNonFederatableSource) {
		t.Errorf("err = %v, want ErrNonFederatableSource", err)
	}
}

func TestExchangeRequiresAudience(t *testing.T) {
	prov := &fakeProvider{rt: &core.Runtime{Cloud: core.GCP, Federatable: true}}
	b := New(WithRegistry(source.NewRegistry(prov)))
	_, _, err := b.Exchange(context.Background(), core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/r"})
	if err == nil {
		t.Fatal("expected error when audience is empty (fail closed)")
	}
}

// The Claude Platform treats a jti-bearing identity token as single-use: each exchange must present a JWT that has not been exchanged before, and re-presenting one is refused as jti_reused.
func TestEveryExchangeMintsAFreshProof(t *testing.T) {
	prov := &fakeProvider{rt: &core.Runtime{
		Cloud: core.AWS, SubRuntime: "eks-irsa", Federatable: true,
	}}

	var seen []string
	b := New(
		WithRegistry(source.NewRegistry(prov)),
		WithExchangerFor(func(core.Cloud) (core.Exchanger, error) {
			return exchangerFunc(func(_ context.Context, tok *core.SourceToken, _ core.Target) (*core.Credentials, error) {
				seen = append(seen, tok.Reveal())
				return &core.Credentials{
					Cloud: core.AWS, AccessToken: "t", Expiry: time.Now().Add(time.Hour),
				}, nil
			}), nil
		}),
	)

	target := core.AWSTarget{RoleARN: "arn:aws:iam::123456789012:role/r"}
	for range 3 {
		if _, _, err := b.Exchange(context.Background(), target); err != nil {
			t.Fatalf("Exchange: %v", err)
		}
	}

	if prov.mints != 3 {
		t.Errorf("Mint was called %d times for 3 exchanges; a source proof must not be reused",
			prov.mints)
	}
	distinct := map[string]bool{}
	for _, v := range seen {
		distinct[v] = true
	}
	if len(distinct) != 3 {
		t.Errorf("%d distinct proofs across 3 exchanges: %v — re-presenting one is refused as "+
			"jti_reused by the Claude Platform", len(distinct), seen)
	}
}

// exchangerFunc adapts a function to core.Exchanger.
type exchangerFunc func(context.Context, *core.SourceToken, core.Target) (*core.Credentials, error)

func (f exchangerFunc) Exchange(ctx context.Context, tok *core.SourceToken, t core.Target) (*core.Credentials, error) {
	return f(ctx, tok, t)
}

// A transient Anthropic failure is retried with a NEW proof; a refusal is not retried at all.
func TestAnthropicTransientFailureRetriesWithAFreshProof(t *testing.T) {
	target := core.AnthropicTarget{
		FederationRuleID: "fdrl_1", OrganizationID: "00000000-0000-0000-0000-000000000000",
		ServiceAccountID: "svac_1", TokenAudience: "https://api.anthropic.com",
	}
	for name, tc := range map[string]struct {
		failure   error
		wantMints int
		wantOK    bool
	}{
		"transient": {core.ErrNetwork("503"), 2, true},
		"refused":   {core.Categorize(errors.New("401"), core.ErrCategoryAuth, false), 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			prov := &fakeProvider{rt: &core.Runtime{Cloud: core.AWS, Federatable: true}}
			var seen []string
			b := New(WithRegistry(source.NewRegistry(prov)),
				WithExchangerFor(func(core.Cloud) (core.Exchanger, error) {
					return exchangerFunc(func(_ context.Context, tok *core.SourceToken, _ core.Target) (*core.Credentials, error) {
						seen = append(seen, tok.Reveal())
						if len(seen) == 1 {
							return nil, tc.failure
						}
						return &core.Credentials{Cloud: core.Anthropic, AccessToken: "t", Expiry: time.Now().Add(time.Hour)}, nil
					}), nil
				}))
			b.retryDelay = 0
			_, _, err := b.Exchange(context.Background(), target)
			if (err == nil) != tc.wantOK || prov.mints != tc.wantMints {
				t.Fatalf("err = %v, mints = %d; want ok=%v mints=%d", err, prov.mints, tc.wantOK, tc.wantMints)
			}
			if len(seen) == 2 && seen[0] == seen[1] {
				t.Error("the retry re-presented the same single-use proof")
			}
		})
	}
}

// End-to-end exercise of the GCP GCE -> AWS pair (first-class pair #1) through the real source, target and broker code, against fakes that mimic the two services closely enough to catch wiring mistakes:
func googleIDToken(t *testing.T, audience, saUniqueID string) string {
	t.Helper()
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	header := map[string]any{"alg": "RS256", "kid": "abc", "typ": "JWT"}
	// A GCE service-account ID token sets sub AND azp to the SA's numeric unique id, and aud to whatever audience was requested.
	payload := map[string]any{
		"iss": "https://accounts.google.com",
		"aud": audience,
		"azp": saUniqueID,
		"sub": saUniqueID,
		"exp": 9999999999,
	}
	return enc(header) + "." + enc(payload) + ".c2lnbmF0dXJl" // base64url, as a real signature is: the JWT library decodes it
}

func TestGCPToAWSEndToEnd(t *testing.T) {
	const (
		audience   = "sts.amazonaws.com"
		saUniqueID = "109876543210987654321"
		roleARN    = "arn:aws:iam::123456789012:role/cloud-auth-demo"
	)

	var gotAudienceParam, gotFormat string
	metadata := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			t.Errorf("metadata request missing Metadata-Flavor: Google header")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		// The real server echoes the header back, and the client requires it: that round trip is how a spoofed metadata.google.internal is detected.
		w.Header().Set("Metadata-Flavor", "Google")
		switch {
		case strings.Contains(r.URL.Path, "/identity"):
			gotAudienceParam = r.URL.Query().Get("audience")
			gotFormat = r.URL.Query().Get("format")
			_, _ = w.Write([]byte(googleIDToken(t, gotAudienceParam, saUniqueID)))
		default:
			// Detection probes (project id, etc.)
			_, _ = w.Write([]byte("demo-project"))
		}
	}))
	defer metadata.Close()

	var gotAction, gotRole, gotToken string
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotAction = r.FormValue("Action")
		gotRole = r.FormValue("RoleArn")
		gotToken = r.FormValue("WebIdentityToken")
		w.Header().Set("Content-Type", "application/xml")
		// The SDK reads the request id from the header STS sends, not from the body.
		w.Header().Set("x-amzn-RequestId", "req-demo-1")
		_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <Credentials>
      <AccessKeyId>ASIADEMO</AccessKeyId>
      <SecretAccessKey>demosecret</SecretAccessKey>
      <SessionToken>demosession</SessionToken>
      <Expiration>2099-01-01T00:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
  <ResponseMetadata><RequestId>req-demo-1</RequestId></ResponseMetadata>
</AssumeRoleWithWebIdentityResponse>`))
	}))
	defer sts.Close()

	gcp := source.NewGCP(
		source.WithGCPMetadataURL(metadata.URL),
		source.WithGCPHTTPClient(metadata.Client()),
		source.WithGCPEnv(func(string) string { return "" }),
	)
	b := New(
		WithRegistry(source.NewRegistry(gcp)),
		WithExchangerFor(func(core.Cloud) (core.Exchanger, error) {
			return target.NewAWSExchanger(
				target.WithAWSEndpoint(sts.URL),
				target.WithAWSHTTPClient(sts.Client()),
			), nil
		}),
	)

	creds, rt, err := b.Exchange(context.Background(), core.AWSTarget{
		RoleARN:       roleARN,
		TokenAudience: audience,
	})
	if err != nil {
		t.Fatalf("GCP->AWS exchange: %v", err)
	}

	// Source half.
	if rt.Cloud != core.GCP {
		t.Errorf("detected cloud = %s, want gcp", rt.Cloud)
	}
	if gotAudienceParam != audience {
		t.Errorf("metadata audience = %q, want %q — the token must be minted for the target", gotAudienceParam, audience)
	}
	if gotFormat != "full" {
		t.Errorf("metadata format = %q, want full", gotFormat)
	}

	// Target half.
	if gotAction != "AssumeRoleWithWebIdentity" {
		t.Errorf("STS Action = %q", gotAction)
	}
	if gotRole != roleARN {
		t.Errorf("RoleArn = %q, want %q", gotRole, roleARN)
	}
	if gotToken == "" || strings.Count(gotToken, ".") != 2 {
		t.Errorf("WebIdentityToken is not a compact JWT: %q", gotToken)
	}

	// Credentials come back mapped.
	if creds.AccessKeyID != "ASIADEMO" || creds.SecretAccessKey != "demosecret" || creds.SessionToken != "demosession" {
		t.Errorf("credentials not mapped: %+v", creds)
	}
	if creds.STSRequestID != "req-demo-1" {
		t.Errorf("STSRequestID = %q, want it captured for the audit log", creds.STSRequestID)
	}
	if creds.Expiry.IsZero() {
		t.Error("expiry should be parsed so refresh can work")
	}
}
