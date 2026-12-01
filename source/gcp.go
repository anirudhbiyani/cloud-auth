package source

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"cloud.google.com/go/compute/metadata"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/jwt"
)

// DefaultGCPMetadataURL is the GCE/GKE metadata server base: the link-local address the metadata library itself uses, which needs no DNS.
const DefaultGCPMetadataURL = "http://169.254.169.254"

const gcpMetadataFlavor = "Google"

// gcpMetadataTimeout bounds one metadata read, the library's retries included: off GCP nothing answers at the link-local address.
const gcpMetadataTimeout = 2 * time.Second

// GCP is the Source Identity Provider for GCE, GKE, Cloud Run, and Cloud Functions.
type GCP struct {
	metadataURL string
	httpClient  *http.Client
	getenv      func(string) string
}

type GCPOption func(*GCP)

func WithGCPMetadataURL(u string) GCPOption      { return func(g *GCP) { g.metadataURL = u } }
func WithGCPHTTPClient(h *http.Client) GCPOption { return func(g *GCP) { g.httpClient = h } }
func WithGCPEnv(f func(string) string) GCPOption { return func(g *GCP) { g.getenv = f } }

func NewGCP(opts ...GCPOption) *GCP {
	g := &GCP{
		metadataURL: DefaultGCPMetadataURL,
		httpClient:  httpx.NewMetadataClient(gcpMetadataTimeout),
		getenv:      os.Getenv,
	}
	for _, o := range opts {
		o(g)
	}
	return g
}

// gcpMetadataTransport sits under the metadata library, which has no endpoint option and does not check the response header: it sends each request to the configured server and refuses an answer that is not the metadata server's.
type gcpMetadataTransport struct {
	base   http.RoundTripper
	target *url.URL
}

func (t gcpMetadataTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req.Clone(req.Context())
	out.URL.Scheme, out.URL.Host, out.Host = t.target.Scheme, t.target.Host, ""
	out.URL.Path = strings.TrimSuffix(t.target.Path, "/") + out.URL.Path
	resp, err := t.base.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	// The header must come back, not just go out.
	if flavor := resp.Header.Get("Metadata-Flavor"); resp.StatusCode == http.StatusOK && flavor != gcpMetadataFlavor {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("gcp metadata: response Metadata-Flavor is %q, want %q; "+
			"this is not the GCE metadata server", flavor, gcpMetadataFlavor)
	}
	return resp, nil
}

// get reads one value under /computeMetadata/v1/ through the metadata library, which sets the request header and retries transient failures.
func (g *GCP) get(ctx context.Context, suffix string) (string, error) {
	target, err := url.Parse(g.metadataURL)
	if err != nil {
		return "", fmt.Errorf("gcp metadata: endpoint %q: %w", g.metadataURL, err)
	}
	hc := httpx.LimitResponses(g.httpClient, 1<<20)
	hc.Transport = gcpMetadataTransport{base: hc.Transport, target: target}
	ctx, cancel := context.WithTimeout(ctx, gcpMetadataTimeout)
	defer cancel()
	value, err := metadata.NewClient(hc).GetWithContext(ctx, suffix)
	// The library's error quotes the whole response body; a status is the diagnosis.
	var statusErr *metadata.Error
	if errors.As(err, &statusErr) {
		return "", fmt.Errorf("gcp metadata: status %d", statusErr.Code)
	}
	return value, err
}

// Detect probes the metadata server.
func (g *GCP) Detect(ctx context.Context) (*core.Runtime, error) {
	if _, err := g.get(ctx, ""); err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrNotThisRuntime, err)
	}
	// Env hints resolve the sub-runtime; GKE takes precedence over the serverless hints, then Cloud Run, then Cloud Functions, else bare GCE.
	sub := "gce"
	switch {
	case g.getenv("KUBERNETES_SERVICE_HOST") != "":
		sub = "gke"
	case g.getenv("K_SERVICE") != "":
		sub = "cloud-run"
	case g.getenv("FUNCTION_TARGET") != "":
		sub = "cloud-functions"
	}
	email, _ := g.get(ctx, "instance/service-accounts/default/email")
	return &core.Runtime{
		Cloud:       core.GCP,
		SubRuntime:  sub,
		Federatable: true,
		Subject:     strings.TrimSpace(email),
	}, nil
}

// Mint fetches a Google-signed OIDC ID token pinned to audience.
func (g *GCP) Mint(ctx context.Context, audience string) (*core.SourceToken, error) {
	if audience == "" {
		return nil, fmt.Errorf("gcp: audience is required")
	}
	path := "instance/service-accounts/default/identity?" +
		url.Values{"audience": {audience}, "format": {"full"}}.Encode()
	body, err := g.get(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("gcp: minting identity token: %w", err)
	}
	claims, err := jwt.ParseUnverified(body)
	if err != nil {
		return nil, fmt.Errorf("gcp: parsing minted token: %w", err)
	}
	// The metadata server was asked for this audience; a token for another one must not be presented as if it were.
	if !claims.HasAudience(audience) {
		return nil, fmt.Errorf("gcp: the metadata server returned a token for audience %v, not the requested %q; "+
			"refusing to present a proof bound to another party", claims.Audiences, audience)
	}
	return oidcToken(body, claims, audience), nil
}
