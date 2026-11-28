package source

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/jwt"
)

// k8sTokenMinter mints a service-account token for an audience; *tokenRequestClient in production.
type k8sTokenMinter interface {
	Mint(ctx context.Context, audience string) (string, error)
}

// oidcToken is the SourceToken every OIDC minter returns: the raw JWT, plus the identity the token's own claims assert.
func oidcToken(value string, claims jwt.Claims, audience string) *core.SourceToken {
	return &core.SourceToken{
		Kind:     core.OIDC,
		Value:    value,
		Issuer:   claims.Issuer,
		Subject:  claims.Subject,
		Audience: audience,
		Expiry:   claims.Expiry,
	}
}

// mintProjected returns the projected service-account token at path when it already carries audience; otherwise it mints a fresh one bound to audience via the Kubernetes TokenRequest API, and fails closed when that is unavailable. what names the token in errors and notBound is the full format (audiences, audience) of the fail-closed one.
func mintProjected(ctx context.Context, prefix, what, path string, minter k8sTokenMinter, getenv func(string) string, readFile func(string) ([]byte, error), audience, notBound string) (*core.SourceToken, error) {
	raw, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: reading projected %s: %w", prefix, what, err)
	}
	claims, err := jwt.ParseUnverified(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: parsing projected %s: %w", prefix, what, err)
	}
	// Fast path: the on-disk projected token already carries the requested aud.
	if claims.HasAudience(audience) {
		return oidcToken(string(raw), claims, audience), nil
	}
	// The projected token's aud is fixed by the pod's projected volume (or the AKS Workload Identity webhook), so re-mint.
	if minter == nil {
		c, ok := inClusterClient(getenv, readFile, claims)
		if !ok {
			// Not in-cluster (or TokenRequest unavailable): fail closed with guidance.
			return nil, fmt.Errorf(notBound, claims.Audiences, audience)
		}
		minter = c
	}
	token, err := minter.Mint(ctx, audience)
	if err != nil {
		return nil, fmt.Errorf("%s: minting projected token via Kubernetes TokenRequest: %w", prefix, err)
	}
	// The freshly-minted token must actually carry the requested audience.
	minted, err := jwt.ParseUnverified(token)
	if err != nil {
		return nil, fmt.Errorf("%s: parsing TokenRequest-minted token: %w", prefix, err)
	}
	if !minted.HasAudience(audience) {
		return nil, fmt.Errorf("%s: TokenRequest-minted token audience %v does not include the requested audience %q",
			prefix, minted.Audiences, audience)
	}
	return oidcToken(token, minted, audience), nil
}

// inClusterClient builds a TokenRequest client from the mounted service-account volume and the in-cluster API server env vars.
func inClusterClient(getenv func(string) string, readFile func(string) ([]byte, error), claims jwt.Claims) (*tokenRequestClient, bool) {
	host := getenv("KUBERNETES_SERVICE_HOST")
	port := getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, false
	}
	bearer, err := readFile(k8sTokenFile)
	if err != nil {
		return nil, false
	}
	ns, sa, ok := namespaceAndServiceAccount(readFile, claims.Subject)
	if !ok {
		return nil, false
	}
	// An HTTP client trusting the in-cluster CA.
	httpClient, err := inClusterHTTPClient(readFile)
	if err != nil {
		return nil, false
	}
	return &tokenRequestClient{
		baseURL:     "https://" + net.JoinHostPort(host, port),
		httpClient:  httpClient,
		bearerToken: strings.TrimSpace(string(bearer)),
		namespace:   ns,
		serviceAcct: sa,
	}, true
}

// namespaceAndServiceAccount resolves the pod's namespace and service-account name from the token's sub (system:serviceaccount:<ns>:<sa>), taking the namespace from the mounted file when sub carries only a name.
func namespaceAndServiceAccount(readFile func(string) ([]byte, error), subject string) (ns, sa string, ok bool) {
	rest, ok := strings.CutPrefix(subject, "system:serviceaccount:")
	if !ok {
		return "", "", false
	}
	ns, sa, found := strings.Cut(rest, ":")
	if !found {
		b, err := readFile(k8sNamespaceFile)
		if err != nil {
			return "", "", false
		}
		ns, sa = strings.TrimSpace(string(b)), rest
	}
	// The subject comes from a JWT read at an env-supplied path and both halves are interpolated into an API-server URL.
	if !isDNSLabel(ns) || !isDNSLabel(sa) {
		return "", "", false
	}
	return ns, sa, true
}

// dnsLabel matches a Kubernetes namespace or service-account name.
var dnsLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

func isDNSLabel(s string) bool { return dnsLabel.MatchString(s) }

// inClusterClientOnce caches the derived client.
var (
	inClusterClientOnce sync.Once
	inClusterHTTP       *http.Client
	inClusterHTTPErr    error
)

func inClusterHTTPClient(readFile func(string) ([]byte, error)) (*http.Client, error) {
	inClusterClientOnce.Do(func() {
		ca, err := readFile(k8sCACertFile)
		if err != nil {
			inClusterHTTPErr = fmt.Errorf("reading in-cluster CA: %w", err)
			return
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			inClusterHTTPErr = fmt.Errorf("in-cluster CA at %s is not valid PEM", k8sCACertFile)
			return
		}
		inClusterHTTP = httpx.NewMetadataClient(5 * time.Second) // no proxy: the API server is reached in-cluster
		inClusterHTTP.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		// The API server has no reason to redirect a TokenRequest, and the request carries the pod's own bearer token.
		inClusterHTTP.CheckRedirect = func(*http.Request, []*http.Request) error {
			return fmt.Errorf("kubernetes API server attempted a redirect; refusing to " +
				"forward the pod's service-account token")
		}
	})
	return inClusterHTTP, inClusterHTTPErr
}

// In-cluster service-account volume.
const (
	k8sTokenFile     = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	k8sCACertFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	k8sNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
)

// tokenRequestClient mints a projected service-account OIDC token carrying a caller-chosen audience via the Kubernetes TokenRequest API.
type tokenRequestClient struct {
	baseURL, bearerToken, namespace, serviceAcct string
	httpClient                                   *http.Client
}

// Mint requests a fresh projected service-account token bound to audience.
func (c *tokenRequestClient) Mint(ctx context.Context, audience string) (string, error) {
	if c.baseURL == "" || c.namespace == "" || c.serviceAcct == "" || c.bearerToken == "" {
		return "", fmt.Errorf("k8stoken: not configured for TokenRequest (base url, namespace, service account, and bearer token are required)")
	}
	type spec struct {
		Audiences         []string `json:"audiences"`
		ExpirationSeconds int      `json:"expirationSeconds"`
	}
	reqBody, err := json.Marshal(struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Spec       spec   `json:"spec"`
	}{"authentication.k8s.io/v1", "TokenRequest", spec{[]string{audience}, 3600}})
	if err != nil {
		return "", fmt.Errorf("k8stoken: marshaling request: %w", err)
	}

	// PathEscape both even though inClusterClient validates them as DNS labels: they derive from a JWT nobody verified.
	u := fmt.Sprintf("%s/api/v1/namespaces/%s/serviceaccounts/%s/token",
		c.baseURL, url.PathEscape(c.namespace), url.PathEscape(c.serviceAcct))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(reqBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("k8stoken: calling TokenRequest API: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("k8stoken: TokenRequest returned status %d: %s", resp.StatusCode, string(body))
	}

	var out struct {
		Status struct {
			Token string `json:"token"`
		} `json:"status"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("k8stoken: decoding TokenRequest response: %w", err)
	}
	if out.Status.Token == "" {
		return "", fmt.Errorf("k8stoken: TokenRequest response contained no token")
	}
	return out.Status.Token, nil
}
