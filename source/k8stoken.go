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
	"strconv"
	"strings"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/httpx"
	"github.com/anirudhbiyani/cloud-auth/internal/jwt"
	"github.com/anirudhbiyani/cloud-auth/internal/redact"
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
	// A token written by hand or by a sidecar may end in a newline, which is not part of the JWT.
	onDisk := strings.TrimSpace(string(raw))
	claims, err := jwt.ParseUnverified(onDisk)
	if err != nil {
		return nil, fmt.Errorf("%s: parsing projected %s: %w", prefix, what, err)
	}
	// Fast path: the on-disk projected token already carries the requested aud.
	if claims.HasAudience(audience) {
		return oidcToken(onDisk, claims, audience), nil
	}
	// The projected token's aud is fixed by the pod's projected volume (or the AKS Workload Identity webhook), so re-mint.
	if minter == nil {
		c, ok := inClusterClient(getenv, readFile, claims)
		if !ok {
			// Not in-cluster (or TokenRequest unavailable): fail closed with guidance.
			return nil, fmt.Errorf(notBound, claims.Audiences, audience)
		}
		// Built for this call from the volume as it is now, so a rotated token or CA is never stale; its connection is not kept.
		defer c.httpClient.CloseIdleConnections()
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

// inClusterClient builds a TokenRequest client from the mounted service-account volume and the in-cluster API server env vars: the API server address from the environment, the pod's token as the bearer credential, and the cluster CA as the only trust root.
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
	ca, err := readFile(k8sCACertFile)
	if err != nil {
		return nil, false
	}
	// A CA file that holds no certificate fails closed; it never falls back to the system roots.
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, false
	}
	ns, sa, ok := namespaceAndServiceAccount(readFile, claims.Subject)
	if !ok {
		return nil, false
	}
	// No proxy (the API server is reached in-cluster) and no redirects: the API server has no reason to redirect a TokenRequest, and a followed one would carry the pod's bearer token with it.
	httpClient := httpx.NewMetadataClient(tokenRequestTimeout)
	httpClient.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return fmt.Errorf("kubernetes API server attempted a redirect; refusing to " +
			"forward the pod's service-account token")
	}
	return &tokenRequestClient{
		httpClient:  httpClient,
		base:        "https://" + net.JoinHostPort(host, port),
		bearer:      strings.TrimSpace(string(bearer)),
		namespace:   ns,
		serviceAcct: sa,
	}, true
}

// namespaceAndServiceAccount resolves the pod's namespace and service-account name from the token's sub (system:serviceaccount:<ns>:<sa>), taking the namespace from the mounted file when sub carries only a name.
func namespaceAndServiceAccount(readFile func(string) ([]byte, error), subject string) (ns, sa string, ok bool) {
	name, ok := strings.CutPrefix(subject, "system:serviceaccount:")
	if !ok {
		return "", "", false
	}
	ns, sa, found := strings.Cut(name, ":")
	if !found {
		b, err := readFile(k8sNamespaceFile)
		if err != nil {
			return "", "", false
		}
		ns, sa = strings.TrimSpace(string(b)), name
	}
	// The subject comes from a JWT read at an env-supplied path and both halves name the API-server resource the request is sent to.
	if !dnsLabel.MatchString(ns) || len(sa) > 253 || !dnsSubdomain.MatchString(sa) {
		return "", "", false
	}
	return ns, sa, true
}

// A Kubernetes namespace is a DNS-1123 label. A service-account name is a DNS-1123 subdomain: labels joined by dots, up to 253 characters, so "app.worker" is valid. Neither shape can carry a path separator or an empty segment.
var (
	dnsLabel     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

// In-cluster service-account volume.
const (
	k8sTokenFile     = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	k8sCACertFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	k8sNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
)

const (
	// tokenRequestTimeout bounds one Mint.
	tokenRequestTimeout = 5 * time.Second
	// tokenRequestMaxBody caps what is read of an API server response.
	tokenRequestMaxBody = 1 << 20
	// tokenRequestExpiry is the lifetime asked for, in seconds; the API server may shorten it.
	tokenRequestExpiry = 3600
)

// tokenRequestClient mints a projected service-account OIDC token carrying a caller-chosen audience via the Kubernetes TokenRequest API. It is one POST, so it is made with net/http: client-go for it linked every Kubernetes API type into the binary.
type tokenRequestClient struct {
	httpClient                           *http.Client
	base, bearer, namespace, serviceAcct string
}

// Mint requests a fresh projected service-account token bound to audience.
func (c *tokenRequestClient) Mint(ctx context.Context, audience string) (string, error) {
	if c.httpClient == nil || c.namespace == "" || c.serviceAcct == "" {
		return "", fmt.Errorf("k8stoken: not configured for TokenRequest (API server client, namespace, and service account are required)")
	}
	ctx, cancel := context.WithTimeout(ctx, tokenRequestTimeout)
	defer cancel()

	type spec struct {
		Audiences         []string `json:"audiences"`
		ExpirationSeconds int64    `json:"expirationSeconds"`
	}
	body, err := json.Marshal(struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Spec       spec   `json:"spec"`
	}{"authentication.k8s.io/v1", "TokenRequest", spec{[]string{audience}, tokenRequestExpiry}})
	if err != nil {
		return "", fmt.Errorf("k8stoken: encoding TokenRequest: %w", err)
	}
	// namespaceAndServiceAccount already refused anything but DNS names; PathEscape keeps each a single path segment regardless, since both derive from a JWT nobody verified.
	endpoint := c.base + "/api/v1/namespaces/" + url.PathEscape(c.namespace) +
		"/serviceaccounts/" + url.PathEscape(c.serviceAcct) + "/token"
	status, raw, retryAfter, err := c.post(ctx, endpoint, body)
	if err == nil && status == http.StatusTooManyRequests {
		// A throttled request is retried once, after the wait the API server asks for; tokenRequestTimeout still bounds the whole Mint.
		wait := time.Second
		if n, perr := strconv.Atoi(retryAfter); perr == nil && n >= 0 {
			wait = time.Duration(n) * time.Second
		}
		if err = httpx.Sleep(ctx, wait); err == nil {
			status, raw, _, err = c.post(ctx, endpoint, body)
		}
	}
	if err != nil {
		return "", err
	}
	if status < 200 || status > 299 {
		reason := redact.Body(string(raw), 512)
		if status == http.StatusForbidden {
			// Nothing grants a service account the right to request tokens for itself by default.
			return "", fmt.Errorf("k8stoken: TokenRequest returned status %d: %s. The pod's service account needs RBAC "+
				"permission to create serviceaccounts/token for itself (a Role with verb create on resource "+
				"serviceaccounts/token, resourceNames [%s], bound to it in namespace %s); or mount a projected "+
				"serviceAccountToken volume that already carries this audience",
				status, reason, c.serviceAcct, c.namespace)
		}
		return "", fmt.Errorf("k8stoken: TokenRequest returned status %d: %s", status, reason)
	}
	var out struct {
		Status struct {
			Token string `json:"token"`
		} `json:"status"`
	}
	// A body cut off at the cap fails here.
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("k8stoken: decoding TokenRequest response: %w", err)
	}
	if out.Status.Token == "" {
		return "", fmt.Errorf("k8stoken: TokenRequest response contained no token")
	}
	return out.Status.Token, nil
}

// post sends one TokenRequest and returns the status, the capped body and the Retry-After header.
func (c *tokenRequestClient) post(ctx context.Context, endpoint string, body []byte) (status int, raw []byte, retryAfter string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, "", fmt.Errorf("k8stoken: building TokenRequest: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.bearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		// net/http's error carries the URL, which is the API server address and two validated names: nothing secret.
		return 0, nil, "", fmt.Errorf("k8stoken: calling TokenRequest API: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err = io.ReadAll(io.LimitReader(resp.Body, tokenRequestMaxBody))
	if err != nil {
		return 0, nil, "", fmt.Errorf("k8stoken: reading TokenRequest response: %w", err)
	}
	return resp.StatusCode, raw, resp.Header.Get("Retry-After"), nil
}
