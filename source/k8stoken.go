package source

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"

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

// inClusterClient builds a TokenRequest client from the mounted service-account volume and the in-cluster API server env vars.
func inClusterClient(getenv func(string) string, readFile func(string) ([]byte, error), claims jwt.Claims) (*tokenRequestClient, bool) {
	cfg, ok := inClusterConfig(getenv, readFile)
	if !ok {
		return nil, false
	}
	ns, sa, ok := namespaceAndServiceAccount(readFile, claims.Subject)
	if !ok {
		return nil, false
	}
	c, err := newTokenRequestClient(cfg, ns, sa)
	if err != nil {
		return nil, false
	}
	return c, true
}

// inClusterConfig is rest.InClusterConfig read through the provider's own getenv and readFile, so a test can supply the host and the volume: the API server address from the environment, the pod's token as the bearer credential, and the cluster CA as the only trust root.
func inClusterConfig(getenv func(string) string, readFile func(string) ([]byte, error)) (*rest.Config, bool) {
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
	return &rest.Config{
		Host:            "https://" + net.JoinHostPort(host, port),
		BearerToken:     strings.TrimSpace(string(bearer)),
		TLSClientConfig: rest.TLSClientConfig{CAData: ca},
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
	// tokenRequestTimeout bounds one request, and one Mint including any Retry-After the API server asks client-go to honour.
	tokenRequestTimeout = 5 * time.Second
	// tokenRequestMaxBody caps what is read of an API server response.
	tokenRequestMaxBody = 1 << 20
	// tokenRequestExpiry is the lifetime asked for, in seconds; the API server may shorten it.
	tokenRequestExpiry = 3600
)

// tokenRequestClient mints a projected service-account OIDC token carrying a caller-chosen audience via the Kubernetes TokenRequest API, through client-go.
type tokenRequestClient struct {
	core                   corev1client.CoreV1Interface
	httpClient             *http.Client
	namespace, serviceAcct string
}

// newTokenRequestClient builds the client-go client for cfg. client-go verifies the API server against cfg's CA at TLS 1.2 or later and attaches the bearer token; set here is what it leaves open: no proxy, a timeout, no redirects, and a cap on the response body.
func newTokenRequestClient(cfg *rest.Config, namespace, serviceAcct string) (*tokenRequestClient, error) {
	cfg = rest.CopyConfig(cfg)
	cfg.Timeout = tokenRequestTimeout
	// No proxy: the API server is reached in-cluster.
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	cfg.WarningHandler = rest.NoWarnings{}
	// JSON on the wire, as before client-go: its typed clients otherwise default to protobuf.
	cfg.ContentType, cfg.AcceptContentTypes = "application/json", "application/json"
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return httpx.LimitResponseBody(rt, tokenRequestMaxBody)
	})
	httpClient, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil, fmt.Errorf("k8stoken: building API server client: %w", err)
	}
	// The API server has no reason to redirect a TokenRequest, and client-go's transport would attach the pod's bearer token to the request that follows one.
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return fmt.Errorf("kubernetes API server attempted a redirect; refusing to " +
			"forward the pod's service-account token")
	}
	coreV1, err := corev1client.NewForConfigAndClient(cfg, httpClient)
	if err != nil {
		return nil, fmt.Errorf("k8stoken: building API server client: %w", err)
	}
	return &tokenRequestClient{core: coreV1, httpClient: httpClient, namespace: namespace, serviceAcct: serviceAcct}, nil
}

// Mint requests a fresh projected service-account token bound to audience.
func (c *tokenRequestClient) Mint(ctx context.Context, audience string) (string, error) {
	if c.core == nil || c.namespace == "" || c.serviceAcct == "" {
		return "", fmt.Errorf("k8stoken: not configured for TokenRequest (API server client, namespace, and service account are required)")
	}
	ctx, cancel := context.WithTimeout(ctx, tokenRequestTimeout)
	defer cancel()

	expiry := int64(tokenRequestExpiry)
	// client-go refuses a namespace or name that is not a single URL path segment, on top of the DNS-label check in namespaceAndServiceAccount: both derive from a JWT nobody verified.
	out, err := c.core.ServiceAccounts(c.namespace).CreateToken(ctx, c.serviceAcct, &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: &expiry},
	}, metav1.CreateOptions{})
	if err != nil {
		var status apierrors.APIStatus
		if errors.As(err, &status) {
			if status.Status().Code == http.StatusForbidden {
				// Nothing grants a service account the right to request tokens for itself by default.
				return "", fmt.Errorf("k8stoken: TokenRequest returned status %d: %w. The pod's service account needs RBAC "+
					"permission to create serviceaccounts/token for itself (a Role with verb create on resource "+
					"serviceaccounts/token, resourceNames [%s], bound to it in namespace %s); or mount a projected "+
					"serviceAccountToken volume that already carries this audience",
					status.Status().Code, err, c.serviceAcct, c.namespace)
			}
			return "", fmt.Errorf("k8stoken: TokenRequest returned status %d: %w", status.Status().Code, err)
		}
		return "", fmt.Errorf("k8stoken: calling TokenRequest API: %w", err)
	}
	if out.Status.Token == "" {
		return "", fmt.Errorf("k8stoken: TokenRequest response contained no token")
	}
	return out.Status.Token, nil
}
