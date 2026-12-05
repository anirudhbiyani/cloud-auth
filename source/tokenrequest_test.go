package source

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anirudhbiyani/cloud-auth/internal/jwt"
)

// tokenRequestJSON is what the API server answers a TokenRequest with.
func tokenRequestJSON(token string) string {
	return `{"kind":"TokenRequest","apiVersion":"authentication.k8s.io/v1","status":{"token":"` + token + `","expirationTimestamp":"2026-07-05T00:00:00Z"}}`
}

// fakeAPIServer is a TLS httptest server standing in for the Kubernetes API server.
func fakeAPIServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// discardLog silences the handshake failures a test provokes on purpose.
func discardLog() *log.Logger { return log.New(io.Discard, "", 0) }

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// inClusterFakes are the getenv and readFile a pod next to srv would see: the API server address in the environment, and bearer and ca as the mounted service-account volume.
func inClusterFakes(t *testing.T, srv *httptest.Server, bearer string, ca []byte) (func(string) string, func(string) ([]byte, error)) {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{k8sTokenFile: []byte(bearer + "\n"), k8sCACertFile: ca, k8sNamespaceFile: []byte("file-ns\n")}
	readFile := func(path string) ([]byte, error) {
		b, ok := files[path]
		if !ok {
			return nil, errors.New("no such file: " + path)
		}
		return b, nil
	}
	return envFunc(map[string]string{"KUBERNETES_SERVICE_HOST": host, "KUBERNETES_SERVICE_PORT": port}), readFile
}

// testTokenRequestClient is the client a pod next to srv derives: built by inClusterClient from a fake environment and volume, trusting ca.
func testTokenRequestClient(t *testing.T, srv *httptest.Server, bearer, ns, sa string, ca []byte) *tokenRequestClient {
	t.Helper()
	getenv, readFile := inClusterFakes(t, srv, bearer, ca)
	c, ok := inClusterClient(getenv, readFile, jwt.Claims{Subject: "system:serviceaccount:" + ns + ":" + sa})
	if !ok {
		t.Fatal("inClusterClient: not derivable from the fake environment and volume")
	}
	t.Cleanup(c.httpClient.CloseIdleConnections)
	return c
}

func TestTokenRequestMintPostsTokenRequest(t *testing.T) {
	var gotAuth, gotBody, gotPath, gotMethod string
	srv := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotMethod = r.Method
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(tokenRequestJSON("minted-jwt")))
	})

	c := testTokenRequestClient(t, srv, "pod-sa-token", "ns1", "sa1", certPEM(srv.Certificate()))
	tok, err := c.Mint(context.Background(), "https://target.example/aud")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok != "minted-jwt" {
		t.Errorf("token = %q, want minted-jwt", tok)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotPath != "/api/v1/namespaces/ns1/serviceaccounts/sa1/token" {
		t.Errorf("path = %q", gotPath)
	}
	if gotAuth != "Bearer pod-sa-token" {
		t.Errorf("auth = %q, want Bearer pod-sa-token", gotAuth)
	}
	// Body must carry the requested audience and the TokenRequest kind.
	if !strings.Contains(gotBody, "https://target.example/aud") {
		t.Errorf("body missing requested audience: %s", gotBody)
	}
	var tr struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Spec       struct {
			Audiences         []string `json:"audiences"`
			ExpirationSeconds int      `json:"expirationSeconds"`
		} `json:"spec"`
	}
	if err := json.Unmarshal([]byte(gotBody), &tr); err != nil {
		t.Fatalf("body not valid TokenRequest JSON: %v", err)
	}
	if tr.APIVersion != "authentication.k8s.io/v1" || tr.Kind != "TokenRequest" {
		t.Errorf("bad envelope: %+v", tr)
	}
	if len(tr.Spec.Audiences) != 1 || tr.Spec.Audiences[0] != "https://target.example/aud" {
		t.Errorf("audiences = %v", tr.Spec.Audiences)
	}
	if tr.Spec.ExpirationSeconds != 3600 {
		t.Errorf("expirationSeconds = %d, want 3600", tr.Spec.ExpirationSeconds)
	}
}

// A throttled TokenRequest is retried once, after the wait the API server asks for; a second 429 is the answer.
func TestTokenRequestRetriesOneThrottle(t *testing.T) {
	for _, tc := range []struct {
		name      string
		throttles int32
		wantToken string
		wantCalls int32
	}{
		{"throttled once", 1, "minted-jwt", 2},
		{"throttled twice", 2, "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) <= tc.throttles {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(tokenRequestJSON("minted-jwt")))
			})
			c := testTokenRequestClient(t, srv, "t", "ns", "sa", certPEM(srv.Certificate()))
			tok, err := c.Mint(context.Background(), "aud")
			if tok != tc.wantToken || (tc.wantToken == "") != (err != nil) {
				t.Errorf("Mint = %q, %v; want token %q", tok, err, tc.wantToken)
			}
			if n := calls.Load(); n != tc.wantCalls {
				t.Errorf("the API server was called %d time(s), want %d", n, tc.wantCalls)
			}
		})
	}
}

func TestTokenRequestMintErrorsOnNon2xx(t *testing.T) {
	for name, respond := range map[string]http.HandlerFunc{
		"plain body": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte("forbidden"))
		},
		"Status body": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403,` +
				`"message":"serviceaccounts \"sa\" is forbidden: cannot create resource \"serviceaccounts/token\""}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := fakeAPIServer(t, respond)
			c := testTokenRequestClient(t, srv, "t", "ns", "sa", certPEM(srv.Certificate()))
			_, err := c.Mint(context.Background(), "aud")
			if err == nil {
				t.Fatal("expected error on 403, got nil")
			}
			if !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "forbidden") {
				t.Errorf("error should carry the status and the server's reason: %v", err)
			}
		})
	}
}

func TestTokenRequestMintRequiresConfig(t *testing.T) {
	c := &tokenRequestClient{} // no API server client / sa
	if _, err := c.Mint(context.Background(), "aud"); err == nil {
		t.Fatal("expected error when unconfigured (not in-cluster)")
	}
}

func TestTokenRequestMintErrorsOnEmptyToken(t *testing.T) {
	srv := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(tokenRequestJSON("")))
	})
	c := testTokenRequestClient(t, srv, "t", "ns", "sa", certPEM(srv.Certificate()))
	if _, err := c.Mint(context.Background(), "aud"); err == nil || !strings.Contains(err.Error(), "no token") {
		t.Fatalf("err = %v, want one naming the missing token", err)
	}
}

// The pod's bearer token is attached to the request, so a followed redirect would carry it to whatever host the answer names.
func TestTokenRequestRefusesRedirects(t *testing.T) {
	var elsewhereHits atomic.Int32
	elsewhere := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		elsewhereHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(tokenRequestJSON("from-elsewhere")))
	})
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		srv := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+r.URL.Path, code)
		})
		c := testTokenRequestClient(t, srv, "pod-sa-token", "ns", "sa", certPEM(srv.Certificate()))
		tok, err := c.Mint(context.Background(), "aud")
		if err == nil {
			t.Fatalf("%d: Mint followed a redirect and returned %q", code, tok)
		}
		if !strings.Contains(err.Error(), "redirect") {
			t.Errorf("%d: err = %v, want one naming the redirect", code, err)
		}
	}
	if n := elsewhereHits.Load(); n != 0 {
		t.Errorf("the redirect target was contacted %d time(s); the pod's token went with it", n)
	}
}

// otherCA is a self-signed certificate unrelated to any httptest server.
func otherCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "some other cluster"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestTokenRequestVerifiesTheClusterCA(t *testing.T) {
	var hits atomic.Int32
	srv := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(tokenRequestJSON("minted-jwt")))
	})
	srv.Config.ErrorLog = discardLog()

	c := testTokenRequestClient(t, srv, "pod-sa-token", "ns", "sa", otherCA(t))
	if tok, err := c.Mint(context.Background(), "aud"); err == nil {
		t.Fatalf("Mint trusted an API server its CA did not sign and returned %q", tok)
	} else if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("err = %v, want a certificate verification failure", err)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("the request (and the pod's token) reached an unverified server %d time(s)", n)
	}

	// A CA file that is not PEM must fail closed, not fall back to the system roots.
	getenv, readFile := inClusterFakes(t, srv, "pod-sa-token", []byte("not a certificate"))
	if _, ok := inClusterClient(getenv, readFile, jwt.Claims{Subject: "system:serviceaccount:ns:sa"}); ok {
		t.Error("inClusterClient accepted a CA file that holds no certificate")
	}
}

func TestTokenRequestRequiresTLS12(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(tokenRequestJSON("minted-jwt")))
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	srv.Config.ErrorLog = discardLog()
	srv.StartTLS()
	t.Cleanup(srv.Close)

	c := testTokenRequestClient(t, srv, "pod-sa-token", "ns", "sa", certPEM(srv.Certificate()))
	if tok, err := c.Mint(context.Background(), "aud"); err == nil {
		t.Fatalf("Mint negotiated TLS below 1.2 and returned %q", tok)
	}
}

func TestTokenRequestBoundsTheResponseBody(t *testing.T) {
	srv := fakeAPIServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(tokenRequestJSON(strings.Repeat("a", 2*tokenRequestMaxBody))))
	})
	c := testTokenRequestClient(t, srv, "t", "ns", "sa", certPEM(srv.Certificate()))
	if tok, err := c.Mint(context.Background(), "aud"); err == nil {
		t.Fatalf("Mint read a %d-byte token from a response over the %d-byte cap", len(tok), tokenRequestMaxBody)
	}
}

func TestInClusterClientNeedsTheWholeVolume(t *testing.T) {
	srv := fakeAPIServer(t, func(http.ResponseWriter, *http.Request) {})
	getenv, readFile := inClusterFakes(t, srv, "pod-sa-token", certPEM(srv.Certificate()))
	claims := jwt.Claims{Subject: "system:serviceaccount:ns:sa"}

	if _, ok := inClusterClient(getenv, readFile, claims); !ok {
		t.Fatal("inClusterClient: not derivable from a complete environment and volume")
	}
	if _, ok := inClusterClient(envFunc(nil), readFile, claims); ok {
		t.Error("derived a client with no KUBERNETES_SERVICE_HOST/PORT")
	}
	for _, missing := range []string{k8sTokenFile, k8sCACertFile} {
		without := func(path string) ([]byte, error) {
			if path == missing {
				return nil, errors.New("no such file")
			}
			return readFile(path)
		}
		if _, ok := inClusterClient(getenv, without, claims); ok {
			t.Errorf("derived a client without %s", missing)
		}
	}
}

func TestNamespaceAndServiceAccount(t *testing.T) {
	nsFile := func(content string) func(string) ([]byte, error) {
		return func(path string) ([]byte, error) {
			if path != k8sNamespaceFile || content == "" {
				return nil, errors.New("no such file")
			}
			return []byte(content), nil
		}
	}
	for _, tc := range []struct {
		name, subject, nsFile string
		wantNS, wantSA        string
		wantOK                bool
	}{
		{name: "from sub", subject: "system:serviceaccount:prod:builder", wantNS: "prod", wantSA: "builder", wantOK: true},
		{name: "namespace from the mounted file", subject: "system:serviceaccount:builder", nsFile: "prod\n", wantNS: "prod", wantSA: "builder", wantOK: true},
		{name: "no namespace anywhere", subject: "system:serviceaccount:builder"},
		{name: "not a service account", subject: "sa-unique-id", nsFile: "prod"},
		{name: "namespace is not a DNS label", subject: "system:serviceaccount:../../x:builder"},
		{name: "service account is not a DNS label", subject: "system:serviceaccount:prod:builder/token?x="},
		{name: "extra segment", subject: "system:serviceaccount:prod:builder:extra"},
		{name: "file namespace is not a DNS label", subject: "system:serviceaccount:builder", nsFile: "a/b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ns, sa, ok := namespaceAndServiceAccount(nsFile(tc.nsFile), tc.subject)
			if ok != tc.wantOK || ns != tc.wantNS || sa != tc.wantSA {
				t.Errorf("got (%q, %q, %v), want (%q, %q, %v)", ns, sa, ok, tc.wantNS, tc.wantSA, tc.wantOK)
			}
		})
	}
}
