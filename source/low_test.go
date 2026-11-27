package source

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/internal/imds"
)

func TestEC2SubjectIsTheInstanceProfileARN(t *testing.T) {
	const arn = "arn:aws:iam::123456789012:instance-profile/web"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			_, _ = w.Write([]byte("tok"))
			return
		}
		_, _ = w.Write([]byte(`{"Code":"Success","InstanceProfileArn":"` + arn + `","InstanceProfileId":"AIPA"}`))
	}))
	defer srv.Close()
	a := NewAWS(WithAWSEnv(envFunc(nil)),
		WithAWSIMDS(imds.New(imds.WithBaseURL(srv.URL), imds.WithHTTPClient(srv.Client()))))
	rt, err := a.Detect(context.Background())
	if err != nil || rt.Subject != arn {
		t.Fatalf("subject = %q, err = %v", rt.Subject, err)
	}
}

func TestGitHubResolverReportsARename(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/repositories/1", http.StatusMovedPermanently)
	}))
	defer srv.Close()
	// The default client refuses redirects, as production does.
	r := NewGitHubNamespaceResolver(WithGitHubAPI(srv.URL))
	state, detail, err := r.Resolve(context.Background(), "myorg/oldname")
	if err != nil || state != core.NamespaceUnknown || !strings.Contains(detail, "renamed") {
		t.Fatalf("state = %q, detail = %q, err = %v", state, detail, err)
	}
}
