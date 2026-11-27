package target

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

func TestOpenAIRejectsATokenWithNoLifetimeAndCategorizesErrors(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"access_token":"t","expires_in":0}`))
	}))
	defer srv.Close()
	e := NewOpenAIExchanger(WithOpenAIEndpoint(srv.URL), WithOpenAIHTTPClient(srv.Client()))
	if _, err := e.Exchange(context.Background(), oidcProof(core.DefaultOpenAIAudience), openaiTarget()); err == nil {
		t.Error("a token with no expiry was accepted")
	}
	status = http.StatusUnauthorized
	_, err := e.Exchange(context.Background(), oidcProof(core.DefaultOpenAIAudience), openaiTarget())
	if got := core.CategoryOf(err); got != core.ErrCategoryAuth {
		t.Errorf("category = %q, want auth (%v)", got, err)
	}
}

func TestExhaustedRetriesReportTheLastStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	_, status, err := doWithRetry(context.Background(), srv.Client(), 1, 0, func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, srv.URL, nil)
	})
	if err == nil || status != http.StatusServiceUnavailable {
		t.Errorf("status = %d, err = %v", status, err)
	}
}
