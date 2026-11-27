package core

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFileStateStoreDoesNotResurrectARemovedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _ := NewFileStateStore(path)
	ctx := context.Background()
	if err := s.Save(ctx, MechanismRef{ID: "old"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(ctx, MechanismRef{ID: "new"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "old"); err == nil {
		t.Error("a record from the removed file came back")
	}
}

func TestFileStateStoreWritesThroughASymlink(t *testing.T) {
	dir := t.TempDir()
	realPath, link := filepath.Join(dir, "real.json"), filepath.Join(dir, "link.json")
	if err := os.WriteFile(realPath, []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realPath, link); err != nil {
		t.Skip("no symlinks here")
	}
	s, _ := NewFileStateStore(link)
	if err := s.Save(context.Background(), MechanismRef{ID: "m"}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the symlink was replaced by a regular file")
	}
	if data, _ := os.ReadFile(realPath); !strings.Contains(string(data), `"m"`) {
		t.Errorf("the link's target was not written: %s", data)
	}
}

func TestFileStateStoreLockHonoursContext(t *testing.T) {
	if !lockingIsReal {
		t.Skip("no cross-process lock on this platform")
	}
	path := filepath.Join(t.TempDir(), "state.json")
	holder, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if err := lockFile(context.Background(), holder); err != nil {
		t.Fatal(err)
	}
	s, _ := NewFileStateStore(path)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := s.Save(ctx, MechanismRef{ID: "m"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Save under a held lock = %v, want the context's deadline", err)
	}
}

func TestManagerValidateWithoutAProviderIsAnError(t *testing.T) {
	m := NewManager(WithStateStore(NewMemoryStateStore()))
	rep, err := m.Validate(context.Background(), MechanismRef{ID: "m", Provider: "nowhere"}, ValidateOptions{})
	if err == nil {
		t.Errorf("got report %+v, want an error: nothing was checked", rep)
	}
}

func TestSmallErrorAndSelectorFixes(t *testing.T) {
	sel, err := ParseSelector("aws")
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(sel.Match(nil), ErrRuntimeMismatch) {
		t.Error("a restrictive selector matched a nil runtime")
	}
	(&CloudAuthError{}).WithDetail("k", "v") // must not panic on a nil map
	if got := Categorize(errors.New("boom"), ErrCategoryNetwork, true).Error(); strings.Count(got, "boom") != 1 {
		t.Errorf("message repeated: %q", got)
	}
	id := generateMechanismID("t", "p")
	if suffix := id[strings.LastIndex(id, "-")+1:]; len(suffix) != 16 {
		t.Errorf("id suffix %q, want 64 bits of randomness", suffix)
	}
}

func TestOIDCDiscoveryRefusesHTTPAndRedirects(t *testing.T) {
	if c := NewOIDCDiscoveryValidator("http://issuer.example", nil).Validate(context.Background(), MechanismRef{}); c.Status != CheckStatusFailed {
		t.Errorf("http issuer: %s, want failed", c.Status)
	}
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the redirect was followed")
	}))
	defer elsewhere.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusFound)
	}))
	defer srv.Close()
	c := NewOIDCDiscoveryValidator(srv.URL, srv.Client()).Validate(context.Background(), MechanismRef{})
	if c.Status != CheckStatusFailed || !strings.Contains(c.Message, "302") {
		t.Errorf("redirecting issuer: %s %q", c.Status, c.Message)
	}
}
