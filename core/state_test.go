package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The state file decides what Delete is willing to remove.
func TestConcurrentWritersDoNotLoseRecords(t *testing.T) {
	// This test drives four independent stores over one file, so the in-process mutex does not cover them and flock is what genuinely arbitrates.
	if !lockingIsReal {
		t.Skip("cross-process file locking is a no-op on this platform; " +
			"FileStateStore does not serialize concurrent processes here")
	}

	path := filepath.Join(t.TempDir(), "state.json")

	// Two independent stores over one file: this is what two cloud-auth processes look like, and the in-process mutex says nothing about it.
	const writers, each = 4, 25
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			store, err := NewFileStateStore(path)
			if err != nil {
				t.Errorf("NewFileStateStore: %v", err)
				return
			}
			for i := 0; i < each; i++ {
				ref := CreateMechanismRef(MechanismAWSRoleTrustOIDC, AWS,
					map[string]string{"role_name": "r"})
				ref.ID = fmt.Sprintf("mech-%d-%d", w, i)
				if err := store.Save(context.Background(), ref); err != nil {
					t.Errorf("Save: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	final, err := NewFileStateStore(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := final.List(context.Background(), ListFilter{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != writers*each {
		t.Errorf("recorded %d mechanisms, want %d: records were lost, and every lost record "+
			"is a resource this tool will refuse to delete", len(got), writers*each)
	}
}

// A fixed ".tmp" name meant two concurrent writers used the same path and one clobbered the other mid-write.
func TestSaveLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	store, err := NewFileStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		ref := CreateMechanismRef(MechanismAWSRoleTrustOIDC, AWS, nil)
		if err := store.Save(context.Background(), ref); err != nil {
			t.Fatal(err)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

func TestStateFileIsNotWorldReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := NewFileStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(context.Background(), CreateMechanismRef(MechanismAWSRoleTrustOIDC, AWS, nil)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	perm := info.Mode().Perm()
	if !posixFileModes {
		// Windows has no POSIX permission bits: os.Chmod toggles a read-only flag and Perm() reports 0666 whatever was requested.
		if perm == 0o600 {
			t.Errorf("mode = 0600 on a platform without POSIX modes; " +
				"posixFileModes is wrong for this build")
		}
		t.Logf("state file mode = %04o; POSIX modes are unavailable here, so the "+
			"file's protection comes from the containing directory's ACL", perm)
		return
	}
	if perm != 0o600 {
		t.Errorf("state file mode = %04o, want 0600", perm)
	}
}

// A malformed state file must fail loudly.
func TestCorruptStateFileIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileStateStore(path); err == nil {
		t.Fatal("a corrupt state file must not be silently discarded")
	}
}

// Both stores built their List slice by ranging a map, and Go randomizes map iteration order on purpose — so Offset/Limit were slicing a different arrangement every call.

// stores returns both implementations under one interface, so every case here runs against both.
func stores(t *testing.T) map[string]StateStore {
	t.Helper()
	file, err := NewFileStateStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatalf("NewFileStateStore: %v", err)
	}
	return map[string]StateStore{
		"memory": NewMemoryStateStore(),
		"file":   file,
	}
}

// seed writes n mechanisms with sortable ids.
func seed(t *testing.T, store StateStore, n int) {
	t.Helper()
	ctx := context.Background()
	for i := range n {
		ref := MechanismRef{
			ID:       fmt.Sprintf("mech-%02d", i),
			Type:     MechanismAWSRoleTrustOIDC,
			Provider: "aws",
			Owned:    true,
		}
		if err := store.Save(ctx, ref); err != nil {
			t.Fatalf("Save: %v", err)
		}
	}
}

func ids(refs []MechanismRef) []string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.ID)
	}
	return out
}

func TestListIsDeterministicallyOrdered(t *testing.T) {
	for name, store := range stores(t) {
		t.Run(name, func(t *testing.T) {
			seed(t, store, 10)
			ctx := context.Background()

			var first []string
			// Repeat enough times that a randomized map order would show.
			for range 20 {
				refs, err := store.List(ctx, ListFilter{})
				if err != nil {
					t.Fatalf("List: %v", err)
				}
				got := ids(refs)
				if first == nil {
					first = got
					continue
				}
				for i := range got {
					if got[i] != first[i] {
						t.Fatalf("List order changed between calls:\n first: %v\n then:  %v", first, got)
					}
				}
			}
			// Sorted by ID, which is the only field guaranteed present and unique.
			for i := 1; i < len(first); i++ {
				if first[i-1] >= first[i] {
					t.Errorf("not sorted at %d: %v", i, first)
					break
				}
			}
		})
	}
}

// Paging must partition the set: every entry exactly once, no repeats, no gaps.
func TestPagingCoversEveryEntryExactlyOnce(t *testing.T) {
	for name, store := range stores(t) {
		t.Run(name, func(t *testing.T) {
			const total, pageSize = 10, 3
			seed(t, store, total)
			ctx := context.Background()

			seen := map[string]int{}
			for offset := 0; offset < total; offset += pageSize {
				refs, err := store.List(ctx, ListFilter{Offset: offset, Limit: pageSize})
				if err != nil {
					t.Fatalf("List: %v", err)
				}
				for _, r := range refs {
					seen[r.ID]++
				}
			}

			if len(seen) != total {
				t.Errorf("saw %d distinct mechanisms across all pages, want %d", len(seen), total)
			}
			for id, count := range seen {
				if count != 1 {
					t.Errorf("%s appeared %d times across pages, want once", id, count)
				}
			}
		})
	}
}

// The second bug, which the PRD did not name: the guard was `Offset > 0 && Offset < len(refs)`, so an offset past the end skipped the slice entirely and returned the FULL list.
func TestOffsetPastTheEndReturnsNothing(t *testing.T) {
	for name, store := range stores(t) {
		t.Run(name, func(t *testing.T) {
			seed(t, store, 3)
			ctx := context.Background()

			for _, offset := range []int{3, 4, 100} {
				refs, err := store.List(ctx, ListFilter{Offset: offset})
				if err != nil {
					t.Fatalf("List: %v", err)
				}
				if len(refs) != 0 {
					t.Errorf("Offset %d returned %d entries (%v), want none — "+
						"a paginating client would loop forever", offset, len(refs), ids(refs))
				}
			}
		})
	}
}

func TestPaginationEdges(t *testing.T) {
	for name, store := range stores(t) {
		t.Run(name, func(t *testing.T) {
			seed(t, store, 5)
			ctx := context.Background()

			for _, tc := range []struct {
				name   string
				filter ListFilter
				want   []string
			}{
				{"no window", ListFilter{}, []string{"mech-00", "mech-01", "mech-02", "mech-03", "mech-04"}},
				{"limit only", ListFilter{Limit: 2}, []string{"mech-00", "mech-01"}},
				{"offset only", ListFilter{Offset: 3}, []string{"mech-03", "mech-04"}},
				{"offset and limit", ListFilter{Offset: 1, Limit: 2}, []string{"mech-01", "mech-02"}},
				{"limit past the end", ListFilter{Limit: 99}, []string{"mech-00", "mech-01", "mech-02", "mech-03", "mech-04"}},
				{"last page is short", ListFilter{Offset: 4, Limit: 3}, []string{"mech-04"}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					refs, err := store.List(ctx, tc.filter)
					if err != nil {
						t.Fatalf("List: %v", err)
					}
					got := ids(refs)
					if len(got) != len(tc.want) {
						t.Fatalf("got %v, want %v", got, tc.want)
					}
					for i := range got {
						if got[i] != tc.want[i] {
							t.Fatalf("got %v, want %v", got, tc.want)
						}
					}
				})
			}
		})
	}
}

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
	// A second handle on the lock sibling: what another cloud-auth process holds.
	holder := newStateLock(path)
	defer holder.Close()
	if err := holder.Lock(); err != nil {
		t.Fatal(err)
	}
	s, _ := NewFileStateStore(path)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := s.Save(ctx, MechanismRef{ID: "m"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Save under a held lock = %v, want the context's deadline", err)
	}
	if got, _ := s.List(context.Background(), ListFilter{}); len(got) != 0 {
		t.Errorf("Save wrote %d record(s) without the lock", len(got))
	}

	// Once the other holder lets go, the same store proceeds and releases the lock after itself.
	if err := holder.Unlock(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"m", "n"} {
		if err := s.Save(context.Background(), MechanismRef{ID: id}); err != nil {
			t.Errorf("Save(%s) after the lock was released: %v", id, err)
		}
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

// Details are what carry the remediation hint; DetailsOf has to find them behind any wrapping, on every CloudAuthError in the chain.
func TestDetailsOfWalksTheChain(t *testing.T) {
	inner := ErrPermission("denied").WithDetail("hint", "inner hint").WithDetail("attempts", 3)
	outer := ErrValidation("setup failed").WithCause(fmt.Errorf("step 2: %w", inner)).WithDetail("hint", "outer hint")
	got := DetailsOf(fmt.Errorf("setup: %w", outer))
	want := map[string]string{"hint": "outer hint", "attempts": "3"}
	if len(got) != len(want) {
		t.Fatalf("DetailsOf = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("DetailsOf[%q] = %q, want %q", k, got[k], v)
		}
	}
	for _, err := range []error{nil, errors.New("plain"), ErrInternal("no details")} {
		if d := DetailsOf(err); len(d) != 0 {
			t.Errorf("DetailsOf(%v) = %v, want none", err, d)
		}
	}
}

// A ref handed to or returned by a store shares no map with the store's own record.
func TestStoresDoNotAliasResourceIDs(t *testing.T) {
	file, err := NewFileStateStore(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, store := range map[string]StateStore{"memory": NewMemoryStateStore(), "file": file} {
		ctx := context.Background()
		saved := MechanismRef{ID: "m", ResourceIDs: map[string]string{"role": "original"}}
		if err := store.Save(ctx, saved); err != nil {
			t.Fatal(err)
		}
		saved.ResourceIDs["role"] = "mutated after Save"

		got, err := store.Get(ctx, "m")
		if err != nil {
			t.Fatal(err)
		}
		if got.ResourceIDs["role"] != "original" {
			t.Errorf("%s: Save kept the caller's map: %v", name, got.ResourceIDs)
		}
		got.ResourceIDs["role"] = "mutated after Get"
		listed, err := store.List(ctx, ListFilter{})
		if err != nil || len(listed) != 1 {
			t.Fatalf("%s: List = %v, %v", name, listed, err)
		}
		if listed[0].ResourceIDs["role"] != "original" {
			t.Errorf("%s: Get handed out the store's map: %v", name, listed[0].ResourceIDs)
		}
		listed[0].ResourceIDs["role"] = "mutated after List"
		if again, _ := store.Get(ctx, "m"); again.ResourceIDs["role"] != "original" {
			t.Errorf("%s: List handed out the store's map: %v", name, again.ResourceIDs)
		}
	}
}

// Two paths to one state file, one of them a symlink, must contend on the same lock file.
func TestLockFollowsASymlinkedStateFile(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real", "state.json")
	link := filepath.Join(dir, "link.json")
	direct, err := NewFileStateStore(real)
	if err != nil {
		t.Fatal(err)
	}
	if err := direct.Save(context.Background(), MechanismRef{ID: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	viaLink, err := NewFileStateStore(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := viaLink.Save(context.Background(), MechanismRef{ID: "b"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(link + ".lock"); err == nil {
		t.Error("a lock file was created beside the symlink, where a process using the real path would not see it")
	}
}
