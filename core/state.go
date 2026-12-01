package core

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/flock"
)

// StateStore provides persistent storage for mechanism references and ownership tracking.
type StateStore interface {
	// Save stores a mechanism reference.
	Save(ctx context.Context, ref MechanismRef) error

	// Get retrieves a mechanism reference by ID.
	Get(ctx context.Context, id string) (*MechanismRef, error)

	// List returns all stored mechanism references matching the filter.
	List(ctx context.Context, filter ListFilter) ([]MechanismRef, error)

	// Delete removes a mechanism reference from the store.
	Delete(ctx context.Context, id string) error
}

// stateStoreVersion is the current schema version for state storage.
const stateStoreVersion = 1

// stateData is the serializable state format.
type stateData struct {
	Version    int                     `json:"version"`
	Mechanisms map[string]MechanismRef `json:"mechanisms"`
	UpdatedAt  time.Time               `json:"updated_at"`
}

// MemoryStateStore is an in-memory StateStore implementation for testing.
type MemoryStateStore struct {
	mu    sync.RWMutex
	state stateData
}

func NewMemoryStateStore() *MemoryStateStore {
	return &MemoryStateStore{state: stateData{Version: stateStoreVersion, Mechanisms: make(map[string]MechanismRef)}}
}

func (s *MemoryStateStore) Save(ctx context.Context, ref MechanismRef) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.state.Mechanisms[ref.ID] = ref.clone()
	return nil
}

func (s *MemoryStateStore) Get(ctx context.Context, id string) (*MechanismRef, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ref, exists := s.state.Mechanisms[id]
	if !exists {
		return nil, ErrNotFound("mechanism", id)
	}
	ref = ref.clone()
	return &ref, nil
}

// Apply selects the mechanisms the filter admits, in ID order, and applies its window.
func (f ListFilter) Apply(mechanisms map[string]MechanismRef) []MechanismRef {
	refs := []MechanismRef{}
	for _, ref := range mechanisms {
		if (f.Type == "" || ref.Type == f.Type) && (f.Provider == "" || ref.Provider == f.Provider) {
			refs = append(refs, ref.clone())
		}
	}
	slices.SortFunc(refs, func(a, b MechanismRef) int { return strings.Compare(a.ID, b.ID) })
	refs = refs[min(f.Offset, len(refs)):]
	if f.Limit > 0 && f.Limit < len(refs) {
		refs = refs[:f.Limit]
	}
	return refs
}

func (s *MemoryStateStore) List(ctx context.Context, filter ListFilter) ([]MechanismRef, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return filter.Apply(s.state.Mechanisms), nil
}

func (s *MemoryStateStore) Delete(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.state.Mechanisms, id)
	return nil
}

type FileStateStore struct {
	mu       sync.RWMutex
	filePath string
	state    stateData
}

func NewFileStateStore(filePath string) (*FileStateStore, error) {
	s := &FileStateStore{
		filePath: filePath,
		state: stateData{
			Version:    stateStoreVersion,
			Mechanisms: make(map[string]MechanismRef),
			UpdatedAt:  time.Now(),
		},
	}

	if err := s.load(); err != nil {
		return nil, fmt.Errorf("failed to load state: %w", err)
	}

	return s, nil
}

func (s *FileStateStore) load() error {
	data, err := os.ReadFile(s.filePath)
	if os.IsNotExist(err) {
		// A removed file is an empty store. Keeping the in-memory copy would write deleted records back on the next save.
		s.state.Mechanisms = make(map[string]MechanismRef)
		return nil
	}
	if err != nil {
		return err
	}

	var state stateData
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("invalid state file format: %w", err)
	}

	// A file written by a newer cloud-auth may carry fields this one does not know; loading it would drop them on the next save. Refuse instead of downgrading.
	if state.Version > stateStoreVersion {
		return fmt.Errorf("state file %s has schema version %d, newer than this cloud-auth understands (%d); upgrade cloud-auth",
			s.filePath, state.Version, stateStoreVersion)
	}

	state.Version = stateStoreVersion

	if state.Mechanisms == nil {
		state.Mechanisms = make(map[string]MechanismRef)
	}

	s.state = state
	return nil
}

// save writes state to file durably.
func (s *FileStateStore) save() error {
	s.state.UpdatedAt = time.Now()

	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal state: %w", err)
	}

	// Write through a symlink, not over it: a state path linked into a synced or shared directory must stay a link.
	target := s.resolvedPath()
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create state directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, filepath.Base(target)+".tmp-*")
	if err != nil {
		return fmt.Errorf("failed to create temp state file: %w", err)
	}
	tmpName := tmp.Name()
	// Best-effort cleanup on every failure path below.
	defer func() {
		if tmpName != "" {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to set state file permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to write temp state file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to flush state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close temp state file: %w", err)
	}

	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("failed to rename state file: %w", err)
	}
	tmpName = "" // renamed; nothing to clean up

	// Persist the directory entry itself, or the rename can be lost on crash.
	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("failed to flush state directory: %w", err)
	}
	return nil
}

// resolvedPath is the state file with symlinks followed, or the path as given when it does not resolve (the file does not exist yet).
func (s *FileStateStore) resolvedPath() string {
	if resolved, err := filepath.EvalSymlinks(s.filePath); err == nil {
		return resolved
	}
	return s.filePath
}

// newStateLock is the cross-process lock on the state file's lock sibling, created 0600 on first use.
func newStateLock(statePath string) *flock.Flock {
	return flock.New(statePath+".lock", flock.SetFlag(os.O_CREATE|os.O_RDWR), flock.SetPermissions(0600))
}

// update runs fn on a fresh copy of the state and saves it if fn reports a change, holding an exclusive advisory lock on the state file's lock sibling throughout, so two cloud-auth processes cannot interleave a read-modify-write and lose each other's ownership records.
func (s *FileStateStore) update(ctx context.Context, op string, fn func() bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	dir := filepath.Dir(s.filePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create state directory: %w", err)
	}
	// flock has no implementation off unix and windows; there the store serializes within this process only.
	if lockingIsReal {
		// The lock sits beside the file the write lands in, not beside a symlink to it: two processes reaching one state file through different links must contend on one lock.
		lock := newStateLock(s.resolvedPath())
		// Polled, not blocking, so ctx can interrupt the wait for another process. 50ms is invisible next to a cloud API call.
		if _, err := lock.TryLockContext(ctx, 50*time.Millisecond); err != nil {
			return fmt.Errorf("failed to lock state file: %w", err)
		}
		defer func() { _ = lock.Unlock() }()
	}

	// Re-read inside the lock: our in-memory copy may predate another process's writes, and saving over them would lose its records — which makes the resources they describe undeletable.
	if err := s.load(); err != nil {
		return fmt.Errorf("failed to re-read state before %s: %w", op, err)
	}
	if !fn() {
		return nil
	}
	return s.save()
}

func (s *FileStateStore) Save(ctx context.Context, ref MechanismRef) error {
	return s.update(ctx, "save", func() bool {
		s.state.Mechanisms[ref.ID] = ref.clone()
		return true
	})
}

// Get re-reads the file first, so a read reflects other processes' writes.
func (s *FileStateStore) Get(ctx context.Context, id string) (*MechanismRef, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return nil, fmt.Errorf("failed to re-read state: %w", err)
	}

	ref, exists := s.state.Mechanisms[id]
	if !exists {
		return nil, ErrNotFound("mechanism", id)
	}
	ref = ref.clone()
	return &ref, nil
}

func (s *FileStateStore) List(ctx context.Context, filter ListFilter) ([]MechanismRef, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return nil, fmt.Errorf("failed to re-read state: %w", err)
	}

	return filter.Apply(s.state.Mechanisms), nil
}

// Delete is idempotent: a record that is not there leaves the file untouched.
func (s *FileStateStore) Delete(ctx context.Context, id string) error {
	return s.update(ctx, "delete", func() bool {
		_, exists := s.state.Mechanisms[id]
		delete(s.state.Mechanisms, id)
		return exists
	})
}

func DefaultStateStorePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".cloud-auth", "state.json")
}
