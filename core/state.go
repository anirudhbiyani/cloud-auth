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

	// Exists checks if a mechanism reference exists.
	Exists(ctx context.Context, id string) (bool, error)

	// UpdateOwnership updates the ownership status of a mechanism.
	UpdateOwnership(ctx context.Context, id string, owned bool) error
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

// NewMemoryStateStore creates a new in-memory state store.
func NewMemoryStateStore() *MemoryStateStore {
	return &MemoryStateStore{
		state: stateData{
			Version:    stateStoreVersion,
			Mechanisms: make(map[string]MechanismRef),
			UpdatedAt:  time.Now(),
		},
	}
}

// Save implements StateStore.
func (s *MemoryStateStore) Save(ctx context.Context, ref MechanismRef) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.state.Mechanisms[ref.ID] = ref
	s.state.UpdatedAt = time.Now()
	return nil
}

// Get implements StateStore.
func (s *MemoryStateStore) Get(ctx context.Context, id string) (*MechanismRef, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ref, exists := s.state.Mechanisms[id]
	if !exists {
		return nil, ErrNotFound("mechanism", id)
	}
	return &ref, nil
}

// paginate sorts refs and applies the filter's window.
func paginate(refs []MechanismRef, filter ListFilter) []MechanismRef {
	slices.SortFunc(refs, func(a, b MechanismRef) int {
		return strings.Compare(a.ID, b.ID)
	})

	if filter.Offset > 0 {
		if filter.Offset >= len(refs) {
			return []MechanismRef{}
		}
		refs = refs[filter.Offset:]
	}
	if filter.Limit > 0 && filter.Limit < len(refs) {
		refs = refs[:filter.Limit]
	}
	return refs
}

// List implements StateStore.
func (s *MemoryStateStore) List(ctx context.Context, filter ListFilter) ([]MechanismRef, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var refs []MechanismRef
	for _, ref := range s.state.Mechanisms {
		if filter.Type != "" && ref.Type != filter.Type {
			continue
		}
		if filter.Provider != "" && ref.Provider != filter.Provider {
			continue
		}
		refs = append(refs, ref)
	}

	return paginate(refs, filter), nil
}

// Delete implements StateStore.
func (s *MemoryStateStore) Delete(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.state.Mechanisms[id]; !exists {
		// Idempotent: deleting non-existent is not an error
		return nil
	}

	delete(s.state.Mechanisms, id)
	s.state.UpdatedAt = time.Now()
	return nil
}

// Exists implements StateStore.
func (s *MemoryStateStore) Exists(ctx context.Context, id string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.state.Mechanisms[id]
	return exists, nil
}

// UpdateOwnership implements StateStore.
func (s *MemoryStateStore) UpdateOwnership(ctx context.Context, id string, owned bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ref, exists := s.state.Mechanisms[id]
	if !exists {
		return ErrNotFound("mechanism", id)
	}

	ref.Owned = owned
	s.state.Mechanisms[id] = ref
	s.state.UpdatedAt = time.Now()
	return nil
}

// FileStateStore is a file-based StateStore implementation.
type FileStateStore struct {
	mu       sync.RWMutex
	filePath string
	state    stateData
}

// NewFileStateStore creates a new file-based state store.
func NewFileStateStore(filePath string) (*FileStateStore, error) {
	s := &FileStateStore{
		filePath: filePath,
		state: stateData{
			Version:    stateStoreVersion,
			Mechanisms: make(map[string]MechanismRef),
			UpdatedAt:  time.Now(),
		},
	}

	// Try to load existing state
	if err := s.load(); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to load state: %w", err)
	}

	return s, nil
}

// load reads state from file.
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

	// Handle version migration
	if state.Version != stateStoreVersion {
		if err := s.migrate(&state); err != nil {
			return fmt.Errorf("state migration failed: %w", err)
		}
	}

	if state.Mechanisms == nil {
		state.Mechanisms = make(map[string]MechanismRef)
	}

	s.state = state
	return nil
}

// migrate handles schema version upgrades.
func (s *FileStateStore) migrate(state *stateData) error {
	// Currently only version 1, no migration needed Future versions would add migration logic here
	state.Version = stateStoreVersion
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
	target := s.filePath
	if resolved, err := filepath.EvalSymlinks(target); err == nil {
		target = resolved
	}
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
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("failed to flush state directory: %w", err)
	}
	return nil
}

// syncDir fsyncs a directory so a rename within it survives a crash.
func syncDir(dir string) error {
	return syncDirectory(dir)
}

// withLock runs fn holding an exclusive advisory lock on the state file's lock sibling, so two cloud-auth processes cannot interleave a read-modify-write and lose each other's ownership records.
func (s *FileStateStore) withLock(ctx context.Context, fn func() error) error {
	dir := filepath.Dir(s.filePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create state directory: %w", err)
	}
	lockPath := s.filePath + ".lock"

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600) // #nosec G304 -- derived from the configured state path
	if err != nil {
		return fmt.Errorf("failed to open state lock: %w", err)
	}
	defer func() { _ = f.Close() }()

	if err := lockFile(ctx, f); err != nil {
		return fmt.Errorf("failed to lock state file: %w", err)
	}
	defer func() { _ = unlockFile(f) }()

	return fn()
}

// Save implements StateStore.
func (s *FileStateStore) Save(ctx context.Context, ref MechanismRef) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.withLock(ctx, func() error {
		// Re-read inside the lock: our in-memory copy may predate another process's writes, and saving over them would lose its records — which makes the resources they describe undeletable.
		if err := s.load(); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to re-read state before save: %w", err)
		}
		s.state.Mechanisms[ref.ID] = ref
		return s.save()
	})
}

// refreshForRead re-reads the file so a read reflects other processes' writes.
func (s *FileStateStore) refreshForRead() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to re-read state: %w", err)
	}
	return nil
}

// Get implements StateStore.
func (s *FileStateStore) Get(ctx context.Context, id string) (*MechanismRef, error) {
	if err := s.refreshForRead(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	ref, exists := s.state.Mechanisms[id]
	if !exists {
		return nil, ErrNotFound("mechanism", id)
	}
	return &ref, nil
}

// List implements StateStore.
func (s *FileStateStore) List(ctx context.Context, filter ListFilter) ([]MechanismRef, error) {
	if err := s.refreshForRead(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var refs []MechanismRef
	for _, ref := range s.state.Mechanisms {
		if filter.Type != "" && ref.Type != filter.Type {
			continue
		}
		if filter.Provider != "" && ref.Provider != filter.Provider {
			continue
		}
		refs = append(refs, ref)
	}

	return paginate(refs, filter), nil
}

// Delete implements StateStore.
func (s *FileStateStore) Delete(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.withLock(ctx, func() error {
		if err := s.load(); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to re-read state before delete: %w", err)
		}
		if _, exists := s.state.Mechanisms[id]; !exists {
			return nil // Idempotent
		}
		delete(s.state.Mechanisms, id)
		return s.save()
	})
}

// Exists implements StateStore.
func (s *FileStateStore) Exists(ctx context.Context, id string) (bool, error) {
	if err := s.refreshForRead(); err != nil {
		return false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.state.Mechanisms[id]
	return exists, nil
}

// UpdateOwnership implements StateStore.
func (s *FileStateStore) UpdateOwnership(ctx context.Context, id string, owned bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.withLock(ctx, func() error {
		if err := s.load(); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to re-read state before update: %w", err)
		}
		ref, exists := s.state.Mechanisms[id]
		if !exists {
			return ErrNotFound("mechanism", id)
		}
		ref.Owned = owned
		s.state.Mechanisms[id] = ref
		return s.save()
	})
}

// DefaultStateStorePath returns the default path for the state store file.
func DefaultStateStorePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".cloud-auth", "state.json")
}
