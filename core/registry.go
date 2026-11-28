package core

import (
	"fmt"
	"sync"
)

// Registry manages provider registration and discovery.
type Registry struct {
	mu        sync.RWMutex
	providers map[Cloud]Provider
}

// DefaultRegistry is the global provider registry.
var DefaultRegistry = NewRegistry()

func NewRegistry() *Registry { return &Registry{providers: make(map[Cloud]Provider)} }

func (r *Registry) Register(p Provider) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	name := p.Name()
	if _, exists := r.providers[name]; exists {
		return fmt.Errorf("provider already registered: %s", name)
	}

	r.providers[name] = p
	return nil
}

func (r *Registry) Get(name Cloud) (Provider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	p, exists := r.providers[name]
	if !exists {
		return nil, ErrNotFound("provider", string(name))
	}
	return p, nil
}

func (r *Registry) GetLifecycleProvider(name Cloud) (LifecycleProvider, error) {
	p, err := r.Get(name)
	if err != nil {
		return nil, err
	}

	lp, ok := p.(LifecycleProvider)
	if !ok {
		return nil, fmt.Errorf("provider %s does not support lifecycle operations", name)
	}

	return lp, nil
}

// Register adds a provider to the default registry.
func Register(p Provider) error { return DefaultRegistry.Register(p) }

// GetLifecycleProviderFromRegistry retrieves a lifecycle provider from the default registry.
func GetLifecycleProviderFromRegistry(name Cloud) (LifecycleProvider, error) {
	return DefaultRegistry.GetLifecycleProvider(name)
}

// ProviderInfo contains metadata about a registered provider.
type ProviderInfo struct {
	Name         Cloud
	Capabilities []Capability
	IsLifecycle  bool
}

func DescribeProviders() []ProviderInfo {
	registry := DefaultRegistry
	registry.mu.RLock()
	defer registry.mu.RUnlock()

	var infos []ProviderInfo
	for name, p := range registry.providers {
		info := ProviderInfo{
			Name:         name,
			Capabilities: p.Capabilities(),
		}
		_, info.IsLifecycle = p.(LifecycleProvider)
		infos = append(infos, info)
	}
	return infos
}
