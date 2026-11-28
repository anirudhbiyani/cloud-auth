package core

import (
	"context"
)

// MechanismSpec is the base interface for all mechanism specifications.
type MechanismSpec interface {
	// Type returns the mechanism type this spec configures.
	Type() MechanismType

	// Validate validates the spec fields.
	Validate() error

	// SourceProvider returns the source identity's cloud provider.
	SourceProvider() Cloud

	// TargetProvider returns the target identity's cloud provider.
	TargetProvider() Cloud
}

// ListFilter specifies criteria for listing mechanisms.
type ListFilter struct {
	// Type filters by mechanism type.
	Type MechanismType

	// Provider filters by cloud provider.
	Provider Cloud

	// Limit is the maximum number of results to return.
	Limit int

	// Offset is the starting index for pagination.
	Offset int
}

// Provider is the base interface for cloud provider implementations.
type Provider interface {
	// Name returns the provider identifier.
	Name() Cloud

	// Capabilities returns the features supported by this provider.
	Capabilities() []Capability
}

// LifecycleProvider extends Provider with mechanism lifecycle operations.
type LifecycleProvider interface {
	Provider

	// Setup creates or updates mechanism resources.
	Setup(ctx context.Context, spec MechanismSpec, opts SetupOptions) (*Outputs, error)

	// Validate checks mechanism configuration.
	Validate(ctx context.Context, ref MechanismRef, opts ValidateOptions) (*ValidationReport, error)

	// Delete removes mechanism resources.
	Delete(ctx context.Context, ref MechanismRef, opts DeleteOptions) error
}
