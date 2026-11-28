package core

import (
	"context"
	"errors"
	"fmt"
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

// SourceProvider detects the local runtime and mints a proof of identity.
type SourceProvider interface {
	// Detect resolves the runtime with no credential input.
	Detect(ctx context.Context) (*Runtime, error)

	// Mint returns an audience-pinned proof of the detected identity.
	Mint(ctx context.Context, audience string) (*SourceToken, error)
}

// Runtime describes the detected execution environment.
type Runtime struct {
	Cloud       Cloud
	SubRuntime  string // "ec2", "ecs", "eks-irsa", "eks-pod-identity", "gke", "aks", ...
	Federatable bool   // false => cannot mint a portable token; Mint will error
	Issuer      string // resolved without any credential input
	Subject     string
}

// Exchanger trades a source proof for native target credentials by calling the target cloud's STS.
type Exchanger interface {
	Exchange(ctx context.Context, tok *SourceToken, target Target) (*Credentials, error)
}

// Sentinel errors.
var (
	// ErrNotThisRuntime means a SourceProvider is not running in its cloud.
	ErrNotThisRuntime = errors.New("cloud-auth: not running in this runtime")

	// ErrRuntimeNotConfigured means a SourceProvider recognised its platform but the platform is not set up to federate — a GitHub Actions job without `permissions: id-token: write` is the archetype.
	ErrRuntimeNotConfigured = fmt.Errorf("%w: recognised, but not configured to federate",
		ErrNotThisRuntime)

	// ErrNonFederatableSource means the runtime cannot mint a portable token (e.g. EKS Pod Identity); the caller must use an OIDC-native source.
	ErrNonFederatableSource = errors.New("cloud-auth: source runtime cannot produce a federatable token")

	// ErrNoFirstClassPath means the source proof kind is not natively accepted by the target (e.g. AWS SigV4 -> Azure, which accepts only RS256 OIDC).
	ErrNoFirstClassPath = errors.New("cloud-auth: no first-class keyless path for this source→target pair")

	// ErrTrustMissing means the target STS rejected the proof because no trust is established (or it is misconfigured).
	ErrTrustMissing = errors.New("cloud-auth: target trust missing or misconfigured")
)
