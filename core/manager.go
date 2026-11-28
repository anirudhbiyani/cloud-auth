package core

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// DefaultManager is the default mechanism manager implementation.
type DefaultManager struct {
	registry   *Registry
	stateStore StateStore
}

// ManagerOption configures the DefaultManager.
type ManagerOption func(*DefaultManager)

func WithRegistry(r *Registry) ManagerOption { return func(m *DefaultManager) { m.registry = r } }

func WithStateStore(s StateStore) ManagerOption {
	return func(m *DefaultManager) { m.stateStore = s }
}

func NewManager(opts ...ManagerOption) *DefaultManager {
	m := &DefaultManager{
		registry:   DefaultRegistry,
		stateStore: NewMemoryStateStore(),
	}

	for _, opt := range opts {
		opt(m)
	}

	return m
}

// Setup validates the spec, runs the provider and records the result.
func (m *DefaultManager) Setup(ctx context.Context, spec MechanismSpec, opts SetupOptions) (*Outputs, error) {
	if err := spec.Validate(); err != nil {
		return nil, ErrValidation(err.Error()).WithOperation("setup")
	}

	targetProvider := spec.TargetProvider()
	provider, err := m.registry.GetLifecycleProvider(targetProvider)
	if err != nil {
		return nil, err
	}

	outputs, err := provider.Setup(ctx, spec, opts)
	if err != nil {
		return nil, err
	}

	if !opts.DryRun {
		// A provider with deterministic IDs returns the same ID on a re-run, where it finds everything in place and so reports having created nothing. Saving that as-is would overwrite the first run's record and orphan what it created; ownership once recorded is kept.
		if prev, err := m.stateStore.Get(ctx, outputs.Ref.ID); err == nil && prev != nil {
			outputs.Ref.Owned = outputs.Ref.Owned || prev.Owned
			for k, v := range prev.ResourceIDs {
				if strings.HasPrefix(k, "created_") && v == "true" && outputs.Ref.ResourceIDs != nil {
					outputs.Ref.ResourceIDs[k] = v
				}
			}
		}
		if err := m.stateStore.Save(ctx, outputs.Ref); err != nil {
			outputs.Instructions = append(outputs.Instructions, fmt.Sprintf(
				"WARNING: the resources were created but could not be recorded in the state "+
					"store: %v. `delete` will refuse to remove them as not-owned; either fix the "+
					"state store and re-run setup, or delete them manually. Resource IDs: %v",
				err, outputs.Ref.ResourceIDs))
			// The outputs are returned WITH the error: the resources exist and the caller needs their IDs, but "created and unrecorded" is not success, and a caller that only checks err must not mistake it for one.
			return outputs, &StateSaveError{Ref: outputs.Ref, Err: err}
		}
	}

	return outputs, nil
}

// Validate runs the registered and provider checks against a mechanism.
func (m *DefaultManager) Validate(ctx context.Context, ref MechanismRef, opts ValidateOptions) (*ValidationReport, error) {
	if opts.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}

	report := RunValidation(ctx, ref, nil)

	provider, err := m.registry.GetLifecycleProvider(ref.Provider)
	if err == nil && provider != nil {
		if pr, perr := provider.Validate(ctx, ref, opts); perr != nil {
			return nil, perr
		} else if pr != nil {
			report.Checks = append(report.Checks, pr.Checks...)
			report.Summary = summarize(report.Checks)
		}
	}
	// A report with no checks reads as "valid". With no provider and nothing registered, nothing was checked at all.
	if len(report.Checks) == 0 && len(opts.CheckIDs) == 0 {
		if err != nil {
			return nil, fmt.Errorf("cannot validate %s: %w", ref.ID, err)
		}
		return nil, fmt.Errorf("cannot validate %s: no check applies to it; the record is missing the identifiers the %s provider validates", ref.ID, ref.Provider)
	}

	return report, nil
}

// summarize counts the checks by outcome.
func summarize(checks []ValidationCheck) ValidationSummary {
	s := ValidationSummary{TotalChecks: len(checks), IsValid: (&ValidationReport{Checks: checks}).IsValid()}
	for _, c := range checks {
		switch c.Status {
		case CheckStatusPassed:
			s.PassedChecks++
		case CheckStatusFailed:
			s.FailedChecks++
		case CheckStatusSkipped, CheckStatusUnknown:
			s.SkippedChecks++
		}
	}
	return s
}

// Delete removes a mechanism and its state record.
func (m *DefaultManager) Delete(ctx context.Context, ref MechanismRef, opts DeleteOptions) error {
	if opts.OwnedOnly || (!opts.Force && !opts.OwnedOnly) {
		storedRef, err := m.stateStore.Get(ctx, ref.ID)
		if err != nil {
			if IsCategory(err, ErrCategoryNotFound) {
				if !opts.Force {
					return ErrPermission("mechanism not owned by cloud-auth; use Force to override").
						WithResource("mechanism", ref.ID)
				}
			} else {
				return err
			}
		} else if !storedRef.Owned && !opts.Force {
			return ErrPermission("mechanism not owned by cloud-auth; use Force to override").
				WithResource("mechanism", ref.ID)
		} else {
			// Ownership was established for the STORED record, so that is what gets deleted: the caller's copy carries the same ID but may name other resources.
			ref = *storedRef
		}
	}

	provider, err := m.registry.GetLifecycleProvider(ref.Provider)
	if err != nil {
		return err
	}

	if opts.Confirm != nil && !opts.DryRun {
		plan := Plan{
			Actions: []PlannedAction{
				{
					Operation:    "delete",
					ResourceType: string(ref.Type),
					ResourceID:   ref.ID,
					Details:      map[string]interface{}{"resource_ids": ref.ResourceIDs},
					Reversible:   false,
				},
			},
			Summary: fmt.Sprintf("Delete mechanism %s and %d associated resources", ref.ID, len(ref.ResourceIDs)),
		}

		if !opts.Confirm(plan) {
			return ErrValidation("deletion cancelled by user")
		}
	}

	if err := provider.Delete(ctx, ref, opts); err != nil {
		return err
	}

	if !opts.DryRun {
		if err := m.stateStore.Delete(ctx, ref.ID); err != nil {
			return fmt.Errorf("resources deleted, but the state record for %s could not be "+
				"removed (it will show as an existing mechanism until cleaned up): %w", ref.ID, err)
		}
	}

	return nil
}

func (m *DefaultManager) List(ctx context.Context, filter ListFilter) ([]MechanismRef, error) {
	return m.stateStore.List(ctx, filter)
}

// generateMechanismID generates a unique ID for a mechanism.
func generateMechanismID(mechType MechanismType, provider Cloud) string {
	return fmt.Sprintf("%s-%s-%s", mechType, provider, strings.ReplaceAll(uuid.New().String(), "-", "")[:16])
}

// CreateMechanismRef creates a new MechanismRef with standard fields populated.
func CreateMechanismRef(mechType MechanismType, provider Cloud, resourceIDs map[string]string) MechanismRef {
	return MechanismRef{
		ID:          generateMechanismID(mechType, provider),
		Type:        mechType,
		Provider:    provider,
		ResourceIDs: resourceIDs,
		CreatedAt:   time.Now(),
		Owned:       true,
		Version:     1,
	}
}

// Setup creates a mechanism using the default manager.
func Setup(ctx context.Context, spec MechanismSpec, opts ...SetupOptions) (*Outputs, error) {
	opt := SetupOptions{}
	if len(opts) > 0 {
		opt = opts[0]
	}
	return globalManager.Setup(ctx, spec, opt)
}

// Validate validates a mechanism using the default manager.
func Validate(ctx context.Context, ref MechanismRef, opts ...ValidateOptions) (*ValidationReport, error) {
	opt := ValidateOptions{}
	if len(opts) > 0 {
		opt = opts[0]
	}
	return globalManager.Validate(ctx, ref, opt)
}

// Delete deletes a mechanism using the default manager.
func Delete(ctx context.Context, ref MechanismRef, opts ...DeleteOptions) error {
	opt := DeleteOptions{OwnedOnly: true}
	if len(opts) > 0 {
		opt = opts[0]
	}
	return globalManager.Delete(ctx, ref, opt)
}

// globalManager backs the package-level Setup, Validate and Delete helpers.
var globalManager = NewManager()
