package core

import (
	"errors"
	"fmt"
)

// ErrorCategory categorizes errors for handling and reporting.
type ErrorCategory string

const (
	// ErrCategoryAuth indicates an authentication or authorization failure.
	ErrCategoryAuth ErrorCategory = "auth"
	// ErrCategoryPermission indicates insufficient permissions.
	ErrCategoryPermission ErrorCategory = "permission"
	// ErrCategoryNetwork indicates a network-related failure.
	ErrCategoryNetwork ErrorCategory = "network"
	// ErrCategoryValidation indicates invalid input or configuration.
	ErrCategoryValidation ErrorCategory = "validation"
	// ErrCategoryNotFound indicates a resource was not found.
	ErrCategoryNotFound ErrorCategory = "not_found"
	// ErrCategoryConflict indicates a resource conflict (already exists).
	ErrCategoryConflict ErrorCategory = "conflict"
	// ErrCategoryRateLimit indicates rate limiting.
	ErrCategoryRateLimit ErrorCategory = "rate_limit"
	// ErrCategoryInternal indicates an internal error.
	ErrCategoryInternal ErrorCategory = "internal"
	// ErrCategoryTimeout indicates an operation timed out.
	ErrCategoryTimeout ErrorCategory = "timeout"
)

// CloudAuthError is a structured error with category and context.
type CloudAuthError struct {
	// Category classifies the error type.
	Category ErrorCategory

	// Message is a human-readable error message.
	Message string

	// Provider is the cloud provider where the error occurred.
	Provider Cloud

	// Operation is the operation that failed.
	Operation string

	// ResourceType is the type of resource involved.
	ResourceType string

	// ResourceID is the ID of the resource involved.
	ResourceID string

	// Cause is the underlying error.
	Cause error

	// Retryable indicates whether the operation can be retried.
	Retryable bool

	// Details contains additional error context.
	Details map[string]interface{}
}

// Error implements the error interface.
func (e *CloudAuthError) Error() string {
	msg := fmt.Sprintf("[%s] %s", e.Category, e.Message)
	if e.Provider != "" {
		msg = fmt.Sprintf("[%s:%s] %s", e.Provider, e.Category, e.Message)
	}
	// Categorize uses the cause's own text as the message; printing both says everything twice.
	if e.Cause != nil && e.Cause.Error() != e.Message {
		msg = fmt.Sprintf("%s: %v", msg, e.Cause)
	}
	return msg
}

// Unwrap returns the underlying error.
func (e *CloudAuthError) Unwrap() error {
	return e.Cause
}

// newError creates a new CloudAuthError.
func newError(category ErrorCategory, message string) *CloudAuthError {
	return &CloudAuthError{
		Category: category,
		Message:  message,
		Details:  make(map[string]interface{}),
	}
}

// WithProvider sets the provider.
func (e *CloudAuthError) WithProvider(p Cloud) *CloudAuthError {
	e.Provider = p
	return e
}

// WithOperation sets the operation.
func (e *CloudAuthError) WithOperation(op string) *CloudAuthError {
	e.Operation = op
	return e
}

// WithResource sets the resource type and ID.
func (e *CloudAuthError) WithResource(resourceType, resourceID string) *CloudAuthError {
	e.ResourceType = resourceType
	e.ResourceID = resourceID
	return e
}

// WithCause sets the underlying error.
func (e *CloudAuthError) WithCause(err error) *CloudAuthError {
	e.Cause = err
	return e
}

// WithRetryable marks the error as retryable.
func (e *CloudAuthError) WithRetryable(retryable bool) *CloudAuthError {
	e.Retryable = retryable
	return e
}

// WithDetail adds a detail to the error.
func (e *CloudAuthError) WithDetail(key string, value interface{}) *CloudAuthError {
	if e.Details == nil {
		e.Details = map[string]interface{}{}
	}
	e.Details[key] = value
	return e
}

// Convenience constructors for common error types

// ErrAuth creates an authentication error.
func ErrAuth(message string) *CloudAuthError {
	return newError(ErrCategoryAuth, message)
}

// ErrPermission creates a permission error.
func ErrPermission(message string) *CloudAuthError {
	return newError(ErrCategoryPermission, message)
}

// ErrNetwork creates a network error.
func ErrNetwork(message string) *CloudAuthError {
	return newError(ErrCategoryNetwork, message).WithRetryable(true)
}

// ErrValidation creates a validation error.
func ErrValidation(message string) *CloudAuthError {
	return newError(ErrCategoryValidation, message)
}

// ErrNotFound creates a not found error.
func ErrNotFound(resourceType, resourceID string) *CloudAuthError {
	return newError(ErrCategoryNotFound, fmt.Sprintf("%s not found: %s", resourceType, resourceID)).
		WithResource(resourceType, resourceID)
}

// ErrConflict creates a conflict error.
func ErrConflict(resourceType, resourceID string) *CloudAuthError {
	return newError(ErrCategoryConflict, fmt.Sprintf("%s already exists: %s", resourceType, resourceID)).
		WithResource(resourceType, resourceID)
}

// ErrRateLimit creates a rate limit error.
func ErrRateLimit(message string) *CloudAuthError {
	return newError(ErrCategoryRateLimit, message).WithRetryable(true)
}

// ErrInternal creates an internal error.
func ErrInternal(message string) *CloudAuthError {
	return newError(ErrCategoryInternal, message)
}

// ErrTimeout creates a timeout error.
func ErrTimeout(message string) *CloudAuthError {
	return newError(ErrCategoryTimeout, message).WithRetryable(true)
}

// IsCategory checks if an error is of a specific category.
func IsCategory(err error, category ErrorCategory) bool {
	var caErr *CloudAuthError
	if errors.As(err, &caErr) {
		return caErr.Category == category
	}
	return false
}

// Categorize wraps err with a category and retryability, preserving it for errors.Is and errors.As.
func Categorize(err error, category ErrorCategory, retryable bool) error {
	if err == nil {
		return nil
	}
	return &CloudAuthError{
		Category:  category,
		Message:   err.Error(),
		Cause:     err,
		Retryable: retryable,
		Details:   map[string]interface{}{},
	}
}

// CategoryOf reports the category of err, or ErrCategoryInternal when it carries none.
func CategoryOf(err error) ErrorCategory {
	var caErr *CloudAuthError
	if errors.As(err, &caErr) {
		return caErr.Category
	}
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrTrustMissing):
		return ErrCategoryAuth
	case errors.Is(err, ErrNotThisRuntime), errors.Is(err, ErrNonFederatableSource),
		errors.Is(err, ErrNoFirstClassPath), errors.Is(err, ErrRuntimeMismatch):
		return ErrCategoryValidation
	default:
		return ErrCategoryInternal
	}
}

// IsRetryable checks if an error is retryable.
func IsRetryable(err error) bool {
	var caErr *CloudAuthError
	if errors.As(err, &caErr) {
		return caErr.Retryable
	}
	return false
}

// RollbackError represents an error during rollback with partial cleanup info.
type RollbackError struct {
	// OriginalError is the error that triggered rollback.
	OriginalError error

	// RollbackErrors are errors encountered during rollback.
	RollbackErrors []error

	// CleanedResources lists resources that were successfully cleaned up.
	CleanedResources []string

	// OrphanedResources lists resources that couldn't be cleaned up.
	OrphanedResources []string
}

// Error implements the error interface.
func (e *RollbackError) Error() string {
	msg := fmt.Sprintf("rollback failed after: %v", e.OriginalError)
	if len(e.OrphanedResources) > 0 {
		msg = fmt.Sprintf("%s; orphaned resources: %v", msg, e.OrphanedResources)
	}
	return msg
}

// Unwrap returns the original error.
func (e *RollbackError) Unwrap() error {
	return e.OriginalError
}

// StateSaveError reports that Setup created the mechanism's resources but could not record them in the state store. Setup returns it together with the Outputs, which stay valid.
type StateSaveError struct {
	// Ref identifies what was created, for a retry of the save or a manual cleanup.
	Ref MechanismRef
	// Err is the state store's failure.
	Err error
}

// Error implements the error interface.
func (e *StateSaveError) Error() string {
	return fmt.Sprintf("mechanism %s was created but could not be recorded in the state store "+
		"(delete will refuse it as not-owned until it is): %v", e.Ref.ID, e.Err)
}

// Unwrap returns the state store's failure.
func (e *StateSaveError) Unwrap() error { return e.Err }
