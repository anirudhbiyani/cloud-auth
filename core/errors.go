package core

import (
	"errors"
	"fmt"
)

// ErrorCategory categorizes errors for handling and reporting.
type ErrorCategory string

const (
	// ErrCategoryAuth indicates an authentication or authorization failure.
	ErrCategoryAuth       ErrorCategory = "auth"
	ErrCategoryPermission ErrorCategory = "permission"
	ErrCategoryNetwork    ErrorCategory = "network"
	ErrCategoryValidation ErrorCategory = "validation"
	ErrCategoryNotFound   ErrorCategory = "not_found"
	ErrCategoryRateLimit  ErrorCategory = "rate_limit"
	ErrCategoryInternal   ErrorCategory = "internal"
	ErrCategoryTimeout    ErrorCategory = "timeout"
)

// CloudAuthError is a structured error with category and context.
type CloudAuthError struct {
	Category  ErrorCategory
	Message   string
	Provider  Cloud
	Cause     error
	Retryable bool
	Details   map[string]interface{}
}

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

func (e *CloudAuthError) Unwrap() error { return e.Cause }

func newError(category ErrorCategory, message string) *CloudAuthError {
	return &CloudAuthError{
		Category: category,
		Message:  message,
		Details:  make(map[string]interface{}),
	}
}

func (e *CloudAuthError) WithProvider(p Cloud) *CloudAuthError {
	e.Provider = p
	return e
}

func (e *CloudAuthError) WithCause(err error) *CloudAuthError {
	e.Cause = err
	return e
}

func (e *CloudAuthError) WithDetail(key string, value interface{}) *CloudAuthError {
	if e.Details == nil {
		e.Details = map[string]interface{}{}
	}
	e.Details[key] = value
	return e
}

// DetailsOf collects the Details of every CloudAuthError in err's chain, formatted as text. Where two errors set the same key, the outermost wins. Error() does not print details, so a caller that shows errors to a person prints these too.
func DetailsOf(err error) map[string]string {
	details := map[string]string{}
	for err != nil {
		var caErr *CloudAuthError
		if !errors.As(err, &caErr) {
			break
		}
		for k, v := range caErr.Details {
			if _, seen := details[k]; !seen {
				details[k] = fmt.Sprint(v)
			}
		}
		err = caErr.Cause
	}
	return details
}

func ErrPermission(message string) *CloudAuthError { return newError(ErrCategoryPermission, message) }

func ErrNetwork(message string) *CloudAuthError {
	e := newError(ErrCategoryNetwork, message)
	e.Retryable = true
	return e
}

func ErrValidation(message string) *CloudAuthError { return newError(ErrCategoryValidation, message) }

func ErrNotFound(resourceType, resourceID string) *CloudAuthError {
	return newError(ErrCategoryNotFound, fmt.Sprintf("%s not found: %s", resourceType, resourceID))
}

func ErrInternal(message string) *CloudAuthError { return newError(ErrCategoryInternal, message) }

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

	RollbackErrors []error

	CleanedResources []string

	OrphanedResources []string
}

func (e *RollbackError) Error() string {
	msg := fmt.Sprintf("rollback failed after: %v", e.OriginalError)
	if len(e.OrphanedResources) > 0 {
		msg = fmt.Sprintf("%s; orphaned resources: %v", msg, e.OrphanedResources)
	}
	return msg
}

func (e *RollbackError) Unwrap() error { return e.OriginalError }

// StateSaveError reports that Setup created the mechanism's resources but could not record them in the state store. Setup returns it together with the Outputs, which stay valid.
type StateSaveError struct {
	// Ref identifies what was created, for a retry of the save or a manual cleanup.
	Ref MechanismRef
	// Err is the state store's failure.
	Err error
}

func (e *StateSaveError) Error() string {
	return fmt.Sprintf("mechanism %s was created but could not be recorded in the state store "+
		"(delete will refuse it as not-owned until it is): %v", e.Ref.ID, e.Err)
}

func (e *StateSaveError) Unwrap() error { return e.Err }
