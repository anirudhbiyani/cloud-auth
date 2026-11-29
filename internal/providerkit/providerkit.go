// Package providerkit holds the small pieces every control-plane provider needs in the same form.
package providerkit

import (
	"context"
	"errors"
	"time"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// RollbackTimeout bounds the cleanup after a failed setup.
const RollbackTimeout = 30 * time.Second

// RollbackContext returns a context for undoing what a failed run created. It is detached from the caller's cancellation, because the failure being rolled back may be the caller's context ending, and cleanup must still run.
func RollbackContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), RollbackTimeout)
}

// IsNotFound reports whether err says the resource does not exist: a not-found category, or an API error whose NotFound method says so. Typed checks only: matching "404" or "not found" in the text also matches a 403 whose message quotes a resource name containing it, and a delete would then report success on a resource it was refused.
func IsNotFound(err error) bool {
	if err == nil {
		return false
	}
	if core.IsCategory(err, core.ErrCategoryNotFound) {
		return true
	}
	var apiErr interface{ NotFound() bool }
	return errors.As(err, &apiErr) && apiErr.NotFound()
}

// PermErr is a permission failure from a provider, wrapping the API error that caused it.
func PermErr(cloud core.Cloud, msg string, err error) *core.CloudAuthError {
	return core.ErrPermission(msg).WithCause(err).WithProvider(cloud)
}
