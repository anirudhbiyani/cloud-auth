package cli

import (
	"io"
	"os"
	"time"

	"github.com/anirudhbiyani/cloud-auth/internal/audit"
)

// Audit wiring for the CLI.

// auditor accumulates one event; finish emits it.
type auditor struct {
	w     io.Writer // audit records go to stderr
	event audit.Event
	start time.Time
}

// newAuditor starts recording an operation.
func newAuditor(op audit.Operation) *auditor {
	start := time.Now()
	return &auditor{
		w:     os.Stderr,
		start: start,
		event: audit.Event{
			Timestamp: start.UTC(),
			Operation: op,
			// Assume failure.
			Outcome: audit.OutcomeFailure,
		},
	}
}

// finish records the outcome, emits the record and returns err. Every call site calls it once per path.
func (a *auditor) finish(err error) error {
	a.event.LatencyMS = time.Since(a.start).Milliseconds()
	if err != nil {
		a.event.Error = err.Error()
	} else {
		a.event.Outcome = audit.OutcomeSuccess
	}
	audit.Emit(a.w, a.event)
	return err
}
