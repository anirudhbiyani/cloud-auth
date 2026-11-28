// Package cli is the cloud-auth command line: control-plane and runtime commands over the SDK packages.

package cli

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"slices"

	"github.com/anirudhbiyani/cloud-auth/core"
)

const (
	exitError           = 1
	exitValidationError = 2
)

// validationFailure marks a validation outcome, as opposed to an operational failure.
type validationFailure struct{ error }

func errValidationFailed(err error) error { return validationFailure{err} }

// Main runs the CLI with os.Args and exits. The arguments are the build metadata the binary was linked with.
func Main(v, c, d string) {
	version, commit, buildDate = v, c, d
	if err := run(os.Args[1:]); err != nil {
		printError(os.Stderr, err)

		var vf validationFailure
		if errors.As(err, &vf) {
			os.Exit(exitValidationError)
		}
		os.Exit(exitError)
	}
}

// printError writes the error line, then the details (hints) its CloudAuthErrors carry, one per line in key order.
func printError(w io.Writer, err error) {
	fmt.Fprintf(w, "Error: %v\n", err)
	details := core.DetailsOf(err)
	for _, k := range slices.Sorted(maps.Keys(details)) {
		fmt.Fprintf(w, "  %s: %s\n", k, details[k])
	}
}

// Diagnostic logging for the CLI.

// newLogger returns the diagnostic logger, which writes to stderr.
func newLogger(verbose bool) *slog.Logger {
	level := slog.LevelWarn
	if verbose {
		level = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: level,
		// Timestamps are dropped: these are interactive diagnostics on a terminal, not a log stream, and the audit record — which IS the log stream — carries its own timestamp.
		ReplaceAttr: dropTime,
	}))
}

// dropTime removes the time attribute from top-level records.
func dropTime(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 && a.Key == slog.TimeKey {
		return slog.Attr{}
	}
	return a
}
