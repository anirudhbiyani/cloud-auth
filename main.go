// Command cloud-auth establishes cross-cloud trust relationships and obtains short-lived credentials at workload run time, with no static secrets.
package main

import "github.com/anirudhbiyani/cloud-auth/internal/cli"

// Build metadata, set by goreleaser's ldflags at release time.
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() { cli.Main(version, commit, buildDate) }
