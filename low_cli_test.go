package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

func TestHelpIsNotAFailure(t *testing.T) {
	for _, cmd := range []string{"setup", "doctor", "audit", "exchange"} {
		if _, err := captureStdout(t, func() error { return run([]string{cmd, "--help"}) }); err != nil {
			t.Errorf("%s --help = %v, want nil", cmd, err)
		}
	}
	// A bad flag is an ordinary error on every command, never the validation-failure exit.
	if err := run([]string{"doctor", "--bogus"}); err == nil {
		t.Error("doctor --bogus succeeded")
	}
	if err := run([]string{"audit", "--format", "xml"}); err == nil || !strings.Contains(err.Error(), "--format") {
		t.Errorf("audit --format xml = %v", err)
	}
}

func TestDescribeAcceptsStateBeforeOrAfterTheID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _ := core.NewFileStateStore(path)
	if err := s.Save(context.Background(), core.MechanismRef{ID: "m1", ResourceIDs: map[string]string{"b": "2", "a": "1"}}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--state", path, "m1"}, {"m1", "--state", path}, {"m1", "--state=" + path}} {
		out, err := captureStdout(t, func() error { return run(append([]string{"describe"}, args...)) })
		if err != nil {
			t.Errorf("describe %v: %v", args, err)
		}
		if strings.Index(out, "a: 1") > strings.Index(out, "b: 2") {
			t.Errorf("resources not in key order:\n%s", out)
		}
	}
}

func TestDeleteWithClosedStdinFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _ := core.NewFileStateStore(path)
	if err := s.Save(context.Background(), core.MechanismRef{ID: "m1", Provider: core.AWS}); err != nil {
		t.Fatal(err)
	}
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = devnull
	defer func() { os.Stdin = old; _ = devnull.Close() }()

	_, err = captureStderr(t, func() error { return run([]string{"delete", "--state", path, "--ref", "m1"}) })
	if err == nil || !strings.Contains(err.Error(), "no confirmation") {
		t.Errorf("delete with no answer on stdin = %v, want a refusal", err)
	}
	if _, err := s.Get(context.Background(), "m1"); err != nil {
		t.Errorf("the record was removed anyway: %v", err)
	}
}

func TestInformationalCommandsRun(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "cloud-auth.yaml")
	body := "version: 1\ntargets:\n  - name: prod\n    cloud: aws\n    role: arn:aws:iam::123456789012:role/deploy\n"
	if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"version":         {[]string{"version"}, "anthropic"},
		"providers":       {[]string{"providers"}, "aws"},
		"help":            {[]string{"help"}, "Usage:"},
		"config-validate": {[]string{"config-validate", "--config", cfg}, "prod"},
	} {
		out, err := captureStdout(t, func() error { return run(tc.args) })
		if err != nil || !strings.Contains(out, tc.want) {
			t.Errorf("%s: err = %v, output lacks %q:\n%s", name, err, tc.want, out)
		}
	}
	if err := run([]string{"config-validate", "--config", filepath.Join(t.TempDir(), "absent.yaml")}); err == nil {
		t.Error("config-validate on a missing file succeeded")
	}
}
