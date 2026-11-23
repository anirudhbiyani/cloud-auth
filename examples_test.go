package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Every shipped example must load and validate.
func TestShippedExamplesValidate(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("examples", "*.json"))
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("no examples found; this test is meant to cover them")
	}

	for _, path := range paths {
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("stat: %v", err)
			}
			spec, err := loadSpec(path)
			if err != nil {
				t.Fatalf("loadSpec: %v", err)
			}
			if err := spec.Validate(); err != nil {
				t.Fatalf("%s does not validate: %v", path, err)
			}
		})
	}
}

// A misspelled key must fail the load, not be dropped: the mechanism would be created without the field the operator thought they set.
func TestLoadSpecRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec.yaml")
	body := "type: aws_role_trust_oidc\nrole_name: deploy\naccount_id: \"123456789012\"\n" +
		"oidc_provider_url: https://token.actions.githubusercontent.com\naudience: sts.amazonaws.com\n" +
		"subjct: repo:myorg/myrepo:ref:refs/heads/main\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSpec(path); err == nil {
		t.Error("loadSpec accepted a spec with the misspelled key `subjct`")
	}
}
