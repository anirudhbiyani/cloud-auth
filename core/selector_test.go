package core

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseSelector(t *testing.T) {
	valid := map[string]Selector{
		"":                     {},
		"auto":                 {},
		"  AUTO  ":             {},
		"aws":                  {Cloud: AWS},
		"gcp":                  {Cloud: GCP},
		"azure":                {Cloud: Azure},
		"aws-ec2":              {Cloud: AWS, SubRuntime: "ec2"},
		"aws-eks-irsa":         {Cloud: AWS, SubRuntime: "eks-irsa"},
		"gcp:gke":              {Cloud: GCP, SubRuntime: "gke"},
		"azure/container-apps": {Cloud: Azure, SubRuntime: "container-apps"},
		"AWS-EC2":              {Cloud: AWS, SubRuntime: "ec2"},
		"azure-functions":      {Cloud: Azure, SubRuntime: "functions"},
	}
	for in, want := range valid {
		got, err := ParseSelector(in)
		if err != nil {
			t.Errorf("ParseSelector(%q) = %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("ParseSelector(%q) = %+v, want %+v", in, got, want)
		}
	}

	// A typo must fail loudly.
	invalid := []string{"aws-ec3", "gcp-gek", "azure-vmm", "kubernetes", "amazon", "aws-", "-ec2"}
	for _, in := range invalid {
		if got, err := ParseSelector(in); err == nil {
			t.Errorf("ParseSelector(%q) = %+v, want an error", in, got)
		}
	}
}

func TestSelectorRoundTripsThroughString(t *testing.T) {
	for _, in := range []string{"auto", "aws", "gcp-gke", "azure-aks-workload-identity"} {
		sel, err := ParseSelector(in)
		if err != nil {
			t.Fatalf("ParseSelector(%q): %v", in, err)
		}
		if got := sel.String(); got != in {
			t.Errorf("String() = %q, want %q", got, in)
		}
	}
}

func TestSelectorMatch(t *testing.T) {
	ec2 := &Runtime{Cloud: AWS, SubRuntime: "ec2"}

	if err := (Selector{}).Match(ec2); err != nil {
		t.Errorf("auto must match anything: %v", err)
	}
	if err := (Selector{Cloud: AWS}).Match(ec2); err != nil {
		t.Errorf("cloud match: %v", err)
	}
	if err := (Selector{Cloud: AWS, SubRuntime: "ec2"}).Match(ec2); err != nil {
		t.Errorf("exact match: %v", err)
	}

	// The cases that matter: detection succeeded, but produced an identity the operator forbade.
	wrongCloud := (Selector{Cloud: GCP}).Match(ec2)
	if !errors.Is(wrongCloud, ErrRuntimeMismatch) {
		t.Errorf("want ErrRuntimeMismatch for a different cloud, got %v", wrongCloud)
	}
	if !strings.Contains(wrongCloud.Error(), "aws/ec2") {
		t.Errorf("the error must name what was detected: %v", wrongCloud)
	}

	wrongSub := (Selector{Cloud: AWS, SubRuntime: "eks-irsa"}).Match(ec2)
	if !errors.Is(wrongSub, ErrRuntimeMismatch) {
		t.Errorf("want ErrRuntimeMismatch for a different sub-runtime, got %v", wrongSub)
	}
}

func TestWildcardMatch(t *testing.T) {
	cases := []struct {
		pattern, value string
		want           bool
	}{
		{"repo:org/repo:*", "repo:org/repo:ref:refs/heads/main", true},
		{"repo:org/repo:*", "repo:other/repo:ref:refs/heads/main", false},
		{"*", "anything", true},
		{"*", "", true},
		{"", "", true},
		{"", "x", false},
		{"exact", "exact", true},
		{"exact", "exacts", false},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"a?c", "abbc", false},
		// ":main" is literal: the value below ends "/main", not ":main".
		{"*:main", "repo:org/repo:ref:refs/heads/main", false},
		{"*:main", "repo:org/repo:main", true},
		{"*/main", "repo:org/repo:ref:refs/heads/main", true},
		{"*:main", "repo:org/repo:ref:refs/heads/dev", false},
		// A star in the VALUE is an ordinary character.
		{"*", "*0", true},
		{"*0", "*0", true},
		{"?0", "*0", true},
		{"system:serviceaccount:*:my-sa", "system:serviceaccount:prod:my-sa", true},
		{"system:serviceaccount:*:my-sa", "system:serviceaccount:prod:other", false},
		{"**", "anything", true},
		{"a*b*c", "axxbyyc", true},
		{"a*b*c", "axxbyy", false},
		{"*abc", "abc", true},
		{"abc*", "abc", true},
		{"*abc*", "xxabcyy", true},
		// Slashes are ordinary characters here, unlike path.Match.
		{"repo:*/main", "repo:org/repo/main", true},
	}
	for _, c := range cases {
		if got := wildcardMatch(c.pattern, c.value); got != c.want {
			t.Errorf("wildcardMatch(%q, %q) = %v, want %v", c.pattern, c.value, got, c.want)
		}
	}
}

// The old implementation recursed over every split point per star, which is exponential.
func TestWildcardMatchIsLinear(t *testing.T) {
	pattern := strings.Repeat("*a", 20) + "*b"
	value := strings.Repeat("a", 200)

	done := make(chan bool, 1)
	go func() { done <- wildcardMatch(pattern, value) }()

	select {
	case got := <-done:
		if got {
			t.Errorf("wildcardMatch(%q, ...) = true, want false", pattern)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("wildcardMatch did not finish in 2s on a pathological pattern")
	}
}

func FuzzWildcardMatch(f *testing.F) {
	f.Add("repo:org/repo:*", "repo:org/repo:ref:refs/heads/main")
	f.Add("*", "")
	f.Add("a?c", "abc")
	f.Add("**a**", "aaa")

	f.Fuzz(func(t *testing.T, pattern, value string) {
		// The invariants: it terminates, and a pattern with no metacharacters behaves exactly like string equality.
		got := wildcardMatch(pattern, value)
		if !strings.ContainsAny(pattern, "*?") && got != (pattern == value) {
			t.Fatalf("literal pattern %q vs %q: got %v, want %v", pattern, value, got, pattern == value)
		}
		// A pattern of only stars matches everything.
		if len(pattern) > 0 && strings.Trim(pattern, "*") == "" && !got {
			t.Fatalf("all-star pattern %q should match %q", pattern, value)
		}
	})
}

// source.detect restricts which identity a workload may use, so a value that parses must mean exactly what it says: no silent widening, no fallback to auto, and every accepted value must round-trip.
func FuzzParseSelector(f *testing.F) {
	f.Add("auto")
	f.Add("aws")
	f.Add("aws-ec2")
	f.Add("gcp:gke")
	f.Add("azure/container-apps")
	f.Add("")
	f.Add("aws-")
	f.Add("kubernetes")

	f.Fuzz(func(t *testing.T, in string) {
		sel, err := ParseSelector(in)
		if err != nil {
			// A rejected value must not have produced a restriction.
			if !sel.IsAuto() {
				t.Fatalf("error path returned a restriction: %+v", sel)
			}
			return
		}
		// Anything that parsed must round-trip, or String and ParseSelector disagree about what was configured.
		round, rerr := ParseSelector(sel.String())
		if rerr != nil || round != sel {
			t.Fatalf("%q parsed to %+v, which does not round-trip (%+v, %v)", in, sel, round, rerr)
		}
		// A restriction must never be silently empty for a non-auto input.
		trimmed := strings.ToLower(strings.TrimSpace(in))
		if trimmed != "" && trimmed != "auto" && sel.IsAuto() {
			t.Fatalf("input %q accepted but imposes no restriction", in)
		}
	})
}

// A trust policy's subject arrives from IAM.
func FuzzIsUnscoped(f *testing.F) {
	f.Add("*")
	f.Add("repo:org/repo:*")
	f.Add("")
	f.Add("*:*:*")
	f.Add("?*")

	f.Fuzz(func(t *testing.T, pattern string) {
		got := isUnscoped(pattern)
		if got != isUnscoped("  "+pattern+"  ") {
			t.Fatalf("isUnscoped(%q) depends on surrounding whitespace", pattern)
		}
		// Anything that pins a real character is scoped.
		meaningful := strings.Trim(strings.ReplaceAll(strings.TrimSpace(pattern), ":", ""), "*?")
		if got && meaningful != "" {
			t.Fatalf("isUnscoped(%q) = true but it pins real characters (%q)", pattern, meaningful)
		}
	})
}
