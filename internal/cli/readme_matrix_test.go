package cli

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
	"github.com/anirudhbiyani/cloud-auth/source"
)

// The Runtime Federation Matrix once claimed federation paths the code refused. This test keeps the two in step in both directions: a row may show ✅ only for a sub-runtime the source mints a proof for, and a refused one must say 🚫.

// sourceRuntimes is every sub-runtime the source providers can report, and whether it is federatable.
var sourceRuntimes = map[string]bool{
	// AWS — source/aws.go. eks-pod-identity mints through sts:GetWebIdentityToken, like ec2/ecs/lambda.
	"ec2": true, "ecs": true, "lambda": true, "eks-irsa": true,
	"eks-pod-identity": true,
	// GCP — source/gcp.go
	"gce": true, "gke": true, "cloud-run": true, "cloud-functions": true,
	// GitHub Actions — source/github.go
	"actions": true,
	// Azure — source/azure.go. The managed-identity runtimes mint for a dedicated audience only; an audience naming a Microsoft resource is still refused, which the matrix states in prose and source/azure_test.go asserts.
	"aks-workload-identity": true,
	"vm":                    true,
	"app-service":           true,
	"functions":             true,
	"container-apps":        true,
}

// matrixRow matches a table row in the Runtime Federation Matrix.
var matrixRow = regexp.MustCompile(`(?m)^\|\s+\*\*(AWS|GCP|Azure|GitHub Actions)\*\*[^|]*\|([^|]*)\|(.*)$`)

// docSection reads one "### " section from a docs page.
func docSection(t *testing.T, file, heading string) string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	body := string(raw)
	start := strings.Index(body, heading)
	if start < 0 {
		t.Fatalf("%s has no %q section", file, heading)
	}
	rest := body[start+len(heading):]
	if end := strings.Index(rest, "\n### "); end >= 0 {
		return rest[:end]
	}
	return rest
}

func TestREADMERuntimeMatrixMatchesTheCode(t *testing.T) {
	section := docSection(t, "../../docs/runtime/matrix.md", "### 🔀 Runtime Federation Matrix")

	rows := matrixRow.FindAllStringSubmatch(section, -1)
	if len(rows) == 0 {
		t.Fatal("no matrix rows found; did the table format change?")
	}

	seen := map[string]bool{}
	for _, row := range rows {
		line := row[0]
		cells := row[3] // the three target columns
		// Which sub-runtimes does this row name?
		for name, federatable := range sourceRuntimes {
			if !strings.Contains(line, "`"+name+"`") {
				continue
			}
			seen[name] = true
			t.Run(name, func(t *testing.T) {
				hasTick := strings.Contains(cells, "✅")
				hasRefusal := strings.Contains(cells, "🚫")
				switch {
				case federatable && !hasTick:
					t.Errorf("%q is Federatable in code but its README row shows no ✅:\n%s", name, line)
				case !federatable && hasTick:
					t.Errorf("%q is Federatable=false in code (Mint returns ErrNonFederatableSource) "+
						"but its README row claims ✅:\n%s", name, line)
				case !federatable && !hasRefusal:
					t.Errorf("%q is refused in code; its README row must say so with 🚫:\n%s", name, line)
				}
			})
		}
	}

	for name := range sourceRuntimes {
		if !seen[name] {
			t.Errorf("sub-runtime %q is detectable in code but absent from the README matrix", name)
		}
	}
}

// The map above is written by hand, so it is checked against the detectors: every sub-runtime a selector accepts must be in it, and each must be federatable exactly as the map says.
func TestMatrixSubRuntimesMatchTheSelectors(t *testing.T) {
	for cloud, subs := range map[string][]string{
		"aws":    {"ec2", "ecs", "lambda", "eks-irsa", "eks-pod-identity"},
		"gcp":    {"gce", "gke", "cloud-run", "cloud-functions"},
		"azure":  {"vm", "aks-workload-identity", "app-service", "functions", "container-apps"},
		"github": {"actions"},
	} {
		for _, sub := range subs {
			if _, err := core.ParseSelector(cloud + "/" + sub); err != nil {
				t.Errorf("the matrix names %s/%s, which is not a selectable sub-runtime: %v", cloud, sub, err)
			}
			if _, ok := sourceRuntimes[sub]; !ok {
				t.Errorf("%s/%s is selectable but missing from sourceRuntimes", cloud, sub)
			}
		}
	}

	// The three refusals this file used to record are lifted in the detectors themselves.
	azureEnv := func(vars map[string]string) source.AzureOption {
		return source.WithAzureEnv(func(k string) string { return vars[k] })
	}
	for name, p := range map[string]core.SourceProvider{
		"eks-pod-identity": source.NewAWS(source.WithAWSEnv(func(k string) string {
			if k == "AWS_CONTAINER_CREDENTIALS_FULL_URI" {
				return "http://169.254.170.23/v1/credentials"
			}
			return ""
		})),
		"app-service":    source.NewAzure(azureEnv(map[string]string{"IDENTITY_ENDPOINT": "http://127.0.0.1/t", "IDENTITY_HEADER": "h", "WEBSITE_SITE_NAME": "s"})),
		"functions":      source.NewAzure(azureEnv(map[string]string{"IDENTITY_ENDPOINT": "http://127.0.0.1/t", "IDENTITY_HEADER": "h", "WEBSITE_SITE_NAME": "s", "FUNCTIONS_WORKER_RUNTIME": "node"})),
		"container-apps": source.NewAzure(azureEnv(map[string]string{"IDENTITY_ENDPOINT": "http://127.0.0.1/t", "IDENTITY_HEADER": "h", "CONTAINER_APP_NAME": "a"})),
	} {
		rt, err := p.Detect(context.Background())
		if err != nil {
			t.Errorf("%s: Detect: %v", name, err)
			continue
		}
		if rt.SubRuntime != name || rt.Federatable != sourceRuntimes[name] {
			t.Errorf("detected %s federatable=%v; sourceRuntimes says %s federatable=%v", rt.SubRuntime, rt.Federatable, name, sourceRuntimes[name])
		}
	}
}

// Only AWS has a client that reaches its cloud.
func TestREADMEControlPlaneMatrixDoesNotOverstate(t *testing.T) {
	section := docSection(t, "../../docs/index.md", "### 🌐 Multi-Cloud Support")

	// Providers that still have no concrete client.
	for _, provider := range []string{} {
		t.Run(provider, func(t *testing.T) {
			var row string
			for _, line := range strings.Split(section, "\n") {
				if strings.HasPrefix(line, "| **"+provider+"**") {
					row = line
					break
				}
			}
			if row == "" {
				t.Fatalf("no %s row in the control-plane matrix", provider)
			}
			// The dry-run column legitimately carries a ✅; the lifecycle columns must not, because there is no client behind them.
			cols := strings.Split(row, "|")
			for i, header := range []string{"Setup", "Validate", "Delete"} {
				cell := strings.TrimSpace(cols[2+i])
				if strings.Contains(cell, "✅") {
					t.Errorf("%s %s shows ✅, but provider/%s has no client implementation",
						provider, header, strings.ToLower(provider))
				}
			}
		})
	}
}

// The converse: a provider that HAS a client must not still be marked plan-only, or the README understates what works and nobody uses it.
func TestREADMEControlPlaneMatrixCreditsWiredProviders(t *testing.T) {
	section := docSection(t, "../../docs/index.md", "### 🌐 Multi-Cloud Support")

	for _, provider := range []string{"AWS", "GCP", "Azure"} {
		t.Run(provider, func(t *testing.T) {
			for _, line := range strings.Split(section, "\n") {
				if !strings.HasPrefix(line, "| **"+provider+"**") {
					continue
				}
				if strings.Contains(line, "🅿️") {
					t.Errorf("%s has a client but its row still says plan-only:\n%s", provider, line)
				}
				if !strings.Contains(line, "✅") {
					t.Errorf("%s has a client but its row shows no ✅:\n%s", provider, line)
				}
				return
			}
			t.Fatalf("no %s row in the control-plane matrix", provider)
		})
	}
}

// A wildcard subject in the headline examples is the first thing a new user copies, and nothing at setup warns about it today.
func TestREADMEExamplesPinTheSubject(t *testing.T) {
	for _, file := range []string{"../../README.md", "../../docs/getting-started/quickstart.md"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		inFence := false
		checked := 0
		for i, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				inFence = !inFence
				continue
			}
			if !inFence {
				continue
			}
			checked++
			if strings.Contains(line, "repo:myorg/myrepo:*") {
				t.Errorf("%s:%d uses a wildcard subject in an example: %s", file, i+1, strings.TrimSpace(line))
			}
		}
		if checked == 0 {
			t.Fatalf("scanned no fenced code blocks in %s; the test is not looking at anything", file)
		}
	}
}
