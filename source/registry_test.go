package source

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/anirudhbiyani/cloud-auth/core"
)

// fakeProvider records detection order and returns a canned result.
type fakeProvider struct {
	name    string
	runtime *core.Runtime
	err     error
	order   *[]string
}

func (f *fakeProvider) Detect(ctx context.Context) (*core.Runtime, error) {
	*f.order = append(*f.order, f.name)
	if f.err != nil {
		return nil, f.err
	}
	return f.runtime, nil
}

func (f *fakeProvider) Mint(ctx context.Context, audience string) (*core.SourceToken, error) {
	return &core.SourceToken{Audience: audience}, nil
}

func TestRegistryDetectReturnsFirstMatchInOrder(t *testing.T) {
	var order []string
	notHere := func(name string) *fakeProvider {
		return &fakeProvider{name: name, err: core.ErrNotThisRuntime, order: &order}
	}
	match := &fakeProvider{
		name:    "gcp",
		runtime: &core.Runtime{Cloud: core.GCP, SubRuntime: "gke", Federatable: true},
		order:   &order,
	}

	reg := NewRegistry(notHere("aws"), match, notHere("azure"))
	prov, rt, err := reg.Detect(context.Background())
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if rt.Cloud != core.GCP {
		t.Errorf("detected cloud = %v, want gcp", rt.Cloud)
	}
	if prov != match {
		t.Error("Detect returned a different provider than the one that matched")
	}
	// aws probed before the gcp match; azure never probed (short-circuit).
	want := []string{"aws", "gcp"}
	if len(order) != len(want) || order[0] != want[0] || order[1] != want[1] {
		t.Errorf("probe order = %v, want %v (must stop at first match)", order, want)
	}
}

func TestRegistryDetectNoMatch(t *testing.T) {
	var order []string
	reg := NewRegistry(
		&fakeProvider{name: "aws", err: core.ErrNotThisRuntime, order: &order},
		&fakeProvider{name: "gcp", err: core.ErrNotThisRuntime, order: &order},
	)
	_, _, err := reg.Detect(context.Background())
	if err == nil {
		t.Fatal("expected error when no provider matches")
	}
}

func TestRegistryDetectPropagatesRealError(t *testing.T) {
	// A non-ErrNotThisRuntime error (e.g. metadata server misbehaving) must not be swallowed as "not this runtime".
	var order []string
	boom := errors.New("metadata server on fire")
	reg := NewRegistry(&fakeProvider{name: "aws", err: boom, order: &order})
	_, _, err := reg.Detect(context.Background())
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want it to wrap %v", err, boom)
	}
}

type fixedRuntime struct{ rt *core.Runtime }

func (f fixedRuntime) Detect(context.Context) (*core.Runtime, error) {
	if f.rt == nil {
		return nil, core.ErrNotThisRuntime
	}
	return f.rt, nil
}
func (f fixedRuntime) Mint(context.Context, string) (*core.SourceToken, error) {
	return &core.SourceToken{Kind: core.OIDC}, nil
}

// The point of the whole feature: a host that satisfies a probe the operator did not authorise must fail, not silently authenticate as that identity.
func TestRestrictedRegistryRefusesTheWrongRuntime(t *testing.T) {
	onAWS := NewRegistry(fixedRuntime{&core.Runtime{Cloud: core.AWS, SubRuntime: "ec2"}})

	// Unrestricted: detection succeeds.
	if _, rt, err := onAWS.Detect(context.Background()); err != nil || rt.Cloud != core.AWS {
		t.Fatalf("unrestricted detect should succeed: rt=%v err=%v", rt, err)
	}

	// Pinned to GCP: the AWS identity must be refused.
	pinned := NewRegistry(fixedRuntime{&core.Runtime{Cloud: core.AWS, SubRuntime: "ec2"}}).
		Restrict(core.Selector{Cloud: core.GCP})
	_, rt, err := pinned.Detect(context.Background())
	if !errors.Is(err, core.ErrRuntimeMismatch) {
		t.Fatalf("want ErrRuntimeMismatch, got %v", err)
	}
	// The detected runtime is still reported, so doctor can explain the mismatch.
	if rt == nil || rt.Cloud != core.AWS {
		t.Errorf("the detected runtime should be returned alongside the error, got %v", rt)
	}
}

// Pinning a sub-runtime distinguishes two identities on the same cloud — an EKS pod's projected token versus the node's instance profile, for instance.
func TestRestrictedRegistryChecksTheSubRuntime(t *testing.T) {
	reg := NewRegistry(fixedRuntime{&core.Runtime{Cloud: core.AWS, SubRuntime: "ec2"}}).
		Restrict(core.Selector{Cloud: core.AWS, SubRuntime: "eks-irsa"})

	if _, _, err := reg.Detect(context.Background()); !errors.Is(err, core.ErrRuntimeMismatch) {
		t.Fatalf("want ErrRuntimeMismatch for the wrong sub-runtime, got %v", err)
	}
}

// A restriction with nothing detected must say what was required, not just "no supported runtime".
func TestRestrictedRegistryExplainsWhenNothingDetected(t *testing.T) {
	reg := NewRegistry(fixedRuntime{nil}).Restrict(core.Selector{Cloud: core.GCP, SubRuntime: "gke"})
	_, _, err := reg.Detect(context.Background())
	if !errors.Is(err, core.ErrRuntimeMismatch) {
		t.Fatalf("want ErrRuntimeMismatch, got %v", err)
	}
	if want := "gcp-gke"; !strings.Contains(err.Error(), want) {
		t.Errorf("error should name the requirement %q: %v", want, err)
	}
}

// The default order is part of the contract.
func TestDefaultProbeOrder(t *testing.T) {
	var got []string
	for _, p := range Default().providers {
		got = append(got, fmt.Sprintf("%T", p))
	}
	want := []string{"*source.GitHub", "*source.AWS", "*source.GCP", "*source.Azure"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("Default() probes %v, want %v", got, want)
	}
}

// podRegistry is the default registry's order, each provider seeing env and the given fakes instead of the host: imds, gcpMeta and azureIMDS are the metadata servers a pod can reach ("" for none).
func podRegistry(t *testing.T, env map[string]string, imds, gcpMeta, azureIMDS string) *Registry {
	t.Helper()
	dead := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(dead.Close)
	orDead := func(u string) string {
		if u == "" {
			return dead.URL
		}
		return u
	}
	getenv := envFunc(env)
	return NewRegistry(
		NewGitHub(WithGitHubEnv(getenv)),
		NewAWS(WithAWSEnv(getenv), WithAWSIMDS(newIMDSClient(orDead(imds), dead.Client()))),
		NewGCP(WithGCPEnv(getenv), WithGCPMetadataURL(orDead(gcpMeta)), WithGCPHTTPClient(dead.Client())),
		NewAzure(WithAzureEnv(getenv), WithAzureIMDSURL(orDead(azureIMDS)), WithAzureHTTPClient(dead.Client())),
	)
}

// What a pod on each managed cluster is detected as, through the whole registry: its cloud's pod identity when it has one, the node it runs on when it does not.
func TestPodDetectionOnManagedClusters(t *testing.T) {
	pod := func(extra map[string]string) map[string]string {
		env := map[string]string{"KUBERNETES_SERVICE_HOST": "10.0.0.1", "KUBERNETES_SERVICE_PORT": "443"}
		for k, v := range extra {
			env[k] = v
		}
		return env
	}
	ec2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			grantIMDSToken(w, "tok", 300)
			return
		}
		w.Write([]byte(`{"InstanceProfileArn":"arn:aws:iam::123:instance-profile/node"}`))
	}))
	defer ec2.Close()
	gce := fakeGCPMetadata(t, true)
	azureVM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"compute":{"vmId":"abc"}}`))
	}))
	defer azureVM.Close()

	for name, tc := range map[string]struct {
		env                    map[string]string
		imds, gcpMeta, azureVM string
		wantCloud              core.Cloud
		wantSub                string
	}{
		"EKS pod with IRSA": {
			env:       pod(map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": "/var/run/secrets/eks/token", "AWS_ROLE_ARN": "arn:aws:iam::123:role/pod"}),
			imds:      ec2.URL,
			wantCloud: core.AWS, wantSub: "eks-irsa",
		},
		"EKS pod with Pod Identity": {
			env:       pod(map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials"}),
			imds:      ec2.URL,
			wantCloud: core.AWS, wantSub: "eks-pod-identity",
		},
		"EKS pod with neither, node metadata reachable": {
			env: pod(nil), imds: ec2.URL,
			wantCloud: core.AWS, wantSub: "ec2",
		},
		"GKE pod": {
			env: pod(nil), gcpMeta: gce.URL,
			wantCloud: core.GCP, wantSub: "gke",
		},
		"AKS pod with Workload Identity": {
			env:       pod(map[string]string{"AZURE_FEDERATED_TOKEN_FILE": "/var/run/secrets/azure/tokens/azure-identity-token", "AZURE_CLIENT_ID": "client"}),
			azureVM:   azureVM.URL,
			wantCloud: core.Azure, wantSub: "aks-workload-identity",
		},
		"AKS pod without it, node metadata reachable": {
			env: pod(nil), azureVM: azureVM.URL,
			wantCloud: core.Azure, wantSub: "vm",
		},
		"GitHub Actions job on a Kubernetes runner": {
			env:       pod(map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": "https://actions.example/token", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "t"}),
			wantCloud: core.GitHubOIDC, wantSub: "actions",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, rt, err := podRegistry(t, tc.env, tc.imds, tc.gcpMeta, tc.azureVM).Detect(context.Background())
			if err != nil {
				t.Fatalf("Detect: %v", err)
			}
			if rt.Cloud != tc.wantCloud || rt.SubRuntime != tc.wantSub {
				t.Errorf("detected %s/%s, want %s/%s", rt.Cloud, rt.SubRuntime, tc.wantCloud, tc.wantSub)
			}
		})
	}

	// A pod no cloud claims is not a source.
	_, _, err := podRegistry(t, pod(nil), "", "", "").Detect(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no supported runtime detected") {
		t.Fatalf("err = %v, want the generic no-runtime error", err)
	}
}
