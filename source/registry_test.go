package source

import (
	"context"
	"errors"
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
