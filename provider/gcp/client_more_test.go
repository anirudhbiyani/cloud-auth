package gcp

import (
	"context"
	"net/http"
	"testing"
)

func TestServiceAccountAndDeleteEndpoints(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP(t)
	const sa = "projects/p/serviceAccounts/x@p.iam.gserviceaccount.com"
	const pool = "projects/1/locations/global/workloadIdentityPools/pool"
	var deleted []string

	f.handle("/v1/projects/p/serviceAccounts", func(w http.ResponseWriter, r *http.Request) {
		f.json(w, 200, map[string]any{"name": sa, "email": "x@p.iam.gserviceaccount.com"})
	})
	f.handle("/v1/"+sa, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleted = append(deleted, "sa")
			f.json(w, 200, map[string]any{})
			return
		}
		f.json(w, 200, map[string]any{"name": sa, "email": "x@p.iam.gserviceaccount.com"})
	})
	f.handle("/v1/"+pool, func(w http.ResponseWriter, r *http.Request) {
		deleted = append(deleted, "pool")
		f.json(w, 200, map[string]any{"name": pool + "/operations/1", "done": true})
	})
	f.handle("/v1/"+pool+"/providers/prov", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleted = append(deleted, "provider")
			f.json(w, 200, map[string]any{"name": pool + "/providers/prov/operations/1", "done": true})
			return
		}
		f.json(w, 200, map[string]any{"name": pool + "/providers/prov", "oidc": map[string]any{"issuerUri": "https://issuer"}})
	})
	c := f.client(t)

	if got, err := c.CreateServiceAccount(ctx, "p", "x", "X"); err != nil || got.Email == "" {
		t.Fatalf("CreateServiceAccount = %+v, %v", got, err)
	}
	if f.lastReq["accountId"] != "x" {
		t.Errorf("create body = %v", f.lastReq)
	}
	if got, err := c.GetServiceAccount(ctx, sa); err != nil || got.Email == "" {
		t.Errorf("GetServiceAccount = %+v, %v", got, err)
	}
	if got, err := c.GetWorkloadIdentityPoolProvider(ctx, pool+"/providers/prov"); err != nil || got == nil {
		t.Errorf("GetWorkloadIdentityPoolProvider = %+v, %v", got, err)
	}
	for _, del := range []func() error{
		func() error { return c.DeleteWorkloadIdentityPoolProvider(ctx, pool+"/providers/prov") },
		func() error { return c.DeleteWorkloadIdentityPool(ctx, pool) },
		func() error { return c.DeleteServiceAccount(ctx, sa) },
	} {
		if err := del(); err != nil {
			t.Fatal(err)
		}
	}
	if len(deleted) != 3 {
		t.Errorf("deleted %v, want provider, pool and service account", deleted)
	}
}

func TestListingFollowsPageTokens(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP(t)
	const parent = "projects/1/locations/global"
	f.handle("/v1/"+parent+"/workloadIdentityPools", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pageToken") == "" {
			f.json(w, 200, map[string]any{"workloadIdentityPools": []map[string]any{{"name": "a"}}, "nextPageToken": "t2"})
			return
		}
		f.json(w, 200, map[string]any{"workloadIdentityPools": []map[string]any{{"name": "b"}}})
	})
	f.handle("/v1/"+parent+"/workloadIdentityPools/a/providers", func(w http.ResponseWriter, r *http.Request) {
		f.json(w, 200, map[string]any{"workloadIdentityPoolProviders": []map[string]any{{"name": "p1"}}})
	})
	c := f.client(t)

	pools, err := c.ListWorkloadIdentityPools(ctx, parent)
	if err != nil || len(pools) != 2 {
		t.Fatalf("pools = %v, %v; want both pages", pools, err)
	}
	provs, err := c.ListWorkloadIdentityPoolProviders(ctx, parent+"/workloadIdentityPools/a")
	if err != nil || len(provs) != 1 {
		t.Errorf("providers = %v, %v", provs, err)
	}
}
