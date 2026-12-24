package provider

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"

	"github.com/on2itsecurity/auxo-provider-k8s/internal/config"
	"github.com/on2itsecurity/go-auxo/v2/zerotrust"
)

type fakeAPI struct {
	pss       []*zerotrust.ProtectSurface
	locs      []*zerotrust.Location
	states    map[string]*zerotrust.State // by ID
	calls     map[string]int
	nextID    int
	failState bool
}

func newFake() *fakeAPI {
	return &fakeAPI{states: map[string]*zerotrust.State{}, calls: map[string]int{}}
}

func (f *fakeAPI) id() string { f.nextID++; return fmt.Sprintf("id-%d", f.nextID) }

func (f *fakeAPI) GetProtectSurfaces(context.Context) ([]*zerotrust.ProtectSurface, error) {
	f.calls["getps"]++
	return slices.Clone(f.pss), nil
}

func (f *fakeAPI) CreateProtectSurfaceByObject(_ context.Context, ps zerotrust.ProtectSurface, _ bool) (*zerotrust.ProtectSurface, error) {
	f.calls["createps"]++
	for _, p := range f.pss {
		if p.UniquenessKey == ps.UniquenessKey {
			return p, nil
		}
	}
	ps.ID = f.id()
	f.pss = append(f.pss, &ps)
	return &ps, nil
}

func (f *fakeAPI) GetLocations(context.Context) ([]*zerotrust.Location, error) { return f.locs, nil }

func (f *fakeAPI) CreateLocationByObject(_ context.Context, l zerotrust.Location, _ bool) (*zerotrust.Location, error) {
	f.calls["createloc"]++
	l.ID = f.id()
	f.locs = append(f.locs, &l)
	return &l, nil
}

func (f *fakeAPI) GetStatesByProtectSurfaceID(_ context.Context, psID string) ([]*zerotrust.State, error) {
	f.calls["getstates"]++
	var out []*zerotrust.State
	for _, s := range f.states {
		if s.ProtectSurface == psID {
			out = append(out, s)
		}
	}
	return out, nil
}

func (f *fakeAPI) CreateStateByObject(_ context.Context, s zerotrust.State) (*zerotrust.State, error) {
	f.calls["putstate"]++
	if f.failState {
		return nil, fmt.Errorf("boom")
	}
	for id, e := range f.states {
		if e.UniquenessKey == s.UniquenessKey {
			s.ID = id
		}
	}
	if s.ID == "" {
		s.ID = f.id()
	}
	f.states[s.ID] = &s
	return &s, nil
}

func (f *fakeAPI) DeleteStateByID(_ context.Context, id string) error {
	f.calls["deletestate"]++
	delete(f.states, id)
	return nil
}

func testConfig(t *testing.T) *config.Config {
	t.Setenv("AUXO_TOKEN", "x")
	c, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ips(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func pods(s ...string) Addresses { return Addresses{Pods: ips(s...)} }

func newTestSyncer(t *testing.T) (*Syncer, *fakeAPI) {
	api := newFake()
	return NewSyncer(testConfig(t), api, slog.New(slog.NewTextHandler(io.Discard, nil))), api
}

func TestCreatesProtectSurfaceOnceWithLabel(t *testing.T) {
	s, api := newTestSyncer(t)
	ctx := context.Background()

	if err := s.SyncNamespace(ctx, "web", pods("192.0.2.2", "192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	if len(api.pss) != 1 {
		t.Fatalf("want 1 protect surface, got %d", len(api.pss))
	}
	ps := api.pss[0]
	if ps.Name != "web" || ps.CustomerLabels["k8s-namespace"] != "web" || ps.Relevance != 50 {
		t.Fatalf("unexpected protect surface %+v", ps)
	}
	if len(api.states) != 1 || api.calls["createloc"] != 1 {
		t.Fatalf("want 1 state and 1 location, got %d / %d", len(api.states), api.calls["createloc"])
	}
	for _, st := range api.states {
		if !slices.Equal(*st.Content, []string{"192.0.2.1", "192.0.2.2"}) || st.ContentType != "ipv4" {
			t.Fatalf("unexpected state %+v", st)
		}
	}

	// Same IPs: no API writes. After a cache reset (restart/resync) the protect surface is found by label.
	if err := s.SyncNamespace(ctx, "web", pods("192.0.2.1", "192.0.2.2")); err != nil {
		t.Fatal(err)
	}
	s.ResetCache()
	ps.Name = "renamed by user"
	ps.Relevance = 90
	if err := s.SyncNamespace(ctx, "web", pods("192.0.2.1", "192.0.2.2")); err != nil {
		t.Fatal(err)
	}
	if api.calls["createps"] != 1 || api.calls["putstate"] != 1 {
		t.Fatalf("expected no extra writes, calls: %v", api.calls)
	}
	if ps.Name != "renamed by user" || ps.Relevance != 90 {
		t.Fatal("user changes to the protect surface were overwritten")
	}
}

func TestUsesExistingLabelledProtectSurface(t *testing.T) {
	s, api := newTestSyncer(t)
	api.pss = []*zerotrust.ProtectSurface{{ID: "mine", Name: "Webshop", CustomerLabels: map[string]string{"k8s-namespace": "web"}}}
	if err := s.SyncNamespace(context.Background(), "web", pods("192.0.2.1", "2001:db8::1")); err != nil {
		t.Fatal(err)
	}
	if api.calls["createps"] != 0 {
		t.Fatal("protect surface should not be created")
	}
	types := []string{}
	for _, st := range api.states {
		if st.ProtectSurface != "mine" {
			t.Fatalf("state on wrong protect surface: %s", st.ProtectSurface)
		}
		types = append(types, st.ContentType)
	}
	slices.Sort(types)
	if !slices.Equal(types, []string{"ipv4", "ipv6"}) {
		t.Fatalf("want ipv4 and ipv6 states, got %v", types)
	}
}

func TestUpdateAndRemoveState(t *testing.T) {
	s, api := newTestSyncer(t)
	ctx := context.Background()
	_ = s.SyncNamespace(ctx, "web", pods("192.0.2.1"))
	if err := s.SyncNamespace(ctx, "web", pods("192.0.2.3")); err != nil {
		t.Fatal(err)
	}
	if api.calls["putstate"] != 2 || len(api.states) != 1 {
		t.Fatalf("expected the state to be replaced, calls %v states %d", api.calls, len(api.states))
	}
	if err := s.SyncNamespace(ctx, "web", nil); err != nil {
		t.Fatal(err)
	}
	if len(api.states) != 0 || len(api.pss) != 1 {
		t.Fatalf("state should be removed and protect surface kept: states %d pss %d", len(api.states), len(api.pss))
	}

	// After a restart, a namespace without pods and with a leftover state gets cleaned up.
	_ = s.SyncNamespace(ctx, "web", pods("192.0.2.1"))
	s.ResetCache()
	if err := s.SyncNamespace(ctx, "web", nil); err != nil {
		t.Fatal(err)
	}
	if len(api.states) != 0 {
		t.Fatal("leftover state not removed after restart")
	}
}

func TestNoProtectSurfaceWithoutPods(t *testing.T) {
	s, api := newTestSyncer(t)
	if err := s.SyncNamespace(context.Background(), "empty", nil); err != nil {
		t.Fatal(err)
	}
	if api.calls["createps"] != 0 {
		t.Fatal("no protect surface expected for a namespace without pods")
	}
}

func TestErrorResetsCache(t *testing.T) {
	s, api := newTestSyncer(t)
	ctx := context.Background()
	api.failState = true
	if err := s.SyncNamespace(ctx, "web", pods("192.0.2.1")); err == nil {
		t.Fatal("expected error")
	}
	api.failState = false
	if err := s.SyncNamespace(ctx, "web", pods("192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	if len(api.pss) != 1 || len(api.states) != 1 {
		t.Fatalf("want 1 protect surface and 1 state, got %d / %d", len(api.pss), len(api.states))
	}
}

func TestClusterNameScopesProtectSurfaces(t *testing.T) {
	s, api := newTestSyncer(t)
	s.cfg.ClusterName = "prod"
	api.pss = []*zerotrust.ProtectSurface{{ID: "other", UniquenessKey: "x", CustomerLabels: map[string]string{"k8s-namespace": "web", "k8s-cluster": "test"}}}
	if err := s.SyncNamespace(context.Background(), "web", pods("192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	if len(api.pss) != 2 || api.pss[1].CustomerLabels["k8s-cluster"] != "prod" {
		t.Fatalf("expected a new protect surface for cluster prod, got %d", len(api.pss))
	}
}

func TestMaintainer(t *testing.T) {
	s, api := newTestSyncer(t)
	ctx := context.Background()
	_ = s.SyncNamespace(ctx, "web", pods("192.0.2.1"))
	for _, st := range api.states {
		if st.Maintainer != "api_auxo-provider-k8s" {
			t.Fatalf("maintainer %q", st.Maintainer)
		}
	}

	// Switching to manual rewrites the state even though the content is the same.
	s.cfg.StateMaintainer = "manual"
	s.ResetCache()
	if err := s.SyncNamespace(ctx, "web", pods("192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	if api.calls["putstate"] != 2 {
		t.Fatalf("expected a rewrite, calls %v", api.calls)
	}
	for _, st := range api.states {
		if st.Maintainer != "portal_manual" {
			t.Fatalf("maintainer %q", st.Maintainer)
		}
	}
}

func TestServicesInSeparateState(t *testing.T) {
	s, api := newTestSyncer(t)
	ctx := context.Background()
	if err := s.SyncNamespace(ctx, "shop", Addresses{Pods: ips("192.0.2.10"), Services: ips("198.51.100.3")}); err != nil {
		t.Fatal(err)
	}
	if len(api.pss) != 1 || len(api.states) != 2 {
		t.Fatalf("want 1 protect surface with 2 states, got %d / %d", len(api.pss), len(api.states))
	}
	byKey := map[string]*zerotrust.State{}
	for _, st := range api.states {
		byKey[st.UniquenessKey] = st
	}
	svc := byKey["auxo-provider-k8s-shop_svc-ipv4"]
	pod := byKey["auxo-provider-k8s-shop-ipv4"]
	if svc == nil || pod == nil || (*svc.Content)[0] != "198.51.100.3" || (*pod.Content)[0] != "192.0.2.10" {
		t.Fatalf("unexpected states %v", byKey)
	}
	if svc.ProtectSurface != pod.ProtectSurface {
		t.Fatal("service and pod states must be on the same protect surface")
	}

	// Services disabled (no service addresses): the service state is removed, the pod state stays.
	if err := s.SyncNamespace(ctx, "shop", Addresses{Pods: ips("192.0.2.10")}); err != nil {
		t.Fatal(err)
	}
	if len(api.states) != 1 {
		t.Fatalf("want only the pod state, got %d", len(api.states))
	}
}

func TestServiceOnlyNamespaceCreatesProtectSurface(t *testing.T) {
	s, api := newTestSyncer(t)
	if err := s.SyncNamespace(context.Background(), "lb", Addresses{Services: ips("198.51.100.4")}); err != nil {
		t.Fatal(err)
	}
	if len(api.pss) != 1 || len(api.states) != 1 {
		t.Fatalf("want 1 protect surface and 1 state, got %d / %d", len(api.pss), len(api.states))
	}
}
