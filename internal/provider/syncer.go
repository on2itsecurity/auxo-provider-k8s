// Package provider maps Kubernetes namespaces to AUXO protect surfaces and keeps
// one state per namespace and IP family with the pod IPs.
package provider

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"sync"

	"github.com/on2itsecurity/auxo-provider-k8s/internal/config"
	"github.com/on2itsecurity/go-auxo/v2/zerotrust"
)

// ZeroTrustAPI is the subset of the go-auxo zerotrust client the syncer uses.
type ZeroTrustAPI interface {
	GetProtectSurfaces(ctx context.Context) ([]*zerotrust.ProtectSurface, error)
	CreateProtectSurfaceByObject(ctx context.Context, ps zerotrust.ProtectSurface, replace bool) (*zerotrust.ProtectSurface, error)
	GetLocations(ctx context.Context) ([]*zerotrust.Location, error)
	CreateLocationByObject(ctx context.Context, l zerotrust.Location, replace bool) (*zerotrust.Location, error)
	GetStatesByProtectSurfaceID(ctx context.Context, psID string) ([]*zerotrust.State, error)
	CreateStateByObject(ctx context.Context, s zerotrust.State) (*zerotrust.State, error)
	DeleteStateByID(ctx context.Context, id string) error
}

// Family is an IP family with its AUXO state content type.
type Family string

const (
	IPv4 Family = "ipv4"
	IPv6 Family = "ipv6"
)

var families = []Family{IPv4, IPv6}

// knownState is the last state we wrote to (or read from) AUXO.
type knownState struct {
	id         string
	content    []string // sorted
	maintainer string
}

// Syncer keeps AUXO in line with the pod and service IPs per namespace. It caches what it knows about
// AUXO and only calls the API on a difference. Call ResetCache to force a full compare.
type Syncer struct {
	cfg *config.Config
	api ZeroTrustAPI
	log *slog.Logger

	mu         sync.Mutex
	locationID string
	psByNS     map[string]string      // namespace -> protect surface ID, nil means not loaded
	states     map[string]*knownState // state uniqueness key -> state (nil value: known to not exist)
	statesPS   map[string]bool        // protect surface IDs whose states are loaded in states
	DryRun     bool
}

// NewSyncer returns a Syncer.
func NewSyncer(cfg *config.Config, api ZeroTrustAPI, log *slog.Logger) *Syncer {
	s := &Syncer{cfg: cfg, api: api, log: log}
	s.ResetCache()
	return s
}

// ResetCache drops everything cached about AUXO, the next sync compares against AUXO again.
func (s *Syncer) ResetCache() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.psByNS = nil
	s.states = map[string]*knownState{}
	s.statesPS = map[string]bool{}
}

// Source is where the addresses of a state come from.
type Source string

const (
	Pods     Source = "pods"
	Services Source = "services"
)

var sources = []Source{Pods, Services}

// Addresses are the addresses of one namespace, per source.
type Addresses map[Source][]netip.Addr

// StateUniquenessKey returns the uniqueness key of the state for a namespace, source and family.
// Pod states keep the original format; service states use "_svc", which cannot be part of a
// namespace name, so the keys of different namespaces never collide.
func (s *Syncer) StateUniquenessKey(ns string, src Source, f Family) string {
	prefix := "auxo-provider-k8s-"
	if s.cfg.ClusterName != "" {
		prefix += s.cfg.ClusterName + "-"
	}
	if src == Services {
		return fmt.Sprintf("%s%s_svc-%s", prefix, ns, f)
	}
	return fmt.Sprintf("%s%s-%s", prefix, ns, f)
}

func (s *Syncer) psUniquenessKey(ns string) string {
	if s.cfg.ClusterName != "" {
		return fmt.Sprintf("auxo-provider-k8s-%s-%s", s.cfg.ClusterName, ns)
	}
	return "auxo-provider-k8s-" + ns
}

// ManagedNamespaces returns the namespaces that have a protect surface (by customer label) in AUXO.
func (s *Syncer) ManagedNamespaces(ctx context.Context) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadProtectSurfaces(ctx); err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(s.psByNS)), nil
}

// SyncNamespace makes the states of the namespace's protect surface hold exactly the given addresses,
// one state per source and family. Sources without addresses have their state removed.
// The protect surface is created when it does not exist and there are addresses to register.
func (s *Syncer) SyncNamespace(ctx context.Context, ns string, addrs Addresses) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if err != nil {
			// The protect surface or a state may have been changed or removed in AUXO, look again next time.
			s.psByNS = nil
			s.states = map[string]*knownState{}
			s.statesPS = map[string]bool{}
		}
	}()

	any := false
	for _, a := range addrs {
		any = any || len(a) > 0
	}

	psID, err := s.protectSurfaceID(ctx, ns, any)
	if err != nil {
		return err
	}
	if psID == "" {
		return nil // no IPs and no protect surface, nothing to do
	}

	if err := s.loadStates(ctx, psID); err != nil {
		return err
	}

	for _, src := range sources {
		desired := splitFamilies(addrs[src])
		for _, f := range families {
			if err := s.syncState(ctx, ns, psID, src, f, desired[f]); err != nil {
				return err
			}
		}
	}
	return nil
}

// syncState creates, replaces or removes one state so it holds want.
func (s *Syncer) syncState(ctx context.Context, ns, psID string, src Source, f Family, want []string) error {
	uk := s.StateUniquenessKey(ns, src, f)
	have := s.states[uk]

	switch {
	case len(want) == 0 && have == nil:
		return nil
	case len(want) == 0:
		s.log.Info("removing state, no addresses left", "namespace", ns, "source", src, "family", f, "state_id", have.id)
		if !s.DryRun {
			if err := s.api.DeleteStateByID(ctx, have.id); err != nil {
				return fmt.Errorf("delete state %s: %w", uk, err)
			}
		}
		s.states[uk] = nil
	case have != nil && slices.Equal(have.content, want) && have.maintainer == s.cfg.Maintainer():
		return nil
	default:
		if err := s.ensureLocation(ctx); err != nil {
			return err
		}
		st := zerotrust.State{
			UniquenessKey:  uk,
			Description:    describe(ns, src, f),
			ProtectSurface: psID,
			ContentType:    string(f),
			Location:       s.locationID,
			Maintainer:     s.cfg.Maintainer(),
			Content:        &want,
		}
		if have != nil {
			st.ID = have.id
		}
		s.log.Info("updating state", "namespace", ns, "source", src, "family", f, "addresses", len(want), "protectsurface_id", psID)
		id := "dry-run"
		if !s.DryRun {
			res, err := s.api.CreateStateByObject(ctx, st)
			if err != nil {
				return fmt.Errorf("put state %s: %w", uk, err)
			}
			id = res.ID
		}
		s.states[uk] = &knownState{id: id, content: want, maintainer: st.Maintainer}
	}
	return nil
}

func describe(ns string, src Source, f Family) string {
	if src == Services {
		return fmt.Sprintf("Service %s addresses of Kubernetes namespace %s", f, ns)
	}
	return fmt.Sprintf("Pod %s addresses of Kubernetes namespace %s", f, ns)
}

// protectSurfaceID returns the protect surface for the namespace, creating it when create is true.
// Returns "" when it does not exist and create is false.
func (s *Syncer) protectSurfaceID(ctx context.Context, ns string, create bool) (string, error) {
	if s.psByNS == nil {
		if err := s.loadProtectSurfaces(ctx); err != nil {
			return "", err
		}
	}
	if id, ok := s.psByNS[ns]; ok {
		return id, nil
	}
	if !create {
		return "", nil
	}

	name, err := s.cfg.RenderName(ns)
	if err != nil {
		return "", err
	}
	desc, err := s.cfg.RenderDescription(ns)
	if err != nil {
		return "", err
	}
	pc := s.cfg.ProtectSurface
	labels := map[string]string{}
	maps.Copy(labels, pc.CustomerLabels)
	labels[s.cfg.NamespaceLabelKey] = ns
	if s.cfg.ClusterName != "" {
		labels[s.cfg.ClusterLabelKey] = s.cfg.ClusterName
	}
	ps := zerotrust.ProtectSurface{
		UniquenessKey:     s.psUniquenessKey(ns),
		Name:              name,
		Description:       desc,
		Relevance:         *pc.Relevance,
		InControlBoundary: *pc.InControlBoundary,
		InZeroTrustFocus:  *pc.InZeroTrustFocus,
		CustomerLabels:    labels,
		DataTags:          nonNil(pc.DataTags),
		ComplianceTags:    nonNil(pc.ComplianceTags),
		SocTags:           []string{},
	}

	s.log.Info("creating protect surface", "namespace", ns, "name", name, "relevance", ps.Relevance)
	if s.DryRun {
		id := "dry-run-" + ns
		s.psByNS[ns] = id
		s.statesPS[id] = true
		return id, nil
	}
	// replace=false: when the uniqueness key already exists (f.e. the label was removed by hand),
	// the existing protect surface is returned unchanged instead of creating a duplicate.
	created, err := s.api.CreateProtectSurfaceByObject(ctx, ps, false)
	if err != nil {
		return "", fmt.Errorf("create protect surface for namespace %s: %w", ns, err)
	}
	s.psByNS[ns] = created.ID
	s.statesPS[created.ID] = true // new, so no states yet; an existing one is reloaded on the first error
	return created.ID, nil
}

// loadProtectSurfaces fills psByNS from the customer labels of all protect surfaces.
func (s *Syncer) loadProtectSurfaces(ctx context.Context) error {
	pss, err := s.api.GetProtectSurfaces(ctx)
	if err != nil {
		return fmt.Errorf("get protect surfaces: %w", err)
	}
	sort.Slice(pss, func(i, j int) bool { return pss[i].ID < pss[j].ID })
	byNS := map[string]string{}
	for _, ps := range pss {
		ns, ok := ps.CustomerLabels[s.cfg.NamespaceLabelKey]
		if !ok || ns == "" {
			continue
		}
		if s.cfg.ClusterName != "" && ps.CustomerLabels[s.cfg.ClusterLabelKey] != s.cfg.ClusterName {
			continue
		}
		if prev, dup := byNS[ns]; dup {
			s.log.Warn("multiple protect surfaces for namespace, using the first", "namespace", ns, "used", prev, "ignored", ps.ID)
			continue
		}
		byNS[ns] = ps.ID
	}
	s.psByNS = byNS
	return nil
}

// loadStates reads the states of a protect surface into the cache (once per cache lifetime).
func (s *Syncer) loadStates(ctx context.Context, psID string) error {
	if s.statesPS[psID] {
		return nil
	}
	states, err := s.api.GetStatesByProtectSurfaceID(ctx, psID)
	if err != nil {
		return fmt.Errorf("get states of protect surface %s: %w", psID, err)
	}
	for _, st := range states {
		if st.UniquenessKey == "" {
			continue
		}
		var content []string
		if st.Content != nil {
			content = slices.Sorted(slices.Values(*st.Content))
		}
		s.states[st.UniquenessKey] = &knownState{id: st.ID, content: content, maintainer: st.Maintainer}
	}
	s.statesPS[psID] = true
	return nil
}

// ensureLocation finds or creates the configured location.
func (s *Syncer) ensureLocation(ctx context.Context) error {
	if s.locationID != "" {
		return nil
	}
	lc := s.cfg.Location
	locs, err := s.api.GetLocations(ctx)
	if err != nil {
		return fmt.Errorf("get locations: %w", err)
	}
	for _, l := range locs {
		if l.UniquenessKey == lc.UniquenessKey {
			s.locationID = l.ID
			return nil
		}
	}
	for _, l := range locs {
		if l.Name == lc.Name {
			s.locationID = l.ID
			return nil
		}
	}
	s.log.Info("creating location", "name", lc.Name)
	if s.DryRun {
		s.locationID = "dry-run-location"
		return nil
	}
	l, err := s.api.CreateLocationByObject(ctx, zerotrust.Location{
		UniquenessKey: lc.UniquenessKey,
		Name:          lc.Name,
		Coords:        zerotrust.Coords{Latitude: lc.Latitude, Longitude: lc.Longitude},
	}, false)
	if err != nil {
		return fmt.Errorf("create location %s: %w", lc.Name, err)
	}
	s.locationID = l.ID
	return nil
}

// splitFamilies returns the sorted, de-duplicated addresses per family.
func splitFamilies(ips []netip.Addr) map[Family][]string {
	out := map[Family][]string{}
	seen := map[netip.Addr]bool{}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() || seen[ip] {
			continue
		}
		seen[ip] = true
		f := IPv4
		if ip.Is6() {
			f = IPv6
		}
		out[f] = append(out[f], ip.String())
	}
	for f := range out {
		sort.Strings(out[f])
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
