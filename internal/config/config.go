// Package config loads and validates the auxo-provider-k8s configuration.
package config

import (
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"
	"text/template"
	"time"

	"sigs.k8s.io/yaml"
)

// Config is the full configuration, normally read from a YAML file.
type Config struct {
	AUXO AUXO `json:"auxo"`

	// ClusterName is optional. When set, it is added as customer label ClusterLabelKey,
	// used to match protect surfaces (so equal namespace names in different clusters
	// map to different protect surfaces) and is part of the state uniqueness keys.
	ClusterName string `json:"clusterName"`

	// NamespaceLabelKey is the customer label key holding the namespace name (default k8s-namespace).
	NamespaceLabelKey string `json:"namespaceLabelKey"`
	// ClusterLabelKey is the customer label key holding the cluster name (default k8s-cluster), only used with ClusterName.
	ClusterLabelKey string `json:"clusterLabelKey"`

	ProtectSurface ProtectSurface `json:"protectSurface"`
	Services       Services       `json:"services"`
	Location       Location       `json:"location"`

	// IncludeNamespaces limits the namespaces that are synced (glob patterns, empty means all).
	IncludeNamespaces []string `json:"includeNamespaces"`
	// ExcludeNamespaces are never synced (glob patterns, f.e. kube-*). Exclude wins over include.
	ExcludeNamespaces []string `json:"excludeNamespaces"`

	// StateMaintainer is "api" (default) or "manual". With "api" the states get maintainer
	// api_auxo-provider-k8s and cannot be edited in the AUXO portal; with "manual" they get
	// portal_manual and can be edited there (the provider still overwrites them on the next change or resync).
	StateMaintainer string `json:"stateMaintainer"`

	// Debounce groups pod events per namespace before syncing (default 5s).
	Debounce Duration `json:"debounce"`
	// ResyncInterval forces a full re-sync of all namespaces to AUXO, repairing drift (default 10m).
	ResyncInterval Duration `json:"resyncInterval"`

	// HealthAddress is the listen address for /healthz (default :8080, empty string disables).
	HealthAddress *string `json:"healthAddress"`
}

// AUXO holds the API connection settings. The token is read from the AUXO_TOKEN environment variable when empty.
type AUXO struct {
	Address string `json:"address"`
	Token   string `json:"token"`
	Debug   bool   `json:"debug"`
}

// ProtectSurface holds the defaults for protect surfaces created by the provider.
// They are only used on creation, changes made in AUXO afterwards are left alone.
type ProtectSurface struct {
	// NameTemplate is a Go template with .Namespace and .Cluster (default "{{.Namespace}}").
	NameTemplate string `json:"nameTemplate"`
	// DescriptionTemplate is a Go template with .Namespace and .Cluster.
	DescriptionTemplate string `json:"descriptionTemplate"`
	// Relevance 0-100 (default 50).
	Relevance         *int  `json:"relevance"`
	InControlBoundary *bool `json:"inControlBoundary"`
	InZeroTrustFocus  *bool `json:"inZeroTrustFocus"`
	// CustomerLabels are extra labels added on creation (the namespace/cluster labels are always added).
	CustomerLabels map[string]string `json:"customerLabels"`
	DataTags       []string          `json:"dataTags"`
	ComplianceTags []string          `json:"complianceTags"`

	nameTmpl *template.Template
	descTmpl *template.Template
}

// Services controls whether service addresses are added to the namespace's protect surface.
// They are kept in their own states (separate from the pod states) on the same protect surface.
type Services struct {
	Enabled bool `json:"enabled"`
	// AddressTypes are the service addresses to add: loadBalancer (status.loadBalancer.ingress IPs),
	// externalIP (spec.externalIPs) and clusterIP (spec.clusterIPs). Default loadBalancer and externalIP.
	AddressTypes []string `json:"addressTypes"`
}

// Service address types.
const (
	AddressLoadBalancer = "loadBalancer"
	AddressExternalIP   = "externalIP"
	AddressClusterIP    = "clusterIP"
)

// HasAddressType reports whether the address type is enabled.
func (s Services) HasAddressType(t string) bool {
	return s.Enabled && slices.Contains(s.AddressTypes, t)
}

// Location is the AUXO location the states are attached to. It is created when it does not exist.
type Location struct {
	Name          string  `json:"name"`
	UniquenessKey string  `json:"uniquenessKey"`
	Latitude      float64 `json:"latitude"`
	Longitude     float64 `json:"longitude"`
}

// Duration is a time.Duration that unmarshals from a string like "30s".
type Duration struct{ time.Duration }

// UnmarshalJSON parses a duration string.
func (d *Duration) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = v
	return nil
}

// TemplateData is passed to the name and description templates.
type TemplateData struct {
	Namespace string
	Cluster   string
}

// Load reads the YAML file at path (may be empty for defaults only), applies defaults and validates.
func Load(file string) (*Config, error) {
	c := &Config{}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		if err := yaml.UnmarshalStrict(b, c); err != nil {
			return nil, fmt.Errorf("parse %s: %w", file, err)
		}
	}
	if c.AUXO.Token == "" {
		c.AUXO.Token = os.Getenv("AUXO_TOKEN")
	}
	if v := os.Getenv("AUXO_ADDRESS"); v != "" && c.AUXO.Address == "" {
		c.AUXO.Address = v
	}
	c.applyDefaults()
	return c, c.validate()
}

func (c *Config) applyDefaults() {
	if c.AUXO.Address == "" {
		c.AUXO.Address = "api.on2it.net"
	}
	if c.NamespaceLabelKey == "" {
		c.NamespaceLabelKey = "k8s-namespace"
	}
	if c.ClusterLabelKey == "" {
		c.ClusterLabelKey = "k8s-cluster"
	}
	ps := &c.ProtectSurface
	if ps.NameTemplate == "" {
		ps.NameTemplate = "{{.Namespace}}"
	}
	if ps.DescriptionTemplate == "" {
		ps.DescriptionTemplate = "Kubernetes namespace {{.Namespace}}{{if .Cluster}} in cluster {{.Cluster}}{{end}}, created by auxo-provider-k8s."
	}
	if ps.Relevance == nil {
		ps.Relevance = new(50)
	}
	if ps.InControlBoundary == nil {
		ps.InControlBoundary = new(true)
	}
	if ps.InZeroTrustFocus == nil {
		ps.InZeroTrustFocus = new(true)
	}
	if c.Location.Name == "" {
		c.Location.Name = "Kubernetes"
		if c.ClusterName != "" {
			c.Location.Name = "Kubernetes " + c.ClusterName
		}
	}
	if c.Location.UniquenessKey == "" {
		c.Location.UniquenessKey = "auxo-provider-k8s-location"
		if c.ClusterName != "" {
			c.Location.UniquenessKey += "-" + c.ClusterName
		}
	}
	if c.Services.AddressTypes == nil {
		c.Services.AddressTypes = []string{AddressLoadBalancer, AddressExternalIP}
	}
	if c.StateMaintainer == "" {
		c.StateMaintainer = "api"
	}
	if c.Debounce.Duration == 0 {
		c.Debounce.Duration = 5 * time.Second
	}
	if c.ResyncInterval.Duration == 0 {
		c.ResyncInterval.Duration = 10 * time.Minute
	}
	if c.HealthAddress == nil {
		c.HealthAddress = new(":8080")
	}
}

func (c *Config) validate() error {
	var errs []error
	if c.AUXO.Token == "" {
		errs = append(errs, errors.New("auxo token is required (auxo.token or AUXO_TOKEN)"))
	}
	if r := *c.ProtectSurface.Relevance; r < 0 || r > 100 {
		errs = append(errs, fmt.Errorf("protectSurface.relevance must be 0-100, got %d", r))
	}
	if c.StateMaintainer != "api" && c.StateMaintainer != "manual" {
		errs = append(errs, fmt.Errorf("stateMaintainer must be api or manual, got %q", c.StateMaintainer))
	}
	for _, t := range c.Services.AddressTypes {
		if t != AddressLoadBalancer && t != AddressExternalIP && t != AddressClusterIP {
			errs = append(errs, fmt.Errorf("services.addressTypes: unknown type %q (loadBalancer, externalIP, clusterIP)", t))
		}
	}
	if c.NamespaceLabelKey == c.ClusterLabelKey {
		errs = append(errs, errors.New("namespaceLabelKey and clusterLabelKey must differ"))
	}
	for _, p := range append(append([]string{}, c.IncludeNamespaces...), c.ExcludeNamespaces...) {
		if _, err := path.Match(p, ""); err != nil {
			errs = append(errs, fmt.Errorf("invalid namespace pattern %q: %w", p, err))
		}
	}
	var err error
	if c.ProtectSurface.nameTmpl, err = template.New("name").Option("missingkey=error").Parse(c.ProtectSurface.NameTemplate); err != nil {
		errs = append(errs, fmt.Errorf("protectSurface.nameTemplate: %w", err))
	}
	if c.ProtectSurface.descTmpl, err = template.New("desc").Option("missingkey=error").Parse(c.ProtectSurface.DescriptionTemplate); err != nil {
		errs = append(errs, fmt.Errorf("protectSurface.descriptionTemplate: %w", err))
	}
	if c.Debounce.Duration < 0 || c.ResyncInterval.Duration < time.Minute {
		errs = append(errs, errors.New("debounce must be >= 0 and resyncInterval >= 1m"))
	}
	return errors.Join(errs...)
}

// Maintainer values written to the states.
const (
	MaintainerAPI    = "api_auxo-provider-k8s"
	MaintainerManual = "portal_manual"
)

// Maintainer returns the maintainer value for the states, based on StateMaintainer.
func (c *Config) Maintainer() string {
	if c.StateMaintainer == "manual" {
		return MaintainerManual
	}
	return MaintainerAPI
}

// NamespaceIncluded reports whether the namespace should be synced.
func (c *Config) NamespaceIncluded(ns string) bool {
	for _, p := range c.ExcludeNamespaces {
		if ok, _ := path.Match(p, ns); ok {
			return false
		}
	}
	if len(c.IncludeNamespaces) == 0 {
		return true
	}
	for _, p := range c.IncludeNamespaces {
		if ok, _ := path.Match(p, ns); ok {
			return true
		}
	}
	return false
}

// RenderName returns the protect surface name for a namespace.
func (c *Config) RenderName(ns string) (string, error) {
	return render(c.ProtectSurface.nameTmpl, TemplateData{Namespace: ns, Cluster: c.ClusterName})
}

// RenderDescription returns the protect surface description for a namespace.
func (c *Config) RenderDescription(ns string) (string, error) {
	return render(c.ProtectSurface.descTmpl, TemplateData{Namespace: ns, Cluster: c.ClusterName})
}

func render(t *template.Template, d TemplateData) (string, error) {
	var sb strings.Builder
	if err := t.Execute(&sb, d); err != nil {
		return "", err
	}
	return sb.String(), nil
}
