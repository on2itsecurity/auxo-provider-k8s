package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	t.Setenv("AUXO_TOKEN", "secret")
	f := filepath.Join(t.TempDir(), "c.yaml")
	_ = os.WriteFile(f, []byte(`
clusterName: prod
protectSurface:
  relevance: 0
  inZeroTrustFocus: false
  nameTemplate: "k8s {{.Cluster}}/{{.Namespace}}"
excludeNamespaces: ["kube-*", "cert-manager"]
resyncInterval: 5m
`), 0o600)
	c, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if c.AUXO.Token != "secret" || *c.ProtectSurface.Relevance != 0 || *c.ProtectSurface.InZeroTrustFocus || !*c.ProtectSurface.InControlBoundary {
		t.Fatalf("unexpected config %+v", c)
	}
	if n, _ := c.RenderName("web"); n != "k8s prod/web" {
		t.Fatalf("name %q", n)
	}
	for ns, want := range map[string]bool{"kube-system": false, "cert-manager": false, "web": true} {
		if got := c.NamespaceIncluded(ns); got != want {
			t.Errorf("NamespaceIncluded(%s) = %v", ns, got)
		}
	}
}

func TestInclude(t *testing.T) {
	c := &Config{IncludeNamespaces: []string{"app-*"}, ExcludeNamespaces: []string{"app-test"}}
	for ns, want := range map[string]bool{"app-web": true, "app-test": false, "other": false} {
		if got := c.NamespaceIncluded(ns); got != want {
			t.Errorf("NamespaceIncluded(%s) = %v", ns, got)
		}
	}
}

func TestValidate(t *testing.T) {
	t.Setenv("AUXO_TOKEN", "")
	f := filepath.Join(t.TempDir(), "c.yaml")
	_ = os.WriteFile(f, []byte("protectSurface:\n  relevance: 101\n"), 0o600)
	if _, err := Load(f); err == nil {
		t.Fatal("expected error for missing token and relevance 101")
	}
	_ = os.WriteFile(f, []byte("unknownField: 1\n"), 0o600)
	t.Setenv("AUXO_TOKEN", "x")
	if _, err := Load(f); err == nil {
		t.Fatal("expected error for unknown field")
	}
}
