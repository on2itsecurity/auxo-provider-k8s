package provider

import (
	"slices"
	"testing"

	"github.com/on2itsecurity/auxo-provider-k8s/internal/config"
	corev1 "k8s.io/api/core/v1"
)

func TestServiceIPs(t *testing.T) {
	svc := &corev1.Service{
		Spec: corev1.ServiceSpec{
			Type:        corev1.ServiceTypeLoadBalancer,
			ClusterIP:   "203.0.113.10",
			ClusterIPs:  []string{"203.0.113.10"},
			ExternalIPs: []string{"192.0.2.1"},
		},
		Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{
			Ingress: []corev1.LoadBalancerIngress{{IP: "198.51.100.3"}, {Hostname: "lb.example.com"}},
		}},
	}
	headless := &corev1.Service{Spec: corev1.ServiceSpec{ClusterIP: "None", ClusterIPs: []string{"None"}}}

	tests := []struct {
		name string
		svc  config.Services
		in   *corev1.Service
		want []string
	}{
		{"disabled", config.Services{Enabled: false, AddressTypes: []string{"loadBalancer"}}, svc, nil},
		{"default types", config.Services{Enabled: true, AddressTypes: []string{"loadBalancer", "externalIP"}}, svc, []string{"198.51.100.3", "192.0.2.1"}},
		{"cluster ip", config.Services{Enabled: true, AddressTypes: []string{"clusterIP"}}, svc, []string{"203.0.113.10"}},
		{"headless", config.Services{Enabled: true, AddressTypes: []string{"clusterIP"}}, headless, nil},
	}
	for _, tt := range tests {
		c := &Controller{cfg: &config.Config{Services: tt.svc}}
		var got []string
		for _, a := range c.serviceIPs(tt.in) {
			got = append(got, a.String())
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %v want %v", tt.name, got, tt.want)
		}
	}
}
