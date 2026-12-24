package provider

import (
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/on2itsecurity/auxo-provider-k8s/internal/config"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
)

const maxRetries = 10

// Controller watches pods (and services, when enabled) and queues their namespace for a sync to AUXO.
type Controller struct {
	cfg       *config.Config
	syncer    *Syncer
	log       *slog.Logger
	queue     workqueue.TypedRateLimitingInterface[string]
	informer  cache.SharedIndexInformer
	svcInform cache.SharedIndexInformer // nil when services are disabled
	factory   informers.SharedInformerFactory
	synced    atomic.Bool
}

// NewController returns a Controller for all pods in the cluster.
func NewController(cfg *config.Config, client kubernetes.Interface, syncer *Syncer, log *slog.Logger) *Controller {
	factory := informers.NewSharedInformerFactory(client, 0)
	c := &Controller{
		cfg:      cfg,
		syncer:   syncer,
		log:      log,
		factory:  factory,
		informer: factory.Core().V1().Pods().Informer(),
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.DefaultTypedControllerRateLimiter[string](),
			workqueue.TypedRateLimitingQueueConfig[string]{Name: "namespaces"},
		),
	}
	_, _ = c.informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) { c.enqueuePod(obj) },
		UpdateFunc: func(oldObj, newObj any) {
			o, ok1 := oldObj.(*corev1.Pod)
			n, ok2 := newObj.(*corev1.Pod)
			if ok1 && ok2 && slices.Equal(podIPs(o), podIPs(n)) {
				return // no address change
			}
			c.enqueuePod(newObj)
		},
		DeleteFunc: func(obj any) { c.enqueuePod(obj) },
	})

	if cfg.Services.Enabled {
		c.svcInform = factory.Core().V1().Services().Informer()
		_, _ = c.svcInform.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj any) { c.enqueueService(obj) },
			UpdateFunc: func(oldObj, newObj any) {
				o, ok1 := oldObj.(*corev1.Service)
				n, ok2 := newObj.(*corev1.Service)
				if ok1 && ok2 && slices.Equal(c.serviceIPs(o), c.serviceIPs(n)) {
					return
				}
				c.enqueueService(newObj)
			},
			DeleteFunc: func(obj any) { c.enqueueService(obj) },
		})
	}
	return c
}

func (c *Controller) enqueueService(obj any) {
	if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = d.Obj
	}
	svc, ok := obj.(*corev1.Service)
	if !ok || !c.cfg.NamespaceIncluded(svc.Namespace) {
		return
	}
	c.queue.AddAfter(svc.Namespace, c.cfg.Debounce.Duration)
}

// serviceIPs returns the service addresses of the enabled address types.
func (c *Controller) serviceIPs(svc *corev1.Service) []netip.Addr {
	var raw []string
	sc := c.cfg.Services
	if sc.HasAddressType(config.AddressLoadBalancer) {
		for _, in := range svc.Status.LoadBalancer.Ingress {
			raw = append(raw, in.IP) // hostname-only ingresses have no IP and are skipped below
		}
	}
	if sc.HasAddressType(config.AddressExternalIP) {
		raw = append(raw, svc.Spec.ExternalIPs...)
	}
	if sc.HasAddressType(config.AddressClusterIP) {
		raw = append(raw, svc.Spec.ClusterIPs...)
		if len(svc.Spec.ClusterIPs) == 0 {
			raw = append(raw, svc.Spec.ClusterIP)
		}
	}
	var out []netip.Addr
	for _, r := range raw {
		if a, err := netip.ParseAddr(r); err == nil { // also skips "", "None"
			out = append(out, a)
		}
	}
	return out
}

// Synced reports whether the pod cache has synced (used for /healthz).
func (c *Controller) Synced() bool { return c.synced.Load() }

func (c *Controller) enqueuePod(obj any) {
	if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = d.Obj
	}
	pod, ok := obj.(*corev1.Pod)
	if !ok || !c.cfg.NamespaceIncluded(pod.Namespace) {
		return
	}
	c.queue.AddAfter(pod.Namespace, c.cfg.Debounce.Duration)
}

// Run starts the informer and the worker, and blocks until ctx is done.
func (c *Controller) Run(ctx context.Context) {
	defer c.queue.ShutDown()

	c.factory.Start(ctx.Done())
	syncs := []cache.InformerSynced{c.informer.HasSynced}
	if c.svcInform != nil {
		syncs = append(syncs, c.svcInform.HasSynced)
	}
	if !cache.WaitForCacheSync(ctx.Done(), syncs...) {
		c.log.Error("caches did not sync")
		return
	}
	c.synced.Store(true)
	c.log.Info("pod cache synced", "pods", len(c.informer.GetStore().ListKeys()))

	go c.worker(ctx)

	c.enqueueAll(ctx)
	t := time.NewTicker(c.cfg.ResyncInterval.Duration)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.log.Info("full resync")
			c.syncer.ResetCache()
			c.enqueueAll(ctx)
		}
	}
}

// enqueueAll queues every namespace with pods, plus every namespace with a protect surface in AUXO
// (so the states of namespaces removed while the provider was down are cleaned up).
func (c *Controller) enqueueAll(ctx context.Context) {
	nss := map[string]bool{}
	for _, obj := range c.informer.GetStore().List() {
		if p, ok := obj.(*corev1.Pod); ok {
			nss[p.Namespace] = true
		}
	}
	if c.svcInform != nil {
		for _, obj := range c.svcInform.GetStore().List() {
			if svc, ok := obj.(*corev1.Service); ok && len(c.serviceIPs(svc)) > 0 {
				nss[svc.Namespace] = true
			}
		}
	}
	managed, err := c.syncer.ManagedNamespaces(ctx)
	if err != nil {
		c.log.Error("listing protect surfaces", "err", err)
	}
	for _, ns := range managed {
		nss[ns] = true
	}
	for _, ns := range slices.Sorted(maps.Keys(nss)) {
		if c.cfg.NamespaceIncluded(ns) {
			c.queue.Add(ns)
		}
	}
}

func (c *Controller) worker(ctx context.Context) {
	for {
		ns, quit := c.queue.Get()
		if quit {
			return
		}
		err := c.reconcile(ctx, ns)
		switch {
		case err == nil:
			c.queue.Forget(ns)
		case c.queue.NumRequeues(ns) < maxRetries:
			c.log.Warn("sync failed, retrying", "namespace", ns, "err", err)
			c.queue.AddRateLimited(ns)
		default:
			c.log.Error("sync failed, giving up until the next resync", "namespace", ns, "err", err)
			c.queue.Forget(ns)
		}
		c.queue.Done(ns)
	}
}

func (c *Controller) reconcile(ctx context.Context, ns string) error {
	objs, err := c.informer.GetIndexer().ByIndex(cache.NamespaceIndex, ns)
	if err != nil {
		return err
	}
	addrs := Addresses{}
	for _, obj := range objs {
		if p, ok := obj.(*corev1.Pod); ok {
			addrs[Pods] = append(addrs[Pods], podIPs(p)...)
		}
	}
	if c.svcInform != nil {
		svcs, err := c.svcInform.GetIndexer().ByIndex(cache.NamespaceIndex, ns)
		if err != nil {
			return err
		}
		for _, obj := range svcs {
			if svc, ok := obj.(*corev1.Service); ok {
				addrs[Services] = append(addrs[Services], c.serviceIPs(svc)...)
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return c.syncer.SyncNamespace(ctx, ns, addrs)
}

// podIPs returns the pod's own addresses. Host network pods (pod IP = node IP) and
// finished pods are skipped.
func podIPs(p *corev1.Pod) []netip.Addr {
	if p.Spec.HostNetwork || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
		return nil
	}
	var out []netip.Addr
	for _, pip := range p.Status.PodIPs {
		if pip.IP == p.Status.HostIP {
			continue
		}
		if a, err := netip.ParseAddr(pip.IP); err == nil {
			out = append(out, a)
		}
	}
	if len(out) == 0 && p.Status.PodIP != "" && p.Status.PodIP != p.Status.HostIP {
		if a, err := netip.ParseAddr(p.Status.PodIP); err == nil {
			out = append(out, a)
		}
	}
	return out
}
