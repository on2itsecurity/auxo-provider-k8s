// Command auxo-provider-k8s maps Kubernetes namespaces to AUXO protect surfaces and
// keeps their states in line with the pod and service IPs.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/on2itsecurity/auxo-provider-k8s/internal/config"
	"github.com/on2itsecurity/auxo-provider-k8s/internal/provider"
	"github.com/on2itsecurity/go-auxo/v2/zerotrust"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "print the version and exit")
	cfgFile := flag.String("config", "", "path to the YAML config file")
	kubeconfig := flag.String("kubeconfig", "", "path to a kubeconfig (default: in-cluster, then ~/.kube/config)")
	dryRun := flag.Bool("dry-run", false, "log the changes, do not write to AUXO")
	debug := flag.Bool("debug", false, "debug logging")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))

	if err := run(*cfgFile, *kubeconfig, *dryRun, log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(cfgFile, kubeconfig string, dryRun bool, log *slog.Logger) error {
	cfg, err := config.Load(cfgFile)
	if err != nil {
		return err
	}

	restCfg, err := kubeConfig(kubeconfig)
	if err != nil {
		return err
	}
	client, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return err
	}

	zt := zerotrust.NewZeroTrust(cfg.AUXO.Address, cfg.AUXO.Token, cfg.AUXO.Debug)
	syncer := provider.NewSyncer(cfg, zt, log)
	syncer.DryRun = dryRun
	ctrl := provider.NewController(cfg, client, syncer, log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *cfg.HealthAddress != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			if !ctrl.Synced() {
				http.Error(w, "pod cache not synced", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte("ok"))
		})
		srv := &http.Server{Addr: *cfg.HealthAddress, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("health server", "err", err)
			}
		}()
		defer srv.Close()
	}

	log.Info("starting", "version", version,
		"auxo", cfg.AUXO.Address, "cluster", cfg.ClusterName, "label", cfg.NamespaceLabelKey,
		"relevance", *cfg.ProtectSurface.Relevance, "include", cfg.IncludeNamespaces,
		"exclude", cfg.ExcludeNamespaces, "dry_run", dryRun)
	ctrl.Run(ctx)
	log.Info("stopped")
	return nil
}

func kubeConfig(path string) (*rest.Config, error) {
	if path == "" {
		if c, err := rest.InClusterConfig(); err == nil {
			return c, nil
		}
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if path != "" {
		rules.ExplicitPath = path
	}
	return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{}).ClientConfig()
}
