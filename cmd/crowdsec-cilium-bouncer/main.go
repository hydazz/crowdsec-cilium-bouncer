// crowdsec-cilium-bouncer publishes CrowdSec IP and range bans to Cilium.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/caarlos0/env/v11"
	"golang.org/x/sync/errgroup"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"github.com/hydazz/crowdsec-cilium-bouncer/internal/bouncer"
)

var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

type config struct {
	URL      string        `env:"CROWDSEC_URL,required,notEmpty"`
	Key      string        `env:"CROWDSEC_BOUNCER_API_KEY,required,notEmpty"`
	Interval time.Duration `env:"SYNC_INTERVAL" envDefault:"10s"`
	LogLevel slog.Level    `env:"LOG_LEVEL" envDefault:"info"`
}

func main() {
	flag.Usage = func() {
		_, _ = fmt.Fprintln(flag.CommandLine.Output(), `crowdsec-cilium-bouncer [--version]

Sync CrowdSec IP and range bans to Cilium CIDR groups in this cluster.
Set CROWDSEC_URL and CROWDSEC_BOUNCER_API_KEY. SYNC_INTERVAL defaults
to 10s and LOG_LEVEL to info. Apply a network policy to enforce bans.`)
	}
	showVersion := flag.Bool("version", false, "Print the build version and exit")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *showVersion {
		fmt.Printf("crowdsec-cilium-bouncer %s (%s, %s)\n", version, commit, date)
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	cfg, err := env.ParseAs[config]()
	if err != nil {
		return fmt.Errorf("read configuration: %w", err)
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("CROWDSEC_URL must be an HTTP(S) base URL without credentials, query or fragment")
	}
	if strings.TrimSpace(cfg.Key) == "" {
		return errors.New("CROWDSEC_BOUNCER_API_KEY is empty")
	}
	if cfg.Interval <= 0 {
		return errors.New("SYNC_INTERVAL must be positive")
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))

	rc, err := rest.InClusterConfig()
	if err != nil {
		return fmt.Errorf("load in-cluster configuration: %w", err)
	}
	rc.Timeout = 15 * time.Second
	kube, err := dynamic.NewForConfig(rc)
	if err != nil {
		return fmt.Errorf("create Kubernetes client: %w", err)
	}
	syncer := bouncer.New(cfg.URL, cfg.Key, version, kube)
	server := &http.Server{
		Addr:              ":8080",
		Handler:           syncer.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	logger.InfoContext(ctx, "starting bouncer", "version", version, "interval", cfg.Interval.String())
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	})
	g.Go(func() error {
		syncer.Run(ctx, cfg.Interval, logger)
		return server.Close()
	})
	return g.Wait()
}
