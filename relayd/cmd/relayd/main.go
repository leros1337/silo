// Command relayd is the self-hostable Silo relay (PROTOCOL.md §6.2–§6.7).
//
//	relayd -config /etc/relayd/relayd.toml
//
// Settings come from built-in defaults, the TOML file, RELAYD_* environment
// variables and flags, in that order. See relayd.example.toml.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/leros1337/silo/relayd/internal/apns"
	"github.com/leros1337/silo/relayd/internal/config"
	"github.com/leros1337/silo/relayd/internal/server"
	"github.com/leros1337/silo/relayd/internal/store"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, os.Stderr, nil); err != nil {
		fmt.Fprintln(os.Stderr, "relayd:", err)
		os.Exit(1)
	}
}

// run is main without the process globals. ready, if set, receives the
// listening address once the server accepts connections.
func run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer, ready func(addr string)) error {
	fs := flag.NewFlagSet("relayd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", getenv("RELAYD_CONFIG"), "TOML config file (env RELAYD_CONFIG)")
	listen := fs.String("listen", "", "listen address, overrides the config (e.g. :8080)")
	check := fs.Bool("check", false, "validate the configuration, print it (secrets redacted) and exit")
	version := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *version {
		fmt.Fprintf(stderr, "silo-relayd %s\n", server.Version)
		return nil
	}
	cfg, err := config.Load(*cfgPath, getenv)
	if err != nil {
		return err
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	verr := cfg.Validate()
	fmt.Fprintf(stderr, "# relayd %s effective configuration (secrets redacted)\n%s", server.Version, cfg.Redacted())
	if verr != nil {
		return fmt.Errorf("invalid configuration:\n%w", verr)
	}
	if *check {
		return nil
	}
	return serve(ctx, cfg, newLogger(cfg.LogLevel, stderr), ready)
}

func newLogger(level string, w io.Writer) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: l}))
}

func openStore(cfg config.Config, log *slog.Logger) (store.Store, error) {
	if cfg.Storage.Path == ":memory:" {
		log.Warn("storage.path = :memory:, registrations are lost on restart")
		return store.NewMemory(), nil
	}
	if err := os.MkdirAll(cfg.Storage.Path, 0o700); err != nil {
		return nil, err
	}
	return store.OpenBolt(filepath.Join(cfg.Storage.Path, "relayd.db"))
}

func serve(ctx context.Context, cfg config.Config, log *slog.Logger, ready func(string)) error {
	st, err := openStore(cfg, log)
	if err != nil {
		return err
	}
	defer st.Close()

	opts, err := server.FromConfig(cfg)
	if err != nil {
		return err
	}
	opts.Store, opts.Log = st, log
	if cfg.Push == "direct" {
		key, err := cfg.APNsKeyPEM()
		if err != nil {
			return fmt.Errorf("apns key: %w", err)
		}
		opts.APNs, err = apns.New(apns.Config{KeyPEM: key, KeyID: cfg.APNs.KeyID, TeamID: cfg.APNs.TeamID, BaseURL: cfg.APNs.URL})
		if err != nil {
			return err
		}
	}
	relay, err := server.New(opts)
	if err != nil {
		return err
	}
	janitorCtx, stopJanitor := context.WithCancel(context.Background())
	defer stopJanitor()
	go relay.Run(janitorCtx)

	srv := &http.Server{
		Handler:           relay,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	var aux *http.Server // ACME http-01 + redirect
	switch cfg.TLS.Mode {
	case "autocert":
		cache := cfg.TLS.CacheDir
		if cache == "" {
			if cfg.Storage.Path == ":memory:" {
				return errors.New("tls.mode = autocert with in-memory storage needs tls.cache_dir")
			}
			cache = filepath.Join(cfg.Storage.Path, "autocert")
		}
		m := &autocert.Manager{
			Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(cfg.TLS.Domains...),
			Cache: autocert.DirCache(cache), Email: cfg.TLS.Email,
		}
		srv.TLSConfig = m.TLSConfig()
		srv.TLSConfig.MinVersion = tls.VersionTLS12
		if cfg.TLS.HTTPListen != "" {
			aux = &http.Server{Addr: cfg.TLS.HTTPListen, Handler: m.HTTPHandler(nil), ReadHeaderTimeout: 10 * time.Second}
		}
	case "files":
		cert, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if err != nil {
			return fmt.Errorf("tls: %w", err)
		}
		srv.TLSConfig.Certificates = []tls.Certificate{cert}
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	errc := make(chan error, 2)
	go func() {
		if cfg.TLS.Mode == "off" {
			errc <- srv.Serve(ln)
		} else {
			errc <- srv.ServeTLS(ln, "", "") // certificates come from TLSConfig; adds h2
		}
	}()
	if aux != nil {
		go func() { errc <- aux.ListenAndServe() }()
	}
	log.Info("relayd listening", "addr", ln.Addr().String(), "tls", cfg.TLS.Mode, "mode", cfg.Mode, "push", cfg.Push)
	if ready != nil {
		ready(ln.Addr().String())
	}

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	relay.Close() // WebSockets are hijacked; Shutdown does not see them
	err = srv.Shutdown(sctx)
	if aux != nil {
		_ = aux.Shutdown(sctx)
	}
	return err
}
