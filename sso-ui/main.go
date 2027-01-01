package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"
)

func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      40 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
}

func run() error {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	catalog, err := loadCatalog(cfg.RolesDir)
	if err != nil {
		return err
	}
	changes, err := openPostgres(cfg.DatabaseURL)
	if err != nil {
		return err
	}
	hc := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	srv, err := newServer(cfg, &Kratos{public: cfg.KratosPublic, admin: cfg.KratosAdmin, hc: hc}, &Hydra{admin: cfg.HydraAdmin, hc: hc}, &Keto{read: cfg.KetoRead, write: cfg.KetoWrite, hc: hc}, catalog, changes, log)
	if err != nil {
		return err
	}
	srv.book = changes
	if cfg.Reconciler != "" {
		srv.apps = &Reconciler{base: cfg.Reconciler, key: cfg.ReconcileKey, hc: &http.Client{Timeout: 9 * time.Second, CheckRedirect: hc.CheckRedirect}}
	} else if slices.ContainsFunc(catalog, func(a RoleApp) bool { return a.Check == checkAirflow }) {
		return errors.New("a role file asks for checks against an app, which needs RECONCILER_URL")
	}
	srv.github = &GitHub{base: cfg.GitHubAPI, hc: hc}
	servers := []*http.Server{newHTTPServer(cfg.Listen, srv.publicHandler()), newHTTPServer(cfg.HookListen, srv.hookHandler())}
	if cfg.LookupClient != "" {
		servers = append(servers, newHTTPServer(cfg.LookupListen, srv.lookupHandler()))
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go srv.setOwnBundlesUntilDone(ctx, 10*time.Second)
	if srv.managed() {
		go srv.keepChecked(ctx, 15*time.Second)
	}
	failed := make(chan error, len(servers))
	for _, hs := range servers {
		go func() {
			log.Info("listening", "addr", hs.Addr)
			if err := hs.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				failed <- err
			}
		}()
	}
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, hs := range servers {
		if err := hs.Shutdown(shutdown); err != nil {
			log.Error("shutdown", "addr", hs.Addr, "err", err)
		}
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		slog.Error("sso-ui stopped", "err", err)
		os.Exit(1)
	}
}
