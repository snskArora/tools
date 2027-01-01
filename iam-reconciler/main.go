package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type Server struct {
	key  string
	apps map[string]App
	log  *slog.Logger
}

func answer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

// with checks the key and finds the app. Errors a person can act on are 422, everything else 502.
func (s *Server) with(f func(ctx context.Context, app App, r *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got, want := sha256.Sum256([]byte(r.Header.Get("Authorization"))), sha256.Sum256([]byte("Bearer "+s.key))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			answer(w, http.StatusUnauthorized, map[string]string{"error": "wrong key"})
			return
		}
		app := s.apps[r.PathValue("app")]
		if app == nil {
			answer(w, http.StatusNotFound, map[string]string{"error": "no such app"})
			return
		}
		out, err := f(r.Context(), app, r)
		var no refused
		switch {
		case errors.As(err, &no):
			answer(w, http.StatusUnprocessableEntity, map[string]string{"error": string(no)})
		case err != nil:
			s.log.Error("failed", "method", r.Method, "path", r.URL.Path, "err", err)
			answer(w, http.StatusBadGateway, map[string]string{"error": "the app did not do it"})
		default:
			if r.Method != http.MethodGet {
				s.log.Info("done", "method", r.Method, "path", r.URL.Path)
			}
			answer(w, http.StatusOK, out)
		}
	}
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /apps/{app}/roles", s.with(func(ctx context.Context, a App, _ *http.Request) (any, error) {
		roles, err := a.Roles(ctx)
		return map[string]any{"roles": roles}, err
	}))
	mux.HandleFunc("GET /apps/{app}/permissions", s.with(func(ctx context.Context, a App, _ *http.Request) (any, error) {
		perms, err := a.Permissions(ctx)
		return map[string]any{"permissions": perms}, err
	}))
	mux.HandleFunc("PUT /apps/{app}/roles/{name}", s.with(func(ctx context.Context, a App, r *http.Request) (any, error) {
		var in struct {
			Permissions []Permission `json:"permissions"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(&in); err != nil {
			return nil, refused("The request could not be read.")
		}
		return a.Put(ctx, r.PathValue("name"), in.Permissions)
	}))
	mux.HandleFunc("DELETE /apps/{app}/roles/{name}", s.with(func(ctx context.Context, a App, r *http.Request) (any, error) {
		return map[string]bool{"deleted": true}, a.Delete(ctx, r.PathValue("name"))
	}))
	return mux
}

func secret(name string) (string, error) {
	path := os.Getenv(name + "_FILE")
	if path == "" {
		return os.Getenv(name), nil
	}
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)), err
}

func run(log *slog.Logger) error {
	key, err1 := secret("RECONCILER_KEY")
	password, err2 := secret("AIRFLOW_PASSWORD")
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	if len(key) < 32 {
		return errors.New("RECONCILER_KEY_FILE or RECONCILER_KEY must hold at least 32 characters")
	}
	base, user := strings.TrimRight(os.Getenv("AIRFLOW_URL"), "/"), os.Getenv("AIRFLOW_USER")
	if u, err := url.Parse(base); err != nil || u.Host == "" || user == "" || password == "" {
		return errors.New("AIRFLOW_URL, AIRFLOW_USER and AIRFLOW_PASSWORD_FILE or AIRFLOW_PASSWORD are needed")
	}
	airflow := &Airflow{base: base, user: user, password: password, hc: &http.Client{
		Timeout:       6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	s := &Server{key: key, apps: map[string]App{"airflow": airflow}, log: log}
	addr := os.Getenv("RECONCILER_LISTEN")
	if addr == "" {
		addr = ":3000"
	}
	hs := &http.Server{Addr: addr, Handler: http.TimeoutHandler(s.handler(), 11*time.Second, `{"error":"the app is too slow"}`),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, 1)
	go func() { failed <- hs.ListenAndServe() }()
	log.Info("listening", "addr", addr)
	select {
	case err := <-failed:
		return fmt.Errorf("listen: %w", err)
	case <-ctx.Done():
	}
	end, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	return hs.Shutdown(end)
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("iam-reconciler stopped", "err", err)
		os.Exit(1)
	}
}
