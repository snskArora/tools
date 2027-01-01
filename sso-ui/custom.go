package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	checkGrafana = "grafana"
	checkAirflow = "airflow"
)

var (
	// Grafana's free version has exactly these roles.
	grafanaRoles = []string{"Viewer", "Editor", "Admin"}
	// What a custom role can start as. Admin is not in it: its extra rights are the forbidden ones.
	customBases = []string{"Viewer", "User", "Op"}
	customName  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,40}$`)
)

type permission struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
}

func sortedPerms(list []permission) []permission {
	out := slices.Clone(list)
	slices.SortFunc(out, func(a, b permission) int {
		return cmp.Or(cmp.Compare(a.Resource, b.Resource), cmp.Compare(a.Action, b.Action))
	})
	return slices.Compact(out)
}

func permDiff(from, to []permission) (added, removed []permission) {
	return slices.DeleteFunc(slices.Clone(to), func(p permission) bool { return slices.Contains(from, p) }),
		slices.DeleteFunc(slices.Clone(from), func(p permission) bool { return slices.Contains(to, p) })
}

func permText(p permission) string { return actionName(p.Action) + " " + p.Resource }

func permDiffText(name string, added, removed []permission) string {
	var out []string
	for _, p := range added {
		out = append(out, "+"+permText(p))
	}
	for _, p := range removed {
		out = append(out, "-"+permText(p))
	}
	return name + ": " + strings.Join(out, ", ")
}

func actionName(a string) string {
	if a == "menu_access" {
		return "menu"
	}
	return strings.TrimPrefix(a, "can_")
}

// customRole is made on the pages. This is the definition; the app gets a copy of it.
type customRole struct {
	Name, App, Title, Base string
	Permissions            []permission
}

// verdict is the last answer of an app about a role. It counts only for the role as it was then (Print).
type verdict struct {
	Print  string
	OK     bool
	Reason string
}

func (c customRole) print() string {
	b, _ := json.Marshal(sortedPerms(c.Permissions))
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type liveRole struct {
	Name        string       `json:"name"`
	Permissions []permission `json:"permissions"`
	Forbidden   []permission `json:"forbidden"`
}

// appRoles reads and makes roles inside an app.
type appRoles interface {
	Roles(ctx context.Context, app string) ([]liveRole, error)
	Permissions(ctx context.Context, app string) ([]permission, error)
	Put(ctx context.Context, app, name string, perms []permission) (liveRole, error)
	Delete(ctx context.Context, app, name string) error
}

// appRefused is an answer that the person who asked can act on.
type appRefused string

func (r appRefused) Error() string { return string(r) }

type Reconciler struct {
	base, key string
	hc        *http.Client
}

func (r *Reconciler) ask(ctx context.Context, method, path string, body, out any) error {
	status, b, err := do(ctx, r.hc, call{method: method, base: r.base, path: path, bearer: r.key, body: body}, http.StatusOK, http.StatusUnprocessableEntity)
	if err != nil {
		return err
	}
	if status == http.StatusUnprocessableEntity {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) != nil || e.Error == "" {
			e.Error = "The app refused it."
		}
		return appRefused(e.Error)
	}
	return decode(b, out, "reconciler answer")
}

func (r *Reconciler) Roles(ctx context.Context, app string) ([]liveRole, error) {
	var out struct {
		Roles []liveRole `json:"roles"`
	}
	err := r.ask(ctx, http.MethodGet, "/apps/"+app+"/roles", nil, &out)
	return out.Roles, err
}

func (r *Reconciler) Permissions(ctx context.Context, app string) ([]permission, error) {
	var out struct {
		Permissions []permission `json:"permissions"`
	}
	err := r.ask(ctx, http.MethodGet, "/apps/"+app+"/permissions", nil, &out)
	return out.Permissions, err
}

func (r *Reconciler) Put(ctx context.Context, app, name string, perms []permission) (liveRole, error) {
	var out liveRole
	err := r.ask(ctx, http.MethodPut, "/apps/"+app+"/roles/"+url.PathEscape(name), map[string]any{"permissions": perms}, &out)
	if err == nil && (out.Name != name || len(out.Permissions) == 0) {
		err = errors.New("reconciler: the saved role is missing in its answer")
	}
	return out, err
}

func (r *Reconciler) Delete(ctx context.Context, app, name string) error {
	return r.ask(ctx, http.MethodDelete, "/apps/"+app+"/roles/"+url.PathEscape(name), nil, &struct{}{})
}

// roleBook keeps the custom roles and the verdicts over a restart.
type roleBook interface {
	LoadRoles(ctx context.Context) ([]customRole, map[string]verdict, error)
	SaveRole(ctx context.Context, c customRole, v verdict) error
	DeleteRole(ctx context.Context, name string) error
	SaveVerdict(ctx context.Context, name string, v verdict) error
}

const saveVerdict = `insert into role_check (name, print, ok, reason) values ($1, $2, $3, $4)
	on conflict (name) do update set print = excluded.print, ok = excluded.ok, reason = excluded.reason, checked_at = now()`

func (p *Postgres) LoadRoles(ctx context.Context) ([]customRole, map[string]verdict, error) {
	ctx, cancel := context.WithTimeout(ctx, dbPatience)
	defer cancel()
	rows, err := p.db.QueryContext(ctx, `select name, app, title, base, permissions from custom_role order by name`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var roles []customRole
	for rows.Next() {
		var c customRole
		var perms []byte
		if err := rows.Scan(&c.Name, &c.App, &c.Title, &c.Base, &perms); err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(perms, &c.Permissions); err != nil {
			return nil, nil, fmt.Errorf("custom role %s: %w", c.Name, err)
		}
		roles = append(roles, c)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	checks, err := p.db.QueryContext(ctx, `select name, print, ok, reason from role_check`)
	if err != nil {
		return nil, nil, err
	}
	defer checks.Close()
	verdicts := map[string]verdict{}
	for checks.Next() {
		var name string
		var v verdict
		if err := checks.Scan(&name, &v.Print, &v.OK, &v.Reason); err != nil {
			return nil, nil, err
		}
		verdicts[name] = v
	}
	return roles, verdicts, checks.Err()
}

func (p *Postgres) inOne(ctx context.Context, f func(context.Context, *sql.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, dbPatience)
	defer cancel()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := f(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (p *Postgres) SaveRole(ctx context.Context, c customRole, v verdict) error {
	perms, err := json.Marshal(c.Permissions)
	if err != nil {
		return err
	}
	return p.inOne(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `insert into custom_role (name, app, title, base, permissions) values ($1, $2, $3, $4, $5)
			on conflict (name) do update set title = excluded.title, permissions = excluded.permissions, changed_at = now()`, c.Name, c.App, c.Title, c.Base, string(perms)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, saveVerdict, c.Name, v.Print, v.OK, v.Reason)
		return err
	})
}

func (p *Postgres) DeleteRole(ctx context.Context, name string) error {
	return p.inOne(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `delete from custom_role where name = $1`, name); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `delete from role_check where name = $1`, name)
		return err
	})
}

func (p *Postgres) SaveVerdict(ctx context.Context, name string, v verdict) error {
	ctx, cancel := context.WithTimeout(ctx, dbPatience)
	defer cancel()
	_, err := p.db.ExecContext(ctx, saveVerdict, name, v.Print, v.OK, v.Reason)
	return err
}

// roleState is what this process knows about roles beyond the files. Written only with s.accounts locked.
type roleState struct {
	mu       sync.RWMutex
	loaded   bool
	custom   map[string]customRole
	verdicts map[string]verdict
}

var errNotLoaded = errors.New("custom roles and checks are not loaded yet")

// managed says whether this installation has a reconciler, and with it custom roles and checks against the apps.
func (s *Server) managed() bool { return s.apps != nil }

func (s *Server) loaded() error {
	s.state.mu.RLock()
	defer s.state.mu.RUnlock()
	if s.managed() && !s.state.loaded {
		return errNotLoaded
	}
	return nil
}

func (s *Server) customRole(name string) (customRole, bool) {
	s.state.mu.RLock()
	defer s.state.mu.RUnlock()
	c, ok := s.state.custom[name]
	return c, ok
}

func (s *Server) keep(name string, c *customRole, v verdict) {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if c != nil {
		s.state.custom[name] = *c
	}
	s.state.verdicts[name] = v
}

// catalog is the role files plus the custom roles.
func (s *Server) catalog() Catalog {
	s.state.mu.RLock()
	defer s.state.mu.RUnlock()
	if len(s.state.custom) == 0 {
		return s.files
	}
	out := slices.Clone(s.files)
	for i := range out {
		out[i].Roles = slices.Clone(out[i].Roles)
		for _, name := range slices.Sorted(maps.Keys(s.state.custom)) {
			if c := s.state.custom[name]; c.App == out[i].App {
				out[i].Roles = append(out[i].Roles, Role{Name: name, Title: c.Title, AppRole: name, Custom: true})
			}
		}
	}
	return out
}

// pending returns why the role gives nothing for now, or "".
func (s *Server) pending(a RoleApp, r Role) string {
	switch a.Check {
	case checkGrafana:
		if !slices.Contains(grafanaRoles, r.AppRole) {
			return "Grafana has no role called " + r.AppRole + "."
		}
	case checkAirflow:
		s.state.mu.RLock()
		defer s.state.mu.RUnlock()
		v, known := s.state.verdicts[r.Name]
		switch {
		case !known || v.Print != s.print(r):
			return a.Title + " has not confirmed it yet."
		case !v.OK:
			return v.Reason
		}
	}
	return ""
}

// print identifies what was checked. The caller holds s.state.mu.
func (s *Server) print(r Role) string {
	if r.Custom {
		return s.state.custom[r.Name].print()
	}
	return r.AppRole
}

func (s *Server) loadRoles(ctx context.Context) error {
	if s.loaded() == nil {
		return nil
	}
	roles, verdicts, err := s.book.LoadRoles(ctx)
	if err != nil {
		return err
	}
	custom := map[string]customRole{}
	for _, c := range roles {
		if slices.Contains(names(s.files.all()), c.Name) {
			s.log.Error("a role file uses the name of a custom role; the file wins", "role", c.Name)
			continue
		}
		custom[c.Name] = c
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	s.state.custom, s.state.verdicts, s.state.loaded = custom, verdicts, true
	return nil
}

// checkApp asks the app about every one of its roles. If the app does not answer, roles that passed before stay as
// they are. Call it with s.accounts locked. It returns the app's roles by name.
func (s *Server) checkApp(ctx context.Context, app string) (map[string]liveRole, error) {
	if err := s.loaded(); err != nil {
		return nil, err
	}
	list, err := s.apps.Roles(ctx, app)
	if err != nil {
		return nil, err
	}
	live := map[string]liveRole{}
	for _, l := range list {
		live[l.Name] = l
	}
	for _, a := range s.catalog() {
		if a.App != app {
			continue
		}
		for _, r := range a.Roles {
			s.state.mu.RLock()
			v := verdict{Print: s.print(r), OK: true}
			before, known := s.state.verdicts[r.Name]
			want := s.state.custom[r.Name].Permissions
			s.state.mu.RUnlock()
			switch l, there := live[r.AppRole]; {
			case !there:
				v.OK, v.Reason = false, a.Title+" has no role called "+r.AppRole+"."
			case r.Custom && !slices.Equal(sortedPerms(l.Permissions), sortedPerms(want)):
				v.OK, v.Reason = false, "It was changed inside "+a.Title+"."
			}
			if known && before == v {
				continue
			}
			s.keep(r.Name, nil, v)
			if err := s.book.SaveVerdict(ctx, r.Name, v); err != nil {
				s.log.Error("save role check", "role", r.Name, "err", err)
			}
			switch {
			case !v.OK:
				s.record(ctx, change{Actor: "check", Action: "role.pending", Detail: r.Name + ": " + v.Reason})
			case known && !before.OK:
				s.record(ctx, change{Actor: "check", Action: "role.ready", Detail: r.Name})
			}
		}
	}
	return live, nil
}

func (s *Server) checkAll(ctx context.Context) error {
	s.accounts.Lock()
	defer s.accounts.Unlock()
	if err := s.loadRoles(ctx); err != nil {
		return err
	}
	for _, a := range s.files {
		if a.Check == checkAirflow {
			if _, err := s.checkApp(ctx, a.App); err != nil {
				return fmt.Errorf("%s: %w", a.App, err)
			}
		}
	}
	return nil
}

// keepChecked checks at start and whenever the outcome of a change is unclear, each time until the apps have answered.
func (s *Server) keepChecked(ctx context.Context, pause time.Duration) {
	for {
		wait := s.recheck
		var again <-chan time.Time
		if err := s.checkAll(ctx); err != nil {
			s.log.Error("check roles, trying again", "err", err)
			again = time.After(pause)
		} else {
			s.log.Info("roles checked against the apps")
		}
		select {
		case <-ctx.Done():
			return
		case <-again:
		case <-wait:
		}
	}
}

func (s *Server) checkSoon() {
	select {
	case s.recheck <- struct{}{}:
	default:
	}
}
