package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tailscale/hujson"
)

const (
	bundleAdmins = "admins"
	bundleViewer = "viewer"
	// Keto answers at most this many checks at once (limit.max_batch_check_size).
	maxRoles = 200
)

var (
	appName  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	roleName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*)+$`)
)

type Role struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	// AppRole is what the app receives in the "role" claim.
	AppRole string `json:"app_role,omitempty"`
	// Viewer puts the role into the server-wide bundle "viewer".
	Viewer bool `json:"viewer,omitempty"`
	// Custom roles are made on the pages and are not in any file.
	Custom bool `json:"-"`
}

// RoleApp is one role file. Roles are listed from lowest to highest: someone with several gets the last.
type RoleApp struct {
	App    string `json:"app"`
	Title  string `json:"title"`
	Client string `json:"client,omitempty"`
	// AddsUp: the app gets every role the person holds, not only the last one.
	AddsUp bool `json:"adds_up,omitempty"`
	// Check says how the roles are checked against the app; empty means not at all.
	Check string `json:"check,omitempty"`
	Roles []Role `json:"roles"`
}

type Catalog []RoleApp

func loadCatalog(dir string) (Catalog, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonc"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no role files (*.jsonc) in %q", dir)
	}
	var c Catalog
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		plain, err := hujson.Standardize(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
		var a RoleApp
		d := json.NewDecoder(bytes.NewReader(plain))
		d.DisallowUnknownFields()
		if err := d.Decode(&a); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
		c = append(c, a)
	}
	return c, c.check()
}

func (c Catalog) check() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	apps, clients, roles := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, a := range c {
		if !appName.MatchString(a.App) || a.Title == "" || len(a.Roles) == 0 {
			bad("role file of %q needs a valid app name, a title and roles", a.App)
		}
		if apps[a.App] || (a.Client != "" && clients[a.Client]) {
			bad("app %q or its client is listed twice", a.App)
		}
		if (a.AddsUp && a.Client == "") || (a.Check == checkAirflow && !a.AddsUp) || !slices.Contains([]string{"", checkGrafana, checkAirflow}, a.Check) {
			bad("app %q: adds_up needs a client, and check is \"grafana\", or \"airflow\" together with adds_up", a.App)
		}
		apps[a.App], clients[a.Client] = true, true
		for _, r := range a.Roles {
			if !roleName.MatchString(r.Name) || len(r.Name) <= len(a.App) || r.Name[:len(a.App)+1] != a.App+"." {
				bad("role %q must look like %s.<name>", r.Name, a.App)
			}
			if r.Title == "" || (r.AppRole == "") != (a.Client == "") {
				bad("role %q needs a title, and an app_role exactly when its app has a client", r.Name)
			}
			if roles[r.Name] {
				bad("role %q is listed twice", r.Name)
			}
			roles[r.Name] = true
		}
	}
	if len(roles) > maxRoles {
		bad("%d roles are more than one check can hold (%d)", len(roles), maxRoles)
	}
	return errors.Join(errs...)
}

func names(roles []Role) []string {
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		out = append(out, r.Name)
	}
	return out
}

func (c Catalog) all() []Role {
	var out []Role
	for _, a := range c {
		out = append(out, a.Roles...)
	}
	return out
}

func (c Catalog) viewers() []Role {
	return slices.DeleteFunc(c.all(), func(r Role) bool { return !r.Viewer })
}

func (c Catalog) of(client string) RoleApp {
	for _, a := range c {
		if client != "" && a.Client == client {
			return a
		}
	}
	return RoleApp{}
}

// with returns the app and the role of that name.
func (c Catalog) with(name string) (RoleApp, Role, bool) {
	for _, a := range c {
		for _, r := range a.Roles {
			if r.Name == name {
				return a, r, true
			}
		}
	}
	return RoleApp{}, Role{}, false
}

type roleStore interface {
	// Held returns those of the roles that the person holds, directly or through a bundle.
	Held(ctx context.Context, person string, roles []string) ([]string, error)
	// RemovePerson takes every role and bundle away from the person.
	RemovePerson(ctx context.Context, person string) error
	Holdings(ctx context.Context) (holdings, error)
	Change(ctx context.Context, changes []tupleChange) error
}

type subjectSet struct {
	Namespace string `json:"namespace"`
	Object    string `json:"object"`
	Relation  string `json:"relation"`
}

type tuple struct {
	Namespace string     `json:"namespace"`
	Object    string     `json:"object"`
	Relation  string     `json:"relation"`
	Subject   subjectSet `json:"subject_set"`
}

func roleMember(role string, s subjectSet) tuple {
	return tuple{Namespace: "Role", Object: role, Relation: "members", Subject: s}
}

// Keto has no login of its own: only this service can reach it (NetworkPolicy).
type Keto struct {
	read  string
	write string
	hc    *http.Client
}

func (k *Keto) Held(ctx context.Context, person string, roles []string) ([]string, error) {
	if person == "" {
		return nil, errors.New("role check without a person")
	}
	if len(roles) == 0 {
		return nil, nil
	}
	var ask struct {
		Tuples []tuple `json:"tuples"`
	}
	for _, r := range roles {
		ask.Tuples = append(ask.Tuples, roleMember(r, subjectSet{Namespace: "User", Object: person}))
	}
	_, b, err := do(ctx, k.hc, call{method: http.MethodPost, base: k.read, path: "/relation-tuples/batch/check", body: ask}, http.StatusOK)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Results []struct {
			Allowed bool   `json:"allowed"`
			Error   string `json:"error"`
		} `json:"results"`
	}
	if err := decode(b, &answer, "role check"); err != nil {
		return nil, err
	}
	if len(answer.Results) != len(roles) {
		return nil, fmt.Errorf("role check: %d answers for %d roles", len(answer.Results), len(roles))
	}
	var held []string
	for i, r := range answer.Results {
		if r.Error != "" {
			return nil, fmt.Errorf("role check of %s: %s", roles[i], r.Error)
		}
		if r.Allowed {
			held = append(held, roles[i])
		}
	}
	return held, nil
}

func (k *Keto) RemovePerson(ctx context.Context, person string) error {
	if person == "" {
		return errors.New("role removal without a person")
	}
	for _, ns := range []string{"Role", "Bundle"} {
		q := map[string][]string{"namespace": {ns}, "relation": {"members"}, "subject_set.namespace": {"User"}, "subject_set.object": {person}, "subject_set.relation": {""}}
		if _, _, err := do(ctx, k.hc, call{method: http.MethodDelete, base: k.write, path: "/admin/relation-tuples", query: q}, http.StatusNoContent); err != nil {
			return err
		}
	}
	return nil
}

func (k *Keto) entries(ctx context.Context, namespace string) ([]tuple, error) {
	var out []tuple
	token := ""
	for {
		q := map[string][]string{"namespace": {namespace}, "relation": {"members"}, "page_size": {"500"}, "page_token": {token}}
		_, b, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.read, path: "/relation-tuples", query: q}, http.StatusOK)
		if err != nil {
			return nil, err
		}
		var p struct {
			Tuples []tuple `json:"relation_tuples"`
			Next   string  `json:"next_page_token"`
		}
		if err := decode(b, &p, "role entries"); err != nil {
			return nil, err
		}
		out = append(out, p.Tuples...)
		if p.Next == "" {
			return out, nil
		}
		token = p.Next
	}
}

// holdings is everything Keto knows: what each person was given, and what each bundle holds.
type holdings struct {
	people  map[string][]string
	bundles map[string][]string
}

func (h holdings) isAdmin(person string) bool { return slices.Contains(h.people[person], bundleAdmins) }

func (h holdings) holders(name string) []string {
	var out []string
	for person, given := range h.people {
		if slices.Contains(given, name) {
			out = append(out, person)
		}
	}
	return out
}

// effective lists every role the person ends up with, through bundles too.
func (h holdings) effective(person string) []string {
	var out []string
	for _, g := range h.people[person] {
		if isRole(g) {
			out = append(out, g)
		} else {
			out = append(out, h.bundles[g]...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func isRole(name string) bool { return strings.Contains(name, ".") }

func (k *Keto) Holdings(ctx context.Context) (holdings, error) {
	h := holdings{people: map[string][]string{}, bundles: map[string][]string{}}
	for _, ns := range []string{"Role", "Bundle"} {
		list, err := k.entries(ctx, ns)
		if err != nil {
			return holdings{}, err
		}
		for _, t := range list {
			to := h.people
			if t.Subject.Namespace == "Bundle" {
				to = h.bundles
			}
			if !slices.Contains(to[t.Subject.Object], t.Object) {
				to[t.Subject.Object] = append(to[t.Subject.Object], t.Object)
			}
		}
	}
	for _, m := range []map[string][]string{h.people, h.bundles} {
		for _, v := range m {
			slices.Sort(v)
		}
	}
	return h, nil
}

type tupleChange struct {
	Action string `json:"action"`
	Tuple  tuple  `json:"relation_tuple"`
}

const (
	insertEntry = "insert"
	deleteEntry = "delete"
)

// personEntry gives a role or a bundle to a person, or takes it away.
func personEntry(action, name, person string) tupleChange {
	t := roleMember(name, subjectSet{Namespace: "User", Object: person})
	if !isRole(name) {
		t.Namespace = "Bundle"
	}
	return tupleChange{action, t}
}

// bundleDiff lists what has to change for the bundle to hold exactly the wanted roles.
func bundleDiff(bundle string, have, want []string) (diff []tupleChange, added, removed []string) {
	subject := subjectSet{Namespace: "Bundle", Object: bundle, Relation: "members"}
	for _, r := range want {
		if !slices.Contains(have, r) {
			added, diff = append(added, r), append(diff, tupleChange{insertEntry, roleMember(r, subject)})
		}
	}
	for _, r := range have {
		if !slices.Contains(want, r) {
			removed, diff = append(removed, r), append(diff, tupleChange{deleteEntry, roleMember(r, subject)})
		}
	}
	return diff, added, removed
}

func diffText(bundle string, added, removed []string) string {
	out := bundle + ":"
	for _, r := range added {
		out += " +" + r
	}
	for _, r := range removed {
		out += " -" + r
	}
	return out
}

// Change applies all of the changes or none. Read Holdings first: Keto stores an entry twice when it is added twice.
func (k *Keto) Change(ctx context.Context, changes []tupleChange) error {
	_, _, err := do(ctx, k.hc, call{method: http.MethodPatch, base: k.write, path: "/admin/relation-tuples", body: changes}, http.StatusNoContent)
	return err
}

func (s *Server) setOwnBundles(ctx context.Context) error {
	s.accounts.Lock()
	defer s.accounts.Unlock()
	return s.fillOwnBundles(ctx)
}

// fillOwnBundles keeps the two bundles nobody edits: admins holds every role, viewer every view role of the files.
// Call it with s.accounts locked.
func (s *Server) fillOwnBundles(ctx context.Context) error {
	if err := s.loaded(); err != nil { // without the custom roles it would take them away from admins
		return err
	}
	h, err := s.roles.Holdings(ctx)
	if err != nil {
		return err
	}
	for _, b := range []struct {
		name  string
		roles []Role
	}{{bundleAdmins, s.catalog().all()}, {bundleViewer, s.catalog().viewers()}} {
		diff, added, removed := bundleDiff(b.name, h.bundles[b.name], names(b.roles))
		if len(diff) == 0 {
			continue
		}
		c := change{Actor: "sso-ui", Action: "bundle.change", Detail: diffText(b.name, added, removed)}
		if err := s.record(ctx, c); err != nil && len(added) > 0 {
			return fmt.Errorf("bundle %s: %w", b.name, err)
		}
		if err := s.roles.Change(ctx, diff); err != nil {
			s.failed(ctx, c)
			return fmt.Errorf("bundle %s: %w", b.name, err)
		}
	}
	return nil
}

func (s *Server) setOwnBundlesUntilDone(ctx context.Context, pause time.Duration) {
	for {
		err := s.setOwnBundles(ctx)
		if err == nil {
			s.log.Info("bundles match the role files")
			return
		}
		s.log.Error("update bundles, trying again", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

// can says whether a person holds a role of the SSO itself. A role that is not in the files gives nothing.
func (s *Server) can(ctx context.Context, person, role string) (bool, error) {
	if !slices.Contains(names(s.catalog().all()), role) {
		return false, nil
	}
	held, err := s.roles.Held(ctx, person, []string{role})
	return len(held) == 1, err
}

// access decides whether the person may open the app, and returns the claim that tells the app how.
// Apps with "access": "roles" in their client metadata get roles of their own: the last one in the file, or all of
// them if they add up. The other apps still get groups.
func (s *Server) access(ctx context.Context, id Identity, c OAuthClient) (appClaim, bool, error) {
	if !c.usesRoles() {
		groups := id.MetadataPublic.Groups
		return appClaim{"groups", orEmpty(groups)}, permitted(groups, c.AllowedGroups()), nil
	}
	app := s.catalog().of(c.ID)
	if app.Check == checkAirflow {
		if err := s.loaded(); err != nil {
			return appClaim{}, false, err
		}
	}
	held, err := s.roles.Held(ctx, id.ID, names(app.Roles))
	if err != nil {
		return appClaim{}, false, err
	}
	var give []string
	for _, r := range app.Roles {
		if !slices.Contains(held, r.Name) {
			continue
		}
		if why := s.pending(app, r); why != "" {
			s.log.Warn("role is pending and gives nothing", "role", r.Name, "subject", id.ID, "why", why)
			continue
		}
		give = append(give, r.AppRole)
	}
	switch {
	case len(give) == 0:
		return appClaim{}, false, nil
	case app.AddsUp:
		return appClaim{"roles", give}, true, nil
	}
	return appClaim{"role", give[len(give)-1]}, true, nil
}

// handleRoles lists the live roles for scripts/17-sso-users.sh.
func (s *Server) handleRoles(w http.ResponseWriter, _ *http.Request) {
	type role struct {
		Role
		Pending string `json:"pending,omitempty"`
	}
	type app struct {
		App   string `json:"app"`
		Title string `json:"title"`
		Roles []role `json:"roles"`
	}
	var apps []app
	for _, a := range s.catalog() {
		out := app{App: a.App, Title: a.Title}
		for _, r := range a.Roles {
			out.Roles = append(out.Roles, role{r, s.pending(a, r)})
		}
		apps = append(apps, out)
	}
	w.Header().Set("Content-Type", "application/json")
	if s.loaded() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		apps = nil
	}
	json.NewEncoder(w).Encode(map[string]any{"apps": apps})
}
