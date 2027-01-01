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
}

// RoleApp is one role file. Roles are listed from lowest to highest: someone with several gets the last.
type RoleApp struct {
	App    string `json:"app"`
	Title  string `json:"title"`
	Client string `json:"client,omitempty"`
	Roles  []Role `json:"roles"`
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

func (c Catalog) of(client string) []Role {
	for _, a := range c {
		if client != "" && a.Client == client {
			return a.Roles
		}
	}
	return nil
}

type roleStore interface {
	// Held returns those of the roles that the person holds, directly or through a bundle.
	Held(ctx context.Context, person string, roles []string) ([]string, error)
	// RemovePerson takes every role and bundle away from the person.
	RemovePerson(ctx context.Context, person string) error
	// SetBundle makes the bundle hold exactly these roles.
	SetBundle(ctx context.Context, bundle string, roles []string) (added, removed int, err error)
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

func (k *Keto) bundleRoles(ctx context.Context, bundle string) ([]string, error) {
	var out []string
	token := ""
	for {
		q := map[string][]string{"namespace": {"Role"}, "relation": {"members"}, "subject_set.namespace": {"Bundle"}, "subject_set.object": {bundle}, "subject_set.relation": {"members"}, "page_size": {"500"}, "page_token": {token}}
		_, b, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.read, path: "/relation-tuples", query: q}, http.StatusOK)
		if err != nil {
			return nil, err
		}
		var p struct {
			Tuples []tuple `json:"relation_tuples"`
			Next   string  `json:"next_page_token"`
		}
		if err := decode(b, &p, "bundle"); err != nil {
			return nil, err
		}
		for _, t := range p.Tuples {
			out = append(out, t.Object)
		}
		if p.Next == "" {
			return out, nil
		}
		token = p.Next
	}
}

// SetBundle reads first: Keto stores an entry twice when it is added twice.
func (k *Keto) SetBundle(ctx context.Context, bundle string, roles []string) (added, removed int, err error) {
	have, err := k.bundleRoles(ctx, bundle)
	if err != nil {
		return 0, 0, err
	}
	type change struct {
		Action string `json:"action"`
		Tuple  tuple  `json:"relation_tuple"`
	}
	var changes []change
	subject := subjectSet{Namespace: "Bundle", Object: bundle, Relation: "members"}
	for _, r := range roles {
		if !slices.Contains(have, r) {
			changes = append(changes, change{"insert", roleMember(r, subject)})
			added++
		}
	}
	slices.Sort(have)
	for _, r := range slices.Compact(have) {
		if !slices.Contains(roles, r) {
			changes = append(changes, change{"delete", roleMember(r, subject)})
			removed++
		}
	}
	if len(changes) == 0 {
		return 0, 0, nil
	}
	_, _, err = do(ctx, k.hc, call{method: http.MethodPatch, base: k.write, path: "/admin/relation-tuples", body: changes}, http.StatusNoContent)
	return added, removed, err
}

// setOwnBundles keeps the two bundles that follow the role files: admins holds every role, viewer every view role.
func (s *Server) setOwnBundles(ctx context.Context) error {
	for bundle, roles := range map[string][]Role{bundleAdmins: s.catalog.all(), bundleViewer: s.catalog.viewers()} {
		added, removed, err := s.roles.SetBundle(ctx, bundle, names(roles))
		if err != nil {
			return fmt.Errorf("bundle %s: %w", bundle, err)
		}
		if added+removed > 0 {
			s.log.Info("bundle updated from the role files", "bundle", bundle, "added", added, "removed", removed)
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
	if !slices.Contains(names(s.catalog.all()), role) {
		return false, nil
	}
	held, err := s.roles.Held(ctx, person, []string{role})
	return len(held) == 1, err
}

// access decides whether the person may open the app, and returns the claim that tells the app how.
// Apps with "access": "roles" in their client metadata get one role of their own; the others still get groups.
func (s *Server) access(ctx context.Context, id Identity, c OAuthClient) (appClaim, bool, error) {
	if !c.usesRoles() {
		groups := id.MetadataPublic.Groups
		return appClaim{"groups", orEmpty(groups)}, permitted(groups, c.AllowedGroups()), nil
	}
	roles := s.catalog.of(c.ID)
	held, err := s.roles.Held(ctx, id.ID, names(roles))
	if err != nil {
		return appClaim{}, false, err
	}
	for _, r := range slices.Backward(roles) {
		if slices.Contains(held, r.Name) {
			return appClaim{"role", r.AppRole}, true, nil
		}
	}
	return appClaim{}, false, nil
}

// handleRoles lists the live roles for scripts/17-sso-users.sh.
func (s *Server) handleRoles(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"apps": s.catalog})
}
