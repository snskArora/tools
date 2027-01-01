package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var testCatalog = Catalog{
	{App: "grafana", Title: "Grafana", Client: "grafana", Roles: []Role{
		{Name: "grafana.view", Title: "See", AppRole: "Viewer", Viewer: true},
		{Name: "grafana.edit", Title: "Edit", AppRole: "Editor"},
		{Name: "grafana.admin", Title: "Manage", AppRole: "Admin"},
	}},
	{App: "iam", Title: "SSO", Roles: []Role{{Name: "iam.viewer", Title: "See", Viewer: true}, {Name: permInvite, Title: "Invite"}}},
}

// fakeRoles gives admins every role and the group grafana its view role, read from the account as it is now.
type fakeRoles struct {
	k       *fakeKratos
	held    []string
	err     error
	removed []string
	bundles map[string][]string
	fails   int
}

func (f *fakeRoles) Held(_ context.Context, person string, roles []string) ([]string, error) {
	have := f.held
	if f.k != nil {
		id := f.k.identity
		if (id == nil || id.ID != person) && f.k.session != nil {
			id = &f.k.session.Identity
		}
		if slices.Contains(id.MetadataPublic.Groups, "admins") {
			have = roles
		} else if slices.Contains(id.MetadataPublic.Groups, "grafana") {
			have = []string{"grafana.view"}
		}
	}
	return slices.DeleteFunc(slices.Clone(roles), func(r string) bool { return !slices.Contains(have, r) }), f.err
}
func (f *fakeRoles) RemovePerson(_ context.Context, person string) error {
	if f.err == nil {
		f.removed = append(f.removed, person)
	}
	return f.err
}
func (f *fakeRoles) SetBundle(_ context.Context, bundle string, roles []string) (int, int, error) {
	if f.fails > 0 {
		f.fails--
		return 0, 0, errors.New("keto is not up")
	}
	if f.bundles == nil {
		f.bundles = map[string][]string{}
	}
	f.bundles[bundle] = roles
	return len(roles), 0, nil
}

func roleApp(id string) OAuthClient {
	return OAuthClient{ID: id, Name: "App", Metadata: json.RawMessage(`{"access":"roles","allowed_groups":["admins"]}`)}
}

func TestRoleDecidesAccess(t *testing.T) {
	for _, tc := range []struct {
		name, client string
		held         []string
		err          error
		want         any
		consent      int
		hook         int
	}{
		{"one role", "grafana", []string{"grafana.view"}, nil, "Viewer", 303, 200},
		{"the highest role wins", "grafana", []string{"grafana.edit", "grafana.view"}, nil, "Editor", 303, 200},
		{"a role of another app", "grafana", []string{permInvite}, nil, nil, 403, 403},
		{"no role, although in the group admins", "grafana", nil, nil, nil, 403, 403},
		{"app without a role file", "stranger", []string{"grafana.admin"}, nil, nil, 403, 403},
		{"keto down", "grafana", []string{"grafana.view"}, errors.New("boom"), nil, 502, 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := roleApp(tc.client)
			k := &fakeKratos{state: sessionOK, session: fresh(person("admins"))}
			h := &fakeHydra{client: &c, consent: &ConsentRequest{Challenge: "c1", Subject: "user-1", Client: c}}
			s := testServer(t, k, h)
			s.roles = &fakeRoles{held: tc.held, err: tc.err}
			if w := get(s, "/consent?consent_challenge=c1"); w.Code != tc.consent || (h.accepted != nil) != (tc.want != nil) {
				t.Fatalf("consent: %d, accepted %v", w.Code, h.accepted)
			}
			if tc.want != nil {
				if got := h.accepted.IDToken; got["role"] != tc.want || got["groups"] != nil || h.accepted.AccessToken["role"] != tc.want {
					t.Errorf("claims %v", got)
				}
			}
			body := `{"session":{"id_token":{"subject":"user-1"},"extra":{"sso_session":"s"}},"request":{"client_id":"` + tc.client + `","grant_types":["refresh_token"]}}`
			w := hook(s, testKey, body)
			if w.Code != tc.hook {
				t.Fatalf("hook: %d", w.Code)
			}
			if tc.want != nil && !strings.Contains(w.Body.String(), `"role":"`+tc.want.(string)+`"`) {
				t.Errorf("hook claims %s", w.Body)
			}
		})
	}
}

func TestUsernameChangeTakesRolesAway(t *testing.T) {
	change := func(roles *fakeRoles, list ...Identity) (*httptest.ResponseRecorder, *fakeKratos) {
		k := &fakeKratos{state: sessionOK, session: fresh(person("admins")), list: list}
		s := testServer(t, k, &fakeHydra{})
		s.roles = roles
		r := httptest.NewRequest(http.MethodPost, "https://auth.example/account/username", strings.NewReader(url.Values{"username": {"asha2"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		w := httptest.NewRecorder()
		s.publicHandler().ServeHTTP(w, r)
		return w, k
	}
	ok := &fakeRoles{}
	if w, k := change(ok); w.Code != 303 || !slices.Equal(ok.removed, []string{"user-1"}) || len(k.changes) != 1 {
		t.Errorf("change: %d, removed %v, did %q", w.Code, ok.removed, k.did())
	}
	if w, k := change(&fakeRoles{err: errors.New("boom")}); w.Code != 502 || len(k.changes) != 0 {
		t.Errorf("keto down: %d, did %q", w.Code, k.did())
	}
	other := person()
	other.ID, other.Traits.Username = "user-2", "asha2"
	taken := &fakeRoles{}
	if w, k := change(taken, other); w.Code != 422 || len(taken.removed) != 0 || len(k.changes) != 0 {
		t.Errorf("taken: %d, removed %v, did %q", w.Code, taken.removed, k.did())
	}
}

func TestHomeWithoutKeto(t *testing.T) {
	k := &fakeKratos{state: sessionOK, session: fresh(person("admins"))}
	s := testServer(t, k, &fakeHydra{})
	s.roles = &fakeRoles{err: errors.New("boom")}
	w := get(s, "/")
	wants(t, w.Body.String(), "Your roles cannot be read right now")
	if w.Code != 200 || strings.Contains(w.Body.String(), "/invites") {
		t.Errorf("%d, or the invite link is shown", w.Code)
	}
}

func TestOwnBundles(t *testing.T) {
	s := testServer(t, &fakeKratos{}, &fakeHydra{})
	f := &fakeRoles{fails: 2}
	s.roles = f
	s.setOwnBundlesUntilDone(context.Background(), time.Millisecond)
	if !slices.Equal(f.bundles["admins"], names(testCatalog.all())) || !slices.Equal(f.bundles["viewer"], []string{"grafana.view", "iam.viewer"}) || len(f.bundles) != 2 {
		t.Errorf("bundles %v", f.bundles)
	}
}

func TestRolesListIsInternal(t *testing.T) {
	s := testServer(t, &fakeKratos{}, &fakeHydra{})
	if w := get(s, "/roles"); w.Code != 404 {
		t.Errorf("public listener answers %d", w.Code)
	}
	w := httptest.NewRecorder()
	s.hookHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/roles", nil))
	wants(t, w.Body.String(), `"name":"grafana.view"`, `"app_role":"Viewer"`)
}

func TestLoadCatalog(t *testing.T) {
	load := func(files ...string) (Catalog, error) {
		dir := t.TempDir()
		for i, f := range files {
			if err := os.WriteFile(filepath.Join(dir, string(rune('a'+i))+".jsonc"), []byte(f), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return loadCatalog(dir)
	}
	good := `{
  // A comment.
  "app": "logs", "title": "Logs", "client": "vmui-logs", /* and another */
  "roles": [
    {"name": "logs.read", "title": "Read", "app_role": "read", "viewer": true}, // trailing comma next
  ],
}`
	if c, err := load(good); err != nil || c.of("vmui-logs")[0].AppRole != "read" || c.of("") != nil {
		t.Fatalf("%v %v", c, err)
	}
	bad := map[string][]string{
		"no files":              {},
		"not json":              {`{`},
		"unknown field":         {strings.Replace(good, `"viewer"`, `"viewr"`, 1)},
		"role of another app":   {strings.Replace(good, `"logs.read"`, `"grafana.admin"`, 1)},
		"role without app_role": {strings.Replace(good, `"app_role": "read",`, ``, 1)},
		"app twice":             {good, good},
		"no roles":              {`{"app": "a", "title": "A", "roles": []}`},
	}
	for name, files := range bad {
		if _, err := load(files...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if dir := os.Getenv("TEST_ROLES_DIR"); dir != "" {
		c, err := loadCatalog(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Log(names(c.all()), names(c.viewers()))
	}
}

func TestKetoAnswersMustBeComplete(t *testing.T) {
	for name, answer := range map[string]string{
		"too few": `{"results":[{"allowed":true}]}`,
		"error":   `{"results":[{"allowed":true},{"allowed":false,"error":"depth"}]}`,
		"empty":   `{}`,
	} {
		base, hc := upstream(t, func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(answer)) })
		if held, err := (&Keto{read: base, hc: hc}).Held(context.Background(), "u", []string{"a.x", "a.y"}); err == nil {
			t.Errorf("%s: %v", name, held)
		}
	}
	if (&Keto{}).RemovePerson(context.Background(), "") == nil {
		t.Error("removal without a person must not reach keto: it would match everybody")
	}
}

// Runs only against a real, disposable Keto with the namespaces of the lab repo.
func TestKeto(t *testing.T) {
	read, write := os.Getenv("TEST_KETO_READ"), os.Getenv("TEST_KETO_WRITE")
	if read == "" || write == "" {
		t.Skip("TEST_KETO_READ and TEST_KETO_WRITE are not set")
	}
	ctx := context.Background()
	k := &Keto{read: read, write: write, hc: &http.Client{Timeout: 5 * time.Second}}
	insert := func(ns, object, person string) {
		t.Helper()
		body := []map[string]any{{"action": "insert", "relation_tuple": tuple{ns, object, "members", subjectSet{"User", person, ""}}}}
		if _, _, err := do(ctx, k.hc, call{method: http.MethodPatch, base: write, path: "/admin/relation-tuples", body: body}, 204); err != nil {
			t.Fatal(err)
		}
	}
	held := func(person string, want ...string) {
		t.Helper()
		got, err := k.Held(ctx, person, []string{"t.a", "t.b", "t.c"})
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s holds %v, want %v (%v)", person, got, want, err)
		}
	}
	set := func(add, remove int, roles ...string) {
		t.Helper()
		if a, r, err := k.SetBundle(ctx, "tb", roles); a != add || r != remove || err != nil {
			t.Errorf("set %v: %d added, %d removed, %v", roles, a, r, err)
		}
	}
	set(2, 0, "t.a", "t.b")
	set(0, 0, "t.a", "t.b")
	insert("Bundle", "tb", "u1")
	insert("Role", "t.c", "u1")
	insert("Role", "t.c", "u2")
	held("u1", "t.a", "t.b", "t.c")
	held("u2", "t.c")
	set(1, 1, "t.b", "t.c")
	held("u1", "t.b", "t.c")
	if err := k.RemovePerson(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	held("u1")
	held("u2", "t.c")
	set(0, 2)
	k.RemovePerson(ctx, "u2")
}
