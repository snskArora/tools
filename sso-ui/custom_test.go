package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeApp is Airflow behind the reconciler.
type fakeApp struct {
	live  map[string][]permission
	down  error
	wrong bool // saves something else and reports an error, like a half-done change
	puts  int
}

func (f *fakeApp) Roles(context.Context, string) ([]liveRole, error) {
	var out []liveRole
	for n, p := range f.live {
		l := liveRole{Name: n, Permissions: p}
		for _, x := range p {
			if x.Resource == "Roles" {
				l.Forbidden = append(l.Forbidden, x)
			}
		}
		out = append(out, l)
	}
	return out, f.down
}
func (f *fakeApp) Permissions(context.Context, string) ([]permission, error) {
	return []permission{{"can_read", "DAGs"}, {"can_edit", "DAGs"}, {"can_read", "Connections"}, {"can_read", "DAG:alpha"}, {"can_read", "Website"}}, f.down
}
func (f *fakeApp) Put(_ context.Context, _, name string, perms []permission) (liveRole, error) {
	f.puts++
	if f.down != nil {
		return liveRole{}, f.down
	}
	if slices.Contains(perms, permission{"can_edit", "Roles"}) {
		return liveRole{}, appRefused("Not allowed in a custom role: can_edit on Roles.")
	}
	got := sortedPerms(append(slices.Clone(perms), permission{"can_read", "Website"}))
	if f.wrong && f.puts == 1 {
		f.live[name] = append(got, permission{"can_edit", "DAGs"})
		return liveRole{}, errors.New("HTTP 502")
	}
	f.live[name] = got
	return liveRole{Name: name, Permissions: got}, nil
}
func (f *fakeApp) Delete(_ context.Context, _, name string) error {
	if f.down == nil {
		delete(f.live, name)
	}
	return f.down
}

type fakeBook struct {
	custom   map[string]customRole
	verdicts map[string]verdict
	err      error
}

func (f *fakeBook) LoadRoles(context.Context) ([]customRole, map[string]verdict, error) {
	var out []customRole
	for _, c := range f.custom {
		out = append(out, c)
	}
	v := map[string]verdict{}
	for n, x := range f.verdicts {
		v[n] = x
	}
	return out, v, f.err
}
func (f *fakeBook) SaveRole(_ context.Context, c customRole, v verdict) error {
	if f.err == nil {
		f.custom[c.Name], f.verdicts[c.Name] = c, v
	}
	return f.err
}
func (f *fakeBook) DeleteRole(_ context.Context, name string) error {
	if f.err == nil {
		delete(f.custom, name)
		delete(f.verdicts, name)
	}
	return f.err
}
func (f *fakeBook) SaveVerdict(_ context.Context, name string, v verdict) error {
	if f.err == nil {
		f.verdicts[name] = v
	}
	return f.err
}

var airflowCatalog = append(slices.Clone(testCatalog), RoleApp{App: "airflow", Title: "Airflow", Client: "airflow", AddsUp: true, Check: checkAirflow, Roles: []Role{
	{Name: "airflow.view", Title: "See", AppRole: "Viewer", Viewer: true}, {Name: "airflow.admin", Title: "Manage", AppRole: "Admin"},
}})

type roleScene struct {
	*scene
	app  *fakeApp
	book *fakeBook
}

func newRoleScene(t *testing.T, as string) *roleScene {
	t.Helper()
	x := &roleScene{scene: newScene(t, as), app: &fakeApp{live: map[string][]permission{
		"Viewer": {{"can_read", "DAGs"}, {"can_read", "Website"}}, "User": {{"can_edit", "DAGs"}}, "Op": {{"can_read", "Connections"}}, "Admin": {{"can_edit", "Roles"}},
	}}, book: &fakeBook{custom: map[string]customRole{}, verdicts: map[string]verdict{}}}
	x.files, x.apps, x.Server.book = airflowCatalog, x.app, x.book
	x.start()
	return x
}

// start is what happens when the service starts.
func (x *roleScene) start() {
	x.t.Helper()
	x.state = roleState{}
	err := x.checkAll(context.Background())
	if err == nil || x.loaded() == nil {
		if err := x.setOwnBundles(context.Background()); err != nil {
			x.t.Fatal(err)
		}
	}
	x.log.entries = nil
}

var airflowClient = OAuthClient{ID: "airflow", Metadata: []byte(`{"access": "roles"}`)}

// gets is the claim that Airflow would receive for the person.
func (x *roleScene) gets(person string) string {
	x.t.Helper()
	claim, ok, err := x.access(context.Background(), Identity{ID: person}, airflowClient)
	if err != nil {
		return err.Error()
	}
	if !ok {
		return "refused"
	}
	list := claim.value.([]string)
	return claim.name + " " + strings.Join(list, " ")
}

func (x *roleScene) make(name string, perms ...string) {
	x.t.Helper()
	form := []string{"base", "Viewer", "name", name, "title", "Test"}
	for _, p := range perms {
		form = append(form, "perm", p)
	}
	if w := x.post("/roles", form...); w.Code != 303 {
		x.t.Fatalf("create %s: %d %s", name, w.Code, w.Body)
	}
	x.log.entries = nil
}

func TestCustomRoleLife(t *testing.T) {
	x := newRoleScene(t, bossID)
	if got := x.gets(bossID); got != "roles Viewer Admin" {
		t.Errorf("admin gets %q", got)
	}
	body := x.get("/roles/new?base=Viewer").Body.String()
	wants(t, body, `value="can_read|DAGs" checked`, `value="can_edit|DAGs">`, `value="can_read|DAG:alpha">`, "can hold passwords")
	if strings.Contains(body, "|Roles") {
		t.Error("offers a forbidden permission")
	}
	x.expect("create", x.post("/roles", "base", "Viewer", "name", "ops", "title", " Run  things ", "perm", "can_read|DAGs"), 303, "role.create airflow.ops: +read DAGs; bundle.change admins: +airflow.ops")
	if got := x.gets(bossID); got != "roles Viewer Admin airflow.ops" {
		t.Errorf("admin gets %q", got)
	}
	if slices.Contains(x.roles.h.bundles["viewer"], "airflow.ops") {
		t.Error("viewer got a custom role")
	}
	x.expect("give", x.post("/people/"+graceID+"/give", "name", "airflow.ops"), 303, "role.give airflow.ops")
	if got := x.gets(graceID); got != "roles airflow.ops" {
		t.Errorf("grace gets %q", got)
	}
	c, _ := x.customRole("airflow.ops")
	if c.Title != "Run things" || len(c.Permissions) != 2 {
		t.Errorf("%+v", c)
	}
	w := x.post("/roles/airflow.ops/save", "was", c.print(), "title", "Run things", "perm", "can_edit|DAGs")
	wants(t, w.Body.String(), "grace", "&#43;edit DAGs, -read DAGs", `value="can_edit|DAGs"`)
	x.expect("change asks first", w, 200, "")
	x.expect("change", x.post("/roles/airflow.ops/save", "was", c.print(), "title", "Run things", "perm", "can_edit|DAGs", "confirm", "yes"), 303, "role.change airflow.ops: +edit DAGs, -read DAGs")
	if got := x.app.live["airflow.ops"]; !slices.Equal(got, []permission{{"can_edit", "DAGs"}, {"can_read", "Website"}}) {
		t.Errorf("Airflow has %v", got)
	}
	x.expect("change from an old page", x.post("/roles/airflow.ops/save", "was", c.print(), "title", "x", "perm", "can_read|DAGs", "confirm", "yes"), 422, "")
	w = x.post("/roles/airflow.ops/delete", "confirm", "yes")
	wants(t, w.Body.String(), "People: grace")
	x.expect("delete while held", w, 422, "")
	x.post("/people/"+graceID+"/take", "name", "airflow.ops")
	x.roles.h.bundles["team"] = []string{"airflow.ops"}
	x.log.entries = nil
	x.expect("delete while in a bundle", x.post("/roles/airflow.ops/delete", "confirm", "yes"), 422, "")
	delete(x.roles.h.bundles, "team")
	x.expect("delete asks first", x.post("/roles/airflow.ops/delete"), 200, "")
	x.expect("delete", x.post("/roles/airflow.ops/delete", "confirm", "yes"), 303, "role.delete airflow.ops: -edit DAGs, -read Website")
	if x.app.live["airflow.ops"] != nil || len(x.book.custom) != 0 || slices.Contains(x.roles.h.bundles["admins"], "airflow.ops") {
		t.Error("something of the role is left")
	}
}

func TestCustomRoleRefusals(t *testing.T) {
	x := newRoleScene(t, bossID)
	x.app.live["airflow.byhand"] = []permission{{"can_read", "DAGs"}}
	x.roles.h.people[otherID] = []string{"airflow.ghost"}
	ok := []string{"base", "Viewer", "title", "T", "perm", "can_read|DAGs"}
	for _, name := range []string{"", "a", "Ops", "a b", "view", "airflow.view", "byhand", "ghost", "a.b", strings.Repeat("a", 42)} {
		x.expect("name "+name, x.post("/roles", append(ok, "name", name)...), 422, "")
	}
	x.expect("no permissions", x.post("/roles", "base", "Viewer", "title", "T", "name", "ops"), 422, "")
	x.expect("no description", x.post("/roles", "base", "Viewer", "title", " ", "name", "ops", "perm", "can_read|DAGs"), 422, "")
	x.expect("base Admin", x.post("/roles", "base", "Admin", "title", "T", "name", "ops", "perm", "can_read|DAGs"), 404, "")
	w := x.post("/roles", append(ok, "name", "ops", "perm", "can_edit|Roles")...)
	wants(t, w.Body.String(), "Not allowed in a custom role")
	x.expect("forbidden", w, 422, "role.create airflow.ops: +read DAGs, +edit Roles; failed did not happen: created role airflow.ops: +read DAGs, +edit Roles")
	x.expect("a role from a file", x.get("/roles/airflow.view"), 404, "")
	x.expect("a role from a file", x.post("/roles/airflow.view/delete", "confirm", "yes"), 404, "")
	if len(x.book.custom) != 0 {
		t.Errorf("made %v", x.book.custom)
	}
}

func TestWhoManagesRoles(t *testing.T) {
	x := newRoleScene(t, otherID)
	x.roles.h.people[otherID] = []string{"viewer", "iam.role.assign"}
	x.book.custom["airflow.ops"] = customRole{Name: "airflow.ops", App: "airflow", Title: "T", Base: "Viewer", Permissions: []permission{{"can_read", "DAGs"}}}
	x.app.live["airflow.ops"] = []permission{{"can_read", "DAGs"}}
	x.start()
	for _, path := range []string{"/roles", "/roles/airflow.ops"} {
		if w := x.get(path); w.Code != 200 || strings.Contains(w.Body.String(), "<form") || strings.Contains(w.Body.String(), "/roles/new") {
			t.Errorf("viewer on %s: %d, or sees a way to change", path, w.Code)
		}
	}
	x.expect("new", x.get("/roles/new?base=Viewer"), 403, "")
	for _, p := range [][]string{{"/roles", "base", "Viewer", "name", "x1", "title", "T", "perm", "can_read|DAGs"}, {"/roles/check"}, {"/roles/airflow.ops/save"}, {"/roles/airflow.ops/keep"}, {"/roles/airflow.ops/restore"}, {"/roles/airflow.ops/delete", "confirm", "yes"}} {
		x.expect("viewer on "+p[0], x.post(p[0], p[1:]...), 403, "")
	}
	delete(x.roles.h.people, otherID)
	x.expect("nobody", x.get("/roles/airflow.ops"), 403, "")
}

func TestChangedInsideTheApp(t *testing.T) {
	x := newRoleScene(t, bossID)
	x.make("ops", "can_read|DAGs")
	x.roles.h.people[graceID] = []string{"airflow.ops", "airflow.view"}
	x.app.live["airflow.ops"] = append(x.app.live["airflow.ops"], permission{"can_edit", "DAGs"})
	if got := x.gets(graceID); got != "roles Viewer airflow.ops" {
		t.Errorf("before the check: %q", got)
	}
	w := x.get("/roles/airflow.ops")
	wants(t, w.Body.String(), "Pending, so it gives nothing", "Added inside Airflow", "Keep the change", "Put it back")
	x.expect("look", w, 200, "role.pending airflow.ops: It was changed inside Airflow.")
	if got := x.gets(graceID); got != "roles Viewer" {
		t.Errorf("after the check: %q", got)
	}
	x.expect("giving it", x.post("/people/"+otherID+"/give", "name", "airflow.ops"), 422, "")
	x.expect("keep what nobody looked at", x.post("/roles/airflow.ops/keep", "was", "x"), 422, "")
	was := customRole{Permissions: x.app.live["airflow.ops"]}.print()
	x.expect("keep", x.post("/roles/airflow.ops/keep", "was", was), 303, "role.keep airflow.ops: +edit DAGs")
	if got := x.gets(graceID); got != "roles Viewer airflow.ops" {
		t.Errorf("after keep: %q", got)
	}

	x.app.live["airflow.ops"] = append(x.app.live["airflow.ops"], permission{"can_edit", "Roles"})
	w = x.get("/roles/airflow.ops")
	if strings.Contains(w.Body.String(), "Keep the change") {
		t.Error("offers to keep a forbidden permission")
	}
	x.log.entries = nil
	was = customRole{Permissions: x.app.live["airflow.ops"]}.print()
	x.expect("keep a forbidden one", x.post("/roles/airflow.ops/keep", "was", was), 422, "")
	x.expect("put back", x.post("/roles/airflow.ops/restore"), 303, "role.restore airflow.ops")
	if got := x.app.live["airflow.ops"]; len(got) != 3 || x.gets(graceID) != "roles Viewer airflow.ops" {
		t.Errorf("after put back: %v", got)
	}

	delete(x.app.live, "airflow.ops")
	x.expect("check now", x.post("/roles/check"), 303, "role.pending airflow.ops: Airflow has no role called airflow.ops.")
	x.expect("put back a deleted one", x.post("/roles/airflow.ops/restore"), 303, "role.restore airflow.ops")
	delete(x.app.live, "Viewer")
	x.post("/roles/check")
	if got := x.gets(graceID); got != "roles airflow.ops" {
		t.Errorf("without a built-in role: %q", got)
	}
}

func TestAppIsDown(t *testing.T) {
	x := newRoleScene(t, bossID)
	x.make("ops", "can_read|DAGs")
	x.roles.h.people[graceID] = []string{"airflow.ops"}
	x.app.down = errors.New("connection refused")
	x.start() // a restart while Airflow is down
	if got := x.gets(graceID) + ", " + x.gets(bossID); got != "roles airflow.ops, roles Viewer Admin airflow.ops" {
		t.Errorf("roles that passed before: %s", got)
	}
	x.expect("the page", x.get("/roles/airflow.ops"), 200, "")
	x.expect("give a role that passed before", x.post("/people/"+otherID+"/give", "name", "airflow.ops"), 303, "role.give airflow.ops")
	x.expect("new", x.get("/roles/new?base=Viewer"), 502, "")
	x.expect("create", x.post("/roles", "base", "Viewer", "name", "two", "title", "T", "perm", "can_read|DAGs"), 502, "")
	x.expect("check", x.post("/roles/check"), 502, "")
	x.expect("take", x.post("/people/"+graceID+"/take", "name", "airflow.ops"), 303, "role.take airflow.ops")

	x.files = slices.Clone(airflowCatalog) // a new role in git
	last := &x.files[len(x.files)-1]
	last.Roles = append(slices.Clone(last.Roles), Role{Name: "airflow.op", Title: "Op", AppRole: "Op"})
	x.start()
	x.roles.h.people[graceID] = []string{"airflow.op"}
	if got := x.gets(graceID); got != "refused" {
		t.Errorf("a role nobody checked: %q", got)
	}
	x.app.down = nil
	if err := x.checkAll(context.Background()); err != nil || x.gets(graceID) != "roles Op" {
		t.Errorf("after Airflow is back: %v %q", err, x.gets(graceID))
	}
}

func TestHalfDoneChange(t *testing.T) {
	x := newRoleScene(t, bossID)
	x.app.wrong = true
	if w := x.post("/roles", "base", "Viewer", "name", "ops", "title", "T", "perm", "can_read|DAGs"); w.Code != 502 {
		t.Errorf("create: %d", w.Code)
	}
	if x.app.live["airflow.ops"] != nil || len(x.book.custom) != 0 || len(x.recheck) != 1 {
		t.Errorf("left over: %v %v", x.app.live["airflow.ops"], x.book.custom)
	}
	x.app.wrong = false
	x.make("ops", "can_read|DAGs")
	c, _ := x.customRole("airflow.ops")
	x.app.wrong, x.app.puts = true, 0
	x.post("/roles/airflow.ops/save", "was", c.print(), "title", "T", "perm", "can_read|DAGs", "perm", "can_read|Connections")
	if got := x.app.live["airflow.ops"]; !slices.Equal(got, c.Permissions) {
		t.Errorf("the old role is not back: %v", got)
	}
	x.app.wrong, x.book.err = false, errors.New("postgres is down")
	x.post("/roles/airflow.ops/save", "was", c.print(), "title", "T", "perm", "can_read|DAGs", "perm", "can_read|Connections")
	if got := x.app.live["airflow.ops"]; !slices.Equal(got, c.Permissions) {
		t.Errorf("not saved here, but still in Airflow: %v", got)
	}
}

func TestRolesNotLoaded(t *testing.T) {
	x := newRoleScene(t, bossID)
	x.make("ops", "can_read|DAGs")
	x.state, x.book.err = roleState{}, errors.New("postgres is down")
	if x.checkAll(context.Background()) == nil || x.setOwnBundles(context.Background()) == nil {
		t.Error("went on without the custom roles")
	}
	if !slices.Contains(x.roles.h.bundles["admins"], "airflow.ops") || x.gets(bossID) != errNotLoaded.Error() {
		t.Error("admins lost a role, or got tokens from guesses")
	}
	w := httptest.NewRecorder()
	x.hookHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/roles", nil))
	if w.Code != 503 {
		t.Errorf("the list for the script: %d", w.Code)
	}
}

func TestGrafanaNames(t *testing.T) {
	x := newRoleScene(t, bossID)
	a := RoleApp{Title: "Grafana", Check: checkGrafana}
	if x.pending(a, Role{AppRole: "Editor"}) != "" || x.pending(a, Role{AppRole: "GrafanaAdmin"}) == "" {
		t.Error("wrong Grafana roles")
	}
	for _, bad := range []RoleApp{{Check: "other"}, {Check: checkAirflow}, {AddsUp: true}} {
		bad.App, bad.Title, bad.Roles = "x", "X", []Role{{Name: "x.a", Title: "A", AppRole: "A"}}
		if bad.Check != "" {
			bad.Client = "x"
		} else {
			bad.Roles[0].AppRole = ""
		}
		if (Catalog{bad}).check() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestReconcilerClient(t *testing.T) {
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		if r.Method == http.MethodPut {
			w.WriteHeader(422)
			w.Write([]byte(`{"error":"no way"}`))
			return
		}
		w.Write([]byte(`{"roles":[{"name":"Viewer","permissions":[{"action":"can_read","resource":"DAGs"}]}]}`))
	}))
	defer up.Close()
	r := &Reconciler{base: up.URL, key: "k", hc: &http.Client{Timeout: time.Second}}
	if got, err := r.Roles(context.Background(), "airflow"); err != nil || len(got) != 1 || len(got[0].Permissions) != 1 {
		t.Errorf("%v %v", got, err)
	}
	var no appRefused
	if _, err := r.Put(context.Background(), "airflow", "airflow.x", nil); !errors.As(err, &no) || string(no) != "no way" {
		t.Errorf("%v", err)
	}
	if seen[0] != "GET /apps/airflow/roles Bearer k" || seen[1] != "PUT /apps/airflow/roles/airflow.x Bearer k" {
		t.Errorf("%v", seen)
	}
}

// Runs only against a disposable Postgres prepared by scripts/22-sso-change-log.sh of the lab repo.
func TestPostgresRoles(t *testing.T) {
	dsn := os.Getenv("TEST_DB_URL")
	if dsn == "" {
		t.Skip("TEST_DB_URL is not set")
	}
	ctx := context.Background()
	p, err := openPostgres(dsn)
	if err != nil {
		t.Fatal(err)
	}
	c := customRole{Name: "airflow.pgtest", App: "airflow", Title: "it's", Base: "Viewer", Permissions: []permission{{"can_read", "DAG:a'b"}}}
	for _, title := range []string{"it's", "two"} {
		c.Title = title
		if err := p.SaveRole(ctx, c, verdict{c.print(), true, ""}); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.SaveVerdict(ctx, c.Name, verdict{c.print(), false, "changed"}); err != nil {
		t.Fatal(err)
	}
	roles, verdicts, err := p.LoadRoles(ctx)
	i := slices.IndexFunc(roles, func(x customRole) bool { return x.Name == c.Name })
	if err != nil || i < 0 || roles[i].Title != "two" || roles[i].print() != c.print() || verdicts[c.Name] != (verdict{c.print(), false, "changed"}) {
		t.Errorf("%+v %+v %v", roles, verdicts, err)
	}
	if err := p.DeleteRole(ctx, c.Name); err != nil {
		t.Error(err)
	}
	if roles, verdicts, _ = p.LoadRoles(ctx); slices.ContainsFunc(roles, func(x customRole) bool { return x.Name == c.Name }) || verdicts[c.Name].Print != "" {
		t.Error("still there")
	}
}
