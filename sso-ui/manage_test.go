package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	bossID  = "00000000-0000-4000-8000-000000000001"
	otherID = "00000000-0000-4000-8000-000000000002"
	graceID = "00000000-0000-4000-8000-000000000003"
)

// town is a small set of people behind the management pages.
type town struct {
	fakeKratos
	people       map[string]*Identity
	sawCancelled bool
}

func (f *town) EndAllSessions(ctx context.Context, id string) error {
	f.sawCancelled = f.sawCancelled || ctx.Err() != nil
	return f.fakeKratos.EndAllSessions(ctx, id)
}

func (f *town) GetIdentity(_ context.Context, id string) (*Identity, error) {
	if i := f.people[id]; i != nil {
		c := *i
		return &c, nil
	}
	return nil, errIdentityUnknown
}
func (f *town) ListIdentities(context.Context) ([]Identity, error) {
	var out []Identity
	for _, i := range f.people {
		out = append(out, *i)
	}
	return out, nil
}

// memRoles is Keto in memory.
type memRoles struct {
	h         holdings
	changeErr error
}

func (m *memRoles) Held(_ context.Context, person string, roles []string) ([]string, error) {
	return slices.DeleteFunc(slices.Clone(roles), func(r string) bool { return !slices.Contains(m.h.effective(person), r) }), nil
}
func (m *memRoles) RemovePerson(_ context.Context, person string) error {
	delete(m.h.people, person)
	return nil
}
func (m *memRoles) Holdings(context.Context) (holdings, error) { return m.h, nil }
func (m *memRoles) Change(_ context.Context, changes []tupleChange) error {
	if m.changeErr != nil {
		return m.changeErr
	}
	for _, c := range changes {
		to := m.h.people
		if c.Tuple.Subject.Namespace == "Bundle" {
			to = m.h.bundles
		}
		list := slices.DeleteFunc(slices.Clone(to[c.Tuple.Subject.Object]), func(x string) bool { return x == c.Tuple.Object })
		if c.Action == insertEntry {
			list = append(list, c.Tuple.Object)
		}
		slices.Sort(list)
		if to[c.Tuple.Subject.Object] = list; len(list) == 0 {
			delete(to, c.Tuple.Subject.Object)
		}
	}
	return nil
}

type scene struct {
	*Server
	t     *testing.T
	town  *town
	roles *memRoles
	log   *fakeLog
	hydra *fakeHydra
}

// newScene: boss is an admin, other is what the test says, grace has a role; the browser belongs to as.
func newScene(t *testing.T, as string) *scene {
	t.Helper()
	tw := &town{people: map[string]*Identity{}}
	for id, name := range map[string]string{bossID: "boss", otherID: "other", graceID: "grace"} {
		i := person()
		i.ID, i.Traits.Username, i.Traits.Email = id, name, name+"@example.org"
		tw.people[id] = &i
	}
	tw.state, tw.session = sessionOK, fresh(*tw.people[as])
	h := &fakeHydra{}
	s := testServer(t, &tw.fakeKratos, h)
	m := &memRoles{h: holdings{
		people:  map[string][]string{bossID: {"admins"}, graceID: {"grafana.view"}},
		bundles: map[string][]string{"admins": names(testCatalog.all()), "viewer": names(testCatalog.viewers()), "team": {"grafana.edit"}},
	}}
	l := &fakeLog{}
	s.kratos, s.roles, s.changes = tw, m, l
	return &scene{Server: s, t: t, town: tw, roles: m, log: l, hydra: h}
}

func (x *scene) get(path string) *httptest.ResponseRecorder { return get(x.Server, path) }
func (x *scene) post(path string, form ...string) *httptest.ResponseRecorder {
	v := url.Values{}
	for i := 0; i+1 < len(form); i += 2 {
		v.Add(form[i], form[i+1])
	}
	r := httptest.NewRequest(http.MethodPost, "https://auth.example"+path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	x.publicHandler().ServeHTTP(w, r)
	return w
}
func (x *scene) expect(what string, w *httptest.ResponseRecorder, status int, logged string) {
	x.t.Helper()
	if w.Code != status || x.log.did() != logged {
		x.t.Errorf("%s: %d, logged %q; want %d, %q", what, w.Code, x.log.did(), status, logged)
	}
	x.log.entries = nil
}

var managePages = []string{"/people", "/people/" + graceID, "/roles", "/bundles", "/bundles/team", "/log"}

func TestWhoSeesTheManagementPages(t *testing.T) {
	for _, path := range managePages {
		if w := newScene(t, bossID).get(path); w.Code != 200 {
			t.Errorf("admin on %s: %d", path, w.Code)
		}
		if w := newScene(t, graceID).get(path); w.Code != 403 || strings.Contains(w.Body.String(), "boss") {
			t.Errorf("person without iam.viewer on %s: %d", path, w.Code)
		}
		x := newScene(t, otherID)
		x.roles.h.people[otherID] = []string{"viewer"}
		if w := x.get(path); w.Code != 200 || strings.Contains(w.Body.String(), "<form") {
			t.Errorf("viewer on %s: %d, or sees a form", path, w.Code)
		}
		x.town.session.AuthenticatedAt = time.Now().Add(-time.Hour)
		if w := x.get(path); w.Code != 303 || !strings.Contains(w.Header().Get("Location"), "refresh=true") {
			t.Errorf("old sign-in on %s: %d", path, w.Code)
		}
		x.town.session.AAL = "aal1"
		if w := x.get(path); w.Code != 403 {
			t.Errorf("no code on %s: %d", path, w.Code)
		}
		if w := get(x.Server, path); strings.Contains(w.Body.String(), "@example.org") {
			t.Errorf("%s shows an email address", path)
		}
	}
}

func TestOnlyAdminsChange(t *testing.T) {
	for _, given := range [][]string{{"viewer"}, {"iam.viewer", "iam.role.assign"}, {"grafana.admin"}} {
		x := newScene(t, otherID)
		x.roles.h.people[otherID] = given
		for _, p := range [][]string{
			{"/people/" + otherID + "/give", "name", "admins", "confirm", "yes"}, {"/people/" + graceID + "/take", "name", "grafana.view"},
			{"/people/" + bossID + "/disable", "confirm", "yes"}, {"/people/" + graceID + "/enable"}, {"/people/" + bossID + "/signout"},
			{"/bundles", "name", "mine", "role", "grafana.admin"}, {"/bundles/team/save", "was", "grafana.edit", "role", "grafana.admin"}, {"/bundles/team/delete", "confirm", "yes"},
		} {
			x.expect(strings.Join(given, "+")+" on "+p[0], x.post(p[0], p[1:]...), 403, "")
		}
		if len(x.town.changes) != 0 || len(x.hydra.signedOut) != 0 {
			t.Errorf("something changed: %s", x.town.did())
		}
	}
}

func TestChangeFromAnotherSiteIsRefused(t *testing.T) {
	x := newScene(t, bossID)
	r := httptest.NewRequest(http.MethodPost, "https://auth.example/people/"+graceID+"/take", strings.NewReader("name=grafana.view"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	x.publicHandler().ServeHTTP(w, r)
	x.expect("cross-site", w, 403, "")
}

func TestGiveAndTake(t *testing.T) {
	x := newScene(t, bossID)
	grace := "/people/" + graceID
	x.expect("give a role", x.post(grace+"/give", "name", "grafana.edit"), 303, "role.give grafana.edit")
	x.expect("give it again", x.post(grace+"/give", "name", "grafana.edit"), 303, "")
	x.expect("give a bundle", x.post(grace+"/give", "name", "team"), 303, "role.give team")
	if got := x.roles.h.people[graceID]; !slices.Equal(got, []string{"grafana.edit", "grafana.view", "team"}) {
		t.Errorf("grace holds %v", got)
	}
	x.expect("give something unknown", x.post(grace+"/give", "name", "grafana.boss"), 422, "")
	x.expect("give nothing", x.post(grace+"/give"), 422, "")
	x.expect("take", x.post(grace+"/take", "name", "grafana.edit"), 303, "role.take grafana.edit")
	x.expect("take what is not held", x.post(grace+"/take", "name", "admins"), 303, "")

	w := x.post(grace+"/give", "name", "admins")
	wants(t, w.Body.String(), "Make grace an administrator?", `name="confirm" value="yes"`, `name="name" value="admins"`)
	x.expect("admins asks first", w, 200, "")
	x.expect("admins confirmed", x.post(grace+"/give", "name", "admins", "confirm", "yes"), 303, "role.give admins")
	x.expect("now the first one can go", x.post("/people/"+bossID+"/take", "name", "admins"), 303, "role.take admins")
	x.expect("and can change nothing more", x.post(grace+"/take", "name", "admins"), 403, "")
	x.expect("unknown person", newScene(t, bossID).post("/people/00000000-0000-4000-8000-00000000000f/give", "name", "team"), 404, "")
}

func TestLastAdminStays(t *testing.T) {
	boss := "/people/" + bossID
	for name, prepare := range map[string]func(*scene){
		"alone": func(*scene) {},
		"other admin is disabled": func(x *scene) {
			x.roles.h.people[otherID] = []string{"admins"}
			x.town.people[otherID].State = "inactive"
		},
		"other admin has no code": func(x *scene) {
			x.roles.h.people[otherID] = []string{"admins"}
			x.town.people[otherID].Credentials = nil
		},
		"other admin is long gone":  func(x *scene) { x.roles.h.people["gone"] = []string{"admins"} },
		"other has the single role": func(x *scene) { x.roles.h.people[otherID] = []string{"iam.role.assign"} },
	} {
		x := newScene(t, bossID)
		prepare(x)
		x.expect(name+": take", x.post(boss+"/take", "name", "admins"), 422, "")
		x.expect(name+": disable", x.post(boss+"/disable", "confirm", "yes"), 422, "")
		x.expect(name+": rename", x.post("/account/username", "username", "boss2"), 422, "")
		if !x.roles.h.isAdmin(bossID) || len(x.town.changes) != 0 {
			t.Errorf("%s: the last admin changed: %s", name, x.town.did())
		}
	}
}

func TestDisableEnableSignOut(t *testing.T) {
	x := newScene(t, bossID)
	grace := "/people/" + graceID
	x.expect("disable asks first", x.post(grace+"/disable"), 200, "")
	x.expect("disable", x.post(grace+"/disable", "confirm", "yes"), 303, "person.disable")
	if x.town.did() != "patch "+graceID+"; signout "+graceID || !slices.Equal(x.hydra.signedOut, []string{graceID}) {
		t.Errorf("disable did %q, hydra %v", x.town.did(), x.hydra.signedOut)
	}
	x.expect("enable an active account", x.post(grace+"/enable"), 303, "")
	x.town.people[graceID].State = "inactive"
	x.expect("enable", x.post(grace+"/enable"), 303, "person.enable roles: grafana.view")
	x.expect("sign out", x.post(grace+"/signout"), 303, "person.signout")
	x.hydra.endErr = errors.New("boom")
	x.expect("half a sign-out is reported", x.post(grace+"/signout"), 502, "person.signout; failed did not happen: signed out everywhere")
}

func TestClosedPageStillFinishes(t *testing.T) {
	x := newScene(t, bossID)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest(http.MethodPost, "https://auth.example/people/"+graceID+"/disable", strings.NewReader("confirm=yes")).WithContext(ctx)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	x.town.sawCancelled = false
	x.publicHandler().ServeHTTP(httptest.NewRecorder(), r)
	if x.town.sawCancelled || len(x.hydra.signedOut) != 1 {
		t.Error("a closed page stopped the change")
	}
}

func TestWithoutTheLog(t *testing.T) {
	x := newScene(t, bossID)
	x.log.err = errors.New("postgres is down")
	grace := "/people/" + graceID
	x.expect("give", x.post(grace+"/give", "name", "team"), 503, "")
	x.expect("new bundle", x.post("/bundles", "name", "mine", "role", "grafana.edit"), 503, "")
	x.expect("more in a bundle", x.post("/bundles/team/save", "was", "grafana.edit", "role", "grafana.edit", "role", "grafana.admin"), 503, "")
	x.expect("invite", x.post("/invites"), 503, "")
	x.expect("log page", x.get("/log"), 503, "")
	if len(x.roles.h.people[graceID]) != 1 || len(x.roles.h.bundles) != 3 || len(x.roles.h.bundles["team"]) != 1 || len(x.town.changes) != 0 {
		t.Error("access was given without a log entry")
	}
	x.expect("take", x.post(grace+"/take", "name", "grafana.view"), 303, "")
	x.expect("disable", x.post(grace+"/disable", "confirm", "yes"), 303, "")
	if len(x.roles.h.people[graceID]) != 0 || x.town.did() != "patch "+graceID+"; signout "+graceID {
		t.Error("access was not taken away")
	}
	x.town.people[graceID].State = "inactive"
	x.town.changes = nil
	x.expect("enable", x.post(grace+"/enable"), 503, "")
	if len(x.town.changes) != 0 {
		t.Error("enabled without a log entry")
	}
}

func TestBundles(t *testing.T) {
	x := newScene(t, bossID)
	x.expect("create", x.post("/bundles", "name", "ops", "role", "grafana.view", "role", "iam.viewer"), 303, "bundle.create ops: +grafana.view +iam.viewer")
	for _, bad := range []string{"admins", "viewer", "team", "", "a", "Ops", "grafana.view", "a/b"} {
		x.expect("create "+bad, x.post("/bundles", "name", bad, "role", "grafana.view"), 422, "")
	}
	x.roles.h.people[otherID] = []string{"ghost"}
	x.expect("a name somebody still holds", x.post("/bundles", "name", "ghost", "role", "grafana.view"), 422, "")
	x.expect("without roles", x.post("/bundles", "name", "empty"), 422, "")
	x.expect("with an unknown role", x.post("/bundles", "name", "odd", "role", "grafana.boss"), 422, "")
	x.expect("save", x.post("/bundles/team/save", "was", "grafana.edit", "role", "grafana.view"), 303, "bundle.change team: +grafana.view -grafana.edit")
	x.expect("save an old page", x.post("/bundles/team/save", "was", "grafana.edit", "role", "grafana.admin"), 422, "")
	x.expect("locked", x.post("/bundles/viewer/save", "was", "grafana.view iam.viewer", "role", "grafana.admin"), 422, "")
	x.expect("locked for deletion", x.post("/bundles/admins/delete", "confirm", "yes"), 422, "")
	x.roles.h.people[graceID] = []string{"team"}
	w := x.post("/bundles/team/delete", "confirm", "yes")
	wants(t, w.Body.String(), "Somebody still has this bundle", "grace")
	x.expect("in use", w, 422, "")
	delete(x.roles.h.people, graceID)
	x.expect("delete asks first", x.post("/bundles/team/delete"), 200, "")
	x.expect("delete", x.post("/bundles/team/delete", "confirm", "yes"), 303, "bundle.delete team: -grafana.view")
	if _, still := x.roles.h.bundles["team"]; still {
		t.Error("the bundle is still there")
	}
	x.expect("gone", x.get("/bundles/team"), 404, "")
}

func TestPersonPage(t *testing.T) {
	x := newScene(t, bossID)
	x.roles.h.people[graceID] = []string{"grafana.old", "grafana.view", "team"}
	body := x.get("/people/" + graceID).Body.String()
	wants(t, body, "<td>Editor</td>", "This role no longer exists", "Bundle: grafana.edit", "<option>admins</option>", "<option>grafana.admin</option>")
	if strings.Contains(body, "<option>grafana.view</option>") || strings.Contains(body, "<option>team</option>") {
		t.Error("offers what the person already has")
	}
	invite := placeholder("s", time.Now().Add(time.Hour))
	invite.ID = otherID
	x.town.people[otherID] = invite
	x.expect("an open invite is not a person", x.get("/people/"+otherID), 404, "")
	x.expect("and cannot be enabled", x.post("/people/"+otherID+"/enable"), 404, "")
	if strings.Contains(x.get("/people").Body.String(), invitePrefix) {
		t.Error("the list shows an invite")
	}
}

func TestLogPage(t *testing.T) {
	x := newScene(t, bossID)
	for i := range logPage + 1 {
		x.log.entries = append(x.log.entries, change{ID: int64(200 - i), By: dbUser, Actor: "boss", ActorID: bossID, Action: "role.give", Person: "<b>", PersonID: graceID, Detail: "team"})
	}
	x.log.entries[0].By = "postgres"
	body := x.get("/log").Body.String()
	wants(t, body, "with the script", "gave", "&lt;b&gt;", "/log?person="+graceID, "/log?before=151")
	if strings.Count(body, "with the script") != 1 || strings.Count(body, "<tr>") != logPage+1 {
		t.Error("wrong rows")
	}
}

// A database that accepts connections and then says nothing must not hold a request.
func TestHangingDatabase(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p, err := openPostgres("postgres://sso_ui:x@" + l.Addr().String() + "/sso_ui?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.Add(context.Background(), change{Actor: "a", Action: "b"}) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("no error")
		}
	case <-time.After(4 * dbPatience):
		t.Error("still waiting")
	}
}

// Runs only against a disposable Postgres prepared by scripts/22-sso-change-log.sh of the lab repo.
func TestPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DB_URL")
	if dsn == "" {
		t.Skip("TEST_DB_URL is not set")
	}
	ctx := context.Background()
	p, err := openPostgres(dsn)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"one", "two", "it's; drop table change_log; --"} {
		if err := p.Add(ctx, change{Actor: "boss", ActorID: bossID, Action: "role.give", Person: "grace", PersonID: graceID, Detail: d}); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Add(ctx, change{Actor: "other", ActorID: otherID, Action: "person.email"}); err != nil {
		t.Fatal(err)
	}
	got, err := p.List(ctx, graceID, 0, 2)
	if err != nil || len(got) != 2 || got[0].Detail != "it's; drop table change_log; --" || got[0].By != dbUser || time.Since(got[0].At).Abs() > time.Minute {
		t.Fatalf("%+v %v", got, err)
	}
	if older, err := p.List(ctx, graceID, got[1].ID, 10); err != nil || older[0].Detail != "one" {
		t.Errorf("%+v %v", older, err)
	}
	for _, q := range []string{
		"update change_log set detail = ''", "delete from change_log", "truncate change_log", "drop table change_log", "alter table change_log disable trigger all",
		"insert into change_log (at, actor, action) values (now() - interval '1 day', 'x', 'y')", "insert into change_log (written_by, actor, action) values ('postgres', 'x', 'y')",
		"insert into change_log (id, actor, action) values (1, 'x', 'y')", "drop schema public cascade", "create table public.x (a int)", "set role postgres", "drop owned by sso_ui cascade; select * from nothing_here",
	} {
		if _, err := p.db.ExecContext(ctx, q); err == nil {
			t.Errorf("allowed: %s", q)
		}
	}
	if all, err := p.List(ctx, "", 0, 100); err != nil || len(all) < 4 {
		t.Errorf("entries are gone: %d %v", len(all), err)
	}
}
