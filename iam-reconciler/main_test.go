package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const testKey = "0123456789abcdef0123456789abcdef"

// fakeAirflow answers like the FAB role API of provider 3.6.4.
type fakeAirflow struct {
	roles     map[string][]airflowPair
	dags      []string
	token     string
	logins    int
	onlyAdds  bool
	passwords []string
}

func (f *fakeAirflow) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/auth/token" {
		var b map[string]string
		json.NewDecoder(r.Body).Decode(&b)
		f.logins++
		if b["password"] != "right" {
			answer(w, 401, map[string]string{"detail": "Invalid credentials"})
			return
		}
		answer(w, 201, map[string]string{"access_token": f.token})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		answer(w, 401, map[string]string{"detail": "no"})
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/auth/fab/v1/roles/")
	var body airflowRoleBody
	if r.Method == "POST" || r.Method == "PATCH" {
		json.NewDecoder(r.Body).Decode(&body)
		for _, p := range body.Actions {
			if p.Resource.Name == "DAG:gone" {
				answer(w, 400, map[string]string{"detail": "The specified resource: 'DAG:gone' was not found"})
				return
			}
		}
	}
	page := func(n int) (int, int) {
		from := 0
		json.Unmarshal([]byte(r.URL.Query().Get("offset")), &from)
		return min(from, n), min(from+pageSize, n)
	}
	switch {
	case r.URL.Path == "/auth/fab/v1/roles" && r.Method == "GET":
		var all []airflowRoleBody
		for n, a := range f.roles {
			all = append(all, airflowRoleBody{n, a})
		}
		slices.SortFunc(all, func(a, b airflowRoleBody) int { return strings.Compare(a.Name, b.Name) })
		from, to := page(len(all))
		answer(w, 200, map[string]any{"roles": all[from:to], "total_entries": len(all)})
	case r.URL.Path == "/auth/fab/v1/permissions":
		answer(w, 200, map[string]any{"actions": toPairs([]Permission{{"can_read", "DAGs"}, {"can_edit", "Roles"}, {"can_read", "DAG:gone"}, {"can_read", "Connections"}}), "total_entries": 4})
	case r.URL.Path == "/api/v2/dags":
		var all []map[string]string
		for _, d := range f.dags {
			all = append(all, map[string]string{"dag_id": d})
		}
		from, to := page(len(all))
		answer(w, 200, map[string]any{"dags": all[from:to], "total_entries": len(all)})
	case r.Method == "POST":
		f.roles[body.Name] = body.Actions
		answer(w, 200, body)
	case f.roles[name] == nil:
		answer(w, 404, map[string]string{"detail": "no role"})
	case r.Method == "GET":
		answer(w, 200, airflowRoleBody{name, f.roles[name]})
	case r.Method == "PATCH":
		if f.onlyAdds {
			body.Actions = append(body.Actions, f.roles[name]...)
		}
		f.roles[name] = body.Actions
		answer(w, 200, body)
	case r.Method == "DELETE":
		delete(f.roles, name)
		answer(w, 200, nil)
	}
}

func setup(t *testing.T) (*fakeAirflow, func(method, path, body string) (int, string)) {
	t.Helper()
	f := &fakeAirflow{roles: map[string][]airflowPair{"Admin": toPairs([]Permission{{"can_edit", "Roles"}})}, token: "t1"}
	up := httptest.NewServer(f)
	t.Cleanup(up.Close)
	s := &Server{key: testKey, apps: map[string]App{"airflow": &Airflow{base: up.URL, user: "iam-reconciler", password: "right", hc: &http.Client{Timeout: 2 * time.Second}}},
		log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return f, func(method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+testKey)
		w := httptest.NewRecorder()
		s.handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
}

const readDAGs = `{"permissions":[{"action":"can_read","resource":"DAGs"}]}`

func TestKeyAndApp(t *testing.T) {
	f, do := setup(t)
	s := &Server{key: testKey, apps: map[string]App{"airflow": &Airflow{}}, log: slog.Default()}
	for _, auth := range []string{"", "Bearer ", "Bearer x", testKey} {
		r := httptest.NewRequest("DELETE", "/apps/airflow/roles/airflow.x", nil)
		r.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		s.handler().ServeHTTP(w, r)
		if w.Code != 401 {
			t.Errorf("%q: %d", auth, w.Code)
		}
	}
	if c, _ := do("GET", "/apps/grafana/roles", ""); c != 404 || f.logins != 0 {
		t.Errorf("unknown app: %d", c)
	}
}

func TestPut(t *testing.T) {
	f, do := setup(t)
	if c, b := do("PUT", "/apps/airflow/roles/airflow.ops", readDAGs); c != 200 || !strings.Contains(b, "Website") {
		t.Errorf("create: %d %s", c, b)
	}
	if c, _ := do("PUT", "/apps/airflow/roles/airflow.ops", `{"permissions":[{"action":"can_read","resource":"Pools"}]}`); c != 200 || len(f.roles["airflow.ops"]) != 2 {
		t.Errorf("change: %d %v", c, f.roles["airflow.ops"])
	}
	f.onlyAdds = true
	if c, _ := do("PUT", "/apps/airflow/roles/airflow.ops", readDAGs); c != 502 {
		t.Errorf("a change that Airflow did not make was reported as done: %d", c)
	}
	f.onlyAdds = false
	before := len(f.roles)
	for path, body := range map[string]string{
		"/apps/airflow/roles/Admin":         readDAGs,
		"/apps/airflow/roles/airflow.Admin": readDAGs,
		"/apps/airflow/roles/airflow.a%2Fb": readDAGs,
		"/apps/airflow/roles/airflow.bad1":  `{"permissions":[{"action":"can_edit","resource":"Roles"}]}`,
		"/apps/airflow/roles/airflow.bad2":  `{"permissions":[{"action":"menu_access","resource":"Security"}]}`,
		"/apps/airflow/roles/airflow.bad3":  `{"permissions":[{"action":"","resource":"DAGs"}]}`,
		"/apps/airflow/roles/airflow.bad4":  `{`,
		"/apps/airflow/roles/airflow.bad5":  `{"permissions":[{"action":"can_read","resource":"DAG:gone"}]}`,
	} {
		if c, b := do("PUT", path, body); c != 422 {
			t.Errorf("%s %s: %d %s", path, body, c, b)
		}
	}
	if len(f.roles) != before {
		t.Errorf("roles: %v", f.roles)
	}
}

func TestDelete(t *testing.T) {
	f, do := setup(t)
	do("PUT", "/apps/airflow/roles/airflow.ops", readDAGs)
	for range 2 {
		if c, _ := do("DELETE", "/apps/airflow/roles/airflow.ops", ""); c != 200 {
			t.Errorf("delete: %d", c)
		}
	}
	if c, _ := do("DELETE", "/apps/airflow/roles/Admin", ""); c != 422 || f.roles["Admin"] == nil {
		t.Errorf("deleting a built-in role: %d", c)
	}
}

func TestLists(t *testing.T) {
	f, do := setup(t)
	for i := range 230 {
		f.dags = append(f.dags, "d"+string(rune('a'+i/26))+string(rune('a'+i%26)))
	}
	_, b := do("GET", "/apps/airflow/permissions", "")
	if strings.Contains(b, `"Roles"`) || strings.Contains(b, "DAG:gone") || !strings.Contains(b, `"Connections"`) || strings.Count(b, `"DAG:`) != 690 {
		t.Errorf("permissions: %.300s", b)
	}
	if _, b = do("GET", "/apps/airflow/roles", ""); !strings.Contains(b, `"forbidden":[{"action":"can_edit","resource":"Roles"}]`) {
		t.Errorf("roles: %s", b)
	}
}

func TestSignIn(t *testing.T) {
	f, do := setup(t)
	do("GET", "/apps/airflow/roles", "")
	do("GET", "/apps/airflow/roles", "")
	if f.logins != 1 {
		t.Errorf("%d sign-ins for two calls", f.logins)
	}
	f.token = "t2"
	if c, _ := do("GET", "/apps/airflow/roles", ""); c != 200 || f.logins != 2 {
		t.Errorf("after Airflow forgot the token: %d, %d sign-ins", c, f.logins)
	}
}

// Runs only against a real, disposable Airflow with the login code of the lab repo and the DAGs alpha and beta.
func TestRealAirflow(t *testing.T) {
	base := os.Getenv("TEST_AIRFLOW_URL")
	if base == "" {
		t.Skip("TEST_AIRFLOW_URL is not set")
	}
	ctx := context.Background()
	a := &Airflow{base: base, user: os.Getenv("TEST_AIRFLOW_USER"), password: os.Getenv("TEST_AIRFLOW_PASSWORD"), hc: &http.Client{Timeout: 6 * time.Second}}
	t.Cleanup(func() { a.Delete(ctx, "airflow.gotest") })
	perms, err := a.Permissions(ctx)
	if err != nil || !slices.Contains(perms, Permission{"can_edit", "DAG:alpha"}) || len(forbidden(perms)) != 0 {
		t.Fatalf("permissions: %d %v", len(perms), err)
	}
	// Everything that is offered can be given, and taken away again.
	for _, want := range [][]Permission{perms, {{"can_read", "DAG:alpha"}, {"can_read", "DAG Runs"}}, {{"can_read", "DAGs"}}} {
		r, err := a.Put(ctx, "airflow.gotest", want)
		if err != nil || len(r.Permissions) != len(sorted(append(slices.Clone(want), airflowAlways))) {
			t.Errorf("put %d: %d %v", len(want), len(r.Permissions), err)
		}
	}
	if _, err := a.Put(ctx, "airflow.gotest", []Permission{{"can_read", "DAG:nope"}}); err == nil {
		t.Error("an unknown DAG was accepted")
	}
	roles, err := a.Roles(ctx)
	if err != nil || !slices.ContainsFunc(roles, func(r Role) bool { return r.Name == "airflow.gotest" && len(r.Permissions) == 2 }) {
		t.Errorf("roles: %v", err)
	}
}
