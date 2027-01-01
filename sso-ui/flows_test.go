package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const testFlow = "96c4ce05-109e-4123-9681-2efc780561b1"

const csrfNode = `{"type":"input","group":"default","attributes":{"name":"csrf_token","type":"hidden","value":"tok+/=","required":true}}`
const githubNode = `{"type":"input","group":"oidc","attributes":{"name":"provider","type":"submit","value":"github"},"meta":{"label":{"id":1010002,"text":"Sign in with GitHub"}}}`

func flowOf(t *testing.T, extra, messages string, nodes ...string) *Flow {
	t.Helper()
	var f Flow
	raw := `{"id":"` + testFlow + `",` + extra + `"ui":{"action":"https://auth.example/self-service/login?flow=` + testFlow + `","messages":` + messages + `,"nodes":[` + strings.Join(nodes, ",") + `]}}`
	if err := json.Unmarshal([]byte(raw), &f); err != nil {
		t.Fatal(err)
	}
	return &f
}

func loginFlow(t *testing.T) *Flow {
	return flowOf(t, `"requested_aal":"aal1",`, `[{"id":4000006,"type":"error","text":"The provided credentials are invalid"}]`, githubNode, csrfNode,
		`{"type":"input","group":"default","attributes":{"name":"identifier","type":"text","value":"\"><script>x</script>","required":true},"meta":{"label":{"id":1070002,"text":"Username"}}}`,
		`{"type":"input","group":"password","attributes":{"name":"password","type":"password","required":true,"autocomplete":"current-password"},"meta":{"label":{"id":1070001,"text":"Password"}}}`,
		`{"type":"input","group":"password","attributes":{"name":"method","type":"submit","value":"password"},"meta":{"label":{"id":1010022,"text":"Sign in with password"}}}`)
}

func wants(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(body, p) {
			t.Errorf("page lacks %q", p)
		}
	}
}

func TestLoginPage(t *testing.T) {
	k := &fakeKratos{flow: loginFlow(t)}
	w := get(testServer(t, k, &fakeHydra{}), "/login?flow="+testFlow)
	body := w.Body.String()
	if w.Code != 200 || k.gotFlow != "login:"+testFlow {
		t.Fatalf("status %d, flow %q", w.Code, k.gotFlow)
	}
	wants(t, body, "Wrong username or password.", `name="identifier"`, `autocomplete="username"`, `autocomplete="current-password"`, `name="provider" value="github" class="quiet"`, `name="method" value="password"`)
	if strings.Count(body, `name="csrf_token" value="tok&#43;/="`) != 2 {
		t.Error("both forms need the CSRF token")
	}
	if strings.Contains(body, "<script>x") {
		t.Error("value not escaped")
	}
	if strings.Contains(body[strings.LastIndex(body, "<form"):], `name="password"`) {
		t.Error("GitHub form must not require the password")
	}
}

func TestTwoStepPages(t *testing.T) {
	k := &fakeKratos{flow: flowOf(t, `"requested_aal":"aal2",`, `null`, csrfNode,
		`{"type":"input","group":"totp","attributes":{"name":"totp_code","type":"text","value":"","required":true},"meta":{"label":{"id":1010006,"text":"Authentication code"}}}`,
		`{"type":"input","group":"totp","attributes":{"name":"method","type":"submit","value":"totp"},"meta":{"label":{"id":1010009,"text":"Use Authenticator"}}}`)}
	wants(t, get(testServer(t, k, &fakeHydra{}), "/login?flow="+testFlow).Body.String(), "Two-step verification", `inputmode="numeric"`, `autocomplete="one-time-code"`, "autofocus", `href="/logout"`)

	settings := func(src string) string {
		k := &fakeKratos{flow: flowOf(t, "", `null`, csrfNode,
			`{"type":"img","group":"totp","attributes":{"id":"totp_qr","src":"`+src+`"}}`,
			`{"type":"text","group":"totp","attributes":{"id":"totp_secret_key","text":{"id":1050006,"text":"SECRETKEY"}}}`,
			`{"type":"input","group":"totp","attributes":{"name":"totp_code","type":"text","required":true}}`,
			`{"type":"input","group":"totp","attributes":{"name":"method","type":"submit","value":"totp"},"meta":{"label":{"id":1070003,"text":"Save"}}}`,
			`{"type":"input","group":"oidc","attributes":{"name":"link","type":"submit","value":"github"},"meta":{"label":{"id":1050002,"text":"Link GitHub"}}}`,
			`{"type":"input","group":"password","attributes":{"name":"password","type":"password","required":true}}`,
			`{"type":"input","group":"password","attributes":{"name":"method","type":"submit","value":"password"},"meta":{"label":{"id":1070003,"text":"Save"}}}`)}
		return get(testServer(t, k, &fakeHydra{}), "/settings?flow="+testFlow).Body.String()
	}
	wants(t, settings("data:image/png;base64,AAAA"), `src="data:image/png;base64,AAAA"`, "SECRETKEY", "Link GitHub", `autocomplete="new-password"`)
	if strings.Contains(settings("https://evil.example/x.png"), "evil.example") {
		t.Error("only inline pictures may be shown")
	}
}

func TestFlowRefusals(t *testing.T) {
	login := "https://auth.example/self-service/login/browser"
	back := url.QueryEscape("https://auth.example/settings")
	for _, tc := range []struct {
		name, target, location string
		err                    error
		status                 int
	}{
		{"no flow starts one", "/login?return_to=https%3A%2F%2Fauth.example%2Fconsent&aal=aal2&x=1", login + "?aal=aal2&return_to=https%3A%2F%2Fauth.example%2Fconsent", nil, 303},
		{"malformed id starts one", "/login?flow=../x", login, nil, 303},
		{"expired follows kratos", "/login?flow=" + testFlow, login + "?return_to=x", &flowRefused{Status: 410, Redirect: login + "?return_to=x"}, 303},
		{"expired never leaves the site", "/login?flow=" + testFlow, login, &flowRefused{Status: 410, Redirect: "https://auth.example.evil/self-service/"}, 303},
		{"unknown flow", "/settings?flow=" + testFlow, "https://auth.example/self-service/settings/browser", &flowRefused{Status: 404}, 303},
		{"blocked cookies do not loop", "/login?flow=" + testFlow, "", &flowRefused{Status: 403, ErrorID: "security_csrf_violation"}, 403},
		{"settings without session", "/settings?flow=" + testFlow, login + "?return_to=" + back, &flowRefused{Status: 401}, 303},
		{"settings needs the code", "/settings?flow=" + testFlow, login + "?aal=aal2&return_to=" + back, &flowRefused{Status: 403, ErrorID: "session_aal2_required"}, 303},
		{"kratos down", "/login?flow=" + testFlow, "", errors.New("boom"), 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := get(testServer(t, &fakeKratos{flowErr: tc.err}, &fakeHydra{}), tc.target)
			if w.Code != tc.status || w.Header().Get("Location") != tc.location {
				t.Errorf("got %d %q", w.Code, w.Header().Get("Location"))
			}
		})
	}
	f := loginFlow(t)
	f.UI.Action = "https://evil.example/self-service/login"
	if w := get(testServer(t, &fakeKratos{flow: f}, &fakeHydra{}), "/login?flow="+testFlow); w.Code != 502 {
		t.Errorf("foreign form action answered %d", w.Code)
	}
}

func TestHomeAndSessions(t *testing.T) {
	full := &Session{ID: "s", Active: true, AAL: "aal2", Identity: person("grafana")}
	page := func(k *fakeKratos, path string) *httptest.ResponseRecorder {
		return get(testServer(t, k, &fakeHydra{}), path)
	}
	wants(t, page(&fakeKratos{state: sessionOK, session: full}, "/").Body.String(), "Hello, asha", "Your roles: grafana.view")
	wants(t, page(&fakeKratos{state: sessionOK, session: &Session{AAL: "aal2", Identity: person()}}, "/").Body.String(), "You have no roles yet")
	wants(t, page(&fakeKratos{state: sessionOK, session: &Session{AAL: "aal1", Identity: person()}}, "/welcome").Body.String(), "One step is left")
	if w := page(&fakeKratos{}, "/"); w.Code != 303 || !strings.Contains(w.Header().Get("Location"), "/self-service/login/browser") {
		t.Errorf("home without session: %d", w.Code)
	}

	other := Session{ID: "o", sessionDetails: sessionDetails{Devices: []Device{{IPAddress: "192.0.2.7", UserAgent: "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"}}}}
	wants(t, page(&fakeKratos{state: sessionOK, session: full, others: []Session{other}}, "/sessions").Body.String(), "(this browser)", "Firefox on Linux", "192.0.2.7", "Sign out everywhere else")
	if strings.Contains(page(&fakeKratos{state: sessionOK, session: full}, "/sessions").Body.String(), "everywhere else") {
		t.Error("button without other sessions")
	}
	for _, tc := range []struct {
		state sessionState
		site  string
		ended int
		code  int
	}{{sessionOK, "same-origin", 1, 303}, {sessionNeedsSecondFactor, "same-origin", 0, 303}, {sessionNone, "same-origin", 0, 303}, {sessionOK, "cross-site", 0, 403}} {
		k := &fakeKratos{state: tc.state, session: full}
		r := httptest.NewRequest(http.MethodPost, "https://auth.example/sessions", nil)
		r.Header.Set("Sec-Fetch-Site", tc.site)
		w := httptest.NewRecorder()
		testServer(t, k, &fakeHydra{}).publicHandler().ServeHTTP(w, r)
		if k.othersEnded != tc.ended || w.Code != tc.code {
			t.Errorf("state %v from %s: ended %d, status %d", tc.state, tc.site, k.othersEnded, w.Code)
		}
	}
}

func TestRecoveryAndErrorPages(t *testing.T) {
	k := &fakeKratos{flow: flowOf(t, "", `[{"id":4060004,"type":"error","text":"The recovery token is invalid"},{"id":1060002,"type":"info","text":"An email has been sent"}]`), stored: "<b>why</b>"}
	s := testServer(t, k, &fakeHydra{})
	body := get(s, "/recovery?flow="+testFlow).Body.String()
	wants(t, body, "Ask the administrator", "The recovery token is invalid")
	if strings.Contains(body, "has been sent") || strings.Contains(body, "<form") {
		t.Error("the reset page must not promise an email")
	}
	wants(t, get(s, "/error?id="+testFlow).Body.String(), "&lt;b&gt;why&lt;/b&gt;")
}

func TestFlowClient(t *testing.T) {
	base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/self-service/login/flows" && r.URL.Query().Get("id") == "gone":
			w.WriteHeader(410)
			io.WriteString(w, `{"error":{"id":"self_service_flow_expired","details":{"redirect_to":"https://auth.example/self-service/login/browser"}}}`)
		case r.URL.Path == "/self-service/login/flows" && r.Header.Get("Cookie") == "c=1":
			io.WriteString(w, `{"id":"x","ui":{"action":"a","nodes":[]}}`)
		case r.URL.Path == "/self-service/errors":
			io.WriteString(w, `{"id":"x","error":{"code":400,"reason":"because"}}`)
		case r.URL.Path == "/sessions" && r.Method == http.MethodGet:
			io.WriteString(w, `[{"id":"o","authenticated_at":"2026-12-30T10:00:00Z","devices":[{"ip_address":"192.0.2.7","user_agent":null}]}]`)
		case r.URL.Path == "/sessions" && r.Method == http.MethodDelete:
			io.WriteString(w, `{"count":1}`)
		default:
			w.WriteHeader(500)
		}
	})
	k := &Kratos{public: base, hc: hc}
	if f, err := k.GetFlow(t.Context(), "login", "x", "c=1"); err != nil || f.ID != "x" {
		t.Errorf("flow: %v", err)
	}
	var refused *flowRefused
	if _, err := k.GetFlow(t.Context(), "login", "gone", ""); !errors.As(err, &refused) || refused.Status != 410 || refused.Redirect == "" {
		t.Errorf("expired: %v", err)
	}
	if text, err := k.GetFlowError(t.Context(), "x"); err != nil || text != "because" {
		t.Errorf("stored error %q %v", text, err)
	}
	if list, err := k.OtherSessions(t.Context(), ""); err != nil || len(list) != 1 || list[0].AuthenticatedAt.IsZero() || list[0].Devices[0].IPAddress != "192.0.2.7" {
		t.Errorf("sessions %+v %v", list, err)
	}
	if err := k.EndOtherSessions(t.Context(), ""); err != nil {
		t.Error(err)
	}
}
