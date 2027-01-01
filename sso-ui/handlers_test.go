package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

const testKey = "0123456789abcdef0123456789abcdef"

type fakeKratos struct {
	stillIn     bool
	stillErr    error
	state       sessionState
	session     *Session
	whoamiErr   error
	identity    *Identity
	identErr    error
	ended       int
	sessionDead bool
	sessionErr  error
	gotSession  string
	endErr      error
	gotCookies  []string
	flow        *Flow
	flowErr     error
	gotFlow     string
	stored      string
	others      []Session
	othersEnded int
	changes     []madeChange
	created     any
	list        []Identity
	patchErr    error
	unlinkErr   error
}

type madeChange struct {
	what string
	ops  []patchOp
}

func (f *fakeKratos) GetFlow(_ context.Context, kind, id, _ string) (*Flow, error) {
	f.gotFlow = kind + ":" + id
	return f.flow, f.flowErr
}
func (f *fakeKratos) PatchIdentity(_ context.Context, id string, ops ...patchOp) error {
	f.changes = append(f.changes, madeChange{"patch " + id, ops})
	for _, op := range ops {
		if op.Op != "add" && op.Op != "replace" && op.Op != "remove" {
			return errors.New("kratos has no patch operation " + op.Op)
		}
	}
	return f.patchErr
}
func (f *fakeKratos) CreateIdentity(_ context.Context, body any) (string, error) {
	f.changes = append(f.changes, madeChange{what: "create"})
	f.created = body
	return testFlow, nil
}
func (f *fakeKratos) DeleteIdentity(_ context.Context, id string) error {
	f.changes = append(f.changes, madeChange{what: "delete " + id})
	return nil
}
func (f *fakeKratos) ListIdentities(context.Context) ([]Identity, error) { return f.list, nil }
func (f *fakeKratos) SignInLink(_ context.Context, id string) (string, error) {
	f.changes = append(f.changes, madeChange{what: "link " + id})
	return "https://auth.example/self-service/recovery?token=t", nil
}
func (f *fakeKratos) UnlinkGitHub(_ context.Context, id, github string) error {
	f.changes = append(f.changes, madeChange{what: "unlink " + id + " " + github})
	return f.unlinkErr
}
func (f *fakeKratos) GitHubToken(context.Context, string) (string, error)      { return "gh-token", nil }
func (f *fakeKratos) GetFlowError(context.Context, string) (string, error)     { return f.stored, nil }
func (f *fakeKratos) OtherSessions(context.Context, string) ([]Session, error) { return f.others, nil }
func (f *fakeKratos) EndOtherSessions(context.Context, string) error           { f.othersEnded++; return nil }

func (f *fakeKratos) EndAllSessions(_ context.Context, id string) error {
	f.changes = append(f.changes, madeChange{what: "signout " + id})
	return nil
}
func (f *fakeKratos) Whoami(_ context.Context, cookie string) (sessionState, *Session, error) {
	f.gotCookies = append(f.gotCookies, cookie)
	return f.state, f.session, f.whoamiErr
}
func (f *fakeKratos) StillSignedIn(context.Context, string) (bool, error) {
	return f.stillIn, f.stillErr
}
func (f *fakeKratos) FindByUsername(_ context.Context, username string) (*Identity, error) {
	if username != "asha" {
		return nil, errors.New("asked for the wrong username " + username)
	}
	return f.identity, f.identErr
}
func (f *fakeKratos) GetIdentity(_ context.Context, id string) (*Identity, error) {
	if f.identity != nil && f.identity.ID == id {
		return f.identity, f.identErr
	}
	if id != "user-1" {
		return nil, errors.New("asked for the wrong identity " + id)
	}
	if f.identity == nil && f.session != nil {
		return &f.session.Identity, f.identErr
	}
	return f.identity, f.identErr
}
func (f *fakeKratos) SessionActive(_ context.Context, sessionID, identityID string) (bool, error) {
	if identityID != "user-1" {
		return false, errors.New("asked for the wrong identity " + identityID)
	}
	f.gotSession = sessionID
	return sessionID != "" && !f.sessionDead, f.sessionErr
}
func (f *fakeKratos) EndSession(context.Context, string) error { f.ended++; return f.endErr }

type fakeHydra struct {
	logoutDone  string
	consent     *ConsentRequest
	consentDone string
	consentErr  error
	accepted    *TokenClaims
	acceptErr   error
	rejected    string
	logout      *LogoutRequest
	logoutErr   error
	loggedOut   string
	client      *OAuthClient
	clientErr   error
	signedOut   []string
	endErr      error
}

func (f *fakeHydra) GetConsent(context.Context, string) (*ConsentRequest, string, error) {
	return f.consent, f.consentDone, f.consentErr
}
func (f *fakeHydra) AcceptConsent(_ context.Context, _ *ConsentRequest, c TokenClaims) (string, error) {
	f.accepted = &c
	return "https://app.example/callback?code=x", f.acceptErr
}
func (f *fakeHydra) RejectConsent(_ context.Context, _ string, reason string) (string, error) {
	f.rejected = reason
	return "https://auth.example/oauth2/auth?consent_verifier=denied", nil
}
func (f *fakeHydra) GetLogout(context.Context, string) (*LogoutRequest, string, error) {
	return f.logout, f.logoutDone, f.logoutErr
}
func (f *fakeHydra) AcceptLogout(_ context.Context, challenge string) (string, error) {
	f.loggedOut = challenge
	return "https://auth.example/after", nil
}
func (f *fakeHydra) EndPerson(_ context.Context, subject string) error {
	f.signedOut = append(f.signedOut, subject)
	return f.endErr
}
func (f *fakeHydra) GetClient(context.Context, string) (*OAuthClient, error) {
	return f.client, f.clientErr
}

func person(groups ...string) Identity {
	var id Identity
	id.ID, id.State = "user-1", "active"
	id.Traits.Username, id.Traits.Email, id.Traits.Name = "asha", "asha@example.org", "Asha"
	id.MetadataPublic.Groups = groups
	id.Credentials = map[string]json.RawMessage{"password": nil, "totp": nil}
	return id
}

func app(groups ...string) OAuthClient {
	md, _ := json.Marshal(map[string]any{"allowed_groups": groups})
	return OAuthClient{ID: "grafana", Name: "Grafana", Metadata: md}
}

func testServer(t *testing.T, k *fakeKratos, h *fakeHydra) *Server {
	t.Helper()
	cfg := Config{PublicURL: "https://auth.example", HookKey: testKey, Links: []Link{{Label: "Home", URL: "https://example.org"}}, AppOrigins: []string{"https://*.example.org"}}
	s, err := newServer(cfg, k, h, &fakeRoles{k: k}, testCatalog, &fakeLog{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func get(s *Server, target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	s.publicHandler().ServeHTTP(w, r)
	return w
}

func TestConsent(t *testing.T) {
	request := func() *ConsentRequest {
		return &ConsentRequest{Challenge: "c1", Subject: "user-1", RequestedScope: []string{"openid", "email"}, Client: app("grafana", "admins")}
	}
	sess := func(aal string, id Identity) *Session { return &Session{ID: "s", Active: true, AAL: aal, Identity: id} }
	other := person("grafana")
	other.ID = "user-2"
	disabled := person("grafana")
	disabled.State = "inactive"
	noTOTP := person("grafana")
	delete(noTOTP.Credentials, "totp")

	tests := []struct {
		name     string
		kratos   fakeKratos
		hydra    fakeHydra
		status   int
		location string
		body     string
		accepted bool
		rejected bool
	}{
		{name: "granted", kratos: fakeKratos{state: sessionOK, session: sess("aal2", person("grafana"))}, hydra: fakeHydra{consent: request()}, status: 303, location: "https://app.example/callback?code=x", accepted: true},
		{name: "no session goes to login", kratos: fakeKratos{state: sessionNone}, hydra: fakeHydra{consent: request()}, status: 303, location: "https://auth.example/self-service/login/browser?return_to=" + url.QueryEscape("https://auth.example/consent?consent_challenge=c1")},
		{name: "second factor not used goes to step-up", kratos: fakeKratos{state: sessionNeedsSecondFactor}, hydra: fakeHydra{consent: request()}, status: 303, location: "https://auth.example/self-service/login/browser?aal=aal2&return_to=" + url.QueryEscape("https://auth.example/consent?consent_challenge=c1")},
		{name: "no second factor enrolled shows setup page", kratos: fakeKratos{state: sessionOK, session: sess("aal1", person("grafana"))}, hydra: fakeHydra{consent: request()}, status: 200, body: "Set up two-step verification"},
		{name: "session without a level is not enough", kratos: fakeKratos{state: sessionOK, session: sess("", person("grafana"))}, hydra: fakeHydra{consent: request()}, status: 200, body: "Set up two-step verification"},
		{name: "unknown level is not enough", kratos: fakeKratos{state: sessionOK, session: sess("aal0", person("grafana"))}, hydra: fakeHydra{consent: request()}, status: 200, body: "Set up two-step verification"},
		{name: "second factor removed after sign-in", kratos: fakeKratos{state: sessionOK, session: sess("aal2", person("grafana")), identity: &noTOTP}, hydra: fakeHydra{consent: request()}, status: 200, body: "Set up two-step verification"},
		{name: "account cannot be read grants nothing", kratos: fakeKratos{state: sessionOK, session: sess("aal2", person("grafana")), identErr: errors.New("boom")}, hydra: fakeHydra{consent: request()}, status: 502},
		{name: "wrong group denied", kratos: fakeKratos{state: sessionOK, session: sess("aal2", person("airflow"))}, hydra: fakeHydra{consent: request()}, status: 403, body: "consent_verifier=denied", rejected: true},
		{name: "no groups denied", kratos: fakeKratos{state: sessionOK, session: sess("aal2", person())}, hydra: fakeHydra{consent: request()}, status: 403, rejected: true},
		{name: "app without allowed groups denies everyone", kratos: fakeKratos{state: sessionOK, session: sess("aal2", person("admins"))}, hydra: fakeHydra{consent: &ConsentRequest{Challenge: "c1", Subject: "user-1", Client: OAuthClient{ID: "x"}}}, status: 403, rejected: true},
		{name: "different account denied", kratos: fakeKratos{state: sessionOK, session: sess("aal2", other)}, hydra: fakeHydra{consent: request()}, status: 403, body: "Signed in as someone else", rejected: true},
		{name: "disabled account denied", kratos: fakeKratos{state: sessionOK, session: sess("aal2", disabled)}, hydra: fakeHydra{consent: request()}, status: 403, rejected: true},
		{name: "unknown challenge", hydra: fakeHydra{consentErr: errChallengeUnknown}, status: 400, body: "expired"},
		{name: "used challenge continues", hydra: fakeHydra{consentDone: "https://app.example/again"}, status: 303, location: "https://app.example/again"},
		{name: "hydra down", hydra: fakeHydra{consentErr: errors.New("boom")}, status: 502},
		{name: "kratos down grants nothing", kratos: fakeKratos{whoamiErr: errors.New("boom")}, hydra: fakeHydra{consent: request()}, status: 502},
		{name: "accept fails", kratos: fakeKratos{state: sessionOK, session: sess("aal2", person("grafana"))}, hydra: fakeHydra{consent: request(), acceptErr: errors.New("boom")}, status: 502, accepted: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			k, h := tc.kratos, tc.hydra
			w := get(testServer(t, &k, &h), "/consent?consent_challenge=c1", &http.Cookie{Name: "ory_kratos_session", Value: "v"})
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d", w.Code, tc.status)
			}
			if got := w.Header().Get("Location"); got != tc.location {
				t.Errorf("location %q, want %q", got, tc.location)
			}
			if tc.body != "" && !strings.Contains(w.Body.String(), tc.body) {
				t.Errorf("body lacks %q", tc.body)
			}
			if (h.accepted != nil) != tc.accepted {
				t.Errorf("accepted = %v, want %v", h.accepted != nil, tc.accepted)
			}
			if (h.rejected != "") != tc.rejected {
				t.Errorf("rejected = %q, want rejected %v", h.rejected, tc.rejected)
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Frame-Options") != "DENY" {
				t.Errorf("security headers missing")
			}
		})
	}
}

func TestConsentClaimsFollowScopes(t *testing.T) {
	k := &fakeKratos{state: sessionOK, session: &Session{ID: "s-9", Active: true, AAL: "aal2", Identity: person("grafana")}}
	h := &fakeHydra{consent: &ConsentRequest{Challenge: "c1", Subject: "user-1", RequestedScope: []string{"openid", "email"}, Client: app("grafana")}}
	get(testServer(t, k, h), "/consent?consent_challenge=c1", &http.Cookie{Name: "ory_kratos_session", Value: "v"})
	if h.accepted == nil {
		t.Fatal("not accepted")
	}
	c := h.accepted.IDToken
	if c["email"] != "asha@example.org" || c["name"] != nil || c["preferred_username"] != nil {
		t.Errorf("claims %v: want email only", c)
	}
	if g, _ := c["groups"].([]string); len(g) != 1 || g[0] != "grafana" {
		t.Errorf("groups %v", c["groups"])
	}
	if h.accepted.AccessToken[sessionClaim] != "s-9" || c[sessionClaim] != nil {
		t.Errorf("session claim: access %v id %v", h.accepted.AccessToken[sessionClaim], c[sessionClaim])
	}
	if k.gotCookies[0] != "ory_kratos_session=v" {
		t.Errorf("cookie forwarded as %q", k.gotCookies[0])
	}
}

func TestConsentWithoutChallenge(t *testing.T) {
	if w := get(testServer(t, &fakeKratos{}, &fakeHydra{}), "/consent"); w.Code != 400 {
		t.Fatalf("status %d", w.Code)
	}
}

func post(s *Server, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "https://auth.example/logout", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.publicHandler().ServeHTTP(w, r)
	return w
}

func TestLogout(t *testing.T) {
	marker := &http.Cookie{Name: logoutCookie, Value: "1"}

	t.Run("plain visit without a session says so", func(t *testing.T) {
		k, h := &fakeKratos{state: sessionNone}, &fakeHydra{}
		w := get(testServer(t, k, h), "/logout")
		if w.Code != 200 || strings.Contains(w.Body.String(), `method="post"`) || !strings.Contains(w.Body.String(), "not signed in") {
			t.Fatalf("status %d body %s", w.Code, w.Body.String())
		}
	})
	t.Run("plain visit asks first", func(t *testing.T) {
		k, h := &fakeKratos{state: sessionOK}, &fakeHydra{}
		w := get(testServer(t, k, h), "/logout")
		if w.Code != 200 || !strings.Contains(w.Body.String(), `method="post"`) || k.ended != 0 {
			t.Fatalf("status %d ended %d", w.Code, k.ended)
		}
	})
	t.Run("plain visit with only a remembered hydra login offers sign-out", func(t *testing.T) {
		k, h := &fakeKratos{state: sessionNone}, &fakeHydra{}
		w := get(testServer(t, k, h), "/logout", &http.Cookie{Name: "ory_hydra_session", Value: "v"})
		if w.Code != 200 || !strings.Contains(w.Body.String(), `method="post"`) {
			t.Fatalf("status %d body %s", w.Code, w.Body.String())
		}
	})
	t.Run("end of a sign-out hydra had nothing to do for drops its cookie", func(t *testing.T) {
		k, h := &fakeKratos{state: sessionNone}, &fakeHydra{}
		w := get(testServer(t, k, h), "/logout", marker, &http.Cookie{Name: "ory_hydra_session", Value: "v"})
		dropped := map[string]bool{}
		for _, c := range w.Result().Cookies() {
			dropped[c.Name] = c.MaxAge < 0
		}
		if w.Code != 200 || !strings.Contains(w.Body.String(), "not signed in") || !dropped["ory_hydra_session"] || !dropped[logoutCookie] {
			t.Fatalf("status %d dropped %v", w.Code, dropped)
		}
	})
	t.Run("own form works in a browser that sends only Origin", func(t *testing.T) {
		k, h := &fakeKratos{}, &fakeHydra{}
		s := testServer(t, k, h)
		w := post(s, url.Values{}, map[string]string{"Origin": "https://auth.example"})
		if w.Code != 303 || k.ended != 1 {
			t.Fatalf("status %d ended %d", w.Code, k.ended)
		}
		// no-referrer would make browsers send "Origin: null" with this form
		if p := get(s, "/logout").Header().Get("Referrer-Policy"); p != "same-origin" {
			t.Fatalf("referrer policy %q", p)
		}
	})
	t.Run("app initiated for the signed-in account goes straight through", func(t *testing.T) {
		k := &fakeKratos{state: sessionOK, session: &Session{Active: true, Identity: person("x")}}
		h := &fakeHydra{logout: &LogoutRequest{RPInitiated: true, Subject: "user-1"}}
		w := get(testServer(t, k, h), "/logout?logout_challenge=l1")
		if w.Code != 303 || k.ended != 1 || h.loggedOut != "l1" {
			t.Fatalf("status %d ended %d loggedOut %q", w.Code, k.ended, h.loggedOut)
		}
	})
	t.Run("app initiated with someone else's token asks first", func(t *testing.T) {
		for _, k := range []*fakeKratos{
			{state: sessionOK, session: &Session{Active: true, Identity: person("x")}},
			{state: sessionNeedsSecondFactor},
		} {
			h := &fakeHydra{logout: &LogoutRequest{RPInitiated: true, Subject: "user-2"}}
			w := get(testServer(t, k, h), "/logout?logout_challenge=l1")
			if w.Code != 200 || k.ended != 0 || h.loggedOut != "" || !strings.Contains(w.Body.String(), `value="l1"`) {
				t.Fatalf("state %v: status %d ended %d loggedOut %q", k.state, w.Code, k.ended, h.loggedOut)
			}
		}
	})
	t.Run("app initiated without a subject asks first", func(t *testing.T) {
		k := &fakeKratos{state: sessionOK, session: &Session{Active: true, Identity: person("x")}}
		h := &fakeHydra{logout: &LogoutRequest{RPInitiated: true}}
		w := get(testServer(t, k, h), "/logout?logout_challenge=l1")
		if w.Code != 200 || k.ended != 0 || h.loggedOut != "" {
			t.Fatalf("status %d ended %d loggedOut %q", w.Code, k.ended, h.loggedOut)
		}
	})
	t.Run("app initiated while kratos is down does nothing", func(t *testing.T) {
		k, h := &fakeKratos{whoamiErr: errors.New("boom")}, &fakeHydra{logout: &LogoutRequest{RPInitiated: true, Subject: "user-1"}}
		w := get(testServer(t, k, h), "/logout?logout_challenge=l1")
		if w.Code != 502 || k.ended != 0 || h.loggedOut != "" {
			t.Fatalf("status %d ended %d loggedOut %q", w.Code, k.ended, h.loggedOut)
		}
	})
	t.Run("app initiated without a session here goes straight through", func(t *testing.T) {
		k, h := &fakeKratos{}, &fakeHydra{logout: &LogoutRequest{RPInitiated: true}}
		w := get(testServer(t, k, h), "/logout?logout_challenge=l1")
		if w.Code != 303 || k.ended != 1 || h.loggedOut != "l1" {
			t.Fatalf("status %d ended %d loggedOut %q", w.Code, k.ended, h.loggedOut)
		}
	})
	t.Run("challenge from elsewhere asks first", func(t *testing.T) {
		k, h := &fakeKratos{}, &fakeHydra{logout: &LogoutRequest{}}
		w := get(testServer(t, k, h), "/logout?logout_challenge=l1")
		if w.Code != 200 || k.ended != 0 || h.loggedOut != "" || !strings.Contains(w.Body.String(), `value="l1"`) {
			t.Fatalf("status %d ended %d loggedOut %q", w.Code, k.ended, h.loggedOut)
		}
	})
	t.Run("challenge after own confirmation goes through", func(t *testing.T) {
		k, h := &fakeKratos{}, &fakeHydra{logout: &LogoutRequest{}}
		w := get(testServer(t, k, h), "/logout?logout_challenge=l1", marker)
		if w.Code != 303 || h.loggedOut != "l1" {
			t.Fatalf("status %d loggedOut %q", w.Code, h.loggedOut)
		}
	})
	t.Run("confirm without challenge ends session and asks hydra", func(t *testing.T) {
		k, h := &fakeKratos{}, &fakeHydra{}
		w := post(testServer(t, k, h), url.Values{}, map[string]string{"Sec-Fetch-Site": "same-origin"})
		if w.Code != 303 || w.Header().Get("Location") != "https://auth.example/oauth2/sessions/logout" || k.ended != 1 {
			t.Fatalf("status %d location %q ended %d", w.Code, w.Header().Get("Location"), k.ended)
		}
		if !strings.Contains(w.Header().Get("Set-Cookie"), logoutCookie+"=1") {
			t.Errorf("marker cookie not set: %q", w.Header().Get("Set-Cookie"))
		}
	})
	t.Run("confirm with challenge finishes", func(t *testing.T) {
		k, h := &fakeKratos{}, &fakeHydra{}
		w := post(testServer(t, k, h), url.Values{"logout_challenge": {"l1"}}, map[string]string{"Sec-Fetch-Site": "same-origin"})
		if w.Code != 303 || h.loggedOut != "l1" || k.ended != 1 {
			t.Fatalf("status %d loggedOut %q", w.Code, h.loggedOut)
		}
	})
	t.Run("used challenge continues or starts over", func(t *testing.T) {
		k, h := &fakeKratos{}, &fakeHydra{logoutDone: "https://auth.example/done"}
		s := testServer(t, k, h)
		if w := get(s, "/logout?logout_challenge=l1"); w.Code != 303 || w.Header().Get("Location") != "https://auth.example/done" {
			t.Fatalf("get: status %d location %q", w.Code, w.Header().Get("Location"))
		}
		w := post(s, url.Values{"logout_challenge": {"l1"}}, map[string]string{"Sec-Fetch-Site": "same-origin"})
		if w.Code != 303 || h.loggedOut != "" || k.ended != 1 || w.Header().Get("Location") != "https://auth.example/oauth2/sessions/logout" {
			t.Fatalf("post: status %d loggedOut %q ended %d", w.Code, h.loggedOut, k.ended)
		}
	})
	t.Run("marker cookie is safe and removed at the end", func(t *testing.T) {
		s := testServer(t, &fakeKratos{}, &fakeHydra{logout: &LogoutRequest{}})
		find := func(w *httptest.ResponseRecorder) *http.Cookie {
			for _, c := range w.Result().Cookies() {
				if c.Name == logoutCookie {
					return c
				}
			}
			t.Fatal("no marker cookie in the answer")
			return nil
		}
		set := find(post(s, url.Values{}, map[string]string{"Sec-Fetch-Site": "same-origin"}))
		if !set.Secure || !set.HttpOnly || set.Path != "/" || set.Domain != "" || set.MaxAge != 120 || set.SameSite != http.SameSiteLaxMode {
			t.Fatalf("marker %+v", set)
		}
		if gone := find(get(s, "/logout?logout_challenge=l1", marker)); gone.MaxAge >= 0 {
			t.Fatalf("marker not removed: %+v", gone)
		}
	})
	t.Run("no session but a cookie is double-checked", func(t *testing.T) {
		cookie := &http.Cookie{Name: "__Host-ory_kratos_session", Value: "v"}
		for _, tc := range []struct {
			k      fakeKratos
			status int
			body   string
		}{
			{fakeKratos{stillErr: errors.New("db down")}, 502, "went wrong"},
			{fakeKratos{stillIn: true}, 200, `method="post"`},
			{fakeKratos{}, 200, "not signed in"},
		} {
			w := get(testServer(t, &tc.k, &fakeHydra{}), "/logout", cookie)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.body) {
				t.Errorf("status %d want %d with %q", w.Code, tc.status, tc.body)
			}
		}
	})
	t.Run("confirm with an expired challenge starts over", func(t *testing.T) {
		k, h := &fakeKratos{}, &fakeHydra{logoutErr: errChallengeUnknown}
		w := post(testServer(t, k, h), url.Values{"logout_challenge": {"old"}}, map[string]string{"Sec-Fetch-Site": "same-origin"})
		if w.Code != 303 || w.Header().Get("Location") != "https://auth.example/oauth2/sessions/logout" || k.ended != 1 || h.loggedOut != "" {
			t.Fatalf("status %d location %q ended %d loggedOut %q", w.Code, w.Header().Get("Location"), k.ended, h.loggedOut)
		}
	})
	t.Run("confirm while kratos fails sets no marker", func(t *testing.T) {
		k, h := &fakeKratos{endErr: errors.New("boom")}, &fakeHydra{}
		w := post(testServer(t, k, h), url.Values{}, map[string]string{"Sec-Fetch-Site": "same-origin"})
		if w.Code != 502 || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("status %d cookie %q", w.Code, w.Header().Get("Set-Cookie"))
		}
	})
	t.Run("cross-site post refused", func(t *testing.T) {
		for _, headers := range []map[string]string{{"Sec-Fetch-Site": "cross-site"}, {"Origin": "https://evil.example"}} {
			k, h := &fakeKratos{}, &fakeHydra{}
			w := post(testServer(t, k, h), url.Values{"logout_challenge": {"l1"}}, headers)
			if w.Code != 403 || k.ended != 0 || h.loggedOut != "" {
				t.Fatalf("%v: status %d ended %d", headers, w.Code, k.ended)
			}
		}
	})
	t.Run("kratos failure does not accept", func(t *testing.T) {
		k, h := &fakeKratos{endErr: errors.New("boom")}, &fakeHydra{logout: &LogoutRequest{RPInitiated: true}}
		w := get(testServer(t, k, h), "/logout?logout_challenge=l1")
		if w.Code != 502 || h.loggedOut != "" {
			t.Fatalf("status %d loggedOut %q", w.Code, h.loggedOut)
		}
	})
}

func hook(s *Server, key, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/hooks/token", strings.NewReader(body))
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	w := httptest.NewRecorder()
	s.hookHandler().ServeHTTP(w, r)
	return w
}

func TestTokenHook(t *testing.T) {
	body := func(grant string) string {
		return `{"session":{"id_token":{"subject":"user-1","id_token_claims":{"sub":"user-1"}},"extra":{"sso_session":"sess-1","groups":["x"]}},"request":{"client_id":"grafana","granted_scopes":["openid","profile"],"grant_types":["` + grant + `"]}}`
	}
	active, grafana := person("grafana"), app("grafana")
	disabled := person("grafana")
	disabled.State = "inactive"
	moved := person("airflow")

	tests := []struct {
		name   string
		key    string
		body   string
		kratos fakeKratos
		hydra  fakeHydra
		status int
	}{
		{name: "refresh allowed", key: testKey, body: body("refresh_token"), kratos: fakeKratos{identity: &active}, hydra: fakeHydra{client: &grafana}, status: 200},
		{name: "code exchange allowed", key: testKey, body: body("authorization_code"), kratos: fakeKratos{identity: &active}, hydra: fakeHydra{client: &grafana}, status: 200},
		{name: "machine grant untouched", key: testKey, body: body("client_credentials"), status: 204},
		{name: "no key", body: body("refresh_token"), status: 401},
		{name: "wrong key", key: strings.Repeat("x", 32), body: body("refresh_token"), status: 401},
		{name: "disabled account", key: testKey, body: body("refresh_token"), kratos: fakeKratos{identity: &disabled}, hydra: fakeHydra{client: &grafana}, status: 403},
		{name: "deleted account", key: testKey, body: body("refresh_token"), kratos: fakeKratos{identErr: errIdentityUnknown}, status: 403},
		{name: "group removed", key: testKey, body: body("refresh_token"), kratos: fakeKratos{identity: &moved}, hydra: fakeHydra{client: &grafana}, status: 403},
		{name: "deleted app", key: testKey, body: body("refresh_token"), kratos: fakeKratos{identity: &active}, hydra: fakeHydra{clientErr: errClientUnknown}, status: 403},
		{name: "signed out", key: testKey, body: body("refresh_token"), kratos: fakeKratos{identity: &active, sessionDead: true}, hydra: fakeHydra{client: &grafana}, status: 403},
		{name: "token from before session binding", key: testKey, body: `{"session":{"id_token":{"subject":"user-1"},"extra":{}},"request":{"client_id":"grafana","grant_types":["refresh_token"]}}`, kratos: fakeKratos{identity: &active}, hydra: fakeHydra{client: &grafana}, status: 403},
		{name: "session lookup fails", key: testKey, body: body("refresh_token"), kratos: fakeKratos{identity: &active, sessionErr: errors.New("boom")}, hydra: fakeHydra{client: &grafana}, status: 502},
		{name: "app lookup fails", key: testKey, body: body("refresh_token"), kratos: fakeKratos{identity: &active}, hydra: fakeHydra{clientErr: errors.New("boom")}, status: 502},
		{name: "no app id", key: testKey, body: `{"session":{"id_token":{"subject":"user-1"},"extra":{"sso_session":"s"}},"request":{"grant_types":["refresh_token"]}}`, kratos: fakeKratos{identity: &active}, hydra: fakeHydra{client: &grafana}, status: 403},
		{name: "kratos down", key: testKey, body: body("refresh_token"), kratos: fakeKratos{identErr: errors.New("boom")}, status: 502},
		{name: "no subject", key: testKey, body: `{"session":{},"request":{"client_id":"grafana","grant_types":["refresh_token"]}}`, status: 403},
		{name: "bad json", key: testKey, body: `{`, status: 400},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			k, h := tc.kratos, tc.hydra
			w := hook(testServer(t, &k, &h), tc.key, tc.body)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d", w.Code, tc.status)
			}
			if tc.status != 200 {
				return
			}
			var out tokenHookResponse
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if out.Session.AccessToken[sessionClaim] != "sess-1" || out.Session.IDToken[sessionClaim] != nil {
				t.Errorf("session claim: access %v id %v", out.Session.AccessToken[sessionClaim], out.Session.IDToken[sessionClaim])
			}
			for _, claims := range []map[string]any{out.Session.IDToken, out.Session.AccessToken} {
				if claims["preferred_username"] != "asha" || claims["name"] != "Asha" || claims["email"] != nil || claims["groups"] == nil {
					t.Errorf("claims %v", claims)
				}
			}
		})
	}
}

func TestTokenHookNeedsTOTP(t *testing.T) {
	removed, grafana := person("grafana"), app("grafana")
	delete(removed.Credentials, "totp")
	body := `{"session":{"id_token":{"subject":"user-1"},"extra":{"sso_session":"s"}},"request":{"client_id":"grafana","grant_types":["refresh_token"]}}`
	if w := hook(testServer(t, &fakeKratos{identity: &removed}, &fakeHydra{client: &grafana}), testKey, body); w.Code != 403 {
		t.Errorf("status %d", w.Code)
	}
}

func TestAssetsAreVersioned(t *testing.T) {
	body := get(testServer(t, &fakeKratos{}, &fakeHydra{}), "/nothing-here").Body.String()
	if !regexp.MustCompile(`style\.css\?v=[0-9a-f]{12}"`).MatchString(body) || !regexp.MustCompile(`theme\.js\?v=[0-9a-f]{12}"`).MatchString(body) {
		t.Error("asset addresses without a version")
	}
}

func TestTokenHookKeepsSid(t *testing.T) {
	active, grafana := person("grafana"), app("grafana")
	for ext, want := range map[string]any{`{"sid":"hydra-1","other":"x"}`: "hydra-1", `{}`: nil, `{"sid":5}`: nil} {
		body := `{"session":{"id_token":{"subject":"user-1","id_token_claims":{"sub":"user-1","ext":` + ext + `}},"extra":{"sso_session":"s"}},"request":{"client_id":"grafana","grant_types":["refresh_token"]}}`
		w := hook(testServer(t, &fakeKratos{identity: &active}, &fakeHydra{client: &grafana}), testKey, body)
		var out tokenHookResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
			t.Fatalf("status %d err %v", w.Code, err)
		}
		if out.Session.IDToken["sid"] != want || out.Session.IDToken["other"] != nil || out.Session.AccessToken["sid"] != nil {
			t.Errorf("ext %s: id token %v access token %v", ext, out.Session.IDToken, out.Session.AccessToken)
		}
	}
}

func TestHookNotOnPublicListener(t *testing.T) {
	s := testServer(t, &fakeKratos{}, &fakeHydra{})
	r := httptest.NewRequest(http.MethodPost, "https://auth.example/hooks/token", strings.NewReader("{}"))
	r.Header.Set("Authorization", "Bearer "+testKey)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	s.publicHandler().ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatalf("status %d, want 404", w.Code)
	}
}

func TestAssets(t *testing.T) {
	s := testServer(t, &fakeKratos{}, &fakeHydra{})
	for path, kind := range map[string]string{"/sso-ui/style.css": "text/css", "/sso-ui/theme.js": "text/javascript"} {
		w := get(s, path)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), kind) || w.Body.Len() == 0 {
			t.Errorf("%s: status %d type %q", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	w := get(s, "/logout")
	if csp := w.Header().Get("Content-Security-Policy"); csp != "default-src 'none'; style-src 'self'; script-src 'self'; img-src data:; form-action 'self' https://*.example.org; frame-ancestors 'none'; base-uri 'none'" {
		t.Errorf("policy changed: %q", csp)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'self' https://*.example.org;") {
		t.Errorf("form-action lacks the app origins: %q", w.Header().Get("Content-Security-Policy"))
	}
	if !strings.Contains(w.Body.String(), "data-theme-toggle") || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Error("theme toggle or script policy missing")
	}
}

func TestPermitted(t *testing.T) {
	cases := []struct {
		person, allowed []string
		want            bool
	}{
		{[]string{"a"}, []string{"a", "b"}, true},
		{[]string{"c", "b"}, []string{"a", "b"}, true},
		{[]string{"c"}, []string{"a"}, false},
		{nil, []string{"a"}, false},
		{[]string{"a"}, nil, false},
		{[]string{""}, []string{""}, false},
	}
	for _, c := range cases {
		if got := permitted(c.person, c.allowed); got != c.want {
			t.Errorf("permitted(%v, %v) = %v", c.person, c.allowed, got)
		}
	}
}

func TestPageEscapes(t *testing.T) {
	k := &fakeKratos{state: sessionOK, session: &Session{Active: true, AAL: "aal2", Identity: person("x")}}
	c := app("grafana")
	c.Name = `<script>alert(1)</script>`
	h := &fakeHydra{consent: &ConsentRequest{Challenge: "c1", Subject: "user-1", Client: c}}
	w := get(testServer(t, k, h), "/consent?consent_challenge=c1")
	if strings.Contains(w.Body.String(), "<script>") {
		t.Fatal("client name not escaped")
	}
}
