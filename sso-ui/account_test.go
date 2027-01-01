package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

type fakeGitHub []string

func (f fakeGitHub) VerifiedEmails(context.Context, string) ([]string, error) { return f, nil }

func fresh(id Identity) *Session {
	return &Session{ID: "s", Active: true, AAL: "aal2", Identity: id, sessionDetails: sessionDetails{AuthenticatedAt: time.Now()}}
}

func send(t *testing.T, k *fakeKratos, method, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	s := testServer(t, k, &fakeHydra{})
	s.github = fakeGitHub{"asha@example.org", "work@example.org"}
	r := httptest.NewRequest(method, "https://auth.example"+target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	s.publicHandler().ServeHTTP(w, r)
	return w
}

func (f *fakeKratos) did() string {
	var all []string
	for _, c := range f.changes {
		all = append(all, c.what)
	}
	return strings.Join(all, "; ")
}

func (c madeChange) value(path string) any {
	for _, op := range c.ops {
		if op.Path == path {
			return op.Value
		}
	}
	return nil
}

func ptr(s string) *string { return &s }

// signedUp is somebody who came through an invite: unverified email, GitHub linked or not.
func signedUp(github bool, groups ...string) Identity {
	i := person(groups...)
	i.MetadataPublic.EmailVerified = ptr("")
	if github {
		i.Credentials["oidc"] = json.RawMessage(`{"identifiers":["github:42"]}`)
	}
	return i
}

func placeholder(secret string, expires time.Time) *Identity {
	i := &Identity{ID: testFlow, State: "inactive"}
	i.Traits.Username, i.Traits.Email = invitePrefix+"abc", invitePrefix+"abc"+inviteMailDomain
	i.MetadataPublic.EmailVerified = ptr("")
	i.MetadataAdmin.Invite = &Invite{Hash: inviteHash(secret), Expires: expires, By: "asha"}
	return i
}

func TestUsernameRules(t *testing.T) {
	for name, ok := range map[string]bool{"ravi": true, "ravi.k-1": true, "ad": false, "admin": false, "root": false, "sunny": false, "sunny2": false, "invite-x": false, "Ravi": false, "-ravi": false, "administrator": true, strings.Repeat("a", 33): false} {
		if (usernameProblem(name) == "") != ok {
			t.Errorf("%q allowed: %v", name, !ok)
		}
	}
	for mail, ok := range map[string]bool{"a@example.org": true, "A <a@example.org>": false, "a@localhost": false, "a@INVITE.invalid": false, "a b@example.org": false, "": false} {
		if validEmail(mail) != ok {
			t.Errorf("%q valid: %v", mail, !ok)
		}
	}
}

func TestEmailReachesAppsOnlyWhenVerified(t *testing.T) {
	for _, tc := range []struct {
		name   string
		marker *string
		want   bool
	}{{"created by the admin", nil, true}, {"signed up", ptr(""), false}, {"verified", ptr("asha@example.org"), true}, {"verified another address", ptr("old@example.org"), false}} {
		i := person("grafana")
		i.MetadataPublic.EmailVerified = tc.marker
		if _, got := claimsFor(i, []string{"email"}, "s", appClaim{"role", "x"}).IDToken["email"]; got != tc.want {
			t.Errorf("%s: email in token = %v", tc.name, got)
		}
		h := &fakeHydra{consent: &ConsentRequest{Challenge: "c", Subject: "user-1", RequestedScope: []string{"email"}, Client: app("grafana")}}
		w := get(testServer(t, &fakeKratos{state: sessionOK, session: fresh(i)}, h), "/consent?consent_challenge=c")
		if (h.accepted != nil) != tc.want || (!tc.want && !strings.Contains(w.Body.String(), "Verify your email first")) {
			t.Errorf("%s: consent %d", tc.name, w.Code)
		}
	}
}

func TestInvitesNeedPermission(t *testing.T) {
	old := fresh(person("admins"))
	old.AuthenticatedAt = time.Now().Add(-time.Hour)
	noCode := fresh(person("admins"))
	noCode.AAL = "aal1"
	gone := person("admins")
	gone.MetadataPublic.Groups = nil
	for _, tc := range []struct {
		name   string
		k      *fakeKratos
		status int
	}{
		{"admin", &fakeKratos{state: sessionOK, session: fresh(person("admins"))}, 200},
		{"other groups", &fakeKratos{state: sessionOK, session: fresh(person("grafana", "airflow"))}, 403},
		{"groups are read again", &fakeKratos{state: sessionOK, session: fresh(person("admins")), identity: &gone}, 403},
		{"no code used", &fakeKratos{state: sessionOK, session: noCode}, 403},
		{"old sign-in", &fakeKratos{state: sessionOK, session: old}, 303},
		{"signed out", &fakeKratos{}, 303},
	} {
		w := send(t, tc.k, http.MethodPost, "/invites", nil)
		if w.Code != tc.status || (len(tc.k.changes) > 0) != (tc.status == 200) {
			t.Errorf("%s: %d, did %q", tc.name, w.Code, tc.k.did())
		}
		if tc.name == "old sign-in" && !strings.Contains(w.Header().Get("Location"), "refresh=true") {
			t.Error("old sign-in is not asked again")
		}
	}
}

func TestInviteLinkWorksOnce(t *testing.T) {
	expired := *placeholder("x", time.Now().Add(-time.Minute))
	expired.ID = "00000000-0000-4000-8000-000000000009"
	k := &fakeKratos{state: sessionOK, session: fresh(person("admins")), list: []Identity{expired, person("grafana")}}
	body := send(t, k, http.MethodPost, "/invites", nil).Body.String()
	if k.did() != "delete "+expired.ID+"; create" {
		t.Errorf("did %q", k.did())
	}
	_, code, _ := strings.Cut(body, "/signup?invite=")
	code, _, _ = strings.Cut(code, "<")
	raw, _ := json.Marshal(k.created)
	_, secret, _ := strings.Cut(code, ".")
	if len(secret) != 43 || strings.Contains(string(raw), secret) || !strings.Contains(string(raw), inviteHash(secret)) || !strings.Contains(string(raw), `"state":"inactive"`) {
		t.Fatalf("code %q stored as %s", code, raw)
	}
	var made Identity
	if err := json.Unmarshal(raw, &made); err != nil {
		t.Fatal(err)
	}
	made.ID = testFlow
	if left := time.Until(made.MetadataAdmin.Invite.Expires); left > 24*time.Hour || left < 24*time.Hour-time.Minute || !made.openInvite() || made.EmailVerified() {
		t.Errorf("invite %+v", made)
	}

	form := url.Values{"invite": {code}, "username": {"ravi"}, "email": {"ravi@example.org"}}
	k = &fakeKratos{identity: &made}
	wants(t, send(t, k, http.MethodGet, "/signup?invite="+code, nil).Body.String(), `name="username"`, `name="email"`, code)
	if len(k.changes) != 0 {
		t.Error("opening the link changed something")
	}
	w := send(t, k, http.MethodPost, "/signup", form)
	if w.Code != 303 || w.Header().Get("Location") != "https://auth.example/self-service/recovery?token=t" || k.did() != "patch "+testFlow+"; link "+testFlow {
		t.Fatalf("sign-up %d %q", w.Code, k.did())
	}
	if c := k.changes[0]; c.value("/traits/username") != "ravi" || c.value("/state") != "active" {
		t.Errorf("patch %+v", c)
	}

	refused := func(name string, i *Identity, code string) {
		t.Helper()
		k := &fakeKratos{identity: i}
		f := url.Values{"invite": {code}, "username": {"ravi"}, "email": {"ravi@example.org"}}
		if w := send(t, k, http.MethodPost, "/signup", f); w.Code != 404 || len(k.changes) != 0 {
			t.Errorf("%s: %d, did %q", name, w.Code, k.did())
		}
	}
	good := testFlow + ".secret"
	refused("wrong secret", placeholder("secret", time.Now().Add(time.Hour)), testFlow+".other")
	refused("no secret", placeholder("", time.Now().Add(time.Hour)), testFlow+".")
	refused("expired", placeholder("secret", time.Now().Add(-time.Second)), good)
	done := placeholder("secret", time.Now().Add(time.Hour))
	done.State, done.Traits.Username = "active", "ravi"
	done.Credentials = map[string]json.RawMessage{"totp": nil}
	refused("finished", done, good)
	disabled := placeholder("secret", time.Now().Add(time.Hour))
	disabled.Traits.Username = "ravi"
	refused("disabled by the admin", disabled, good)
	normal := person("admins")
	normal.ID = testFlow
	refused("an account that was never an invite", &normal, good)

	half := placeholder("secret", time.Now().Add(time.Hour))
	half.State, half.Traits.Username = "active", "ravi"
	k = &fakeKratos{identity: half}
	if w := send(t, k, http.MethodPost, "/signup", url.Values{"invite": {good}, "username": {"other"}}); w.Code != 303 || k.did() != "link "+testFlow {
		t.Errorf("halfway: %d %q", w.Code, k.did())
	}
}

func TestSignupMistakes(t *testing.T) {
	code := testFlow + ".secret"
	for _, tc := range []struct {
		user, email, want string
		err               error
	}{
		{"sunny-x", "r@example.org", "reserved", nil},
		{"ravi", "nope", "email address", nil},
		{"ravi", "r@example.org", "taken", errTaken},
		{"ravi", "r@example.org", "not accepted", errRejected},
	} {
		k := &fakeKratos{identity: placeholder("secret", time.Now().Add(time.Hour)), patchErr: tc.err}
		w := send(t, k, http.MethodPost, "/signup", url.Values{"invite": {code}, "username": {tc.user}, "email": {tc.email}})
		if w.Code != 422 || strings.Contains(k.did(), "link") {
			t.Errorf("%s: %d %q", tc.want, w.Code, k.did())
		}
		wants(t, w.Body.String(), tc.want, `value="`+tc.user+`"`)
	}
	k := &fakeKratos{state: sessionOK, session: fresh(person()), identity: placeholder("secret", time.Now().Add(time.Hour))}
	if w := send(t, k, http.MethodGet, "/signup?invite="+code, nil); w.Code != 409 {
		t.Errorf("signed in already: %d", w.Code)
	}
}

func TestCancelTouchesOnlyInvites(t *testing.T) {
	real := person("grafana")
	real.ID = testFlow
	for want, i := range map[string]*Identity{"": &real, "delete " + testFlow: placeholder("s", time.Now())} {
		k := &fakeKratos{state: sessionOK, session: fresh(person("admins"))}
		k.identity = i
		// The inviter is read as user-1; the fake serves the session's account for it.
		k2 := &inviteKratos{fakeKratos: k}
		s := testServer(t, k, &fakeHydra{})
		s.kratos = k2
		r := httptest.NewRequest(http.MethodPost, "https://auth.example/invites/cancel", strings.NewReader("id="+testFlow))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		w := httptest.NewRecorder()
		s.publicHandler().ServeHTTP(w, r)
		if w.Code != 303 || k.did() != want {
			t.Errorf("%d did %q, want %q", w.Code, k.did(), want)
		}
	}
}

type inviteKratos struct{ *fakeKratos }

func (f *inviteKratos) GetIdentity(ctx context.Context, id string) (*Identity, error) {
	if id == "user-1" {
		return &f.session.Identity, nil
	}
	return f.fakeKratos.GetIdentity(ctx, id)
}

func TestChangeUsername(t *testing.T) {
	k := &fakeKratos{state: sessionOK, session: fresh(person("grafana"))}
	w := send(t, k, http.MethodPost, "/account/username", url.Values{"username": {"asha2"}})
	if w.Code != 303 || len(k.changes) != 1 || k.changes[0].value("/traits/username") != "asha2" || len(k.changes[0].value("/metadata_public/groups").([]string)) != 0 {
		t.Errorf("%d %+v", w.Code, k.changes)
	}
	raw, _ := json.Marshal(k.changes[0].ops)
	if !strings.Contains(string(raw), `"path":"/metadata_public/groups","value":[]`) {
		t.Errorf("groups are not cleared on the wire: %s", raw)
	}
	for _, name := range []string{"root", "asha"} {
		k := &fakeKratos{state: sessionOK, session: fresh(person("grafana"))}
		if w := send(t, k, http.MethodPost, "/account/username", url.Values{"username": {name}}); w.Code != 422 || len(k.changes) != 0 {
			t.Errorf("%s: %d %q", name, w.Code, k.did())
		}
	}
}

func TestChangeEmail(t *testing.T) {
	k := &fakeKratos{state: sessionOK, session: fresh(signedUp(true, "grafana"))}
	w := send(t, k, http.MethodPost, "/account/email", url.Values{"email": {"new@example.org"}})
	if w.Code != 303 || k.did() != "unlink user-1 github:42; patch user-1" || k.changes[1].value("/metadata_public/email_verified") != "" {
		t.Errorf("%d %q", w.Code, k.did())
	}
	raw, _ := json.Marshal(k.changes[1].ops)
	if !strings.Contains(string(raw), `"path":"/metadata_public/email_verified","value":""`) {
		t.Errorf("the marker is not cleared on the wire: %s", raw)
	}
	k = &fakeKratos{state: sessionOK, session: fresh(signedUp(true)), unlinkErr: errLastFactor}
	if w := send(t, k, http.MethodPost, "/account/email", url.Values{"email": {"new@example.org"}}); w.Code != 422 || strings.Contains(k.did(), "patch") {
		t.Errorf("without password: %d %q", w.Code, k.did())
	}
}

func TestEmailFromGitHub(t *testing.T) {
	owner := person()
	owner.ID, owner.Traits.Email = "user-9", "WORK@example.org"
	squatter := owner
	squatter.MetadataPublic.EmailVerified = ptr("")
	for _, tc := range []struct {
		name, email string
		list        []Identity
		status      int
	}{
		{"chosen", "work@example.org", nil, 303},
		{"unverified claim does not block", "work@example.org", []Identity{squatter}, 303},
		{"used by another account", "work@example.org", []Identity{owner}, 422},
		{"not from github", "evil@example.org", nil, 422},
	} {
		k := &fakeKratos{state: sessionOK, session: fresh(signedUp(true)), list: tc.list}
		w := send(t, k, http.MethodPost, "/account/email/github", url.Values{"email": {tc.email}})
		if w.Code != tc.status || (len(k.changes) == 1) != (tc.status == 303) {
			t.Errorf("%s: %d %q", tc.name, w.Code, k.did())
		}
		if tc.status == 303 {
			c := k.changes[0]
			if c.value("/metadata_public/email_verified") != tc.email || c.value("/traits/email") != tc.email || c.value("/metadata_admin").(adminData).EmailFrom != "github:42" {
				t.Errorf("%s: %+v", tc.name, c)
			}
		}
	}
	k := &fakeKratos{state: sessionOK, session: fresh(signedUp(true))}
	wants(t, send(t, k, http.MethodGet, "/account/email", nil).Body.String(), "asha@example.org", "work@example.org", "Unlink GitHub instead", "without choosing unlinks GitHub")
}

func TestLeavingTheChoiceUnlinksGitHub(t *testing.T) {
	k := &fakeKratos{state: sessionOK, session: fresh(signedUp(true, "grafana"))}
	wants(t, send(t, k, http.MethodGet, "/", nil).Body.String(), "GitHub was unlinked", "not verified yet")
	if k.did() != "unlink user-1 github:42" {
		t.Errorf("did %q", k.did())
	}
	settled := signedUp(true, "grafana")
	settled.MetadataPublic.EmailVerified = ptr("asha@example.org")
	settled.MetadataAdmin.EmailFrom = "github:42"
	admins := person("grafana")
	admins.Credentials["oidc"] = json.RawMessage(`{"identifiers":["github:7"]}`)
	for _, i := range []Identity{settled, admins} {
		k := &fakeKratos{state: sessionOK, session: fresh(i)}
		send(t, k, http.MethodGet, "/", nil)
		if len(k.changes) != 0 {
			t.Errorf("settled account changed: %q", k.did())
		}
	}
	used := signedUp(false)
	used.MetadataAdmin.Invite = &Invite{Hash: "h"}
	k = &fakeKratos{state: sessionOK, session: fresh(used)}
	wants(t, send(t, k, http.MethodGet, "/", nil).Body.String(), "You have no roles yet")
	if len(k.changes) != 1 || k.changes[0].value("/metadata_admin").(adminData).Invite != nil {
		t.Errorf("spent invite stays: %q", k.did())
	}
}

func TestLinkedGitHubLeadsToTheChoice(t *testing.T) {
	k := &fakeKratos{state: sessionOK, session: fresh(signedUp(true)), flow: flowOf(t, "", `null`, csrfNode, `{"type":"input","group":"oidc","attributes":{"name":"unlink","type":"submit","value":"github"}}`)}
	if w := send(t, k, http.MethodGet, "/settings?flow="+testFlow, nil); w.Header().Get("Location") != "https://auth.example/account/email" {
		t.Errorf("%d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestAccountClient(t *testing.T) {
	var seen []string
	base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Method+" "+r.URL.RequestURI()+" "+string(b))
		switch {
		case r.URL.Path == "/user/emails":
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(401)
				return
			}
			io.WriteString(w, `[{"email":"a@example.org","verified":true},{"email":"b@example.org","verified":false}]`)
		case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/taken"):
			w.WriteHeader(409)
		case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/bad"):
			w.WriteHeader(400)
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/last/credentials/oidc"):
			w.WriteHeader(400)
		case r.Method == http.MethodDelete:
			w.WriteHeader(204)
		case r.URL.Path == "/admin/recovery/link":
			io.WriteString(w, `{"recovery_link":"L"}`)
		case r.Method == http.MethodPost:
			w.WriteHeader(201)
			io.WriteString(w, `{"id":"`+testFlow+`"}`)
		case r.URL.Query().Get("include_credential") == "oidc":
			io.WriteString(w, `{"credentials":{"oidc":{"config":{"providers":[{"provider":"github","initial_access_token":"tok"}]}}}}`)
		case r.URL.Path == "/admin/identities":
			io.WriteString(w, `[{"id":"a","metadata_public":null,"metadata_admin":null}]`)
		default:
			io.WriteString(w, `{}`)
		}
	})
	k, ctx := &Kratos{public: base, admin: base, hc: hc}, t.Context()
	for id, want := range map[string]error{"ok": nil, "taken": errTaken, "bad": errRejected} {
		if err := k.PatchIdentity(ctx, id, patchOp{Op: "add", Path: "/x", Value: ""}); !errors.Is(err, want) {
			t.Errorf("patch %s: %v", id, err)
		}
	}
	if !slices.Contains(seen, `PATCH /admin/identities/ok [{"op":"add","path":"/x","value":""}]`) {
		t.Errorf("patch on the wire: %q", seen)
	}
	if err := k.UnlinkGitHub(ctx, "last", "github:42"); !errors.Is(err, errLastFactor) {
		t.Error(err)
	}
	if err := k.UnlinkGitHub(ctx, "x", "github:42"); err != nil || !slices.Contains(seen, "DELETE /admin/identities/x/credentials/oidc?identifier=github%3A42 ") {
		t.Errorf("%v %q", err, seen)
	}
	if id, err := k.CreateIdentity(ctx, map[string]string{}); err != nil || id != testFlow {
		t.Error(id, err)
	}
	if l, err := k.SignInLink(ctx, "x"); err != nil || l != "L" {
		t.Error(l, err)
	}
	if list, err := k.ListIdentities(ctx); err != nil || len(list) != 1 {
		t.Error(list, err)
	}
	if err := k.DeleteIdentity(ctx, "x"); err != nil {
		t.Error(err)
	}
	token, err := k.GitHubToken(ctx, "x")
	if err != nil || token != "tok" {
		t.Error(token, err)
	}
	g := &GitHub{base: base, hc: hc}
	if mails, err := g.VerifiedEmails(ctx, token); err != nil || !slices.Equal(mails, []string{"a@example.org"}) {
		t.Error(mails, err)
	}
	for _, bad := range []string{"", "revoked"} {
		if _, err := g.VerifiedEmails(ctx, bad); !errors.Is(err, errGitHubToken) {
			t.Errorf("token %q: %v", bad, err)
		}
	}
}
