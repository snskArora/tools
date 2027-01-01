package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func upstream(t *testing.T, h http.HandlerFunc) (string, *http.Client) {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts.URL, &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func TestWhoami(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   sessionState
		err    bool
	}{
		{"active", 200, `{"id":"s","active":true,"authenticator_assurance_level":"aal2","identity":{"id":"u","state":"active","traits":{"username":"a"},"metadata_public":{"groups":["g"]}}}`, sessionOK, false},
		{"inactive", 200, `{"id":"s","active":false,"identity":{"id":"u"}}`, sessionNone, false},
		{"no session", 401, `{}`, sessionNone, false},
		{"second factor needed", 403, `{"error":{"id":"session_aal2_required"}}`, sessionNeedsSecondFactor, false},
		{"other refusal", 403, `{"error":{"id":"something_else"}}`, sessionNone, true},
		{"server error", 500, ``, sessionNone, true},
		{"null metadata", 200, `{"id":"s","active":true,"authenticator_assurance_level":"aal1","identity":{"id":"u","state":"active","traits":{},"metadata_public":null}}`, sessionOK, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/sessions/whoami" || r.Header.Get("Cookie") != "ory_kratos_session=v" {
					t.Errorf("unexpected request %s cookie %q", r.URL.Path, r.Header.Get("Cookie"))
				}
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
			})
			k := &Kratos{public: base, hc: hc}
			state, _, err := k.Whoami(context.Background(), "ory_kratos_session=v")
			if state != tc.want || (err != nil) != tc.err {
				t.Fatalf("state %v err %v", state, err)
			}
		})
	}
	t.Run("no cookie makes no call", func(t *testing.T) {
		k := &Kratos{public: "http://127.0.0.1:1", hc: http.DefaultClient}
		if state, _, err := k.Whoami(context.Background(), ""); state != sessionNone || err != nil {
			t.Fatalf("state %v err %v", state, err)
		}
	})
}

func TestEndSession(t *testing.T) {
	var calls []string
	base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.RequestURI())
		if r.Header.Get("Cookie") != "c=1" {
			t.Errorf("%s without the browser's cookie", r.URL.Path)
		}
		switch r.URL.Path {
		case "/self-service/logout/browser":
			w.Write([]byte(`{"logout_token":"tok","logout_url":"x"}`))
		case "/self-service/logout":
			w.WriteHeader(http.StatusNoContent)
		}
	})
	k := &Kratos{public: base, hc: hc}
	if err := k.EndSession(context.Background(), "c=1"); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[1] != "/self-service/logout?token=tok" {
		t.Fatalf("calls %v", calls)
	}
}

func TestEndSessionWithoutSession(t *testing.T) {
	base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	if err := (&Kratos{public: base, hc: hc}).EndSession(context.Background(), "c=1"); err != nil {
		t.Fatal(err)
	}
}

func TestHydraConsent(t *testing.T) {
	var gotBody string
	base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Query().Get("consent_challenge") == "ok":
			w.Write([]byte(`{"challenge":"ok","subject":"u","requested_scope":["openid"],"client":{"client_id":"grafana","client_name":"Grafana","metadata":{"allowed_groups":["grafana"]}}}`))
		case r.Method == http.MethodGet && r.URL.Query().Get("consent_challenge") == "used":
			w.WriteHeader(http.StatusGone)
			w.Write([]byte(`{"redirect_to":"https://app.example/x"}`))
		case r.Method == http.MethodGet && r.URL.Query().Get("consent_challenge") == "old":
			w.WriteHeader(http.StatusUnauthorized)
		case r.Method == http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPut && r.URL.Path == "/admin/oauth2/auth/requests/consent/accept":
			b := make([]byte, 4096)
			n, _ := r.Body.Read(b)
			gotBody = string(b[:n])
			w.Write([]byte(`{"redirect_to":"https://auth.example/oauth2/auth?consent_verifier=v"}`))
		}
	})
	h := &Hydra{admin: base, hc: hc}
	ctx := context.Background()

	cr, done, err := h.GetConsent(ctx, "ok")
	if err != nil || done != "" || cr.Subject != "u" || cr.Client.AllowedGroups()[0] != "grafana" {
		t.Fatalf("cr %+v done %q err %v", cr, done, err)
	}
	if _, done, err := h.GetConsent(ctx, "used"); err != nil || done != "https://app.example/x" {
		t.Fatalf("done %q err %v", done, err)
	}
	if _, _, err := h.GetConsent(ctx, "nope"); !errors.Is(err, errChallengeUnknown) {
		t.Fatalf("err %v", err)
	}
	if _, _, err := h.GetConsent(ctx, "old"); !errors.Is(err, errChallengeUnknown) {
		t.Fatalf("an expired challenge (401) must read as unknown, got %v", err)
	}
	to, err := h.AcceptConsent(ctx, cr, claimsFor(person("grafana"), cr.RequestedScope, "s-1", appClaim{"groups", []string{"grafana"}}))
	if err != nil || to == "" {
		t.Fatalf("to %q err %v", to, err)
	}
	want := `{"grant_scope":["openid"],"grant_access_token_audience":[],"remember":false,"session":{"id_token":{"groups":["grafana"]},"access_token":{"groups":["grafana"],"sso_session":"s-1"}}}`
	if gotBody != want {
		t.Fatalf("accept body\n got %s\nwant %s", gotBody, want)
	}
}

func TestAllowedGroupsBadMetadata(t *testing.T) {
	for _, md := range []string{``, `null`, `"x"`, `{"allowed_groups":"admins"}`, `{}`} {
		if g := (OAuthClient{Metadata: []byte(md)}).AllowedGroups(); len(g) != 0 {
			t.Errorf("metadata %q gave %v", md, g)
		}
	}
}

func TestSessionActive(t *testing.T) {
	base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("expand") != "identity" {
			t.Errorf("%s does not ask for the identity", r.URL)
		}
		switch r.URL.Path {
		case "/admin/sessions/live":
			w.Write([]byte(`{"id":"live","active":true,"identity":{"id":"u"}}`))
		case "/admin/sessions/ended":
			w.Write([]byte(`{"id":"ended","active":false,"identity":{"id":"u"}}`))
		case "/admin/sessions/broken":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	k := &Kratos{admin: base, hc: hc}
	ctx := context.Background()
	cases := []struct {
		session, identity string
		want, err         bool
	}{
		{"live", "u", true, false},
		{"live", "someone-else", false, false},
		{"ended", "u", false, false},
		{"gone", "u", false, false},
		{"", "u", false, false},
		{"broken", "u", false, true},
	}
	for _, c := range cases {
		got, err := k.SessionActive(ctx, c.session, c.identity)
		if got != c.want || (err != nil) != c.err {
			t.Errorf("SessionActive(%q, %q) = %v, %v", c.session, c.identity, got, err)
		}
	}
}

func TestUpstreamErrorHidesQuery(t *testing.T) {
	hc := &http.Client{}
	_, _, err := do(context.Background(), hc, call{method: http.MethodGet, base: "http://127.0.0.1:1", path: "/self-service/logout", query: map[string][]string{"token": {"s3cret-token"}}}, http.StatusOK)
	if err == nil {
		t.Fatal("expected a transport error")
	}
	if msg := err.Error(); strings.Contains(msg, "s3cret-token") || strings.Contains(msg, "?") || !strings.Contains(msg, "/self-service/logout") {
		t.Fatalf("error text leaks the query or lost the path: %q", msg)
	}
}

func TestHydraLogoutAndClientStatuses(t *testing.T) {
	base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("logout_challenge")
		switch {
		case r.URL.Path == "/admin/oauth2/auth/requests/logout" && q == "ok":
			w.Write([]byte(`{"subject":"u","rp_initiated":true}`))
		case r.URL.Path == "/admin/oauth2/auth/requests/logout" && q == "used":
			w.WriteHeader(http.StatusGone)
			w.Write([]byte(`{"redirect_to":"https://auth.example/done"}`))
		case r.URL.Path == "/admin/oauth2/auth/requests/logout":
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/admin/oauth2/auth/requests/logout/accept" && r.Method == http.MethodPut && q == "ok":
			w.Write([]byte(`{"redirect_to":"https://auth.example/after"}`))
		case r.URL.Path == "/admin/oauth2/auth/requests/logout/accept":
			w.WriteHeader(http.StatusInternalServerError)
		case r.URL.Path == "/admin/clients/grafana":
			w.Write([]byte(`{"client_id":"grafana","metadata":{"allowed_groups":["grafana"]}}`))
		case r.URL.Path == "/admin/clients/broken":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	h := &Hydra{admin: base, hc: hc}
	ctx := context.Background()

	if lr, done, err := h.GetLogout(ctx, "ok"); err != nil || done != "" || lr.Subject != "u" || !lr.RPInitiated {
		t.Fatalf("lr %+v done %q err %v", lr, done, err)
	}
	if _, done, err := h.GetLogout(ctx, "used"); err != nil || done != "https://auth.example/done" {
		t.Fatalf("done %q err %v", done, err)
	}
	if _, _, err := h.GetLogout(ctx, "nope"); !errors.Is(err, errChallengeUnknown) {
		t.Fatalf("err %v", err)
	}
	if to, err := h.AcceptLogout(ctx, "ok"); err != nil || to != "https://auth.example/after" {
		t.Fatalf("to %q err %v", to, err)
	}
	if _, err := h.AcceptLogout(ctx, "bad"); err == nil {
		t.Fatal("accept must fail on a 500")
	}
	if c, err := h.GetClient(ctx, "grafana"); err != nil || c.AllowedGroups()[0] != "grafana" {
		t.Fatalf("client %+v err %v", c, err)
	}
	if _, err := h.GetClient(ctx, "gone"); !errors.Is(err, errClientUnknown) {
		t.Fatalf("err %v", err)
	}
	if _, err := h.GetClient(ctx, "broken"); err == nil || errors.Is(err, errClientUnknown) {
		t.Fatalf("a 500 must be an error, not 'unknown client': %v", err)
	}
}

func TestGetIdentityStatuses(t *testing.T) {
	base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/identities/u":
			w.Write([]byte(`{"id":"u","state":"inactive","traits":{"username":"a"},"metadata_public":{"groups":["g"]}}`))
		case "/admin/identities/broken":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	k := &Kratos{admin: base, hc: hc}
	ctx := context.Background()
	if id, err := k.GetIdentity(ctx, "u"); err != nil || id.Active() || id.MetadataPublic.Groups[0] != "g" {
		t.Fatalf("id %+v err %v", id, err)
	}
	if _, err := k.GetIdentity(ctx, "gone"); !errors.Is(err, errIdentityUnknown) {
		t.Fatalf("err %v", err)
	}
	if _, err := k.GetIdentity(ctx, "broken"); err == nil || errors.Is(err, errIdentityUnknown) {
		t.Fatalf("a 500 must be an error, not 'unknown identity': %v", err)
	}
}

func TestLoadConfig(t *testing.T) {
	key := strings.Repeat("k", 32)
	good := map[string]string{
		"SSO_PUBLIC_URL":    "https://auth.example/",
		"KRATOS_PUBLIC_URL": "http://kratos-public",
		"KRATOS_ADMIN_URL":  "http://kratos-admin",
		"HYDRA_ADMIN_URL":   "http://hydra-admin:4445",
		"KETO_READ_URL":     "http://keto-read",
		"KETO_WRITE_URL":    "http://keto-write",
		"SSO_ROLES_DIR":     "/roles",
		"SSO_DB_URL":        "postgres://sso_ui@db/sso_ui",
		"TOKEN_HOOK_KEY":    key,
		"SSO_LINKS":         "Home=https://example.org, Notes=https://notes.example.org",
		"SSO_APP_ORIGINS":   "https://*.example.org https://app.example.net",
	}
	set := func(t *testing.T, over map[string]string) {
		for _, k := range []string{"SSO_PUBLIC_URL", "KRATOS_PUBLIC_URL", "KRATOS_ADMIN_URL", "HYDRA_ADMIN_URL", "KETO_READ_URL", "KETO_WRITE_URL", "SSO_ROLES_DIR", "SSO_DB_URL", "SSO_DB_URL_FILE", "TOKEN_HOOK_KEY", "TOKEN_HOOK_KEY_FILE", "SSO_LINKS", "SSO_APP_ORIGINS", "LOOKUP_CLIENT", "LOOKUP_KEY", "LOOKUP_KEY_FILE", "SSO_LISTEN", "SSO_HOOK_LISTEN"} {
			t.Setenv(k, "")
		}
		for k, v := range good {
			t.Setenv(k, v)
		}
		for k, v := range over {
			t.Setenv(k, v)
		}
	}

	t.Run("valid", func(t *testing.T) {
		set(t, nil)
		c, err := loadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if c.PublicURL != "https://auth.example" || c.Listen != ":3000" || c.HookListen != ":3001" || len(c.Links) != 2 || c.HookKey != key || len(c.AppOrigins) != 2 {
			t.Fatalf("config %+v", c)
		}
	})
	t.Run("key from file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "key")
		if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		set(t, map[string]string{"TOKEN_HOOK_KEY": "", "TOKEN_HOOK_KEY_FILE": path})
		if c, err := loadConfig(); err != nil || c.HookKey != key {
			t.Fatalf("key %q err %v", c.HookKey, err)
		}
	})
	bad := map[string]map[string]string{
		"public url must be https":         {"SSO_PUBLIC_URL": "http://auth.example"},
		"public url must be absolute":      {"SSO_PUBLIC_URL": "auth.example"},
		"public url without query":         {"SSO_PUBLIC_URL": "https://auth.example/?x=1"},
		"public url without userinfo":      {"SSO_PUBLIC_URL": "https://u:p@auth.example"},
		"missing kratos admin url":         {"KRATOS_ADMIN_URL": ""},
		"hydra url with odd scheme":        {"HYDRA_ADMIN_URL": "ftp://hydra-admin"},
		"missing keto url":                 {"KETO_WRITE_URL": ""},
		"missing role folder":              {"SSO_ROLES_DIR": ""},
		"missing database":                 {"SSO_DB_URL": ""},
		"short hook key":                   {"TOKEN_HOOK_KEY": "short"},
		"missing hook key":                 {"TOKEN_HOOK_KEY": ""},
		"unreadable hook key file":         {"TOKEN_HOOK_KEY": "", "TOKEN_HOOK_KEY_FILE": "/nonexistent/key"},
		"link without https":               {"SSO_LINKS": "Home=http://example.org"},
		"link without label":               {"SSO_LINKS": "=https://example.org"},
		"app origin that adds a directive": {"SSO_APP_ORIGINS": "https://app.example;script-src"},
		"lookup without a key":             {"LOOKUP_CLIENT": "koshpal"},
		"lookup with a short key":          {"LOOKUP_CLIENT": "koshpal", "LOOKUP_KEY": "short"},
		"lookup sharing the hook key":      {"LOOKUP_CLIENT": "koshpal", "LOOKUP_KEY": key},
		"link that is javascript":          {"SSO_LINKS": "X=javascript:alert(1)"},
	}
	for name, over := range bad {
		t.Run(name, func(t *testing.T) {
			set(t, over)
			if _, err := loadConfig(); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestRejectConsent(t *testing.T) {
	var got string
	status := http.StatusOK
	base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 1024)
		n, _ := r.Body.Read(b)
		got = r.Method + " " + r.URL.RequestURI() + " " + string(b[:n])
		w.WriteHeader(status)
		w.Write([]byte(`{"redirect_to":"https://app.example/denied"}`))
	})
	h := &Hydra{admin: base, hc: hc}
	to, err := h.RejectConsent(context.Background(), "c1", "no")
	want := `PUT /admin/oauth2/auth/requests/consent/reject?consent_challenge=c1 {"error":"access_denied","error_description":"no","status_code":403}`
	if err != nil || to != "https://app.example/denied" || got != want {
		t.Fatalf("to %q err %v\n got %s\nwant %s", to, err, got, want)
	}
	status = http.StatusInternalServerError
	if _, err := h.RejectConsent(context.Background(), "c1", "no"); err == nil {
		t.Fatal("a 500 must be an error")
	}
}

func TestConsentAndLogoutRequestChecks(t *testing.T) {
	past, future := time.Now().Add(-time.Minute).Format(time.RFC3339), time.Now().Add(time.Hour).Format(time.RFC3339)
	bodies := map[string]string{
		"nosubject": `{"challenge":"x","client":{"client_id":"a"}}`,
		"noclient":  `{"challenge":"x","subject":"u"}`,
		"old":       `{"subject":"u","expires_at":"` + past + `"}`,
		"fresh":     `{"subject":"u","expires_at":"` + future + `"}`,
		"never":     `{"subject":"u","expires_at":null}`,
	}
	base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		c := r.URL.Query().Get("consent_challenge") + r.URL.Query().Get("logout_challenge")
		if c == "unauthorized" {
			w.WriteHeader(http.StatusUnauthorized)
		}
		w.Write([]byte(bodies[c]))
	})
	h := &Hydra{admin: base, hc: hc}
	ctx := context.Background()
	for _, c := range []string{"nosubject", "noclient"} {
		if _, _, err := h.GetConsent(ctx, c); err == nil {
			t.Errorf("%s: expected an error", c)
		}
	}
	for c, expired := range map[string]bool{"old": true, "unauthorized": true, "fresh": false, "never": false} {
		if _, _, err := h.GetLogout(ctx, c); errors.Is(err, errChallengeUnknown) != expired || (!expired && err != nil) {
			t.Errorf("%s: err %v", c, err)
		}
	}
}

func TestStillSignedIn(t *testing.T) {
	for status, want := range map[int]struct{ in, err bool }{200: {true, false}, 401: {false, false}, 500: {false, true}} {
		base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) })
		in, err := (&Kratos{public: base, hc: hc}).StillSignedIn(context.Background(), "c=1")
		if in != want.in || (err != nil) != want.err {
			t.Errorf("status %d: %v %v", status, in, err)
		}
	}
}
