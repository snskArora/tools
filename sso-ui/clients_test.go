package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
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
	to, err := h.AcceptConsent(ctx, cr, claimsFor(person("grafana"), cr.RequestedScope, "s-1"))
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
