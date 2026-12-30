package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	lookupTestKey = "lookup-key-lookup-key-lookup-key"
	lookupTestSub = "11111111-2222-3333-4444-555555555555"
)

func TestLookup(t *testing.T) {
	allowed, other, disabled := person("koshpal"), person("logs"), person("koshpal")
	disabled.State = "inactive"
	kosh := app("koshpal", "admins")
	boom := errors.New("boom")
	ok := fakeHydra{client: &kosh}

	tests := []struct {
		name   string
		key    string
		query  string
		kratos fakeKratos
		hydra  fakeHydra
		status int
		body   string
	}{
		{"allowed", lookupTestKey, "username=asha", fakeKratos{identity: &allowed}, ok, 200, `{"sub":"user-1","username":"asha","active":true,"allowed":true}`},
		{"username in capitals", lookupTestKey, "username=Asha", fakeKratos{identity: &allowed}, ok, 200, `"allowed":true`},
		{"no group for the app", lookupTestKey, "username=asha", fakeKratos{identity: &other}, ok, 200, `"active":true,"allowed":false`},
		{"disabled", lookupTestKey, "username=asha", fakeKratos{identity: &disabled}, ok, 200, `"active":false,"allowed":false`},
		{"unknown", lookupTestKey, "username=asha", fakeKratos{identErr: errIdentityUnknown}, ok, 404, `{"error":"not_found"}`},
		{"kratos down", lookupTestKey, "username=asha", fakeKratos{identErr: boom}, ok, 502, `{"error":"unavailable"}`},
		{"hydra down", lookupTestKey, "username=asha", fakeKratos{identity: &allowed}, fakeHydra{clientErr: boom}, 502, `{"error":"unavailable"}`},
		{"app not registered", lookupTestKey, "username=asha", fakeKratos{identity: &allowed}, fakeHydra{clientErr: errClientUnknown}, 502, `{"error":"unavailable"}`},
		{"no key", "", "username=asha", fakeKratos{identity: &allowed}, ok, 401, `unauthorized`},
		{"wrong key", strings.Repeat("x", 32), "username=asha", fakeKratos{identity: &allowed}, ok, 401, `unauthorized`},
		{"token hook key", testKey, "username=asha", fakeKratos{identity: &allowed}, ok, 401, `unauthorized`},
		{"nothing asked", lookupTestKey, "", fakeKratos{identity: &allowed}, ok, 400, `give either`},
		{"both asked", lookupTestKey, "username=asha&sub=" + lookupTestSub, fakeKratos{identity: &allowed}, ok, 400, `give either`},
		{"wildcard", lookupTestKey, "username=*", fakeKratos{identity: &allowed}, ok, 400, `give either`},
		{"email as username", lookupTestKey, "username=asha@example.org", fakeKratos{identity: &allowed}, ok, 400, `give either`},
		{"sub that is a path", lookupTestKey, "sub=../identities", fakeKratos{identity: &allowed}, ok, 400, `give either`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := testServer(t, &tc.kratos, &tc.hydra)
			s.cfg.LookupKey, s.cfg.LookupClient = lookupTestKey, "koshpal"
			r := httptest.NewRequest(http.MethodGet, "/lookup?"+tc.query, nil)
			if tc.key != "" {
				r.Header.Set("Authorization", "Bearer "+tc.key)
			}
			w := httptest.NewRecorder()
			s.lookupHandler().ServeHTTP(w, r)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.body) {
				t.Fatalf("status %d body %s, want %d with %s", w.Code, w.Body.String(), tc.status, tc.body)
			}
			if strings.Contains(w.Body.String(), "example.org") {
				t.Fatalf("email in the answer: %s", w.Body.String())
			}
		})
	}
}

func TestLookupStaysOffTheOtherListeners(t *testing.T) {
	s := testServer(t, &fakeKratos{}, &fakeHydra{})
	s.cfg.LookupKey = lookupTestKey
	for name, h := range map[string]http.Handler{"public": s.publicHandler(), "hook": s.hookHandler()} {
		r := httptest.NewRequest(http.MethodGet, "/lookup?username=asha", nil)
		r.Header.Set("Authorization", "Bearer "+lookupTestKey)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 404 {
			t.Errorf("%s listener: status %d", name, w.Code)
		}
	}
	// Without a configured key nothing opens, not even an empty one.
	s.cfg.LookupKey = ""
	r := httptest.NewRequest(http.MethodGet, "/lookup?username=asha", nil)
	r.Header.Set("Authorization", "Bearer ")
	w := httptest.NewRecorder()
	s.lookupHandler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Errorf("empty key: status %d", w.Code)
	}
}

func TestLookupBySub(t *testing.T) {
	base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/identities/"+lookupTestSub {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write([]byte(`{"id":"` + lookupTestSub + `","state":"active","traits":{"username":"asha","email":"asha@example.org"},"metadata_public":{"groups":["koshpal"]}}`))
	})
	kosh := app("koshpal")
	s := testServer(t, &fakeKratos{}, &fakeHydra{client: &kosh})
	s.kratos = &Kratos{admin: base, hc: hc}
	s.cfg.LookupKey, s.cfg.LookupClient = lookupTestKey, "koshpal"
	for sub, status := range map[string]int{lookupTestSub: 200, "99999999-2222-3333-4444-555555555555": 404} {
		r := httptest.NewRequest(http.MethodGet, "/lookup?sub="+sub, nil)
		r.Header.Set("Authorization", "Bearer "+lookupTestKey)
		w := httptest.NewRecorder()
		s.lookupHandler().ServeHTTP(w, r)
		if w.Code != status {
			t.Errorf("%s: status %d", sub, w.Code)
		}
	}
}

func TestFindByUsername(t *testing.T) {
	bodies := map[string]string{
		"asha":  `[{"id":"a","traits":{"username":"someone-else"}},{"id":"b","traits":{"username":"asha"}}]`,
		"other": `[{"id":"a","traits":{"username":"someone-else"}}]`,
		"none":  `[]`,
		"null":  `null`,
	}
	base, hc := upstream(t, func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("credentials_identifier")
		if r.URL.Path != "/admin/identities" || name == "" {
			t.Errorf("would list everybody: %s", r.URL)
		}
		if name == "down" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Write([]byte(bodies[name]))
	})
	k := &Kratos{admin: base, hc: hc}
	if id, err := k.FindByUsername(context.Background(), "asha"); err != nil || id.ID != "b" {
		t.Fatalf("id %+v err %v", id, err)
	}
	for name, unknown := range map[string]bool{"other": true, "none": true, "null": false, "down": false} {
		if _, err := k.FindByUsername(context.Background(), name); err == nil || errors.Is(err, errIdentityUnknown) != unknown {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

func TestLookupAnswerHasNoOtherFields(t *testing.T) {
	b, _ := json.Marshal(lookupAnswer{})
	if string(b) != `{"sub":"","username":"","active":false,"allowed":false}` {
		t.Fatalf("answer changed: %s", b)
	}
}
