package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/snskArora/haulpass/plugin"
)

func TestRefreshAfterAHaulThatStampedFiles(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/Library/Refresh" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != `MediaBrowser Token="k3y"` {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		calls++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	asked := 0
	j := New().(*Jellyfin)
	t.Setenv("HAULPASS_JELLYFIN_API_KEY", "")
	if err := j.Configure(map[string]string{"url": srv.URL + "/"}, func(q string, secret bool) (string, error) {
		asked++
		if !secret {
			t.Error("the key must be asked for as a secret")
		}
		return "k3y", nil
	}); err != nil || asked != 1 {
		t.Fatal(err, asked)
	}
	if note, err := j.AfterHaul(context.Background(), plugin.Report{}); err != nil || note != "" || calls != 0 {
		t.Fatal("a haul that stamped nothing triggered a scan", note, err)
	}
	note, err := j.AfterHaul(context.Background(), plugin.Report{Stamped: []string{"a.mkv", "b.mkv"}})
	if err != nil || calls != 1 || !strings.Contains(note, "2 new files") {
		t.Fatal(note, err, calls)
	}

	bad := New().(*Jellyfin)
	if err := bad.Configure(map[string]string{"url": srv.URL, "api_key": "wrong"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := bad.AfterHaul(context.Background(), plugin.Report{Stamped: []string{"a"}}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatal("a wrong key was not reported:", err)
	}
	if err := New().(*Jellyfin).Configure(map[string]string{"url": "nas:8096"}, nil); err == nil {
		t.Fatal("a url without a scheme was accepted")
	}
}
