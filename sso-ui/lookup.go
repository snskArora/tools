package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

var (
	lookupUsername = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	lookupSub      = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

type lookupAnswer struct {
	Sub      string `json:"sub"`
	Username string `json:"username"`
	Active   bool   `json:"active"`
	Allowed  bool   `json:"allowed"`
}

func (s *Server) lookupHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /lookup", s.handleLookup)
	return mux
}

// handleLookup tells one app about one person who may never have signed in to it. It names the person
// by username or sub, never lists anybody and never returns the email. Only a clear answer from Kratos
// and Hydra becomes "not found" or "active"; every failure is a 502.
func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	answer := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	fail := func(status int, code string) { answer(status, map[string]string{"error": code}) }

	want := "Bearer " + s.cfg.LookupKey
	if s.cfg.LookupKey == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
		s.log.Warn("lookup refused, wrong key")
		fail(http.StatusUnauthorized, "unauthorized")
		return
	}
	q := r.URL.Query()
	username, sub := strings.ToLower(q.Get("username")), strings.ToLower(q.Get("sub"))
	byName := username != "" && sub == "" && lookupUsername.MatchString(username)
	bySub := sub != "" && username == "" && lookupSub.MatchString(sub)
	if !byName && !bySub {
		fail(http.StatusBadRequest, "give either a username or a sub")
		return
	}

	ctx := r.Context()
	var id *Identity
	var err error
	if byName {
		id, err = s.kratos.FindByUsername(ctx, username)
	} else {
		id, err = s.kratos.GetIdentity(ctx, sub)
	}
	if errors.Is(err, errIdentityUnknown) {
		fail(http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		s.log.Error("lookup: identity", "err", err)
		fail(http.StatusBadGateway, "unavailable")
		return
	}
	client, err := s.hydra.GetClient(ctx, s.cfg.LookupClient)
	if err != nil {
		s.log.Error("lookup: app", "err", err, "client", s.cfg.LookupClient)
		fail(http.StatusBadGateway, "unavailable")
		return
	}
	answer(http.StatusOK, lookupAnswer{
		Sub:      id.ID,
		Username: id.Traits.Username,
		Active:   id.Active(),
		Allowed:  id.Active() && permitted(id.MetadataPublic.Groups, client.AllowedGroups()),
	})
}
