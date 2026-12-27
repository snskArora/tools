package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
)

type tokenHookRequest struct {
	Session struct {
		IDToken struct {
			Subject string `json:"subject"`
		} `json:"id_token"`
	} `json:"session"`
	Request struct {
		ClientID      string   `json:"client_id"`
		GrantedScopes []string `json:"granted_scopes"`
		GrantTypes    []string `json:"grant_types"`
	} `json:"request"`
}

type tokenHookResponse struct {
	Session TokenClaims `json:"session"`
}

// handleTokenHook is called by Hydra each time it issues tokens. For a person's tokens it
// re-reads the account, so a disabled account or a lost group stops the next refresh.
func (s *Server) handleTokenHook(w http.ResponseWriter, r *http.Request) {
	want := "Bearer " + s.cfg.HookKey
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var req tokenHookRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&req); err != nil {
		s.log.Error("token hook: decode", "err", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	personGrant := slices.Contains(req.Request.GrantTypes, "authorization_code") || slices.Contains(req.Request.GrantTypes, "refresh_token")
	if !personGrant {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	subject, clientID := req.Session.IDToken.Subject, req.Request.ClientID
	refuse := func(reason string) {
		s.log.Warn("token refused", "reason", reason, "client", clientID, "subject", subject)
		w.WriteHeader(http.StatusForbidden)
	}
	if subject == "" || clientID == "" {
		refuse("request without subject or client")
		return
	}
	ctx := r.Context()
	id, err := s.kratos.GetIdentity(ctx, subject)
	if errors.Is(err, errIdentityUnknown) {
		refuse("account no longer exists")
		return
	}
	if err != nil {
		s.log.Error("token hook: get identity", "err", err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if !id.Active() {
		refuse("account is disabled")
		return
	}
	client, err := s.hydra.GetClient(ctx, clientID)
	if errors.Is(err, errClientUnknown) {
		refuse("app no longer exists")
		return
	}
	if err != nil {
		s.log.Error("token hook: get client", "err", err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if !permitted(id.MetadataPublic.Groups, client.AllowedGroups()) {
		refuse("not in a group this app allows")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(tokenHookResponse{Session: claimsFor(*id, req.Request.GrantedScopes)})
}
