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
			Claims  struct {
				Extra map[string]any `json:"ext"`
			} `json:"id_token_claims"`
		} `json:"id_token"`
		Extra map[string]any `json:"extra"`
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
// re-reads the account and the sign-in session, so a disabled account, a lost role or a
// sign-out stops the next refresh.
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
	if !id.HasTOTP() {
		refuse("two-step verification was removed")
		return
	}
	sessionID, _ := req.Session.Extra[sessionClaim].(string)
	alive, err := s.kratos.SessionActive(ctx, sessionID, subject)
	if err != nil {
		s.log.Error("token hook: get session", "err", err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if !alive {
		refuse("sign-in session ended")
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
	rights, allowed, err := s.access(ctx, *id, *client)
	if err != nil {
		s.log.Error("token hook: read roles", "err", err)
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	if !allowed {
		refuse("no role or group this app allows")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	out := claimsFor(*id, req.Request.GrantedScopes, sessionID, rights)
	// The answer replaces all of Hydra's own extra claims. Without sid, an app cannot sign the person out.
	if sid, _ := req.Session.IDToken.Claims.Extra["sid"].(string); sid != "" {
		out.IDToken["sid"] = sid
	}
	json.NewEncoder(w).Encode(tokenHookResponse{Session: out})
}
