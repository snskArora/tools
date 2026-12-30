package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

var errIdentityUnknown = errors.New("identity not found")

type Identity struct {
	ID     string `json:"id"`
	State  string `json:"state"`
	Traits struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Name     string `json:"name"`
	} `json:"traits"`
	MetadataPublic struct {
		Groups        []string `json:"groups"`
		EmailVerified *string  `json:"email_verified"`
	} `json:"metadata_public"`
	MetadataAdmin adminData                  `json:"metadata_admin"`
	Credentials   map[string]json.RawMessage `json:"credentials"`
}

// HasTOTP is only meaningful for an identity from GetIdentity: other answers leave the credentials out.
func (i Identity) HasTOTP() bool { _, ok := i.Credentials["totp"]; return ok }

type adminData struct {
	Invite    *Invite `json:"invite,omitempty"`
	EmailFrom string  `json:"email_from,omitempty"`
}

func (i Identity) Active() bool { return i.State == "active" }

type Session struct {
	ID       string   `json:"id"`
	Active   bool     `json:"active"`
	AAL      string   `json:"authenticator_assurance_level"`
	Identity Identity `json:"identity"`
	sessionDetails
}

type sessionState int

const (
	sessionNone sessionState = iota
	sessionNeedsSecondFactor
	sessionOK
)

type Kratos struct {
	public string
	admin  string
	hc     *http.Client
}

// Whoami asks Kratos who owns the browser's session cookie. Kratos applies its own
// "highest available" rule: a person who has a second factor but has not used it in this
// session gets sessionNeedsSecondFactor.
func (k *Kratos) Whoami(ctx context.Context, cookie string) (sessionState, *Session, error) {
	if cookie == "" {
		return sessionNone, nil, nil
	}
	status, b, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.public, path: "/sessions/whoami", cookie: cookie},
		http.StatusOK, http.StatusUnauthorized, http.StatusForbidden)
	if err != nil {
		return sessionNone, nil, err
	}
	switch status {
	case http.StatusUnauthorized:
		return sessionNone, nil, nil
	case http.StatusForbidden:
		var e struct {
			Error struct {
				ID string `json:"id"`
			} `json:"error"`
		}
		if err := decode(b, &e, "whoami error"); err != nil {
			return sessionNone, nil, err
		}
		if e.Error.ID != "session_aal2_required" {
			return sessionNone, nil, errors.New("whoami refused with error id " + e.Error.ID)
		}
		return sessionNeedsSecondFactor, nil, nil
	}
	var s Session
	if err := decode(b, &s, "session"); err != nil {
		return sessionNone, nil, err
	}
	if !s.Active || s.Identity.ID == "" {
		return sessionNone, nil, nil
	}
	return sessionOK, &s, nil
}

func (k *Kratos) GetIdentity(ctx context.Context, id string) (*Identity, error) {
	status, b, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.admin, path: "/admin/identities/" + url.PathEscape(id)}, http.StatusOK, http.StatusNotFound)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, errIdentityUnknown
	}
	var i Identity
	if err := decode(b, &i, "identity"); err != nil {
		return nil, err
	}
	return &i, nil
}

// StillSignedIn double-checks a "no session" answer for a browser that sends a session cookie:
// whoami says 401 when Kratos cannot read its database too, the logout endpoint does not.
func (k *Kratos) StillSignedIn(ctx context.Context, cookie string) (bool, error) {
	status, _, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.public, path: "/self-service/logout/browser", cookie: cookie}, http.StatusOK, http.StatusUnauthorized)
	return status == http.StatusOK && err == nil, err
}

// FindByUsername looks for the person with exactly this username. Kratos matches any credential
// identifier, so the username itself is compared again.
func (k *Kratos) FindByUsername(ctx context.Context, username string) (*Identity, error) {
	_, b, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.admin, path: "/admin/identities", query: url.Values{"credentials_identifier": {username}}}, http.StatusOK)
	if err != nil {
		return nil, err
	}
	var found []Identity
	if err := decode(b, &found, "identities"); err != nil {
		return nil, err
	}
	if found == nil {
		return nil, errors.New("identities: no list in the answer")
	}
	for _, i := range found {
		if i.Traits.Username == username && i.ID != "" {
			return &i, nil
		}
	}
	return nil, errIdentityUnknown
}

// EndSession ends the Kratos session behind the browser's cookie. No session is not an error.
func (k *Kratos) EndSession(ctx context.Context, cookie string) error {
	if cookie == "" {
		return nil
	}
	status, b, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.public, path: "/self-service/logout/browser", cookie: cookie}, http.StatusOK, http.StatusUnauthorized)
	if err != nil {
		return err
	}
	if status == http.StatusUnauthorized {
		return nil
	}
	var flow struct {
		Token string `json:"logout_token"`
	}
	if err := decode(b, &flow, "logout flow"); err != nil {
		return err
	}
	if flow.Token == "" {
		return errors.New("logout flow without token")
	}
	_, _, err = do(ctx, k.hc, call{method: http.MethodGet, base: k.public, path: "/self-service/logout", query: url.Values{"token": {flow.Token}}, cookie: cookie}, http.StatusNoContent, http.StatusSeeOther, http.StatusFound)
	return err
}

// SessionActive reports whether the Kratos session still exists, is active and belongs to the
// identity. Signing out, expiry, and an admin ending the person's sessions all make it false.
func (k *Kratos) SessionActive(ctx context.Context, sessionID, identityID string) (bool, error) {
	if sessionID == "" {
		return false, nil
	}
	status, b, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.admin, path: "/admin/sessions/" + url.PathEscape(sessionID), query: url.Values{"expand": {"identity"}}},
		http.StatusOK, http.StatusNotFound, http.StatusBadRequest)
	if err != nil {
		return false, err
	}
	if status != http.StatusOK {
		return false, nil
	}
	var s Session
	if err := decode(b, &s, "session"); err != nil {
		return false, err
	}
	return s.Active && s.Identity.ID == identityID, nil
}
