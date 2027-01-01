package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"
)

var (
	errChallengeUnknown = errors.New("challenge not found")
	errClientUnknown    = errors.New("oauth2 client not found")
)

type OAuthClient struct {
	ID       string          `json:"client_id"`
	Name     string          `json:"client_name"`
	Metadata json.RawMessage `json:"metadata"`
}

func (c OAuthClient) DisplayName() string {
	if c.Name != "" {
		return c.Name
	}
	return c.ID
}

// usesRoles: the app takes its role from Keto instead of a list of groups.
func (c OAuthClient) usesRoles() bool {
	var m struct {
		Access string `json:"access"`
	}
	return len(c.Metadata) > 0 && json.Unmarshal(c.Metadata, &m) == nil && m.Access == "roles"
}

func (c OAuthClient) AllowedGroups() []string {
	var m struct {
		AllowedGroups []string `json:"allowed_groups"`
	}
	if len(c.Metadata) == 0 || json.Unmarshal(c.Metadata, &m) != nil {
		return nil
	}
	return m.AllowedGroups
}

type ConsentRequest struct {
	Challenge         string      `json:"challenge"`
	Subject           string      `json:"subject"`
	RequestedScope    []string    `json:"requested_scope"`
	RequestedAudience []string    `json:"requested_access_token_audience"`
	Client            OAuthClient `json:"client"`
}

type TokenClaims struct {
	IDToken     map[string]any `json:"id_token"`
	AccessToken map[string]any `json:"access_token"`
}

type acceptConsent struct {
	GrantScope    []string    `json:"grant_scope"`
	GrantAudience []string    `json:"grant_access_token_audience"`
	Remember      bool        `json:"remember"`
	Session       TokenClaims `json:"session"`
}

type rejectBody struct {
	Error       string `json:"error"`
	Description string `json:"error_description"`
	StatusCode  int    `json:"status_code"`
}

type LogoutRequest struct {
	Subject     string `json:"subject"`
	RPInitiated bool   `json:"rp_initiated"`
	// Set only for sign-outs started without an ID token. Hydra refuses them later, but only at the
	// end of the redirect chain, so it is checked here.
	ExpiresAt *time.Time `json:"expires_at"`
}

func (l LogoutRequest) expired() bool {
	return l.ExpiresAt != nil && !l.ExpiresAt.IsZero() && time.Now().After(*l.ExpiresAt)
}

type redirect struct {
	To string `json:"redirect_to"`
}

type Hydra struct {
	admin string
	hc    *http.Client
}

func orEmpty(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func challengeQuery(name, challenge string) url.Values {
	return url.Values{name: {challenge}}
}

func redirectTarget(b []byte, what string) (string, error) {
	var r redirect
	if err := decode(b, &r, what); err != nil {
		return "", err
	}
	if r.To == "" {
		return "", errors.New(what + ": empty redirect_to")
	}
	return r.To, nil
}

// GetConsent returns the consent request. When the challenge was already used, it returns only the URL to continue at.
func (h *Hydra) GetConsent(ctx context.Context, challenge string) (*ConsentRequest, string, error) {
	status, b, err := do(ctx, h.hc, call{method: http.MethodGet, base: h.admin, path: "/admin/oauth2/auth/requests/consent", query: challengeQuery("consent_challenge", challenge)},
		http.StatusOK, http.StatusGone, http.StatusNotFound, http.StatusUnauthorized)
	if err != nil {
		return nil, "", err
	}
	switch status {
	case http.StatusNotFound, http.StatusUnauthorized: // unreadable, or older than Hydra's request lifetime
		return nil, "", errChallengeUnknown
	case http.StatusGone:
		to, err := redirectTarget(b, "used consent request")
		return nil, to, err
	}
	var cr ConsentRequest
	if err := decode(b, &cr, "consent request"); err != nil {
		return nil, "", err
	}
	if cr.Subject == "" || cr.Client.ID == "" {
		return nil, "", errors.New("consent request without subject or client")
	}
	return &cr, "", nil
}

func (h *Hydra) AcceptConsent(ctx context.Context, cr *ConsentRequest, claims TokenClaims) (string, error) {
	body := acceptConsent{GrantScope: orEmpty(cr.RequestedScope), GrantAudience: orEmpty(cr.RequestedAudience), Remember: false, Session: claims}
	_, b, err := do(ctx, h.hc, call{method: http.MethodPut, base: h.admin, path: "/admin/oauth2/auth/requests/consent/accept", query: challengeQuery("consent_challenge", cr.Challenge), body: body}, http.StatusOK)
	if err != nil {
		return "", err
	}
	return redirectTarget(b, "consent accept")
}

// RejectConsent refuses the request and returns the URL that takes the browser back to the app with the refusal.
func (h *Hydra) RejectConsent(ctx context.Context, challenge, description string) (string, error) {
	body := rejectBody{Error: "access_denied", Description: description, StatusCode: http.StatusForbidden}
	_, b, err := do(ctx, h.hc, call{method: http.MethodPut, base: h.admin, path: "/admin/oauth2/auth/requests/consent/reject", query: challengeQuery("consent_challenge", challenge), body: body}, http.StatusOK)
	if err != nil {
		return "", err
	}
	return redirectTarget(b, "consent reject")
}

func (h *Hydra) GetLogout(ctx context.Context, challenge string) (*LogoutRequest, string, error) {
	status, b, err := do(ctx, h.hc, call{method: http.MethodGet, base: h.admin, path: "/admin/oauth2/auth/requests/logout", query: challengeQuery("logout_challenge", challenge)},
		http.StatusOK, http.StatusGone, http.StatusNotFound, http.StatusUnauthorized)
	if err != nil {
		return nil, "", err
	}
	switch status {
	case http.StatusNotFound, http.StatusUnauthorized:
		return nil, "", errChallengeUnknown
	case http.StatusGone:
		to, err := redirectTarget(b, "used logout request")
		return nil, to, err
	}
	var lr LogoutRequest
	if err := decode(b, &lr, "logout request"); err != nil {
		return nil, "", err
	}
	if lr.expired() {
		return nil, "", errChallengeUnknown
	}
	return &lr, "", nil
}

func (h *Hydra) AcceptLogout(ctx context.Context, challenge string) (string, error) {
	_, b, err := do(ctx, h.hc, call{method: http.MethodPut, base: h.admin, path: "/admin/oauth2/auth/requests/logout/accept", query: challengeQuery("logout_challenge", challenge)}, http.StatusOK)
	if err != nil {
		return "", err
	}
	return redirectTarget(b, "logout accept")
}

// EndPerson ends the person's remembered login and revokes every token they hold.
func (h *Hydra) EndPerson(ctx context.Context, subject string) error {
	if subject == "" {
		return errors.New("sign-out without a person")
	}
	_, _, err := do(ctx, h.hc, call{method: http.MethodDelete, base: h.admin, path: "/admin/oauth2/auth/sessions/consent", query: url.Values{"subject": {subject}, "all": {"true"}}}, http.StatusNoContent, http.StatusNotFound)
	_, _, err2 := do(ctx, h.hc, call{method: http.MethodDelete, base: h.admin, path: "/admin/oauth2/auth/sessions/login", query: url.Values{"subject": {subject}}}, http.StatusNoContent, http.StatusNotFound)
	return errors.Join(err, err2)
}

func (h *Hydra) GetClient(ctx context.Context, id string) (*OAuthClient, error) {
	status, b, err := do(ctx, h.hc, call{method: http.MethodGet, base: h.admin, path: "/admin/clients/" + url.PathEscape(id)}, http.StatusOK, http.StatusNotFound)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, errClientUnknown
	}
	var c OAuthClient
	if err := decode(b, &c, "oauth2 client"); err != nil {
		return nil, err
	}
	return &c, nil
}
