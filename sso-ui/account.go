package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	inviteLife       = 24 * time.Hour
	invitePrefix     = "invite-"
	inviteMailDomain = "@invite.invalid"
	freshFor         = 15 * time.Minute
	permInvite       = "iam.new_user.invite"
	permView         = "iam.viewer"
)

var usernameRule = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,31}$`)

var (
	errTaken      = errors.New("username taken")
	errRejected   = errors.New("kratos rejected the change")
	errLastFactor = errors.New("the only way to sign in cannot be removed")
)

type Invite struct {
	Hash    string    `json:"hash"`
	Expires time.Time `json:"expires_at"`
	By      string    `json:"by"`
}

type patchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

// GitHubID is the linked GitHub account as Kratos names it, "github:<number>", or "".
func (i Identity) GitHubID() string {
	var c struct {
		Identifiers []string `json:"identifiers"`
	}
	if raw, ok := i.Credentials["oidc"]; !ok || json.Unmarshal(raw, &c) != nil {
		return ""
	}
	for _, id := range c.Identifiers {
		if strings.HasPrefix(id, "github:") {
			return id
		}
	}
	return ""
}

// EmailVerified: an account without the marker was created by the administrator, who vouches for its email.
// Sign-ups always carry it. It holds the address itself, so it stops counting when the address changes.
func (i Identity) EmailVerified() bool {
	m := i.MetadataPublic.EmailVerified
	return i.Traits.Email != "" && (m == nil || *m == i.Traits.Email)
}

// GitHubPending: a GitHub account was linked, but no email has been chosen from it yet.
func (i Identity) GitHubPending() bool {
	gh := i.GitHubID()
	return gh != "" && i.MetadataPublic.EmailVerified != nil && (!i.EmailVerified() || i.MetadataAdmin.EmailFrom != gh)
}

func (i Identity) openInvite() bool {
	return i.MetadataAdmin.Invite != nil && !i.Active() && strings.HasPrefix(i.Traits.Username, invitePrefix)
}

func usernameProblem(name string) string {
	switch {
	case !usernameRule.MatchString(name):
		return "Use 3 to 32 lowercase letters, digits, dots, dashes or underscores, starting with a letter or digit."
	case name == "admin", name == "root", strings.HasPrefix(name, "sunny"), strings.HasPrefix(name, invitePrefix):
		return "This username is reserved. Please choose another one."
	}
	return ""
}

func validEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || len(s) > 320 || strings.HasSuffix(strings.ToLower(s), inviteMailDomain) {
		return false
	}
	return strings.Contains(s[strings.LastIndex(s, "@"):], ".")
}

func (k *Kratos) PatchIdentity(ctx context.Context, id string, ops ...patchOp) error {
	status, _, err := do(ctx, k.hc, call{method: http.MethodPatch, base: k.admin, path: "/admin/identities/" + url.PathEscape(id), body: ops},
		http.StatusOK, http.StatusBadRequest, http.StatusNotFound, http.StatusConflict)
	switch {
	case err != nil:
		return err
	case status == http.StatusConflict:
		return errTaken
	case status == http.StatusNotFound:
		return errIdentityUnknown
	case status == http.StatusBadRequest:
		return errRejected
	}
	return nil
}

func (k *Kratos) CreateIdentity(ctx context.Context, body any) (string, error) {
	_, b, err := do(ctx, k.hc, call{method: http.MethodPost, base: k.admin, path: "/admin/identities", body: body}, http.StatusCreated)
	if err != nil {
		return "", err
	}
	var i Identity
	if err := decode(b, &i, "new identity"); err != nil {
		return "", err
	}
	if !flowID.MatchString(i.ID) {
		return "", errors.New("new identity without an id")
	}
	return i.ID, nil
}

func (k *Kratos) DeleteIdentity(ctx context.Context, id string) error {
	_, _, err := do(ctx, k.hc, call{method: http.MethodDelete, base: k.admin, path: "/admin/identities/" + url.PathEscape(id)}, http.StatusNoContent, http.StatusNotFound)
	return err
}

// EndAllSessions signs the person out of this service on every device.
func (k *Kratos) EndAllSessions(ctx context.Context, id string) error {
	_, _, err := do(ctx, k.hc, call{method: http.MethodDelete, base: k.admin, path: "/admin/identities/" + url.PathEscape(id) + "/sessions"}, http.StatusNoContent, http.StatusNotFound)
	return err
}

const listSize = 500

// ListIdentities leaves the credentials out, as Kratos does.
func (k *Kratos) ListIdentities(ctx context.Context) ([]Identity, error) {
	_, b, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.admin, path: "/admin/identities", query: url.Values{"page_size": {fmt.Sprint(listSize)}}}, http.StatusOK)
	if err != nil {
		return nil, err
	}
	var list []Identity
	if err := decode(b, &list, "identities"); err != nil {
		return nil, err
	}
	if len(list) >= listSize {
		return nil, errors.New("too many identities for one page")
	}
	return list, nil
}

// SignInLink makes a one-time link that signs the person in on the settings page.
func (k *Kratos) SignInLink(ctx context.Context, id string) (string, error) {
	_, b, err := do(ctx, k.hc, call{method: http.MethodPost, base: k.admin, path: "/admin/recovery/link", body: map[string]string{"identity_id": id, "expires_in": "15m"}}, http.StatusOK)
	if err != nil {
		return "", err
	}
	var out struct {
		Link string `json:"recovery_link"`
	}
	if err := decode(b, &out, "recovery link"); err != nil {
		return "", err
	}
	return out.Link, nil
}

func (k *Kratos) UnlinkGitHub(ctx context.Context, id, github string) error {
	status, _, err := do(ctx, k.hc, call{method: http.MethodDelete, base: k.admin, path: "/admin/identities/" + url.PathEscape(id) + "/credentials/oidc", query: url.Values{"identifier": {github}}},
		http.StatusNoContent, http.StatusNotFound, http.StatusBadRequest)
	if err == nil && status == http.StatusBadRequest {
		return errLastFactor
	}
	return err
}

// GitHubToken returns the token GitHub gave when the account was linked, or "" when Kratos holds none.
func (k *Kratos) GitHubToken(ctx context.Context, id string) (string, error) {
	_, b, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.admin, path: "/admin/identities/" + url.PathEscape(id), query: url.Values{"include_credential": {"oidc"}}}, http.StatusOK)
	if err != nil {
		return "", err
	}
	var i struct {
		Credentials struct {
			OIDC struct {
				Config struct {
					Providers []struct {
						Provider string `json:"provider"`
						Token    string `json:"initial_access_token"`
					} `json:"providers"`
				} `json:"config"`
			} `json:"oidc"`
		} `json:"credentials"`
	}
	if err := decode(b, &i, "github credential"); err != nil {
		return "", err
	}
	for _, p := range i.Credentials.OIDC.Config.Providers {
		if p.Provider == "github" {
			return p.Token, nil
		}
	}
	return "", nil
}

var errGitHubToken = errors.New("github does not accept the stored token")

type GitHub struct {
	base string
	hc   *http.Client
}

// VerifiedEmails lists every address GitHub has verified for the token's owner.
func (g *GitHub) VerifiedEmails(ctx context.Context, token string) ([]string, error) {
	if token == "" {
		return nil, errGitHubToken
	}
	status, b, err := do(ctx, g.hc, call{method: http.MethodGet, base: g.base, path: "/user/emails", query: url.Values{"per_page": {"100"}}, bearer: token},
		http.StatusOK, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, errGitHubToken
	}
	var list []struct {
		Email    string `json:"email"`
		Verified bool   `json:"verified"`
	}
	if err := decode(b, &list, "github emails"); err != nil {
		return nil, err
	}
	var out []string
	for _, e := range list {
		if e.Verified && validEmail(e.Email) {
			out = append(out, e.Email)
		}
	}
	return out, nil
}

// owner returns the full, current account of a person who signed in with a code in the last 15 minutes,
// or nil when it has already answered the request.
func (s *Server) owner(w http.ResponseWriter, r *http.Request, back string) *Identity {
	session := s.signedIn(w, r, back)
	if session == nil {
		return nil
	}
	id, err := s.kratos.GetIdentity(r.Context(), session.Identity.ID)
	if err != nil {
		s.problem(w, r, "get identity", err)
		return nil
	}
	switch {
	case !id.Active():
		s.render(w, http.StatusForbidden, page{Title: "Account disabled", Message: "Ask the administrator if you think this is a mistake."})
		return nil
	case session.AAL != "aal2" || !id.HasTOTP():
		s.render(w, http.StatusForbidden, page{Title: "Set up two-step verification first", Message: "This page needs a code from an authenticator app as well as your sign-in.", Action: &Link{Label: "Set it up", URL: "/settings"}})
		return nil
	case time.Since(session.AuthenticatedAt) > freshFor:
		http.Redirect(w, r, s.publicPath("/self-service/login/browser", url.Values{"refresh": {"true"}, "return_to": {s.publicPath(back, nil)}}), http.StatusSeeOther)
		return nil
	}
	return id
}

// roleFormSize leaves room for every permission of a few hundred DAGs.
const roleFormSize = 512 << 10

func (s *Server) formValue(w http.ResponseWriter, r *http.Request) bool {
	return s.formOf(w, r, 8192)
}

func (s *Server) formOf(w http.ResponseWriter, r *http.Request, size int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, size)
	if err := r.ParseForm(); err != nil {
		s.render(w, http.StatusBadRequest, page{Title: "Bad request", Message: "The form could not be read."})
		return false
	}
	return true
}

func button(label string) []field { return []field{{Label: label}} }

func hidden(name, value string) []field { return []field{{Name: name, Value: value}} }

var backHome = &Link{Label: "Back to your account", URL: "/"}

func (s *Server) accountPage(w http.ResponseWriter, status int, id *Identity, notes ...notice) {
	mail := formView{Title: "Email", Action: "/account/email", Quiet: true, Buttons: button("Change email"),
		Note:   "Now: " + id.Traits.Email + ". Changing it unlinks GitHub, and apps do not receive the new address until it is verified.",
		Fields: []field{{Name: "email", Type: "email", Label: "New email", Autocomplete: "email", Required: true}}}
	p := page{Title: "Username and email", Notices: notes, Second: backHome}
	if id.EmailVerified() {
		p.Detail = "Your email is verified."
	} else {
		p.Message = "Your email is not verified. That works through GitHub: link it, then choose one of its verified addresses. A link by email is not available yet."
		p.Action = &Link{Label: "Link GitHub", URL: "/settings"}
	}
	if id.GitHubID() != "" {
		p.Action = &Link{Label: "Choose an email from GitHub", URL: "/account/email"}
	}
	p.Forms = []formView{
		{Title: "Username", Action: "/account/username", Quiet: true, Buttons: button("Change username"),
			Note:   "Now: " + id.Traits.Username + ". A new username removes all your roles: every app closes until the administrator gives them back.",
			Fields: []field{{Name: "username", Type: "text", Label: "New username", Autocomplete: "username", Required: true}}},
		mail,
	}
	s.render(w, status, p)
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	if id := s.owner(w, r, "/account"); id != nil {
		s.accountPage(w, http.StatusOK, id)
	}
}

func (s *Server) handleUsername(w http.ResponseWriter, r *http.Request) {
	id := s.owner(w, r, "/account")
	if id == nil || !s.formValue(w, r) {
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("username"))
	why := usernameProblem(name)
	if why == "" && name == id.Traits.Username {
		why = "That is already your username."
	}
	s.accounts.Lock()
	defer s.accounts.Unlock()
	if why == "" {
		// Checked before the roles go, so that a taken name costs nobody their access.
		list, err := s.kratos.ListIdentities(r.Context())
		if err != nil {
			s.problem(w, r, "look for username", err)
			return
		}
		if slices.ContainsFunc(list, func(i Identity) bool { return i.ID != id.ID && i.Traits.Username == name }) {
			why = "This username is taken."
		}
	}
	var h holdings
	if why == "" {
		var err error
		if h, err = s.roles.Holdings(r.Context()); err != nil {
			s.problem(w, r, "read roles", err)
			return
		}
		if h.isAdmin(id.ID) {
			other, err := s.otherAdmin(r.Context(), h, id.ID)
			if err != nil {
				s.problem(w, r, "look for another admin", err)
				return
			}
			if !other {
				why = "You are the only administrator, and a new username removes your roles. Make somebody else an administrator first."
			}
		}
	}
	if why == "" {
		entry := by(id, "person.username", id, id.Traits.Username+" -> "+name+", lost: "+orNone(h.people[id.ID]))
		s.record(r.Context(), entry)
		if err := s.roles.RemovePerson(r.Context(), id.ID); err != nil {
			s.failed(r.Context(), entry)
			s.problem(w, r, "remove roles", err)
			return
		}
		err := s.kratos.PatchIdentity(r.Context(), id.ID,
			patchOp{Op: "replace", Path: "/traits/username", Value: name},
			patchOp{Op: "add", Path: "/metadata_public/groups", Value: []string{}})
		if err != nil {
			s.record(r.Context(), by(id, "failed", id, "the username stays "+id.Traits.Username+", but the roles are gone"))
		}
		switch {
		case errors.Is(err, errTaken):
			why = "This username is taken."
		case err != nil:
			s.problem(w, r, "change username", err)
			return
		}
	}
	if why != "" {
		s.accountPage(w, http.StatusUnprocessableEntity, id, notice{Text: why, Error: true})
		return
	}
	http.Redirect(w, r, s.publicPath("/", nil), http.StatusSeeOther)
}

// emailInUse looks only at addresses that count: an unverified one must not block its real owner.
func (s *Server) emailInUse(ctx context.Context, email, except string) (bool, error) {
	list, err := s.kratos.ListIdentities(ctx)
	if err != nil {
		return false, err
	}
	for _, o := range list {
		if o.ID != except && o.EmailVerified() && strings.EqualFold(o.Traits.Email, email) {
			return true, nil
		}
	}
	return false, nil
}

const setPasswordFirst = "GitHub is your only way to sign in, so it cannot be unlinked. Set a password under account settings first."

// handleEmail: a typed address, always unverified, and GitHub goes.
func (s *Server) handleEmail(w http.ResponseWriter, r *http.Request) {
	id := s.owner(w, r, "/account")
	if id == nil || !s.formValue(w, r) {
		return
	}
	refuse := func(text string) {
		s.accountPage(w, http.StatusUnprocessableEntity, id, notice{Text: text, Error: true})
	}
	email := strings.TrimSpace(r.PostForm.Get("email"))
	if !validEmail(email) {
		refuse("This does not look like an email address.")
		return
	}
	if gh := id.GitHubID(); gh != "" {
		if err := s.kratos.UnlinkGitHub(r.Context(), id.ID, gh); errors.Is(err, errLastFactor) {
			refuse(setPasswordFirst)
			return
		} else if err != nil {
			s.problem(w, r, "unlink github", err)
			return
		}
	}
	err := s.kratos.PatchIdentity(r.Context(), id.ID,
		patchOp{Op: "replace", Path: "/traits/email", Value: email},
		patchOp{Op: "add", Path: "/metadata_public/email_verified", Value: ""})
	if errors.Is(err, errRejected) {
		refuse("This email address was not accepted.")
		return
	} else if err != nil {
		s.problem(w, r, "change email", err)
		return
	}
	s.record(r.Context(), by(id, "person.email", id, ""))
	http.Redirect(w, r, s.publicPath("/account", nil), http.StatusSeeOther)
}

func (s *Server) gitHubEmails(ctx context.Context, id string) ([]string, error) {
	token, err := s.kratos.GitHubToken(ctx, id)
	if err != nil {
		return nil, err
	}
	return s.github.VerifiedEmails(ctx, token)
}

func (s *Server) handleChooseEmail(w http.ResponseWriter, r *http.Request) {
	id := s.owner(w, r, "/account/email")
	if id == nil {
		return
	}
	if id.GitHubID() == "" {
		http.Redirect(w, r, s.publicPath("/account", nil), http.StatusSeeOther)
		return
	}
	s.chooseEmailPage(w, r, id, http.StatusOK)
}

func (s *Server) chooseEmailPage(w http.ResponseWriter, r *http.Request, id *Identity, status int, notes ...notice) {
	p := page{Title: "Choose your email", Notices: notes, Second: backHome}
	unlink := formView{Action: "/account/unlink", Quiet: true, Buttons: button("Unlink GitHub instead")}
	emails, err := s.gitHubEmails(r.Context(), id.ID)
	switch {
	case errors.Is(err, errGitHubToken):
		p.Message = "GitHub no longer lets us read your email addresses. Unlink it, link it again under account settings, and approve the request there."
	case err != nil:
		s.problem(w, r, "read github emails", err)
		return
	case len(emails) == 0:
		p.Message = "Your GitHub account has no verified email address. Verify one on GitHub, then reload this page."
	default:
		p.Message = "Your account and GitHub must have the same email address. Pick one that GitHub has verified; it replaces " + id.Traits.Email + "."
		if id.GitHubPending() {
			p.Detail = "Leaving this page without choosing unlinks GitHub."
		}
	}
	for _, e := range emails {
		f := formView{Action: "/account/email/github", Hidden: hidden("email", e), Buttons: button(e)}
		f.Quiet = !strings.EqualFold(e, id.Traits.Email)
		p.Forms = append(p.Forms, f)
	}
	p.Forms = append(p.Forms, unlink)
	s.render(w, status, p)
}

func (s *Server) handleEmailFromGitHub(w http.ResponseWriter, r *http.Request) {
	id := s.owner(w, r, "/account/email")
	if id == nil || !s.formValue(w, r) {
		return
	}
	gh := id.GitHubID()
	if gh == "" {
		http.Redirect(w, r, s.publicPath("/account", nil), http.StatusSeeOther)
		return
	}
	email := r.PostForm.Get("email")
	emails, err := s.gitHubEmails(r.Context(), id.ID)
	if err != nil && !errors.Is(err, errGitHubToken) {
		s.problem(w, r, "read github emails", err)
		return
	}
	if !slices.Contains(emails, email) {
		s.chooseEmailPage(w, r, id, http.StatusUnprocessableEntity, notice{Text: "GitHub does not list that address as verified.", Error: true})
		return
	}
	s.accounts.Lock()
	defer s.accounts.Unlock()
	used, err := s.emailInUse(r.Context(), email, id.ID)
	if err != nil {
		s.problem(w, r, "compare emails", err)
		return
	}
	if used {
		s.chooseEmailPage(w, r, id, http.StatusUnprocessableEntity, notice{Text: "Another account already uses that address.", Error: true})
		return
	}
	id.MetadataAdmin.EmailFrom = gh
	if err := s.kratos.PatchIdentity(r.Context(), id.ID,
		patchOp{Op: "replace", Path: "/traits/email", Value: email},
		patchOp{Op: "add", Path: "/metadata_public/email_verified", Value: email},
		patchOp{Op: "add", Path: "/metadata_admin", Value: id.MetadataAdmin}); err != nil {
		s.problem(w, r, "store verified email", err)
		return
	}
	s.record(r.Context(), by(id, "person.email_verify", id, "through GitHub"))
	http.Redirect(w, r, s.publicPath("/", nil), http.StatusSeeOther)
}

func (s *Server) handleUnlink(w http.ResponseWriter, r *http.Request) {
	id := s.owner(w, r, "/account/email")
	if id == nil {
		return
	}
	if gh := id.GitHubID(); gh != "" {
		if err := s.kratos.UnlinkGitHub(r.Context(), id.ID, gh); errors.Is(err, errLastFactor) {
			s.chooseEmailPage(w, r, id, http.StatusUnprocessableEntity, notice{Text: setPasswordFirst, Error: true})
			return
		} else if err != nil {
			s.problem(w, r, "unlink github", err)
			return
		}
	}
	http.Redirect(w, r, s.publicPath("/account", nil), http.StatusSeeOther)
}

// dropPending unlinks a GitHub account whose email question was left open. It reports whether it did.
func (s *Server) dropPending(ctx context.Context, id *Identity) (bool, error) {
	if !id.GitHubPending() {
		return false, nil
	}
	if err := s.kratos.UnlinkGitHub(ctx, id.ID, id.GitHubID()); err != nil {
		return false, err
	}
	delete(id.Credentials, "oidc")
	s.log.Info("github unlinked, no email was chosen", "subject", id.ID)
	return true, nil
}
