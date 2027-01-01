package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func inviteHash(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

func (s *Server) inviter(w http.ResponseWriter, r *http.Request) *Identity {
	id := s.owner(w, r, "/invites")
	if id == nil {
		return nil
	}
	allowed, err := s.can(r.Context(), id.ID, permInvite)
	if err != nil {
		s.problem(w, r, "read roles", err)
		return nil
	}
	if !allowed {
		s.log.Warn("invites refused", "subject", id.ID)
		s.render(w, http.StatusForbidden, page{Title: "Not allowed", Message: "Your account may not invite people.", Second: backHome})
		return nil
	}
	return id
}

func (s *Server) handleInvites(w http.ResponseWriter, r *http.Request) {
	if s.inviter(w, r) != nil {
		s.invitesPage(w, r, "")
	}
}

func (s *Server) invitesPage(w http.ResponseWriter, r *http.Request, link string) {
	list, err := s.kratos.ListIdentities(r.Context())
	if err != nil {
		s.problem(w, r, "list invites", err)
		return
	}
	p := page{Title: "Invite someone", Second: backHome, Message: "A link lets one person create one account within 24 hours. The account starts without any roles."}
	if link != "" {
		p.Notices = []notice{{Text: "Send this link to one person, over a channel you trust. It is shown only now."}}
		p.Secret = link
	}
	p.Forms = []formView{{Action: "/invites", Buttons: button("Create an invite link")}}
	for _, i := range list {
		if !i.openInvite() {
			continue
		}
		state := "Open until "
		if time.Now().After(i.MetadataAdmin.Invite.Expires) {
			state = "Expired "
		}
		p.Forms = append(p.Forms, formView{Title: i.Traits.Username, Action: "/invites/cancel", Quiet: true, Hidden: hidden("id", i.ID), Buttons: button("Cancel this invite"),
			Note: state + i.MetadataAdmin.Invite.Expires.UTC().Format("2 Jan 2006, 15:04 UTC") + ", made by " + i.MetadataAdmin.Invite.By})
	}
	s.render(w, http.StatusOK, p)
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	by := s.inviter(w, r)
	if by == nil {
		return
	}
	s.accounts.Lock()
	defer s.accounts.Unlock()
	s.removeExpired(r)
	b := make([]byte, 40)
	rand.Read(b)
	name, secret := invitePrefix+hex.EncodeToString(b[:8]), base64.RawURLEncoding.EncodeToString(b[8:])
	entry := change{Actor: by.Traits.Username, ActorID: by.ID, Action: "invite.create", Detail: name}
	if s.record(r.Context(), entry) != nil {
		s.notLogged(w)
		return
	}
	// The invite is an inactive account that nobody can sign in to, until the link fills it in.
	id, err := s.kratos.CreateIdentity(r.Context(), map[string]any{
		"schema_id": "person", "state": "inactive",
		"traits":          map[string]string{"username": name, "email": name + inviteMailDomain},
		"metadata_public": map[string]any{"groups": []string{}, "email_verified": ""},
		"metadata_admin":  adminData{Invite: &Invite{Hash: inviteHash(secret), Expires: time.Now().Add(inviteLife).UTC().Truncate(time.Second), By: by.Traits.Username}},
	})
	if err != nil {
		s.failed(r.Context(), entry)
		s.problem(w, r, "create invite", err)
		return
	}
	s.invitesPage(w, r, s.publicPath("/signup", url.Values{"invite": {id + "." + secret}}))
}

func (s *Server) removeExpired(r *http.Request) {
	list, err := s.kratos.ListIdentities(r.Context())
	for _, i := range list {
		if err == nil && i.openInvite() && time.Now().After(i.MetadataAdmin.Invite.Expires) {
			err = s.kratos.DeleteIdentity(r.Context(), i.ID)
		}
	}
	if err != nil {
		s.log.Error("remove expired invites", "err", err)
	}
}

func (s *Server) handleCancelInvite(w http.ResponseWriter, r *http.Request) {
	by := s.inviter(w, r)
	if by == nil || !s.formValue(w, r) {
		return
	}
	s.accounts.Lock()
	defer s.accounts.Unlock()
	if id := r.PostForm.Get("id"); flowID.MatchString(id) {
		i, err := s.kratos.GetIdentity(r.Context(), id)
		if err == nil && i.openInvite() {
			err = s.kratos.DeleteIdentity(r.Context(), i.ID)
			if err == nil {
				s.record(r.Context(), change{Actor: by.Traits.Username, ActorID: by.ID, Action: "invite.cancel", Detail: i.Traits.Username})
			}
		}
		if err != nil && !errors.Is(err, errIdentityUnknown) {
			s.problem(w, r, "cancel invite", err)
			return
		}
	}
	http.Redirect(w, r, s.publicPath("/invites", nil), http.StatusSeeOther)
}

// invited returns the account behind an invite code, or nil when it has already answered the request.
// The code keeps working until two-step verification is set up, so that closing the browser halfway
// through does not lock the person out; from then on it is spent.
func (s *Server) invited(w http.ResponseWriter, r *http.Request, code string) *Identity {
	id, secret, _ := strings.Cut(code, ".")
	var i *Identity
	if flowID.MatchString(id) && secret != "" {
		var err error
		if i, err = s.kratos.GetIdentity(r.Context(), id); err != nil && !errors.Is(err, errIdentityUnknown) {
			s.problem(w, r, "read invite", err)
			return nil
		}
	}
	if i != nil && i.MetadataAdmin.Invite != nil {
		v := i.MetadataAdmin.Invite
		good := subtle.ConstantTimeCompare([]byte(inviteHash(secret)), []byte(v.Hash)) == 1
		if good && time.Now().Before(v.Expires) && !i.HasTOTP() && (i.openInvite() || i.Active()) {
			return i
		}
	}
	s.render(w, http.StatusNotFound, page{Title: "This invite does not work", Message: "It has expired, was cancelled, or was already used. Ask the person who sent it for a new one.", Action: &Link{Label: "Sign in", URL: "/login"}})
	return nil
}

func (s *Server) signupPage(w http.ResponseWriter, status int, code string, i *Identity, name, email, why string) {
	p := page{Title: "Create your account"}
	form := formView{Action: "/signup", Hidden: hidden("invite", code), Buttons: button("Continue")}
	if i.Active() {
		p.Message = "You already chose the username " + i.Traits.Username + ". Continue with your password and authenticator app."
	} else {
		p.Message = "Three short steps: this page, then a password, then an authenticator app."
		form.Note = "If you want to sign in with GitHub too, use an email address that GitHub has verified: the two must be the same."
		form.Fields = []field{
			{Name: "username", Type: "text", Label: "Username", Value: name, Autocomplete: "username", Required: true, Focus: true},
			{Name: "email", Type: "email", Label: "Email", Value: email, Autocomplete: "email", Required: true},
		}
	}
	if why != "" {
		p.Notices = []notice{{Text: why, Error: true}}
	}
	p.Forms = []formView{form}
	s.render(w, status, p)
}

func (s *Server) handleSignup(w http.ResponseWriter, r *http.Request) {
	state, _, err := s.kratos.Whoami(r.Context(), r.Header.Get("Cookie"))
	if err != nil {
		s.problem(w, r, "whoami", err)
		return
	}
	if state != sessionNone {
		s.render(w, http.StatusConflict, page{Title: "You are already signed in", Message: "An invite is for a new account. Sign out first, or open the link in a private window.", Action: &Link{Label: "Sign out", URL: "/logout"}, Second: backHome})
		return
	}
	code := r.URL.Query().Get("invite")
	if i := s.invited(w, r, code); i != nil {
		s.signupPage(w, http.StatusOK, code, i, "", "", "")
	}
}

func (s *Server) handleSignupSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.formValue(w, r) {
		return
	}
	s.accounts.Lock()
	defer s.accounts.Unlock()
	code := r.PostForm.Get("invite")
	i := s.invited(w, r, code)
	if i == nil {
		return
	}
	if !i.Active() {
		name, email := strings.TrimSpace(r.PostForm.Get("username")), strings.TrimSpace(r.PostForm.Get("email"))
		why := usernameProblem(name)
		if why == "" && !validEmail(email) {
			why = "This does not look like an email address."
		}
		if why == "" {
			err := s.kratos.PatchIdentity(r.Context(), i.ID,
				patchOp{Op: "replace", Path: "/state", Value: "active"},
				patchOp{Op: "replace", Path: "/traits/username", Value: name},
				patchOp{Op: "replace", Path: "/traits/email", Value: email})
			switch {
			case errors.Is(err, errTaken):
				why = "This username is taken."
			case errors.Is(err, errRejected):
				why = "The username or email was not accepted. Please try another."
			case err != nil:
				s.problem(w, r, "create account", err)
				return
			}
		}
		if why != "" {
			s.signupPage(w, http.StatusUnprocessableEntity, code, i, name, email, why)
			return
		}
		s.record(r.Context(), change{Actor: name, ActorID: i.ID, Action: "person.create", Person: name, PersonID: i.ID, Detail: "from " + i.Traits.Username + ", made by " + i.MetadataAdmin.Invite.By})
	}
	link, err := s.kratos.SignInLink(r.Context(), i.ID)
	if err == nil && !strings.HasPrefix(link, s.cfg.PublicURL+"/self-service/recovery?") {
		err = errors.New("sign-in link is not on the public address")
	}
	if err != nil {
		s.problem(w, r, "make sign-in link", err)
		return
	}
	http.Redirect(w, r, link, http.StatusSeeOther)
}
