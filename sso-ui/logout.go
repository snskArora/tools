package main

import (
	"errors"
	"net/http"
	"strings"
)

const logoutCookie = "__Host-sso_logout"

func (s *Server) setLogoutMarker(w http.ResponseWriter, on bool) {
	c := &http.Cookie{Name: logoutCookie, Value: "1", Path: "/", MaxAge: 120, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if !on {
		c.Value, c.MaxAge = "", -1
	}
	http.SetCookie(w, c)
}

func hasLogoutMarker(r *http.Request) bool {
	c, err := r.Cookie(logoutCookie)
	return err == nil && c.Value == "1"
}

// hasRememberedLogin reports whether the browser still carries Hydra's login session cookie.
func hasRememberedLogin(r *http.Request) bool {
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, "ory_hydra_session") && c.Value != "" {
			return true
		}
	}
	return false
}

// hasSessionCookie reports whether the browser sends a Kratos session cookie, valid or not.
func hasSessionCookie(r *http.Request) bool {
	for _, c := range r.Cookies() {
		if strings.HasSuffix(c.Name, "ory_kratos_session") {
			return true
		}
	}
	return false
}

// forgetRememberedLogin drops Hydra's login cookie from the browser. Hydra does it itself while the
// login exists on its side, but leaves the cookie behind once an admin has ended that login.
func forgetRememberedLogin(w http.ResponseWriter, r *http.Request) {
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, "ory_hydra_session") {
			http.SetCookie(w, &http.Cookie{Name: c.Name, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		}
	}
}

// finishLogout ends the Kratos session of this browser, then lets Hydra end its own session
// and notify the apps.
func (s *Server) finishLogout(w http.ResponseWriter, r *http.Request, challenge string) {
	ctx := r.Context()
	if err := s.kratos.EndSession(ctx, r.Header.Get("Cookie")); err != nil {
		s.problem(w, r, "end kratos session", err)
		return
	}
	s.setLogoutMarker(w, false)
	to, err := s.hydra.AcceptLogout(ctx, challenge)
	if err != nil {
		s.problem(w, r, "accept logout", err)
		return
	}
	s.log.Info("logout completed")
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) handleLogoutPage(w http.ResponseWriter, r *http.Request) {
	challenge := r.URL.Query().Get("logout_challenge")
	if challenge == "" {
		state, _, err := s.kratos.Whoami(r.Context(), r.Header.Get("Cookie"))
		if err != nil {
			s.problem(w, r, "whoami", err)
			return
		}
		if state == sessionNone && hasSessionCookie(r) {
			signedIn, err := s.kratos.StillSignedIn(r.Context(), r.Header.Get("Cookie"))
			if err != nil {
				s.problem(w, r, "confirm no session", err)
				return
			}
			if signedIn {
				state = sessionOK
			}
		}
		if state == sessionNone {
			// Hydra ends every sign-out here. The marker still being set means it had no login to end.
			if hasLogoutMarker(r) {
				forgetRememberedLogin(w, r)
				s.setLogoutMarker(w, false)
			} else if hasRememberedLogin(r) {
				s.render(w, http.StatusOK, page{Title: "Sign out?", Message: "This browser still holds a remembered sign-in. Signing out clears it.", Form: &formAction{Path: "/logout", Label: "Sign out"}})
				return
			}
			s.render(w, http.StatusOK, page{Title: "You are not signed in", Message: "There is no session in this browser to sign out of.", Action: &Link{Label: "Sign in", URL: "/login"}})
			return
		}
		s.render(w, http.StatusOK, page{Title: "Sign out?", Message: "This signs you out in this browser. Apps you opened from here close within 5 minutes.", Form: &formAction{Path: "/logout", Label: "Sign out"}})
		return
	}
	lr, done, err := s.hydra.GetLogout(r.Context(), challenge)
	switch {
	case errors.Is(err, errChallengeUnknown):
		s.render(w, http.StatusBadRequest, page{Title: "This sign-out has expired", Message: "You can start it again.", Action: &Link{Label: "Sign out", URL: "/logout"}})
		return
	case err != nil:
		s.problem(w, r, "get logout request", err)
		return
	case done != "":
		http.Redirect(w, r, done, http.StatusSeeOther)
		return
	}
	// Straight through only for a sign-out the person just confirmed here, or one an app started
	// with the ID token of the account this browser is signed in as. Anything else asks first.
	direct := hasLogoutMarker(r)
	if !direct && lr.RPInitiated {
		state, session, err := s.kratos.Whoami(r.Context(), r.Header.Get("Cookie"))
		if err != nil {
			s.problem(w, r, "whoami", err)
			return
		}
		direct = state == sessionNone || (state == sessionOK && lr.Subject != "" && session.Identity.ID == lr.Subject)
	}
	if direct {
		s.finishLogout(w, r, challenge)
		return
	}
	s.render(w, http.StatusOK, page{Title: "Sign out?", Message: "This signs you out in this browser. Apps you opened from here close within 5 minutes.", Form: &formAction{Path: "/logout", Challenge: challenge, Label: "Sign out"}})
}

func (s *Server) handleLogoutConfirm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		s.render(w, http.StatusBadRequest, page{Title: "Bad request", Message: "The form could not be read."})
		return
	}
	if challenge := r.PostForm.Get("logout_challenge"); challenge != "" {
		_, done, err := s.hydra.GetLogout(r.Context(), challenge)
		switch {
		case err == nil && done == "":
			s.finishLogout(w, r, challenge)
			return
		case err != nil && !errors.Is(err, errChallengeUnknown):
			s.problem(w, r, "get logout request", err)
			return
		}
		// Expired or used while the page was open: sign out from the start, as without a challenge.
	}
	if err := s.kratos.EndSession(r.Context(), r.Header.Get("Cookie")); err != nil {
		s.problem(w, r, "end kratos session", err)
		return
	}
	s.setLogoutMarker(w, true)
	http.Redirect(w, r, s.publicPath("/oauth2/sessions/logout", nil), http.StatusSeeOther)
}
