package main

import (
	"errors"
	"net/http"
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
		if state == sessionNone {
			s.render(w, http.StatusOK, page{Title: "You are not signed in", Message: "There is no session in this browser to sign out of.", Action: &Link{Label: "Sign in", URL: "/login"}})
			return
		}
		s.render(w, http.StatusOK, page{Title: "Sign out?", Message: "This signs you out of this browser's session here and tells your apps to sign you out too.", Form: &formAction{Path: "/logout", Label: "Sign out"}})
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
	// An app that proved it holds the person's token, or a sign-out the person just confirmed
	// here, goes straight through. Anything else could be another site's link: ask first.
	if lr.RPInitiated || hasLogoutMarker(r) {
		s.finishLogout(w, r, challenge)
		return
	}
	s.render(w, http.StatusOK, page{Title: "Sign out?", Message: "This signs you out of this browser's session here and tells your apps to sign you out too.", Form: &formAction{Path: "/logout", Challenge: challenge, Label: "Sign out"}})
}

func (s *Server) handleLogoutConfirm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		s.render(w, http.StatusBadRequest, page{Title: "Bad request", Message: "The form could not be read."})
		return
	}
	if challenge := r.PostForm.Get("logout_challenge"); challenge != "" {
		s.finishLogout(w, r, challenge)
		return
	}
	if err := s.kratos.EndSession(r.Context(), r.Header.Get("Cookie")); err != nil {
		s.problem(w, r, "end kratos session", err)
		return
	}
	s.setLogoutMarker(w, true)
	http.Redirect(w, r, s.publicPath("/oauth2/sessions/logout", nil), http.StatusSeeOther)
}
