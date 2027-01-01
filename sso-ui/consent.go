package main

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
)

func (s *Server) handleConsent(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	challenge := r.URL.Query().Get("consent_challenge")
	if challenge == "" {
		s.render(w, http.StatusBadRequest, page{Title: "Nothing to approve", Message: "This page is part of signing in to an app. Please start from the app."})
		return
	}
	cr, done, err := s.hydra.GetConsent(ctx, challenge)
	switch {
	case errors.Is(err, errChallengeUnknown):
		s.render(w, http.StatusBadRequest, page{Title: "This sign-in has expired", Message: "Please go back to the app and sign in again."})
		return
	case err != nil:
		s.problem(w, r, "get consent request", err)
		return
	case done != "":
		http.Redirect(w, r, done, http.StatusSeeOther)
		return
	}

	self := s.publicPath("/consent", url.Values{"consent_challenge": {challenge}})
	state, session, err := s.kratos.Whoami(ctx, r.Header.Get("Cookie"))
	if err != nil {
		s.problem(w, r, "whoami", err)
		return
	}
	switch state {
	case sessionNone:
		http.Redirect(w, r, s.publicPath("/self-service/login/browser", url.Values{"return_to": {self}}), http.StatusSeeOther)
		return
	case sessionNeedsSecondFactor:
		http.Redirect(w, r, s.publicPath("/self-service/login/browser", url.Values{"aal": {"aal2"}, "return_to": {self}}), http.StatusSeeOther)
		return
	}

	id := session.Identity
	app := cr.Client.DisplayName()
	deny := func(reason, title, message string) {
		p := page{Title: title, Message: message, Action: &Link{Label: "Sign out", URL: "/logout"}}
		back, err := s.hydra.RejectConsent(ctx, challenge, reason)
		if err != nil {
			s.log.Error("reject consent", "err", err, "client", cr.Client.ID)
		} else {
			p.Second = &Link{Label: "Back to " + app, URL: back}
		}
		s.log.Warn("consent denied", "reason", reason, "client", cr.Client.ID, "subject", cr.Subject)
		s.render(w, http.StatusForbidden, p)
	}
	if id.ID != cr.Subject {
		deny("session belongs to a different account", "Signed in as someone else", "This browser is signed in with a different account than the one that started this sign-in. Sign out and try again from the app.")
		return
	}
	if !id.Active() {
		deny("account is disabled", "Account disabled", "This account is disabled. Ask the administrator if you think this is a mistake.")
		return
	}
	secondFactor := session.AAL == "aal2"
	if secondFactor {
		account, err := s.kratos.GetIdentity(ctx, id.ID)
		if err != nil {
			s.problem(w, r, "get identity", err)
			return
		}
		secondFactor = account.HasTOTP()
		id = *account
	}
	if !secondFactor {
		s.log.Info("consent paused, no second factor", "client", cr.Client.ID, "subject", cr.Subject)
		s.render(w, http.StatusOK, page{
			Title:   "Set up two-step verification",
			Message: "Apps here need a code from an authenticator app as well as your sign-in. Set it up once, and you will be taken on to " + app + ".",
			Action:  &Link{Label: "Set up now", URL: s.publicPath("/self-service/settings/browser", url.Values{"return_to": {self}})},
			Second:  &Link{Label: "I have set it up, continue", URL: self},
		})
		return
	}
	rights, allowed, err := s.access(ctx, id, cr.Client)
	if err != nil {
		s.problem(w, r, "read roles", err)
		return
	}
	if !allowed {
		deny("no role or group this app allows", "No access to "+app, "Your account is not allowed to use "+app+". Ask the administrator for access.")
		return
	}

	if _, err := s.dropPending(ctx, &id); err != nil {
		s.log.Error("unlink pending github", "err", err, "subject", id.ID)
	}
	if slices.Contains(cr.RequestedScope, "email") && !id.EmailVerified() {
		s.log.Info("consent paused, email not verified", "client", cr.Client.ID, "subject", cr.Subject)
		s.render(w, http.StatusOK, page{
			Title:   "Verify your email first",
			Message: app + " needs a verified email address. Link GitHub and choose one of its addresses, then continue.",
			Action:  &Link{Label: "Verify your email", URL: "/account"},
			Second:  &Link{Label: "I have verified it, continue", URL: self},
		})
		return
	}

	to, err := s.hydra.AcceptConsent(ctx, cr, claimsFor(id, cr.RequestedScope, session.ID, rights))
	if err != nil {
		s.problem(w, r, "accept consent", err)
		return
	}
	s.log.Info("consent granted", "client", cr.Client.ID, "subject", cr.Subject, "scopes", cr.RequestedScope)
	http.Redirect(w, r, to, http.StatusSeeOther)
}
