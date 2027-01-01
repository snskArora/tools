package main

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

var flowID = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

type Message struct {
	ID   int64  `json:"id"`
	Text string `json:"text"`
	Type string `json:"type"`
}

type Node struct {
	Type       string `json:"type"`
	Group      string `json:"group"`
	Attributes struct {
		ID           string   `json:"id"`
		Name         string   `json:"name"`
		Type         string   `json:"type"`
		Value        any      `json:"value"`
		Required     bool     `json:"required"`
		Disabled     bool     `json:"disabled"`
		Autocomplete string   `json:"autocomplete"`
		Src          string   `json:"src"`
		Text         *Message `json:"text"`
	} `json:"attributes"`
	Messages []Message `json:"messages"`
	Meta     struct {
		Label *Message `json:"label"`
	} `json:"meta"`
}

type Flow struct {
	ID           string `json:"id"`
	Refresh      bool   `json:"refresh"`
	RequestedAAL string `json:"requested_aal"`
	UI           struct {
		Action   string    `json:"action"`
		Messages []Message `json:"messages"`
		Nodes    []Node    `json:"nodes"`
	} `json:"ui"`
}

// flowRefused is Kratos' answer when a flow cannot be shown to this browser.
type flowRefused struct {
	Status   int
	ErrorID  string
	Redirect string
}

func (e *flowRefused) Error() string { return "flow refused: " + e.ErrorID }

func (k *Kratos) GetFlow(ctx context.Context, kind, id, cookie string) (*Flow, error) {
	status, b, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.public, path: "/self-service/" + kind + "/flows", query: url.Values{"id": {id}}, cookie: cookie},
		http.StatusOK, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		var e struct {
			Error struct {
				ID      string `json:"id"`
				Details struct {
					RedirectTo string `json:"redirect_to"`
				} `json:"details"`
			} `json:"error"`
		}
		if err := decode(b, &e, "flow error"); err != nil {
			return nil, err
		}
		return nil, &flowRefused{Status: status, ErrorID: e.Error.ID, Redirect: e.Error.Details.RedirectTo}
	}
	var f Flow
	if err := decode(b, &f, "flow"); err != nil {
		return nil, err
	}
	return &f, nil
}

// GetFlowError returns the text Kratos stored for its error page, or "" when there is none.
func (k *Kratos) GetFlowError(ctx context.Context, id string) (string, error) {
	status, b, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.public, path: "/self-service/errors", query: url.Values{"id": {id}}}, http.StatusOK, http.StatusNotFound)
	if err != nil || status == http.StatusNotFound {
		return "", err
	}
	var e struct {
		Error struct {
			Code    int    `json:"code"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := decode(b, &e, "stored error"); err != nil {
		return "", err
	}
	if e.Error.Code >= 500 {
		return "", nil
	}
	if e.Error.Reason != "" {
		return e.Error.Reason, nil
	}
	return e.Error.Message, nil
}

func (k *Kratos) OtherSessions(ctx context.Context, cookie string) ([]Session, error) {
	_, b, err := do(ctx, k.hc, call{method: http.MethodGet, base: k.public, path: "/sessions", cookie: cookie}, http.StatusOK)
	if err != nil {
		return nil, err
	}
	var list []Session
	return list, decode(b, &list, "sessions")
}

func (k *Kratos) EndOtherSessions(ctx context.Context, cookie string) error {
	_, _, err := do(ctx, k.hc, call{method: http.MethodDelete, base: k.public, path: "/sessions", cookie: cookie}, http.StatusOK)
	return err
}

type field struct {
	Name, Type, Value, Label, Autocomplete string
	Required, Disabled, Code, Focus        bool
	Options                                []option
	Checked                                bool
	Errors                                 []string
}

type option struct {
	Group string
	Names []string
}

type formView struct {
	Title, Note, Action string
	Image               template.URL
	Secret              string
	Hidden              []field
	Fields              []field
	Buttons             []field
	Quiet               bool
	Grid                []gridRow
}

type notice struct {
	Text  string
	Error bool
}

var plainText = map[int64]string{
	4000006: "Wrong username or password.",
	4000008: "That code is not right. Wait for the next one and try again.",
	1010003: "Please confirm that it is you.",
	1010004: "Enter the code from your authenticator app.",
	1050001: "Your changes have been saved.",
	1060001: "You are signed in. Set a password and an authenticator app below; the password first, within 15 minutes.",
	1010022: "Sign in",
	1010009: "Continue",
	1050004: "Remove authenticator app",
	1070006: "Code from the app",
}

func wording(m Message) string {
	if t, ok := plainText[m.ID]; ok {
		return t
	}
	return m.Text
}

func notices(f *Flow) []notice {
	var out []notice
	for _, m := range f.UI.Messages {
		out = append(out, notice{Text: wording(m), Error: m.Type == "error"})
	}
	return out
}

// form collects the nodes of the given groups. Kratos' hidden fields, its CSRF token above all, go into every form.
func (f *Flow) form(groups ...string) *formView {
	v := &formView{Action: f.UI.Action}
	for _, n := range f.UI.Nodes {
		a := n.Attributes
		value, _ := a.Value.(string)
		in := field{Name: a.Name, Type: a.Type, Value: value, Autocomplete: a.Autocomplete, Required: a.Required, Disabled: a.Disabled}
		if n.Meta.Label != nil {
			in.Label = wording(*n.Meta.Label)
		}
		for _, m := range n.Messages {
			in.Errors = append(in.Errors, wording(m))
		}
		if n.Type == "input" && a.Type == "hidden" && n.Group == "default" {
			v.Hidden = append(v.Hidden, in)
			continue
		}
		if !slices.Contains(groups, n.Group) {
			continue
		}
		switch {
		case n.Type == "img" && strings.HasPrefix(a.Src, "data:image/png;base64,"):
			v.Image = template.URL(a.Src)
		case n.Type == "text" && a.Text != nil:
			v.Secret = a.Text.Text
		case n.Type == "input" && a.Type == "hidden":
			v.Hidden = append(v.Hidden, in)
		case n.Type == "input" && (a.Type == "submit" || a.Type == "button"):
			v.Buttons = append(v.Buttons, in)
		case n.Type == "input":
			switch a.Name {
			case "identifier":
				in.Autocomplete = "username"
			case "totp_code":
				in.Code, in.Autocomplete = true, "one-time-code"
			}
			v.Fields = append(v.Fields, in)
		}
	}
	if len(v.Buttons) == 0 {
		return nil
	}
	return v
}

// startFlow sends the browser to Kratos for a fresh flow. Kratos checks return_to itself.
func (s *Server) startFlow(w http.ResponseWriter, r *http.Request, kind string) {
	q := url.Values{}
	for _, key := range []string{"return_to", "aal", "refresh", "login_challenge"} {
		if v := r.URL.Query().Get(key); v != "" {
			q.Set(key, v)
		}
	}
	http.Redirect(w, r, s.publicPath("/self-service/"+kind+"/browser", q), http.StatusSeeOther)
}

// loadFlow returns nil when it has already answered the request.
func (s *Server) loadFlow(w http.ResponseWriter, r *http.Request, kind string) *Flow {
	id := r.URL.Query().Get("flow")
	if !flowID.MatchString(id) {
		s.startFlow(w, r, kind)
		return nil
	}
	f, err := s.kratos.GetFlow(r.Context(), kind, id, r.Header.Get("Cookie"))
	var refused *flowRefused
	switch {
	case errors.As(err, &refused):
		start := s.publicPath("/self-service/"+kind+"/browser", nil)
		switch {
		case refused.Status == http.StatusUnauthorized:
			http.Redirect(w, r, s.publicPath("/self-service/login/browser", url.Values{"return_to": {s.publicPath("/settings", nil)}}), http.StatusSeeOther)
		case refused.ErrorID == "session_aal2_required":
			http.Redirect(w, r, s.publicPath("/self-service/login/browser", url.Values{"aal": {"aal2"}, "return_to": {s.publicPath("/settings", nil)}}), http.StatusSeeOther)
		case refused.Status == http.StatusForbidden:
			// A page, not a redirect: without cookies every new flow would be refused again.
			s.render(w, http.StatusForbidden, page{Title: "This page belongs to another sign-in", Message: "It was opened in a different browser, by a different account, or cookies are blocked for this site.", Action: &Link{Label: "Start again", URL: start}})
		default:
			if strings.HasPrefix(refused.Redirect, s.cfg.PublicURL+"/self-service/") {
				start = refused.Redirect
			}
			http.Redirect(w, r, start, http.StatusSeeOther)
		}
		return nil
	case err != nil:
		s.problem(w, r, "get "+kind+" flow", err)
		return nil
	case !strings.HasPrefix(f.UI.Action, s.cfg.PublicURL+"/self-service/"):
		s.problem(w, r, "get "+kind+" flow", errors.New("form action is not on the public address"))
		return nil
	}
	return f
}

func focusFirst(v *formView) {
	if v == nil {
		return
	}
	for i := range v.Fields {
		if v.Fields[i].Value == "" {
			v.Fields[i].Focus = true
			return
		}
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	f := s.loadFlow(w, r, "login")
	if f == nil {
		return
	}
	p := page{Title: "Sign in", Notices: notices(f)}
	if f.RequestedAAL == "aal2" {
		p.Title = "Two-step verification"
		if form := f.form("totp"); form != nil {
			p.Forms = append(p.Forms, *form)
		} else {
			p.Message = "This account has no authenticator app yet."
			p.Action = &Link{Label: "Set it up", URL: "/settings"}
		}
		p.Second = &Link{Label: "Sign out", URL: "/logout"}
	} else {
		if f.Refresh {
			p.Title = "Confirm it is you"
		}
		if form := f.form("default", "password"); form != nil {
			p.Forms = append(p.Forms, *form)
		}
		if form := f.form("oidc"); form != nil {
			form.Quiet = true
			p.Forms = append(p.Forms, *form)
		}
		p.Second = &Link{Label: "Forgot your password?", URL: "/recovery"}
	}
	if len(p.Forms) > 0 {
		focusFirst(&p.Forms[0])
	}
	s.render(w, http.StatusOK, p)
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	f := s.loadFlow(w, r, "settings")
	if f == nil {
		return
	}
	p := page{Title: "Account settings", Notices: notices(f), Second: backHome}
	if form := f.form("oidc"); form != nil && slices.ContainsFunc(form.Buttons, func(b field) bool { return b.Name == "unlink" }) {
		session := s.signedIn(w, r, "/settings")
		if session == nil {
			return
		}
		id, err := s.kratos.GetIdentity(r.Context(), session.Identity.ID)
		if err != nil {
			s.problem(w, r, "get identity", err)
			return
		}
		// GitHub was just linked: which email? The question needs the authenticator app first.
		if id.GitHubPending() && id.HasTOTP() && session.AAL == "aal2" {
			http.Redirect(w, r, s.publicPath("/account/email", nil), http.StatusSeeOther)
			return
		}
	}
	if form := f.form("totp"); form != nil {
		form.Title = "Two-step verification"
		if form.Image != "" {
			form.Note = "Every app here needs this. Scan the picture with an authenticator app, then type the code it shows."
		} else {
			form.Note = "Your authenticator app is set up. Without it no app here opens, until you set up a new one."
			form.Quiet = true
			p.Second = nil
			p.Action = &Link{Label: "Continue to your account", URL: "/"}
		}
		p.Forms = append(p.Forms, *form)
	}
	if form := f.form("oidc"); form != nil {
		form.Title, form.Quiet = "GitHub", true
		form.Note = "Link GitHub to sign in with it as well as with your password. The code from your authenticator app is needed either way."
		p.Forms = append(p.Forms, *form)
	}
	if form := f.form("password"); form != nil {
		form.Title = "Password"
		form.Note = "At least 12 characters. A new password signs you out in every other browser."
		for i := range form.Fields {
			form.Fields[i].Label, form.Fields[i].Autocomplete = "New password", "new-password"
		}
		p.Forms = append(p.Forms, *form)
	}
	s.render(w, http.StatusOK, p)
}

// handleRecovery offers no form: nothing here sends email. Kratos comes back to this page when a link
// from the administrator is no longer good.
func (s *Server) handleRecovery(w http.ResponseWriter, r *http.Request) {
	p := page{
		Title:   "Forgot your password?",
		Message: "Ask the administrator for a reset link. It works once and signs you in to choose a new password.",
		Detail:  "No email is sent from here. If GitHub is linked to your account, you can sign in with it instead.",
		Action:  &Link{Label: "Back to sign-in", URL: "/login"},
	}
	if id := r.URL.Query().Get("flow"); flowID.MatchString(id) {
		f, err := s.kratos.GetFlow(r.Context(), "recovery", id, r.Header.Get("Cookie"))
		if err == nil {
			for _, n := range notices(f) {
				if n.Error {
					p.Notices = append(p.Notices, n)
				}
			}
		}
	}
	s.render(w, http.StatusOK, p)
}

func (s *Server) handleError(w http.ResponseWriter, r *http.Request) {
	p := page{Title: "Something went wrong", Message: "The sign-in service could not finish this step. Please start again.", Action: &Link{Label: "Start again", URL: "/"}}
	if id := r.URL.Query().Get("id"); flowID.MatchString(id) {
		text, err := s.kratos.GetFlowError(r.Context(), id)
		if err != nil {
			s.log.Error("get stored error", "err", err)
		}
		p.Detail = text
	}
	s.render(w, http.StatusOK, p)
}

// signedIn returns nil when it has already answered the request.
func (s *Server) signedIn(w http.ResponseWriter, r *http.Request, back string) *Session {
	state, session, err := s.kratos.Whoami(r.Context(), r.Header.Get("Cookie"))
	if err != nil {
		s.problem(w, r, "whoami", err)
		return nil
	}
	if state == sessionOK {
		return session
	}
	q := url.Values{"return_to": {s.publicPath(back, nil)}}
	if state == sessionNeedsSecondFactor {
		q.Set("aal", "aal2")
	}
	http.Redirect(w, r, s.publicPath("/self-service/login/browser", q), http.StatusSeeOther)
	return nil
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	session := s.signedIn(w, r, "/welcome")
	if session == nil {
		return
	}
	id, err := s.kratos.GetIdentity(r.Context(), session.Identity.ID)
	if err != nil {
		s.problem(w, r, "get identity", err)
		return
	}
	p := page{Title: "Hello, " + id.Traits.Username, Menu: []Link{{"Account settings", "/settings"}, {"Username and email", "/account"}, {"Where you are signed in", "/sessions"}}}
	held, rolesErr := s.roles.Held(r.Context(), id.ID, names(s.catalog().all()))
	if rolesErr != nil {
		s.log.Error("read roles", "err", rolesErr, "subject", id.ID)
	}
	if slices.Contains(held, permView) {
		p.Menu = append(p.Menu, Link{"People and roles", "/people"})
	}
	if slices.Contains(held, permInvite) {
		p.Menu = append(p.Menu, Link{"Invite someone", "/invites"})
	}
	p.Menu = append(p.Menu, Link{"Sign out", "/logout"})
	if session.AAL != "aal2" || !id.HasTOTP() {
		p.Message = "One step is left: set up an authenticator app. Every app here needs a code from it."
		p.Action = &Link{Label: "Set it up", URL: "/settings"}
		s.render(w, http.StatusOK, p)
		return
	}
	if id.MetadataAdmin.Invite != nil {
		id.MetadataAdmin.Invite = nil
		if err := s.kratos.PatchIdentity(r.Context(), id.ID, patchOp{Op: "add", Path: "/metadata_admin", Value: id.MetadataAdmin}); err != nil {
			s.log.Error("clear used invite", "err", err, "subject", id.ID)
		}
	}
	switch dropped, err := s.dropPending(r.Context(), id); {
	case errors.Is(err, errLastFactor):
		p.Notices = append(p.Notices, notice{Text: "GitHub is linked, but no email was chosen from it yet, and you have no password. Choose an email, or set a password.", Error: true})
	case err != nil:
		s.log.Error("unlink pending github", "err", err, "subject", id.ID)
	case dropped:
		p.Notices = append(p.Notices, notice{Text: "GitHub was unlinked, because no email was chosen from it. You can link it again in account settings."})
	}
	switch {
	case rolesErr != nil:
		p.Notices = append(p.Notices, notice{Text: "Your roles cannot be read right now, so most apps will not open. Please try again in a few minutes.", Error: true})
	case len(held) == 0 && len(id.MetadataPublic.Groups) == 0:
		p.Message = "You have no roles yet, so nothing protected is visible to you. Ask the administrator for access."
	default:
		p.Message = "You are signed in. Open an app from the links at the top."
		if len(held) > 0 {
			p.Detail = "Your roles: " + strings.Join(held, ", ")
		}
	}
	if !id.EmailVerified() {
		p.Notices = append(p.Notices, notice{Text: "Your email is not verified yet. Link GitHub to verify it; apps that need your email stay closed until then."})
		p.Action = &Link{Label: "Verify your email", URL: "/account"}
	}
	s.render(w, http.StatusOK, p)
}

type sessionRow struct {
	Browser, Address, Since string
	Current                 bool
}

func row(x Session, current bool) sessionRow {
	out := sessionRow{Browser: "Unknown browser", Since: x.AuthenticatedAt.UTC().Format("2 Jan 2006, 15:04 UTC"), Current: current}
	if n := len(x.Devices); n > 0 {
		out.Browser, out.Address = browserName(x.Devices[n-1].UserAgent), x.Devices[n-1].IPAddress
	}
	return out
}

func browserName(agent string) string {
	pick := func(def string, pairs ...string) string {
		for i := 0; i < len(pairs); i += 2 {
			if strings.Contains(agent, pairs[i]) {
				return pairs[i+1]
			}
		}
		return def
	}
	return pick("Unknown browser", "Edg", "Edge", "OPR/", "Opera", "Firefox/", "Firefox", "FxiOS", "Firefox", "Chrome/", "Chrome", "CriOS", "Chrome", "Safari/", "Safari", "curl/", "curl") +
		pick("", "Android", " on Android", "iPhone", " on iPhone", "iPad", " on iPad", "Windows", " on Windows", "Mac OS", " on macOS", "Linux", " on Linux")
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	session := s.signedIn(w, r, "/sessions")
	if session == nil {
		return
	}
	others, err := s.kratos.OtherSessions(r.Context(), r.Header.Get("Cookie"))
	if err != nil {
		s.problem(w, r, "list sessions", err)
		return
	}
	p := page{Title: "Where you are signed in", Sessions: []sessionRow{row(*session, true)}, Second: &Link{Label: "Back to your account", URL: "/"}}
	for _, o := range others {
		p.Sessions = append(p.Sessions, row(o, false))
	}
	if len(others) > 0 {
		p.Form = &formAction{Path: "/sessions", Label: "Sign out everywhere else"}
		p.Detail = "Apps opened from those browsers close at their next check, within 15 minutes."
	}
	s.render(w, http.StatusOK, p)
}

// handleEndSessions checks the session first: Kratos would also obey one that has not entered its code yet.
func (s *Server) handleEndSessions(w http.ResponseWriter, r *http.Request) {
	session := s.signedIn(w, r, "/sessions")
	if session == nil {
		return
	}
	if err := s.kratos.EndOtherSessions(r.Context(), r.Header.Get("Cookie")); err != nil {
		s.problem(w, r, "end other sessions", err)
		return
	}
	s.log.Info("other sessions ended", "subject", session.Identity.ID)
	http.Redirect(w, r, s.publicPath("/sessions", nil), http.StatusSeeOther)
}

type Device struct {
	IPAddress string `json:"ip_address"`
	UserAgent string `json:"user_agent"`
}

type sessionDetails struct {
	AuthenticatedAt time.Time `json:"authenticated_at"`
	Devices         []Device  `json:"devices"`
}
