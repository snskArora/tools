package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
)

//go:embed web/*.html
var templateFiles embed.FS

//go:embed web/style.css
var styleCSS []byte

//go:embed web/theme.js
var themeJS []byte

type identityProvider interface {
	Whoami(ctx context.Context, cookie string) (sessionState, *Session, error)
	GetIdentity(ctx context.Context, id string) (*Identity, error)
	FindByUsername(ctx context.Context, username string) (*Identity, error)
	SessionActive(ctx context.Context, sessionID, identityID string) (bool, error)
	EndSession(ctx context.Context, cookie string) error
	StillSignedIn(ctx context.Context, cookie string) (bool, error)
	GetFlow(ctx context.Context, kind, id, cookie string) (*Flow, error)
	GetFlowError(ctx context.Context, id string) (string, error)
	OtherSessions(ctx context.Context, cookie string) ([]Session, error)
	EndOtherSessions(ctx context.Context, cookie string) error
	EndAllSessions(ctx context.Context, id string) error
	PatchIdentity(ctx context.Context, id string, ops ...patchOp) error
	CreateIdentity(ctx context.Context, body any) (string, error)
	DeleteIdentity(ctx context.Context, id string) error
	ListIdentities(ctx context.Context) ([]Identity, error)
	SignInLink(ctx context.Context, id string) (string, error)
	UnlinkGitHub(ctx context.Context, id, github string) error
	GitHubToken(ctx context.Context, id string) (string, error)
}

type oauthProvider interface {
	GetConsent(ctx context.Context, challenge string) (*ConsentRequest, string, error)
	AcceptConsent(ctx context.Context, cr *ConsentRequest, claims TokenClaims) (string, error)
	RejectConsent(ctx context.Context, challenge, description string) (string, error)
	GetLogout(ctx context.Context, challenge string) (*LogoutRequest, string, error)
	AcceptLogout(ctx context.Context, challenge string) (string, error)
	GetClient(ctx context.Context, id string) (*OAuthClient, error)
	EndPerson(ctx context.Context, subject string) error
}

type emailSource interface {
	VerifiedEmails(ctx context.Context, token string) ([]string, error)
}

type Server struct {
	github emailSource
	// accounts makes "check, then change" on accounts one step. It is enough because one copy of this service runs.
	accounts sync.Mutex
	cfg      Config
	kratos   identityProvider
	hydra    oauthProvider
	roles    roleStore
	files    Catalog
	state    roleState
	book     roleBook
	apps     appRoles // nil without a reconciler
	recheck  chan struct{}
	changes  changeLog
	pages    *template.Template
	log      *slog.Logger
}

func newServer(cfg Config, k identityProvider, h oauthProvider, roles roleStore, catalog Catalog, changes changeLog, log *slog.Logger) (*Server, error) {
	version := fmt.Sprintf("%x", sha256.Sum256(append(slices.Clone(styleCSS), themeJS...)))[:12]
	pages, err := template.New("").Funcs(template.FuncMap{"assets": func() string { return version }}).ParseFS(templateFiles, "web/*.html")
	if err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, kratos: k, hydra: h, roles: roles, files: catalog, recheck: make(chan struct{}, 1), changes: changes, pages: pages, log: log}, nil
}

type page struct {
	Title   string
	Message string
	Detail  string
	Action  *Link
	Second  *Link
	Form    *formAction
	Links   []Link

	Notices  []notice
	Forms    []formView
	Sessions []sessionRow
	Menu     []Link
	Tabs     []Link
	Tab      string
	Tables   []table
	Secret   string
}

type formAction struct {
	Path      string
	Challenge string
	Label     string
}

func (s *Server) render(w http.ResponseWriter, status int, p page) {
	p.Links = s.cfg.Links
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.pages.ExecuteTemplate(w, "page.html", p); err != nil {
		s.log.Error("render page", "err", err)
	}
}

func (s *Server) problem(w http.ResponseWriter, r *http.Request, where string, err error) {
	s.log.Error(where, "err", err, "path", r.URL.Path)
	s.render(w, http.StatusBadGateway, page{
		Title:   "Something went wrong",
		Message: "The sign-in service could not finish this step. Nothing was granted. Please start again from the app.",
	})
}

func (s *Server) publicPath(path string, query url.Values) string {
	u := s.cfg.PublicURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	return u
}

// secure sets the response headers of every page. form-action lists the apps as well: after a
// confirmed sign-out the redirect chain can end on an app's address, and browsers check it.
func secure(next http.Handler, appOrigins []string) http.Handler {
	formAction := strings.Join(append([]string{"'self'"}, appOrigins...), " ")
	csp := "default-src 'none'; style-src 'self'; script-src 'self'; img-src data:; form-action " + formAction + "; frame-ancestors 'none'; base-uri 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) publicHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleHome)
	mux.HandleFunc("GET /welcome", s.handleHome)
	mux.HandleFunc("GET /login", s.handleLogin)
	mux.HandleFunc("GET /settings", s.handleSettings)
	mux.HandleFunc("GET /recovery", s.handleRecovery)
	mux.HandleFunc("GET /error", s.handleError)
	mux.HandleFunc("GET /sessions", s.handleSessions)
	mux.HandleFunc("POST /sessions", s.handleEndSessions)
	mux.HandleFunc("GET /signup", s.handleSignup)
	mux.HandleFunc("POST /signup", s.handleSignupSubmit)
	mux.HandleFunc("GET /invites", s.handleInvites)
	mux.HandleFunc("POST /invites", s.handleCreateInvite)
	mux.HandleFunc("POST /invites/cancel", s.handleCancelInvite)
	mux.HandleFunc("GET /people", s.handlePeople)
	mux.HandleFunc("GET /people/{id}", s.handlePerson)
	mux.HandleFunc("POST /people/{id}/{change}", s.handleChangePerson)
	mux.HandleFunc("GET /roles", s.handleRolesPage)
	mux.HandleFunc("POST /roles", s.handleCreateRole)
	mux.HandleFunc("GET /roles/new", s.handleNewRole)
	mux.HandleFunc("POST /roles/check", s.handleCheckRoles)
	mux.HandleFunc("GET /roles/{name}", s.handleRole)
	mux.HandleFunc("POST /roles/{name}/{change}", s.handleChangeRole)
	mux.HandleFunc("GET /bundles", s.handleBundles)
	mux.HandleFunc("POST /bundles", s.handleCreateBundle)
	mux.HandleFunc("GET /bundles/{name}", s.handleBundle)
	mux.HandleFunc("POST /bundles/{name}/{change}", s.handleChangeBundle)
	mux.HandleFunc("GET /log", s.handleLog)
	mux.HandleFunc("GET /account", s.handleAccount)
	mux.HandleFunc("POST /account/username", s.handleUsername)
	mux.HandleFunc("GET /account/email", s.handleChooseEmail)
	mux.HandleFunc("POST /account/email", s.handleEmail)
	mux.HandleFunc("POST /account/email/github", s.handleEmailFromGitHub)
	mux.HandleFunc("POST /account/unlink", s.handleUnlink)
	mux.HandleFunc("GET /consent", s.handleConsent)
	mux.HandleFunc("GET /logout", s.handleLogoutPage)
	mux.HandleFunc("POST /logout", s.handleLogoutConfirm)
	asset := func(path, contentType string, body []byte) {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", contentType)
			w.Header().Set("Cache-Control", "public, max-age=3600")
			w.Write(body)
		})
	}
	asset("/sso-ui/style.css", "text/css; charset=utf-8", styleCSS)
	asset("/sso-ui/theme.js", "text/javascript; charset=utf-8", themeJS)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.render(w, http.StatusNotFound, page{Title: "Page not found", Message: "There is nothing at this address."})
	})
	return secure(http.NewCrossOriginProtection().Handler(mux), s.cfg.AppOrigins)
}

func (s *Server) hookHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /hooks/token", s.handleTokenHook)
	mux.HandleFunc("GET /roles", s.handleRoles)
	return mux
}
