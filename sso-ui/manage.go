package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var bundleName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)

const logPage = 50

type table struct {
	Title, Note string
	Head        []string
	Rows        [][]cell
}

type cell struct{ Text, URL, Note string }

func orNone(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, ", ")
}

func managePage(tab, title string) page {
	return page{Title: title, Tab: tab, Tabs: []Link{{"People", "/people"}, {"Roles", "/roles"}, {"Bundles", "/bundles"}, {"Change log", "/log"}, {"Your account", "/"}}}
}

func personURL(id string) string   { return "/people/" + url.PathEscape(id) }
func bundleURL(name string) string { return "/bundles/" + url.PathEscape(name) }

// viewer lets in people with the role iam.viewer, after a fresh sign-in. It returns nil when it has already answered.
func (s *Server) viewer(w http.ResponseWriter, r *http.Request, back string) (*Identity, holdings) {
	id := s.owner(w, r, back)
	if id == nil {
		return nil, holdings{}
	}
	allowed, err := s.can(r.Context(), id.ID, permView)
	var h holdings
	if err == nil && allowed {
		h, err = s.roles.Holdings(r.Context())
	}
	if err != nil {
		s.problem(w, r, "read roles", err)
		return nil, holdings{}
	}
	if !allowed {
		s.log.Warn("people and roles refused", "subject", id.ID)
		s.render(w, http.StatusForbidden, page{Title: "Not allowed", Message: "Your account may not see people and roles.", Second: backHome})
		return nil, holdings{}
	}
	return id, h
}

// admin is for changes. Call it with s.accounts locked, so that what it read still holds when the change is made.
func (s *Server) admin(w http.ResponseWriter, r *http.Request, back string) (*Identity, holdings) {
	id, h := s.viewer(w, r, back)
	if id == nil {
		return nil, holdings{}
	}
	if !h.isAdmin(id.ID) {
		s.log.Warn("change refused, not an admin", "subject", id.ID, "path", r.URL.Path)
		s.render(w, http.StatusForbidden, page{Title: "Not allowed", Message: "Only administrators can change people and roles.", Second: &Link{Label: "Back", URL: back}})
		return nil, holdings{}
	}
	return id, h
}

func (s *Server) notLogged(w http.ResponseWriter) {
	s.render(w, http.StatusServiceUnavailable, page{Title: "Nothing was changed",
		Message: "The change log cannot be written right now, and access is never given without an entry in it. Please try again in a few minutes.", Second: &Link{Label: "Back to your account", URL: "/"}})
}

func (s *Server) refuse(w http.ResponseWriter, back, title, message string) {
	s.render(w, http.StatusUnprocessableEntity, page{Title: title, Message: message, Second: &Link{Label: "Back", URL: back}})
}

func (s *Server) confirm(w http.ResponseWriter, r *http.Request, back, title, message, label string) bool {
	if r.PostForm.Get("confirm") == "yes" {
		return true
	}
	f := formView{Action: r.URL.Path, Hidden: hidden("confirm", "yes"), Buttons: button(label)}
	for name, v := range r.PostForm {
		if name != "confirm" {
			for _, one := range v {
				f.Hidden = append(f.Hidden, field{Name: name, Value: one})
			}
		}
	}
	s.render(w, http.StatusOK, page{Title: title, Message: message, Forms: []formView{f}, Second: &Link{Label: "Cancel", URL: back}})
	return false
}

// people lists the accounts, without open invites.
func (s *Server) people(ctx context.Context) ([]Identity, error) {
	list, err := s.kratos.ListIdentities(ctx)
	list = slices.DeleteFunc(list, func(i Identity) bool { return i.openInvite() })
	slices.SortFunc(list, func(a, b Identity) int { return strings.Compare(a.Traits.Username, b.Traits.Username) })
	return list, err
}

func usernames(list []Identity, ids []string) []string {
	var out []string
	for _, id := range ids {
		name := "deleted account " + id[:min(8, len(id))]
		if i := slices.IndexFunc(list, func(p Identity) bool { return p.ID == id }); i >= 0 {
			name = list[i].Traits.Username
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func stateText(i Identity) string {
	if i.Active() {
		return "active"
	}
	return "disabled"
}

func twoStepText(i Identity) string {
	if i.HasTOTP() {
		return "set up"
	}
	return "not set up"
}

func (s *Server) handlePeople(w http.ResponseWriter, r *http.Request) {
	id, h := s.viewer(w, r, "/people")
	if id == nil {
		return
	}
	list, err := s.people(r.Context())
	if err != nil {
		s.problem(w, r, "list people", err)
		return
	}
	p := managePage("People", "People")
	t := table{Head: []string{"Username", "State", "Two-step verification", "Roles and bundles"}}
	for _, i := range list {
		twoStep := "see their page"
		if len(list) <= 50 { // the list leaves it out, so each account is read once
			full, err := s.kratos.GetIdentity(r.Context(), i.ID)
			if errors.Is(err, errIdentityUnknown) {
				continue
			}
			if err != nil {
				s.problem(w, r, "get identity", err)
				return
			}
			twoStep = twoStepText(*full)
		}
		t.Rows = append(t.Rows, []cell{{Text: i.Traits.Username, URL: personURL(i.ID)}, {Text: stateText(i)}, {Text: twoStep}, {Text: orNone(h.people[i.ID])}})
	}
	p.Tables = []table{t}
	s.render(w, http.StatusOK, p)
}

// person reads the account in the address, or answers and returns nil.
func (s *Server) person(w http.ResponseWriter, r *http.Request) *Identity {
	err := errIdentityUnknown
	var who *Identity
	if flowID.MatchString(r.PathValue("id")) {
		who, err = s.kratos.GetIdentity(r.Context(), r.PathValue("id"))
	}
	if errors.Is(err, errIdentityUnknown) || (err == nil && who.openInvite()) {
		s.render(w, http.StatusNotFound, page{Title: "No such person", Message: "This account does not exist.", Second: &Link{Label: "All people", URL: "/people"}})
		return nil
	}
	if err != nil {
		s.problem(w, r, "get identity", err)
		return nil
	}
	return who
}

func (s *Server) handlePerson(w http.ResponseWriter, r *http.Request) {
	back := "/people"
	if flowID.MatchString(r.PathValue("id")) {
		back = personURL(r.PathValue("id"))
	}
	id, h := s.viewer(w, r, back)
	if id == nil {
		return
	}
	who := s.person(w, r)
	if who == nil {
		return
	}
	p := managePage("People", who.Traits.Username)
	p.Message = "Account " + stateText(*who) + ", two-step verification " + twoStepText(*who) + "."
	p.Second = &Link{Label: "What changed for " + who.Traits.Username, URL: "/log?person=" + url.QueryEscape(who.ID)}
	given, known := h.people[who.ID], names(s.catalog().all())
	t := table{Title: "Access in each app", Note: "Every role counts, also through a bundle.", Head: []string{"App", "Role", "All roles held"}}
	all := h.effective(who.ID)
	for _, a := range s.catalog() {
		var held []string
		for _, role := range a.Roles {
			if slices.Contains(all, role.Name) {
				held = append(held, role.Name)
			}
		}
		if len(held) == 0 {
			continue
		}
		var gets []string
		for _, role := range a.Roles {
			if a.Client != "" && slices.Contains(held, role.Name) && s.pending(a, role) == "" {
				if gets = append(gets, role.AppRole); !a.AddsUp {
					gets = gets[len(gets)-1:]
				}
			}
		}
		top := "-"
		if a.Client != "" {
			top = orNone(gets)
		}
		t.Rows = append(t.Rows, []cell{{Text: a.Title}, {Text: top}, {Text: strings.Join(held, ", ")}})
	}
	if len(t.Rows) > 0 {
		p.Tables = append(p.Tables, t)
	}
	if !h.isAdmin(id.ID) {
		p.Detail = "Given directly: " + orNone(given)
		s.render(w, http.StatusOK, p)
		return
	}
	post := func(what string) string { return personURL(who.ID) + "/" + what }
	for _, g := range given {
		f := formView{Title: g, Action: post("take"), Quiet: true, Hidden: hidden("name", g), Buttons: button("Take away")}
		switch {
		case !isRole(g):
			f.Note = "Bundle: " + orNone(h.bundles[g])
		case !slices.Contains(known, g):
			f.Note = "This role no longer exists, so it gives nothing."
		default:
			f.Note = s.catalog().title(g)
			if a, role, _ := s.catalog().with(g); s.pending(a, role) != "" {
				f.Note += ". Pending, so it gives nothing: " + s.pending(a, role)
			}
		}
		p.Forms = append(p.Forms, f)
	}
	p.Forms = append(p.Forms, formView{Title: "Give a role or a bundle", Action: post("give"), Buttons: button("Give"),
		Fields: []field{{Name: "name", Label: "Role or bundle", Required: true, Options: s.choices(h, given)}}})
	p.Forms = append(p.Forms, formView{Title: "Sign out everywhere", Action: post("signout"), Quiet: true, Buttons: button("Sign out"),
		Note: "Ends every session. Metrics, logs and Grafana follow within 5 minutes, Airflow within 15. They can sign in again."})
	if who.Active() {
		p.Forms = append(p.Forms, formView{Title: "Disable the account", Action: post("disable"), Quiet: true, Buttons: button("Disable"),
			Note: "Signs them out and keeps them out until you enable the account again. Their roles stay."})
	} else {
		p.Forms = append(p.Forms, formView{Title: "Enable the account", Action: post("enable"), Quiet: true, Buttons: button("Enable"),
			Note: "They can sign in again, with these roles: " + orNone(given) + "."})
	}
	s.render(w, http.StatusOK, p)
}

func (c Catalog) title(role string) string {
	for _, r := range c.all() {
		if r.Name == role {
			return r.Title
		}
	}
	return ""
}

func (s *Server) choices(h holdings, given []string) []option {
	var bundles []string
	for b := range h.bundles {
		if !slices.Contains(given, b) {
			bundles = append(bundles, b)
		}
	}
	slices.Sort(bundles)
	var out []option
	if len(bundles) > 0 {
		out = append(out, option{"Bundles", bundles})
	}
	for _, a := range s.catalog() {
		o := option{Group: a.Title}
		for _, r := range a.Roles {
			if !slices.Contains(given, r.Name) {
				o.Names = append(o.Names, r.Name)
			}
		}
		if len(o.Names) > 0 {
			out = append(out, o)
		}
	}
	return out
}

// otherAdmin reports whether somebody else could still manage people: an active administrator with two-step verification.
func (s *Server) otherAdmin(ctx context.Context, h holdings, except string) (bool, error) {
	for _, id := range h.holders(bundleAdmins) {
		if id == except {
			continue
		}
		who, err := s.kratos.GetIdentity(ctx, id)
		if errors.Is(err, errIdentityUnknown) {
			continue
		}
		if err != nil {
			return false, err
		}
		if who.Active() && who.HasTOTP() {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) handleChangePerson(w http.ResponseWriter, r *http.Request) {
	if !s.formValue(w, r) {
		return
	}
	if !flowID.MatchString(r.PathValue("id")) {
		s.person(w, r)
		return
	}
	back := personURL(r.PathValue("id"))
	r = r.WithContext(context.WithoutCancel(r.Context())) // closing the page must not leave a change half done
	s.accounts.Lock()
	defer s.accounts.Unlock()
	actor, h := s.admin(w, r, back)
	if actor == nil {
		return
	}
	who := s.person(w, r)
	if who == nil {
		return
	}
	ctx, what, name := r.Context(), r.PathValue("change"), r.PostForm.Get("name")
	given := h.people[who.ID]

	losesAdmin := (what == "take" && name == bundleAdmins && h.isAdmin(who.ID)) || (what == "disable" && h.isAdmin(who.ID))
	if losesAdmin {
		other, err := s.otherAdmin(ctx, h, who.ID)
		if err != nil {
			s.problem(w, r, "look for another admin", err)
			return
		}
		if !other {
			s.refuse(w, back, "The last administrator stays", who.Traits.Username+" is the only administrator who can sign in. Make somebody else an administrator first.")
			return
		}
	}

	gives := false
	var entry change
	var apply func() error
	switch what {
	case "give":
		_, isBundle := h.bundles[name]
		if !isBundle && !slices.Contains(names(s.catalog().all()), name) {
			s.refuse(w, back, "No such role", "Choose a role or bundle from the list.")
			return
		}
		if slices.Contains(given, name) {
			break
		}
		if name == bundleAdmins && !s.confirm(w, r, back, "Make "+who.Traits.Username+" an administrator?", "Administrators hold every role in every app, and can change everybody's roles, yours too.", "Yes, make them an administrator") {
			return
		}
		if why := s.checkBeforeGiving(ctx, h, name); why != "" {
			s.refuse(w, back, "This role is pending", why+" It can be given once the app confirms it.")
			return
		}
		gives, entry = true, by(actor, "role.give", who, name)
		apply = func() error { return s.roles.Change(ctx, []tupleChange{personEntry(insertEntry, name, who.ID)}) }
	case "take":
		if !slices.Contains(given, name) {
			break
		}
		entry = by(actor, "role.take", who, name)
		apply = func() error { return s.roles.Change(ctx, []tupleChange{personEntry(deleteEntry, name, who.ID)}) }
	case "signout":
		entry = by(actor, "person.signout", who, "")
		apply = func() error { return s.endEverything(ctx, who.ID) }
	case "disable":
		if !who.Active() {
			break
		}
		if !s.confirm(w, r, back, "Disable "+who.Traits.Username+"?", "They are signed out and cannot sign in until you enable the account again. Local accounts inside Grafana or Airflow are not affected.", "Yes, disable") {
			return
		}
		entry = by(actor, "person.disable", who, "")
		apply = func() error {
			if err := s.kratos.PatchIdentity(ctx, who.ID, patchOp{Op: "replace", Path: "/state", Value: "inactive"}); err != nil {
				return err
			}
			if err := s.endEverything(ctx, who.ID); err != nil {
				return fmt.Errorf("disabled, but not signed out everywhere: %w", err)
			}
			return nil
		}
	case "enable":
		if who.Active() {
			break
		}
		gives, entry = true, by(actor, "person.enable", who, "roles: "+orNone(given))
		apply = func() error {
			return s.kratos.PatchIdentity(ctx, who.ID, patchOp{Op: "replace", Path: "/state", Value: "active"})
		}
	default:
		s.render(w, http.StatusNotFound, page{Title: "Page not found", Message: "There is nothing at this address."})
		return
	}
	if apply != nil && !s.carryOut(w, r, gives, entry, apply) {
		return
	}
	http.Redirect(w, r, s.publicPath(back, nil), http.StatusSeeOther)
}

// checkBeforeGiving asks the app about the roles that are about to be given. It returns why a single role cannot be given;
// a bundle can, and its pending roles give nothing until they are confirmed.
func (s *Server) checkBeforeGiving(ctx context.Context, h holdings, name string) string {
	roles := []string{name}
	if !isRole(name) {
		roles = h.bundles[name]
	}
	asked := map[string]bool{}
	for _, n := range roles {
		if a, _, ok := s.catalog().with(n); ok && a.Check == checkAirflow && !asked[a.App] {
			asked[a.App] = true
			if _, err := s.checkApp(ctx, a.App); err != nil {
				s.log.Error("check roles before giving", "app", a.App, "err", err)
			}
		}
	}
	if !isRole(name) {
		return ""
	}
	a, role, _ := s.catalog().with(name)
	return s.pending(a, role)
}

// carryOut logs first and then makes the change. Giving access needs the log entry; taking it away does not.
func (s *Server) carryOut(w http.ResponseWriter, r *http.Request, gives bool, entry change, apply func() error) bool {
	if s.record(r.Context(), entry) != nil && gives {
		s.notLogged(w)
		return false
	}
	if err := apply(); err != nil {
		s.failed(r.Context(), entry)
		s.log.Error("change failed", "action", entry.Action, "person", entry.PersonID, "err", err)
		var no appRefused
		if errors.As(err, &no) {
			s.refuse(w, strings.TrimSuffix(r.URL.Path, "/"+r.PathValue("change")), "The app refused it", string(no))
			return false
		}
		s.render(w, http.StatusBadGateway, page{Title: "The change did not go through",
			Message: "Some or all of it did not happen. Please look at the page again and repeat what is missing.", Second: &Link{Label: "Back", URL: strings.TrimSuffix(r.URL.Path, "/"+r.PathValue("change"))}})
		return false
	}
	return true
}

func (s *Server) endEverything(ctx context.Context, id string) error {
	return errors.Join(s.kratos.EndAllSessions(ctx, id), s.hydra.EndPerson(ctx, id))
}

func ownBundle(name string) bool { return name == bundleAdmins || name == bundleViewer }

func (s *Server) roleBoxes(have []string) []field {
	var out []field
	for _, r := range s.catalog().all() {
		out = append(out, field{Name: "role", Type: "checkbox", Value: r.Name, Label: r.Name + " - " + r.Title, Checked: slices.Contains(have, r.Name)})
	}
	return out
}

func (s *Server) handleBundles(w http.ResponseWriter, r *http.Request) {
	id, h := s.viewer(w, r, "/bundles")
	if id == nil {
		return
	}
	p := managePage("Bundles", "Bundles")
	p.Message = "A bundle is a named set of roles. Changing it changes everybody who has it."
	t := table{Head: []string{"Bundle", "Roles", "People"}}
	var list []string
	for b := range h.bundles {
		list = append(list, b)
	}
	slices.Sort(list)
	for _, b := range list {
		c := cell{Text: b, URL: bundleURL(b)}
		if ownBundle(b) {
			c.Note = "follows the role files"
		}
		t.Rows = append(t.Rows, []cell{c, {Text: orNone(h.bundles[b])}, {Text: strconv.Itoa(len(h.holders(b)))}})
	}
	p.Tables = []table{t}
	if h.isAdmin(id.ID) {
		p.Forms = []formView{{Title: "New bundle", Action: "/bundles", Buttons: button("Create bundle"),
			Fields: append([]field{{Name: "name", Type: "text", Label: "Name: lowercase letters, digits and dashes", Required: true}}, s.roleBoxes(nil)...)}}
	}
	s.render(w, http.StatusOK, p)
}

// wantedRoles returns the ticked roles, or answers and returns nil.
func (s *Server) wantedRoles(w http.ResponseWriter, r *http.Request, back string) []string {
	want := slices.Clone(r.PostForm["role"])
	slices.Sort(want)
	want = slices.Compact(want)
	known := names(s.catalog().all())
	if len(want) == 0 || slices.ContainsFunc(want, func(x string) bool { return !slices.Contains(known, x) }) {
		s.refuse(w, back, "Choose at least one role", "A bundle needs at least one of the listed roles.")
		return nil
	}
	return want
}

func (s *Server) handleCreateBundle(w http.ResponseWriter, r *http.Request) {
	if !s.formValue(w, r) {
		return
	}
	r = r.WithContext(context.WithoutCancel(r.Context())) // closing the page must not leave a change half done
	s.accounts.Lock()
	defer s.accounts.Unlock()
	actor, h := s.admin(w, r, "/bundles")
	if actor == nil {
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if !bundleName.MatchString(name) {
		s.refuse(w, "/bundles", "This name does not work", "Use 2 to 32 lowercase letters, digits or dashes, starting with a letter or digit.")
		return
	}
	// Somebody can still hold the name of a bundle that is gone; they would get the new roles unseen.
	if _, exists := h.bundles[name]; exists || ownBundle(name) || len(h.holders(name)) > 0 {
		s.refuse(w, "/bundles", "This name is taken", "There is already a bundle with this name, or somebody still holds it.")
		return
	}
	want := s.wantedRoles(w, r, "/bundles")
	if want == nil {
		return
	}
	diff, added, _ := bundleDiff(name, nil, want)
	if s.carryOut(w, r, true, by(actor, "bundle.create", nil, diffText(name, added, nil)), func() error { return s.roles.Change(r.Context(), diff) }) {
		http.Redirect(w, r, s.publicPath(bundleURL(name), nil), http.StatusSeeOther)
	}
}

func (s *Server) noBundle(w http.ResponseWriter) {
	s.render(w, http.StatusNotFound, page{Title: "No such bundle", Message: "This bundle does not exist.", Second: &Link{Label: "All bundles", URL: "/bundles"}})
}

func (s *Server) handleBundle(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !bundleName.MatchString(name) {
		s.noBundle(w)
		return
	}
	id, h := s.viewer(w, r, bundleURL(name))
	if id == nil {
		return
	}
	have, exists := h.bundles[name]
	if !exists {
		s.noBundle(w)
		return
	}
	list, err := s.people(r.Context())
	if err != nil {
		s.problem(w, r, "list people", err)
		return
	}
	p := managePage("Bundles", "Bundle "+name)
	p.Message = "Who has it: " + orNone(usernames(list, h.holders(name))) + "."
	p.Second = &Link{Label: "All bundles", URL: "/bundles"}
	t := table{Head: []string{"Role", "What it allows"}}
	for _, role := range have {
		title := s.catalog().title(role)
		if title == "" {
			title = "This role no longer exists, so it gives nothing."
		}
		t.Rows = append(t.Rows, []cell{{Text: role}, {Text: title}})
	}
	p.Tables = []table{t}
	switch {
	case ownBundle(name):
		p.Detail = "This bundle follows the role files and cannot be changed here. To change who has it, open a person's page."
	case h.isAdmin(id.ID):
		p.Forms = []formView{
			{Title: "Change the roles", Action: bundleURL(name) + "/save", Hidden: hidden("was", strings.Join(have, " ")), Fields: s.roleBoxes(have), Buttons: button("Save")},
			{Title: "Delete this bundle", Note: "Only works when nobody has it.", Action: bundleURL(name) + "/delete", Quiet: true, Buttons: button("Delete")},
		}
	}
	s.render(w, http.StatusOK, p)
}

func (s *Server) handleChangeBundle(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !bundleName.MatchString(name) {
		s.noBundle(w)
		return
	}
	if !s.formValue(w, r) {
		return
	}
	back := bundleURL(name)
	r = r.WithContext(context.WithoutCancel(r.Context())) // closing the page must not leave a change half done
	s.accounts.Lock()
	defer s.accounts.Unlock()
	actor, h := s.admin(w, r, back)
	if actor == nil {
		return
	}
	have, exists := h.bundles[name]
	if !exists {
		s.noBundle(w)
		return
	}
	if ownBundle(name) {
		s.refuse(w, back, "This bundle is locked", "It follows the role files.")
		return
	}
	switch r.PathValue("change") {
	case "save":
		if r.PostForm.Get("was") != strings.Join(have, " ") {
			s.refuse(w, back, "The bundle changed meanwhile", "Somebody changed it after you opened the page. Please look at it again.")
			return
		}
		want := s.wantedRoles(w, r, back)
		if want == nil {
			return
		}
		diff, added, removed := bundleDiff(name, have, want)
		if len(diff) > 0 && !s.carryOut(w, r, len(added) > 0, by(actor, "bundle.change", nil, diffText(name, added, removed)), func() error { return s.roles.Change(r.Context(), diff) }) {
			return
		}
	case "delete":
		if holders := h.holders(name); len(holders) > 0 {
			list, err := s.people(r.Context())
			if err != nil {
				s.problem(w, r, "list people", err)
				return
			}
			s.refuse(w, back, "Somebody still has this bundle", "Take it away from these people first: "+orNone(usernames(list, holders))+".")
			return
		}
		if !s.confirm(w, r, back, "Delete the bundle "+name+"?", "Its roles stay; only the set goes.", "Yes, delete it") {
			return
		}
		diff, _, removed := bundleDiff(name, have, nil)
		if !s.carryOut(w, r, false, by(actor, "bundle.delete", nil, diffText(name, nil, removed)), func() error { return s.roles.Change(r.Context(), diff) }) {
			return
		}
		back = "/bundles"
	default:
		s.noBundle(w)
		return
	}
	http.Redirect(w, r, s.publicPath(back, nil), http.StatusSeeOther)
}

func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	person := q.Get("person")
	if !flowID.MatchString(person) {
		person = ""
	}
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	back := "/log"
	if person != "" {
		back += "?person=" + person
	}
	if id, _ := s.viewer(w, r, back); id == nil {
		return
	}
	entries, err := s.changes.List(r.Context(), person, max(before, 0), logPage+1)
	p := managePage("Change log", "Change log")
	if err != nil {
		s.log.Error("read change log", "err", err)
		p.Notices = []notice{{Text: "The change log cannot be read right now. Please try again in a few minutes.", Error: true}}
		s.render(w, http.StatusServiceUnavailable, p)
		return
	}
	p.Message = "Newest first. Entries cannot be changed or deleted here. Choose a name to see only that person."
	if person != "" {
		p.Message = "Only changes about or by one person, newest first."
		p.Second = &Link{Label: "Show everybody", URL: "/log"}
	}
	link := func(name, id string) cell {
		c := cell{Text: name}
		if id != "" && id != person {
			c.URL = "/log?person=" + url.QueryEscape(id)
		}
		return c
	}
	if len(entries) > logPage {
		entries = entries[:logPage]
		older := url.Values{"before": {strconv.FormatInt(entries[logPage-1].ID, 10)}}
		if person != "" {
			older.Set("person", person)
		}
		p.Action = &Link{Label: "Older changes", URL: "/log?" + older.Encode()}
	}
	t := table{Head: []string{"When (UTC)", "Who", "What", "About", "Detail"}}
	for _, c := range entries {
		actor := link(c.Actor, c.ActorID)
		if c.By != dbUser {
			actor.Note = "with the script"
		}
		t.Rows = append(t.Rows, []cell{{Text: c.At.UTC().Format("2 Jan 2006, 15:04:05")}, actor, {Text: actionText(c.Action)}, link(c.Person, c.PersonID), {Text: c.Detail}})
	}
	if len(t.Rows) == 0 {
		p.Detail = "Nothing has been logged yet."
	} else {
		p.Tables = []table{t}
	}
	s.render(w, http.StatusOK, p)
}
