package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

type gridRow struct {
	Label, Note string
	Boxes       []field
}

func roleURL(name string) string { return "/roles/" + url.PathEscape(name) }

func permTable(title string, perms []permission) table {
	t := table{Title: title, Head: []string{"On", "May"}}
	for _, g := range byResource(perms) {
		var may []string
		for _, p := range g {
			may = append(may, actionName(p.Action))
		}
		t.Rows = append(t.Rows, []cell{{Text: g[0].Resource}, {Text: strings.Join(may, ", ")}})
	}
	return t
}

// byResource groups the permissions, with those of single DAGs at the end.
func byResource(perms []permission) [][]permission {
	var all, single [][]permission
	for _, p := range sortedPerms(perms) {
		to := &all
		if strings.Contains(p.Resource, ":") {
			to = &single
		}
		if n := len(*to); n > 0 && (*to)[n-1][0].Resource == p.Resource {
			(*to)[n-1] = append((*to)[n-1], p)
		} else {
			*to = append(*to, []permission{p})
		}
	}
	return append(all, single...)
}

func permGrid(offered, have []permission) []gridRow {
	var out []gridRow
	for _, g := range byResource(append(slices.Clone(offered), have...)) {
		row := gridRow{Label: g[0].Resource}
		if slices.Contains([]string{"Connections", "Variables"}, row.Label) {
			row.Note = "can hold passwords and keys"
		}
		for _, p := range g {
			row.Boxes = append(row.Boxes, field{Name: "perm", Value: p.Action + "|" + p.Resource, Label: actionName(p.Action), Checked: slices.Contains(have, p)})
		}
		out = append(out, row)
	}
	return out
}

const permNote = "To open only single DAGs, take read, edit and delete away from \"DAGs\" and tick them at the DAG below. The other lines still say what the role may do inside them: starting a run needs edit at the DAG and create at \"DAG Runs\". " +
	"Permissions to change roles, accounts or passwords are not offered: they belong to airflow.admin."

func (s *Server) wantedPerms(w http.ResponseWriter, r *http.Request, back string) []permission {
	var out []permission
	for _, v := range r.PostForm["perm"] {
		action, resource, ok := strings.Cut(v, "|")
		if !ok || action == "" || resource == "" || len(v) > 400 {
			s.refuse(w, back, "Bad request", "The form could not be read.")
			return nil
		}
		out = append(out, permission{action, resource})
	}
	if out = sortedPerms(out); len(out) == 0 {
		s.refuse(w, back, "Choose at least one permission", "A role without permissions opens nothing.")
	}
	return out
}

func (s *Server) airflowApp() (RoleApp, bool) {
	for _, a := range s.files {
		if s.managed() && a.Check == checkAirflow {
			return a, true
		}
	}
	return RoleApp{}, false
}

func (s *Server) noRole(w http.ResponseWriter) {
	s.render(w, http.StatusNotFound, page{Title: "No such custom role", Message: "This role does not exist, or it comes from a file in git.", Second: &Link{Label: "All roles", URL: "/roles"}})
}

func (s *Server) appSilent(w http.ResponseWriter, back string, a RoleApp, err error) {
	s.log.Error("ask the app", "app", a.App, "err", err)
	s.render(w, http.StatusBadGateway, page{Title: a.Title + " does not answer", Message: "Roles are made inside " + a.Title + ", so it has to run for this. Nothing was changed. Roles that worked before keep working.", Second: &Link{Label: "Back", URL: back}})
}

func (s *Server) handleRolesPage(w http.ResponseWriter, r *http.Request) {
	id, h := s.viewer(w, r, "/roles")
	if id == nil {
		return
	}
	list, err := s.people(r.Context())
	if err != nil {
		s.problem(w, r, "list people", err)
		return
	}
	p := managePage("Roles", "Roles")
	p.Message = "Roles come from each app's file in git, or are made here. A pending role gives nothing until its app confirms it."
	for _, a := range s.catalog() {
		t := table{Title: a.Title, Head: []string{"Role", "What it allows", "State", "In bundles", "Who has it"}}
		switch {
		case a.AddsUp:
			t.Note = "Someone with several of these has the rights of all of them."
		case a.Client != "":
			t.Note = "Lowest first. Someone with several of these gets the last one."
		}
		for _, role := range a.Roles {
			c := cell{Text: role.Name}
			if role.Custom {
				c.URL, c.Note = roleURL(role.Name), "made here"
			}
			state := cell{Text: "ready"}
			if why := s.pending(a, role); why != "" {
				state = cell{Text: "pending", Note: why}
			} else if a.Client != "" && a.Check == "" {
				state.Text = "not checked"
			}
			t.Rows = append(t.Rows, []cell{c, {Text: role.Title}, state, {Text: orNone(h.bundlesWith(role.Name))}, {Text: orNone(usernames(list, h.everyoneWith(role.Name)))}})
		}
		p.Tables = append(p.Tables, t)
	}
	if a, ok := s.airflowApp(); ok && h.isAdmin(id.ID) {
		for _, b := range customBases {
			p.Menu = append(p.Menu, Link{"New " + a.Title + " role, starting as " + b, "/roles/new?base=" + b})
		}
		p.Forms = []formView{{Title: "Check again", Action: "/roles/check", Quiet: true, Buttons: button("Check now"), Note: "Asks " + a.Title + " about all of its roles. This also happens when a role is changed or given, and when the sign-in service starts."}}
	}
	s.render(w, http.StatusOK, p)
}

func (h holdings) bundlesWith(role string) []string {
	var out []string
	for b, roles := range h.bundles {
		if slices.Contains(roles, role) {
			out = append(out, b)
		}
	}
	slices.Sort(out)
	return out
}

func (h holdings) everyoneWith(role string) []string {
	var out []string
	for person := range h.people {
		if slices.Contains(h.effective(person), role) {
			out = append(out, person)
		}
	}
	return out
}

func (s *Server) handleCheckRoles(w http.ResponseWriter, r *http.Request) {
	if !s.formValue(w, r) {
		return
	}
	s.accounts.Lock()
	defer s.accounts.Unlock()
	if id, _ := s.admin(w, r, "/roles"); id == nil {
		return
	}
	if a, ok := s.airflowApp(); ok {
		if _, err := s.checkApp(r.Context(), a.App); err != nil {
			s.appSilent(w, "/roles", a, err)
			return
		}
	}
	http.Redirect(w, r, s.publicPath("/roles", nil), http.StatusSeeOther)
}

func (s *Server) handleNewRole(w http.ResponseWriter, r *http.Request) {
	base := r.URL.Query().Get("base")
	a, ok := s.airflowApp()
	if !ok || !slices.Contains(customBases, base) {
		s.noRole(w)
		return
	}
	id, _ := s.admin(w, r, "/roles/new?base="+base)
	if id == nil {
		return
	}
	offered, err := s.apps.Permissions(r.Context(), a.App)
	var live []liveRole
	if err == nil {
		live, err = s.apps.Roles(r.Context(), a.App)
	}
	if err != nil {
		s.appSilent(w, "/roles", a, err)
		return
	}
	i := slices.IndexFunc(live, func(l liveRole) bool { return l.Name == base })
	if i < 0 {
		s.refuse(w, "/roles", "No such role", a.Title+" has no role called "+base+".")
		return
	}
	start := slices.DeleteFunc(slices.Clone(live[i].Permissions), func(p permission) bool { return !slices.Contains(offered, p) })
	p := managePage("Roles", "New "+a.Title+" role")
	p.Message = "It starts with the permissions of " + base + "."
	p.Forms = []formView{{Title: "The role", Note: permNote, Action: "/roles", Hidden: hidden("base", base), Buttons: button("Create role"),
		Fields: []field{{Name: "name", Type: "text", Label: "Name, without \"" + a.App + ".\" in front: lowercase letters, digits, - and _", Required: true}, {Name: "title", Type: "text", Label: "What it allows, in a few words", Required: true}},
		Grid:   permGrid(offered, start)}}
	p.Second = &Link{Label: "All roles", URL: "/roles"}
	s.render(w, http.StatusOK, p)
}

func roleTitle(raw string) string {
	t := strings.Join(strings.Fields(raw), " ")
	if len(t) > 100 || strings.ContainsFunc(t, func(c rune) bool { return c < ' ' }) {
		return ""
	}
	return t
}

// saveRole makes the role in the app first and keeps the definition only when the app has it exactly.
func (s *Server) saveRole(ctx context.Context, c customRole, before *customRole) error {
	got, err := s.apps.Put(ctx, c.App, c.Name, c.Permissions)
	if err == nil {
		c.Permissions = sortedPerms(got.Permissions)
		if len(got.Forbidden) > 0 {
			err = errors.New("the app holds forbidden permissions for it")
		}
	}
	if err == nil {
		v := verdict{Print: c.print(), OK: true}
		if err = s.book.SaveRole(ctx, c, v); err == nil {
			s.keep(c.Name, &c, v)
			return nil
		}
	}
	var no appRefused
	if errors.As(err, &no) {
		return err
	}
	// Unclear what the app has now: try to restore it, and let the check have the last word.
	var undo error
	if before != nil {
		_, undo = s.apps.Put(ctx, before.App, before.Name, before.Permissions)
	} else {
		undo = s.apps.Delete(ctx, c.App, c.Name)
	}
	if undo != nil {
		s.log.Error("undo a role change", "role", c.Name, "err", undo)
	}
	s.checkSoon()
	return err
}

func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	if !s.formOf(w, r, roleFormSize) {
		return
	}
	base := r.PostForm.Get("base")
	a, ok := s.airflowApp()
	if !ok || !slices.Contains(customBases, base) {
		s.noRole(w)
		return
	}
	back := "/roles/new?base=" + base
	r = r.WithContext(context.WithoutCancel(r.Context()))
	s.accounts.Lock()
	defer s.accounts.Unlock()
	actor, h := s.admin(w, r, "/roles")
	if actor == nil {
		return
	}
	if err := s.loaded(); err != nil {
		s.problem(w, r, "create role", err)
		return
	}
	short, title := strings.TrimPrefix(strings.TrimSpace(r.PostForm.Get("name")), a.App+"."), roleTitle(r.PostForm.Get("title"))
	name := a.App + "." + short
	if !customName.MatchString(short) || title == "" {
		s.refuse(w, back, "This name or description does not work", "The name has 2 to 41 lowercase letters, digits, - or _, and starts with a letter or digit. The description has up to 100 characters.")
		return
	}
	all := names(s.catalog().all())
	// Somebody can still hold the name of a role that is gone; they would get the new one unseen.
	if slices.Contains(all, name) || len(h.everyoneWith(name)) > 0 || len(h.bundlesWith(name)) > 0 {
		s.refuse(w, back, "This name is taken", "There is already a role with this name, or somebody still holds it.")
		return
	}
	if len(all) >= maxRoles {
		s.refuse(w, back, "Too many roles", fmt.Sprintf("There can be %d roles in all.", maxRoles))
		return
	}
	want := s.wantedPerms(w, r, back)
	if want == nil {
		return
	}
	live, err := s.apps.Roles(r.Context(), a.App)
	if err != nil {
		s.appSilent(w, back, a, err)
		return
	}
	if slices.ContainsFunc(live, func(l liveRole) bool { return l.Name == name }) {
		s.refuse(w, back, "This name is taken", a.Title+" already has a role with this name that was not made here. Delete it there, or choose another name.")
		return
	}
	c := customRole{Name: name, App: a.App, Title: title, Base: base, Permissions: want}
	if s.carryOut(w, r, true, by(actor, "role.create", nil, permDiffText(name, want, nil)), func() error {
		if err := s.saveRole(r.Context(), c, nil); err != nil {
			return err
		}
		return s.fillOwnBundles(r.Context())
	}) {
		http.Redirect(w, r, s.publicPath(roleURL(name), nil), http.StatusSeeOther)
	}
}

func (s *Server) handleRole(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !roleName.MatchString(name) {
		s.noRole(w)
		return
	}
	id, h := s.viewer(w, r, roleURL(name))
	if id == nil {
		return
	}
	a, _ := s.airflowApp()
	c, ok := s.customRole(name)
	if !ok {
		s.noRole(w)
		return
	}
	list, err := s.people(r.Context())
	if err != nil {
		s.problem(w, r, "list people", err)
		return
	}
	s.accounts.Lock()
	live, silent := s.checkApp(r.Context(), a.App)
	if c, ok = s.customRole(name); !ok { // deleted while waiting for the lock
		s.accounts.Unlock()
		s.noRole(w)
		return
	}
	why := s.pending(a, Role{Name: name, AppRole: name, Custom: true})
	s.accounts.Unlock()

	p := managePage("Roles", name)
	p.Message = c.Title + ". Started as " + c.Base + "."
	p.Detail = "Who has it: " + orNone(usernames(list, h.everyoneWith(name))) + ". In bundles: " + orNone(h.bundlesWith(name)) + "."
	p.Second = &Link{Label: "All roles", URL: "/roles"}
	admin := h.isAdmin(id.ID)
	if silent != nil {
		s.log.Error("check role", "role", name, "err", silent)
		p.Notices = append(p.Notices, notice{Text: a.Title + " does not answer, so the role cannot be checked or changed right now.", Error: true})
	}
	if why != "" {
		p.Notices = append(p.Notices, notice{Text: "Pending, so it gives nothing: " + why, Error: true})
	}
	now, there := live[name]
	if silent == nil && why != "" {
		added, removed := permDiff(c.Permissions, now.Permissions)
		if there {
			if len(added) > 0 {
				p.Tables = append(p.Tables, permTable("Added inside "+a.Title, added))
			}
			if len(removed) > 0 {
				p.Tables = append(p.Tables, permTable("Missing inside "+a.Title, removed))
			}
		}
		if admin {
			p.Forms = append(p.Forms, formView{Title: "Put it back", Action: roleURL(name) + "/restore", Buttons: button("Put back"), Note: "Makes the role in " + a.Title + " as it is saved here."})
			switch {
			case there && len(now.Forbidden) > 0:
				p.Forms[len(p.Forms)-1].Note += " The change cannot be kept, because it gave the role " + permText(now.Forbidden[0]) + "."
			case there:
				p.Forms = append(p.Forms, formView{Title: "Keep the change", Action: roleURL(name) + "/keep", Quiet: true, Hidden: hidden("was", customRole{Permissions: now.Permissions}.print()), Buttons: button("Keep"), Note: "Saves the role here as it is in " + a.Title + " now."})
			}
		}
	}
	if !admin || silent != nil || why != "" {
		p.Tables = append(p.Tables, permTable("Permissions", c.Permissions))
	}
	if admin && silent == nil {
		if why == "" {
			if offered, err := s.apps.Permissions(r.Context(), a.App); err != nil {
				s.log.Error("list permissions", "err", err)
				p.Tables = append(p.Tables, permTable("Permissions", c.Permissions))
			} else {
				p.Forms = append(p.Forms, formView{Title: "Change the role", Note: permNote, Action: roleURL(name) + "/save", Hidden: hidden("was", c.print()), Buttons: button("Save"),
					Fields: []field{{Name: "title", Type: "text", Label: "What it allows, in a few words", Value: c.Title, Required: true}}, Grid: permGrid(offered, c.Permissions)})
			}
		}
		p.Forms = append(p.Forms, formView{Title: "Delete this role", Note: "Only works when nobody has it and no bundle but admins holds it.", Action: roleURL(name) + "/delete", Quiet: true, Buttons: button("Delete")})
	}
	s.render(w, http.StatusOK, p)
}

func (s *Server) handleChangeRole(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !roleName.MatchString(name) {
		s.noRole(w)
		return
	}
	if !s.formOf(w, r, roleFormSize) {
		return
	}
	back := roleURL(name)
	r = r.WithContext(context.WithoutCancel(r.Context()))
	ctx := r.Context()
	s.accounts.Lock()
	defer s.accounts.Unlock()
	actor, h := s.admin(w, r, back)
	if actor == nil {
		return
	}
	a, _ := s.airflowApp()
	c, ok := s.customRole(name)
	if !ok {
		s.noRole(w)
		return
	}
	holders := h.everyoneWith(name)
	who := func() string {
		list, err := s.people(ctx)
		if err != nil {
			return fmt.Sprintf("%d people", len(holders))
		}
		return strings.Join(usernames(list, holders), ", ")
	}
	moved := func() { s.refuse(w, back, "The role changed meanwhile", "Please look at it again.") }
	var done bool
	switch r.PathValue("change") {
	case "save":
		if r.PostForm.Get("was") != c.print() {
			moved()
			return
		}
		next := c
		if next.Title = roleTitle(r.PostForm.Get("title")); next.Title == "" {
			s.refuse(w, back, "This description does not work", "It needs 1 to 100 characters.")
			return
		}
		if next.Permissions = s.wantedPerms(w, r, back); next.Permissions == nil {
			return
		}
		// The app adds this one to every role by itself, so the form does not decide about it.
		if always := (permission{"can_read", "Website"}); !slices.Contains(next.Permissions, always) && slices.Contains(c.Permissions, always) {
			next.Permissions = sortedPerms(append(next.Permissions, always))
		}
		added, removed := permDiff(c.Permissions, next.Permissions)
		text := permDiffText(name, added, removed)
		if len(added)+len(removed) == 0 {
			if next.Title == c.Title {
				done = true
				break
			}
			text = name + ": description \"" + next.Title + "\""
		} else if len(holders) > 0 && !s.confirm(w, r, back, "Change "+name+" for everybody who has it?", "It changes within a minute, also for people who are signed in: "+who()+". The changes: "+strings.TrimPrefix(text, name+": ")+".", "Yes, change it") {
			return
		}
		done = s.carryOut(w, r, len(added) > 0, by(actor, "role.change", nil, text), func() error { return s.saveRole(ctx, next, &c) })
	case "restore":
		done = s.carryOut(w, r, true, by(actor, "role.restore", nil, name), func() error { return s.saveRole(ctx, c, &c) })
	case "keep":
		live, err := s.checkApp(ctx, a.App)
		if err != nil {
			s.appSilent(w, back, a, err)
			return
		}
		now, there := live[name]
		kept := c
		kept.Permissions = sortedPerms(now.Permissions)
		if !there || r.PostForm.Get("was") != kept.print() {
			moved()
			return
		}
		if len(now.Forbidden) > 0 || len(kept.Permissions) == 0 {
			s.refuse(w, back, "This change cannot be kept", "A custom role needs permissions, and may not have any that change roles, accounts or passwords. Put the role back instead.")
			return
		}
		added, removed := permDiff(c.Permissions, kept.Permissions)
		done = s.carryOut(w, r, true, by(actor, "role.keep", nil, permDiffText(name, added, removed)), func() error {
			v := verdict{Print: kept.print(), OK: true}
			if err := s.book.SaveRole(ctx, kept, v); err != nil {
				return err
			}
			s.keep(name, &kept, v)
			return nil
		})
	case "delete":
		direct := h.holders(name)
		bundles := slices.DeleteFunc(h.bundlesWith(name), func(b string) bool { return b == bundleAdmins })
		if len(direct)+len(bundles) > 0 {
			list, err := s.people(ctx)
			if err != nil {
				s.problem(w, r, "list people", err)
				return
			}
			s.refuse(w, back, "Somebody still has this role", "Take it away first. People: "+orNone(usernames(list, direct))+". Bundles: "+orNone(bundles)+".")
			return
		}
		if !s.confirm(w, r, back, "Delete the role "+name+"?", "It is deleted here and in "+a.Title+".", "Yes, delete it") {
			return
		}
		back = "/roles"
		done = s.carryOut(w, r, false, by(actor, "role.delete", nil, permDiffText(name, nil, c.Permissions)), func() error {
			if err := s.apps.Delete(ctx, c.App, name); err != nil {
				return err
			}
			if diff, _, _ := bundleDiff(bundleAdmins, intersect(h.bundles[bundleAdmins], name), nil); len(diff) > 0 {
				if err := s.roles.Change(ctx, diff); err != nil {
					s.checkSoon()
					return err
				}
			}
			if err := s.book.DeleteRole(ctx, name); err != nil {
				s.checkSoon()
				return err
			}
			s.state.mu.Lock()
			defer s.state.mu.Unlock()
			delete(s.state.custom, name)
			delete(s.state.verdicts, name)
			return nil
		})
	default:
		s.noRole(w)
		return
	}
	if done {
		http.Redirect(w, r, s.publicPath(back, nil), http.StatusSeeOther)
	}
}

func intersect(list []string, one string) []string {
	if slices.Contains(list, one) {
		return []string{one}
	}
	return nil
}
