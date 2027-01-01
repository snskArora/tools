package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	airflowRole = regexp.MustCompile(`^airflow\.[a-z0-9][a-z0-9_-]{1,40}$`)
	// Whoever may change roles, accounts or passwords can make themselves an admin.
	airflowForbidden = []string{"Roles", "Users", "Passwords", "Permissions", "Permission Views", "View Menus",
		"Actions", "List Roles", "List Users", "Permission Pairs", "Resources", "Security"}
	// Airflow gives this to every custom role by itself.
	airflowAlways = Permission{"can_read", "Website"}
	// What Airflow checks on a single DAG instead of on all of them.
	airflowPerDAG = []string{"can_read", "can_edit", "can_delete"}
)

const (
	pageSize = 100
	maxPages = 50
	tokenFor = 5 * time.Minute
)

// Airflow talks to the role API of the FAB auth manager, signed in as a local admin account.
type Airflow struct {
	base, user, password string
	hc                   *http.Client

	mu    sync.Mutex
	token string
	until time.Time
}

type airflowPair struct {
	Action struct {
		Name string `json:"name"`
	} `json:"action"`
	Resource struct {
		Name string `json:"name"`
	} `json:"resource"`
}

type airflowRoleBody struct {
	Name    string        `json:"name"`
	Actions []airflowPair `json:"actions"`
}

func toPairs(list []Permission) []airflowPair {
	out := make([]airflowPair, len(list))
	for i, p := range list {
		out[i].Action.Name, out[i].Resource.Name = p.Action, p.Resource
	}
	return out
}

func fromPairs(list []airflowPair) []Permission {
	out := make([]Permission, 0, len(list))
	for _, p := range list {
		out = append(out, Permission{p.Action.Name, p.Resource.Name})
	}
	return sorted(out)
}

func forbidden(list []Permission) []Permission {
	return slices.DeleteFunc(slices.Clone(list), func(p Permission) bool { return !slices.Contains(airflowForbidden, p.Resource) })
}

func (b airflowRoleBody) role() Role {
	perms := fromPairs(b.Actions)
	return Role{Name: b.Name, Permissions: perms, Forbidden: forbidden(perms)}
}

func (a *Airflow) send(ctx context.Context, method, path, token string, body any) (int, []byte, error) {
	var in io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		in = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, in)
	if err != nil {
		return 0, nil, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, b, err
}

func (a *Airflow) signIn(ctx context.Context, fresh bool) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !fresh && time.Now().Before(a.until) {
		return a.token, nil
	}
	a.until = time.Time{}
	status, b, err := a.send(ctx, http.MethodPost, "/auth/token", "", map[string]string{"username": a.user, "password": a.password})
	if err != nil {
		return "", err
	}
	var out struct {
		Token string `json:"access_token"`
	}
	if status != http.StatusCreated || json.Unmarshal(b, &out) != nil || out.Token == "" {
		return "", fmt.Errorf("sign-in to Airflow as %s: HTTP %d", a.user, status)
	}
	a.token, a.until = out.Token, time.Now().Add(tokenFor)
	return a.token, nil
}

func (a *Airflow) call(ctx context.Context, method, path string, body, out any) (int, error) {
	token, err := a.signIn(ctx, false)
	if err != nil {
		return 0, err
	}
	status, b, err := a.send(ctx, method, path, token, body)
	if err == nil && status == http.StatusUnauthorized {
		if token, err = a.signIn(ctx, true); err != nil {
			return 0, err
		}
		status, b, err = a.send(ctx, method, path, token, body)
	}
	if err != nil {
		return 0, err
	}
	switch {
	case status == http.StatusBadRequest || status == http.StatusUnprocessableEntity:
		var e struct {
			Detail string `json:"detail"`
		}
		json.Unmarshal(b, &e)
		return status, refused("Airflow refused it: " + e.Detail)
	case status >= 300:
		return status, fmt.Errorf("Airflow: %s %s: HTTP %d", method, path, status)
	case out != nil:
		if err := json.Unmarshal(b, out); err != nil {
			return status, fmt.Errorf("Airflow: %s %s: unreadable answer", method, path)
		}
	}
	return status, nil
}

// pages reads a list to its end; add returns how many entries the page had and how many there are in all.
func (a *Airflow) pages(ctx context.Context, path string, page func() any, add func(any) (int, int)) error {
	seen := 0
	for range maxPages {
		p := page()
		if _, err := a.call(ctx, http.MethodGet, path+"&limit="+strconv.Itoa(pageSize)+"&offset="+strconv.Itoa(seen), nil, p); err != nil {
			return err
		}
		n, total := add(p)
		if seen += n; seen >= total {
			return nil
		}
		if n == 0 {
			break
		}
	}
	return errors.New("Airflow: the list " + path + " did not end")
}

func (a *Airflow) Roles(ctx context.Context) ([]Role, error) {
	type list struct {
		Roles []airflowRoleBody `json:"roles"`
		Total int               `json:"total_entries"`
	}
	var out []Role
	err := a.pages(ctx, "/auth/fab/v1/roles?order_by=name", func() any { return &list{} }, func(p any) (int, int) {
		l := p.(*list)
		for _, r := range l.Roles {
			out = append(out, r.role())
		}
		return len(l.Roles), l.Total
	})
	return out, err
}

func (a *Airflow) Permissions(ctx context.Context) ([]Permission, error) {
	type pairs struct {
		Actions []airflowPair `json:"actions"`
		Total   int           `json:"total_entries"`
	}
	type dags struct {
		DAGs []struct {
			ID string `json:"dag_id"`
		} `json:"dags"`
		Total int `json:"total_entries"`
	}
	var out []Permission
	err := a.pages(ctx, "/auth/fab/v1/permissions?order_by=id", func() any { return &pairs{} }, func(p any) (int, int) {
		l := p.(*pairs)
		for _, x := range fromPairs(l.Actions) {
			// Records of single DAGs outlive the DAG; the list of DAGs below is the current one. "DAG Run:" is deprecated.
			if !strings.HasPrefix(x.Resource, "DAG:") && !strings.HasPrefix(x.Resource, "DAG Run:") {
				out = append(out, x)
			}
		}
		return len(l.Actions), l.Total
	})
	if err != nil {
		return nil, err
	}
	err = a.pages(ctx, "/api/v2/dags?order_by=dag_id", func() any { return &dags{} }, func(p any) (int, int) {
		l := p.(*dags)
		for _, d := range l.DAGs {
			for _, action := range airflowPerDAG {
				out = append(out, Permission{action, "DAG:" + d.ID})
			}
		}
		return len(l.DAGs), l.Total
	})
	return slices.DeleteFunc(sorted(out), func(p Permission) bool { return slices.Contains(airflowForbidden, p.Resource) }), err
}

func (a *Airflow) Put(ctx context.Context, name string, perms []Permission) (Role, error) {
	if !airflowRole.MatchString(name) {
		return Role{}, refused("A custom Airflow role is called airflow.<name>, of lowercase letters, digits, - and _.")
	}
	for _, p := range perms {
		if p.Action == "" || p.Resource == "" {
			return Role{}, refused("A permission needs an action and a resource.")
		}
	}
	if bad := forbidden(perms); len(bad) > 0 {
		return Role{}, refused("Not allowed in a custom role: " + bad[0].Action + " on " + bad[0].Resource + ".")
	}
	want := sorted(append(slices.Clone(perms), airflowAlways))
	path := "/auth/fab/v1/roles"
	body := airflowRoleBody{Name: name, Actions: toPairs(want)}
	status, err := a.call(ctx, http.MethodPatch, path+"/"+url.PathEscape(name), body, nil)
	if status == http.StatusNotFound {
		_, err = a.call(ctx, http.MethodPost, path, body, nil)
	}
	if err != nil {
		return Role{}, err
	}
	// The answer repeats what was asked for, whatever was saved. Only reading it again shows the truth.
	var saved airflowRoleBody
	if _, err := a.call(ctx, http.MethodGet, path+"/"+url.PathEscape(name), nil, &saved); err != nil {
		return Role{}, err
	}
	role := saved.role()
	if !slices.Equal(role.Permissions, want) {
		return role, errDiffers
	}
	return role, nil
}

func (a *Airflow) Delete(ctx context.Context, name string) error {
	if !airflowRole.MatchString(name) {
		return refused("Only custom roles can be deleted.")
	}
	status, err := a.call(ctx, http.MethodDelete, "/auth/fab/v1/roles/"+url.PathEscape(name), nil, nil)
	if status == http.StatusNotFound {
		return nil
	}
	return err
}
