package main

import (
	"cmp"
	"context"
	"errors"
	"slices"
)

type Permission struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
}

type Role struct {
	Name        string       `json:"name"`
	Permissions []Permission `json:"permissions"`
	// Forbidden are those of the permissions that lead to full control of the app. No custom role may have them.
	Forbidden []Permission `json:"forbidden,omitempty"`
}

// App is one app whose roles can be read and made.
type App interface {
	Roles(ctx context.Context) ([]Role, error)
	// Permissions lists everything a custom role may be given.
	Permissions(ctx context.Context) ([]Permission, error)
	// Put makes the role hold exactly these permissions and returns it as the app then has it.
	Put(ctx context.Context, name string, perms []Permission) (Role, error)
	// Delete succeeds when the role is gone, also when it never existed.
	Delete(ctx context.Context, name string) error
}

// refused is an error the caller can do something about; its text is meant for people.
type refused string

func (r refused) Error() string { return string(r) }

var errDiffers = errors.New("the app says the role was saved, but it has other permissions")

func sorted(list []Permission) []Permission {
	out := slices.Clone(list)
	slices.SortFunc(out, func(a, b Permission) int {
		return cmp.Or(cmp.Compare(a.Resource, b.Resource), cmp.Compare(a.Action, b.Action))
	})
	return slices.Compact(out)
}
