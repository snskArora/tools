package main

import "slices"

// claimsFor builds the claims an app receives. Groups are always included; email and
// profile claims follow the granted scopes.
func claimsFor(id Identity, scopes []string) TokenClaims {
	groups := id.MetadataPublic.Groups
	if groups == nil {
		groups = []string{}
	}
	build := func() map[string]any {
		m := map[string]any{"groups": groups}
		if slices.Contains(scopes, "email") && id.Traits.Email != "" {
			m["email"] = id.Traits.Email
		}
		if slices.Contains(scopes, "profile") {
			m["preferred_username"] = id.Traits.Username
			if id.Traits.Name != "" {
				m["name"] = id.Traits.Name
			}
		}
		return m
	}
	return TokenClaims{IDToken: build(), AccessToken: build()}
}

// permitted reports whether the person is in at least one group the app allows.
// An app that declares no groups admits nobody.
func permitted(personGroups, allowed []string) bool {
	for _, g := range personGroups {
		if g != "" && slices.Contains(allowed, g) {
			return true
		}
	}
	return false
}
