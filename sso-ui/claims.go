package main

import "slices"

// sessionClaim ties the tokens to the Kratos session they were issued under. It travels only in
// the access token's server-side data, never in the ID token an app sees.
const sessionClaim = "sso_session"

// claimsFor builds the claims an app receives. Groups are always included; email and
// profile claims follow the granted scopes.
func claimsFor(id Identity, scopes []string, sessionID string) TokenClaims {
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
	access := build()
	access[sessionClaim] = sessionID
	return TokenClaims{IDToken: build(), AccessToken: access}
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
