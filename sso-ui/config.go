package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
)

var appOrigin = regexp.MustCompile(`^https://(\*\.)?[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

type Link struct {
	Label string
	URL   string
}

type Config struct {
	Listen       string
	HookListen   string
	PublicURL    string
	KratosPublic string
	KratosAdmin  string
	HydraAdmin   string
	KetoRead     string
	KetoWrite    string
	RolesDir     string
	DatabaseURL  string
	Reconciler   string
	ReconcileKey string
	HookKey      string
	GitHubAPI    string
	LookupListen string
	LookupKey    string
	LookupClient string
	Links        []Link
	AppOrigins   []string
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func baseURL(key string, wantHTTPS bool) (string, error) {
	raw := os.Getenv(key)
	u, err := url.Parse(raw)
	if raw == "" || err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("%s must be an absolute http(s) URL", key)
	}
	if wantHTTPS && u.Scheme != "https" {
		return "", fmt.Errorf("%s must use https", key)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("%s must not carry a query, fragment or credentials", key)
	}
	return strings.TrimRight(raw, "/"), nil
}

func parseLinks(raw string) ([]Link, error) {
	var links []Link
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		label, target, ok := strings.Cut(item, "=")
		u, err := url.Parse(target)
		if !ok || label == "" || err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("SSO_LINKS entry %q must look like Label=https://host/path", item)
		}
		links = append(links, Link{Label: strings.TrimSpace(label), URL: target})
	}
	return links, nil
}

func loadConfig() (Config, error) {
	c := Config{
		Listen:       env("SSO_LISTEN", ":3000"),
		HookListen:   env("SSO_HOOK_LISTEN", ":3001"),
		LookupListen: env("SSO_LOOKUP_LISTEN", ":3002"),
		LookupClient: os.Getenv("LOOKUP_CLIENT"),
	}
	var errs []error
	set := func(dst *string, key string, https bool) {
		v, err := baseURL(key, https)
		if err != nil {
			errs = append(errs, err)
		}
		*dst = v
	}
	set(&c.PublicURL, "SSO_PUBLIC_URL", true)
	set(&c.KratosPublic, "KRATOS_PUBLIC_URL", false)
	set(&c.KratosAdmin, "KRATOS_ADMIN_URL", false)
	set(&c.HydraAdmin, "HYDRA_ADMIN_URL", false)
	set(&c.KetoRead, "KETO_READ_URL", false)
	set(&c.KetoWrite, "KETO_WRITE_URL", false)
	if c.RolesDir = os.Getenv("SSO_ROLES_DIR"); c.RolesDir == "" {
		errs = append(errs, errors.New("SSO_ROLES_DIR must be the folder with the role files"))
	}

	c.GitHubAPI = env("GITHUB_API_URL", "https://api.github.com")

	readKey := func(name string) string {
		path := os.Getenv(name + "_FILE")
		if path == "" {
			return os.Getenv(name)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s_FILE: %w", name, err))
		}
		return strings.TrimSpace(string(b))
	}
	c.HookKey = readKey("TOKEN_HOOK_KEY")
	if len(c.HookKey) < 32 {
		errs = append(errs, errors.New("the token hook key (TOKEN_HOOK_KEY_FILE or TOKEN_HOOK_KEY) must be at least 32 characters"))
	}

	if c.DatabaseURL = readKey("SSO_DB_URL"); c.DatabaseURL == "" {
		errs = append(errs, errors.New("the change log needs a database (SSO_DB_URL_FILE or SSO_DB_URL)"))
	}

	if os.Getenv("RECONCILER_URL") != "" {
		set(&c.Reconciler, "RECONCILER_URL", false)
		if c.ReconcileKey = readKey("RECONCILER_KEY"); len(c.ReconcileKey) < 32 {
			errs = append(errs, errors.New("RECONCILER_URL needs its key (RECONCILER_KEY_FILE or RECONCILER_KEY) of at least 32 characters"))
		}
	}

	if c.LookupClient != "" {
		c.LookupKey = readKey("LOOKUP_KEY")
		if len(c.LookupKey) < 32 || c.LookupKey == c.HookKey {
			errs = append(errs, errors.New("LOOKUP_CLIENT needs its own key (LOOKUP_KEY_FILE or LOOKUP_KEY) of at least 32 characters"))
		}
	}

	links, err := parseLinks(os.Getenv("SSO_LINKS"))
	if err != nil {
		errs = append(errs, err)
	}
	c.Links = links

	for _, o := range strings.Fields(os.Getenv("SSO_APP_ORIGINS")) {
		if !appOrigin.MatchString(o) {
			errs = append(errs, fmt.Errorf("SSO_APP_ORIGINS entry %q must look like https://host or https://*.domain", o))
			continue
		}
		c.AppOrigins = append(c.AppOrigins, o)
	}
	return c, errors.Join(errs...)
}
