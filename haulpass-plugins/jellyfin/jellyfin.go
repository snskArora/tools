// Command jellyfin is a haulpass plugin program: it asks a Jellyfin server to rescan its libraries after a haul stamped new files.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/snskArora/haulpass/plugin"
)

const Name = "jellyfin"

type Jellyfin struct {
	url, key string
	client   *http.Client
}

func New() plugin.Plugin { return &Jellyfin{} }

func (*Jellyfin) Name() string { return Name }

// Configure reads url and api_key. A missing key is taken from HAULPASS_JELLYFIN_API_KEY, or asked for once and
// kept in memory until haulpass exits.
func (j *Jellyfin) Configure(settings map[string]string, ask plugin.Asker) error {
	j.url = strings.TrimRight(strings.TrimSpace(settings["url"]), "/")
	u, err := url.Parse(j.url)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("url %q is not an http or https address: set url in [profile.<name>.plugin.jellyfin]", settings["url"])
	}
	j.key = strings.TrimSpace(settings["api_key"])
	if j.key == "" {
		j.key = strings.TrimSpace(os.Getenv("HAULPASS_JELLYFIN_API_KEY"))
	}
	if j.key == "" {
		if ask == nil {
			return errors.New("no API key: set HAULPASS_JELLYFIN_API_KEY")
		}
		if j.key, err = ask("Jellyfin API key for "+j.url, true); err != nil {
			return err
		}
		if j.key = strings.TrimSpace(j.key); j.key == "" {
			return errors.New("no API key given")
		}
	}
	j.client = &http.Client{Timeout: 20 * time.Second}
	return nil
}

func (j *Jellyfin) AfterHaul(ctx context.Context, r plugin.Report) (string, error) {
	if len(r.Stamped) == 0 {
		return "", nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, j.url+"/Library/Refresh", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", `MediaBrowser Token="`+j.key+`"`)
	resp, err := j.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return "", errors.New("Jellyfin refused the API key")
	case resp.StatusCode/100 != 2:
		return "", fmt.Errorf("Jellyfin answered %s", resp.Status)
	}
	return fmt.Sprintf("Jellyfin is scanning its libraries (%d new files)", len(r.Stamped)), nil
}

func main() { plugin.Serve(New()) }
