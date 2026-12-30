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
)

const maxBody = 1 << 20

type apiError struct {
	Method string
	Path   string
	Status int
}

func (e *apiError) Error() string {
	return fmt.Sprintf("%s %s: unexpected status %d", e.Method, e.Path, e.Status)
}

type call struct {
	method string
	base   string
	path   string
	query  url.Values
	cookie string
	bearer string
	body   any
}

// do sends the call and returns the status and body for any status listed in accept.
func do(ctx context.Context, hc *http.Client, c call, accept ...int) (int, []byte, error) {
	target := c.base + c.path
	if len(c.query) > 0 {
		target += "?" + c.query.Encode()
	}
	var reader io.Reader
	if c.body != nil {
		b, err := json.Marshal(c.body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, c.method, target, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	resp, err := hc.Do(req)
	if err != nil {
		// The client's error carries the full URL; its query can hold challenges and tokens.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, fmt.Errorf("%s %s: %w", c.method, c.path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: %w", c.method, c.path, err)
	}
	for _, s := range accept {
		if resp.StatusCode == s {
			return resp.StatusCode, b, nil
		}
	}
	return resp.StatusCode, nil, &apiError{Method: c.method, Path: c.path, Status: resp.StatusCode}
}

func decode(b []byte, v any, what string) error {
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("decode %s: %w", what, err)
	}
	return nil
}
