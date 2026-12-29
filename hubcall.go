package wavvon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// jsonCall sends one authenticated request to this client's hub (bearer,
// retry and re-login on 401 as for every call) and decodes a 2xx answer into
// out. A 4xx other than 429 is *HubError; an exhausted retry budget is
// *HubUnavailableError.
func (c *Client) jsonCall(ctx context.Context, method, path string, query url.Values, body, out any) error {
	req, err := newJSONRequest(ctx, method, c.HubURL+path, query, body)
	if err != nil {
		return err
	}
	res, err := c.do(req)
	if err != nil {
		return err
	}
	return decodeAnswer(res, method, path, out)
}

// hubCall is an unauthenticated request to any hub (an identity write whose
// signature is the proof, or a public read), retried like every call. quick
// caps the attempts at two, for a lookup that is only a best effort.
func (c *Client) hubCall(ctx context.Context, hub, method, path string, body, out any, quick bool) error {
	req, err := newJSONRequest(ctx, method, trimURL(hub)+path, nil, body)
	if err != nil {
		return err
	}
	retry := c.opts.Retry
	if quick && (retry.MaxAttempts <= 0 || retry.MaxAttempts > 2) {
		retry.MaxAttempts = 2
	}
	res, err := DoWithRetry(ctx, retry, func(ctx context.Context) (*http.Response, error) {
		r := req.Clone(ctx)
		if req.GetBody != nil {
			b, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			r.Body = b
		}
		return c.http.Do(r)
	})
	if err != nil {
		return err
	}
	return decodeAnswer(res, method, path, out)
}

func newJSONRequest(ctx context.Context, method, u string, query url.Values, body any) (*http.Request, error) {
	var b []byte
	if body != nil {
		var err error
		if b, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rdr io.Reader
	if b != nil {
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return nil, err
	}
	if b != nil {
		req.Header.Set("Content-Type", "application/json")
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
	}
	return req, nil
}

func decodeAnswer(res *http.Response, method, path string, out any) error {
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return &HubError{Status: res.StatusCode, Body: string(data)}
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("wavvon: %s %s: unexpected response: %w", method, path, err)
	}
	return nil
}

// hubStatus is the status of a *HubError, or 0.
func hubStatus(err error) int {
	var he *HubError
	if errors.As(err, &he) {
		return he.Status
	}
	return 0
}

// isConflict reports a 409 whose body names what.
func isConflict(err error, what string) bool {
	var he *HubError
	return errors.As(err, &he) && he.Status == http.StatusConflict && strings.Contains(he.Body, what)
}

func trimURL(u string) string { return strings.TrimRight(u, "/") }
