// Package fetcher is JSpecter's HTTP client: rate limited, retrying, size
// capped, proxy aware, and scope-aware on redirects.
package fetcher

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// ErrTooLarge is returned when a response exceeds the size cap.
var ErrTooLarge = errors.New("response exceeds max size")

// Limiter is a shared token-bucket style rate limiter. A nil *Limiter means
// "no limit".
type Limiter struct{ ticker *time.Ticker }

// NewLimiter allows `rate` requests per second across all users of it.
func NewLimiter(rate float64) *Limiter {
	if rate <= 0 {
		return nil
	}
	d := time.Duration(float64(time.Second) / rate)
	if d < time.Millisecond {
		d = time.Millisecond
	}
	return &Limiter{ticker: time.NewTicker(d)}
}

// Wait blocks until the next request may be sent.
func (l *Limiter) Wait(ctx context.Context) error {
	if l == nil {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-l.ticker.C:
		return nil
	}
}

// Stop releases the limiter's timer.
func (l *Limiter) Stop() {
	if l != nil {
		l.ticker.Stop()
	}
}

// Options configures a Client.
type Options struct {
	Timeout         time.Duration
	Retries         int
	Headers         map[string]string
	UserAgent       string
	Proxy           string
	Insecure        bool
	FollowRedirects bool
	MaxBytes        int64
	Delay           time.Duration
	Limiter         *Limiter
	// InScope, when set, stops redirects that leave the allowed hosts.
	InScope func(host string) bool
}

// Response is a fetched document.
type Response struct {
	URL         string // final URL after redirects
	Status      int
	ContentType string
	Body        []byte
}

// Client performs GET requests.
type Client struct {
	hc *http.Client
	o  Options
}

// New builds a Client.
func New(o Options) (*Client, error) {
	if o.Timeout <= 0 {
		o.Timeout = 15 * time.Second
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = 10 << 20
	}
	if o.UserAgent == "" {
		o.UserAgent = "Mozilla/5.0 (compatible; JSpecter)"
	}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: o.Insecure}, //nolint:gosec // opt-in via --insecure
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if o.Proxy != "" {
		pu, err := url.Parse(o.Proxy)
		if err != nil {
			return nil, fmt.Errorf("--proxy: %w", err)
		}
		tr.Proxy = http.ProxyURL(pu)
	} else {
		tr.Proxy = http.ProxyFromEnvironment
	}
	hc := &http.Client{Transport: tr}
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !o.FollowRedirects || len(via) >= 5 {
			return http.ErrUseLastResponse
		}
		if o.InScope != nil && !o.InScope(req.URL.Hostname()) {
			return http.ErrUseLastResponse // never follow a redirect out of scope
		}
		return nil
	}
	return &Client{hc: hc, o: o}, nil
}

// Get fetches rawURL with the client's default timeout and size cap.
func (c *Client) Get(ctx context.Context, rawURL string) (*Response, error) {
	return c.GetEx(ctx, rawURL, c.o.Timeout, c.o.MaxBytes)
}

// GetEx fetches rawURL with a custom timeout and size cap (used for large
// archive listings). It retries network errors, 429 and 5xx with backoff.
// Other HTTP statuses (404, 403, ...) are returned, not treated as errors.
func (c *Client) GetEx(ctx context.Context, rawURL string, timeout time.Duration, maxBytes int64) (*Response, error) {
	var lastErr error
	for attempt := 0; attempt <= c.o.Retries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<uint(attempt-1)) * time.Second
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}
		if err := c.o.Limiter.Wait(ctx); err != nil {
			return nil, err
		}
		if c.o.Delay > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(c.o.Delay):
			}
		}
		resp, retry, err := c.once(ctx, rawURL, timeout, maxBytes)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if !retry {
			break
		}
	}
	return nil, lastErr
}

func (c *Client) once(ctx context.Context, rawURL string, timeout time.Duration, maxBytes int64) (*Response, bool, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", c.o.UserAgent)
	req.Header.Set("Accept", "*/*")
	for k, v := range c.o.Headers {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return nil, true, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, true, err
	}
	if int64(len(body)) > maxBytes {
		return nil, false, ErrTooLarge
	}
	return &Response{
		URL:         resp.Request.URL.String(),
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        body,
	}, false, nil
}
