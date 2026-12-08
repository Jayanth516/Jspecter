// Package collector holds JSpecter's built-in (no external tool needed) URL
// collectors.
package collector

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jspecter/jspecter/internal/fetcher"
)

// WaybackCDX is the Wayback Machine CDX endpoint (a variable so tests can
// point it at a local server).
var WaybackCDX = "https://web.archive.org/cdx/search/cdx"

// Wayback returns archived JS-looking URLs for host.
func Wayback(ctx context.Context, c *fetcher.Client, host string, subdomains bool, sinceYear, limit int) ([]string, error) {
	q := url.Values{}
	if subdomains {
		q.Set("url", host)
		q.Set("matchType", "domain")
	} else {
		q.Set("url", host+"/*")
	}
	q.Set("output", "text")
	q.Set("fl", "original")
	q.Set("collapse", "urlkey")
	q.Set("filter", `original:.*\.(js|mjs|map)(\?.*)?$`)
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if sinceYear > 0 {
		q.Set("from", strconv.Itoa(sinceYear))
	}
	resp, err := c.GetEx(ctx, WaybackCDX+"?"+q.Encode(), 120*time.Second, 64<<20)
	if err != nil {
		return nil, err
	}
	if resp.Status != 200 {
		return nil, fmt.Errorf("wayback: HTTP %d", resp.Status)
	}
	return splitFirstField(string(resp.Body)), nil
}

func splitFirstField(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 {
			out = append(out, f[0])
		}
	}
	return out
}
