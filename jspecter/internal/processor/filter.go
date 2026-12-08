// Package processor normalizes, filters and dedupes collected URLs.
package processor

import (
	"bufio"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
)

// Normalize returns a cleaned URL and a dedupe key (host + path, so the same
// file served over http/https or with cache-busting queries counts once).
func Normalize(raw string) (clean, key string, ok bool) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "//") {
		raw = "https:" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", false
	}
	u.Fragment = ""
	u.Host = strings.ToLower(u.Host)
	return u.String(), u.Host + u.EscapedPath(), true
}

// HasExt reports whether p ends in one of exts (with or without leading dot).
func HasExt(p string, exts []string) bool {
	p = strings.ToLower(p)
	for _, e := range exts {
		e = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(e), "."))
		if e != "" && strings.HasSuffix(p, "."+e) {
			return true
		}
	}
	return false
}

// IsJS reports whether the URL path looks like a JavaScript asset.
func IsJS(clean string, exts []string) bool {
	u, err := url.Parse(clean)
	if err != nil {
		return false
	}
	return HasExt(u.Path, exts)
}

var vendorRe = regexp.MustCompile(`(?i)^(?:jquery|jquery-ui|react|react-dom|angular|vue|bootstrap|lodash|underscore|moment|popper|d3|gtag|gtm|analytics|fbevents|hotjar|polyfills?|modernizr)(?:[.\-][\w.\-]*)?\.m?js$`)

// IsVendor reports whether the URL is a well-known third-party library (or
// matches a substring from the user's allowlist file).
func IsVendor(clean string, extra []string) bool {
	u, err := url.Parse(clean)
	if err != nil {
		return false
	}
	if vendorRe.MatchString(path.Base(u.Path)) {
		return true
	}
	low := strings.ToLower(clean)
	for _, s := range extra {
		if s != "" && strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// LoadAllowlist reads one lowercase substring per line (# comments allowed).
func LoadAllowlist(p string) ([]string, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.ToLower(strings.TrimSpace(sc.Text()))
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

// Entry is one unique JS URL and every source that reported it.
type Entry struct {
	URL     string
	Sources []string
}

// URLSet is a concurrency-safe, insertion-ordered set of unique JS URLs.
type URLSet struct {
	mu    sync.Mutex
	order []string
	m     map[string]*Entry
}

// NewURLSet creates an empty set.
func NewURLSet() *URLSet { return &URLSet{m: map[string]*Entry{}} }

// Add inserts raw; it returns true only if the URL was new.
func (s *URLSet) Add(raw, source string) bool {
	clean, key, ok := Normalize(raw)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, found := s.m[key]; found {
		for _, x := range e.Sources {
			if x == source {
				return false
			}
		}
		e.Sources = append(e.Sources, source)
		return false
	}
	s.m[key] = &Entry{URL: clean, Sources: []string{source}}
	s.order = append(s.order, key)
	return true
}

// Len returns the number of unique URLs.
func (s *URLSet) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.order)
}

// Entries returns the unique URLs in insertion order.
func (s *URLSet) Entries() []*Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Entry, 0, len(s.order))
	for _, k := range s.order {
		out = append(out, s.m[k])
	}
	return out
}
