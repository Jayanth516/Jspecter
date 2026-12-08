// Package scope decides which hosts JSpecter is allowed to touch.
//
// Scope file format (one entry per line, '#' starts a comment):
//
//	app.example.com        exact host
//	*.example.com          example.com and every subdomain of it
//	re:^api[0-9]+\.corp\.  regular expression matched against the host
package scope

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Matcher is a set of host patterns.
type Matcher struct {
	exact  map[string]bool
	suffix []string
	res    []*regexp.Regexp
}

// NewMatcher returns an empty matcher (matches nothing).
func NewMatcher() *Matcher { return &Matcher{exact: map[string]bool{}} }

// Empty reports whether the matcher has no entries.
func (m *Matcher) Empty() bool {
	return len(m.exact) == 0 && len(m.suffix) == 0 && len(m.res) == 0
}

// Host extracts a lowercase hostname (no scheme, path or port) from s.
func Host(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") { // IPv6 literal
		if j := strings.Index(s, "]"); j >= 0 {
			return strings.ToLower(s[1:j])
		}
	}
	if i := strings.LastIndex(s, ":"); i >= 0 && strings.Count(s, ":") == 1 {
		s = s[:i]
	}
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

// Add parses one scope entry.
func (m *Matcher) Add(entry string) error {
	e := strings.TrimSpace(entry)
	if e == "" || strings.HasPrefix(e, "#") {
		return nil
	}
	if strings.HasPrefix(e, "re:") {
		re, err := regexp.Compile(strings.TrimPrefix(e, "re:"))
		if err != nil {
			return fmt.Errorf("scope: bad regex %q: %w", e, err)
		}
		m.res = append(m.res, re)
		return nil
	}
	wild := false
	if strings.HasPrefix(e, "*.") {
		wild = true
		e = e[2:]
	}
	h := Host(e)
	if h == "" {
		return nil
	}
	m.exact[h] = true
	if wild {
		m.suffix = append(m.suffix, "."+h)
	}
	return nil
}

// Match reports whether host matches any entry.
func (m *Matcher) Match(host string) bool {
	h := Host(host)
	if h == "" {
		return false
	}
	if m.exact[h] {
		return true
	}
	for _, s := range m.suffix {
		if strings.HasSuffix(h, s) {
			return true
		}
	}
	for _, re := range m.res {
		if re.MatchString(h) {
			return true
		}
	}
	return false
}

// LoadFile reads a scope file. A missing or empty file is an error, so a typo
// in --scope can never silently widen (or empty) the scope.
func LoadFile(path string) (*Matcher, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("scope file: %w", err)
	}
	defer f.Close()
	m := NewMatcher()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if err := m.Add(line); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if m.Empty() {
		return nil, fmt.Errorf("scope file %s has no usable entries", path)
	}
	return m, nil
}

// Policy combines include and exclude rules.
type Policy struct {
	include *Matcher
	exclude *Matcher
}

// NewPolicy builds the scope policy. With an include file, only hosts it
// matches are allowed. Without one, the targets themselves are the scope
// (plus their subdomains when subdomains is true).
func NewPolicy(targetHosts []string, includeFile, excludeFile string, subdomains bool) (*Policy, error) {
	p := &Policy{exclude: NewMatcher()}
	if includeFile != "" {
		m, err := LoadFile(includeFile)
		if err != nil {
			return nil, err
		}
		p.include = m
	} else {
		p.include = NewMatcher()
		for _, t := range targetHosts {
			if err := p.include.Add(t); err != nil {
				return nil, err
			}
			if subdomains {
				if h := Host(t); h != "" {
					_ = p.include.Add("*." + h)
				}
			}
		}
	}
	if excludeFile != "" {
		m, err := LoadFile(excludeFile)
		if err != nil {
			return nil, err
		}
		p.exclude = m
	}
	return p, nil
}

// Allowed reports whether host may be contacted.
func (p *Policy) Allowed(host string) bool {
	return p.include.Match(host) && !p.exclude.Match(host)
}
