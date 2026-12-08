package collector

import (
	"context"
	stdhtml "html"
	"net/url"
	"regexp"
	"strings"

	"github.com/jspecter/jspecter/internal/fetcher"
)

var (
	scriptSrcRe = regexp.MustCompile(`(?is)<script\b[^>]*?\bsrc\s*=\s*["']?([^"'\s>]+)`)
	linkHrefRe  = regexp.MustCompile(`(?is)<link\b[^>]*?\bhref\s*=\s*["']([^"']+)["']`)
	quotedJSRe  = regexp.MustCompile(`["']([^"'\s<>]*/[^"'\s<>]*\.m?js(?:\?[^"'\s<>]*)?)["']`)
)

func looksJS(ref string) bool {
	if i := strings.IndexAny(ref, "?#"); i >= 0 {
		ref = ref[:i]
	}
	ref = strings.ToLower(ref)
	return strings.HasSuffix(ref, ".js") || strings.HasSuffix(ref, ".mjs")
}

// ExtractScriptURLs finds script URLs in an HTML page and resolves them
// against base: <script src>, modulepreload/preload <link> tags, and quoted
// "/path/file.js" strings (covers webpack/Next.js bootstrap snippets).
func ExtractScriptURLs(base string, page []byte) []string {
	bu, err := url.Parse(base)
	if err != nil {
		return nil
	}
	text := string(page)
	seen := map[string]bool{}
	var out []string
	add := func(ref string) {
		ref = strings.TrimSpace(stdhtml.UnescapeString(ref))
		if ref == "" || strings.HasPrefix(ref, "data:") || strings.HasPrefix(ref, "javascript:") || strings.HasPrefix(ref, "#") {
			return
		}
		u, err := url.Parse(ref)
		if err != nil {
			return
		}
		abs := bu.ResolveReference(u).String()
		if !seen[abs] {
			seen[abs] = true
			out = append(out, abs)
		}
	}
	for _, m := range scriptSrcRe.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	for _, m := range linkHrefRe.FindAllStringSubmatch(text, -1) {
		if looksJS(m[1]) {
			add(m[1])
		}
	}
	for _, m := range quotedJSRe.FindAllStringSubmatch(text, -1) {
		add(m[1])
	}
	return out
}

// HTMLScripts fetches a target's homepage (trying each base URL in order, so
// https before http) and returns the script URLs it references.
func HTMLScripts(ctx context.Context, c *fetcher.Client, bases []string) ([]string, error) {
	var lastErr error
	for _, b := range bases {
		resp, err := c.Get(ctx, strings.TrimRight(b, "/")+"/")
		if err != nil {
			lastErr = err
			continue
		}
		if len(resp.Body) == 0 {
			continue
		}
		base := resp.URL
		if base == "" {
			base = strings.TrimRight(b, "/") + "/"
		}
		return ExtractScriptURLs(base, resp.Body), nil
	}
	return nil, lastErr
}
