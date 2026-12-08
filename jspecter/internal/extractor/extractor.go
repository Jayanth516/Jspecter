// Package extractor finds endpoints, parameters, secrets, domains, buckets,
// GraphQL operations and risky sinks in JavaScript source.
//
// NOTE: the rules below are built in for the first working release. Stage 5
// moves them into YAML files under rules/ and adds AST-based extraction.
package extractor

import (
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/jspecter/jspecter/internal/model"
)

// Options controls extraction.
type Options struct {
	Categories map[string]bool // empty or containing "all" = everything
	MinEntropy float64         // for generic "key = value" secrets
	MaxPerRule int             // cap per rule per file (default 500)
	// RedactSecrets masks secret values inside every Match.Snippet. Snippets
	// are built from a redacted copy of the source so a long secret that the
	// snippet window cuts in half is still masked instead of leaking a prefix.
	RedactSecrets bool
}

// Match is one extracted item.
type Match struct {
	Type       model.FindingType
	Value      string
	RuleID     string
	Line       int
	Snippet    string
	Confidence model.Confidence
}

type rule struct {
	id      string
	cat     string
	typ     model.FindingType
	conf    model.Confidence
	re      *regexp.Regexp
	group   int
	entropy bool
}

func mk(id, cat string, typ model.FindingType, conf model.Confidence, pattern string, group int, entropy bool) rule {
	return rule{id: id, cat: cat, typ: typ, conf: conf, re: regexp.MustCompile(pattern), group: group, entropy: entropy}
}

var rules = []rule{
	// --- secrets -----------------------------------------------------------
	mk("aws-access-key", "secrets", model.TypeSecret, model.ConfidenceHigh, `\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`, 0, false),
	mk("google-api-key", "secrets", model.TypeSecret, model.ConfidenceMedium, `\bAIza[0-9A-Za-z_\-]{35}\b`, 0, false),
	mk("github-token", "secrets", model.TypeSecret, model.ConfidenceHigh, `\bgh[pousr]_[A-Za-z0-9]{36,}\b`, 0, false),
	mk("slack-token", "secrets", model.TypeSecret, model.ConfidenceHigh, `\bxox[baprs]-[A-Za-z0-9\-]{10,}\b`, 0, false),
	mk("stripe-live-key", "secrets", model.TypeSecret, model.ConfidenceHigh, `\b[sr]k_live_[0-9A-Za-z]{16,}\b`, 0, false),
	mk("razorpay-key", "secrets", model.TypeSecret, model.ConfidenceMedium, `\brzp_(?:live|test)_[A-Za-z0-9]{14,}\b`, 0, false),
	mk("sendgrid-key", "secrets", model.TypeSecret, model.ConfidenceHigh, `\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b`, 0, false),
	mk("jwt", "secrets", model.TypeSecret, model.ConfidenceMedium, `\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`, 0, false),
	mk("private-key", "secrets", model.TypeSecret, model.ConfidenceHigh, `-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----`, 0, false),
	mk("generic-secret", "secrets", model.TypeSecret, model.ConfidenceMedium,
		`(?i)(?:api[_\-]?key|apikey|secret|token|passwd|password|client[_\-]?secret|auth[_\-]?key|access[_\-]?key)["']?\s*[:=]\s*["']([A-Za-z0-9_\-/+=.]{16,})["']`, 1, true),

	// --- buckets / cloud storage ----------------------------------------------
	mk("s3-bucket", "buckets", model.TypeBucket, model.ConfidenceMedium, `\b[a-z0-9][a-z0-9.\-]{2,62}\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com\b`, 0, false),
	mk("s3-path-bucket", "buckets", model.TypeBucket, model.ConfidenceMedium, `\bs3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com/[a-z0-9][a-z0-9.\-]{2,62}`, 0, false),
	mk("firebase-db", "buckets", model.TypeBucket, model.ConfidenceMedium, `\b[a-z0-9\-]+(?:-default-rtdb)?\.(?:[a-z0-9\-]+\.)?firebaseio\.com`, 0, false),
	mk("azure-blob", "buckets", model.TypeBucket, model.ConfidenceMedium, `\b[a-z0-9][a-z0-9.\-]{2,62}\.blob\.core\.windows\.net\b`, 0, false),
	mk("gcs-bucket", "buckets", model.TypeBucket, model.ConfidenceMedium, `\bstorage\.googleapis\.com/[a-z0-9][a-z0-9._\-]{2,62}`, 0, false),

	// --- graphql ------------------------------------------------------------
	mk("graphql-operation", "graphql", model.TypeGraphQL, model.ConfidenceLow, `\b(?:query|mutation)\s+[A-Za-z_]\w*\s*(?:\([^)]{0,200}\))?\s*\{`, 0, false),

	// --- risky sinks --------------------------------------------------------
	mk("sink-innerhtml", "sinks", model.TypeSink, model.ConfidenceLow, `\.(?:innerHTML|outerHTML)\s*=[^=]`, 0, false),
	mk("sink-document-write", "sinks", model.TypeSink, model.ConfidenceLow, `\bdocument\.write(?:ln)?\s*\(`, 0, false),
	mk("sink-eval", "sinks", model.TypeSink, model.ConfidenceLow, `\beval\s*\(`, 0, false),
	mk("sink-insert-adjacent-html", "sinks", model.TypeSink, model.ConfidenceLow, `\.insertAdjacentHTML\s*\(`, 0, false),
	mk("sink-postmessage-listener", "sinks", model.TypeSink, model.ConfidenceMedium, `addEventListener\(\s*["']message["']`, 0, false),
}

var (
	endpointRe    = regexp.MustCompile(`["'\x60]((?:https?:)?//[A-Za-z0-9._~:/?#@!$&()*+,;=%{}\[\]\-]{4,}|/[A-Za-z0-9_./{}:?=&%@~+,;\-]{2,})["'\x60]`)
	interestingRe = regexp.MustCompile(`(?i)api|graphql|auth|token|oauth|upload|download|admin|internal|v[0-9]+/`)
	routeRe       = regexp.MustCompile(`(?i)/(?:admin|internal|debug|actuator|swagger|console|manage|private|staging|backoffice)\b`)
	paramKeyRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,39}$`)
)

var staticExts = []string{".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".webp", ".mp4", ".mp3"}

var noiseHosts = []string{"w3.org", "schema.org", "ogp.me", "xmlns.com", "purl.org", "mozilla.org", "reactjs.org", "fb.me", "apache.org"}

// Extract scans content and returns de-duplicated matches.
func Extract(content string, opt Options) []Match {
	if opt.MaxPerRule <= 0 {
		opt.MaxPerRule = 500
	}
	all := len(opt.Categories) == 0 || opt.Categories["all"]
	want := func(cat string) bool { return all || opt.Categories[cat] }

	li := newLineIndex(content)
	snipContent := content
	if opt.RedactSecrets {
		snipContent = redactSecrets(content, opt)
	}
	var out []Match
	seen := map[string]bool{}
	add := func(m Match) bool {
		k := string(m.Type) + "\x00" + m.RuleID + "\x00" + m.Value
		if seen[k] {
			return false
		}
		seen[k] = true
		out = append(out, m)
		return true
	}

	for _, r := range rules {
		if !want(r.cat) {
			continue
		}
		count := 0
		for _, loc := range r.re.FindAllStringSubmatchIndex(content, -1) {
			s, e := loc[0], loc[1]
			if r.group > 0 && len(loc) > 2*r.group+1 && loc[2*r.group] >= 0 {
				s, e = loc[2*r.group], loc[2*r.group+1]
			}
			val := content[s:e]
			if r.typ == model.TypeSecret && !acceptSecret(val, r.entropy, opt.MinEntropy) {
				continue
			}
			if add(Match{Type: r.typ, Value: val, RuleID: r.id, Line: li.line(s), Snippet: snippet(snipContent, s, e), Confidence: r.conf}) {
				count++
				if count >= opt.MaxPerRule {
					break
				}
			}
		}
	}

	if want("endpoints") || want("params") || want("domains") || want("routes") {
		n := 0
		for _, loc := range endpointRe.FindAllStringSubmatchIndex(content, -1) {
			s, e := loc[2], loc[3]
			val := content[s:e]
			if !keepEndpoint(val) {
				continue
			}
			n++
			if n > opt.MaxPerRule*10 {
				break
			}
			line, sn := li.line(s), snippet(snipContent, s, e)
			if want("endpoints") {
				conf := model.ConfidenceLow
				if interestingRe.MatchString(val) {
					conf = model.ConfidenceMedium
				}
				add(Match{Type: model.TypeEndpoint, Value: val, RuleID: "native-endpoint", Line: line, Snippet: sn, Confidence: conf})
			}
			if (want("endpoints") || want("routes")) && routeRe.MatchString(val) {
				add(Match{Type: model.TypeInternalRoute, Value: val, RuleID: "native-internal-route", Line: line, Snippet: sn, Confidence: model.ConfidenceMedium})
			}
			if want("params") {
				for _, k := range queryKeys(val) {
					add(Match{Type: model.TypeParam, Value: k, RuleID: "native-param", Line: line, Snippet: sn, Confidence: model.ConfidenceLow})
				}
			}
			if want("domains") {
				if h := hostOf(val); h != "" && !isNoiseHost(h) {
					add(Match{Type: model.TypeDomain, Value: h, RuleID: "native-domain", Line: line, Snippet: sn, Confidence: model.ConfidenceLow})
				}
			}
		}
	}
	return out
}

// redactSecrets returns a copy of content with every detected secret replaced
// by a same-length masked string. Lengths are preserved so snippet windows
// computed on the original content stay valid.
func redactSecrets(content string, opt Options) string {
	b := []byte(content)
	for _, r := range rules {
		if r.typ != model.TypeSecret {
			continue
		}
		for _, loc := range r.re.FindAllStringSubmatchIndex(content, -1) {
			s, e := loc[0], loc[1]
			if r.group > 0 && len(loc) > 2*r.group+1 && loc[2*r.group] >= 0 {
				s, e = loc[2*r.group], loc[2*r.group+1]
			}
			val := content[s:e]
			if !acceptSecret(val, r.entropy, opt.MinEntropy) {
				continue
			}
			copy(b[s:e], maskSameLength(val))
		}
	}
	return string(b)
}

// maskSameLength keeps a few edge characters and stars the rest without
// changing the byte length, so it can be overlaid in place.
func maskSameLength(v string) string {
	n := len(v)
	if n <= 12 {
		return strings.Repeat("*", n)
	}
	reveal := 2
	if n >= 20 {
		reveal = 4
	}
	if 2*reveal >= n {
		return strings.Repeat("*", n)
	}
	return v[:reveal] + strings.Repeat("*", n-2*reveal) + v[n-reveal:]
}

func keepEndpoint(v string) bool {
	if len(v) < 3 || len(v) > 400 {
		return false
	}
	low := strings.ToLower(v)
	p := low
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	for _, ext := range staticExts {
		if strings.HasSuffix(p, ext) {
			return false
		}
	}
	if strings.HasPrefix(low, "http") || strings.HasPrefix(low, "//") {
		h := hostOf(v)
		return h != "" && !isNoiseHost(h)
	}
	return strings.ContainsAny(p, "abcdefghijklmnopqrstuvwxyz")
}

func hostOf(v string) string {
	s := v
	if strings.HasPrefix(s, "//") {
		s = "https:" + s
	}
	if !strings.HasPrefix(s, "http") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	if !strings.Contains(h, ".") {
		return ""
	}
	return h
}

func isNoiseHost(h string) bool {
	for _, n := range noiseHosts {
		if h == n || strings.HasSuffix(h, "."+n) {
			return true
		}
	}
	return false
}

func queryKeys(v string) []string {
	i := strings.Index(v, "?")
	if i < 0 {
		return nil
	}
	var keys []string
	for _, pair := range strings.Split(v[i+1:], "&") {
		k := pair
		if j := strings.Index(pair, "="); j >= 0 {
			k = pair[:j]
		}
		if paramKeyRe.MatchString(k) {
			keys = append(keys, k)
		}
	}
	return keys
}

func acceptSecret(v string, entropyCheck bool, minEntropy float64) bool {
	up := strings.ToUpper(v)
	for _, bad := range []string{"EXAMPLE", "YOUR_", "YOURKEY", "XXXX", "CHANGEME", "PLACEHOLDER", "DUMMY", "SAMPLE", "<", "{{"} {
		if strings.Contains(up, bad) {
			return false
		}
	}
	if !entropyCheck {
		return true
	}
	hasDigit, hasLetter := false, false
	for _, r := range v {
		if r >= '0' && r <= '9' {
			hasDigit = true
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLetter = true
		}
	}
	if !hasDigit || !hasLetter {
		return false
	}
	return Entropy(v) >= minEntropy
}

// Entropy returns the Shannon entropy (bits per character) of s.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]float64{}
	n := 0.0
	for _, r := range s {
		freq[r]++
		n++
	}
	h := 0.0
	for _, c := range freq {
		p := c / n
		h -= p * math.Log2(p)
	}
	return h
}

type lineIndex []int

func newLineIndex(s string) lineIndex {
	idx := lineIndex{0}
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			idx = append(idx, i+1)
		}
	}
	return idx
}

// line returns the 1-based line number containing byte offset off.
func (l lineIndex) line(off int) int {
	return sort.Search(len(l), func(i int) bool { return l[i] > off })
}

func snippet(s string, start, end int) string {
	a := start - 50
	if a < 0 {
		a = 0
	}
	b := end + 50
	if b > len(s) {
		b = len(s)
	}
	sn := strings.Join(strings.Fields(s[a:b]), " ")
	if len(sn) > 200 {
		sn = sn[:200]
	}
	return sn
}
