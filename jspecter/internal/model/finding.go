// Package model defines the unified data model every JSpecter pipeline stage
// speaks. External tool wrappers, native collectors, extractors, the validator
// and the scorer all produce or consume model.Finding. Having exactly one
// struct is what makes the merge, dedupe and ranking stages possible.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// FindingType enumerates everything JSpecter can emit. The ExtractionConfig
// category names used on the CLI map 1:1 onto these constants.
type FindingType string

const (
	TypeEndpoint      FindingType = "endpoint"       // paths, API routes, concatenated URLs
	TypeParam         FindingType = "param"          // query params and JSON body keys
	TypeSecret        FindingType = "secret"         // cloud/payment/messaging/auth/db keys
	TypeDomain        FindingType = "domain"         // domains, subdomains, internal hosts/IPs
	TypeBucket        FindingType = "bucket"         // S3/GCS/Azure buckets, Firebase URLs
	TypeSink          FindingType = "sink"           // innerHTML, eval, document.write, ...
	TypeGraphQL       FindingType = "graphql"        // queries and mutations
	TypeFeatureFlag   FindingType = "feature_flag"   // feature flag / experiment names
	TypeInternalRoute FindingType = "internal_route" // admin/internal-only routes
	TypeEmail         FindingType = "email"
	TypeJSFile        FindingType = "js_file"   // a JavaScript file discovered on a target
	TypeSourcemap     FindingType = "sourcemap" // recovered sourcemap / source file
)

// AllFindingTypes lists every type for validation and help output.
func AllFindingTypes() []FindingType {
	return []FindingType{
		TypeEndpoint, TypeParam, TypeSecret, TypeDomain, TypeBucket, TypeSink,
		TypeGraphQL, TypeFeatureFlag, TypeInternalRoute, TypeEmail,
		TypeJSFile, TypeSourcemap,
	}
}

// Confidence is the coarse human-facing label; Score is the fine-grained
// number behind it. The scorer (stage 6) maps score -> confidence.
type Confidence string

const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

// Finding is the single normalized record every stage exchanges.
// Field names match the spec's unified data model; JSON tags are the on-disk
// and JSONL wire format.
type Finding struct {
	ID string `json:"id"` // stable hash of (scan_id, type, value, source_url, line)

	Type FindingType `json:"type"` // see FindingType constants
	// Value is the normalized payload: endpoint path, secret value (masked
	// unless --show-secrets), domain, bucket URL, sink call, ...
	Value string `json:"value"`

	SourceURL string `json:"source_url,omitempty"` // URL the JS file was served from
	FileHash  string `json:"file_hash,omitempty"`  // SHA256 of the analyzed file content
	LocalFile string `json:"local_file,omitempty"` // path in the disk cache / --save-js dir
	Line      int    `json:"line,omitempty"`       // 1-based line number in that file
	Snippet   string `json:"snippet,omitempty"`    // single-line context around Line
	RuleID    string `json:"rule_id,omitempty"`    // rules/ id or native extractor id

	// ToolsDetectedBy records every pipeline member that independently found
	// this value (e.g. ["gau","katana","native"]). Cross-tool agreement raises
	// confidence; see scorer stage.
	ToolsDetectedBy []string `json:"tools_detected_by"`

	Confidence Confidence `json:"confidence"` // low | medium | high
	Score      float64    `json:"score"`      // 0.0 - 10.0, set by the scorer

	FirstSeen time.Time `json:"first_seen"` // first scan that saw it
	LastSeen  time.Time `json:"last_seen"`  // most recent scan that saw it
	ScanID    string    `json:"scan_id"`

	// Meta carries stage-specific extras without polluting the core model:
	// probe status/size, entropy, matched keywords, webpack chunk info, ...
	Meta map[string]string `json:"meta,omitempty"`
}

// SetMeta stores a key/value pair, lazily creating the map.
func (f *Finding) SetMeta(key, val string) {
	if f.Meta == nil {
		f.Meta = make(map[string]string)
	}
	f.Meta[key] = val
}

// Key is the dedupe identity used by the processor stage: same type + value
// from the same source line/file is one finding regardless of which tool
// reported it. ToolsDetectedBy is merged on collision, not duplicated rows.
func (f Finding) Key() string {
	h := sha256.Sum256([]byte(strings.Join([]string{
		string(f.Type), f.Value, f.SourceURL, f.FileHash, f.RuleID,
		fmt.Sprint(f.Line),
	}, "\x1f")))
	return hex.EncodeToString(h[:16])
}

// NewFinding builds a finding with a stable ID and timestamps filled in.
func NewFinding(scanID string, t FindingType, value, sourceURL, ruleID string, line int) Finding {
	now := time.Now().UTC()
	f := Finding{
		Type:            t,
		Value:           value,
		SourceURL:       sourceURL,
		RuleID:          ruleID,
		Line:            line,
		ToolsDetectedBy: []string{},
		Confidence:      ConfidenceLow,
		FirstSeen:       now,
		LastSeen:        now,
		ScanID:          scanID,
	}
	f.ID = f.computeID()
	return f
}

// computeID is stable across runs so diff/monitor can match findings between
// scans even when scan IDs differ.
func (f *Finding) computeID() string {
	h := sha256.Sum256([]byte(strings.Join([]string{
		string(f.Type), f.Value, f.SourceURL, f.RuleID, fmt.Sprint(f.Line),
	}, "\x1f")))
	return hex.EncodeToString(h[:16])
}

// AddTool records that an additional independent source found this finding.
func (f *Finding) AddTool(name string) {
	for _, t := range f.ToolsDetectedBy {
		if t == name {
			return
		}
	}
	f.ToolsDetectedBy = append(f.ToolsDetectedBy, name)
	sort.Strings(f.ToolsDetectedBy)
}

// Masked returns the value for display unless showSecrets is set. Secrets are
// masked in proportion to their length: short ones are fully hidden, medium
// ones keep 2 chars at each end, long ones keep 4. Non-secret types pass
// through. NOTE: Value holds the RAW secret; every reporter (JSONL, HTML, txt,
// logs) must call Masked() rather than writing Value directly.
func (f Finding) Masked(showSecrets bool) string {
	if f.Type != TypeSecret || showSecrets {
		return f.Value
	}
	r := []rune(f.Value)
	n := len(r)
	if n <= 12 {
		return strings.Repeat("*", n)
	}
	reveal := 4
	if n < 20 {
		reveal = 2
	}
	return string(r[:reveal]) + strings.Repeat("*", 8) + string(r[n-reveal:])
}
