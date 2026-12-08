// Package reporter writes scan results to disk.
package reporter

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jspecter/jspecter/internal/model"
)

// FileRecord describes one JS URL and what happened when it was fetched.
type FileRecord struct {
	URL       string
	Sources   []string
	Status    int
	Size      int
	Hash      string
	LocalFile string
	Note      string
}

// Options controls which files are written.
type Options struct {
	Formats     []string // jsonl, txt, csv (html arrives in stage 7)
	Export      []string // endpoints, params, domains, secrets (empty = all lists)
	ShowSecrets bool
}

var confRank = map[model.Confidence]int{model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3}

func has(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func writeFile(path string, fn func(w *bufio.Writer) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	if err := fn(w); err != nil {
		f.Close()
		return err
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// SortFindings orders findings by type, then confidence (high first), then value.
func SortFindings(fs []model.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if confRank[a.Confidence] != confRank[b.Confidence] {
			return confRank[a.Confidence] > confRank[b.Confidence]
		}
		if a.Value != b.Value {
			return a.Value < b.Value
		}
		return a.SourceURL < b.SourceURL
	})
}

// Write writes all result files into dir. It returns the names of the files
// written and any warnings (for example, formats not implemented yet).
func Write(dir string, findings []model.Finding, files []FileRecord, opt Options) ([]string, []string, error) {
	var written, warns []string
	SortFindings(findings)

	// js_urls.txt: every in-scope JS URL that was found.
	urls := make([]string, 0, len(files))
	for _, f := range files {
		urls = append(urls, f.URL)
	}
	sort.Strings(urls)
	if err := writeFile(filepath.Join(dir, "js_urls.txt"), func(w *bufio.Writer) error {
		for _, u := range urls {
			fmt.Fprintln(w, u)
		}
		return nil
	}); err != nil {
		return written, warns, err
	}
	written = append(written, "js_urls.txt")

	// fetch_report.tsv: what happened to each URL (debugging aid).
	sort.Slice(files, func(i, j int) bool { return files[i].URL < files[j].URL })
	if err := writeFile(filepath.Join(dir, "fetch_report.tsv"), func(w *bufio.Writer) error {
		fmt.Fprintln(w, "url\tstatus\tsize\tsha256\tsources\tnote")
		for _, f := range files {
			fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\t%s\n", f.URL, f.Status, f.Size, f.Hash, strings.Join(f.Sources, ","), f.Note)
		}
		return nil
	}); err != nil {
		return written, warns, err
	}
	written = append(written, "fetch_report.tsv")

	disp := make([]model.Finding, len(findings))
	for i, f := range findings {
		c := f
		c.Value = f.Masked(opt.ShowSecrets)
		disp[i] = c
	}

	for _, format := range opt.Formats {
		switch format {
		case "jsonl":
			if err := writeFile(filepath.Join(dir, "findings.jsonl"), func(w *bufio.Writer) error {
				enc := json.NewEncoder(w)
				enc.SetEscapeHTML(false)
				for _, f := range disp {
					if err := enc.Encode(f); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return written, warns, err
			}
			written = append(written, "findings.jsonl")
		case "csv":
			if err := writeFile(filepath.Join(dir, "findings.csv"), func(w *bufio.Writer) error {
				cw := csv.NewWriter(w)
				cw.Write([]string{"type", "confidence", "rule", "value", "source_url", "line", "sha256", "snippet"})
				for _, f := range disp {
					cw.Write([]string{string(f.Type), string(f.Confidence), f.RuleID, f.Value, f.SourceURL, fmt.Sprint(f.Line), f.FileHash, f.Snippet})
				}
				cw.Flush()
				return cw.Error()
			}); err != nil {
				return written, warns, err
			}
			written = append(written, "findings.csv")
		case "txt":
			names, err := writeLists(dir, disp, opt.Export)
			if err != nil {
				return written, warns, err
			}
			written = append(written, names...)
		case "html":
			warns = append(warns, "html reports are not implemented yet (stage 7); use jsonl/txt/csv")
		}
	}
	// --export works even when txt is not among the formats.
	if len(opt.Export) > 0 && !has(opt.Formats, "txt") {
		names, err := writeLists(dir, disp, opt.Export)
		if err != nil {
			return written, warns, err
		}
		written = append(written, names...)
	}
	return written, warns, nil
}

// writeLists writes endpoints.txt, params.txt, domains.txt, secrets.txt,
// buckets.txt (restricted to export when it is non-empty).
func writeLists(dir string, disp []model.Finding, export []string) ([]string, error) {
	lists := []struct {
		name string
		typ  model.FindingType
	}{
		{"endpoints", model.TypeEndpoint}, {"params", model.TypeParam}, {"domains", model.TypeDomain},
		{"secrets", model.TypeSecret}, {"buckets", model.TypeBucket},
	}
	var names []string
	for _, l := range lists {
		if len(export) > 0 && !has(export, l.name) {
			continue
		}
		fname := l.name + ".txt"
		err := writeFile(filepath.Join(dir, fname), func(w *bufio.Writer) error {
			if l.typ == model.TypeSecret {
				// secrets carry context: rule, value, location
				for _, f := range disp {
					if f.Type == l.typ {
						fmt.Fprintf(w, "[%s] %s\t%s\t%s:%d\n", f.Confidence, f.RuleID, f.Value, f.SourceURL, f.Line)
					}
				}
				return nil
			}
			seen := map[string]bool{}
			var vals []string
			for _, f := range disp {
				if f.Type == l.typ && !seen[f.Value] {
					seen[f.Value] = true
					vals = append(vals, f.Value)
				}
			}
			sort.Strings(vals)
			for _, v := range vals {
				fmt.Fprintln(w, v)
			}
			return nil
		})
		if err != nil {
			return names, err
		}
		names = append(names, fname)
	}
	return names, nil
}
