# Stage 1 fixes

1. Bool flags no longer overwrite values loaded from the YAML config (flags.go).
2. `--resume ID` validates without a new input source; runScan skips target resolution.
3. `-H` shorthand added for `--header`.
4. Wrapper exec keeps stderr out of stdout; no hardcoded /tmp (uses os.TempDir()/WorkDir).
5. `Base.VersionArgs` added; version probe falls back to stderr (ProjectDiscovery tools).
6. `--verify` no longer gated on URLSCAN/OTX/GITHUB keys; `--since` range-checked.
7. monitor: real `-d/--domain` and `--notify` flags, placeholder flag removed, examples fixed.
8. Defaults: out=./jspecter-output, follow-redirects=true, format=jsonl,html.
9. doctor install hints corrected (nuclei v3, getJS, trufflehog, LinkFinder, mantra).
10. Masked() hides short secrets fully and masks proportionally (rune-safe).
11. rules/README typo, neutral example header, tests added for all of the above.

Not changed: go.mod `go` directive (lower it if you want older toolchains).
Run: go vet ./... && go test ./...

# Working pipeline (collect -> fetch -> extract -> report)

* New packages: scope, fetcher, processor, collector, extractor, reporter, pipeline.
* gau, waybackurls and katana wrappers registered (shown by `doctor`).
* `scan` now runs the pipeline and writes results (js_urls.txt, findings.jsonl, *.txt, js/).
* Missing --scope/--list/--js-list/--local-dir/--allowlist/--auth-file files are now errors.
* Default formats: jsonl,txt (html arrives in stage 7).
